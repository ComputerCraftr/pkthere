use super::{UpstreamPacketRunFailureV1, UpstreamWorkerContext};
#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::control_plane::StaleAssociationTransitionRequestV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::ReceiveFailure;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::PacketFlowSnapshot;
use crate::net::managed_socket::AssociationStale;
use crate::net::packet_transaction::PacketDisposition::DropStaleAuthority;
use crate::net::packet_transaction::PacketTraceId;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Failed;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Published;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Rejected;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::receive::ServingReceiveErrorV1;
use crate::net::payload::BufferedPayload;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;
use std::io;

pub(super) fn drop_stale_upstream_packet(
    cfg: &RuntimeConfig,
    stats: &mut StatsRecorder,
    trace: PacketTraceId,
) {
    stats.stale_authority_drop(false);
    log_packet_disposition(cfg, trace, DropStaleAuthority);
}

pub(super) fn handle_upstream_receive_error(
    stats: &mut StatsRecorder,
    failure: ServingReceiveErrorV1,
) -> Result<(), UpstreamPacketRunFailureV1> {
    let error = failure.error();
    publish_worker_reason(
        Error,
        ReceiveFailure,
        [
            error
                .raw_os_error()
                .map_or(0, |code| u64::from_ne_bytes(i64::from(code).to_ne_bytes())),
            failure.internal_failure_code(),
            failure.internal_failure_detail(),
            0,
        ],
    )
    .discard_observational();
    stats.receive_error(super::UPSTREAM_TO_CLIENT);
    if !failure.is_recoverable() {
        publish_process_fatal_static("upstream receive operation failed while serving");
        return Err(UpstreamPacketRunFailureV1::fatal_static(
            "upstream receive operation failed while serving",
        ));
    }
    Ok(())
}

pub(super) fn handle_upstream_wake_error(
    stats: &mut StatsRecorder,
    error: io::Error,
) -> UpstreamPacketRunFailureV1 {
    publish_worker_reason(
        Error,
        ReceiveFailure,
        [
            error
                .raw_os_error()
                .map_or(0, |code| u64::from_ne_bytes(i64::from(code).to_ne_bytes())),
            0,
            0,
            0,
        ],
    )
    .discard_observational();
    stats.receive_error(super::UPSTREAM_TO_CLIENT);
    publish_process_fatal_static("worker command wake receive failed while serving");
    UpstreamPacketRunFailureV1::fatal_static("worker command wake receive failed while serving")
}

/// Exact stale-association publication owner.  The worker context, transition
/// slot, observed stale evidence, socket/flow identity, and packet storage are
/// bound before execution so no free helper can pair lifecycle authorities.
#[must_use = "the bound stale-association publication must execute"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundUpstreamStaleAssociationPublicationV1<'operation, 'runtime> {
    core: Option<
        std::mem::ManuallyDrop<UpstreamStaleAssociationPublicationCoreV1<'operation, 'runtime>>,
    >,
    #[cfg(all(test, not(loom)))]
    retention_probe: Option<std::mem::ManuallyDrop<std::sync::Arc<()>>>,
}

struct UpstreamStaleAssociationPublicationCoreV1<'operation, 'runtime> {
    context: &'operation mut UpstreamWorkerContext<'runtime>,
    transition_slot: &'operation mut Option<StaleAssociationWorkerTransitionV1>,
    expected_evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
    expected_flow: PacketFlowSnapshot,
    stale: AssociationStale,
    payload: std::mem::ManuallyDrop<BufferedPayload>,
}

impl<'operation, 'runtime> BoundUpstreamStaleAssociationPublicationV1<'operation, 'runtime> {
    pub(super) fn bind(
        context: &'operation mut UpstreamWorkerContext<'runtime>,
        transition_slot: &'operation mut Option<StaleAssociationWorkerTransitionV1>,
        expected_evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
        expected_flow: PacketFlowSnapshot,
        stale: AssociationStale,
        payload: BufferedPayload,
    ) -> Self {
        Self {
            core: Some(std::mem::ManuallyDrop::new(
                UpstreamStaleAssociationPublicationCoreV1 {
                    context,
                    transition_slot,
                    expected_evidence,
                    expected_flow,
                    stale,
                    payload: std::mem::ManuallyDrop::new(payload),
                },
            )),
            #[cfg(all(test, not(loom)))]
            retention_probe: None,
        }
    }

    pub(super) fn execute(mut self) -> Result<(), RuntimeFailure> {
        // Preflight the only fallible ownership claim while the complete
        // publication graph is still anchored by `self`. If the worker loop
        // has lost its transition slot, returning the error drops only this
        // armed outer owner: its ManuallyDrop core retains the exact context,
        // transition borrow, and packet rather than running rich cleanup.
        let request = {
            let core = self.core.as_ref().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound upstream stale-association publication lost its exact owners",
                )
            });
            StaleAssociationTransitionRequestV1::new(
                core.context.worker_pair_id,
                false,
                core.stale.expected_epoch(),
                core.expected_evidence,
                core.expected_flow,
                &core.payload,
            )
        };
        let transition = self
            .core
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound upstream stale-association publication lost its exact owners",
                )
            })
            .transition_slot
            .take();
        let Some(transition) = transition else {
            let core = self.core.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "rejected upstream stale-association publication lost its exact owners",
                )
            });
            let UpstreamStaleAssociationPublicationCoreV1 {
                context, payload, ..
            } = std::mem::ManuallyDrop::into_inner(core);
            std::mem::ManuallyDrop::into_inner(payload)
                .bind_retire_without_send(context.stats)
                .terminalize();
            context.stats.topology_error(super::UPSTREAM_TO_CLIENT);
            return Err(RuntimeFailure::fatal_static(
                "upstream stale-association transition state was missing",
            ));
        };
        let core = self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound upstream stale-association publication lost its exact owners",
            )
        });
        let UpstreamStaleAssociationPublicationCoreV1 {
            context,
            transition_slot,
            expected_evidence,
            expected_flow,
            stale,
            payload,
        } = std::mem::ManuallyDrop::into_inner(core);
        let payload = std::mem::ManuallyDrop::into_inner(payload);
        let _bound_identity = (expected_evidence, expected_flow, stale);
        let rejected = match transition.begin(request, payload) {
            Published { transition, .. } => {
                *transition_slot = Some(transition);
                None
            }
            Rejected {
                transition,
                payload,
            } => {
                *transition_slot = Some(transition);
                Some(std::mem::ManuallyDrop::into_inner(payload))
            }
            Failed(failure) => {
                context.stats.topology_error(super::UPSTREAM_TO_CLIENT);
                return Err(failure.terminalize(context.stats));
            }
        };
        if let Some(payload) = rejected {
            payload
                .bind_retire_without_send(context.stats)
                .terminalize();
            context.stats.topology_error(super::UPSTREAM_TO_CLIENT);
        }
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
impl BoundUpstreamStaleAssociationPublicationV1<'static, 'static> {
    fn retained_only_for_allocation_test(probe: std::sync::Arc<()>) -> Self {
        Self {
            core: None,
            retention_probe: Some(std::mem::ManuallyDrop::new(probe)),
        }
    }

    fn terminal_release_retained_probe(mut self) {
        let probe = self.retention_probe.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "upstream stale-association normal terminal lost its exact retained owner",
            )
        });
        drop(std::mem::ManuallyDrop::into_inner(probe));
    }
}

impl Drop for BoundUpstreamStaleAssociationPublicationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-upstream-support-boundupstreamstaleassociationpublication-drop|drop"]
    fn drop(&mut self) {
        let armed = self.core.is_some();
        #[cfg(all(test, not(loom)))]
        let armed = armed || self.retention_probe.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(23));
        }
    }
}

#[cfg(all(test, not(loom)))]
pub(super) fn retained_stale_publication_for_allocation_test(
    owner: std::sync::Arc<()>,
) -> BoundUpstreamStaleAssociationPublicationV1<'static, 'static> {
    BoundUpstreamStaleAssociationPublicationV1::retained_only_for_allocation_test(owner)
}

#[cfg(all(test, not(loom)))]
pub(super) fn release_retained_stale_publication_for_allocation_test(
    owner: BoundUpstreamStaleAssociationPublicationV1<'static, 'static>,
) {
    owner.terminal_release_retained_probe();
}
