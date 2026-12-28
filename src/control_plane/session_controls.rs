use crate::app_runtime::{DeferredUpstreamLaneDimensionV1, TxPoolLaneDimensionV1};
use crate::atomic_core::deferred_spsc_heap_bytes_v1;
use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1, deferred_spsc_v1,
};
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::cli::RuntimeConfig;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Lifecycle;
use crate::deferred_observability::publish_worker_reason;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::ControlPlaneHandshakeStartOutcomeV1;
use crate::flow_state::PendingClientFlowReservationV1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::flow_state::TxHandshakeAckRouteV1;
use crate::flow_state::UpstreamRecoveryRequest;
use crate::flow_state::UpstreamSessionRecovery::Recovered;
use crate::flow_state::VerifiedTxControlObservationV1;
use crate::flow_state::send_transaction_core::sync_payload::ControlSyncPayloadsV1;
use crate::flow_state::{FlowRuntimeStateV1, SessionActivationSequenceEvidenceV1};
use crate::flow_state::{
    TxHandshakeControlClassificationV1::{Handshake, NotHandshake},
    TxPoolControlClassificationV1::{NotPoolControl, PoolControl},
};
use crate::net::framing_shim::{ReplyIdNegotiation, ResetRequired};
use crate::net::icmp_sequence::{
    BoundReceivedSessionActivationV1, ReceivedSessionActivationOutcomeV1,
    WorkerIcmpSequenceCapabilityV1,
};
use crate::net::icmp_sequence::{
    CompletedDeferredPeerControlV1, CompletedReceivedSessionActivationV1,
};
use crate::net::payload::ControlPacketProxyV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::{ExpectedUpstreamAckDestinationV1, WorkerSendCapabilityV1};
use std::sync::Arc;

const CONTROL_EVIDENCE_CAPACITY: usize = 8;
const CONTROL_OWNERSHIP_CAPACITY: usize = 1;

pub(crate) fn workspace_bytes_v1() -> usize {
    deferred_spsc_heap_bytes_v1::<DeferredUpstreamControlRequestV1, CONTROL_EVIDENCE_CAPACITY>()
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            TxPoolControlRequestV1,
            CONTROL_EVIDENCE_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            PreparedReplyIdControlSendV1,
            CONTROL_OWNERSHIP_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            TxHandshakeStartRequestV1,
            CONTROL_OWNERSHIP_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            Arc<FlowRuntimeStateV1>,
            CONTROL_OWNERSHIP_CAPACITY,
        >())
        .saturating_add(std::mem::size_of::<
            Option<WorkerDeferredUpstreamControlProducerV1>,
        >())
        .saturating_add(std::mem::size_of::<ControlDeferredUpstreamControlLaneV1>())
        .saturating_add(std::mem::size_of::<
            Option<WorkerTxPoolControlProducerV1<UnboundTxPoolFlowOwnerV1>>,
        >())
        .saturating_add(std::mem::size_of::<ControlTxPoolControlLaneV1>())
}

pub(crate) const fn rollover_workspace_bytes_v1() -> usize {
    rollover::workspace_bytes_v1()
}

/// Receipt for one ownership-bearing, nonblocking handshake-start transfer.
#[must_use = "an ownership transfer receipt must be observed or its rejected owner is dropped"]
pub(crate) struct OwnershipTransferReceiptV1<T> {
    rejected: Option<T>,
}

impl<T> OwnershipTransferReceiptV1<T> {
    pub(crate) const fn published() -> Self {
        Self { rejected: None }
    }

    pub(crate) const fn rejected(value: T) -> Self {
        Self {
            rejected: Some(value),
        }
    }

    pub(crate) const fn was_published(&self) -> bool {
        self.rejected.is_none()
    }

    pub(crate) fn into_rejected(self) -> Option<T> {
        self.rejected
    }
}

mod ack_publication;
#[cfg(all(test, not(loom), not(miri)))]
mod ack_publication_allocation_tests;
mod ack_publication_endpoint;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod ack_publication_loom;
#[cfg(all(test, not(miri)))]
mod ack_publication_loom_support;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod ack_sequence_composition_loom;
mod rollover;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod rollover_loom_tests;
mod send_publication;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod send_publication_loom;
mod shutdown;
#[cfg(test)]
mod tests;
#[cfg(test)]
use ack_publication::PendingTxHandshakeAckPublicationV1;
pub(in crate::control_plane) use ack_publication::TxPoolControlExecutionV1;
use ack_publication::{BoundTxPoolControlTakeV1, OwnedTxPoolControlV1};
pub(crate) use ack_publication::{TxPoolControlPublicationV1, TxPoolControlRequestV1};
#[cfg(test)]
pub(crate) use rollover::tx_rollover_lanes_v1;
pub(crate) use rollover::{
    ControlTxRolloversV1, TxRolloverBootstrapV1, TxRolloverRequestV1, WorkerTxRolloverBeginV1,
    WorkerTxRolloverPendingV1, WorkerTxRolloverProgressV1, WorkerTxRolloverReadyV1,
    tx_rollover_lanes_from_workspace_v1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use rollover::{TX_ROLLOVER_LANE_CAPACITY, TxRolloverCompletionPermitV1, TxRolloverCompletionV1};
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use tests::duplicate_control_send_retention_process_failure;

pub(crate) struct TxHandshakeStartRequestV1 {
    proxy: Option<ControlPacketProxyV1>,
    negotiation: ReplyIdNegotiation,
}

/// Receive/send-completion evidence that must be applied by the directional
/// session owner. The installed send capability mints the route proof; callers
/// cannot supply an endpoint ID or choose a terminal pool disposition.
#[must_use = "deferred upstream control must be published to its control owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct DeferredUpstreamControlRequestV1 {
    kind: DeferredUpstreamControlKindV1,
}

#[must_use = "bound deferred control must execute against its exact control-plane owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::control_plane) struct BoundDeferredUpstreamControlRequestV1<'control> {
    request: DeferredUpstreamControlRequestV1,
    flow: &'control Arc<FlowRuntimeStateV1>,
    upstream_sequence: WorkerIcmpSequenceCapabilityV1,
    identity_authority: &'control mut super::ControlPlaneTxIdentityAuthorityV1,
    cfg: &'control RuntimeConfig,
    sync_payloads: &'control mut ControlSyncPayloadsV1,
    flow_index: usize,
}

#[must_use = "bound deferred control publication must consume its exact request"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundDeferredUpstreamControlPublicationV1<'producer> {
    producer: &'producer mut WorkerDeferredUpstreamControlProducerV1,
    request: DeferredUpstreamControlRequestV1,
}

#[must_use = "rejected deferred control must consume its failed publication terminal"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RejectedDeferredControlPublicationV1 {
    request: Option<DeferredUpstreamControlRequestV1>,
    failure: &'static str,
}

impl RejectedDeferredControlPublicationV1 {
    pub(crate) fn terminalize(mut self) -> RuntimeFailure {
        // A rejected lane never owns this request. Consume its complete inert
        // observation here; no independently reusable activation facts escape.
        let _cancelled_request = self.request.take();
        RuntimeFailure::fatal_static(self.failure)
    }
}

impl Drop for RejectedDeferredControlPublicationV1 {
    #[doc = "pkthere-allocation-owner|rejected-deferred-control-publication-v1|drop"]
    fn drop(&mut self) {
        if self.request.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(1));
        }
    }
}

enum DeferredUpstreamControlKindV1 {
    Activation(SessionActivationSequenceEvidenceV1),
    Reset {
        reset: ResetRequired,
        observed_at: std::time::Instant,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    },
}

/// Constructed only by the consuming completed-send entry point; never returned to callers.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct DeferredCompletionRequestSinkV1<'a> {
    send: &'a WorkerSendCapabilityV1,
    bundle: &'a WorkerSocketBundleV1,
}

impl DeferredCompletionRequestSinkV1<'_> {
    pub(crate) fn activation(
        self,
        completed: CompletedReceivedSessionActivationV1,
    ) -> DeferredUpstreamControlRequestV1 {
        DeferredUpstreamControlRequestV1::from_activation_completion(completed)
    }
    pub(crate) fn reset(
        self,
        reset: ResetRequired,
        observed_at: std::time::Instant,
    ) -> std::io::Result<DeferredUpstreamControlRequestV1> {
        Ok(DeferredUpstreamControlRequestV1::from_recovery_completion(
            reset,
            observed_at,
            self.send.expected_upstream_ack_destination(self.bundle)?,
        ))
    }
}

#[must_use]
pub(crate) enum SessionActivationDispositionV1 {
    Deferred,
    Rejected,
    Published,
}

#[must_use]
pub(crate) struct WorkerDeferredUpstreamControlProducerV1 {
    producer: DeferredSpscProducerV1<DeferredUpstreamControlRequestV1, CONTROL_EVIDENCE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

struct ControlDeferredUpstreamControlLaneV1 {
    consumer: DeferredSpscConsumerV1<DeferredUpstreamControlRequestV1, CONTROL_EVIDENCE_CAPACITY>,
}

#[must_use]
pub(crate) struct DeferredUpstreamControlBootstrapV1 {
    workers: Box<[Option<WorkerDeferredUpstreamControlProducerV1>]>,
    control: Option<Box<[ControlDeferredUpstreamControlLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlDeferredUpstreamControlsV1 {
    lanes: Box<[ControlDeferredUpstreamControlLaneV1]>,
    next: usize,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedDeferredUpstreamControlV1 {
    pub(crate) worker_index: usize,
    request: DeferredUpstreamControlRequestV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|typestate-marker"]
pub(crate) struct UnboundTxPoolFlowOwnerV1;

#[must_use]
#[doc = "pkthere-semantic-classification|typestate-marker"]
pub(crate) struct BoundTxPoolFlowOwnerV1;

#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(crate) struct WorkerTxPoolControlProducerV1<State = BoundTxPoolFlowOwnerV1> {
    pub(crate) producer: DeferredSpscProducerV1<TxPoolControlRequestV1, CONTROL_EVIDENCE_CAPACITY>,
    pub(crate) send_task_consumer:
        DeferredSpscConsumerV1<PreparedReplyIdControlSendV1, CONTROL_OWNERSHIP_CAPACITY>,
    pub(crate) retained_send: Option<PreparedReplyIdControlSendV1>,
    handshake_start_producer:
        DeferredSpscProducerV1<TxHandshakeStartRequestV1, CONTROL_OWNERSHIP_CAPACITY>,
    flow: Option<Arc<FlowRuntimeStateV1>>,
    flow_return_consumer:
        DeferredSpscConsumerV1<Arc<FlowRuntimeStateV1>, CONTROL_OWNERSHIP_CAPACITY>,
    pub(crate) wake: super::PendingControlWakeProducerV1,
    flow_state: std::marker::PhantomData<State>,
}

struct ControlTxPoolControlLaneV1 {
    worker_index: usize,
    consumer: DeferredSpscConsumerV1<TxPoolControlRequestV1, CONTROL_EVIDENCE_CAPACITY>,
    send_task_producer:
        DeferredSpscProducerV1<PreparedReplyIdControlSendV1, CONTROL_OWNERSHIP_CAPACITY>,
    send_in_flight: bool,
    handshake_start_consumer:
        DeferredSpscConsumerV1<TxHandshakeStartRequestV1, CONTROL_OWNERSHIP_CAPACITY>,
    pending_handshake_start: Option<TxHandshakeStartControlV1>,
    pending_request: Option<TxPoolControlRequestV1>,
    flow_return_producer:
        DeferredSpscProducerV1<Arc<FlowRuntimeStateV1>, CONTROL_OWNERSHIP_CAPACITY>,
}

#[must_use = "the control plane must retain or complete every owned handshake start"]
struct TxHandshakeStartControlV1 {
    request: TxHandshakeStartRequestV1,
    reservation: Option<PendingClientFlowReservationV1>,
}

#[must_use]
enum TxHandshakeStartProgressV1 {
    Pending(TxHandshakeStartControlV1),
    Complete {
        outcome: ControlPlaneHandshakeStartOutcomeV1,
        _pending_width:
            [std::mem::MaybeUninit<u8>; std::mem::size_of::<TxHandshakeStartControlV1>()],
    },
}

impl TxHandshakeStartProgressV1 {
    fn install(
        self,
        pending: &mut Option<TxHandshakeStartControlV1>,
    ) -> Result<Option<ControlPlaneHandshakeStartOutcomeV1>, RuntimeFailure> {
        match self {
            Self::Pending(owner) if pending.is_none() => {
                *pending = Some(owner);
                Ok(None)
            }
            Self::Complete { outcome, .. } if pending.is_none() => Ok(Some(outcome)),
            _ => Err(RuntimeFailure::fatal_static(
                "Tx handshake-start progress had an invalid ownership disposition",
            )),
        }
    }
}

#[must_use]
pub(crate) struct TxPoolControlBootstrapV1 {
    workers: Box<[Option<WorkerTxPoolControlProducerV1<UnboundTxPoolFlowOwnerV1>>]>,
    control: Option<Box<[ControlTxPoolControlLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlTxPoolControlsV1 {
    lanes: Box<[ControlTxPoolControlLaneV1]>,
    next: usize,
}

impl ControlDeferredUpstreamControlsV1 {
    pub(crate) fn terminal_release(self) {
        for lane in self.lanes.into_vec() {
            lane.consumer.close();
        }
    }
}

impl ControlTxPoolControlsV1 {
    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let mut outstanding = false;
        for mut lane in self.lanes.into_vec() {
            lane.consumer.close();
            lane.send_task_producer.terminal_release();
            lane.handshake_start_consumer.close();
            lane.flow_return_producer.terminal_release();
            if let Some(pending) = lane.pending_handshake_start.take() {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(pending);
                outstanding = true;
            }
            if let Some(pending) = lane.pending_request.take() {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(pending);
                outstanding = true;
            }
            outstanding |= lane.send_in_flight;
        }
        if outstanding {
            Err(RuntimeFailure::fatal_static(
                "Tx-pool control lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

fn deferred_upstream_control_lanes_inner_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<DeferredUpstreamControlBootstrapV1, RuntimeFailure> {
    let mut workers = Vec::with_capacity(worker_count);
    let mut control = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (producer, consumer) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create deferred upstream-control lane")
        })?;
        workers.push(Some(WorkerDeferredUpstreamControlProducerV1 {
            producer,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlDeferredUpstreamControlLaneV1 { consumer });
    }
    Ok(DeferredUpstreamControlBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn deferred_upstream_control_lanes_from_workspace_v1(
    dimension: DeferredUpstreamLaneDimensionV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<DeferredUpstreamControlBootstrapV1, RuntimeFailure> {
    deferred_upstream_control_lanes_inner_v1(dimension.into_slots()?, wake)
}

#[cfg(test)]
pub(crate) fn deferred_upstream_control_lanes_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<DeferredUpstreamControlBootstrapV1, RuntimeFailure> {
    deferred_upstream_control_lanes_inner_v1(worker_count, wake)
}

fn tx_pool_control_lanes_inner_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<TxPoolControlBootstrapV1, RuntimeFailure> {
    let mut workers = Vec::with_capacity(worker_count);
    let mut control = Vec::with_capacity(worker_count);
    for worker_index in 0..worker_count {
        let (producer, consumer) = deferred_spsc_v1()
            .map_err(|_| RuntimeFailure::fatal_static("could not create Tx-pool control lane"))?;
        let (send_task_producer, send_task_consumer) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create Tx control-send task lane")
        })?;
        let (handshake_start_producer, handshake_start_consumer) =
            deferred_spsc_v1().map_err(|_| {
                RuntimeFailure::fatal_static("could not create Tx handshake-start lane")
            })?;
        let (flow_return_producer, flow_return_consumer) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create Tx flow-owner return lane")
        })?;
        workers.push(Some(WorkerTxPoolControlProducerV1 {
            producer,
            send_task_consumer,
            retained_send: None,
            handshake_start_producer,
            flow: None,
            flow_return_consumer,
            wake: wake.clone_for_transfer(),
            flow_state: std::marker::PhantomData,
        }));
        control.push(ControlTxPoolControlLaneV1 {
            worker_index,
            consumer,
            send_task_producer,
            send_in_flight: false,
            handshake_start_consumer,
            pending_handshake_start: None,
            pending_request: None,
            flow_return_producer,
        });
    }
    Ok(TxPoolControlBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn tx_pool_control_lanes_from_workspace_v1(
    dimension: TxPoolLaneDimensionV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<TxPoolControlBootstrapV1, RuntimeFailure> {
    tx_pool_control_lanes_inner_v1(dimension.into_slots()?, wake)
}

#[cfg(test)]
pub(crate) fn tx_pool_control_lanes_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<TxPoolControlBootstrapV1, RuntimeFailure> {
    tx_pool_control_lanes_inner_v1(worker_count, wake)
}

impl DeferredUpstreamControlRequestV1 {
    pub(super) fn from_recovery_completion(
        reset: ResetRequired,
        observed_at: std::time::Instant,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    ) -> Self {
        Self {
            kind: DeferredUpstreamControlKindV1::Reset {
                reset,
                observed_at,
                expected_ack_destination,
            },
        }
    }

    pub(crate) fn from_completed_send(
        completed: CompletedDeferredPeerControlV1,
        send: &WorkerSendCapabilityV1,
        bundle: &WorkerSocketBundleV1,
    ) -> Result<Self, RuntimeFailure> {
        completed
            .into_request(DeferredCompletionRequestSinkV1 { send, bundle })
            .map_err(|rejected| rejected.terminalize())
    }

    fn from_activation_completion(completed: CompletedReceivedSessionActivationV1) -> Self {
        Self {
            kind: DeferredUpstreamControlKindV1::Activation(
                SessionActivationSequenceEvidenceV1::from_received_completion(completed),
            ),
        }
    }

    pub(in crate::control_plane) fn bind_execution<'control>(
        self,
        flow: &'control Arc<FlowRuntimeStateV1>,
        upstream_sequence: WorkerIcmpSequenceCapabilityV1,
        identity_authority: &'control mut super::ControlPlaneTxIdentityAuthorityV1,
        cfg: &'control RuntimeConfig,
        sync_payloads: &'control mut ControlSyncPayloadsV1,
        flow_index: usize,
    ) -> BoundDeferredUpstreamControlRequestV1<'control> {
        BoundDeferredUpstreamControlRequestV1 {
            request: self,
            flow,
            upstream_sequence,
            identity_authority,
            cfg,
            sync_payloads,
            flow_index,
        }
    }

    pub(crate) fn bind_publication(
        self,
        producer: &mut WorkerDeferredUpstreamControlProducerV1,
    ) -> BoundDeferredUpstreamControlPublicationV1<'_> {
        BoundDeferredUpstreamControlPublicationV1 {
            producer,
            request: self,
        }
    }
}

impl BoundDeferredUpstreamControlRequestV1<'_> {
    pub(in crate::control_plane) fn execute(
        self,
    ) -> Result<Option<PreparedControlSessionInstallationV1>, RuntimeFailure> {
        let Self {
            request,
            flow,
            upstream_sequence,
            identity_authority,
            cfg,
            sync_payloads,
            flow_index,
        } = self;
        let result = match request.kind {
            DeferredUpstreamControlKindV1::Activation(evidence) => {
                match sync_payloads.bind_session_activation(
                    evidence,
                    flow,
                    &upstream_sequence,
                    flow_index,
                ) {
                    Ok(bound) => bound.execute().map(|_| None),
                    Err(error) => Err(error),
                }
            }
            DeferredUpstreamControlKindV1::Reset {
                reset,
                observed_at,
                expected_ack_destination,
            } => 'reset: {
                let identity =
                    match identity_authority.mint_bound_replacement(reset.rejected_session()) {
                        Ok(identity) => identity,
                        Err(_) => {
                            break 'reset Err(RuntimeFailure::fatal_static(
                                "deferred reset replacement identity preparation failed",
                            ));
                        }
                    };
                let transition = match flow.try_reserve_client_flow_owned() {
                    Ok(transition) => transition,
                    Err(error) => {
                        acknowledge_unavailable_target_input(error);
                        break 'reset Err(RuntimeFailure::fatal_static(
                            "deferred reset could not reserve flow ownership",
                        ));
                    }
                };
                let recovery = match UpstreamRecoveryRequest::new(
                    &upstream_sequence,
                    reset,
                    expected_ack_destination.into_id(),
                    observed_at,
                    observed_at + std::time::Duration::from_secs(cfg.icmp_handshake_timeout_secs),
                    flow.control_plane_elapsed_seconds(observed_at),
                    identity,
                ) {
                    Ok(request) => request,
                    Err(_) => {
                        break 'reset Err(RuntimeFailure::fatal_static(
                            "deferred reset identity did not bind its recovery owner",
                        ));
                    }
                };
                let recovery = match recovery.bind_execution(transition).execute() {
                    Ok(recovery) => recovery,
                    Err(error) => {
                        acknowledge_unavailable_target_input(error);
                        break 'reset Err(RuntimeFailure::fatal_static(
                            "deferred reset recovery failed in the control plane",
                        ));
                    }
                };
                if let Recovered {
                    sequence_publication,
                    ..
                } = recovery
                {
                    Ok(sequence_publication)
                } else {
                    Ok(None)
                }
            }
        };
        upstream_sequence.retire_control_plane();
        result
    }
}

impl WorkerDeferredUpstreamControlProducerV1 {
    pub(crate) fn terminal_release(self) {
        let Self { producer, wake } = self;
        producer.terminal_release();
        wake.terminal_release();
    }

    pub(crate) fn observe_session_activation(
        &mut self,
        observation: BoundReceivedSessionActivationV1<'_>,
    ) -> Result<SessionActivationDispositionV1, RuntimeFailure> {
        let completed = match observation.execute()? {
            ReceivedSessionActivationOutcomeV1::Deferred => {
                return Ok(SessionActivationDispositionV1::Deferred);
            }
            ReceivedSessionActivationOutcomeV1::Rejected => {
                return Ok(SessionActivationDispositionV1::Rejected);
            }
            ReceivedSessionActivationOutcomeV1::Completed(completed) => completed,
        };
        DeferredUpstreamControlRequestV1::from_activation_completion(completed)
            .bind_publication(self)
            .execute()
            .map_err(|rejected| rejected.terminalize())?;
        Ok(SessionActivationDispositionV1::Published)
    }
}

impl BoundDeferredUpstreamControlPublicationV1<'_> {
    pub(crate) fn execute(self) -> Result<(), RejectedDeferredControlPublicationV1> {
        self.producer
            .producer
            .try_push(self.request)
            .map_err(|error| {
                let (request, failure) = match error {
                    DeferredSpscPushErrorV1::Full(request) => {
                        (request, "lossless deferred upstream-control lane is full")
                    }
                    DeferredSpscPushErrorV1::ConsumerClosed(request) => (
                        request,
                        "lossless deferred upstream-control consumer is closed",
                    ),
                    DeferredSpscPushErrorV1::CursorExhausted(request) => (
                        request,
                        "lossless deferred upstream-control cursor is exhausted",
                    ),
                    DeferredSpscPushErrorV1::Corrupted(request) => (
                        request,
                        "lossless deferred upstream-control lane is corrupted",
                    ),
                };
                RejectedDeferredControlPublicationV1 {
                    request: Some(request),
                    failure,
                }
            })?;
        self.producer.wake.notify();
        Ok(())
    }
}

impl DeferredUpstreamControlBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "deferred upstream-control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        worker: usize,
    ) -> Result<WorkerDeferredUpstreamControlProducerV1, RuntimeFailure> {
        self.workers
            .get_mut(worker)
            .and_then(Option::take)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("deferred upstream-control producer was reused")
            })
    }

    pub(crate) fn take_control_plane(
        &mut self,
    ) -> Result<ControlDeferredUpstreamControlsV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "deferred upstream-control lanes started before worker transfer",
            ));
        }
        Ok(ControlDeferredUpstreamControlsV1 {
            lanes: self.control.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("deferred upstream-control lanes were reused")
            })?,
            next: 0,
        })
    }
}

impl<State> WorkerTxPoolControlProducerV1<State> {
    pub(crate) fn publish_handshake_start(
        &mut self,
        proxy: ControlPacketProxyV1,
        negotiation: ReplyIdNegotiation,
    ) -> OwnershipTransferReceiptV1<ControlPacketProxyV1> {
        let request = TxHandshakeStartRequestV1 {
            proxy: Some(proxy),
            negotiation,
        };
        match self.handshake_start_producer.try_push(request) {
            Ok(()) => {
                self.wake.notify();
                OwnershipTransferReceiptV1::published()
            }
            Err(error) => {
                let mut request = match error {
                    DeferredSpscPushErrorV1::Full(request)
                    | DeferredSpscPushErrorV1::ConsumerClosed(request)
                    | DeferredSpscPushErrorV1::CursorExhausted(request)
                    | DeferredSpscPushErrorV1::Corrupted(request) => request,
                };
                OwnershipTransferReceiptV1::rejected(request.proxy.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "rejected Tx handshake start lost its payload owner",
                    )
                }))
            }
        }
    }

    pub(crate) fn poll_control_send(&mut self) -> Result<(), RuntimeFailure> {
        if self.retained_send.is_none() {
            self.retained_send = self.send_task_consumer.try_pop().map_err(|_| {
                RuntimeFailure::fatal_static("Tx control-send task lane was corrupted")
            })?;
        }
        Ok(())
    }

    pub(crate) fn has_pending_control_send(&self) -> bool {
        self.retained_send.is_some()
    }

    #[cfg(all(test, loom))]
    pub(crate) fn pending_control_send_is_background_reserve(&self) -> bool {
        self.retained_send
            .as_ref()
            .is_some_and(PreparedReplyIdControlSendV1::is_background_reserve)
    }

    /// Returns the one possible prepared control task before worker packet
    /// and stats finality.  Both the locally retained and queued forms are
    /// consumed here; observing both would violate the capacity-one transfer
    /// protocol.
    pub(crate) fn finish_control_send_for_worker_shutdown(&mut self) -> Result<(), RuntimeFailure> {
        let queued = self.send_task_consumer.try_pop().map_err(|_| {
            RuntimeFailure::fatal_static("Tx control-send shutdown lane was corrupted")
        })?;
        let task = match (self.retained_send.take(), queued) {
            (Some(retained), Some(queued)) => {
                // Preserve both exact prepared owners on the fatal duplicate
                // path.  Return the already-claimed task through the normal
                // cancellation transaction and keep the queued task bound to
                // this endpoint.  The caller's subsequent terminal_release
                // then reports that retained owner and holds it for fixed
                // process teardown; neither armed task is implicitly dropped
                // while the worker claims packet/resource finality.
                self.retained_send = Some(queued);
                self.publish_send_completion(retained.cancel_before_submission())?;
                return Err(RuntimeFailure::fatal_static(
                    "worker shutdown found duplicate Tx control-send ownership",
                ));
            }
            (Some(task), None) | (None, Some(task)) => Some(task),
            (None, None) => None,
        };
        if let Some(task) = task {
            self.publish_send_completion(task.cancel_before_submission())?;
        }
        Ok(())
    }

    pub(crate) fn classify_and_publish<'observation>(
        &mut self,
        observation: VerifiedTxControlObservationV1<'observation>,
        expected_ack_destination: Option<ExpectedUpstreamAckDestinationV1>,
        handshake_route: TxHandshakeAckRouteV1,
        trace: PacketTraceId,
    ) -> Result<TxPoolControlPublicationV1<'observation>, RuntimeFailure> {
        let classification = observation
            .classify_tx_pool_control(expected_ack_destination)
            .map_err(|_| RuntimeFailure::fatal_static("Tx-pool control evidence was incomplete"))?;
        let request = match classification {
            NotPoolControl(observation) => {
                match observation.classify_handshake_control(handshake_route, trace) {
                    NotHandshake(observation) => {
                        return Ok(TxPoolControlPublicationV1::NotControl(observation));
                    }
                    Handshake(owned) => match self.bind_handshake_ack_publication(owned)? {
                        ack_publication::BoundHandshakeAckIngressV1::Publish(request) => request,
                        ack_publication::BoundHandshakeAckIngressV1::BusyDuplicate(duplicate) => {
                            duplicate.terminalize();
                            return Ok(TxPoolControlPublicationV1::Published);
                        }
                    },
                }
            }
            PoolControl(owned) => TxPoolControlRequestV1::received(owned),
        };
        self.publish_bound_tx_pool_request(request)?;
        Ok(TxPoolControlPublicationV1::Published)
    }
}

impl TxPoolControlBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "Tx-pool control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        flow_index: usize,
    ) -> Result<WorkerTxPoolControlProducerV1<UnboundTxPoolFlowOwnerV1>, RuntimeFailure> {
        self.workers
            .get_mut(flow_index)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("Tx-pool control producer was reused"))
    }

    pub(crate) fn take_control_plane(&mut self) -> Result<ControlTxPoolControlsV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "Tx-pool control lanes started before worker transfer",
            ));
        }
        Ok(ControlTxPoolControlsV1 {
            lanes: self
                .control
                .take()
                .ok_or_else(|| RuntimeFailure::fatal_static("Tx-pool control lanes were reused"))?,
            next: 0,
        })
    }
}

impl ControlTxPoolControlsV1 {
    pub(super) fn service_handshake_start(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &mut super::IcmpSequenceControlOwnersV1,
        cfg: &RuntimeConfig,
    ) -> Result<bool, RuntimeFailure> {
        if self.lanes.is_empty() {
            return Ok(false);
        }
        let start = self.next % self.lanes.len();
        let lane_count = self.lanes.len();
        for offset in 0..self.lanes.len() {
            let worker_index = (start + offset) % self.lanes.len();
            let flow_index = worker_index / 2;
            let flow = flows.get(flow_index).ok_or_else(|| {
                RuntimeFailure::fatal_static("Tx handshake start named an unknown flow")
            })?;
            let lane = &mut self.lanes[worker_index];
            if lane.pending_handshake_start.is_none() {
                let request = lane.handshake_start_consumer.try_pop().map_err(|_| {
                    RuntimeFailure::fatal_static("Tx handshake-start lane was corrupted")
                })?;
                if let Some(request) = request {
                    lane.pending_handshake_start = Some(TxHandshakeStartControlV1 {
                        request,
                        reservation: None,
                    });
                }
            }
            let Some(pending) = lane.pending_handshake_start.take() else {
                continue;
            };
            self.next = (worker_index + 1) % lane_count;
            let outcome = pending.try_execute(flow, cfg).map_err(|error| {
                publish_worker_reason(
                    Error,
                    Lifecycle,
                    [
                        101,
                        error.diagnostic_code(),
                        u64::try_from(flow_index).unwrap_or(u64::MAX),
                        0,
                    ],
                )
                .discard_observational();
                RuntimeFailure::fatal_static("control-plane Tx handshake start failed")
            })?;
            let Some(outcome) = outcome.install(&mut lane.pending_handshake_start)? else {
                return Ok(false);
            };
            if let Some(prepared) = outcome.into_sequence_publication() {
                sequences.install_control_session(flow_index, prepared)?;
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn service_due_sends(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &super::IcmpSequenceControlOwnersV1,
    ) -> Result<usize, RuntimeFailure> {
        let mut published = 0usize;
        for (flow_index, flow) in flows.iter().enumerate() {
            let worker_index = flow_index.checked_mul(2).ok_or_else(|| {
                RuntimeFailure::fatal_static("Tx control-send worker index overflowed")
            })?;
            let lane = self.lanes.get_mut(worker_index).ok_or_else(|| {
                RuntimeFailure::fatal_static("Tx control-send worker lane is missing")
            })?;
            if lane.send_in_flight {
                continue;
            }
            let sequence = sequences.upstream_worker_capability_ref(flow_index)?;
            let task = flow
                .prepare_due_reply_id_control_send_control_plane(sequence)
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "control-plane Tx control-send preparation violated its lifecycle",
                    )
                })?;
            let Some(task) = task else {
                continue;
            };
            lane.bind_send_task_publication(flow, task).publish();
            flow.invalidate_maintenance_schedule();
            published = published.saturating_add(1);
        }
        Ok(published)
    }

    pub(super) fn complete_send(&mut self, worker_index: usize) -> Result<(), RuntimeFailure> {
        let lane = self.lanes.get_mut(worker_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("completed Tx control send named an unknown worker")
        })?;
        if !std::mem::replace(&mut lane.send_in_flight, false) {
            return Err(RuntimeFailure::fatal_static(
                "Tx control-send completion had no outstanding task",
            ));
        }
        Ok(())
    }

    pub(crate) fn bind_next(&mut self) -> BoundTxPoolControlTakeV1<'_> {
        BoundTxPoolControlTakeV1 { control: self }
    }
}

impl<'control> BoundTxPoolControlTakeV1<'control> {
    pub(crate) fn execute(self) -> Result<Option<OwnedTxPoolControlV1<'control>>, RuntimeFailure> {
        let control = self.control;
        if control.lanes.is_empty() {
            return Ok(None);
        }
        let lane_count = control.lanes.len();
        let start = control.next % lane_count;
        let mut dequeued = None;
        for offset in 0..lane_count {
            let worker_index = (start + offset) % lane_count;
            let lane = &mut control.lanes[worker_index];
            let request = if let Some(request) = lane.pending_request.take() {
                Some(request)
            } else {
                lane.consumer.try_pop().map_err(|_| {
                    RuntimeFailure::fatal_static("Tx-pool control lane was corrupted")
                })?
            };
            if let Some(request) = request {
                dequeued = Some((worker_index, request));
                break;
            }
        }
        if let Some((worker_index, request)) = dequeued {
            control.next = (worker_index + 1) % lane_count;
            let lane = &mut control.lanes[worker_index];
            return Ok(Some(OwnedTxPoolControlV1 {
                lane: ack_publication::TxPoolControlLanePermitV1::bind(lane),
                request,
            }));
        }
        control.next = (start + 1) % lane_count;
        Ok(None)
    }
}

mod service;
