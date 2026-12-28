use super::stable_send::{UpstreamDataPayloadSend, UpstreamDataPayloadSendOutputV1};
use super::{
    OrdinaryPayloadBackendTerminalV1, OrdinaryPayloadSendResultV1, PayloadBackendFailureV1,
    RecoveryPayloadRetentionV1, StableProtocolPhaseV1,
};
use crate::diagnostics::PacketTraceId;
use crate::flow_state::{InitialSendOutcomeV1, RecoveryInitialSendCompletionV1};
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::OutboundDataSendIdentityV1;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::net::icmp_sequence::{OutboundDataProtocol, RekeyRequired};
use crate::net::icmp_sequence::{TxSequenceReservationErrorV1, WorkerIcmpSequenceCapabilityV1};
use crate::net::managed_socket::ManagedSendFailureV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Deferred;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Submitted;
use crate::net::payload::{
    PayloadEvent, prepare_outbound_data_event, reply_id_negotiation_for_c2u,
};
use crate::net::session::HandledSendOutcome;
use crate::net::session::PacketSendFinalityV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::PacketSendAccountingPermitV1;
use crate::worker_support::PacketSendEventIdentityV1;
use crate::worker_support::PipelineStage;
use crate::worker_support::StableForwardPermitV1;
use crate::worker_support::StableSendV1;
use crate::worker_support::WorkerSendLeaseV1;
use crate::worker_support::pipeline_checkpoint as checkpoint;
use crate::worker_support::{
    PacketContext, PayloadSendFailureV1, StableSendPurposeV1, WorkerSendCapabilityV1,
    outbound_upstream_session_id,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use std::time::Instant;

/// Loom backend for the first recovery-bearing data send. The allocator-minted
/// protocol owner is consumed by the same sequence completion core as the
/// production backend before recovery evidence can be created.
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use]
pub(crate) struct ModeledInitialRecoveryBackendV1 {
    sent: bool,
    relabel_failure: bool,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ModeledInitialRecoveryBackendV1 {
    pub(crate) const fn sent() -> Self {
        Self {
            sent: true,
            relabel_failure: false,
        }
    }

    pub(crate) const fn failed() -> Self {
        Self {
            sent: false,
            relabel_failure: false,
        }
    }

    pub(crate) const fn weakened_failed_as_sent() -> Self {
        Self {
            sent: false,
            relabel_failure: true,
        }
    }

    pub(crate) fn execute(
        self,
        protocol: OutboundDataProtocol<'_>,
    ) -> Result<RecoveryInitialSendCompletionV1, RekeyRequired> {
        let identity = protocol
            .seal_without_relay_for_test()
            .execute_modeled_backend(self.sent)?;
        Ok(RecoveryInitialSendCompletionV1 {
            session: identity.session_id(),
            sequence: identity.sequence(),
            outcome: if self.sent || self.relabel_failure {
                InitialSendOutcomeV1::Sent
            } else {
                InitialSendOutcomeV1::Failed
            },
            completed_at: Instant::now(),
        })
    }
}

#[doc = "pkthere-semantic-classification|stable-send-resource-bundle"]
pub(crate) struct StableSendResourcesV1<'a, 'state, 'stats, 'event> {
    context: &'a mut PacketContext<'state, 'stats>,
    event: &'a PayloadEvent<'event>,
    handles: &'a WorkerSocketBundleV1,
    send_capability: &'a mut WorkerSendCapabilityV1,
    upstream_sequence_capability: &'a WorkerIcmpSequenceCapabilityV1,
}

impl<'a, 'state, 'stats, 'event> StableSendResourcesV1<'a, 'state, 'stats, 'event> {
    pub(crate) fn bind(
        context: &'a mut PacketContext<'state, 'stats>,
        event: &'a PayloadEvent<'event>,
        handles: &'a WorkerSocketBundleV1,
        send_capability: &'a mut WorkerSendCapabilityV1,
        upstream_sequence_capability: &'a WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        Self {
            context,
            event,
            handles,
            send_capability,
            upstream_sequence_capability,
        }
    }
}

fn audit_pipeline_checkpoint(enabled: bool, stage: PipelineStage) {
    if enabled {
        checkpoint(true, stage);
    }
}

fn audit_destination_socket_acquired(enabled: bool) {
    audit_pipeline_checkpoint(enabled, PipelineStage::DestinationSocketAcquired);
}

#[must_use = "the bound payload backend operation must be executed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPayloadEventBackendV1<'a, 'state, 'stats, 'event, 'flow> {
    resources: StableSendResourcesV1<'a, 'state, 'stats, 'event>,
    trace: Option<PacketTraceId>,
    purpose: StableSendPurposeV1,
    relay_reply_origin: Option<AdmittedReplySequenceV1>,
    stable_permit: StableForwardPermitV1<'flow>,
}

impl<'a, 'state, 'stats, 'event, 'flow>
    BoundPayloadEventBackendV1<'a, 'state, 'stats, 'event, 'flow>
{
    pub(crate) fn bind(
        resources: StableSendResourcesV1<'a, 'state, 'stats, 'event>,
        trace: Option<PacketTraceId>,
        purpose: StableSendPurposeV1,
        relay_reply_origin: Option<AdmittedReplySequenceV1>,
        stable_permit: StableForwardPermitV1<'flow>,
    ) -> Self {
        Self {
            resources,
            trace,
            purpose,
            relay_reply_origin,
            stable_permit,
        }
    }

    pub(crate) fn execute(
        self,
    ) -> Result<OrdinaryPayloadBackendTerminalV1, PayloadBackendFailureV1> {
        let Self {
            resources,
            trace,
            purpose,
            relay_reply_origin,
            stable_permit,
        } = self;
        let mut stable_permit = Some(stable_permit);
        let StableSendResourcesV1 {
            context,
            event,
            handles,
            send_capability,
            upstream_sequence_capability,
        } = resources;
        let retain_recovery = purpose.retain_recovery();
        let audit_same_thread_pipeline = purpose.audit_same_thread_pipeline();
        const C2U: bool = true;
        if let Some(permit) = stable_permit.as_ref()
            && let Err(error) = permit.validate(context.flow_state, handles)
        {
            if let Some(permit) = stable_permit.take() {
                permit.release();
            }
            return Err(PayloadBackendFailureV1 {
                failure: error.into(),
            });
        }
        let source_id = send_capability.route.icmp_source_id();
        let permit_snapshot = stable_permit
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound payload send lost its exact stable flow authority",
                )
            })
            .snapshot();
        let upstream_reply_id_acked = permit_snapshot.upstream_reply_id_acked;
        let preparation: Result<_, PayloadSendFailureV1> = (|| {
            let reply_id_negotiation = reply_id_negotiation_for_c2u(
                event,
                upstream_reply_id_acked,
                handles.route.upstream.upstream_local_filter.id(),
            )?;
            let upstream_session_id = permit_snapshot.upstream_transmit_session_id;
            let session_id =
                outbound_upstream_session_id(upstream_session_id, event, reply_id_negotiation)?;
            let prepared_send = prepare_outbound_data_event(
                event,
                send_capability.route.icmp_header_id,
                C2U,
                source_id,
                session_id,
                reply_id_negotiation,
                upstream_sequence_capability,
            )?;
            let recovery_already_claimed = prepared_send.activation_recovery_already_claimed()?;
            Ok((prepared_send, recovery_already_claimed))
        })();
        let (prepared_send, recovery_already_claimed) = match preparation {
            Ok(preparation) => preparation,
            Err(failure) => {
                if let Some(permit) = stable_permit.take() {
                    permit.release();
                }
                return Err(PayloadBackendFailureV1 { failure });
            }
        };
        let prepare_recovery_payload = retain_recovery
            && event.is_user_payload()
            && prepared_send.has_session()
            && !recovery_already_claimed;
        // Generated cadence/control traffic owns a stable flow permit for safety,
        // but it is not a received user packet and therefore must not inflate the
        // receive-to-send pipeline evidence. The complete pipeline counters track
        // only user payloads with one originating receive.
        let audit_stable_pipeline =
            audit_same_thread_pipeline && stable_permit.is_some() && event.is_user_payload();
        let WorkerSendLeaseV1 {
            socket: send_lease,
            destination,
            source_ip: send_source_ip,
            relay_transport_publication,
            ..
        } = match send_capability.acquire_prepared_send() {
            Ok(value) => value,
            Err(error) => {
                if let Some(permit) = stable_permit.take() {
                    permit.release();
                }
                return Err(PayloadBackendFailureV1 {
                    failure: error.into(),
                });
            }
        };
        audit_destination_socket_acquired(audit_stable_pipeline);
        if let Some(permit) = stable_permit.as_ref()
            && let Err(error) = permit.validate(context.flow_state, handles)
        {
            send_lease.release();
            if let Some(permit) = stable_permit.take() {
                permit.release();
            }
            return Err(PayloadBackendFailureV1 {
                failure: error.into(),
            });
        }
        let tracked_data_sequence = event.is_user_payload() || event.is_cadence_packet();
        let claim_activation_recovery =
            retain_recovery && event.is_user_payload() && prepared_send.has_session();
        let protocol_reservation =
            prepared_send.bind_protocol(tracked_data_sequence, claim_activation_recovery);
        let prepared_send = UpstreamDataPayloadSend::new(
            destination,
            handles.route.upstream.policy.send_policy,
            send_source_ip,
            audit_stable_pipeline,
        );
        let (send_outcome, activation_recovery_claimed, send_identity) = {
            let flow_authority = stable_permit.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound payload send lost its exact stable flow authority",
                )
            });
            let stable_send = match StableSendV1::new(flow_authority)
                .acquire_socket(send_lease)
                .reserve_protocol(protocol_reservation)
            {
                Ok(value) => value,
                Err(error) => {
                    return Err(PayloadBackendFailureV1 {
                        failure: map_sequence_reservation_error(error),
                    });
                }
            };
            let stable_send = if let Some(origin) = relay_reply_origin {
                let StableProtocolPhaseV1 {
                    protocol,
                    socket,
                    flow,
                } = stable_send;
                let protocol = match protocol.bind_relay_reply_origin(
                    context.flow_state,
                    origin,
                    relay_transport_publication.unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "C2U relay transaction lost its acquired upstream socket publication",
                        )
                    }),
                    context.t_event,
                    std::time::Duration::from_millis(context.cfg.buffered_datagram_freshness_ms),
                ) {
                    Ok(protocol) => protocol,
                    Err(error) => {
                        socket.release();
                        flow.release();
                        return Err(PayloadBackendFailureV1 {
                            failure: PayloadSendFailureV1::RelayReply(error),
                        });
                    }
                };
                StableProtocolPhaseV1 {
                    protocol,
                    socket,
                    flow,
                }
            } else {
                let StableProtocolPhaseV1 {
                    protocol,
                    socket,
                    flow,
                } = stable_send;
                StableProtocolPhaseV1 {
                    protocol: protocol.seal_without_relay(),
                    socket,
                    flow,
                }
            };
            audit_pipeline_checkpoint(audit_stable_pipeline, PipelineStage::SequenceReserved);
            let activation_recovery_claimed = stable_send.protocol().activation_recovery_claimed();
            let send_identity = stable_send.protocol().send_identity();
            (
                stable_send.perform(prepared_send),
                activation_recovery_claimed,
                send_identity,
            )
        };
        CompletedBackendObservationV1 {
            runtime: (
                context,
                PacketSendEventIdentityV1::from_event(event),
                destination,
            ),
            accounting: (trace, purpose, prepare_recovery_payload),
            backend: (send_outcome, activation_recovery_claimed, send_identity),
        }
        .terminalize()
        .map_err(|failure| PayloadBackendFailureV1 { failure })
    }
}

#[must_use = "the exact backend observation must terminalize packet accounting"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct CompletedBackendObservationV1<'a, 'state, 'stats> {
    runtime: (
        &'a mut PacketContext<'state, 'stats>,
        PacketSendEventIdentityV1,
        &'a socket2::SockAddr,
    ),
    accounting: (Option<PacketTraceId>, StableSendPurposeV1, bool),
    backend: (
        UpstreamDataPayloadSendOutputV1,
        bool,
        Option<OutboundDataSendIdentityV1>,
    ),
}

impl CompletedBackendObservationV1<'_, '_, '_> {
    fn terminalize(self) -> Result<OrdinaryPayloadBackendTerminalV1, PayloadSendFailureV1> {
        let Self {
            runtime,
            accounting,
            backend,
        } = self;
        let (context, event, destination) = runtime;
        let (trace, purpose, prepare_recovery_payload) = accounting;
        let (send_outcome, activation_recovery_claimed, send_identity) = backend;
        let UpstreamDataPayloadSendOutputV1 {
            backend,
            deferred: deferred_control_result,
            submission,
        } = send_outcome;
        let attempted_at = backend.attempted_at();
        let completed_at = backend.completed_at();
        let syscall_submitted = !matches!(
    submission.as_ref(),
    Some(
        crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Deferred(_)
    )
);
        let association_stale = syscall_submitted
            .then(|| {
                backend
                    .result()
                    .as_ref()
                    .err()
                    .and_then(ManagedSendFailureV1::association_stale)
            })
            .flatten();
        let deferred_control = deferred_control_result.map_err(PayloadSendFailureV1::Rekey)?;
        let deferred_evidence = match submission {
            Some(Deferred(evidence)) => Some(evidence),
            Some(Submitted(evidence)) => {
                evidence.terminalize();
                None
            }
            None => None,
        };
        let (outcome, finality) = if let Some(deferred_evidence) = deferred_evidence {
            (
                HandledSendOutcome::Deferred,
                PacketSendFinalityV1::from_deferred_backend_evidence(deferred_evidence),
            )
        } else {
            let accounting =
                PacketSendAccountingPermitV1::retained_c2u(event, destination, trace, purpose);
            let handled = accounting
                .complete_backend(backend)
                .bind_context(context)
                .terminalize();
            handled.into_parts()
        };
        let recovery = if prepare_recovery_payload
            && activation_recovery_claimed
            && let Some(identity) = send_identity
        {
            let deadline = context.t_event
                + std::time::Duration::from_secs(context.cfg.icmp_handshake_timeout_secs);
            Some(RecoveryPayloadRetentionV1 {
                deadline,
                completion: RecoveryInitialSendCompletionV1 {
                    session: identity.session_id(),
                    sequence: identity.sequence(),
                    outcome: if matches!(outcome, HandledSendOutcome::Sent { .. }) {
                        InitialSendOutcomeV1::Sent
                    } else {
                        InitialSendOutcomeV1::Failed
                    },
                    completed_at,
                },
            })
        } else {
            None
        };
        if let Some(stale) = association_stale {
            return Err(PayloadSendFailureV1::AssociationStale { stale });
        }
        Ok(OrdinaryPayloadBackendTerminalV1 {
            result: OrdinaryPayloadSendResultV1 {
                outcome,
                attempted_at,
                completed_at,
                recovery,
                deferred_control,
                send_identity,
            },
            finality,
        })
    }
}

fn map_sequence_reservation_error(error: TxSequenceReservationErrorV1) -> PayloadSendFailureV1 {
    match error {
        TxSequenceReservationErrorV1::Rekey(error) => PayloadSendFailureV1::Rekey(error),
        TxSequenceReservationErrorV1::CompletionCapacity(error) => {
            PayloadSendFailureV1::CompletionCapacity(error)
        }
    }
}
