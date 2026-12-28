use crate::control_plane::WorkerSyncPayloadClaimV1::{Absent, Present};
use crate::control_plane::{
    BoundRecoveryPayloadSendTaskV1, PendingIcmpDatagramV1, WorkerDeferredUpstreamControlProducerV1,
    WorkerRecoveryPayloadV1, WorkerSyncPayloadPermitV1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::{CompletedRecoverySendV1, RecoveryPayloadSendKeyV1, RecoverySendLeaseV1};
#[cfg(test)]
use crate::flow_state::{
    FlowRuntimeStateV1, RecoveryPayloadSendCompletionV1, RecoveryPayloadSendTaskV1,
    ReplyIdHandshakeInvariantError,
};
use crate::flow_state::{RecoveryRetrySendCompletionV1, RetrySendOutcomeV1};
use crate::net::icmp_sequence::{OutboundDataSendIdentityV1, WorkerIcmpSequenceCapabilityV1};
use crate::net::payload::PacketSendTransactionV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::worker_support::{
    ExpectedUpstreamAckDestinationV1, PacketContext, PacketReceiver, StableForwardPermitV1,
    SyncSendAttemptV1, WorkerSendCapabilityV1, WorkerSyncPayloadFinalityV1,
    prepared_upstream_permit,
};
use crate::worker_support::{
    PayloadSendFailureV1::Io, PreparedPacketBackendSendV1, StableSendPurposeV1::RecoveryRetry,
};
use std::mem::ManuallyDrop;
use std::{io, time::Instant};

/// The retry task, pending lane and exact packet enter the backend together.
/// A terminal operation receives no caller-selected outcome or other task.
#[must_use = "the bound recovery retry must execute or retain its owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundRecoveryRetryV1<'a, 'worker, 'state, 'stats, 'flow> {
    task: ManuallyDrop<Option<BoundRecoveryPayloadSendTaskV1<'worker>>>,
    packet: ManuallyDrop<Option<PacketSendTransactionV1<WorkerSyncPayloadPermitV1>>>,
    stable: ManuallyDrop<Option<StableForwardPermitV1<'flow>>>,
    pending: &'a mut PendingIcmpDatagramV1,
    context: &'a mut PacketContext<'state, 'stats>,
    handles: &'a WorkerSocketBundleV1,
    send: &'a mut WorkerSendCapabilityV1,
    sequence: &'a mut WorkerIcmpSequenceCapabilityV1,
    deferred: &'a mut WorkerDeferredUpstreamControlProducerV1,
    expected: Option<ExpectedUpstreamAckDestinationV1>,
    trace: Option<crate::worker_support::PacketTraceId>,
}

impl BoundRecoveryRetryV1<'_, '_, '_, '_, '_> {
    fn execute(mut self) -> Result<Option<Instant>, crate::worker_support::PayloadSendFailureV1> {
        let task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its task")
        });
        let packet = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its packet")
        });
        let stable_permit = self.stable.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its flow permit")
        });
        let expected = self.expected.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its route")
        });
        let token = task.key();
        let context = PacketContext {
            worker_id: self.context.worker_id,
            t_start: self.context.t_start,
            t_event: self.context.t_event,
            cfg: self.context.cfg,
            stats: &mut *self.context.stats,
            flow_state: self.context.flow_state,
            flow_lane: self.context.flow_lane,
            flow_snapshot: self.context.flow_snapshot,
        };
        let attempt = PreparedPacketBackendSendV1::bind(
            packet,
            context,
            crate::worker_support::PacketBackendSendInputsV1 {
                handles: self.handles,
                send_capability: &mut *self.send,
                upstream_sequence_capability: &mut *self.sequence,
                trace: self.trace,
                purpose: RecoveryRetry,
                stable_permit,
            },
        )
        .execute()
        .into_sync_attempt();
        let result = match attempt {
            SyncSendAttemptV1::Complete(completed) => {
                let result = completed.result();
                let sent_sequence = result
                    .send_identity()
                    .filter(|identity| {
                        identity.session_id() == token.session()
                            && matches!(
                                result.outcome(),
                                crate::net::session::HandledSendOutcome::Sent { .. }
                            )
                    })
                    .map(OutboundDataSendIdentityV1::sequence);
                let publication = task.bind_backend_terminal(
                    RecoveryRetrySendCompletionV1 {
                        token,
                        outcome: sent_sequence.map_or(RetrySendOutcomeV1::Failed, |sequence| {
                            RetrySendOutcomeV1::Sent { sequence }
                        }),
                        completed_at: result.completed_at(),
                    },
                    expected,
                );
                let packet_result = self.pending.complete_recovery_from_actual_send(completed);
                let publication_result = publication.terminalize();
                match (packet_result, publication_result) {
                    (Ok(result), Ok(())) => result,
                    (Ok(result), Err(error)) => {
                        let _retained_backend = ManuallyDrop::new(result);
                        return Err(error.into());
                    }
                    (Err(error), Err(_)) => {
                        self.context.stats.invariant_failure(true);
                        return Err(error.into());
                    }
                    (Err(error), Ok(())) => return Err(error.into()),
                }
            }
            SyncSendAttemptV1::Failed(failure) => {
                let publication = task.bind_backend_terminal(
                    RecoveryRetrySendCompletionV1 {
                        token,
                        outcome: RetrySendOutcomeV1::Failed,
                        completed_at: Instant::now(),
                    },
                    expected,
                );
                let packet_result = failure.finish_pending(self.pending);
                let publication_result = publication.terminalize();
                match (packet_result, publication_result) {
                    (Ok(failure), Ok(())) => return Err(failure),
                    (Ok(failure), Err(_)) => {
                        self.context.stats.invariant_failure(true);
                        return Err(failure);
                    }
                    (Err((_error, failure)), Err(_)) => {
                        self.context.stats.invariant_failure(true);
                        self.context.stats.invariant_failure(true);
                        return Err(failure);
                    }
                    (Err((_error, failure)), Ok(())) => {
                        self.context.stats.invariant_failure(true);
                        return Err(failure);
                    }
                }
            }
        };
        let attempted_at = result.attempted_at();
        let (recovery, deferred) = result.into_dispatch_continuations();
        if recovery.is_some() {
            fatal_invariant_or_shutdown_static(
                "recovery retry recursively retained recovery authority",
            );
        }
        if let Some(deferred) = deferred {
            crate::worker_support::publish_deferred_upstream_control(
                &mut *self.deferred,
                self.handles,
                &*self.send,
                deferred,
            )?;
        }
        Ok(Some(attempted_at))
    }
}

impl Drop for BoundRecoveryRetryV1<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if self.task.is_some() || self.packet.is_some() || self.stable.is_some() {
            #[cfg(not(test))]
            crate::authority::latch_emergency_failure_code(
                crate::authority::control_send_emergency_failure_code(31),
            );
        }
    }
}

pub(crate) struct RecoverySendResourcesV1<'a, 'state, 'stats> {
    pub(crate) context: &'a mut PacketContext<'state, 'stats>,
    pub(crate) handles: &'a WorkerSocketBundleV1,
    pub(crate) send_capability: &'a mut WorkerSendCapabilityV1,
    pub(crate) upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(crate) deferred_upstream_control: &'a mut WorkerDeferredUpstreamControlProducerV1,
    pub(crate) recovery_payload: &'a mut WorkerRecoveryPayloadV1,
    pub(crate) pending_payload: &'a mut PendingIcmpDatagramV1,
    pub(crate) receiver: &'a mut PacketReceiver,
}

pub(crate) fn service_upstream_recovery_payload_task(
    resources: RecoverySendResourcesV1<'_, '_, '_>,
) -> Result<Option<Instant>, crate::worker_support::PayloadSendFailureV1> {
    let RecoverySendResourcesV1 {
        context,
        handles,
        send_capability,
        upstream_sequence_capability,
        deferred_upstream_control,
        recovery_payload,
        pending_payload,
        receiver,
    } = resources;
    let Some(task) = recovery_payload
        .try_bind_task()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
    else {
        return Ok(None);
    };
    // Resolve the route before extracting packet custody. A rejected route still
    // consumes the already-claimed recovery task through its own completion lane.
    let expected_ack_destination = match send_capability.expected_upstream_ack_destination(handles)
    {
        Ok(destination) => destination,
        Err(error) => {
            if task.cancel_before_submission().terminalize().is_err() {
                context.stats.invariant_failure(true);
            }
            return Err(error.into());
        }
    };
    let pending_task = match pending_payload.bind_due_attempt().finalize_before_prepare(
        WorkerSyncPayloadFinalityV1::for_receiver(receiver, context.stats),
        context.cfg,
    ) {
        Ok(pending_task) => pending_task,
        Err(error) => {
            if task.cancel_before_submission().terminalize().is_err() {
                context.stats.invariant_failure(true);
            }
            return Err(error.into());
        }
    };
    let payload = match pending_task.claim_payload_for_send() {
        Present(payload) => payload,
        Absent(absent) => {
            if pending_payload.complete(absent.into_task()).is_err() {
                context.stats.invariant_failure(true);
            }
            if task.cancel_before_submission().terminalize().is_err() {
                context.stats.invariant_failure(true);
            }
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
    };
    let trace = payload.payload().trace();
    let packet = payload.into_send_transaction();
    let stable_permit = prepared_upstream_permit(
        context.flow_state,
        context.flow_lane,
        handles,
        upstream_sequence_capability,
    );
    let stable_permit = match stable_permit {
        Ok(permit) => permit,
        Err(error) => {
            if pending_payload.complete(packet.defer().restore()).is_err() {
                context.stats.invariant_failure(true);
            }
            if task.cancel_before_submission().terminalize().is_err() {
                context.stats.invariant_failure(true);
            }
            return Err(Io(error));
        }
    };
    BoundRecoveryRetryV1 {
        task: ManuallyDrop::new(Some(task)),
        packet: ManuallyDrop::new(Some(packet)),
        stable: ManuallyDrop::new(Some(stable_permit)),
        pending: pending_payload,
        context,
        handles,
        send: send_capability,
        sequence: upstream_sequence_capability,
        deferred: deferred_upstream_control,
        expected: Some(expected_ack_destination),
        trace,
    }
    .execute()
}

/// Concrete test transport for recovery payload sends. The bounded loss
/// script cannot supply a task identity or completion timestamp.
#[cfg(test)]
pub(crate) struct ScriptedRecoveryPayloadSendHarnessV1 {
    drops_remaining: u8,
    next_sequence: u16,
}

#[cfg(test)]
impl ScriptedRecoveryPayloadSendHarnessV1 {
    pub(crate) const fn pass() -> Self {
        Self::drop_first(0)
    }

    pub(crate) const fn drop_first(count: u8) -> Self {
        Self {
            drops_remaining: count,
            next_sequence: 8,
        }
    }

    pub(crate) fn execute(
        &mut self,
        state: &FlowRuntimeStateV1,
        attempt: RecoveryPayloadSendTaskV1,
    ) -> Result<RecoveryPayloadSendCompletionV1, ReplyIdHandshakeInvariantError> {
        let sent = self.drops_remaining == 0;
        self.drops_remaining = self.drops_remaining.saturating_sub(1);
        let outcome = if sent {
            let sequence = self.next_sequence;
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(ReplyIdHandshakeInvariantError)?;
            RetrySendOutcomeV1::Sent { sequence }
        } else {
            RetrySendOutcomeV1::Failed
        };
        let token = attempt.key();
        let completion = attempt.complete_backend(RecoveryRetrySendCompletionV1 {
            token,
            outcome,
            completed_at: Instant::now(),
        });
        completion.bind_control_plane(state).execute()
    }
}

/// Closed modeled backend for the production retry lease. No caller supplies
/// successful terminal evidence or the identity attached to that evidence.
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) struct ModeledRecoverySocketBackendV1 {
    drops_remaining: u8,
    next_sequence: u16,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ModeledRecoverySocketBackendV1 {
    pub(crate) const fn pass_from(sequence: u16) -> Self {
        Self {
            drops_remaining: 0,
            next_sequence: sequence,
        }
    }

    pub(crate) const fn drop_first(count: u8) -> Self {
        Self {
            drops_remaining: count,
            next_sequence: 0,
        }
    }

    pub(crate) fn execute<Payload>(
        &mut self,
        lease: RecoverySendLeaseV1<Payload>,
    ) -> Result<CompletedRecoverySendV1<Payload>, ReplyIdHandshakeInvariantError> {
        let token = lease.key();
        let outcome = if self.drops_remaining == 0 {
            let sequence = self.next_sequence;
            self.next_sequence = self.next_sequence.wrapping_add(1);
            RetrySendOutcomeV1::Sent { sequence }
        } else {
            RetrySendOutcomeV1::Failed
        };
        self.drops_remaining = self.drops_remaining.saturating_sub(1);
        lease.resolve(RecoveryRetrySendCompletionV1 {
            token,
            outcome,
            completed_at: Instant::now(),
        })
    }

    /// Exact weakened control: replace the operation's bound task identity.
    pub(crate) fn weakened_terminal_for_foreign_token(
        foreign: RecoveryPayloadSendKeyV1,
        sequence: Option<u16>,
    ) -> RecoveryRetrySendCompletionV1 {
        RecoveryRetrySendCompletionV1 {
            token: foreign,
            outcome: sequence.map_or(RetrySendOutcomeV1::Failed, |sequence| {
                RetrySendOutcomeV1::Sent { sequence }
            }),
            completed_at: Instant::now(),
        }
    }
}
use crate::runtime_support::fatal_invariant_or_shutdown_static;
