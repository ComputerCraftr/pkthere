use crate::control_plane::WorkerSyncPayloadClaimV1::{Absent, Present};
use crate::control_plane::{
    BoundRecoveryRetryV1, PendingIcmpDatagramV1, RecoveryBackendResourcesV1,
    WorkerDeferredUpstreamControlProducerV1, WorkerRecoveryPayloadV1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::{CompletedRecoverySendV1, RecoveryPayloadSendKeyV1, RecoverySendLeaseV1};
#[cfg(test)]
use crate::flow_state::{
    FlowRuntimeStateV1, RecoveryPayloadSendCompletionV1, RecoveryPayloadSendTaskV1,
    ReplyIdHandshakeInvariantError,
};
#[cfg(test)]
use crate::flow_state::{RecoveryRetrySendCompletionV1, RetrySendOutcomeV1};
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::worker_support::PayloadSendFailureV1::Io;
use crate::worker_support::{
    PacketContext, PacketReceiver, WorkerSendCapabilityV1, WorkerSyncPayloadFinalityV1,
    prepared_upstream_permit,
};
use std::{io, time::Instant};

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
    BoundRecoveryRetryV1::bind(
        task,
        packet,
        stable_permit,
        pending_payload,
        RecoveryBackendResourcesV1 {
            context,
            handles,
            send: send_capability,
            sequence: upstream_sequence_capability,
            deferred: deferred_upstream_control,
        },
        expected_ack_destination,
        trace,
    )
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
