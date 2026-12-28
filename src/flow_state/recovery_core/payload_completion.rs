use super::{CompletedRecoverySendV1, RecoverySendLeaseV1};
use super::{Instant, RecoveryPayloadSendKeyV1};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::control_plane::CompletedWorkerSyncSendV1;
#[cfg(test)]
use crate::flow_state::InitialSendOutcomeV1;
use crate::flow_state::RecoveryInitialSendCompletionV1;
use crate::flow_state::{RecoveryRetrySendCompletionV1, RetrySendOutcomeV1};
#[cfg(test)]
use crate::net::framing_shim::SessionId;
use crate::net::session::HandledSendOutcome;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

impl<Payload> RecoverySendLeaseV1<Payload> {
    pub(crate) fn resolve_actual_sync_backend(
        self,
        completed: &CompletedWorkerSyncSendV1,
    ) -> CompletedRecoverySendV1<Payload> {
        let result = completed.result();
        let outcome = result
            .send_identity()
            .filter(|identity| {
                identity.session_id() == self.token.key.session()
                    && matches!(result.outcome(), HandledSendOutcome::Sent { .. })
            })
            .map_or(RetrySendOutcomeV1::Failed, |identity| {
                RetrySendOutcomeV1::Sent {
                    sequence: identity.sequence(),
                }
            });
        let completion = RecoveryRetrySendCompletionV1 {
            token: self.token.key,
            outcome,
            completed_at: result.completed_at(),
        };
        self.resolve(completion).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("recovery completion changed its lease identity")
        })
    }
}

/// The sole physical recovery-payload owner.
///
/// Normal consuming transitions move this owner intact and an explicit
/// terminal operation releases the payload.  If an armed transition unwinds,
/// `Drop` publishes only fixed fatal evidence and intentionally retains the
/// physical owner, so an arbitrary payload destructor can never become an
/// implicit recovery transition or authorize a successor.
#[derive(Debug)]
#[must_use = "recovery payload custody must move or terminalize explicitly"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct RecoveryPhysicalPayloadV1<Payload> {
    payload: Option<ManuallyDrop<Payload>>,
}

impl<Payload> RecoveryPhysicalPayloadV1<Payload> {
    pub(super) fn bind(payload: Payload) -> Self {
        Self {
            payload: Some(ManuallyDrop::new(payload)),
        }
    }

    pub(super) fn terminalize(mut self) -> Payload {
        ManuallyDrop::into_inner(self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("recovery physical payload was already terminalized")
        }))
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_duplicate_for_test(&self) -> Self
    where
        Payload: Clone,
    {
        let payload = self.payload.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("recovery physical payload was already terminalized")
        });
        Self::bind(Payload::clone(payload))
    }
}

impl<Payload> Drop for RecoveryPhysicalPayloadV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-recovery-core-recoveryphysicalpayload-drop|drop"]
    fn drop(&mut self) {
        if self.payload.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(6));
        }
    }
}

#[derive(Debug)]
#[must_use = "terminal recovery payload must be explicitly finished"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct TerminalRecoveryPayloadV1<Payload> {
    payload: RecoveryPhysicalPayloadV1<Payload>,
}

impl<Payload> TerminalRecoveryPayloadV1<Payload> {
    pub(super) fn from_physical(payload: RecoveryPhysicalPayloadV1<Payload>) -> Self {
        Self { payload }
    }

    pub(in crate::net::flow_state) fn finish(self) -> Payload {
        self.payload.terminalize()
    }
}

impl RecoveryInitialSendCompletionV1 {
    #[cfg(test)]
    pub(crate) const fn identity(&self) -> (SessionId, u16) {
        (self.session, self.sequence)
    }

    #[cfg(test)]
    pub(crate) fn scripted_sent(session: SessionId, sequence: u16) -> Self {
        Self {
            session,
            sequence,
            outcome: InitialSendOutcomeV1::Sent,
            completed_at: Instant::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_failed(session: SessionId, sequence: u16) -> Self {
        Self {
            session,
            sequence,
            outcome: InitialSendOutcomeV1::Failed,
            completed_at: Instant::now(),
        }
    }
}

impl RecoveryRetrySendCompletionV1 {
    pub(super) fn failed(token: RecoveryPayloadSendKeyV1) -> Self {
        Self {
            token,
            outcome: RetrySendOutcomeV1::Failed,
            completed_at: Instant::now(),
        }
    }
}
