use super::{
    RecoveryPayloadSendKeyV1, RecoveryPayloadSendTokenV1, ReplyIdHandshakeInvariantError,
    RetrySendOutcomeV1,
};
#[cfg(not(test))]
use crate::atomic_core::MonotonicClockV1 as _;
#[cfg(not(test))]
use crate::atomic_core::SystemMonotonicClockV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::ReplyIdHandshake;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::SessionActivationSequenceEvidenceV1;
use crate::flow_state::handshake::retry_backoff;
use crate::flow_state::runtime::RecoveryPacketClaimV1;
use crate::flow_state::session_lifecycles::InvalidatedControlLeasesV1;
use crate::flow_state::session_state::RecoveryPayloadV1;
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::SessionKey;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::RecoveryShutdownEvidenceV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::time::Instant;

#[path = "recovery_core/payload_completion.rs"]
mod payload_completion;
#[cfg(test)]
#[path = "recovery_core/test_support.rs"]
pub(super) mod test_support;
pub(crate) use super::RecoveryInitialSendCompletionV1;
pub(crate) use super::RecoveryRetrySendCompletionV1;
use payload_completion::{RecoveryPhysicalPayloadV1, TerminalRecoveryPayloadV1};

#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct AwaitingRecoveryRecognitionV1<Payload> {
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    payload: RecoveryPhysicalPayloadV1<Payload>,
    expiry: RecoveryDeadlineV1,
}

#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ScheduledRecoveryRetryV1<Payload> {
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    payload: RecoveryPhysicalPayloadV1<Payload>,
    attempt: u32,
    when: Instant,
    recognized: bool,
    expiry: RecoveryDeadlineV1,
}

#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct LeasedRecoverySendV1 {
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    attempt: u32,
    recognized: bool,
    pending_reset: Option<ResetRequired>,
    shutdown_requested: bool,
    expiry: RecoveryDeadlineV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoveryShutdownTransitionV1<Payload> {
    Finished(TerminalRecoveryPayloadV1<Payload>),
    AwaitingSendCompletion(RecoveryPayloadCustodyV1<Payload>),
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoveryExpiryTransitionV1<Payload> {
    Retained(RecoveryPayloadCustodyV1<Payload>),
    Terminal(RecoveryShutdownTransitionV1<Payload>),
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct RecoveryDueClockEvidenceV1 {
    observed_at: Instant,
}

#[must_use = "bound recovery custody slot must restore or install its exact owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundRecoveryCustodySlotV1<'slot, Payload> {
    slot: &'slot mut Option<RecoveryPayloadCustodyV1<Payload>>,
    owner: Option<ManuallyDrop<RecoveryPayloadCustodyV1<Payload>>>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoverySendCompletionTransitionV1<Payload> {
    Retained {
        core: RecoveryPayloadCustodyV1<Payload>,
        pending_reset: Option<ResetRequired>,
    },
    Finished {
        payload: TerminalRecoveryPayloadV1<Payload>,
        pending_reset: Option<ResetRequired>,
        shutdown_requested: bool,
    },
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoveryRecognitionTransitionV1<Payload> {
    Retained(RecoveryPayloadCustodyV1<Payload>),
    Finished(TerminalRecoveryPayloadV1<Payload>),
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoveryResetTransitionV1<Payload> {
    Deferred(RecoveryPayloadCustodyV1<Payload>),
    Rejected(RecoveryPayloadCustodyV1<Payload>),
}

/// A non-cloneable payload lease issued and consumed by [`RecoveryPayloadV1`].
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoverySendLeaseV1<Payload> {
    token: RecoveryPayloadSendTokenV1,
    payload: RecoveryPhysicalPayloadV1<Payload>,
}

/// Sealed return owner created only by consuming the exact worker lease and
/// its syscall completion.  The control plane never accepts those two
/// authorities as independently pairable arguments.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct CompletedRecoverySendV1<Payload> {
    token: RecoveryPayloadSendTokenV1,
    payload: RecoveryPhysicalPayloadV1<Payload>,
    completion: RecoveryRetrySendCompletionV1,
}

impl<Payload> CompletedRecoverySendV1<Payload> {
    pub(crate) fn sent_sequence(&self) -> Option<u16> {
        match self.completion.outcome {
            RetrySendOutcomeV1::Sent { sequence } => Some(sequence),
            RetrySendOutcomeV1::Failed => None,
        }
    }

    pub(crate) const fn completed_at(&self) -> Instant {
        self.completion.completed_at
    }
}

impl<Payload> RecoverySendLeaseV1<Payload> {
    #[cfg(test)]
    pub(crate) const fn key(&self) -> RecoveryPayloadSendKeyV1 {
        self.token.key
    }

    pub(crate) fn cancel_before_submission(self) -> CompletedRecoverySendV1<Payload> {
        self.complete_failed_attempt()
    }

    pub(in crate::net::flow_state) fn complete_failed_attempt(
        self,
    ) -> CompletedRecoverySendV1<Payload> {
        let key = self.token.key;
        CompletedRecoverySendV1 {
            token: self.token,
            payload: self.payload,
            completion: RecoveryRetrySendCompletionV1::failed(key),
        }
    }

    #[cfg(test)]
    pub(crate) fn resolve(
        self,
        completion: RecoveryRetrySendCompletionV1,
    ) -> Result<CompletedRecoverySendV1<Payload>, ReplyIdHandshakeInvariantError> {
        if completion.token != self.token.key {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(CompletedRecoverySendV1 {
            token: self.token,
            payload: self.payload,
            completion,
        })
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_resolve_without_identity_check_for_test(
        self,
        completion: RecoveryRetrySendCompletionV1,
    ) -> CompletedRecoverySendV1<Payload> {
        CompletedRecoverySendV1 {
            token: self.token,
            payload: self.payload,
            completion,
        }
    }
}

/// Closed storage sum for the distinct recovery typestate owners. Lifecycle
/// authority lives in the contained owner; this enum only lets runtime storage
/// retain whichever consuming owner currently exists.
#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum RecoveryPayloadCustodyV1<Payload> {
    AwaitingRecognition(AwaitingRecoveryRecognitionV1<Payload>),
    RetryScheduled(ScheduledRecoveryRetryV1<Payload>),
    SendLeased(LeasedRecoverySendV1),
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "available recovery payload must restart or enter terminal rollover"]
pub(super) struct AvailableRecoveryPayloadV1<Payload> {
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    payload: RecoveryPhysicalPayloadV1<Payload>,
    expiry: RecoveryDeadlineV1,
}

struct RecoveryDeadlineV1 {
    #[cfg(not(test))]
    clock: SystemMonotonicClockV1,
    absolute_deadline: Instant,
}

impl std::fmt::Debug for RecoveryDeadlineV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryDeadlineV1")
            .field("absolute_deadline", &self.absolute_deadline)
            .finish_non_exhaustive()
    }
}

impl RecoveryDeadlineV1 {
    const fn new(absolute_deadline: Instant) -> Self {
        Self {
            #[cfg(not(test))]
            clock: SystemMonotonicClockV1,
            absolute_deadline,
        }
    }

    #[cfg(not(test))]
    fn sample(&self) -> Instant {
        self.clock.sample()
    }

    #[cfg(test)]
    const fn modeled_sample(observed_at: Instant) -> Instant {
        observed_at
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use]
pub(super) struct RecoveryExpiryEvidenceV1 {
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    absolute_deadline: Instant,
    observed_at: Instant,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl RecoveryExpiryEvidenceV1 {
    pub(super) const fn weakened_from_caller_time_for_test(
        flow_owner: super::FlowOwnershipIdV1,
        session: SessionId,
        absolute_deadline: Instant,
        observed_at: Instant,
    ) -> Self {
        Self {
            flow_owner,
            session,
            absolute_deadline,
            observed_at,
        }
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use]
pub(super) struct RecoveryRestartPermitV1<'destination, Payload> {
    owner: AvailableRecoveryPayloadV1<Payload>,
    ready: super::ReadySession,
    scheduled_at: Instant,
    destination: RecoveryRestartDestinationV1<'destination, Payload>,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a recovery restart must install both its custody core and exact ready session"]
pub(super) enum RecoveryRestartDestinationV1<'destination, Payload> {
    Production {
        sessions: &'destination mut super::SessionPoolTxLifecycleV1,
        sequence: u16,
        _payload: std::marker::PhantomData<fn() -> Payload>,
    },
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Modeled {
        slot: &'destination mut Option<RecoveryPayloadCustodyV1<Payload>>,
    },
}

#[cfg(not(test))]
pub(super) fn bind_recovery_restart_destination<Payload>(
    sessions: &mut super::SessionPoolTxLifecycleV1,
    sequence: u16,
) -> RecoveryRestartDestinationV1<'_, Payload> {
    RecoveryRestartDestinationV1::Production {
        sessions,
        sequence,
        _payload: std::marker::PhantomData,
    }
}

impl<Payload> RecoveryRestartPermitV1<'_, Payload>
where
    Payload: Into<RecoveryPacketClaimV1>,
{
    pub(super) fn commit(self) -> SessionId {
        let session = self.ready.session_key.session_id();
        let core = RecoveryPayloadCustodyV1::RetryScheduled(ScheduledRecoveryRetryV1 {
            flow_owner: self.owner.flow_owner,
            session,
            payload: RecoveryPhysicalPayloadV1::bind(self.owner.payload.terminalize().into()),
            attempt: 1,
            when: self.scheduled_at,
            recognized: false,
            expiry: self.owner.expiry,
        });
        let (sessions, sequence) = match self.destination {
            RecoveryRestartDestinationV1::Production {
                sessions, sequence, ..
            } => (sessions, sequence),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            RecoveryRestartDestinationV1::Modeled { .. } => fatal_invariant_or_shutdown_static(
                "production recovery restart carried a modeled destination",
            ),
        };
        sessions.recovery.upstream_recovery_payload = Some(RecoveryPayloadV1 {
            session,
            sequence,
            send: Some(core),
        });
        sessions.activate_committed_session(self.ready.session_key);
        sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Acked {
            instance: self.ready.session_key.session_id().get(),
        };
        sessions.metrics.normal_handoffs = sessions.metrics.normal_handoffs.saturating_add(1);
        sessions.metrics.sequence_spaces_consumed =
            sessions.metrics.sequence_spaces_consumed.saturating_add(1);
        session
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Payload> RecoveryRestartPermitV1<'_, Payload> {
    pub(super) fn commit_modeled(self) -> SessionId {
        let session = self.ready.session_key.session_id();
        let RecoveryRestartDestinationV1::Modeled { slot } = self.destination else {
            fatal_invariant_or_shutdown_static(
                "modeled recovery restart carried a production destination",
            )
        };
        *slot = Some(RecoveryPayloadCustodyV1::RetryScheduled(
            ScheduledRecoveryRetryV1 {
                flow_owner: self.owner.flow_owner,
                session,
                payload: self.owner.payload,
                attempt: 1,
                when: self.scheduled_at,
                recognized: false,
                expiry: self.owner.expiry,
            },
        ));
        session
    }

    pub(super) fn weakened_replace_ready_for_test(mut self, ready: super::ReadySession) -> Self {
        self.ready = ready;
        self
    }

    pub(super) fn weakened_rebind_modeled_slot_for_test<'foreign>(
        self,
        foreign: &'foreign mut Option<RecoveryPayloadCustodyV1<Payload>>,
    ) -> RecoveryRestartPermitV1<'foreign, Payload> {
        RecoveryRestartPermitV1 {
            owner: self.owner,
            ready: self.ready,
            scheduled_at: self.scheduled_at,
            destination: RecoveryRestartDestinationV1::Modeled { slot: foreign },
        }
    }
}

impl<Payload> AvailableRecoveryPayloadV1<Payload> {
    pub(super) fn defer_while_primary_payload_is_live(
        self,
        scheduled_at: Instant,
    ) -> RecoveryPayloadCustodyV1<Payload> {
        RecoveryPayloadCustodyV1::RetryScheduled(ScheduledRecoveryRetryV1 {
            flow_owner: self.flow_owner,
            session: self.session,
            payload: self.payload,
            attempt: 1,
            when: scheduled_at,
            recognized: false,
            expiry: self.expiry,
        })
    }

    #[cfg(not(test))]
    pub(super) fn bind_restart_system<'destination>(
        self,
        ready: super::ReadySession,
        destination: RecoveryRestartDestinationV1<'destination, Payload>,
    ) -> RecoveryRestartPermitV1<'destination, Payload> {
        RecoveryRestartPermitV1 {
            owner: self,
            ready,
            scheduled_at: SystemMonotonicClockV1.sample(),
            destination,
        }
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound recovery replacement must validate its exact active session"]
pub(super) struct RecoveryReplacementCandidateV1<Payload> {
    owner: AvailableRecoveryPayloadV1<Payload>,
    reset: ResetRequired,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a validated recovery replacement must consume its exact payload"]
pub(super) struct ValidatedRecoveryReplacementV1<Payload> {
    owner: AvailableRecoveryPayloadV1<Payload>,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "bound reset finality must consume its exact recovery owner"]
pub(super) struct BoundRecoveryResetFinalityV1<Payload> {
    owner: ManuallyDrop<Option<RecoveryPayloadCustodyV1<Payload>>>,
    proof: ManuallyDrop<Option<InvalidatedControlLeasesV1>>,
    terminal: bool,
}

impl<Payload> BoundRecoveryResetFinalityV1<Payload> {
    pub(super) fn finish(mut self) -> RecoveryShutdownTransitionV1<Payload> {
        let proof = self.proof.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound recovery reset lost its exact invalidation proof",
            )
        });
        proof.lease_epoch();
        self.terminal = true;
        take_recovery_owner(&mut self.owner).finish_for_terminal_cause()
    }
}

impl<Payload> Drop for BoundRecoveryResetFinalityV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-recovery-core-boundrecoveryresetfinality-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(7));
        }
    }
}

fn take_recovery_owner<Payload>(
    owner: &mut ManuallyDrop<Option<RecoveryPayloadCustodyV1<Payload>>>,
) -> RecoveryPayloadCustodyV1<Payload> {
    owner.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("bound recovery reset lost its exact payload owner")
    })
}

impl<Payload> RecoveryReplacementCandidateV1<Payload> {
    pub(super) fn validate(
        self,
        key: SessionKey,
    ) -> Result<ValidatedRecoveryReplacementV1<Payload>, ReplyIdHandshakeInvariantError> {
        if self.reset.rejected_session() != key.session_id()
            || self.owner.session != key.session_id()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(ValidatedRecoveryReplacementV1 { owner: self.owner })
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "recovery availability attempt must preserve its exact owner"]
pub(super) enum AvailableRecoveryPayloadAttemptV1<Payload> {
    Claimed(AvailableRecoveryPayloadV1<Payload>),
    Unavailable(RecoveryPayloadCustodyV1<Payload>),
}

impl<Payload> AvailableRecoveryPayloadV1<Payload> {
    pub(super) fn bind_replacement(
        self,
        reset: ResetRequired,
    ) -> RecoveryReplacementCandidateV1<Payload> {
        RecoveryReplacementCandidateV1 { owner: self, reset }
    }
}

impl<Payload> ValidatedRecoveryReplacementV1<Payload> {
    pub(super) fn into_proxy(self) -> ControlPacketProxyV1
    where
        Payload: Into<RecoveryPacketClaimV1>,
    {
        let claim: RecoveryPacketClaimV1 = self.owner.payload.terminalize().into();
        claim.into_proxy()
    }
}

impl<Payload> RecoveryPayloadCustodyV1<Payload> {
    pub(super) fn new_after_initial_send(
        flow_owner: super::FlowOwnershipIdV1,
        payload: Payload,
        absolute_deadline: Instant,
        completion: RecoveryInitialSendCompletionV1,
    ) -> (SessionId, u16, Self) {
        let super::RecoveryInitialSendCompletionV1 {
            session,
            sequence,
            outcome,
            completed_at,
        } = completion;
        let core = if matches!(outcome, super::InitialSendOutcomeV1::Sent) {
            Self::AwaitingRecognition(AwaitingRecoveryRecognitionV1 {
                flow_owner,
                session,
                payload: RecoveryPhysicalPayloadV1::bind(payload),
                expiry: RecoveryDeadlineV1::new(absolute_deadline),
            })
        } else {
            Self::RetryScheduled(ScheduledRecoveryRetryV1 {
                flow_owner,
                session,
                payload: RecoveryPhysicalPayloadV1::bind(payload),
                attempt: 1,
                when: completed_at + retry_backoff(),
                recognized: false,
                expiry: RecoveryDeadlineV1::new(absolute_deadline),
            })
        };
        (session, sequence, core)
    }

    pub(super) fn retry_deadline(&self) -> Option<Instant> {
        match self {
            Self::RetryScheduled(owner) => Some(owner.when),
            Self::AwaitingRecognition(_) | Self::SendLeased(_) => None,
        }
    }

    pub(super) fn complete_send(
        self,
        completed: CompletedRecoverySendV1<Payload>,
    ) -> Result<RecoverySendCompletionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        let Self::SendLeased(owner) = self else {
            return Err(ReplyIdHandshakeInvariantError);
        };
        if owner.flow_owner != completed.token.key.flow_owner
            || owner.session != completed.token.key.session
            || owner.attempt != completed.token.key.attempt
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let sent = matches!(
            completed.completion.outcome,
            RetrySendOutcomeV1::Sent { .. }
        );
        let remove = owner.shutdown_requested || (owner.recognized && sent);
        let pending_reset = (!owner.shutdown_requested)
            .then_some(owner.pending_reset)
            .flatten();
        let transition = if remove {
            RecoverySendCompletionTransitionV1::Finished {
                payload: TerminalRecoveryPayloadV1::from_physical(completed.payload),
                pending_reset,
                shutdown_requested: owner.shutdown_requested,
            }
        } else if owner.pending_reset.is_some() || sent {
            RecoverySendCompletionTransitionV1::Retained {
                core: Self::AwaitingRecognition(AwaitingRecoveryRecognitionV1 {
                    flow_owner: owner.flow_owner,
                    session: owner.session,
                    payload: completed.payload,
                    expiry: owner.expiry,
                }),
                pending_reset,
            }
        } else {
            let next_attempt = owner
                .attempt
                .checked_add(1)
                .ok_or(ReplyIdHandshakeInvariantError)?;
            RecoverySendCompletionTransitionV1::Retained {
                core: Self::RetryScheduled(ScheduledRecoveryRetryV1 {
                    flow_owner: owner.flow_owner,
                    session: owner.session,
                    payload: completed.payload,
                    attempt: next_attempt,
                    when: completed.completion.completed_at + retry_backoff(),
                    recognized: owner.recognized,
                    expiry: owner.expiry,
                }),
                pending_reset,
            }
        };
        Ok(transition)
    }

    /// Exact weakened control: removes only the flow-owner nonce comparison
    /// before exercising the production completion transition.
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_complete_foreign_custody_for_test(
        self,
        mut completed: CompletedRecoverySendV1<Payload>,
    ) -> Result<RecoverySendCompletionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        let Self::SendLeased(owner) = &self else {
            return Err(ReplyIdHandshakeInvariantError);
        };
        completed.token.key.flow_owner = owner.flow_owner;
        self.complete_send(completed)
    }

    /// Exact weakened control: removes only the session-identity comparison
    /// while preserving the production flow nonce and numeric attempt.
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_complete_foreign_session_for_test(
        self,
        mut completed: CompletedRecoverySendV1<Payload>,
    ) -> Result<RecoverySendCompletionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        let Self::SendLeased(owner) = &self else {
            return Err(ReplyIdHandshakeInvariantError);
        };
        completed.token.key.session = owner.session;
        self.complete_send(completed)
    }

    fn observe_recognized_session(
        self,
        session: SessionId,
    ) -> Result<RecoveryRecognitionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        match self {
            Self::AwaitingRecognition(owner) if session == owner.session => {
                Ok(RecoveryRecognitionTransitionV1::Finished(
                    TerminalRecoveryPayloadV1::from_physical(owner.payload),
                ))
            }
            Self::RetryScheduled(mut owner) if session == owner.session => {
                owner.recognized = true;
                Ok(RecoveryRecognitionTransitionV1::Retained(
                    Self::RetryScheduled(owner),
                ))
            }
            Self::SendLeased(mut owner) if session == owner.session => {
                owner.recognized = true;
                Ok(RecoveryRecognitionTransitionV1::Retained(Self::SendLeased(
                    owner,
                )))
            }
            _ => Err(ReplyIdHandshakeInvariantError),
        }
    }

    pub(super) fn observe_actual_activation(
        self,
        activated: SessionActivated,
    ) -> Result<RecoveryRecognitionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        self.observe_recognized_session(activated.session_key().session_id())
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn observe_sequence_activation_for_test(
        self,
        evidence: SessionActivationSequenceEvidenceV1,
    ) -> Result<RecoveryRecognitionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        let activated = evidence.into_verified_activation_for_test()?;
        self.observe_actual_activation(activated)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_observe_session_without_sequence_evidence_for_test(
        self,
        session: SessionId,
    ) -> Result<RecoveryRecognitionTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        self.observe_recognized_session(session)
    }

    /// Closes control-plane-owned recovery payload custody for shutdown.
    /// In-flight worker ownership is not reconstructed: the exact send lease
    /// must first return through normal completion.
    pub(super) fn finish_for_shutdown(
        self,
        evidence: RecoveryShutdownEvidenceV1,
    ) -> RecoveryShutdownTransitionV1<Payload> {
        evidence.consume();
        match self {
            Self::SendLeased(mut owner) => {
                owner.shutdown_requested = true;
                RecoveryShutdownTransitionV1::AwaitingSendCompletion(Self::SendLeased(owner))
            }
            Self::AwaitingRecognition(owner) => RecoveryShutdownTransitionV1::Finished(
                TerminalRecoveryPayloadV1::from_physical(owner.payload),
            ),
            Self::RetryScheduled(owner) => RecoveryShutdownTransitionV1::Finished(
                TerminalRecoveryPayloadV1::from_physical(owner.payload),
            ),
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn finish_for_expiry(
        self,
        evidence: RecoveryExpiryEvidenceV1,
    ) -> Result<RecoveryShutdownTransitionV1<Payload>, ReplyIdHandshakeInvariantError> {
        if (evidence.flow_owner, evidence.session) != self.expiry_owner()
            || evidence.absolute_deadline != self.absolute_deadline()
            || evidence.observed_at < evidence.absolute_deadline
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(self.finish_for_terminal_cause())
    }

    fn sample_expiry_at(self, observed_at: Instant) -> RecoveryExpiryTransitionV1<Payload> {
        if observed_at < self.absolute_deadline() {
            RecoveryExpiryTransitionV1::Retained(self)
        } else {
            RecoveryExpiryTransitionV1::Terminal(self.finish_for_terminal_cause())
        }
    }

    #[cfg(not(test))]
    pub(super) fn sample_expiry_system(self) -> RecoveryExpiryTransitionV1<Payload> {
        let observed_at = self.deadline().sample();
        self.sample_expiry_at(observed_at)
    }

    #[cfg(test)]
    pub(super) fn sample_expiry_at_for_test(
        self,
        observed_at: Instant,
    ) -> RecoveryExpiryTransitionV1<Payload> {
        self.sample_expiry_at(RecoveryDeadlineV1::modeled_sample(observed_at))
    }

    pub(super) const fn absolute_deadline(&self) -> Instant {
        self.deadline().absolute_deadline
    }

    const fn deadline(&self) -> &RecoveryDeadlineV1 {
        match self {
            Self::AwaitingRecognition(owner) => &owner.expiry,
            Self::RetryScheduled(owner) => &owner.expiry,
            Self::SendLeased(owner) => &owner.expiry,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    const fn expiry_owner(&self) -> (super::FlowOwnershipIdV1, SessionId) {
        match self {
            Self::AwaitingRecognition(owner) => (owner.flow_owner, owner.session),
            Self::RetryScheduled(owner) => (owner.flow_owner, owner.session),
            Self::SendLeased(owner) => (owner.flow_owner, owner.session),
        }
    }

    pub(super) fn bind_reset_finality(
        self,
        proof: InvalidatedControlLeasesV1,
    ) -> BoundRecoveryResetFinalityV1<Payload> {
        BoundRecoveryResetFinalityV1 {
            owner: ManuallyDrop::new(Some(self)),
            proof: ManuallyDrop::new(Some(proof)),
            terminal: false,
        }
    }

    fn finish_for_terminal_cause(self) -> RecoveryShutdownTransitionV1<Payload> {
        match self {
            Self::SendLeased(mut owner) => {
                owner.shutdown_requested = true;
                RecoveryShutdownTransitionV1::AwaitingSendCompletion(Self::SendLeased(owner))
            }
            Self::AwaitingRecognition(owner) => RecoveryShutdownTransitionV1::Finished(
                TerminalRecoveryPayloadV1::from_physical(owner.payload),
            ),
            Self::RetryScheduled(owner) => RecoveryShutdownTransitionV1::Finished(
                TerminalRecoveryPayloadV1::from_physical(owner.payload),
            ),
        }
    }

    pub(super) fn defer_reset(self, reset: ResetRequired) -> RecoveryResetTransitionV1<Payload> {
        match self {
            Self::SendLeased(mut owner) if owner.pending_reset.is_none() => {
                owner.pending_reset = Some(reset);
                RecoveryResetTransitionV1::Deferred(Self::SendLeased(owner))
            }
            rejected => RecoveryResetTransitionV1::Rejected(rejected),
        }
    }

    pub(super) fn claim_available_payload(self) -> AvailableRecoveryPayloadAttemptV1<Payload> {
        match self {
            Self::AwaitingRecognition(owner) => {
                AvailableRecoveryPayloadAttemptV1::Claimed(AvailableRecoveryPayloadV1 {
                    flow_owner: owner.flow_owner,
                    session: owner.session,
                    payload: owner.payload,
                    expiry: owner.expiry,
                })
            }
            Self::RetryScheduled(owner) => {
                AvailableRecoveryPayloadAttemptV1::Claimed(AvailableRecoveryPayloadV1 {
                    flow_owner: owner.flow_owner,
                    session: owner.session,
                    payload: owner.payload,
                    expiry: owner.expiry,
                })
            }
            unavailable @ Self::SendLeased(_) => {
                AvailableRecoveryPayloadAttemptV1::Unavailable(unavailable)
            }
        }
    }

    /// Exact weakened control: production never implements `Clone` for this
    /// owner. The Loom negative uses this one removed fact to show why the
    /// consuming owner must not be duplicable.
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_duplicate_owner_for_test(&self) -> Self
    where
        Payload: Clone,
    {
        match self {
            Self::AwaitingRecognition(owner) => {
                Self::AwaitingRecognition(AwaitingRecoveryRecognitionV1 {
                    flow_owner: owner.flow_owner,
                    session: owner.session,
                    payload: owner.payload.weakened_duplicate_for_test(),
                    expiry: RecoveryDeadlineV1::new(owner.expiry.absolute_deadline),
                })
            }
            Self::RetryScheduled(owner) => Self::RetryScheduled(ScheduledRecoveryRetryV1 {
                flow_owner: owner.flow_owner,
                session: owner.session,
                payload: owner.payload.weakened_duplicate_for_test(),
                attempt: owner.attempt,
                when: owner.when,
                recognized: owner.recognized,
                expiry: RecoveryDeadlineV1::new(owner.expiry.absolute_deadline),
            }),
            Self::SendLeased(owner) => Self::SendLeased(LeasedRecoverySendV1 {
                flow_owner: owner.flow_owner,
                session: owner.session,
                attempt: owner.attempt,
                recognized: owner.recognized,
                pending_reset: owner.pending_reset,
                shutdown_requested: owner.shutdown_requested,
                expiry: RecoveryDeadlineV1::new(owner.expiry.absolute_deadline),
            }),
        }
    }
}

impl<'slot, Payload> BoundRecoveryCustodySlotV1<'slot, Payload> {
    pub(super) fn bind(
        slot: &'slot mut Option<RecoveryPayloadCustodyV1<Payload>>,
    ) -> Result<Self, ReplyIdHandshakeInvariantError> {
        let owner = slot.take().ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(Self {
            slot,
            owner: Some(ManuallyDrop::new(owner)),
        })
    }

    fn sample_due(
        mut self,
        evidence: RecoveryDueClockEvidenceV1,
    ) -> Result<Option<RecoverySendLeaseV1<Payload>>, ReplyIdHandshakeInvariantError> {
        let owner =
            ManuallyDrop::into_inner(self.owner.take().ok_or(ReplyIdHandshakeInvariantError)?);
        let RecoveryPayloadCustodyV1::RetryScheduled(owner) = owner else {
            *self.slot = Some(owner);
            return Ok(None);
        };
        if evidence.observed_at < owner.when {
            *self.slot = Some(RecoveryPayloadCustodyV1::RetryScheduled(owner));
            return Ok(None);
        }
        let token = RecoveryPayloadSendTokenV1 {
            key: RecoveryPayloadSendKeyV1 {
                flow_owner: owner.flow_owner,
                session: owner.session,
                attempt: owner.attempt,
            },
        };
        *self.slot = Some(RecoveryPayloadCustodyV1::SendLeased(LeasedRecoverySendV1 {
            flow_owner: owner.flow_owner,
            session: owner.session,
            attempt: owner.attempt,
            recognized: owner.recognized,
            pending_reset: None,
            shutdown_requested: false,
            expiry: owner.expiry,
        }));
        Ok(Some(RecoverySendLeaseV1 {
            token,
            payload: owner.payload,
        }))
    }

    #[cfg(not(test))]
    pub(super) fn sample_due_system(
        self,
    ) -> Result<Option<RecoverySendLeaseV1<Payload>>, ReplyIdHandshakeInvariantError> {
        self.sample_due(RecoveryDueClockEvidenceV1 {
            observed_at: SystemMonotonicClockV1.sample(),
        })
    }

    #[cfg(test)]
    pub(super) fn sample_due_at_for_test(
        self,
        modeled_scheduler_sample: Instant,
    ) -> Result<Option<RecoverySendLeaseV1<Payload>>, ReplyIdHandshakeInvariantError> {
        self.sample_due(RecoveryDueClockEvidenceV1 {
            observed_at: modeled_scheduler_sample,
        })
    }
}

impl<Payload> Drop for BoundRecoveryCustodySlotV1<'_, Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-recovery-core-boundrecoverycustodyslot-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(7));
        }
    }
}

#[cfg(all(test, not(loom)))]
#[path = "recovery_core/abandonment_tests.rs"]
mod abandonment_tests;
