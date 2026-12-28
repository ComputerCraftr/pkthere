#[cfg(test)]
use super::BufferedPayload;
#[cfg(test)]
use super::PayloadEvent;
#[cfg(test)]
use super::RecoveryPayloadSendKeyV1;
use super::{
    ClientFlowKey, FlowRuntimeStateV1, Instant, RecoveryPayloadSendLeaseV1, RecoveryPayloadV1,
    ReplyIdHandshakeInvariantError, ResetChallenge, ResetChallengeIssue, ResetRequired, SessionKey,
    fresh_nonzero_challenge, inspect_existing_reset_challenge, inspect_stateless_reset_challenge,
};
#[cfg(test)]
use crate::atomic_core::{MonotonicClockV1 as _, SystemMonotonicClockV1};
use crate::authority::AuthorityTryLockError::Authority;
use crate::authority::AuthorityTryLockError::WouldBlock;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(test)]
use crate::diagnostics::PacketTraceId;
use crate::flow_state::RecoveryPayloadRetentionV1;
use crate::flow_state::recovery_core::BoundRecoveryCustodySlotV1;
use crate::flow_state::recovery_core::CompletedRecoverySendV1;
use crate::flow_state::recovery_core::RecoveryExpiryTransitionV1;
#[cfg(test)]
use crate::flow_state::recovery_core::RecoveryInitialSendCompletionV1;
use crate::flow_state::recovery_core::RecoveryPayloadCustodyV1;
#[cfg(test)]
use crate::flow_state::recovery_core::RecoveryRetrySendCompletionV1;
use crate::flow_state::recovery_core::RecoverySendCompletionTransitionV1;
use crate::flow_state::recovery_core::RecoveryShutdownTransitionV1;
use crate::flow_state::runtime::FlowMutationError;
use crate::flow_state::runtime::RecoveryPayloadRetention;
use crate::flow_state::runtime::ResetResponseBudget;
use crate::flow_state::runtime::UpstreamSessionRecovery;
use crate::net::framing_shim::RejectedFrameEvidence;
use crate::net::framing_shim::RejectedFrameKind::Data;
use crate::net::icmp_sequence::DataSequenceEvidenceState::InFlight;
use crate::net::icmp_sequence::DataSequenceEvidenceState::Unknown;
use crate::net::icmp_sequence::DeferredDataControlOutcome::Apply;
use crate::net::icmp_sequence::DeferredDataControlOutcome::Deferred;
use crate::net::icmp_sequence::DeferredDataControlOutcome::Rejected;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::runtime_support::publish_process_fatal;
use std::mem::ManuallyDrop;

#[derive(Clone, Copy)]
enum RecoveryClockSampleV1 {
    #[cfg(not(test))]
    System,
    #[cfg(test)]
    Modeled(Instant),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryPayloadTerminalV1 {
    Retained,
    Finished,
    FinishedForShutdown,
}

/// Operation-bound result minted only while consuming the exact recovery send
/// transition. Callers cannot provide packet-retirement or shutdown outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryPayloadSendCompletionV1 {
    pending_reset: Option<ResetRequired>,
    terminal: RecoveryPayloadTerminalV1,
}

impl RecoveryPayloadSendCompletionV1 {
    pub(crate) fn into_pending_reset(self) -> Option<ResetRequired> {
        self.pending_reset
    }

    pub(crate) const fn into_shutdown_packet_retired(self) -> bool {
        !matches!(self.terminal, RecoveryPayloadTerminalV1::Retained)
    }

    pub(crate) const fn packet_retired(&self) -> bool {
        !matches!(self.terminal, RecoveryPayloadTerminalV1::Retained)
    }

    #[cfg(test)]
    pub(crate) const fn pending_reset_for_test(&self) -> Option<ResetRequired> {
        self.pending_reset
    }

    #[cfg(test)]
    pub(crate) const fn timeout_requested_for_test(&self) -> bool {
        matches!(
            self.terminal,
            RecoveryPayloadTerminalV1::FinishedForShutdown
        )
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound upstream recovery request must execute exactly once"]
pub(crate) struct UpstreamRecoveryRequest<'a> {
    pub(super) sequences: &'a WorkerIcmpSequenceCapabilityV1,
    pub(super) reset: ResetRequired,
    pub(super) expected_ack_destination_id: u16,
    pub(super) observed_at: Instant,
    pub(super) absolute_deadline: Instant,
    pub(super) started_s: u64,
    pub(super) identity: super::BoundTxSessionIdentityV1,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound upstream recovery transaction must execute exactly once"]
pub(crate) struct BoundUpstreamRecoveryV1<'state, 'sequence> {
    pub(super) transition: super::ClientFlowTransactionV1<'state>,
    pub(super) request: UpstreamRecoveryRequest<'sequence>,
}

impl<'a> UpstreamRecoveryRequest<'a> {
    pub(crate) fn new(
        sequences: &'a WorkerIcmpSequenceCapabilityV1,
        reset: ResetRequired,
        expected_ack_destination_id: u16,
        observed_at: Instant,
        absolute_deadline: Instant,
        started_s: u64,
        identity: super::PreparedTxSessionIdentityV1,
    ) -> Result<Self, ReplyIdHandshakeInvariantError> {
        let identity = identity.bind_owner(reset.rejected_session())?;
        Ok(Self {
            sequences,
            reset,
            expected_ack_destination_id,
            observed_at,
            absolute_deadline,
            started_s,
            identity,
        })
    }

    pub(crate) fn bind_execution<'state>(
        self,
        transition: super::ClientFlowTransactionV1<'state>,
    ) -> BoundUpstreamRecoveryV1<'state, 'a> {
        BoundUpstreamRecoveryV1 {
            transition,
            request: self,
        }
    }
}

#[must_use = "recovery payload send ownership must complete or return its packet"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RecoveryPayloadSendTaskV1 {
    lease: ManuallyDrop<Option<RecoveryPayloadSendLeaseV1>>,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound recovery send completion must execute exactly once"]
pub(crate) struct BoundRecoveryPayloadSendCompletionV1<'state> {
    state: &'state FlowRuntimeStateV1,
    completed: CompletedRecoverySendV1<RecoveryPacketClaimV1>,
}

#[derive(Debug)]
#[must_use]
pub(crate) struct RecoveryPacketClaimV1 {
    proxy: ControlPacketProxyV1,
}

impl RecoveryPacketClaimV1 {
    pub(in crate::net::flow_state) fn new(proxy: ControlPacketProxyV1) -> Self {
        Self { proxy }
    }

    pub(in crate::net::flow_state) fn into_proxy(self) -> ControlPacketProxyV1 {
        self.proxy
    }

    pub(in crate::net::flow_state) fn finish_terminal(self) {
        self.proxy.finish();
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) fn issue_client_reset_challenge_control_plane(
        &self,
        peer_flow: ClientFlowKey,
        context: RejectedFrameEvidence,
        response_bytes: u32,
    ) -> std::io::Result<Option<ResetChallengeIssue>> {
        let now = Instant::now();
        if !self.reserve_client_reset_response(peer_flow, now, response_bytes) {
            return Ok(None);
        }
        let expires_at = now
            .checked_add(self.handshake_timeout())
            .ok_or_else(|| std::io::Error::other("reset challenge deadline overflowed"))?;
        self.issue_client_reset_challenge(peer_flow, context, now, expires_at)
            .map(Some)
    }

    #[cfg(test)]
    pub(crate) fn retain_first_upstream_recovery_payload(
        &self,
        event: &PayloadEvent<'_>,
        trace: Option<PacketTraceId>,
        timing: (Instant, Instant),
        completion: RecoveryInitialSendCompletionV1,
    ) -> super::RecoveryPayloadRetention {
        let (received_at, deadline) = timing;
        if !event.is_user_payload() {
            return RecoveryPayloadRetention::Occupied;
        }
        let payload = ControlPacketProxyV1::from_test_payload(
            BufferedPayload::from_event_at(event, trace, received_at),
            completion.identity().0,
        );
        self.retain_upstream_recovery_packet_claim(
            payload,
            RecoveryPayloadRetentionV1 {
                deadline,
                completion,
            },
        )
    }

    pub(crate) fn retain_upstream_recovery_packet_claim(
        &self,
        proxy: ControlPacketProxyV1,
        retention: RecoveryPayloadRetentionV1,
    ) -> super::RecoveryPayloadRetention {
        let RecoveryPayloadRetentionV1 {
            deadline,
            completion,
        } = retention;
        let (session, sequence) = (completion.session, completion.sequence);
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_tx, "flow session");
        let retention = (|| {
            if sessions.active.transmit != Some(session) {
                return RecoveryPayloadRetention::StaleSession;
            }
            if let Some(existing) = sessions.recovery.upstream_recovery_payload.as_ref() {
                let disposition = if existing.session == session && existing.sequence == sequence {
                    RecoveryPayloadRetention::AlreadyRetained
                } else {
                    RecoveryPayloadRetention::Occupied
                };
                return disposition;
            }
            if sessions.recovery.upstream_activation_confirmed {
                return RecoveryPayloadRetention::ActivationConfirmed;
            }
            let (_, _, send) = RecoveryPayloadCustodyV1::new_after_initial_send(
                self.ownership_id,
                RecoveryPacketClaimV1::new(proxy),
                deadline,
                completion,
            );
            sessions.recovery.upstream_recovery_payload = Some(RecoveryPayloadV1 {
                session,
                sequence,
                send: Some(send),
            });
            RecoveryPayloadRetention::Retained
        })();
        sessions.terminal_release();
        if matches!(retention, super::RecoveryPayloadRetention::Retained) {
            self.invalidate_maintenance_schedule();
        }
        retention
    }

    pub(crate) fn take_due_upstream_recovery_payload_send_control_plane(
        &self,
    ) -> Result<Option<RecoveryPayloadSendTaskV1>, ReplyIdHandshakeInvariantError> {
        #[cfg(not(test))]
        let sample = RecoveryClockSampleV1::System;
        #[cfg(test)]
        let sample = { RecoveryClockSampleV1::Modeled(SystemMonotonicClockV1.sample()) };
        self.take_due_upstream_recovery_payload_send_with_sample(sample)
    }

    #[cfg(test)]
    pub(crate) fn take_due_upstream_recovery_payload_send_at_for_test(
        &self,
        now: Instant,
    ) -> Result<Option<RecoveryPayloadSendTaskV1>, ReplyIdHandshakeInvariantError> {
        self.take_due_upstream_recovery_payload_send_with_sample(RecoveryClockSampleV1::Modeled(
            now,
        ))
    }

    fn take_due_upstream_recovery_payload_send_with_sample(
        &self,
        sample: RecoveryClockSampleV1,
    ) -> Result<Option<RecoveryPayloadSendTaskV1>, ReplyIdHandshakeInvariantError> {
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_tx, "flow session");
        let result = (|| {
            let Some(recovery) = sessions.recovery.upstream_recovery_payload.as_mut() else {
                return Ok((None, false, None));
            };
            let send = recovery.send.take().ok_or(ReplyIdHandshakeInvariantError)?;
            let expiry = match sample {
                #[cfg(not(test))]
                RecoveryClockSampleV1::System => send.sample_expiry_system(),
                #[cfg(test)]
                RecoveryClockSampleV1::Modeled(observed_at) => {
                    send.sample_expiry_at_for_test(observed_at)
                }
            };
            match expiry {
                RecoveryExpiryTransitionV1::Retained(core) => {
                    recovery.send = Some(core);
                }
                RecoveryExpiryTransitionV1::Terminal(transition) => {
                    return match transition {
                        RecoveryShutdownTransitionV1::Finished(payload) => {
                            Ok((None, true, Some(payload.finish())))
                        }
                        RecoveryShutdownTransitionV1::AwaitingSendCompletion(core) => {
                            recovery.send = Some(core);
                            Ok((None, false, None))
                        }
                    };
                }
            }
            let bound = BoundRecoveryCustodySlotV1::bind(&mut recovery.send)?;
            let lease = match sample {
                #[cfg(not(test))]
                RecoveryClockSampleV1::System => bound.sample_due_system()?,
                #[cfg(test)]
                RecoveryClockSampleV1::Modeled(observed_at) => {
                    bound.sample_due_at_for_test(observed_at)?
                }
            };
            let Some(lease) = lease else {
                return Ok((None, false, None));
            };
            Ok((
                Some(RecoveryPayloadSendTaskV1 {
                    lease: ManuallyDrop::new(Some(lease)),
                }),
                false,
                None,
            ))
        })();
        let (task, remove_expired, terminal_payload) = match result {
            Ok(result) => result,
            Err(error) => {
                sessions.terminal_release();
                return Err(error);
            }
        };
        if remove_expired {
            sessions.recovery.upstream_recovery_payload = None;
        }
        sessions.terminal_release();
        if let Some(payload) = terminal_payload {
            payload.finish_terminal();
        }
        Ok(task)
    }
}

impl CompletedRecoverySendV1<RecoveryPacketClaimV1> {
    pub(crate) fn bind_control_plane(
        self,
        state: &FlowRuntimeStateV1,
    ) -> BoundRecoveryPayloadSendCompletionV1<'_> {
        BoundRecoveryPayloadSendCompletionV1 {
            state,
            completed: self,
        }
    }
}

impl BoundRecoveryPayloadSendCompletionV1<'_> {
    pub(crate) fn execute(
        self,
    ) -> Result<RecoveryPayloadSendCompletionV1, ReplyIdHandshakeInvariantError> {
        let Self { state, completed } = self;
        let mut sessions = lock_authority_or_shutdown(&state.session_pool_tx, "flow session");
        let result = (|| {
            let Some(recovery) = sessions.recovery.upstream_recovery_payload.as_mut() else {
                return Err(ReplyIdHandshakeInvariantError);
            };
            if let Some(sequence) = completed.sent_sequence() {
                recovery.sequence = sequence;
            }
            let send = recovery.send.take().ok_or(ReplyIdHandshakeInvariantError)?;
            match send.complete_send(completed)? {
                RecoverySendCompletionTransitionV1::Retained {
                    core,
                    pending_reset,
                } => {
                    recovery.send = Some(core);
                    Ok((
                        RecoveryPayloadSendCompletionV1 {
                            pending_reset,
                            terminal: RecoveryPayloadTerminalV1::Retained,
                        },
                        None,
                    ))
                }
                RecoverySendCompletionTransitionV1::Finished {
                    payload,
                    pending_reset,
                    shutdown_requested,
                } => {
                    sessions.recovery.upstream_recovery_payload = None;
                    Ok((
                        RecoveryPayloadSendCompletionV1 {
                            pending_reset,
                            terminal: if shutdown_requested {
                                RecoveryPayloadTerminalV1::FinishedForShutdown
                            } else {
                                RecoveryPayloadTerminalV1::Finished
                            },
                        },
                        Some(payload.finish()),
                    ))
                }
            }
        })();
        sessions.terminal_release();
        let result = result.map(|(completion, terminal_payload)| {
            if let Some(payload) = terminal_payload {
                payload.finish_terminal();
            }
            completion
        });
        if result.is_ok() {
            state.invalidate_maintenance_schedule();
        }
        result
    }
}

impl RecoveryPayloadSendTaskV1 {
    /// The evidence type can only be constructed by the bound backend's
    /// actual failure branch, after the task entered that exact operation.
    pub(crate) fn complete_failed_backend(
        self,
        evidence: crate::control_plane::RecoveryBackendFailureProofV1,
    ) -> CompletedRecoverySendV1<RecoveryPacketClaimV1> {
        evidence.consume();
        self.into_lease()
            .map(RecoveryPayloadSendLeaseV1::complete_failed_attempt)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("failed recovery backend lost its exact lease")
            })
    }

    pub(crate) fn complete_actual_sync_backend(
        self,
        completed: &CompletedWorkerSyncSendV1,
    ) -> CompletedRecoverySendV1<RecoveryPacketClaimV1> {
        self.into_lease()
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("recovery task lost its exact lease")
            })
            .resolve_actual_sync_backend(completed)
    }

    #[cfg(test)]
    pub(crate) fn key(&self) -> RecoveryPayloadSendKeyV1 {
        self.lease().key()
    }

    #[cfg(test)]
    fn lease(&self) -> &RecoveryPayloadSendLeaseV1 {
        self.lease.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("recovery payload send attempt lost its owned lease")
        })
    }

    fn into_lease(mut self) -> Result<RecoveryPayloadSendLeaseV1, ReplyIdHandshakeInvariantError> {
        self.lease.take().ok_or(ReplyIdHandshakeInvariantError)
    }

    #[cfg(test)]
    pub(crate) fn complete_backend(
        self,
        completion: RecoveryRetrySendCompletionV1,
    ) -> CompletedRecoverySendV1<RecoveryPacketClaimV1> {
        self.into_lease()
            .and_then(|lease| lease.resolve(completion))
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "recovery backend terminal did not bind its exact task lease",
                )
            })
    }

    pub(crate) fn cancel_before_submission(self) -> CompletedRecoverySendV1<RecoveryPacketClaimV1> {
        self.into_lease()
            .map(RecoveryPayloadSendLeaseV1::cancel_before_submission)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "recovery shutdown cancellation lost its exact task lease",
                )
            })
    }
}

impl Drop for RecoveryPayloadSendTaskV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-recovery-recoverypayloadsendtask-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(5));
        }
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) fn issue_client_reset_challenge(
        &self,
        peer_flow: ClientFlowKey,
        context: RejectedFrameEvidence,
        now: Instant,
        expires_at: Instant,
    ) -> std::io::Result<ResetChallengeIssue> {
        let flow_owner = lock_authority_or_shutdown(&self.sessions, "flow session");
        let client_flow = flow_owner.authority.client_flow;
        flow_owner.terminal_release();
        let existing = {
            let mut sessions =
                lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
            let result = (|| {
                if expires_at <= now {
                    return Some(ResetChallengeIssue::DifferentConflictPending);
                }
                if client_flow == Some(peer_flow) {
                    if let Some(result) =
                        inspect_existing_reset_challenge(&mut sessions, peer_flow, context, now)
                    {
                        return Some(result);
                    }
                } else if client_flow.is_none() {
                    if let Some(result) =
                        inspect_stateless_reset_challenge(&mut sessions, peer_flow, context, now)
                    {
                        return Some(result);
                    }
                } else {
                    return Some(ResetChallengeIssue::DifferentConflictPending);
                }
                None
            })();
            sessions.terminal_release();
            result
        };
        if let Some(existing) = existing {
            return Ok(existing);
        }

        let fresh_challenge = fresh_nonzero_challenge()?;
        let flow_owner = lock_authority_or_shutdown(&self.sessions, "flow session");
        let client_flow = flow_owner.authority.client_flow;
        flow_owner.terminal_release();
        let mut sessions =
            lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
        let result = (|| {
            if expires_at <= now {
                return Ok(ResetChallengeIssue::DifferentConflictPending);
            }
            let challenge = ResetChallenge {
                peer_flow,
                receiver_generation: sessions.pool.client_active_key.map(SessionKey::generation),
                context,
                challenge: fresh_challenge,
                expires_at,
                consumed: false,
            };
            if client_flow == Some(peer_flow) {
                if let Some(result) =
                    inspect_existing_reset_challenge(&mut sessions, peer_flow, context, now)
                {
                    return Ok(result);
                }
                sessions.reset_recovery.client_reset_challenge = Some(challenge);
            } else if client_flow.is_none() {
                if let Some(result) =
                    inspect_stateless_reset_challenge(&mut sessions, peer_flow, context, now)
                {
                    return Ok(result);
                }
                if sessions
                    .reset_recovery
                    .stateless_client_reset_challenges
                    .len()
                    == super::MAX_STATELESS_RESET_CHALLENGES
                {
                    let Some(earliest) = sessions
                        .reset_recovery
                        .stateless_client_reset_challenges
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, existing)| existing.expires_at)
                        .map(|(index, _)| index)
                    else {
                        return Err(std::io::Error::other(
                            "full stateless challenge table had no eviction candidate",
                        ));
                    };
                    sessions
                        .reset_recovery
                        .stateless_client_reset_challenges
                        .remove(earliest);
                }
                sessions
                    .reset_recovery
                    .stateless_client_reset_challenges
                    .push_back(challenge);
            } else {
                return Ok(ResetChallengeIssue::DifferentConflictPending);
            }
            sessions.reset_recovery.reset_challenges_created = sessions
                .reset_recovery
                .reset_challenges_created
                .saturating_add(1);
            Ok(ResetChallengeIssue::Created(challenge))
        })();
        sessions.terminal_release();
        result
    }

    pub(crate) fn reserve_client_reset_response(
        &self,
        peer_flow: ClientFlowKey,
        now: Instant,
        bytes: u32,
    ) -> bool {
        let client_flow = match self.sessions.try_lock() {
            Ok(sessions) => {
                let client_flow = sessions.authority.client_flow;
                sessions.terminal_release();
                client_flow
            }
            Err(WouldBlock) => return false,
            Err(Authority(_)) => {
                publish_process_fatal(format_args!(
                    "flow session authority is poisoned during reset-response admission"
                ));
                return false;
            }
        };
        let mut global_budget = match super::global_reset_response_budget().try_lock() {
            Ok(budget) => budget,
            Err(WouldBlock) => return false,
            Err(Authority(_)) => {
                publish_process_fatal(format_args!(
                    "global reset-response budget authority is poisoned"
                ));
                return false;
            }
        };
        let mut sessions = match self.session_pool_rx.try_lock() {
            Ok(sessions) => sessions,
            Err(WouldBlock) => {
                global_budget.terminal_release();
                return false;
            }
            Err(Authority(_)) => {
                global_budget.terminal_release();
                publish_process_fatal(format_args!(
                    "flow session authority is poisoned during reset-response admission"
                ));
                return false;
            }
        };
        let reserved = 'reserve: {
            let reserved = if client_flow == Some(peer_flow) {
                ResetResponseBudget::reserve_with(
                    &mut global_budget,
                    &mut sessions.reset_recovery.client_reset_response_budget,
                    now,
                    bytes,
                )
            } else if client_flow.is_none() {
                if let Some(index) = sessions
                    .reset_recovery
                    .stateless_reset_response_budgets
                    .iter()
                    .position(|entry| entry.peer_flow == peer_flow)
                {
                    let Some(entry) = sessions
                        .reset_recovery
                        .stateless_reset_response_budgets
                        .get_mut(index)
                    else {
                        sessions.reset_recovery.reset_responses_rate_limited = sessions
                            .reset_recovery
                            .reset_responses_rate_limited
                            .saturating_add(1);
                        break 'reserve false;
                    };
                    let reserved = ResetResponseBudget::reserve_with(
                        &mut global_budget,
                        &mut entry.budget,
                        now,
                        bytes,
                    );
                    if reserved {
                        entry.last_used = now;
                    }
                    reserved
                } else {
                    let eviction = if sessions
                        .reset_recovery
                        .stateless_reset_response_budgets
                        .len()
                        == super::MAX_STATELESS_RESET_CHALLENGES
                    {
                        sessions
                            .reset_recovery
                            .stateless_reset_response_budgets
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, entry)| entry.last_used)
                            .map(|(index, _)| index)
                    } else {
                        None
                    };
                    if sessions
                        .reset_recovery
                        .stateless_reset_response_budgets
                        .len()
                        >= super::MAX_STATELESS_RESET_CHALLENGES
                        && eviction.is_none()
                    {
                        sessions.reset_recovery.reset_responses_rate_limited = sessions
                            .reset_recovery
                            .reset_responses_rate_limited
                            .saturating_add(1);
                        break 'reserve false;
                    }
                    let mut peer_budget = ResetResponseBudget::new_at(now);
                    let reserved = ResetResponseBudget::reserve_with(
                        &mut global_budget,
                        &mut peer_budget,
                        now,
                        bytes,
                    );
                    if reserved {
                        if let Some(oldest) = eviction {
                            sessions
                                .reset_recovery
                                .stateless_reset_response_budgets
                                .remove(oldest);
                        }
                        sessions
                            .reset_recovery
                            .stateless_reset_response_budgets
                            .push_back(super::StatelessResetResponseBudget {
                                peer_flow,
                                budget: peer_budget,
                                last_used: now,
                            });
                    }
                    reserved
                }
            } else {
                false
            };
            break 'reserve reserved;
        };
        let admitted = if reserved {
            true
        } else {
            sessions.reset_recovery.reset_responses_rate_limited = sessions
                .reset_recovery
                .reset_responses_rate_limited
                .saturating_add(1);
            false
        };
        sessions.terminal_release();
        global_budget.terminal_release();
        admitted
    }

    pub(super) fn preflight_upstream_recovery(
        &self,
        upstream_sequences: &WorkerIcmpSequenceCapabilityV1,
        reset: ResetRequired,
        expected_ack_destination_id: u16,
        now: Instant,
    ) -> Result<
        Option<super::UpstreamSessionRecovery>,
        super::FlowMutationError<ReplyIdHandshakeInvariantError>,
    > {
        if reset.rejected_kind() != Data {
            let mut sessions =
                lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
            sessions.reset_responses_ignored = sessions.reset_responses_ignored.saturating_add(1);
            sessions.terminal_release();
            return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
        }
        let evidence = super::upstream_data_evidence(upstream_sequences, reset);
        {
            let mut sessions =
                lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
            let identity_matches = if evidence == InFlight {
                super::upstream_inflight_reset_session_matches(
                    &sessions,
                    reset,
                    expected_ack_destination_id,
                )
            } else {
                super::upstream_reset_identity_matches(
                    &sessions,
                    reset,
                    now,
                    expected_ack_destination_id,
                )
            };
            let rejected = !identity_matches || evidence == Unknown;
            if rejected {
                sessions.reset_responses_ignored =
                    sessions.reset_responses_ignored.saturating_add(1);
            }
            sessions.terminal_release();
            if rejected {
                return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
            }
        }
        if evidence == InFlight {
            return match upstream_sequences.defer_outbound_reset_control(reset, now) {
                Deferred => Ok(Some(UpstreamSessionRecovery::Deferred)),
                Apply(_) => Ok(None),
                Rejected => {
                    let mut sessions =
                        lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
                    sessions.reset_responses_ignored =
                        sessions.reset_responses_ignored.saturating_add(1);
                    sessions.terminal_release();
                    Ok(Some(UpstreamSessionRecovery::Ignored))
                }
            };
        }
        Ok(None)
    }
}
use crate::control_plane::CompletedWorkerSyncSendV1;
