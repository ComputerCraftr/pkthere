use super::{
    MAX_HANDSHAKE_RETRY_ATTEMPTS, PacketTraceId, ReplyIdControlSendCompletion,
    ReplyIdControlSendLeaseV1, ReplyIdHandshake, ReplyIdHandshakeActivationLeaseV1,
    ReplyIdHandshakeBegin, ReplyIdHandshakeCommitTokenV1, ReplyIdHandshakeInvariantError,
    ReplyIdHandshakeTransitionError, SessionId, SessionKey,
};
use crate::authority::ControlPlaneCellGuardV1;
use crate::authority::ControlPlaneCellV1;
use crate::authority::tags::SessionPoolTxV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::runtime::handshake_control_send::ControlSendTerminalEvidenceV1;
use crate::flow_state::runtime::handshake_control_send::TerminalizedReplyIdControlSendV1;
use crate::flow_state::session_lifecycles::AcknowledgedLeaseResolutionV1;
use crate::flow_state::session_lifecycles::ReplyIdControlSendOwnerV1;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeNegotiate;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance as GenerationAdvanceControl;
use crate::net::framing_shim::IcmpTunnelControl::Negotiate;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
pub(super) type SessionAuthority =
    ControlPlaneCellV1<SessionPoolTxV1, super::SessionPoolTxLifecycleV1>;
use std::time::{Duration, Instant};

#[must_use = "control-send completion and its sealed terminal evidence must remain paired"]
pub(super) struct HandshakeControlSendTerminalV1 {
    completion: ReplyIdControlSendCompletion,
    terminal: ControlSendTerminalEvidenceV1,
}

impl HandshakeControlSendTerminalV1 {
    pub(super) fn into_parts(
        self,
    ) -> (ReplyIdControlSendCompletion, ControlSendTerminalEvidenceV1) {
        (self.completion, self.terminal)
    }
}

pub(super) use crate::flow_state::handshake_core as commit_core;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "handshake/control_send_core_loom.rs"]
pub(crate) mod control_send_core_loom;
#[path = "handshake/sequence_record.rs"]
mod sequence_record;

pub(super) use commit_core::lease_due_handshake_payload;
pub(super) use commit_core::rollback_handshake;
pub(super) use sequence_record::{
    BoundReplyIdControlSequenceRecordV1, HandshakeControlSequenceAttemptV1,
    record_handshake_control_sequence,
};

pub(crate) struct PreparedReplyIdHandshakeV1 {
    pub(super) expected_ack_destination_id: u16,
    pub(super) session_key: SessionKey,
    pub(super) started_s: u64,
    pub(super) absolute_deadline: Instant,
}

impl PreparedReplyIdHandshakeV1 {
    pub(crate) fn new(
        expected_ack_destination_id: u16,
        session_key: SessionKey,
        started_s: u64,
        absolute_deadline: Instant,
    ) -> Self {
        Self {
            expected_ack_destination_id,
            session_key,
            started_s,
            absolute_deadline,
        }
    }
}

pub(super) struct HandshakeStartV1 {
    pub(super) expected_ack_destination_id: u16,
    pub(super) session_key: SessionKey,
    pub(super) started_s: u64,
    pub(super) absolute_deadline: Instant,
    pub(super) trigger_trace: Option<PacketTraceId>,
    pub(super) started_at: Instant,
}

pub(super) fn begin_handshake(
    state: &SessionAuthority,
    start: HandshakeStartV1,
    payload: &mut Option<ControlPacketProxyV1>,
) -> ReplyIdHandshakeBegin {
    let HandshakeStartV1 {
        expected_ack_destination_id,
        session_key,
        started_s,
        absolute_deadline,
        trigger_trace,
        started_at,
    } = start;
    let instance = session_key.session_id().get();
    if expected_ack_destination_id == 0 {
        return ReplyIdHandshakeBegin::Ignored;
    }
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let result = 'resolved: {
        if matches!(
            sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::Sending { .. }
                | ReplyIdHandshake::AckedRetryable { .. }
                | ReplyIdHandshake::Acked { .. }
        ) {
            break 'resolved ReplyIdHandshakeBegin::Ignored;
        }
        if matches!(
            sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired
        ) {
            let control = sessions
                .pool
                .take_control_send(started_at, absolute_deadline)
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static(
                        "primary ICMP handshake lost its preallocated control-send owner",
                    )
                });
            let payload = payload.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!(
                    "reply-ID handshake payload ownership disappeared before session commit"
                ))
            });
            let buffered_len = payload.payload_len();
            let buffered_trace = payload.trace();
            sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                payload,
                control,
            };
            sessions.control.upstream_pending_key = Some(session_key);
            sessions.control.upstream_pending_challenge = None;
            break 'resolved ReplyIdHandshakeBegin::Started {
                expected_ack_destination_id,
                instance,
                buffered_len,
                buffered_trace,
            };
        }
        break 'resolved match &sessions.control.upstream_reply_id_handshake {
            ReplyIdHandshake::Pending {
                expected_ack_destination_id: old_expected_ack_destination_id,
                instance: old_instance,
                started_s: old_started_s,
                payload: old_payload,
                ..
            } => ReplyIdHandshakeBegin::PendingReused {
                expected_ack_destination_id: *old_expected_ack_destination_id,
                instance: *old_instance,
                started_s: *old_started_s,
                buffered_len: old_payload.payload_len(),
                buffered_trace: old_payload.trace(),
                trigger_trace,
            },
            ReplyIdHandshake::NotRequired => fatal_invariant_or_shutdown_static(
                "handshake state reverted to NotRequired during immutable inspection",
            ),
            ReplyIdHandshake::Committing { .. }
            | ReplyIdHandshake::ManagerPublished { .. }
            | ReplyIdHandshake::Sending { .. }
            | ReplyIdHandshake::AckedRetryable { .. }
            | ReplyIdHandshake::Acked { .. } => ReplyIdHandshakeBegin::Ignored,
        };
    };
    sessions.terminal_release();
    result
}

pub(super) fn commit_handshake_manager_and_session(
    state: &SessionAuthority,
    token: ReplyIdHandshakeCommitTokenV1,
) -> Result<ReplyIdHandshakeActivationLeaseV1, ReplyIdHandshakeTransitionError> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let previous = std::mem::replace(
        &mut sessions.control.upstream_reply_id_handshake,
        ReplyIdHandshake::NotRequired,
    );
    let result = 'resolved: {
        match previous {
            ReplyIdHandshake::Committing {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation,
            } => {
                if cancellation.is_some() {
                    sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Committing {
                        commit,
                        control,
                        expected_ack_destination_id,
                        instance,
                        started_s,
                        absolute_deadline,
                        cancellation,
                    };
                    break 'resolved Err(ReplyIdHandshakeTransitionError::InvalidPhase);
                }
                if commit.identity() != token.instance {
                    sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Committing {
                        commit,
                        control,
                        expected_ack_destination_id,
                        instance,
                        started_s,
                        absolute_deadline,
                        cancellation: None,
                    };
                    break 'resolved Err(ReplyIdHandshakeTransitionError::StaleToken);
                }
                let (commit, activation) = commit.manager_published();
                let active_key =
                    sessions
                        .control
                        .upstream_pending_key
                        .take()
                        .unwrap_or_else(|| {
                            fatal_invariant_or_shutdown(format_args!(
                                "committed handshake lost its pending session key"
                            ))
                        });
                if active_key.session_id().get() != instance {
                    fatal_invariant_or_shutdown(format_args!(
                        "committed handshake session identity changed"
                    ));
                }
                sessions.activate_committed_session(active_key);
                sessions.control.upstream_pending_challenge = None;
                sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::ManagerPublished {
                    commit,
                    control,
                    expected_ack_destination_id,
                    instance,
                    started_s,
                    absolute_deadline,
                    cancellation: None,
                };
                Ok(activation)
            }
            other => {
                sessions.control.upstream_reply_id_handshake = other;
                Err(ReplyIdHandshakeTransitionError::InvalidPhase)
            }
        }
    };
    sessions.terminal_release();
    result
}

pub(super) fn defer_handshake_activation_to_worker(
    state: &SessionAuthority,
    activation: ReplyIdHandshakeActivationLeaseV1,
) -> Result<(), ReplyIdHandshakeTransitionError> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let previous = std::mem::replace(
        &mut sessions.control.upstream_reply_id_handshake,
        ReplyIdHandshake::NotRequired,
    );
    match previous {
        ReplyIdHandshake::ManagerPublished {
            commit,
            control,
            expected_ack_destination_id,
            instance,
            started_s,
            absolute_deadline,
            cancellation,
        } => {
            let commit = match commit.defer_to_worker(activation) {
                Ok(commit) => commit,
                Err(_) => {
                    sessions.terminal_release();
                    return Err(ReplyIdHandshakeTransitionError::StaleToken);
                }
            };
            sessions.pool.recycle_control_send(control);
            if let Some(cancellation) = cancellation {
                sessions.clear_transmit_session();
                let payload = commit.bind_terminal_cause(cancellation).terminalize();
                sessions.terminal_release();
                payload.finish();
                return Ok(());
            }
            sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::AckedRetryable {
                commit,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                next_attempt: Instant::now(),
                attempts: 0,
            };
            sessions.terminal_release();
            Ok(())
        }
        other => {
            sessions.control.upstream_reply_id_handshake = other;
            sessions.terminal_release();
            Err(ReplyIdHandshakeTransitionError::InvalidPhase)
        }
    }
}

pub(super) fn lease_due_handshake_control(
    state: &SessionAuthority,
    now: Instant,
) -> Result<Option<ReplyIdControlSendLeaseV1>, ReplyIdHandshakeInvariantError> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let result = 'resolved: {
        if sessions.control.control_lease_epoch_exhausted {
            break 'resolved Err(ReplyIdHandshakeInvariantError);
        }
        let control_lease_epoch = sessions.control.control_lease_epoch;
        let pending_session_key = sessions.control.upstream_pending_key;
        let pending_challenge = sessions.control.upstream_pending_challenge;
        if let ReplyIdHandshake::Pending {
            expected_ack_destination_id,
            instance,
            control,
            ..
        } = &mut sessions.control.upstream_reply_id_handshake
        {
            let Some(session_id) = SessionId::new(*instance) else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            let Some(session_key) = pending_session_key else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            if session_key.session_id() != session_id {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            }
            let wire_control = match pending_challenge {
                None => ReplyIdNegotiation::negotiate_with_key(
                    *expected_ack_destination_id,
                    session_key,
                )
                .map(Negotiate),
                Some(challenge) => Some(ChallengeNegotiate(challenge)),
            };
            let Some(wire_control) = wire_control else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            let attempt = match control.lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS) {
                Ok(attempt) => attempt,
                Err(error) => break 'resolved Err(error),
            };
            if let Some(attempt) = attempt {
                let reset_challenge = match pending_challenge {
                    Some(challenge) => challenge.challenge().get(),
                    None => 0,
                };
                break 'resolved Ok(Some(ReplyIdControlSendLeaseV1 {
                    owner: ReplyIdControlSendOwnerV1 {
                        expected_ack_destination_id: *expected_ack_destination_id,
                        session_key,
                        session_id,
                        reset_challenge,
                        control: wire_control,
                        control_lease_epoch,
                        reserve: false,
                        generation_advance: false,
                    },
                    attempt,
                }));
            }
        }
        if let Some(advance) = sessions.pool.upstream_generation_advance.as_mut() {
            let attempt = match advance.control.lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS) {
                Ok(attempt) => attempt,
                Err(error) => break 'resolved Err(error),
            };
            if let Some(attempt) = attempt {
                let control = GenerationAdvanceControl(GenerationAdvance::new(
                    advance.current,
                    advance.proposed_key.generation(),
                ));
                break 'resolved Ok(Some(ReplyIdControlSendLeaseV1 {
                    owner: ReplyIdControlSendOwnerV1 {
                        expected_ack_destination_id: advance.expected_ack_destination_id,
                        session_key: advance.current,
                        session_id: advance.current.session_id(),
                        reset_challenge: 0,
                        control,
                        control_lease_epoch,
                        reserve: false,
                        generation_advance: true,
                    },
                    attempt,
                }));
            }
        }
        let reserve_expired = match sessions.pool.upstream_reserve_handshake.as_ref() {
            Some(owner) => {
                now >= owner.publication_deadline && !owner.candidate.control.in_flight()
            }
            None => false,
        };
        if reserve_expired {
            // Only bound maintenance owns the physical sequence arena. Leave
            // the expired candidate intact until that transaction retires both
            // the control owner and its exact completion window together.
            break 'resolved Ok(None);
        }
        let Some(owner) = sessions.pool.upstream_reserve_handshake.as_mut() else {
            break 'resolved Ok(None);
        };
        if now >= owner.publication_deadline
            || !owner.candidate.sequence_window_is_installed()
            || !owner
                .candidate
                .control
                .is_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
        {
            break 'resolved Ok(None);
        }
        let candidate = &mut owner.candidate;
        let wire_control = match candidate.challenge {
            None => ReplyIdNegotiation::negotiate_with_key(
                candidate.expected_ack_destination_id,
                candidate.session_key,
            )
            .map(Negotiate),
            Some(challenge) => Some(ChallengeNegotiate(challenge)),
        };
        let Some(wire_control) = wire_control else {
            break 'resolved Err(ReplyIdHandshakeInvariantError);
        };
        let attempt = match candidate
            .control
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
        {
            Ok(Some(attempt)) => attempt,
            Ok(None) | Err(_) => break 'resolved Err(ReplyIdHandshakeInvariantError),
        };
        let reset_challenge = match candidate.challenge {
            Some(challenge) => challenge.challenge().get(),
            None => 0,
        };
        let lease = ReplyIdControlSendLeaseV1 {
            owner: ReplyIdControlSendOwnerV1 {
                expected_ack_destination_id: candidate.expected_ack_destination_id,
                session_key: candidate.session_key,
                session_id: candidate.session_key.session_id(),
                reset_challenge,
                control: wire_control,
                control_lease_epoch,
                reserve: true,
                generation_advance: false,
            },
            attempt,
        };
        sessions.metrics.candidate_retry_attempts =
            sessions.metrics.candidate_retry_attempts.saturating_add(1);
        Ok(Some(lease))
    };
    sessions.terminal_release();
    result
}

#[must_use = "bound completion authority must close its exact control-send transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundHandshakeControlSendV1 {
    pub(in crate::net::flow_state) authority: ReplyIdControlCompletionAuthorityV1,
    pub(in crate::net::flow_state) transaction: TerminalizedReplyIdControlSendV1,
}

#[must_use = "terminal control-send result must retain its exact completion authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundHandshakeControlSendTerminalV1 {
    authority: ReplyIdControlCompletionAuthorityV1,
    terminal: HandshakeControlSendTerminalV1,
}

#[must_use = "unsequenced control lease must record or release its exact flow authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundReplyIdControlSendLeaseV1 {
    authority: ReplyIdControlCompletionAuthorityV1,
    lease: ReplyIdControlSendLeaseV1,
}

#[must_use = "sequenced control lease must enter its exact SPSC send transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundSequencedReplyIdControlSendLeaseV1 {
    authority: ReplyIdControlCompletionAuthorityV1,
    lease: super::SequencedReplyIdControlSendLeaseV1,
}

impl ReplyIdControlCompletionAuthorityV1 {
    pub(in crate::net::flow_state) fn bind_unsequenced(
        self,
        lease: ReplyIdControlSendLeaseV1,
    ) -> BoundReplyIdControlSendLeaseV1 {
        BoundReplyIdControlSendLeaseV1 {
            authority: self,
            lease,
        }
    }
}

impl BoundReplyIdControlSendLeaseV1 {
    pub(in crate::net::flow_state) const fn session_id(&self) -> SessionId {
        self.lease.owner.session_id
    }
}

impl BoundSequencedReplyIdControlSendLeaseV1 {
    pub(in crate::net::flow_state) const fn session_id(&self) -> SessionId {
        self.lease.session_id()
    }

    pub(in crate::net::flow_state) const fn sequence(&self) -> u16 {
        self.lease.sequence()
    }

    pub(in crate::net::flow_state) fn into_parts(
        self,
    ) -> (
        ReplyIdControlCompletionAuthorityV1,
        super::SequencedReplyIdControlSendLeaseV1,
    ) {
        (self.authority, self.lease)
    }
}

impl BoundHandshakeControlSendTerminalV1 {
    pub(in crate::net::flow_state) fn into_parts(
        self,
    ) -> (
        ReplyIdControlCompletionAuthorityV1,
        HandshakeControlSendTerminalV1,
    ) {
        (self.authority, self.terminal)
    }
}

#[must_use = "control-send core must terminalize its exact session owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundHandshakeControlSendCoreV1<'owner> {
    sessions: &'owner mut super::SessionPoolTxLifecycleV1,
    transaction: TerminalizedReplyIdControlSendV1,
}

impl BoundHandshakeControlSendV1 {
    pub(in crate::net::flow_state) fn expected_ack_destination_id(&self) -> u16 {
        self.transaction.expected_ack_destination_id()
    }

    pub(in crate::net::flow_state) fn session_id(&self) -> SessionId {
        self.transaction.session_id()
    }

    pub(in crate::net::flow_state) fn sequence(&self) -> u16 {
        self.transaction.sequence()
    }

    pub(in crate::net::flow_state) fn terminalize(
        self,
    ) -> Result<BoundHandshakeControlSendTerminalV1, ReplyIdHandshakeInvariantError> {
        let state = self.authority.state()?;
        let mut sessions: ControlPlaneCellGuardV1<
            '_,
            SessionPoolTxV1,
            super::SessionPoolTxLifecycleV1,
        > = lock_authority_or_shutdown(&state.session_pool_tx, "flow session");
        let result = BoundHandshakeControlSendCoreV1 {
            sessions: &mut sessions,
            transaction: self.transaction,
        }
        .terminalize();
        sessions.terminal_release();
        result.map(|terminal| BoundHandshakeControlSendTerminalV1 {
            authority: self.authority,
            terminal,
        })
    }
}

impl BoundHandshakeControlSendCoreV1<'_> {
    pub(super) fn terminalize(
        self,
    ) -> Result<HandshakeControlSendTerminalV1, ReplyIdHandshakeInvariantError> {
        let Self {
            sessions,
            transaction,
        } = self;
        macro_rules! terminal {
            ($completion:expr, $evidence:expr $(,)?) => {
                HandshakeControlSendTerminalV1 {
                    completion: $completion,
                    terminal: $evidence,
                }
            };
        }
        // Record the exact rejected lifecycle edge before its common stale
        // result reaches the control plane. This is diagnostic evidence only;
        // it neither changes nor authorizes the terminal disposition.
        macro_rules! stale {
            ($edge:expr, $evidence:expr $(,)?) => {{
                publish_worker_reason(Error, ProtocolState, [0x5458_5354, $edge, 0, 0])
                    .discard_observational();
                terminal!(ReplyIdControlSendCompletion::Stale, $evidence)
            }};
        }
        let reset_won = sessions.control.control_lease_epoch_exhausted
            || transaction.control_lease_epoch() != sessions.control.control_lease_epoch;
        let transaction = match sessions.acknowledged_leases.resolve(transaction) {
            AcknowledgedLeaseResolutionV1::Matched(evidence) => {
                return Ok(terminal!(
                    if reset_won {
                        ReplyIdControlSendCompletion::ResetWon
                    } else {
                        ReplyIdControlSendCompletion::AcknowledgedLeaseSuperseded
                    },
                    evidence,
                ));
            }
            AcknowledgedLeaseResolutionV1::Unmatched(transaction) => transaction,
        };
        if reset_won {
            return Ok(terminal!(
                ReplyIdControlSendCompletion::ResetWon,
                transaction.into_terminal()
            ));
        }
        if transaction.is_generation_advance() {
            let Some(advance) = sessions.pool.upstream_generation_advance.as_mut() else {
                return Ok(stale!(1, transaction.into_terminal()));
            };
            if advance.current != transaction.session_key() {
                return Ok(stale!(2, transaction.into_terminal()));
            }
            let sequence_terminal = advance
                .control
                .bind_terminal(transaction.attempt)
                .terminalize()?;
            if !sequence_terminal.applied() {
                return Ok(stale!(3, sequence_terminal.into_terminal()));
            }
            return Ok(terminal!(
                ReplyIdControlSendCompletion::RetryScheduled,
                sequence_terminal.into_terminal(),
            ));
        }
        if transaction.is_reserve() {
            let owner = sessions
                .pool
                .upstream_reserve_handshake
                .as_mut()
                .filter(|owner| owner.candidate.session_key == transaction.session_key());
            if let Some(owner) = owner {
                let candidate = &mut owner.candidate;
                let matches = candidate.expected_ack_destination_id
                    == transaction.expected_ack_destination_id();
                if matches {
                    let sequence_terminal = candidate
                        .control
                        .bind_terminal(transaction.attempt)
                        .terminalize()?;
                    if !sequence_terminal.applied() {
                        return Ok(stale!(4, sequence_terminal.into_terminal()));
                    }
                    // A late syscall completion releases the in-flight send;
                    // bound maintenance then consumes expiry and arena finality.
                    return Ok(terminal!(
                        ReplyIdControlSendCompletion::RetryScheduled,
                        sequence_terminal.into_terminal(),
                    ));
                }
                return Ok(stale!(5, transaction.into_terminal()));
            }
            return Ok(
                if sessions
                    .pool
                    .upstream_ready_sessions
                    .iter()
                    .any(|session| session.session_key == transaction.session_key())
                {
                    terminal!(
                        ReplyIdControlSendCompletion::HandshakeAdvanced,
                        transaction.into_terminal()
                    )
                } else {
                    stale!(6, transaction.into_terminal())
                },
            );
        }
        let completion = match &mut sessions.control.upstream_reply_id_handshake {
            ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                control,
                ..
            } if *instance == transaction.session_id().get()
                && *expected_ack_destination_id == transaction.expected_ack_destination_id() =>
            {
                let sequence_terminal = control.bind_terminal(transaction.attempt).terminalize()?;
                if !sequence_terminal.applied() {
                    return Ok(stale!(7, sequence_terminal.into_terminal()));
                }
                return Ok(terminal!(
                    ReplyIdControlSendCompletion::RetryScheduled,
                    sequence_terminal.into_terminal(),
                ));
            }
            ReplyIdHandshake::Committing { instance, .. }
            | ReplyIdHandshake::ManagerPublished { instance, .. }
            | ReplyIdHandshake::Sending { instance, .. }
            | ReplyIdHandshake::AckedRetryable { instance, .. }
            | ReplyIdHandshake::Acked { instance }
                if *instance == transaction.session_id().get() =>
            {
                ReplyIdControlSendCompletion::HandshakeAdvanced
            }
            _ => return Ok(stale!(8, transaction.into_terminal())),
        };
        Ok(terminal!(completion, transaction.into_terminal(),))
    }
}

#[cfg(test)]
impl<'owner> BoundHandshakeControlSendCoreV1<'owner> {
    pub(super) fn bind_for_model(
        sessions: &'owner mut super::SessionPoolTxLifecycleV1,
        transaction: TerminalizedReplyIdControlSendV1,
    ) -> Self {
        Self {
            sessions,
            transaction,
        }
    }
}

pub(super) fn release_unsequenced_handshake_control(
    bound: BoundReplyIdControlSendLeaseV1,
) -> Result<(), ReplyIdHandshakeInvariantError> {
    let BoundReplyIdControlSendLeaseV1 { authority, lease } = bound;
    let state = authority.state()?;
    let mut sessions = lock_authority_or_shutdown(&state.session_pool_tx, "flow session");
    let result = 'resolved: {
        if sessions.control.control_lease_epoch_exhausted
            || lease.owner.control_lease_epoch != sessions.control.control_lease_epoch
        {
            break 'resolved Ok(());
        }
        if lease.owner.generation_advance {
            let Some(advance) = sessions.pool.upstream_generation_advance.as_mut() else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            if advance.current != lease.owner.session_key {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            }
            let ReplyIdControlSendLeaseV1 { attempt, .. } = lease;
            break 'resolved advance.control.release_unsequenced(attempt);
        }
        if lease.owner.reserve {
            let owner_matches = match sessions.pool.upstream_reserve_handshake.as_ref() {
                Some(owner) => owner.candidate.session_key == lease.owner.session_key,
                None => false,
            };
            if !owner_matches {
                let mut ready = false;
                for session in &sessions.pool.upstream_ready_sessions {
                    if session.session_key == lease.owner.session_key {
                        ready = true;
                        break;
                    }
                }
                break 'resolved if ready {
                    Ok(())
                } else {
                    Err(ReplyIdHandshakeInvariantError)
                };
            }
            let Some(owner) = sessions.pool.upstream_reserve_handshake.as_mut() else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            let ReplyIdControlSendLeaseV1 { attempt, .. } = lease;
            if let Err(error) = owner.candidate.control.release_unsequenced(attempt) {
                break 'resolved Err(error);
            }
            break 'resolved Ok(());
        }
        break 'resolved match &mut sessions.control.upstream_reply_id_handshake {
            ReplyIdHandshake::Pending {
                instance, control, ..
            } if *instance == lease.owner.session_id.get() => {
                let ReplyIdControlSendLeaseV1 { attempt, .. } = lease;
                control.release_unsequenced(attempt)
            }
            ReplyIdHandshake::Committing { instance, .. }
            | ReplyIdHandshake::ManagerPublished { instance, .. }
            | ReplyIdHandshake::Sending { instance, .. }
            | ReplyIdHandshake::AckedRetryable { instance, .. }
            | ReplyIdHandshake::Acked { instance }
                if *instance == lease.owner.session_id.get() =>
            {
                Ok(())
            }
            _ => Err(ReplyIdHandshakeInvariantError),
        };
    };
    sessions.terminal_release();
    result
}

pub(super) fn retry_backoff() -> Duration {
    pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::retry_backoff()
}

#[path = "handshake/expiry.rs"]
mod expiry;
pub(super) use expiry::expire_handshake;
pub(in crate::net::flow_state) use expiry::finish_handshake_for_shutdown;
