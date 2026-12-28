use crate::flow_state::MAX_DRAINING_SESSIONS;
use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::recovery_core::AvailableRecoveryPayloadAttemptV1;
use crate::flow_state::recovery_core::RecoveryResetTransitionV1;
#[cfg(not(test))]
use crate::flow_state::recovery_core::bind_recovery_restart_destination;
#[cfg(test)]
use crate::flow_state::recovery_core::test_support::bind_restart_at;
use crate::flow_state::runtime::FlowAuthorityError;
use crate::flow_state::runtime::FlowMutationError;
use crate::flow_state::runtime::UpstreamSessionRecovery;
use crate::flow_state::runtime::recovery::{BoundUpstreamRecoveryV1, UpstreamRecoveryRequest};
use crate::flow_state::runtime::{
    ReplyIdHandshake, ReplyIdHandshakeBegin, ReplyIdHandshakeInvariantError, upstream_reset_matches,
};
use crate::flow_state::session_state::RecoveryPayloadV1;
use crate::net::framing_shim::ChallengeControl;
use crate::net::framing_shim::RejectedFrameEvidence::Data;
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionId;
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::Instant;

/// At most the initial rejected session and one rejection for each allowed
/// same-generation handoff. Inline storage is charged by the enclosing flow
/// allocation; recovery cannot grow or clone a heap-backed rejection list.
pub(in crate::net::flow_state) struct SameGenerationFallback {
    original_reset: ResetRequired,
    rejected_sessions: [Option<SessionId>; MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 + 1],
    attempts_remaining: usize,
    expires_at: Instant,
}

impl SameGenerationFallback {
    fn new(
        original_reset: ResetRequired,
        ready_target: usize,
        expires_at: Instant,
    ) -> Result<Self, ReplyIdHandshakeInvariantError> {
        if ready_target > MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let mut rejected_sessions = [None; MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 + 1];
        rejected_sessions[0] = Some(original_reset.rejected_session());
        Ok(Self {
            original_reset,
            rejected_sessions,
            attempts_remaining: ready_target,
            expires_at,
        })
    }

    fn rejects(&self, session: SessionId) -> bool {
        self.rejected_sessions.contains(&Some(session))
    }

    fn record_rejection(
        &mut self,
        session: SessionId,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        if self.rejects(session) {
            return Ok(());
        }
        let vacant = self
            .rejected_sessions
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(ReplyIdHandshakeInvariantError)?;
        *vacant = Some(session);
        Ok(())
    }
}

pub(super) fn primary_payload_allows_recovery_handoff(
    handshake: &ReplyIdHandshake,
    rejected_session: SessionId,
) -> bool {
    matches!(
        handshake,
        ReplyIdHandshake::Acked { instance }
            if *instance == rejected_session.get()
    )
}

impl BoundUpstreamRecoveryV1<'_, '_> {
    pub(crate) fn execute(
        self,
    ) -> Result<
        super::UpstreamSessionRecovery,
        super::FlowMutationError<ReplyIdHandshakeInvariantError>,
    > {
        let Self {
            transition,
            request,
        } = self;
        let state = transition.runtime_state();
        let UpstreamRecoveryRequest {
            sequences: upstream_sequences,
            reset,
            expected_ack_destination_id,
            observed_at: now,
            absolute_deadline,
            started_s,
            identity,
        } = request;
        // One active session, the bounded ready pool and one in-flight
        // candidate. This batch never escapes the bound flow transaction.
        let mut retired_sessions = [None; MAX_DRAINING_SESSIONS + 2];
        let result = (|| {
            transition
                .assert_current()
                .map_err(|error| FlowMutationError::Authority(FlowAuthorityError::from(error)))?;
            if let Some(outcome) = state.preflight_upstream_recovery(
                upstream_sequences,
                reset,
                expected_ack_destination_id,
                now,
            )? {
                return Ok(outcome);
            }
            let evidence = super::upstream_data_evidence(upstream_sequences, reset);
            let mut sessions =
                lock_authority_or_shutdown(&state.session_pool_tx, "transmit session pool");
            let result = (|| {
                if !upstream_reset_matches(
                    &sessions,
                    reset,
                    evidence,
                    now,
                    expected_ack_destination_id,
                ) {
                    sessions.reset_responses_ignored =
                        sessions.reset_responses_ignored.saturating_add(1);
                    return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
                }
                let Some(recovery) = sessions.recovery.upstream_recovery_payload.take() else {
                    return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
                };
                let RecoveryPayloadV1 {
                    session,
                    sequence,
                    send,
                } = recovery;
                let send = send.ok_or(ReplyIdHandshakeInvariantError)?;
                let payload = match send.claim_available_payload() {
                    AvailableRecoveryPayloadAttemptV1::Claimed(payload) => payload,
                    AvailableRecoveryPayloadAttemptV1::Unavailable(send) => {
                        let send = match send.defer_reset(reset) {
                            RecoveryResetTransitionV1::Deferred(send) => send,
                            RecoveryResetTransitionV1::Rejected(_) => {
                                return Err(FlowMutationError::Operation(
                                    ReplyIdHandshakeInvariantError,
                                ));
                            }
                        };
                        sessions.recovery.upstream_recovery_payload = Some(RecoveryPayloadV1 {
                            session,
                            sequence,
                            send: Some(send),
                        });
                        return Ok(UpstreamSessionRecovery::Deferred);
                    }
                };
                let rejected_key = sessions
                    .pool
                    .upstream_active_key
                    .filter(|key| key.session_id() == reset.rejected_session())
                    .ok_or(ReplyIdHandshakeInvariantError)?;
                // Recovery handoff publishes Acked for the replacement. It
                // may not overwrite a live primary payload typestate: doing
                // so abandons RetryableHandshakeV1 and loses its packet.
                let primary_payload_is_terminal = primary_payload_allows_recovery_handoff(
                    &sessions.control.upstream_reply_id_handshake,
                    rejected_key.session_id(),
                );
                if !primary_payload_is_terminal {
                    sessions.recovery.upstream_recovery_payload = Some(RecoveryPayloadV1 {
                        session,
                        sequence,
                        send: Some(payload.defer_while_primary_payload_is_live(now)),
                    });
                    return Ok(UpstreamSessionRecovery::Deferred);
                }
                let receiver_generation_matches =
                    reset.receiver_generation() == Some(rejected_key.generation());
                if receiver_generation_matches
                    && sessions
                        .recovery
                        .upstream_same_generation_fallback
                        .is_none()
                {
                    sessions.recovery.upstream_same_generation_fallback =
                        Some(SameGenerationFallback::new(
                            reset,
                            sessions.pool.ready_session_target,
                            absolute_deadline,
                        )?);
                }
                if let Some(fallback) = sessions.recovery.upstream_same_generation_fallback.as_mut()
                    && receiver_generation_matches
                    && now < fallback.expires_at
                    && fallback.attempts_remaining != 0
                {
                    fallback.record_rejection(rejected_key.session_id())?;
                }
                let fallback = sessions.recovery.upstream_same_generation_fallback.as_ref();
                let next_index = receiver_generation_matches
                    .then(|| {
                        sessions
                            .recovery
                            .upstream_same_generation_fallback
                            .as_ref()
                            .is_some_and(|fallback| {
                                now < fallback.expires_at && fallback.attempts_remaining != 0
                            })
                    })
                    .filter(|eligible| *eligible)
                    .and_then(|_| {
                        sessions
                            .pool
                            .upstream_ready_sessions
                            .iter()
                            .enumerate()
                            .filter(|(_, ready)| {
                                ready.session_key.generation() == rejected_key.generation()
                                    && ready.session_key.ordinal() > rejected_key.ordinal()
                                    && !fallback.is_some_and(|fallback| {
                                        fallback.rejects(ready.session_key.session_id())
                                    })
                            })
                            .min_by_key(|(_, ready)| ready.session_key.ordinal())
                            .map(|(index, _)| index)
                    });
                if let Some(index) = next_index {
                    let next = sessions
                        .pool
                        .upstream_ready_sessions
                        .remove(index)
                        .ok_or(ReplyIdHandshakeInvariantError)?;
                    sessions.publish_upstream_pool_change();
                    if let Some(fallback) =
                        sessions.recovery.upstream_same_generation_fallback.as_mut()
                    {
                        fallback.attempts_remaining = fallback.attempts_remaining.saturating_sub(1);
                    }
                    #[cfg(test)]
                    let restart = bind_restart_at(payload, next, &mut sessions, sequence, now);
                    #[cfg(not(test))]
                    let restart = {
                        let destination =
                            bind_recovery_restart_destination(&mut sessions, sequence);
                        payload.bind_restart_system(next, destination)
                    };
                    let _next_session = restart.commit();
                    sessions.reset_responses_accepted =
                        sessions.reset_responses_accepted.saturating_add(1);
                    retired_sessions[0] = Some(rejected_key.session_id());
                    return Ok(UpstreamSessionRecovery::Recovered {
                        handshake: ReplyIdHandshakeBegin::Ignored,
                        sequence_publication: None,
                    });
                }
                let reset = sessions
                    .recovery
                    .upstream_same_generation_fallback
                    .as_ref()
                    .filter(|fallback| now < fallback.expires_at)
                    .map_or(reset, |fallback| fallback.original_reset);
                retired_sessions[0] = Some(rejected_key.session_id());
                for (index, session) in sessions
                    .pool
                    .upstream_ready_sessions
                    .iter()
                    .map(|ready| ready.session_key.session_id())
                    .chain(
                        sessions
                            .pool
                            .upstream_reserve_handshake
                            .iter()
                            .map(|owner| owner.candidate.session_key.session_id()),
                    )
                    .enumerate()
                {
                    *retired_sessions
                        .get_mut(index + 1)
                        .ok_or(ReplyIdHandshakeInvariantError)? = Some(session);
                }
                let replacement = identity.consume();
                let control = sessions
                    .pool
                    .take_control_send(now, absolute_deadline)
                    .map_err(|_| ReplyIdHandshakeInvariantError)?;
                let payload = payload
                    .bind_replacement(reset)
                    .validate(rejected_key)?
                    .into_proxy();
                let buffered_len = payload.payload_len();
                let buffered_trace = payload.trace();
                let invalidated_leases = sessions.invalidate_control_leases();
                sessions.pool.upstream_ready_sessions.clear();
                sessions.pool.synchronized_runway_generation = None;
                sessions.publish_upstream_pool_change();
                sessions
                    .pool
                    .retire_controls_after_lease_invalidation(&invalidated_leases);
                sessions.pool.upstream_draining_sessions.clear();
                sessions.clear_active_recovery_session();
                sessions.recovery.upstream_same_generation_fallback = None;
                sessions.control.upstream_pending_key = Some(replacement);
                sessions.control.upstream_pending_challenge = ChallengeControl::new(
                    expected_ack_destination_id,
                    reset.challenge(),
                    reset.receiver_generation(),
                    Data {
                        session: reset.rejected_session(),
                        sequence: reset.rejected_sequence(),
                    },
                    replacement,
                );
                sessions.pool.upstream_pool_generation = Some(replacement.generation());
                sessions.pool.session_ordinals.reset();
                sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                    expected_ack_destination_id,
                    instance: replacement.session_id().get(),
                    started_s,
                    absolute_deadline,
                    payload,
                    control,
                };
                sessions.metrics.generation_rollovers =
                    sessions.metrics.generation_rollovers.saturating_add(1);
                sessions.reset_responses_accepted =
                    sessions.reset_responses_accepted.saturating_add(1);
                Ok(UpstreamSessionRecovery::Recovered {
                    handshake: ReplyIdHandshakeBegin::Started {
                        expected_ack_destination_id,
                        instance: replacement.session_id().get(),
                        buffered_len,
                        buffered_trace,
                    },
                    sequence_publication: Some(PreparedControlSessionInstallationV1 {
                        session: replacement.session_id(),
                    }),
                })
            })();
            sessions.terminal_release();
            let outcome = result?;
            if matches!(outcome, super::UpstreamSessionRecovery::Recovered { .. }) {
                state
                    .invalidate_flow_authority_under(&transition)
                    .map_err(FlowMutationError::Authority)?;
                // Retire while the exact flow writer still excludes new
                // admission. Callers cannot forget, replace or reorder this
                // part of recovery after the transaction releases its gate.
                retired_sessions.sort_unstable_by_key(|session| session.map(SessionId::get));
                let mut previous = None;
                for session in retired_sessions.into_iter().flatten() {
                    if previous != Some(session) {
                        upstream_sequences.request_outbound_session_retirement(session);
                        previous = Some(session);
                    }
                }
            }
            Ok(outcome)
        })();
        let release = transition
            .cancel_unpublished()
            .map_err(FlowMutationError::Authority);
        match release {
            Err(error) => Err(error),
            Ok(()) => result,
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod recovery_storage_tests {
    use super::SameGenerationFallback;
    use crate::allocation_test_support::count_allocations;
    use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
    use crate::net::framing_shim::{ResetRequired, SessionId};
    use std::num::NonZeroU64;
    use std::time::Instant;

    fn reset() -> ResetRequired {
        ResetRequired::new(
            SessionId::new(1).expect("initial rejected session"),
            7,
            None,
            NonZeroU64::new(1).expect("reset challenge"),
        )
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|recovery-fallback-workspace-capacity-v1"]
    fn fallback_storage_covers_every_configured_reserve_without_heap_growth() {
        let reset = reset();
        let deadline = Instant::now();
        let (_, allocations) = count_allocations(|| {
            for target in 0..=MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 {
                let mut fallback = SameGenerationFallback::new(reset, target, deadline)
                    .expect("validated ready target");
                assert_eq!(fallback.attempts_remaining, target);
                for ordinal in 0..=target {
                    let session = SessionId::new(ordinal as u64 + 1).expect("rejected ID");
                    fallback.record_rejection(session).expect("bounded history");
                    fallback
                        .record_rejection(session)
                        .expect("duplicate is idempotent");
                    assert!(fallback.rejects(session));
                }
                assert_eq!(
                    fallback.rejected_sessions.iter().flatten().count(),
                    target + 1,
                );
            }
        });
        assert_eq!(allocations, 0);
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|recovery-fallback-overflow-no-growth-v1"]
    fn full_fallback_rejects_overflow_without_overwriting_prior_rejections() {
        let target = MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
        let mut fallback = SameGenerationFallback::new(reset(), target, Instant::now())
            .expect("maximum validated ready target");
        for ordinal in 0..=target {
            fallback
                .record_rejection(SessionId::new(ordinal as u64 + 1).expect("rejected ID"))
                .expect("full bounded history");
        }
        let before = fallback.rejected_sessions;
        let extra = SessionId::new(target as u64 + 2).expect("overflow ID");
        let (result, allocations) = count_allocations(|| fallback.record_rejection(extra));
        assert!(result.is_err());
        assert_eq!(fallback.rejected_sessions, before);
        assert!(!fallback.rejects(extra));
        assert_eq!(allocations, 0);
        assert!(SameGenerationFallback::new(reset(), target + 1, Instant::now()).is_err());
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod recovery_handoff_loom {
    use super::primary_payload_allows_recovery_handoff;
    use crate::flow_state::ReplyIdHandshake;
    use crate::net::framing_shim::SessionId;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::thread;

    fn check_handoff(weakened: bool) {
        loom::model(move || {
            let terminal = Arc::new(AtomicBool::new(false));
            let publisher = Arc::clone(&terminal);
            let writer = thread::spawn(move || publisher.store(true, Ordering::Release));
            let reader = thread::spawn(move || {
                let session = SessionId::new(71).unwrap();
                let observed = if terminal.load(Ordering::Acquire) {
                    ReplyIdHandshake::Acked {
                        instance: session.get(),
                    }
                } else {
                    ReplyIdHandshake::NotRequired
                };
                let allowed =
                    weakened || primary_payload_allows_recovery_handoff(&observed, session);
                if allowed && !matches!(observed, ReplyIdHandshake::Acked { .. }) {
                    panic!("recovery handoff overwrote a live primary payload");
                }
            });
            writer.join().unwrap();
            reader.join().unwrap();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|recovery-primary-payload-handoff|WORKER-PACKET-FINALITY-001|production-core|loom|net::flow_state::runtime::recovery_execution::recovery_handoff_loom::recovery_handoff_waits_for_primary_payload_terminal"]
    fn recovery_handoff_waits_for_primary_payload_terminal() {
        check_handoff(false);
    }

    #[test]
    #[should_panic(expected = "recovery handoff overwrote a live primary payload")]
    #[doc = "pkthere-evidence|recovery-primary-payload-handoff-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|net::flow_state::runtime::recovery_execution::recovery_handoff_loom::weakened_recovery_handoff_overwrites_live_primary_payload"]
    fn weakened_recovery_handoff_overwrites_live_primary_payload() {
        check_handoff(true);
    }
}
