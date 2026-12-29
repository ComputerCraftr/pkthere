use super::tests::activate_upstream_session;
use super::{FlowRuntimeState, ReplyIdControlSendCompletion, ReplyIdHandshakeAck};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

#[test]
fn ordinal_headroom_starts_background_generation_rollover_without_wrapping() {
    let state = FlowRuntimeState::with_session_pool_size(1);
    activate_upstream_session(&state, 17);
    let active_generation = state
        .sessions
        .lock()
        .unwrap()
        .upstream_pool
        .upstream_active_key
        .expect("active key")
        .generation();
    {
        let mut sessions = state.sessions.lock().unwrap();
        sessions.upstream_pool.next_session_ordinal =
            u32::MAX - super::MAX_RECEIVE_SESSION_CANDIDATES as u32 + 2;
    }
    assert_eq!(
        state
            .maintain_upstream_session_pool(2002)
            .expect("ordinal headroom starts generation authorization"),
        1
    );
    let sessions = state.sessions.lock().unwrap();
    assert!(sessions.upstream_pool.upstream_reserve_handshake.is_none());
    let rollover = sessions
        .upstream_pool
        .upstream_generation_advance
        .as_ref()
        .expect("generation advance is staged");
    assert_eq!(rollover.proposed_key.ordinal(), 0);
    assert_ne!(rollover.proposed_key.generation(), active_generation);
    assert_eq!(
        sessions.upstream_pool.next_session_ordinal,
        u32::MAX - super::MAX_RECEIVE_SESSION_CANDIDATES as u32 + 2
    );
}

#[test]
fn pre_deadline_generation_ack_survives_concurrent_expiry_maintenance() {
    let state = FlowRuntimeState::with_session_pool_size(1);
    activate_upstream_session(&state, 17);
    {
        let mut sessions = state.sessions.lock().unwrap();
        sessions.upstream_pool.next_session_ordinal = u32::MAX;
    }
    let now = Instant::now();
    let deadline = now + Duration::from_millis(500);
    state
        .maintain_upstream_session_pool_until(
            &crate::net::icmp_sequence::SharedIcmpSequenceState::new(),
            2002,
            now,
            deadline,
        )
        .expect("stage generation advance");
    let lease = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .expect("lease generation advance");
    let crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance(advance) = lease.control
    else {
        panic!("expected generation advance");
    };
    state
        .record_upstream_negotiation_sequence(&lease, 31)
        .expect("record generation sequence");
    state.complete_upstream_reply_id_negotiation_send(lease, 31, true, now);
    let observed_at = now;
    let observation = state
        .reserve_control_observation(0, state.flow_epoch(), false)
        .expect("reserve pre-deadline generation ACK")
        .observe(observed_at)
        .finish(Some(super::ControlTransactionKey::new(
            state.flow_epoch(),
            false,
            None,
            crate::net::payload::IcmpPayloadMeta::new_control(
                2002,
                2002,
                31,
                crate::net::framing_shim::IcmpTunnelControl::GenerationAdvanceAck(advance),
            ),
        )))
        .expect("announce exact pre-deadline generation ACK")
        .expect("generation ACK needs a control observation");
    state
        .maintain_upstream_session_pool_until(
            &crate::net::icmp_sequence::SharedIcmpSequenceState::new(),
            2002,
            deadline + Duration::from_secs(1),
            deadline + Duration::from_secs(2),
        )
        .expect("maintenance retains observed generation transaction");
    assert!(
        state
            .accept_upstream_generation_advance_ack(
                advance,
                31,
                observed_at,
                observed_at + Duration::from_secs(1),
            )
            .expect("accept generation ACK observed before deadline")
    );
    drop(observation);
}

#[test]
fn handoff_fences_old_generation_advance_before_issuing_a_new_lease() {
    let state = FlowRuntimeState::with_session_pool_size(2);
    activate_upstream_session(&state, 17);
    let active = state.upstream_session_id().unwrap();
    state.maintain_upstream_session_pool(2002).unwrap();
    let candidate = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    let next = candidate.session_id;
    state
        .record_upstream_negotiation_sequence(&candidate, 4)
        .unwrap();
    state.complete_upstream_reply_id_negotiation_send(candidate, 4, true, Instant::now());
    assert!(matches!(
        state.ack_upstream_reply_id_handshake(2002, next.get(), 4, None),
        ReplyIdHandshakeAck::ReserveReady { .. }
    ));
    state
        .sessions
        .lock()
        .unwrap()
        .upstream_pool
        .next_session_ordinal = u32::MAX;
    state.maintain_upstream_session_pool(2002).unwrap();
    let old = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    let crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance(advance) = old.control
    else {
        panic!("expected an advance for the exhausted session");
    };
    state.record_upstream_negotiation_sequence(&old, 5).unwrap();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(3);
    assert_eq!(
        state.handoff_upstream_session(active, deadline).unwrap(),
        Some(next)
    );
    assert!(
        !state
            .accept_upstream_generation_advance_ack(advance, 5, now, deadline)
            .unwrap()
    );
    assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 1);
    let fresh = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    assert_eq!(fresh.session_id, next);
    state
        .record_upstream_negotiation_sequence(&fresh, 5)
        .unwrap();
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(old, 5, true, now),
        ReplyIdControlSendCompletion::ResetWon
    );
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(fresh, 5, true, now),
        ReplyIdControlSendCompletion::RetryScheduled
    );
}

#[test]
fn conflicting_rollover_candidate_retries_with_receiver_challenge() {
    let state = FlowRuntimeState::with_session_pool_size(3);
    activate_upstream_session(&state, 17);
    assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 1);
    let older = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    let older_id = older.session_id;
    state
        .record_upstream_negotiation_sequence(&older, 3)
        .unwrap();
    state.complete_upstream_reply_id_negotiation_send(older, 3, true, Instant::now());
    assert!(matches!(
        state.ack_upstream_reply_id_handshake(2002, older_id.get(), 3, None),
        ReplyIdHandshakeAck::ReserveReady { .. }
    ));
    let active_generation = state
        .sessions
        .lock()
        .unwrap()
        .upstream_pool
        .upstream_active_key
        .expect("active key")
        .generation();
    {
        let mut sessions = state.sessions.lock().unwrap();
        sessions.upstream_pool.next_session_ordinal = u32::MAX;
    }
    state
        .maintain_upstream_session_pool(2002)
        .expect("start rollover");
    let advance_lease = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .expect("generation advance lease");
    let crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance(advance) =
        advance_lease.control
    else {
        panic!("rollover starts with GenerationAdvance");
    };
    state
        .record_upstream_negotiation_sequence(&advance_lease, 7)
        .expect("record generation advance");
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(advance_lease, 7, true, Instant::now(),),
        ReplyIdControlSendCompletion::RetryScheduled
    );
    let now = Instant::now();
    assert!(
        state
            .accept_upstream_generation_advance_ack(advance, 7, now, now + Duration::from_secs(3),)
            .expect("accept generation advance ACK")
    );
    assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 0);
    let conflicting = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .expect("authorized ordinal-zero negotiation");
    let conflicting_session_key = conflicting.session_key;
    state
        .record_upstream_negotiation_sequence(&conflicting, 8)
        .expect("record conflicting negotiate");
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(conflicting, 8, true, Instant::now(),),
        ReplyIdControlSendCompletion::RetryScheduled
    );

    let sequences = crate::net::icmp_sequence::SharedIcmpSequenceState::new();
    crate::net::icmp_sequence::install_outbound_request_session(
        &sequences,
        &mut sequences.cache(),
        conflicting_session_key.session_id(),
    )
    .unwrap();
    let challenge = NonZeroU64::new(91).expect("nonzero challenge");
    let reset = crate::net::framing_shim::ResetRequired::for_evidence(
        crate::net::framing_shim::RejectedFrameEvidence::Negotiate {
            candidate: conflicting_session_key,
            sequence: 8,
        },
        Some(active_generation),
        challenge,
    );
    assert!(
        state
            .accept_upstream_rollover_challenge(
                &sequences,
                reset,
                2002,
                now,
                now + Duration::from_secs(3),
            )
            .expect("accept rollover challenge")
    );
    assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 0);
    assert_eq!(
        sequences.remaining_outbound_sequences([conflicting_session_key.session_id()]),
        None
    );
    let challenged = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .expect("challenge-authorized lease");
    assert_ne!(challenged.session_key, conflicting_session_key);
    let challenged_session_key = challenged.session_key;
    assert_eq!(challenged.session_key.ordinal(), 0);
    assert_eq!(challenged.reset_challenge, challenge.get());
    state
        .record_upstream_negotiation_sequence(&challenged, 9)
        .expect("record challenged negotiate");
    state.complete_upstream_reply_id_negotiation_send(challenged, 9, true, Instant::now());
    assert!(matches!(
        state.ack_upstream_reply_id_handshake_key(
            2002,
            challenged_session_key,
            9,
            challenge.get(),
            Instant::now(),
            None,
        ),
        ReplyIdHandshakeAck::ReserveReady { .. }
    ));
    assert_eq!(state.upstream_session_id().map(|id| id.get()), Some(17));
    assert_eq!(state.session_pool_snapshot().pool.ready, 2);
    let mut current = state.upstream_session_id().unwrap();
    for expected in [older_id, challenged_session_key.session_id()] {
        assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 0);
        current = state
            .handoff_upstream_session(current, now + Duration::from_secs(3))
            .unwrap()
            .unwrap();
        assert_eq!(current, expected);
    }
    assert_eq!(
        state.session_pool_snapshot().metrics.generation_rollovers,
        1
    );
    assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 1);
    let following = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    assert_eq!(
        following.session_key.generation(),
        challenged_session_key.generation()
    );
    assert_eq!(following.session_key.ordinal(), 1);
    state
        .release_unsequenced_upstream_negotiation(&sequences, following, Instant::now())
        .unwrap();
}

#[test]
fn generation_ack_before_send_completion_cannot_mutate_the_recycled_control() {
    let state = FlowRuntimeState::with_session_pool_size(1);
    activate_upstream_session(&state, 17);
    state
        .sessions
        .lock()
        .unwrap()
        .upstream_pool
        .next_session_ordinal = u32::MAX;
    state.maintain_upstream_session_pool(2002).unwrap();
    let now = Instant::now();
    let lease = state.lease_due_upstream_reply_id_negotiation(now).unwrap();
    let crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance(advance) = lease.control
    else {
        panic!("expected generation advance");
    };
    state
        .record_upstream_negotiation_sequence(&lease, 1)
        .unwrap();
    assert!(
        state
            .accept_upstream_generation_advance_ack(advance, 1, now, now + Duration::from_secs(1))
            .unwrap()
    );
    let next = state.lease_due_upstream_reply_id_negotiation(now).unwrap();
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(lease, 1, true, now),
        ReplyIdControlSendCompletion::ResetWon
    );
    assert_eq!(next.session_key.generation(), advance.proposed_generation());
    state
        .record_upstream_negotiation_sequence(&next, 1)
        .unwrap();
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(next, 1, true, now),
        ReplyIdControlSendCompletion::RetryScheduled
    );
}

#[test]
fn cross_generation_handoff_fences_in_flight_old_generation_reserve_retry() {
    use crate::net::icmp_sequence::{SharedIcmpSequenceState, install_outbound_request_session};

    let state = FlowRuntimeState::with_session_pool_size(2);
    activate_upstream_session(&state, 17);
    let active = state.upstream_session_id().unwrap();
    let sequences = SharedIcmpSequenceState::new();
    let mut cache = sequences.cache();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(3);

    assert_eq!(
        state
            .maintain_upstream_session_pool_until(&sequences, 2002, now, deadline)
            .unwrap(),
        1
    );
    let old_retry = state.lease_due_upstream_reply_id_negotiation(now).unwrap();
    let old_reserve_id = old_retry.session_id;
    install_outbound_request_session(&sequences, &mut cache, old_reserve_id).unwrap();

    let next_gen = crate::net::framing_shim::SessionKey::new(
        2,
        0,
        crate::net::framing_shim::SessionId::new(29).unwrap(),
    )
    .unwrap();
    {
        let mut sessions = state.sessions.lock().unwrap();
        sessions
            .upstream_pool
            .upstream_ready_sessions
            .push_back(super::ReadySession {
                session_key: next_gen,
            });
    }

    assert_eq!(
        state.handoff_upstream_session(active, deadline).unwrap(),
        Some(next_gen.session_id())
    );
    assert_eq!(
        state
            .record_upstream_negotiation_sequence(&old_retry, 7)
            .expect("fenced old-generation reserve retry must not report invariant corruption"),
        super::ReplyIdControlSequenceRecord::ResetWon
    );
    state
        .release_unsequenced_upstream_negotiation(&sequences, old_retry, Instant::now())
        .expect("fenced old-generation reserve retry must release cleanly");
    assert_eq!(
        sequences.remaining_outbound_sequences([old_reserve_id]),
        None,
        "fenced old-generation reserve retry must retire its orphaned transmit window"
    );

    assert_eq!(
        state
            .maintain_upstream_session_pool_until(&sequences, 2002, now, deadline)
            .unwrap(),
        1
    );
    let fresh = state.lease_due_upstream_reply_id_negotiation(now).unwrap();
    assert_eq!(fresh.session_key.generation(), next_gen.generation());
    state
        .record_upstream_negotiation_sequence(&fresh, 1)
        .unwrap();
    assert_eq!(
        state.complete_upstream_reply_id_negotiation_send(fresh, 1, true, now),
        ReplyIdControlSendCompletion::RetryScheduled
    );
}

#[test]
fn stale_control_completion_after_reset_does_not_steal_new_flow_deferred_reset() {
    use crate::cli::SupportedProtocol;
    use crate::net::framing_shim::{RejectedFrameEvidence, ResetRequired, SessionId, SessionKey};
    use crate::net::icmp_sequence::SharedIcmpSequenceState;
    use crate::net::payload::{BufferedPayload, PayloadEvent};

    let state = FlowRuntimeState::new();
    let sequences = SharedIcmpSequenceState::new();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(3);
    let reused_key = SessionKey::initial(SessionId::new(404).unwrap()).unwrap();
    let payload = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"reused");

    state.begin_upstream_reply_id_handshake_with_key(
        2002,
        reused_key,
        1,
        deadline,
        BufferedPayload::from_event(&payload, None),
    );
    let stale_lease = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    state
        .record_upstream_negotiation_sequence(&stale_lease, 0)
        .unwrap();

    // Reset the flow and start a new handshake reusing the same session ID and sequence.
    assert!(state.reset().is_some());
    state.begin_upstream_reply_id_handshake_with_key(
        2002,
        reused_key,
        2,
        deadline,
        BufferedPayload::from_event(&payload, None),
    );
    let live_lease = state
        .lease_due_upstream_reply_id_negotiation(Instant::now())
        .unwrap();
    state
        .record_upstream_negotiation_sequence(&live_lease, 0)
        .unwrap();
    let reset = ResetRequired::for_evidence(
        RejectedFrameEvidence::Negotiate {
            candidate: reused_key,
            sequence: 0,
        },
        None,
        NonZeroU64::new(99).unwrap(),
    );
    assert!(
        state
            .accept_upstream_rollover_challenge(&sequences, reset, 2002, now, deadline)
            .unwrap()
    );
    assert_eq!(
        state.try_complete_upstream_reply_id_negotiation_send_with_deferred(
            stale_lease,
            0,
            true,
            now
        ),
        (Ok(ReplyIdControlSendCompletion::ResetWon), None)
    );
    let (live_completion, live_deferred) = state
        .try_complete_upstream_reply_id_negotiation_send_with_deferred(live_lease, 0, true, now);
    assert_eq!(
        live_completion,
        Ok(ReplyIdControlSendCompletion::RetryScheduled)
    );
    assert!(matches!(
        live_deferred,
        Some(super::DeferredPeerControl::ResetRequired { control, .. }) if control == reset
    ));
}
