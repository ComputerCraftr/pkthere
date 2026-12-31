use super::{
    BufferedPayload, FlowRuntimeState, ReplyIdHandshakeAck, ReplyIdHandshakeBegin, ack_for_test,
    buffered_payload,
};
use crate::cli::SupportedProtocol;
use crate::net::framing_shim::SessionId;
use crate::net::payload::PayloadEvent;
use std::time::{Duration, Instant};

#[doc = "evidence: payload-copy-critical-retry"]
#[test]
fn transmit_rekey_retains_triggering_payload_and_rejects_a_second_buffer() {
    let state = FlowRuntimeState::new();
    let old_session = SessionId::new(41).expect("old session");
    let new_session = SessionId::new(42).expect("new session");
    state.begin_upstream_reply_id_handshake(
        2002,
        old_session.get(),
        1,
        buffered_payload(b"initial"),
    );
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, old_session.get())
    else {
        panic!("activate old transmit session");
    };
    let initial = state
        .commit_upstream_reply_id_handshake(token)
        .expect("lease initial payload");
    assert_eq!(initial.payload_len(), 7);
    assert!(
        !state
            .complete_upstream_reply_id_payload_send(initial)
            .expect("complete initial payload")
    );

    let triggering = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"rekey-first");
    let (rekey_begin, payload_copies) =
        crate::allocation_test_support::count_payload_copies(|| {
            state.begin_upstream_rekey_from_event(
                old_session,
                new_session,
                2002,
                2,
                Instant::now() + Duration::from_secs(10),
                &triggering,
                None,
                Instant::now(),
            )
        });
    assert_eq!(payload_copies, 1);
    assert!(matches!(
        rekey_begin,
        Ok(ReplyIdHandshakeBegin::Started {
            instance,
            buffered_len: 11,
            ..
        }) if instance == new_session.get()
    ));
    assert_eq!(state.upstream_session_id(), None);

    let later = state.begin_upstream_reply_id_handshake(
        2002,
        new_session.get(),
        3,
        buffered_payload(b"must-not-replace"),
    );
    assert!(matches!(
        later,
        ReplyIdHandshakeBegin::PendingReused {
            buffered_len: 11,
            ..
        }
    ));

    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, new_session.get())
    else {
        panic!("activate rekey candidate");
    };
    let retained = state
        .commit_upstream_reply_id_handshake(token)
        .expect("candidate ACK releases triggering payload");
    assert!(matches!(
        retained.as_event(),
        PayloadEvent::UserPayload { bytes, .. } if bytes == b"rekey-first"
    ));
    let retained_storage = retained.payload().clone();
    let (released, failure_copies) = crate::allocation_test_support::count_payload_copies(|| {
        state
            .release_upstream_reply_id_payload_send(retained)
            .expect("failed critical send restores the retained payload")
    });
    assert!(!released);
    assert_eq!(failure_copies, 0);
    let (retry, retry_copies) = crate::allocation_test_support::count_payload_copies(|| {
        state
            .lease_due_upstream_reply_id_payload(Instant::now() + Duration::from_secs(1))
            .expect("critical payload retry remains available")
    });
    assert_eq!(retry_copies, 0);
    assert!(retry.payload().shares_payload_storage(&retained_storage));
    assert!(
        !state
            .complete_upstream_reply_id_payload_send(retry)
            .expect("complete critical payload retry")
    );
}

#[test]
fn cadence_triggered_rekey_buffers_only_candidate_session_control_work() {
    let state = FlowRuntimeState::new();
    let old_session = SessionId::new(51).expect("old session");
    let new_session = SessionId::new(52).expect("new session");
    state.begin_upstream_reply_id_handshake(
        2002,
        old_session.get(),
        1,
        buffered_payload(b"initial"),
    );
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, old_session.get())
    else {
        panic!("activate old transmit session");
    };
    let initial = state
        .commit_upstream_reply_id_handshake(token)
        .expect("lease initial payload");
    assert!(
        !state
            .complete_upstream_reply_id_payload_send(initial)
            .expect("complete initial payload")
    );

    let cadence = PayloadEvent::cadence_packet(1001, 0, new_session);
    let buffered = BufferedPayload::from_event(&cadence, None);
    assert!(matches!(
        state.begin_upstream_rekey(
            &crate::net::icmp_sequence::SharedIcmpSequenceState::new(),
            old_session,
            new_session,
            2002,
            2,
            Instant::now() + Duration::from_secs(10),
            &mut Some(buffered),
        ),
        Ok(ReplyIdHandshakeBegin::Started {
            instance,
            buffered_len: 0,
            ..
        }) if instance == new_session.get()
    ));
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, new_session.get())
    else {
        panic!("activate cadence rekey candidate");
    };
    let retained = state
        .commit_upstream_reply_id_handshake(token)
        .expect("cadence candidate retained");
    assert!(matches!(
        retained.as_event(),
        PayloadEvent::CadencePacket { icmp, .. } if icmp.session_id() == new_session
    ));
}

#[test]
fn fallback_rekey_and_reserve_ack_have_one_generation_winner() {
    use crate::net::icmp_sequence::{SharedIcmpSequenceState, install_outbound_request_session};
    for ack_first in [true, false] {
        let state = FlowRuntimeState::new();
        super::activate_upstream_session(&state, 41);
        let active = state.upstream_session_id().unwrap();
        let replacement = SessionId::new(42).unwrap();
        let sequences = SharedIcmpSequenceState::new();
        let mut cache = sequences.cache();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3);
        state
            .maintain_upstream_session_pool_until(&sequences, 2002, now, deadline)
            .unwrap();
        let lease = state.lease_due_upstream_reply_id_negotiation(now).unwrap();
        let reserve = lease.session_id;
        for id in [active, reserve] {
            install_outbound_request_session(&sequences, &mut cache, id).unwrap();
        }
        state
            .record_upstream_negotiation_sequence(&lease, 3)
            .unwrap();
        state.complete_upstream_reply_id_negotiation_send(lease, 3, true, now);
        assert_eq!(
            state.handoff_upstream_session(active, deadline).unwrap(),
            None
        );
        let mut payload = Some(buffered_payload(b"retain through handoff"));
        if ack_first {
            assert!(matches!(
                state.ack_upstream_reply_id_handshake(2002, reserve.get(), 3, None),
                ReplyIdHandshakeAck::ReserveReady { .. }
            ));
        }
        let outcome = state
            .begin_upstream_rekey(
                &sequences,
                active,
                replacement,
                2002,
                2,
                deadline,
                &mut payload,
            )
            .unwrap();
        if ack_first {
            assert_eq!(outcome, ReplyIdHandshakeBegin::Ignored);
            assert!(payload.is_some());
            assert!(
                sequences
                    .remaining_outbound_sequences([active, reserve])
                    .is_some()
            );
            assert_eq!(
                state.handoff_upstream_session(active, deadline).unwrap(),
                Some(reserve)
            );
        } else {
            assert!(outcome.should_send_control());
            assert!(payload.is_none());
            assert!(matches!(
                state.ack_upstream_reply_id_handshake(2002, reserve.get(), 3, None),
                ReplyIdHandshakeAck::Ignored(_)
            ));
            for id in [active, reserve] {
                assert_eq!(sequences.remaining_outbound_sequences([id]), None);
            }
            assert_eq!(state.session_pool_snapshot().pool.ready, 0);
            // Only the new primary negotiation remains, with the original packet.
            assert_eq!(state.session_pool_snapshot().pool.negotiating, 1);
            let ReplyIdHandshakeAck::Matched { token, .. } =
                ack_for_test(&state, 2002, replacement.get())
            else {
                panic!("replacement ACK must own the retained packet");
            };
            let retained = state.commit_upstream_reply_id_handshake(token).unwrap();
            assert!(
                matches!(retained.as_event(), PayloadEvent::UserPayload {bytes, ..} if bytes == b"retain through handoff")
            );
            assert!(
                !state
                    .complete_upstream_reply_id_payload_send(retained)
                    .unwrap()
            );
            assert_eq!(state.session_pool_snapshot().pool.negotiating, 0);
            assert_eq!(state.maintain_upstream_session_pool(2002).unwrap(), 1);
            let next = state
                .lease_due_upstream_reply_id_negotiation(Instant::now())
                .unwrap();
            assert_eq!(next.session_key.ordinal(), 1);
            state
                .release_unsequenced_upstream_negotiation(&sequences, next, Instant::now())
                .unwrap();
        }
    }
}
