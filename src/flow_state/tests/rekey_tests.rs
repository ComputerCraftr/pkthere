use super::{
    BufferedPayload, FlowRuntimeStateV1, ReplyIdHandshakeAck, ReplyIdHandshakeBegin, ack_for_test,
    buffered_payload,
};
use crate::allocation_test_support::count_payload_copies;
use crate::cli::SupportedProtocol;
use crate::flow_state::UpstreamRekeyEventV1;
use crate::net::framing_shim::SessionId;
use crate::net::payload::PayloadEvent;
use crate::worker_support::test_support::resolve_reply_payload_for_test;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|payload-copy-critical-retry|PAYLOAD-COPY-001|production-core|native|net::flow_state::tests::rekey_tests::transmit_rekey_retains_triggering_payload_and_rejects_a_second_buffer"]
fn transmit_rekey_retains_triggering_payload_and_rejects_a_second_buffer() {
    let state = FlowRuntimeStateV1::new();
    let old_session = SessionId::new(41).expect("old session");
    let new_session = SessionId::new(42).expect("new session");
    state
        .begin_upstream_reply_id_handshake(2002, old_session.get(), 1, buffered_payload(b"initial"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, old_session.get())
    else {
        panic!("activate old transmit session");
    };
    let initial = state
        .commit_upstream_reply_id_handshake(token)
        .expect("lease initial payload");
    assert_eq!(initial.payload_len(), 0);
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(initial, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );

    let triggering = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"rekey-first");
    let (rekey_begin, payload_copies) = count_payload_copies(|| {
        state.begin_upstream_rekey_from_event(UpstreamRekeyEventV1 {
            old_session_id: old_session,
            new_session_id: new_session,
            expected_ack_destination_id: 2002,
            started_s: 2,
            absolute_deadline: Instant::now() + Duration::from_secs(10),
            event: &triggering,
            trace: None,
            received_at: Instant::now(),
        })
    });
    assert_eq!(payload_copies, 1);
    assert!(matches!(
        rekey_begin,
        Ok(ReplyIdHandshakeBegin::Started {
            instance,
            buffered_len: 0,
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
            buffered_len: 0,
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
    assert_eq!(retained.payload_len(), 0);
    let (disposition, failure_copies) =
        count_payload_copies(|| resolve_reply_payload_for_test(retained, false));
    assert_eq!(
        disposition,
        crate::flow_state::ReplyPayloadDisposition::FailedRetryable
    );
    assert_eq!(failure_copies, 0);
    let (retry, retry_copies) = count_payload_copies(|| {
        state
            .take_due_upstream_reply_payload_send_control_plane(
                Instant::now() + Duration::from_secs(1),
            )
            .expect("critical payload retry remains available")
    });
    assert_eq!(retry_copies, 0);
    assert_eq!(retry.payload_len(), 0);
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(retry, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );
}

#[test]
fn cadence_triggered_rekey_buffers_only_candidate_session_control_work() {
    let state = FlowRuntimeStateV1::new();
    let old_session = SessionId::new(51).expect("old session");
    let new_session = SessionId::new(52).expect("new session");
    state
        .begin_upstream_reply_id_handshake(2002, old_session.get(), 1, buffered_payload(b"initial"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, old_session.get())
    else {
        panic!("activate old transmit session");
    };
    let initial = state
        .commit_upstream_reply_id_handshake(token)
        .expect("lease initial payload");
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(initial, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );

    let cadence = PayloadEvent::cadence_packet(1001, 0, new_session);
    let buffered = BufferedPayload::from_event(&cadence, None);
    assert!(matches!(
        state.begin_upstream_rekey(
            old_session,
            new_session,
            2002,
            2,
            Instant::now() + Duration::from_secs(10),
            buffered,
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
    assert_eq!(retained.payload_len(), 0);
}
