use super::{
    FlowRuntimeStateV1, PacketTraceId, ReplyIdHandshakeAck, ReplyIdHandshakeAckIgnored,
    ReplyIdHandshakeBegin, SessionId, SessionKey, buffered_payload, observe_handshake_ack_for_test,
    pending_client_lock, send_handshake_control_for_test,
};
use crate::allocation_test_support::count_payload_copies;
use crate::flow_state::publish_control_observation_fixture_v1;
use crate::flow_state::send_due_control_at;
use crate::flow_state::tests::ControlTransactionKeyV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::test_support::resolve_reply_payload_for_test;
use std::time::{Duration, Instant};

#[test]
fn reply_id_handshake_reports_ack_after_completion_as_already_acked() {
    const INSTANCE: u64 = 23;
    let state = FlowRuntimeStateV1::new();
    assert!(matches!(
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"first")),
        ReplyIdHandshakeBegin::Started { .. }
    ));
    let sequence = send_handshake_control_for_test(&state);
    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence)
    else {
        panic!("matching ACK enters commit");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching send lease");
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(payload, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::AlreadyAcked { .. })
    ));
}

#[test]
fn old_session_ack_cannot_complete_reused_ids() {
    const CURRENT_INSTANCE: u64 = 31;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, CURRENT_INSTANCE, 1, buffered_payload(b"current"))
        .assert_started_for_test();

    let sequence = send_handshake_control_for_test(&state);
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 2002, CURRENT_INSTANCE - 1, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongInstance {
            expected_instance: CURRENT_INSTANCE,
            observed_instance: 30,
            ..
        })
    ));
    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, CURRENT_INSTANCE, sequence)
    else {
        panic!("current handshake instance must still be pending");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("current ACK leases current payload");
    assert_eq!(payload.payload_len(), 0);
}

#[test]
fn full_session_key_prevents_stale_generation_ack_with_reused_session_id() {
    let state = FlowRuntimeStateV1::new();
    let session_id = SessionId::new(31).expect("test session");
    let current_key = SessionKey::new(2, 0, session_id).expect("current key");
    let stale_key = SessionKey::new(1, 0, session_id).expect("stale key");
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            current_key,
            1,
            Instant::now() + Duration::from_secs(10),
            buffered_payload(b"current"),
        )
        .assert_started_for_test();
    let exchange = send_due_control_at(&state, Instant::now());
    let sequence = exchange.sequence();

    assert!(matches!(
        state.ack_upstream_reply_id_handshake_key_fixture_v1(
            2002,
            stale_key,
            sequence,
            1,
            Instant::now(),
            None,
        ),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongInstance { .. })
    ));
    assert!(matches!(
        state.ack_upstream_reply_id_handshake_key_fixture_v1(
            2002,
            current_key,
            sequence,
            0,
            Instant::now(),
            None,
        ),
        ReplyIdHandshakeAck::Matched { .. }
    ));
}
#[test]
#[doc = "pkthere-evidence|payload-copy-initial-handshake|PAYLOAD-COPY-001|production-core|native|net::flow_state::tests::handshake_completion::send_failure_retries_from_internal_state_without_duplicate_ack"]
fn send_failure_retries_from_internal_state_without_duplicate_ack() {
    const INSTANCE: u64 = 33;
    let state = FlowRuntimeStateV1::new();
    let (buffered, initial_copies) = count_payload_copies(|| buffered_payload(b"retry-send"));
    assert_eq!(initial_copies, 1);
    let (_, handshake_store_copies) = count_payload_copies(|| {
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered)
    });
    assert_eq!(handshake_store_copies, 0);
    let sequence = send_handshake_control_for_test(&state);
    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence)
    else {
        panic!("ACK starts commit");
    };
    let first_attempt = state
        .commit_upstream_reply_id_handshake(token)
        .expect("commit retains the buffered payload");
    assert_eq!(first_attempt.payload_len(), 0);
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::CommitInProgress { .. })
    ));
    let (disposition, failure_copies) =
        count_payload_copies(|| resolve_reply_payload_for_test(first_attempt, false));
    assert_eq!(
        disposition,
        crate::flow_state::ReplyPayloadDisposition::FailedRetryable
    );
    assert_eq!(failure_copies, 0);
    let admitted = state.admission_snapshot();
    assert!(admitted.upstream_reply_id_acked);
    assert!(
        admitted.upstream_handshake_deadline.is_none(),
        "an ACKed payload retry owns its own terminal schedule and cannot become an idle-watchdog deadline"
    );
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::AlreadyAcked { .. })
    ));

    let now = Instant::now();
    let mut reserve_transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        state
            .begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(1),)
            .execute(&mut reserve_transport)
            .expect("publication-complete payload retry permits reserve maintenance"),
        1
    );

    let (retry, retry_copies) = count_payload_copies(|| {
        state
            .take_due_upstream_reply_payload_send_control_plane(
                Instant::now() + Duration::from_secs(1),
            )
            .expect("internal retry leases the retained payload")
    });
    assert_eq!(retry_copies, 0);
    assert_eq!(retry.payload_len(), 0);
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(retry, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );
}

#[test]
fn unlocked_pending_client_negotiation_expires_without_deadline_refresh() {
    let state = FlowRuntimeStateV1::new();
    let candidate = pending_client_lock();
    let first_trace = PacketTraceId {
        worker_id: 0,
        c2u: true,
        packet_id: 1,
    };
    let duplicate_trace = PacketTraceId {
        packet_id: 2,
        ..first_trace
    };
    assert_eq!(
        state
            .set_pending_icmp_client_lock(candidate, first_trace, 7)
            .expect("first negotiation"),
        super::PendingIcmpClientLockSet::Started
    );
    assert_eq!(
        state
            .set_pending_icmp_client_lock(candidate, duplicate_trace, 8)
            .expect("duplicate negotiation"),
        super::PendingIcmpClientLockSet::Reused
    );
    assert!(!state.is_locked());

    let expired = state
        .expire_pending_icmp_client_lock(Instant::now() + Duration::from_secs(11))
        .expect("original pending deadline expires while unlocked");
    assert_eq!(expired.started_s, 1);
    assert_eq!(expired.trace, first_trace);
    assert_eq!(
        crate::flow_state::pending_icmp_client_lock_for_test(&state),
        None
    );
}

#[test]
#[doc = "pkthere-evidence|observation-exact-binding|ICMP-OBS-BINDING-001|production-core|native|net::flow_state::tests::handshake_completion::only_the_exact_pending_client_control_transaction_can_delay_expiry"]
fn only_the_exact_pending_client_control_transaction_can_delay_expiry() {
    const EXPECTED_SEQUENCE: u16 = 17;
    let exercise = |observed_sequence, should_block| {
        let state = FlowRuntimeStateV1::with_handshake_timeout_for_test(Duration::from_millis(10));
        let candidate = pending_client_lock();
        let inbound = candidate
            .listener_flow
            .inbound
            .expect("test pending flow has an inbound tuple");
        let observed_at = Instant::now();
        let deadline = observed_at + Duration::from_millis(10);
        let observation = publish_control_observation_fixture_v1(
            &state,
            1,
            true,
            observed_at,
            Some(ControlTransactionKeyV1::new(
                state.flow_epoch(),
                true,
                Some(candidate.flow_key),
                IcmpPayloadMeta::new_control(
                    inbound.src.id(),
                    inbound.dst.id(),
                    observed_sequence,
                    candidate
                        .full_observed_control()
                        .expect("pending ICMP candidate carries its observed control"),
                ),
            )),
        )
        .expect("publish observed transaction")
        .expect("control observation remains owned through disposition");
        state
            .set_pending_icmp_client_lock_at(
                candidate,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 1,
                },
                EXPECTED_SEQUENCE,
                observed_at,
            )
            .expect("install exact pending client transaction");
        let expired = state.expire_pending_icmp_client_lock(deadline + Duration::from_nanos(1));
        assert_eq!(
            expired.is_none(),
            should_block,
            "only a complete matching control transaction may delay expiry"
        );
        observation
            .release_unhandled()
            .expect("release exact control observation");
        if should_block {
            assert!(
                state
                    .expire_pending_icmp_client_lock(Instant::now() + Duration::from_secs(1))
                    .is_some(),
                "releasing the exact observation permits expiry"
            );
        }
    };

    exercise(EXPECTED_SEQUENCE + 1, false);
    exercise(EXPECTED_SEQUENCE, true);
}
