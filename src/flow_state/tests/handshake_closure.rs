use super::{
    Duration, FlowRuntimeStateV1, Instant, ReplyIdHandshakeAck, ReplyIdHandshakeAckIgnored,
    SessionId, SessionKey, ack_for_test, buffered_payload, pending_client_lock, thread,
};
use crate::allocation_test_support::count_allocations;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::BoundReplyIdControlSendCompletionV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::HandshakeCommitAuthorityV1;
use crate::flow_state::PendingHandshakeActivationV1;
use crate::flow_state::PostManagerHandshakeV1;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::ReplyIdHandshakeManagerCommitV1;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::TxHandshakeAckRouteV1;
use crate::flow_state::expire_reply_id_handshake_for_test;
use crate::flow_state::handshake::{
    BoundReplyIdControlSequenceRecordV1, HandshakeControlSequenceAttemptV1,
    lease_due_handshake_control, record_handshake_control_sequence,
};
use crate::flow_state::publish_control_observation_fixture_v1;
use crate::flow_state::runtime::bind_worker_publication_for_test;
use crate::flow_state::send_due_control_at;
use crate::flow_state::tests::ControlTransactionKeyV1;
use crate::net::flow_state::runtime::handshake_control_send::PreparedReplyIdControlSendV1;
use crate::net::flow_state::runtime::handshake_control_send::ReplyIdControlSendCompletionV1;
use crate::net::framing_shim::IcmpTunnelControl::NegotiateAck;
use crate::net::framing_shim::IcmpTunnelControl::SessionActivated as SessionActivatedControl;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionActivated;
use crate::net::payload::IcmpPayloadMeta;
use crate::test_timing::RUNTIME_READINESS_WAIT;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use std::sync::Arc;

#[test]
fn delayed_ack_supersedes_exact_sequenced_retry_without_reporting_lease_corruption() {
    const INSTANCE: u64 = 0xbeef;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"first"))
        .assert_started_for_test();
    let first_due = Instant::now();
    let mut retry_transport = ScriptedControlSendHarnessV1::at(first_due, 0);
    let Sent(first) = retry_transport
        .execute_due(&state)
        .expect("initial retry control send")
    else {
        panic!("initial retry control was not due");
    };
    assert_eq!(
        first.completion(),
        super::ReplyIdControlSendCompletion::RetryScheduled
    );

    retry_transport
        .advance(Duration::from_secs(1))
        .expect("advance the sealed retry transport clock");
    let retry = retry_transport
        .reserve_due(&state)
        .expect("retry control scan")
        .expect("retry task");
    assert_ne!(
        retry.sequence(),
        first.sequence(),
        "retry owns a distinct sequence before the delayed ACK"
    );
    let Observed(observation) = first
        .observe_peer_response()
        .expect("delayed scripted response retains exact receive evidence")
    else {
        panic!("the delayed response was not an ACK");
    };
    let ReplyIdHandshakeAck::Matched { .. } = observation.into_parts().0 else {
        panic!("the delayed ACK for the sent attempt must advance the handshake");
    };

    assert_eq!(
        retry
            .complete(&mut retry_transport)
            .expect("an ACK-winning retry race is not ownership corruption")
            .completion(),
        super::ReplyIdControlSendCompletion::AcknowledgedLeaseSuperseded
    );
}

#[test]
fn delayed_ack_cancels_an_unsequenced_retry_without_reporting_lease_corruption() {
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, 0xbeef, 1, buffered_payload(b"first"))
        .assert_started_for_test();
    let first_due = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(first_due, 0);
    let Sent(first) = transport.execute_due(&state).expect("initial control send") else {
        panic!("initial control send was not due");
    };
    let lease =
        lease_due_handshake_control(&state.session_pool_tx, first_due + Duration::from_secs(1))
            .expect("retry lease state")
            .expect("unsequenced retry is due");
    let retry = ReplyIdControlCompletionAuthorityV1::mint(&state).bind_unsequenced(lease);
    let Observed(observation) = first.observe_peer_response().expect("exact delayed ACK") else {
        panic!("delayed response was not an ACK");
    };
    assert!(matches!(
        observation.into_parts().0,
        ReplyIdHandshakeAck::Matched { .. }
    ));
    assert!(matches!(
        record_handshake_control_sequence(retry, 77).expect("terminalize superseded lease"),
        HandshakeControlSequenceAttemptV1::Resolved(
            BoundReplyIdControlSequenceRecordV1::HandshakeAdvanced
        )
    ));
}

#[test]
fn corrupted_pending_control_identity_fails_before_leasing_or_mutating_retry_state() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake(2002, 41, 1, buffered_payload(b"pending"))
        .assert_started_for_test();
    state.corrupt_pending_tx_control_identity_fixture_v1();

    assert!(
        crate::worker_support::ScriptedControlSendHarnessV1::at(now + Duration::from_secs(1), 0,)
            .execute_due(&state)
            .is_err()
    );
    assert!(!state.tx_control_in_flight_fixture_v1());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-control-send-preparedreplyidcontrolsend-drop|drop"]
fn armed_prepared_control_send_drop_is_fixed_and_retains_the_exact_sequence_lease() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake(2002, 9_100, 1, buffered_payload(b"armed"))
        .assert_started_for_test();
    let mut transport = ScriptedControlSendHarnessV1::at(now + Duration::from_secs(1), 0);
    let owner: PreparedReplyIdControlSendV1 = transport
        .reserve_due(&state)
        .expect("reserve prepared control send")
        .expect("prepared control send is due")
        .into_prepared_for_allocation_test();

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert!(state.tx_control_in_flight_fixture_v1());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-control-send-replyidcontrolsendcompletion-drop|drop"]
fn armed_control_send_completion_drop_is_fixed_and_retains_the_exact_sequence_lease() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake(2002, 9_101, 1, buffered_payload(b"armed"))
        .assert_started_for_test();
    let mut transport = ScriptedControlSendHarnessV1::at(now + Duration::from_secs(1), 0);
    let completion: ReplyIdControlSendCompletionV1 = transport
        .reserve_due(&state)
        .expect("reserve prepared control send")
        .expect("prepared control send is due")
        .into_unsubmitted_completion_for_allocation_test();

    let ((), allocations) = count_allocations(|| drop(completion));
    assert_eq!(allocations, 0);
    assert!(state.tx_control_in_flight_fixture_v1());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-runtime-boundreplyidcontrolsendcompletion-drop|drop"]
fn armed_bound_control_send_completion_drop_is_fixed_and_retains_flow_and_sequence_authority() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake(2002, 9_102, 1, buffered_payload(b"armed"))
        .assert_started_for_test();
    let mut transport = ScriptedControlSendHarnessV1::at(now + Duration::from_secs(1), 0);
    let owner = transport
        .reserve_due(&state)
        .expect("reserve prepared control send")
        .expect("prepared control send is due");

    let bound: BoundReplyIdControlSendCompletionV1 =
        owner.into_bound_completion_for_allocation_test();
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
    assert!(state.tx_control_in_flight_fixture_v1());
}

#[test]
#[doc = "pkthere-allocation-supplement|handshake-manager-failure-rollback-v1"]
fn manager_failure_rollback_keeps_payload_retryable() {
    const INSTANCE: u64 = 32;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"retry"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("ACK starts transactional commit");
    };
    let (rollback, allocations) = count_allocations(|| {
        state
            .own_upstream_reply_id_handshake_commit(token)
            .rollback()
    });
    rollback.expect("matching rollback token");
    assert_eq!(
        allocations, 0,
        "rollback must retain the transaction-owned control storage"
    );

    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("rolled-back handshake must accept a later ACK");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("rolled-back ACK leases payload");
    assert_eq!(payload.payload_len(), 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-runtime-handshakecommitauthority-drop|drop"]
fn armed_handshake_commit_authority_drop_is_fixed_and_allocation_free() {
    let state = FlowRuntimeStateV1::new();
    let owner: HandshakeCommitAuthorityV1<'_> =
        state.own_upstream_reply_id_handshake_commit(super::ReplyIdHandshakeCommitTokenV1 {
            instance: 9_001,
        });

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-runtime-replyidhandshakemanagercommit-drop|drop"]
fn armed_manager_commit_drop_is_fixed_and_retains_flow_authority() {
    let state = FlowRuntimeStateV1::new();
    let owner: ReplyIdHandshakeManagerCommitV1<'_, '_> = state
        .own_upstream_reply_id_handshake_commit(super::ReplyIdHandshakeCommitTokenV1 {
            instance: 9_002,
        })
        .enter_manager_phase(state.reserve_client_flow());

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-runtime-postmanagerhandshake-drop|drop"]
fn armed_post_manager_handshake_drop_is_fixed_and_retains_both_authorities() {
    const INSTANCE: u64 = 9_003;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"post-manager"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("ACK starts the manager commit transaction");
    };
    let owner: PostManagerHandshakeV1<'_, '_> = state
        .own_upstream_reply_id_handshake_commit(token)
        .enter_manager_phase(state.reserve_client_flow())
        .commit()
        .expect("manager phase commits before abandonment");

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-runtime-pendinghandshakeactivation-drop|drop"]
fn armed_pending_activation_drop_is_fixed_and_retains_the_exact_state_anchor() {
    const INSTANCE: u64 = 9_004;
    let state = Arc::new(FlowRuntimeStateV1::new());
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"pending"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("ACK starts the pending activation transaction");
    };
    let post_manager = state
        .own_upstream_reply_id_handshake_commit(token)
        .enter_manager_phase(state.reserve_client_flow())
        .commit()
        .expect("manager phase commits");
    let owner: PendingHandshakeActivationV1 =
        bind_worker_publication_for_test(post_manager, Arc::clone(&state))
            .expect("bind exact state anchor before abandonment");
    assert_eq!(Arc::strong_count(&state), 2);

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        Arc::strong_count(&state),
        2,
        "armed Drop must retain rather than release the exact state anchor",
    );
}

#[test]
#[doc = "pkthere-miri|Handshake runtime ManuallyDrop custody transfers and releases the state anchor exactly once"]
fn handshake_runtime_custody_transfers_and_releases_the_state_anchor_exactly_once() {
    const INSTANCE: u64 = 9_006;
    let state = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"complete"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("ACK starts the exact manager commit transaction");
    };
    let post_manager = state
        .own_upstream_reply_id_handshake_commit(token)
        .enter_manager_phase(state.reserve_client_flow())
        .commit()
        .expect("manager phase transfers both retained authorities");
    let pending: PendingHandshakeActivationV1 =
        bind_worker_publication_for_test(post_manager, Arc::clone(&state))
            .expect("worker publication binds the exact state anchor");
    assert_eq!(Arc::strong_count(&state), 2);

    pending
        .complete_after_worker_ack()
        .expect("worker ACK consumes activation and releases its state anchor");
    assert_eq!(
        Arc::strong_count(&state),
        1,
        "normal terminalization must release the retained Arc exactly once",
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-reply-payload-replypayloadsendtask-drop|drop"]
fn armed_reply_payload_task_drop_is_fixed_and_retains_its_packet_lease() {
    const INSTANCE: u64 = 9_005;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"reply-task"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("ACK starts the reply payload transaction");
    };
    let task: ReplyPayloadSendTaskV1 = state
        .commit_upstream_reply_id_handshake(token)
        .expect("commit produces the exact reply payload task");
    assert_eq!(
        task.payload_len(),
        0,
        "control-plane reply tasks retain only the protocol-safe packet proxy",
    );

    let ((), allocations) = count_allocations(|| drop(task));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-miri|Handshake receive-time deadline boundary"]
fn initial_ack_uses_packet_observation_time_and_preserves_expired_state() {
    let state = FlowRuntimeStateV1::for_single_owner_test();
    let session = SessionId::new(34).expect("test session");
    let key = SessionKey::initial(session).expect("test session reserves a response identity");
    let lease_time = Instant::now();
    let initial_deadline = lease_time + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            initial_deadline,
            buffered_payload(b"deadline"),
        )
        .assert_started_for_test();
    let lease_time = Instant::now();
    let exchange = send_due_control_at(&state, lease_time);
    let sequence = exchange.sequence();
    let deadline = state.expire_pending_tx_handshake_fixture_v1();

    assert!(matches!(
        state
            .ack_upstream_reply_id_handshake_key_fixture_v1(2002, key, sequence, 0, deadline, None),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::Expired { .. })
    ));
    assert!(
        matches!(
            state.ack_upstream_reply_id_handshake_key_fixture_v1(
                2002,
                key,
                sequence,
                0,
                deadline - Duration::from_nanos(1),
                None,
            ),
            ReplyIdHandshakeAck::Matched { .. }
        ),
        "an ACK observed before the deadline remains valid when processed later"
    );
}

#[test]
fn initial_control_cannot_be_leased_at_its_deadline() {
    let state = FlowRuntimeStateV1::new();
    let session = SessionId::new(35).expect("test session");
    let now = Instant::now();
    let deadline = now + Duration::from_millis(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            SessionKey::initial(session).expect("test session reserves a response identity"),
            1,
            deadline,
            buffered_payload(b"deadline"),
        )
        .assert_started_for_test();

    assert!(matches!(
        crate::worker_support::ScriptedControlSendHarnessV1::at(deadline, 0)
            .execute_due(&state)
            .expect("deadline scan remains coherent"),
        crate::worker_support::ScriptedControlAttemptV1::NotDue
    ));
}

#[test]
#[doc = "pkthere-evidence|handshake-expiry-awaits-local-completion|HANDSHAKE-CONTROL-SEND-001|production-core|native"]
fn expired_handshake_retains_control_storage_until_local_completion() {
    let state = FlowRuntimeStateV1::new();
    let session = SessionId::new(350).expect("test session");
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            SessionKey::initial(session).expect("test session reserves a response identity"),
            1,
            now + Duration::from_secs(1),
            buffered_payload(b"completion-owned"),
        )
        .assert_started_for_test();
    let mut transport = ScriptedControlSendHarnessV1::at(Instant::now(), 0);
    let in_flight = transport
        .reserve_due(&state)
        .expect("reserve production control send")
        .expect("control send is due");
    let expired_at = state.expire_pending_tx_handshake_fixture_v1();

    assert_eq!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            expired_at + Duration::from_secs(1),
        ),
        None,
        "expiry cannot recycle storage still owned by local completion"
    );
    assert!(state.tx_control_in_flight_fixture_v1());

    let completion = in_flight
        .complete(&mut transport)
        .expect("local completion returns physical control ownership");
    assert_eq!(
        completion.completion(),
        crate::flow_state::ReplyIdControlSendCompletion::RetryScheduled
    );
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            expired_at + Duration::from_secs(1),
        )
        .is_some(),
        "the completed control can now be terminally recycled"
    );
}

#[test]
fn stale_commit_and_rollback_tokens_are_typed_errors() {
    let state = FlowRuntimeStateV1::new();
    assert!(matches!(
        state.commit_upstream_reply_id_handshake(super::ReplyIdHandshakeCommitTokenV1 {
            instance: 99
        }),
        Err(super::ReplyIdHandshakeTransitionError::InvalidPhase)
    ));
    assert!(matches!(
        state
            .own_upstream_reply_id_handshake_commit(super::ReplyIdHandshakeCommitTokenV1 {
                instance: 99,
            })
            .rollback(),
        Err(super::ReplyIdHandshakeTransitionError::InvalidPhase)
    ));
}

#[test]
fn pre_deadline_receive_observation_prevents_maintenance_reclamation() {
    let state = Arc::new(FlowRuntimeStateV1::new());
    let session = SessionId::new(36).expect("session");
    let key = SessionKey::initial(session).expect("test session reserves a response identity");
    let deadline = Instant::now() + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            deadline,
            buffered_payload(b"observed-before-expiry"),
        )
        .assert_started_for_test();
    let observed_at = Instant::now();
    let exchange = send_due_control_at(&state, observed_at);
    let sequence = exchange.sequence();
    let expired_deadline = state.expire_pending_tx_handshake_fixture_v1();

    let icmp = IcmpPayloadMeta::new_control(
        2002,
        2002,
        sequence,
        NegotiateAck(
            ReplyIdNegotiation::acknowledge_key_and_challenge(2002, key, 0)
                .expect("valid ACK metadata"),
        ),
    );
    let read = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("pre-deadline packet owns its production flow read permit");
    let packet_epoch = read.transaction_epoch();
    let observation = publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        observed_at,
        Some(ControlTransactionKeyV1::new(
            packet_epoch,
            false,
            None,
            icmp,
        )),
    )
    .expect("announce exact received packet")
    .expect("pre-deadline ACK needs a control observation");
    let expiry_state = Arc::clone(&state);
    let expiry = std::thread::spawn(move || {
        expire_reply_id_handshake_for_test(&expiry_state, expired_deadline + Duration::from_secs(1))
    });
    let verified = state
        .validate_tx_control_observation(
            packet_epoch,
            observation
                .into_tx_control()
                .expect("bind retained ACK observation"),
            icmp,
        )
        .expect("validate retained ACK observation");
    let Observed(observed) = verified.execute_handshake_ack(
        &state,
        TxHandshakeAckRouteV1::from_control_send(2002, 0),
        PacketTraceId {
            worker_id: 0,
            c2u: false,
            packet_id: 1,
        },
    ) else {
        panic!("retained ACK must enter the production transaction");
    };
    assert!(matches!(
        observed.into_parts().0,
        ReplyIdHandshakeAck::Matched { .. }
    ));
    read.release();
    assert_eq!(expiry.join().expect("timeout transition"), None);
}

#[test]
fn pre_deadline_observation_is_reserved_before_waiting_for_session_state() {
    let state = Arc::new(FlowRuntimeStateV1::new());
    let session = SessionId::new(40).expect("session");
    let key = SessionKey::initial(session).expect("test session reserves a response identity");
    let deadline = Instant::now() + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            deadline,
            buffered_payload(b"mutex-contention"),
        )
        .assert_started_for_test();
    let observed_at = Instant::now();
    let exchange = send_due_control_at(&state, observed_at);
    let sequence = exchange.sequence();
    let sessions = state.sessions.lock().unwrap();
    let (guard_ready_tx, guard_ready_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let receiver_state = Arc::clone(&state);
    let receiver = thread::spawn(move || {
        let observation = publish_control_observation_fixture_v1(
            &receiver_state,
            0,
            false,
            observed_at,
            Some(ControlTransactionKeyV1::new(
                receiver_state.flow_epoch(),
                false,
                None,
                IcmpPayloadMeta::new_control(
                    2002,
                    2002,
                    sequence,
                    NegotiateAck(
                        ReplyIdNegotiation::acknowledge_key_and_challenge(2002, key, 0)
                            .expect("valid ACK metadata"),
                    ),
                ),
            )),
        )
        .expect("publish exact received transaction")
        .expect("pre-deadline packet has timed state");
        guard_ready_tx
            .send(())
            .expect("publish acquired observation guard");
        release_rx.recv().expect("release observation guard");
        observation
            .release_unhandled()
            .expect("release control observation");
    });

    let count_deadline = Instant::now() + Duration::from_secs(1);
    while state.control_observation_count_for_tests() == 0 && Instant::now() < count_deadline {
        thread::yield_now();
    }
    assert_eq!(
        state.control_observation_count_for_tests(),
        1,
        "the receive announces itself before waiting for the session mutex"
    );
    sessions.terminal_release();
    guard_ready_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("receive observation guard before deadline");
    assert_eq!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            deadline + Duration::from_secs(1),
        ),
        None,
        "maintenance cannot reclaim state while the received packet is classified"
    );
    release_tx.send(()).expect("release receive observation");
    receiver.join().expect("join receive observer");
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            deadline + Duration::from_secs(1),
        )
        .is_some(),
        "maintenance reclaims the transaction after classification releases it"
    );
}

#[test]
fn post_deadline_receive_attempt_cannot_pin_expired_control_state() {
    let state = FlowRuntimeStateV1::new();
    let session = SessionId::new(39).expect("session");
    let key = SessionKey::initial(session).expect("test session reserves a response identity");
    let now = Instant::now();
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            now,
            buffered_payload(b"already-expired"),
        )
        .assert_started_for_test();

    let observation = publish_control_observation_fixture_v1(
        &state,
        0,
        true,
        now,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            None,
            IcmpPayloadMeta::new(1, 1, 0, session, None),
        )),
    )
    .expect("publish exact observation")
    .expect("the lane records exact receive evidence even at the deadline");
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            now + Duration::from_nanos(1),
        )
        .is_some(),
        "an observation at the deadline cannot retain expired control state"
    );
    observation
        .release_unhandled()
        .expect("release control observation");
}

#[test]
fn observation_for_an_unrelated_session_cannot_pin_expired_handshake() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    let handshake_session = SessionId::new(401).expect("handshake session");
    let handshake_key =
        SessionKey::initial(handshake_session).expect("handshake response identity");
    let handshake_deadline = now + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            handshake_key,
            1,
            handshake_deadline,
            buffered_payload(b"expires-independently"),
        )
        .assert_started_for_test();

    let observed_session = SessionId::new(402).expect("independent session");
    let pending = super::pending_client_lock_with_session(
        pending_client_lock(),
        SessionKey::initial(observed_session).expect("independent response identity"),
    );
    state
        .set_pending_icmp_client_lock_at(
            pending,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            1,
            now,
        )
        .expect("install independent pending receive session");

    let observation = publish_control_observation_fixture_v1(
        &state,
        0,
        true,
        now,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            None,
            IcmpPayloadMeta::new(1, 1, 0, observed_session, None),
        )),
    )
    .expect("classify observation")
    .expect("independent session has a deadline");
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            handshake_deadline + Duration::from_nanos(1),
        )
        .is_some(),
        "a guard for another session must not postpone this handshake"
    );
    observation
        .release_unhandled()
        .expect("release control observation");
}

#[test]
fn unrelated_control_for_the_same_session_cannot_pin_expired_handshake() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    let session = SessionId::new(404).expect("handshake session");
    let key = SessionKey::initial(session).expect("handshake response identity");
    let deadline = now + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            deadline,
            buffered_payload(b"same-session-unrelated-control"),
        )
        .assert_started_for_test();
    let lease_time = Instant::now();
    let _exchange = send_due_control_at(&state, lease_time);
    let observation = publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        now,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            IcmpPayloadMeta::new_control(
                2002,
                2002,
                17,
                SessionActivatedControl(SessionActivated::new(key, 17)),
            ),
        )),
    )
    .expect("publish unrelated same-session control")
    .expect("candidate traffic receives an observation guard");
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            deadline + Duration::from_nanos(1),
        )
        .is_some(),
        "only the exact ACK transaction may retain an expired handshake"
    );
    observation
        .release_unhandled()
        .expect("release control observation");
}

#[test]
fn post_deadline_reservation_cannot_pin_expired_handshake() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    let session = SessionId::new(403).expect("handshake session");
    let key = SessionKey::initial(session).expect("handshake response identity");
    let deadline = now + Duration::from_secs(1);
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            key,
            1,
            deadline,
            buffered_payload(b"expires-under-post-deadline-traffic"),
        )
        .assert_started_for_test();

    let observation_session = SessionId::new(43).expect("post-deadline observation session");
    let reservation = publish_control_observation_fixture_v1(
        &state,
        0,
        true,
        deadline + Duration::from_nanos(1),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            None,
            IcmpPayloadMeta::new(1, 1, 0, observation_session, None),
        )),
    )
    .expect("execute received observation transaction")
    .expect("post-deadline control observation remains explicitly owned");
    assert!(
        crate::flow_state::expire_reply_id_handshake_for_test(
            &state,
            deadline + Duration::from_nanos(1),
        )
        .is_some(),
        "traffic observed at or after the deadline cannot postpone expiry"
    );
    reservation
        .release_unhandled()
        .expect("post-deadline received observation reaches consuming rejection terminal");
}

#[test]
fn rollback_applies_timeout_or_reset_that_won_during_manager_publication() {
    for reset in [false, true] {
        let state = FlowRuntimeStateV1::new();
        let session = if reset { 38 } else { 37 };
        state
            .begin_upstream_reply_id_handshake(2002, session, 1, buffered_payload(b"rollback-race"))
            .assert_started_for_test();
        let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, session) else {
            panic!("ACK starts commit");
        };
        if reset {
            state.reset();
        } else {
            state.request_committing_tx_timeout_fixture_v1();
        }
        let outcome = state
            .own_upstream_reply_id_handshake_commit(token)
            .rollback()
            .expect("matching token restores payload ownership");
        assert!(matches!(
            (reset, outcome),
            (false, super::HandshakeRollbackOutcome::TimedOut { .. })
                | (true, super::HandshakeRollbackOutcome::ResetApplied { .. })
        ));
        assert!(
            matches!(
                crate::worker_support::ScriptedControlSendHarnessV1::pass()
                    .execute_due(&state)
                    .expect("terminal control scan remains coherent"),
                crate::worker_support::ScriptedControlAttemptV1::NotDue
            ),
            "authoritative timeout/reset cannot return payload to negotiation retry"
        );
    }
}
