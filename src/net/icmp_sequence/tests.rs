use super::{
    IcmpSequenceArenaOwnerV1, RekeyRequired, TransmitSequenceWindow,
    activate_receive_session_for_test, admit_inbound_sequence, bind_admitted_reply_sequence,
    claim_prepared_outbound_session, directional_replay_owners_for_test,
    install_outbound_request_session, outbound_request_session_is_prepared,
    publish_outbound_request_seq, register_receive_candidate_for_test, replay_owner_pair_for_test,
    reserve_outbound_reply_seq, reserve_outbound_request_seq, reset_sequence_pair_for_test,
    reset_sequence_state_and_seed_receive, retain_admitted_receive_sessions_for_test,
    unregister_receive_candidate_for_test,
};
use crate::allocation_test_support::count_allocations;
use crate::authority::acquisition_count_for_test;
use crate::authority::allocation_violation_count_for_authority_for_test;
use crate::authority::allocation_violation_count_for_test;
use crate::net::icmp_sequence::IcmpSequenceRxLifecycleV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::admission::ReceiveCandidateRegistrationV1;
use crate::net::icmp_sequence::send_completion::OwnedArmSendDispositionV1::Armed;
use crate::net::icmp_sequence::test_support::assert_receive_publication_atomics_use_registered_protocol;

use crate::authority::AuthorityId::ProtocolReceive;
use crate::authority::AuthorityId::SessionControl;
use crate::flow_state::DeferredPeerControl::SessionActivated as DeferredSessionActivated;
use crate::flow_state::SessionAdmissionSnapshot;
use crate::net::framing_shim::{SessionActivated, SessionId, SessionKey};
use crate::net::icmp_sequence::SequenceAdmissionError;
use crate::net::payload::IcmpPayloadMeta;
use crate::worker_support::StableProtocolReservationV1;

#[test]
fn outbound_reservation_requires_an_exact_prepared_cache_capability() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let session = SessionId::for_tests();

    assert!(claim_prepared_outbound_session(&cache, session).is_err());
    install_outbound_request_session(&state, session).expect("install exact transmit session");
    let prepared = claim_prepared_outbound_session(&cache, session)
        .expect("claim exact prepared-session capability");
    let reservation = StableProtocolReservationV1::acquire_protocol(prepared)
        .expect("reserve through the exact prepared capability");
    assert_eq!(reservation.sequence(), 0);
    reservation.cancel_normal();
}

#[test]
fn receive_publication_atomics_use_the_receive_replay_contract() {
    assert_receive_publication_atomics_use_registered_protocol();
}

#[test]
fn receive_candidate_registration_reports_ownership_and_rolls_back_exactly_once() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let candidate = SessionId::new(17).expect("candidate session");
    assert!(
        register_receive_candidate_for_test(&state, candidate).expect("register candidate"),
        "the caller owns rollback only for a newly inserted candidate"
    );
    assert!(
        !register_receive_candidate_for_test(&state, candidate)
            .expect("duplicate registration is idempotent")
    );
    assert!(unregister_receive_candidate_for_test(&state, candidate));
    assert!(!unregister_receive_candidate_for_test(&state, candidate));

    activate_receive_session_for_test(&state, candidate);
    assert!(
        !unregister_receive_candidate_for_test(&state, candidate),
        "candidate rollback can never remove the active replay authority"
    );
}

#[test]
fn valid_active_session_data_is_not_rate_limited_at_4096_frames() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    activate_receive_session_for_test(&state, SessionId::for_tests());
    for sequence in 0..=4096 {
        let icmp = IcmpPayloadMeta::new(1, 2, sequence as u16, SessionId::for_tests(), None);
        admit_inbound_sequence(&cache, &icmp, None)
            .expect("valid active-session data is not abuse-budget traffic");
    }
}

#[test]
fn distant_sequence_cannot_evict_an_older_replay_claim() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    activate_receive_session_for_test(&state, SessionId::for_tests());
    let first = IcmpPayloadMeta::new(1, 2, 7, SessionId::for_tests(), None);
    let distant = IcmpPayloadMeta::new(1, 2, 7 + 2048, SessionId::for_tests(), None);
    admit_inbound_sequence(&cache, &first, None).expect("admit first sequence");
    admit_inbound_sequence(&cache, &distant, None).expect("advance replay window");

    let error = admit_inbound_sequence(&cache, &first, None)
        .expect_err("an old replay must remain rejected after a 2048-step advance");
    assert_eq!(error, SequenceAdmissionError::Duplicate);
    assert_eq!(state.rejection_counters().duplicate, 1);
}

#[test]
#[doc = "pkthere-evidence|receive-replay-future-rejection|ICMP-REPLAY-WINDOW-001|production-core|native|net::flow_state::icmp_sequence::tests::rejected_ranges_are_classified_without_a_valid_traffic_rate_limit"]
fn rejected_ranges_are_classified_without_a_valid_traffic_rate_limit() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    activate_receive_session_for_test(&state, SessionId::for_tests());
    let session_id = SessionId::for_tests();
    for expected in 0..=10 {
        let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
            .expect("test sequence remains allocatable");
        assert_eq!(reservation.sequence(), expected);
        publish_outbound_request_seq(&reservation);
        reservation.cancel_normal();
    }
    let future = IcmpPayloadMeta::new(1, 2, 11, SessionId::for_tests(), None);
    let error = admit_inbound_sequence(&cache, &future, Some(0))
        .expect_err("future sequence must be rejected");
    assert_eq!(error, SequenceAdmissionError::FutureSync);
    assert_eq!(state.rejection_counters().future, 1);
}

#[test]
#[doc = "pkthere-evidence|receive-replay-stale-rejection|ICMP-REPLAY-WINDOW-001|production-core|native|net::flow_state::icmp_sequence::tests::sync_range_rejects_an_unseen_sequence_older_than_the_exact_catchup_window"]
fn sync_range_rejects_an_unseen_sequence_older_than_the_exact_catchup_window() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session = SessionId::for_tests();
    activate_receive_session_for_test(&state, session);
    for expected in 0..=1 {
        let reservation = reserve_outbound_request_seq(&state, &mut cache, session)
            .expect("test sequence remains allocatable");
        assert_eq!(reservation.sequence(), expected);
        publish_outbound_request_seq(&reservation);
        reservation.cancel_normal();
    }
    let stale = IcmpPayloadMeta::new(1, 2, 0, session, None);
    assert_eq!(
        admit_inbound_sequence(&cache, &stale, Some(0)),
        Err(SequenceAdmissionError::StaleSync)
    );
    assert_eq!(state.rejection_counters().stale, 1);
}

#[test]
#[doc = "pkthere-evidence|receive-replay-inactive-session|ICMP-REPLAY-WINDOW-001|production-core|native|net::flow_state::icmp_sequence::tests::user_data_cannot_choose_an_inactive_receive_session"]
fn user_data_cannot_choose_an_inactive_receive_session() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let frame = IcmpPayloadMeta::new(1, 2, 0, SessionId::for_tests(), None);

    let error = admit_inbound_sequence(&cache, &frame, None)
        .expect_err("data must not activate an unnegotiated receive session");
    assert_eq!(error, SequenceAdmissionError::InactiveSession);
}

#[test]
fn only_published_reservations_advance_the_latest_sequence() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let session_id = SessionId::for_tests();
    activate_receive_session_for_test(&state, session_id);
    install_outbound_request_session(&state, session_id).expect("install shared reservation owner");
    let delayed_cache = super::duplicate_worker_sequence_capability_v1(&cache);
    let state = std::sync::Arc::new(state);
    let (reserved_tx, reserved_rx) = std::sync::mpsc::sync_channel(1);
    let (publish_tx, publish_rx) = std::sync::mpsc::sync_channel(1);
    let delayed = std::thread::spawn(move || {
        let first = super::claim_prepared_outbound_session(&delayed_cache, session_id)
            .and_then(|prepared| {
                StableProtocolReservationV1::acquire_protocol(prepared)
                    .map_err(|_| super::OutboundSessionNotInstalled { session_id })
            })
            .expect("first reservation");
        reserved_tx
            .send(first.sequence())
            .expect("publish delayed sequence");
        publish_rx.recv().expect("release delayed publisher");
        publish_outbound_request_seq(&first);
        first.cancel_normal();
    });
    let first_sequence = reserved_rx.recv().expect("receive delayed sequence");
    let second = super::claim_prepared_outbound_session(&cache, session_id)
        .and_then(|prepared| {
            StableProtocolReservationV1::acquire_protocol(prepared)
                .map_err(|_| super::OutboundSessionNotInstalled { session_id })
        })
        .expect("second reservation");

    assert_eq!(state.latest_for_tests(), None);
    publish_outbound_request_seq(&second);
    assert_eq!(state.latest_for_tests(), Some(second.sequence()));
    let second_sequence = second.sequence();
    second.cancel_normal();

    publish_tx.send(()).expect("release delayed publisher");
    delayed.join().expect("delayed publisher");
    assert_eq!(
        state.latest_for_tests(),
        Some(second_sequence),
        "a delayed publisher must not move the admission window backward"
    );
    assert!(first_sequence < second_sequence);
    let second_reply = IcmpPayloadMeta::new(1, 2, second_sequence, session_id, None);
    admit_inbound_sequence(&cache, &second_reply, Some(0))
        .expect("per-session publication also ignores the delayed older publisher");
}

#[test]
fn catchup_validation_uses_the_frame_session_not_another_sessions_watermark() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let active = SessionId::for_tests();
    let reserve = SessionId::new(2).expect("reserve session");

    let active_first =
        reserve_outbound_request_seq(&state, &mut cache, active).expect("active first sequence");
    publish_outbound_request_seq(&active_first);
    active_first.cancel_normal();
    let reserve_control = reserve_outbound_request_seq(&state, &mut cache, reserve)
        .expect("reserve control sequence");
    publish_outbound_request_seq(&reserve_control);
    let reserve_sequence = reserve_control.sequence();
    reserve_control.cancel_normal();
    let active_second =
        reserve_outbound_request_seq(&state, &mut cache, active).expect("active second sequence");
    publish_outbound_request_seq(&active_second);
    active_second.cancel_normal();

    activate_receive_session_for_test(&state, reserve);
    let reserve_reply = IcmpPayloadMeta::new(1, 2, reserve_sequence, reserve, None);
    admit_inbound_sequence(&cache, &reserve_reply, Some(0))
        .expect("another session's later global publication cannot make this reserve reply stale");
}

#[test]
fn directional_response_uses_its_request_sessions_echo_sequence_watermark() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let request_session = SessionId::new(41).expect("request session");
    let response_session = request_session
        .response_session_id()
        .expect("paired response session");
    let request = reserve_outbound_request_seq(&state, &mut cache, request_session)
        .expect("request sequence");
    publish_outbound_request_seq(&request);
    let request_sequence = request.sequence();
    request.cancel_normal();
    activate_receive_session_for_test(&state, response_session);

    let response = IcmpPayloadMeta::new(1, 2, request_sequence, response_session, None);
    admit_inbound_sequence(&cache, &response, Some(0))
        .expect("paired response echoes the base session's request sequence");
}

#[test]
fn negotiating_candidates_own_independent_sequence_spaces() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let first_session = SessionId::for_tests();
    let second_session = SessionId::new(2).expect("second session");

    let first_control = reserve_outbound_request_seq(&state, &mut cache, first_session)
        .expect("first candidate control");
    let first_control_sequence = first_control.sequence();
    first_control.cancel_normal();
    let second_control = reserve_outbound_request_seq(&state, &mut cache, second_session)
        .expect("second candidate control");
    let second_control_sequence = second_control.sequence();
    second_control.cancel_normal();
    let first_data = reserve_outbound_request_seq(&state, &mut cache, first_session)
        .expect("first candidate data");

    assert_eq!(first_control_sequence, 0);
    assert_eq!(second_control_sequence, 0);
    assert_eq!(
        first_data.sequence(),
        1,
        "data starts after sequences reserved by that candidate's controls"
    );
    first_data.cancel_normal();
}

#[test]
fn ordinary_data_completion_has_no_deferred_control_work() {
    let window = TransmitSequenceWindow::new(SessionId::for_tests(), 0);
    let reservation = window
        .acquire_completion()
        .expect("reserve sequence completion");
    let sequence = reservation.sequence();
    let Armed(completion) = reservation.arm().expect("reserve data evidence") else {
        panic!("fresh test completion core retired before arming");
    };
    assert_eq!(
        window
            .completion_window
            .state_for_test(sequence)
            .expect("in-flight completion state"),
        super::send_completion::SendCompletionState::InFlight,
    );
    assert!(
        completion
            .complete_success_for_test()
            .expect("complete data")
            == super::send_completion::CompletionDisposition::None
    );
    assert_eq!(
        window
            .completion_window
            .state_for_test(sequence)
            .expect("sent completion state"),
        super::send_completion::SendCompletionState::Sent,
    );
}

#[test]
fn send_completion_returns_deferred_control_without_a_flow_writer() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session_id = SessionId::for_tests();
    let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
        .expect("reserve request sequence");
    let sequence = reservation.sequence();
    let evidence = reservation
        .arm_data_evidence()
        .expect("reserve in-flight data evidence");
    let key = SessionKey::new(1, 0, session_id).expect("session key");
    let deferred = DeferredSessionActivated {
        control: SessionActivated::new(key, sequence),
        observed_at: std::time::Instant::now(),
    };
    assert_eq!(
        state.defer_outbound_data_control(session_id, deferred),
        super::DeferredDataControlOutcome::Deferred
    );
    assert_eq!(
        evidence
            .complete_success_for_test()
            .expect("complete data evidence"),
        Some(deferred)
    );
}

#[test]
fn explicit_unexposed_sequence_cancellation_releases_the_production_slot() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session_id = SessionId::for_tests();
    let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
        .expect("reserve request sequence");
    let sequence = reservation.sequence();

    reservation.cancel_normal();

    let session = state
        .tx
        .transmit_windows
        .iter()
        .find(|session| session.session_id() == Some(session_id))
        .expect("cached transmit session");
    assert_eq!(
        session
            .completion_window
            .state_for_test(sequence)
            .expect("cancelled reservation state"),
        super::send_completion::SendCompletionState::Retired
    );
    let successor = reserve_outbound_request_seq(&state, &mut cache, session_id)
        .expect("cancelling one sequence does not strand the allocator");
    assert_eq!(
        successor.sequence(),
        sequence
            .checked_add(1)
            .expect("test sequence has a successor")
    );
    successor.cancel_normal();
}

#[test]
fn dropping_armed_data_evidence_retains_the_unresolved_terminal_owner() {
    std::thread::spawn(|| {
        let state = IcmpSequenceArenaOwnerV1::new();
        let mut cache = state.worker_capability();
        let session_id = SessionId::for_tests();
        let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
            .expect("reserve request sequence");
        let sequence = reservation.sequence();
        let evidence = reservation
            .arm_data_evidence()
            .expect("arm production data evidence");
        let key = SessionKey::new(1, 0, session_id).expect("session key");
        let control = DeferredSessionActivated {
            control: SessionActivated::new(key, sequence),
            observed_at: std::time::Instant::now(),
        };
        assert_eq!(
            state.defer_outbound_data_control(session_id, control),
            super::DeferredDataControlOutcome::Deferred
        );

        drop(evidence);
        assert_eq!(
            state
                .tx
                .transmit_windows
                .iter()
                .find(|session| session.session_id() == Some(session_id))
                .expect("cached transmit session")
                .completion_window
                .state_for_test(sequence)
                .expect("terminal completion state"),
            super::send_completion::SendCompletionState::InFlightDeferred
        );
    })
    .join()
    .expect("join armed-data abandonment actor");
}

#[test]
fn control_arriving_after_success_is_returned_to_the_control_owner() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session_id = SessionId::for_tests();
    let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
        .expect("reserve request sequence");
    let sequence = reservation.sequence();
    let evidence = reservation
        .arm_data_evidence()
        .expect("reserve in-flight data evidence");
    assert!(
        evidence
            .complete_success_for_test()
            .expect("complete successful data evidence")
            .is_none()
    );
    let key = SessionKey::new(1, 0, session_id).expect("session key");
    let control = DeferredSessionActivated {
        control: SessionActivated::new(key, sequence),
        observed_at: std::time::Instant::now(),
    };
    assert_eq!(
        state.defer_outbound_data_control(session_id, control),
        super::DeferredDataControlOutcome::Apply(control)
    );
}

#[test]
fn control_arriving_after_failed_send_is_rejected_by_the_completion_core() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session_id = SessionId::for_tests();
    let reservation = reserve_outbound_request_seq(&state, &mut cache, session_id)
        .expect("reserve request sequence");
    let sequence = reservation.sequence();
    let evidence = reservation
        .arm_data_evidence()
        .expect("reserve in-flight data evidence");
    assert!(
        evidence
            .complete_failure_for_test()
            .expect("complete failed data evidence")
            .is_none()
    );
    let key = SessionKey::new(1, 0, session_id).expect("session key");
    let control = DeferredSessionActivated {
        control: SessionActivated::new(key, sequence),
        observed_at: std::time::Instant::now(),
    };
    assert_eq!(
        state.defer_outbound_data_control(session_id, control),
        super::DeferredDataControlOutcome::Rejected
    );
}

#[test]
fn transmit_session_storage_is_allocated_before_session_control_locking() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let allocation_before_cache = allocation_violation_count_for_authority_for_test(SessionControl);
    let receive_acquisitions_before = acquisition_count_for_test(ProtocolReceive);
    let _cache = state.worker_capability();
    assert_eq!(
        crate::authority::allocation_violation_count_for_authority_for_test(
            crate::authority::AuthorityId::SessionControl,
        ),
        allocation_before_cache,
        "worker-cache construction must not allocate beneath transmit authority"
    );
    assert_eq!(
        crate::authority::acquisition_count_for_test(
            crate::authority::AuthorityId::ProtocolReceive
        ),
        receive_acquisitions_before,
        "worker-cache construction does not depend on receive/replay authority"
    );
    let before = allocation_violation_count_for_authority_for_test(SessionControl);
    install_outbound_request_session(&state, SessionId::for_tests())
        .expect("prepare first transmit session");
    assert_eq!(
        crate::authority::allocation_violation_count_for_authority_for_test(
            crate::authority::AuthorityId::SessionControl,
        ),
        before,
        "first-session allocation must occur before session-control authority is held"
    );
}

#[test]
fn matched_handshake_activation_consumes_installed_transmit_resource() {
    let (flow, state) = replay_owner_pair_for_test();
    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let (tx_arena, rx_arena) = state.directional_owners_for_test();
    let session = SessionId::new(73).expect("activation session");
    let receive = session.response_session_id().expect("response session");
    let activation = tx
        .prepare_tx_session_activation(&tx_arena, &rx_arena, session)
        .expect("matched ACK installs and owns the exact physical transmit resource");
    let transition = flow.reserve_client_flow();
    let forwarding_cache = activation
        .bind_control_plane(&transition, receive)
        .commit()
        .expect("activation installs the forwarding cache and receive identity together");
    transition
        .cancel_unpublished()
        .expect("release activation flow transaction");

    assert!(outbound_request_session_is_prepared(
        &forwarding_cache,
        session
    ));
    let _prepared = claim_prepared_outbound_session(&forwarding_cache, session)
        .expect("published transmit identity is immediately reservable");
    let inbound = IcmpPayloadMeta::new(1, 2, 0, receive, None);
    admit_inbound_sequence(&forwarding_cache, &inbound, None)
        .expect("matching response identity is active before flow publication");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-session-ownership-preparedtxsessionactivation-drop|drop"]
fn abandoned_handshake_activation_allocates_nothing_and_blocks_physical_rebind() {
    let state = IcmpSequenceArenaOwnerV1::new_prepared(1, 1);
    let (tx_arena, rx_arena) = state.directional_owners_for_test();
    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let abandoned = SessionId::new(75).expect("abandoned activation session");
    let replacement = SessionId::new(77).expect("replacement activation session");
    let activation: super::PreparedTxSessionActivationV1<'_> = tx
        .prepare_tx_session_activation(&tx_arena, &rx_arena, abandoned)
        .expect("control plane installs an unpublished physical session");
    let ((), allocations) = count_allocations(|| drop(activation));
    assert_eq!(allocations, 0);

    assert_eq!(
        tx.prepare_tx_session_activation(&tx_arena, &rx_arena, replacement)
            .err(),
        Some(super::OutboundSessionNotInstalled {
            session_id: replacement
        }),
        "armed Drop must retain the unpublished physical owner rather than perform rich rebind cleanup"
    );
    let capability = state.worker_capability();
    assert!(
        claim_prepared_outbound_session(&capability, abandoned).is_err(),
        "retained unpublished ownership must never become worker-visible"
    );
    assert!(
        claim_prepared_outbound_session(&capability, replacement).is_err(),
        "an activation remains unavailable to workers until control-plane commit"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-admission-receivecandidateregistration-drop|drop"]
fn abandoned_receive_candidate_allocates_nothing_and_retains_replay_slot() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let flow = state.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = state.worker_shared();
    let replay_capacity = state.rx.receive_windows.len();
    assert!(replay_capacity > 0);

    for index in 0..replay_capacity.saturating_sub(1) {
        let session = SessionId::new(1_000 + index as u64).expect("candidate session");
        super::prepare_receive_candidate_registration(&transition, &worker, session)
            .expect("fill replay candidate slot")
            .commit();
    }
    let retained_session =
        SessionId::new(1_000 + replay_capacity as u64).expect("retained candidate session");
    let registration: ReceiveCandidateRegistrationV1 =
        super::prepare_receive_candidate_registration(&transition, &worker, retained_session)
            .expect("claim final replay candidate slot");
    let ((), allocations) = count_allocations(|| drop(registration));
    assert_eq!(allocations, 0);
    let overflow_session =
        SessionId::new(2_000 + replay_capacity as u64).expect("overflow candidate session");
    assert!(matches!(
        super::prepare_receive_candidate_registration(&transition, &worker, overflow_session),
        Err(error) if error.kind() == std::io::ErrorKind::OutOfMemory
    ));
    transition
        .cancel_unpublished()
        .expect("release replay candidate transaction");
}

#[test]
#[doc = "pkthere-allocation-supplement|receive-candidate-registration-normal-terminals-v1"]
#[doc = "pkthere-miri|Receive replay candidate normal commit and rollback consume the exact drained permit without post-disarm failure|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::tests::receive_candidate_normal_terminals_are_zero_allocation_and_exact"]
fn receive_candidate_normal_terminals_are_zero_allocation_and_exact() {
    #[cfg(miri)]
    let state = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
    #[cfg(not(miri))]
    let state = IcmpSequenceArenaOwnerV1::new();
    let flow = state.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = state.worker_shared();
    let session = SessionId::new(4_001).expect("candidate session");

    let rollback = super::prepare_receive_candidate_registration(&transition, &worker, session)
        .expect("prepare rollback candidate");
    let ((), rollback_allocations) = count_allocations(|| rollback.rollback());
    assert_eq!(rollback_allocations, 0);

    let commit = super::prepare_receive_candidate_registration(&transition, &worker, session)
        .expect("prepare commit candidate after exact rollback");
    let ((), commit_allocations) = count_allocations(|| commit.commit());
    assert_eq!(commit_allocations, 0);

    transition
        .cancel_unpublished()
        .expect("release receive-candidate flow transaction");
}

#[test]
fn sequence_authorities_are_prewarmed_before_grouped_reset() {
    let (mut client, mut upstream) = directional_replay_owners_for_test();
    let _client_cache = client.worker_capability();
    let session = SessionId::for_tests();
    let before = allocation_violation_count_for_test();
    reset_sequence_pair_for_test(&mut client, None, &mut upstream)
        .expect("reset prewarmed sequence authorities");
    assert_eq!(
        crate::authority::allocation_violation_count_for_test(),
        before,
        "grouped sequence reset must not lazily allocate synchronization backing"
    );
    install_outbound_request_session(&client, session).expect("prepare session after reset");
}

#[test]
#[doc = "pkthere-miri|Sequence generation exhaustion boundary|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::tests::client_lock_sequence_reset_preflights_both_directions_before_mutation"]
fn client_lock_sequence_reset_preflights_both_directions_before_mutation() {
    assert!(super::preflight_sequence_generations([1, 2]).is_ok());
    assert!(
        super::preflight_sequence_generations([1, super::MAX_SEQUENCE_GENERATION]).is_err(),
        "generation exhaustion must be detected before either direction mutates"
    );
}

#[test]
fn outbound_reservation_retains_protocol_authority_through_evidence_completion() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session = SessionId::new(71).expect("transmit session");
    let reservation =
        reserve_outbound_request_seq(&state, &mut cache, session).expect("reserve sequence");

    assert!(crate::authority::is_held_for_test(
        crate::authority::AuthorityId::ProtocolTransmit
    ));
    let evidence = reservation
        .arm_data_evidence()
        .expect("reserve in-flight evidence");
    evidence
        .complete_success_for_test()
        .expect("complete send evidence");
    assert!(!crate::authority::is_held_for_test(
        crate::authority::AuthorityId::ProtocolTransmit
    ));
}

#[test]
fn outbound_reply_retains_protocol_authority_through_send_scope() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let session = SessionId::new(72).expect("reply session");
    let request = IcmpPayloadMeta::new(1, 2, 91, session, None);
    activate_receive_session_for_test(&state, session);
    admit_inbound_sequence(&cache, &request, None).expect("admit exact request sequence");
    let admitted =
        bind_admitted_reply_sequence(&cache, &request).expect("bind admitted reply sequence");

    let reservation =
        reserve_outbound_reply_seq(&cache, admitted).expect("reserve packet-bound reply sequence");
    assert_eq!(reservation.framing_sequence(), 91);
    assert!(crate::authority::is_held_for_test(
        crate::authority::AuthorityId::ProtocolTransmit
    ));

    reservation.terminal_release();
    assert!(!crate::authority::is_held_for_test(
        crate::authority::AuthorityId::ProtocolTransmit
    ));
}

#[test]
fn reserve_capacity_is_derived_from_the_allocator_state() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let first = SessionId::new(23).expect("first reserve");
    let second = SessionId::new(24).expect("second reserve");

    for _ in 0..3 {
        reserve_outbound_request_seq(&state, &mut cache, first)
            .expect("first reserve control")
            .cancel_normal();
    }
    reserve_outbound_request_seq(&state, &mut cache, second)
        .expect("second reserve control")
        .cancel_normal();

    assert_eq!(
        state.remaining_outbound_sequences([first, second]),
        Some((u16::MAX as u64 + 1 - 3) + (u16::MAX as u64 + 1 - 1))
    );
    assert_eq!(
        state.remaining_outbound_sequences([first, SessionId::new(25).expect("missing reserve")]),
        None,
        "missing allocator state must not fabricate reserve capacity"
    );
}

#[cfg(not(miri))]
#[test]
fn every_sequence_is_allocated_exactly_once_before_rekey() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let mut cache = state.worker_capability();
    let session = SessionId::for_tests();

    for expected in 0..=u16::MAX {
        let reservation = reserve_outbound_request_seq(&state, &mut cache, session)
            .expect("the session owns each sequence exactly once");
        assert_eq!(reservation.sequence(), expected);
        if expected == u16::MAX {
            let evidence = reservation
                .arm_data_evidence()
                .expect("the exhausting sequence owns in-flight evidence");
            assert!(
                evidence
                    .complete_success_for_test()
                    .expect("complete final data evidence")
                    .is_none()
            );
        } else {
            reservation.cancel_normal();
        }
    }
    assert!(
        reserve_outbound_request_seq(&state, &mut cache, session).is_err(),
        "the sequence allocator must not wrap"
    );

    let next_session = SessionId::new(2).expect("valid session");
    assert_eq!(
        state.retire_outbound_sessions(&[session]),
        1,
        "the exhausted generation must retire before its physical window can be rebound"
    );
    let mut next_cache = state.worker_capability();
    let rekeyed = reserve_outbound_request_seq(&state, &mut next_cache, next_session)
        .expect("a new session restarts sequence allocation");
    assert_eq!(rekeyed.sequence(), 0);
    rekeyed.cancel_normal();
}

#[test]
#[doc = "pkthere-evidence|receive-replay-wrong-session-generation|ICMP-REPLAY-WINDOW-001|production-core|native|net::flow_state::icmp_sequence::tests::receive_rekey_rejects_the_old_session_even_when_sequence_is_reused"]
fn receive_rekey_rejects_the_old_session_even_when_sequence_is_reused() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let old_session = SessionId::for_tests();
    let new_session = SessionId::new(2).expect("valid session");
    activate_receive_session_for_test(&state, old_session);
    let old_frame = IcmpPayloadMeta::new(1, 2, 0, old_session, None);
    admit_inbound_sequence(&cache, &old_frame, None).expect("old session starts active");

    activate_receive_session_for_test(&state, new_session);
    let new_frame = IcmpPayloadMeta::new(1, 2, 0, new_session, None);
    admit_inbound_sequence(&cache, &new_frame, None).expect("new session may reuse sequence zero");
    assert!(
        admit_inbound_sequence(&cache, &old_frame, None).is_err(),
        "the retired session must not reclaim the replay window"
    );
}

#[test]
fn transmit_rollover_activates_the_paired_receive_replay_owner() {
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let capability = sequences.worker_capability();
    let exhausted = SessionId::new(81).expect("exhausted session");
    let successor = SessionId::new(83).expect("successor session");
    install_outbound_request_session(&sequences, exhausted).expect("install exhausted session");
    install_outbound_request_session(&sequences, successor).expect("install successor session");
    activate_receive_session_for_test(&sequences, exhausted);
    let flow = sequences.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let exhaustion = capability
        .own_tx_exhaustion(RekeyRequired::for_authority(
            capability.identity(),
            exhausted,
        ))
        .expect("bind exact exhaustion owner");

    exhaustion
        .activate_next_and_retire(
            &transition,
            successor,
            successor,
            SessionAdmissionSnapshot::empty(),
        )
        .expect("activate paired transmit and receive resources");

    assert_eq!(sequences.receive_session_id_for_tests(), Some(successor));
    transition
        .cancel_unpublished()
        .expect("release rollover flow transaction");
}

#[test]
#[doc = "pkthere-miri|Receive sequence wrap boundary|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::tests::receive_sequence_space_never_wraps_within_one_session"]
fn receive_sequence_space_never_wraps_within_one_session() {
    #[cfg(miri)]
    let state = IcmpSequenceArenaOwnerV1::new_receive_boundary_for_miri();
    #[cfg(miri)]
    assert_eq!(state.rx.receive_windows.len(), 2);
    #[cfg(not(miri))]
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let first_session = SessionId::new(21).expect("first session");
    let second_session = SessionId::new(22).expect("second session");
    activate_receive_session_for_test(&state, first_session);

    admit_inbound_sequence(
        &cache,
        &IcmpPayloadMeta::new(1, 2, u16::MAX - 1, first_session, None),
        None,
    )
    .expect("sequence 65534 is admitted");
    admit_inbound_sequence(
        &cache,
        &IcmpPayloadMeta::new(1, 2, u16::MAX, first_session, None),
        None,
    )
    .expect("sequence 65535 is admitted");
    assert!(
        admit_inbound_sequence(
            &cache,
            &IcmpPayloadMeta::new(1, 2, 0, first_session, None),
            None,
        )
        .is_err(),
        "sequence zero cannot synthesize a second epoch for the same session"
    );

    activate_receive_session_for_test(&state, second_session);
    admit_inbound_sequence(
        &cache,
        &IcmpPayloadMeta::new(1, 2, 0, second_session, None),
        None,
    )
    .expect("a new session owns a fresh sequence-zero value");
    cache.retire_control_plane();
}

#[test]
#[doc = "pkthere-evidence|icmp-sequence-physical-owner-finality|PHYSICAL-OWNER-FINALITY-001|production-core|native|net::flow_state::icmp_sequence::tests::physical_sequence_arenas_retire_only_after_every_worker_owner_returns"]
#[doc = "pkthere-miri|ICMP physical arena explicit-return finality|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::tests::physical_sequence_arenas_retire_only_after_every_worker_owner_returns"]
fn physical_sequence_arenas_retire_only_after_every_worker_owner_returns() {
    #[cfg(miri)]
    let owner = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
    #[cfg(not(miri))]
    let owner = IcmpSequenceArenaOwnerV1::new();
    let liveness = owner.liveness_probe_for_test();
    let first_worker = owner.worker_capability();
    let second_worker = super::duplicate_worker_sequence_capability_v1(&first_worker);
    let (tx_owner, rx_owner) = owner.into_directional();

    drop(tx_owner);
    drop(rx_owner);
    assert_eq!(
        liveness.arenas_are_live(),
        [true, true],
        "worker capabilities must keep both physical arenas owned after the construction owners leave"
    );

    first_worker.retire_control_plane();
    assert_eq!(
        liveness.arenas_are_live(),
        [true, true],
        "one returned capability cannot retire resources still owned by another participant"
    );

    second_worker.retire_control_plane();
    assert_eq!(
        liveness.arenas_are_live(),
        [false, false],
        "the final explicit control-plane return must destroy both physical arenas"
    );
}

#[test]
fn admission_pruning_releases_stale_candidate_replay_windows() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let first = SessionId::new(17).expect("first candidate");
    let second = SessionId::new(18).expect("second candidate");
    register_receive_candidate_for_test(&state, first).expect("register first candidate");
    register_receive_candidate_for_test(&state, second).expect("register second candidate");
    assert_eq!(state.tracked_receive_session_count_for_tests(), 2);

    retain_admitted_receive_sessions_for_test(&state, SessionAdmissionSnapshot::empty());
    assert_eq!(state.tracked_receive_session_count_for_tests(), 0);

    register_receive_candidate_for_test(&state, second)
        .expect("released capacity accepts a later candidate");
    assert_eq!(state.tracked_receive_session_count_for_tests(), 1);
}

#[test]
fn first_candidate_data_is_admitted_before_activation_and_keeps_its_replay_state() {
    let state = IcmpSequenceArenaOwnerV1::new();
    let cache = state.worker_capability();
    let candidate = SessionId::new(19).expect("candidate session");
    register_receive_candidate_for_test(&state, candidate).expect("register receive candidate");
    let first_data = IcmpPayloadMeta::new(1, 2, 7, candidate, None);

    admit_inbound_sequence(&cache, &first_data, None)
        .expect("first candidate data may trigger session activation");
    activate_receive_session_for_test(&state, candidate);
    assert!(
        admit_inbound_sequence(&cache, &first_data, None).is_err(),
        "activation must preserve the candidate replay window"
    );
}

#[test]
fn transactional_lock_initialization_preserves_the_first_data_replay_claim() {
    let (flow, state) = replay_owner_pair_for_test();
    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let mut rx = IcmpSequenceRxLifecycleV1::new();
    let cache = state.worker_capability();
    let session = SessionId::new(20).expect("session");
    let first_data = IcmpPayloadMeta::new(1, 2, 37, session, None);
    let transition = flow.reserve_client_flow();

    reset_sequence_state_and_seed_receive(&transition, &state, &mut tx, &mut rx, Some(&first_data))
        .expect("initialize lock sequence state");
    transition
        .cancel_unpublished()
        .expect("release replay initialization flow transaction");

    let duplicate = admit_inbound_sequence(&cache, &first_data, None)
        .expect_err("the lock-triggering data sequence remains claimed");
    assert_eq!(duplicate, SequenceAdmissionError::Duplicate);

    let next_data = IcmpPayloadMeta::new(1, 2, 38, session, None);
    admit_inbound_sequence(&cache, &next_data, None).expect("the next sequence remains admissible");
}
