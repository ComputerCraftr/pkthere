use crate::allocation_test_support::count_allocations;
use crate::flow_state::DeferredPeerControl;
use crate::net::framing_shim::{SessionActivated, SessionKey};
use crate::net::icmp_sequence::{
    DataSequenceEvidenceState, DeferredDataControlOutcome, IcmpSequenceTxLifecycleV1,
    claim_prepared_outbound_session, replay_owner_pair_for_test,
};
use crate::runtime_support::ShutdownControllerV1;
use crate::worker_support::StableProtocolReservationV1;
use std::time::Instant;

#[test]
#[doc = "pkthere-evidence|completion-caller-activation-retry|SEND-COMPLETION-NO-OVERWRITE-001|production-core|native|net::flow_state::icmp_sequence::transmit_completion_window::caller_tests::maintenance_and_activation_retry_preserve_the_actual_completion_incarnation"]
#[doc = "pkthere-allocation-supplement|completion-caller-activation-retry"]
fn maintenance_and_activation_retry_preserve_the_actual_completion_incarnation() {
    let (flow, arena) = replay_owner_pair_for_test();
    let (tx_arena, rx_arena) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    let key = SessionKey::fresh_initial().unwrap();
    let session = key.session_id();
    lifecycle
        .prepare_control_send_session(&tx_arena, session)
        .unwrap();
    let worker = arena.worker_capability();
    let reserved = claim_prepared_outbound_session(&worker, session)
        .unwrap()
        .acquire_protocol()
        .unwrap();
    assert_eq!(reserved.sequence(), 0);
    let armed = reserved.arm_data_evidence().unwrap();

    // These are the same installation and explicit cancellation paths used by
    // maintenance and a contended handshake publication. Neither may retire an
    // already installed active session or reset its sequence allocator.
    let ((), allocations) = count_allocations(|| {
        lifecycle
            .prepare_control_send_session(&tx_arena, session)
            .unwrap();
        lifecycle
            .prepare_tx_session_activation(&tx_arena, &rx_arena, session)
            .unwrap()
            .cancel();
    });
    assert_eq!(allocations, 0);
    assert_eq!(
        worker.outbound_data_evidence(session, 0),
        DataSequenceEvidenceState::InFlight
    );
    let control = DeferredPeerControl::SessionActivated {
        control: SessionActivated::new(key, 0),
        observed_at: Instant::now(),
    };
    assert_eq!(
        worker.defer_outbound_data_control(session, control),
        DeferredDataControlOutcome::Deferred
    );
    assert_eq!(armed.complete_success_for_test().unwrap(), Some(control));

    let activation = lifecycle
        .prepare_tx_session_activation(&tx_arena, &rx_arena, session)
        .unwrap();
    let transition = flow.reserve_client_flow();
    let activated_worker = activation
        .bind_control_plane(&transition, key.response_session_id())
        .commit()
        .unwrap();
    transition.cancel_unpublished().unwrap();
    let next = claim_prepared_outbound_session(&activated_worker, session)
        .unwrap()
        .acquire_protocol()
        .unwrap();
    assert_eq!(
        next.sequence(),
        1,
        "activation retry must not rewind the existing allocator"
    );
    next.cancel_normal();

    lifecycle.retire_control_send_session(&tx_arena, session);
    let replacement = SessionKey::fresh_initial().unwrap();
    assert_ne!(session, replacement.session_id());
    lifecycle
        .prepare_control_send_session(&tx_arena, replacement.session_id())
        .unwrap();
    assert_eq!(
        worker.defer_outbound_data_control(session, control),
        DeferredDataControlOutcome::Rejected
    );
    let reserved = claim_prepared_outbound_session(&worker, replacement.session_id())
        .unwrap()
        .acquire_protocol()
        .unwrap();
    assert_eq!(
        reserved.sequence(),
        0,
        "fresh identity may reuse bounded physical storage"
    );
    reserved.cancel_normal();
    lifecycle.retire_control_send_session(&tx_arena, replacement.session_id());
    activated_worker.retire_control_plane();
    worker.retire_control_plane();
    let shutdown = ShutdownControllerV1::new(1).unwrap();
    shutdown.request_graceful();
    assert!(
        flow.finish_packet_lifecycles_for_shutdown_control_plane(
            shutdown
                .process_shutdown_finality_permit()
                .unwrap()
                .authorize_flow()
        )
    );
}

#[test]
fn explicit_same_id_reinstallation_is_not_a_freshness_authority() {
    let (flow, arena) = replay_owner_pair_for_test();
    let (tx_arena, _rx_arena) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    let key = SessionKey::fresh_initial().unwrap();
    let session = key.session_id();
    let worker = arena.worker_capability();
    lifecycle
        .prepare_control_send_session(&tx_arena, session)
        .unwrap();
    let first = claim_prepared_outbound_session(&worker, session)
        .unwrap()
        .acquire_protocol()
        .unwrap();
    assert_eq!(first.sequence(), 0);
    assert_eq!(
        first
            .arm_data_evidence()
            .unwrap()
            .complete_success_for_test()
            .unwrap(),
        None,
        "the delayed control refers to an original sequence that really completed sending"
    );
    lifecycle.retire_control_send_session(&tx_arena, session);

    // The actual lower caller API permits this. Normal upstream identity
    // producers must not request it; the lease cannot distinguish a network
    // packet that was delayed before acquiring any incarnation binding.
    lifecycle
        .prepare_control_send_session(&tx_arena, session)
        .unwrap();
    let repeated = claim_prepared_outbound_session(&worker, session)
        .unwrap()
        .acquire_protocol()
        .unwrap();
    assert_eq!(repeated.sequence(), 0);
    let armed = repeated.arm_data_evidence().unwrap();
    let delayed = DeferredPeerControl::SessionActivated {
        control: SessionActivated::new(key, 0),
        observed_at: Instant::now(),
    };
    assert_eq!(
        worker.defer_outbound_data_control(session, delayed),
        DeferredDataControlOutcome::Deferred
    );
    assert_eq!(armed.complete_success_for_test().unwrap(), Some(delayed));
    lifecycle.retire_control_send_session(&tx_arena, session);
    worker.retire_control_plane();
    let shutdown = ShutdownControllerV1::new(1).unwrap();
    shutdown.request_graceful();
    assert!(
        flow.finish_packet_lifecycles_for_shutdown_control_plane(
            shutdown
                .process_shutdown_finality_permit()
                .unwrap()
                .authorize_flow()
        )
    );
}
