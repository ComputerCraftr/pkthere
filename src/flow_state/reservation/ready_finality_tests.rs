use super::PendingReadyPublicationV1;
use crate::allocation_test_support::count_allocations;
use crate::flow_state::{FlowRuntimeStateV1, SessionId, SessionKey};
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::{Duration, Instant};

fn stage_exact_ready_candidate(state: &FlowRuntimeStateV1) {
    stage_ready_candidate(state, SessionKey::for_tests());
}

fn stage_ready_candidate(state: &FlowRuntimeStateV1, session_key: SessionKey) {
    let now = Instant::now();
    let mut owner =
        lock_authority_or_shutdown(&state.session_pool_tx, "ready finality allocation fixture");
    let permit = owner
        .pool
        .reserve_candidate_permit
        .take()
        .expect("fixture owns the reserve candidate permit");
    assert!(
        owner
            .pool
            .pending_ready_publication
            .replace(PendingReadyPublicationV1 {
                permit,
                session_key,
                started_at: now,
                publication_deadline: now + Duration::from_secs(1),
            })
            .is_none()
    );
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|ready-publication-two-generation-finality-native|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::reservation::ready_finality_tests::two_ready_publications_complete_in_order_without_incomplete_evidence"]
fn two_ready_publications_complete_in_order_without_incomplete_evidence() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1);
    stage_ready_candidate(
        &state,
        SessionKey::for_tests_with(SessionId::new(41).expect("first session"), 0),
    );
    let mut owner = lock_authority_or_shutdown(
        &state.session_pool_tx,
        "pending ready finality excludes successor candidate",
    );
    assert!(
        owner.pool.begin_reserve_candidate_admission().is_none(),
        "pending ready finality must retain the sole candidate-start authority"
    );
    owner.terminal_release();
    state
        .reserve_client_flow()
        .publish_admission_snapshot_and_cancel()
        .expect("first ready publication");
    stage_ready_candidate(
        &state,
        SessionKey::for_tests_with(SessionId::new(43).expect("second session"), 1),
    );
    state
        .reserve_client_flow()
        .publish_admission_snapshot_and_cancel()
        .expect("second ready publication");

    let snapshot = state.session_pool_snapshot();
    assert_eq!(snapshot.pool.transmit_ready, 2);
    assert!(snapshot.pool.synchronized_transmit_runway_ready());
    assert_eq!(snapshot.metrics.ready_publications, 2);
    assert_eq!(snapshot.metrics.candidate_negotiations_completed, 2);
}

#[test]
#[doc = "pkthere-evidence|ready-publication-complete-transaction-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|net::flow_state::reservation::ready_finality_tests::ready_publication_complete_transaction_is_allocation_free"]
#[doc = "pkthere-allocation-supplement|ready-publication-complete-transaction-v1"]
fn ready_publication_complete_transaction_is_allocation_free() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    stage_exact_ready_candidate(&state);
    let transaction = state.reserve_client_flow();

    let (completed, allocations) =
        count_allocations(|| transaction.publish_admission_snapshot_and_cancel());
    completed.expect("consume exact ready-publication transaction");
    assert_eq!(allocations, 0);

    let snapshot = state.session_pool_snapshot();
    assert_eq!(snapshot.pool.transmit_ready, 1);
    assert!(snapshot.pool.synchronized_transmit_runway_ready());
    assert_eq!(snapshot.metrics.ready_publications, 1);
}
