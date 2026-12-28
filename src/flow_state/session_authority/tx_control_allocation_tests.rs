use crate::allocation_test_support::count_allocations;
use crate::flow_state::session_authority::PendingReadyPublicationV1;
use crate::flow_state::session_authority::tx_control::BoundReadySessionInsertionV1;
use crate::flow_state::session_authority::tx_control_test_support::{
    fixed_tx_control_error_for_test, retained_ready_insertion_for_allocation_test,
};
use crate::flow_state::{FlowRuntimeStateV1, SessionId, SessionKey};
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::Duration;
use std::time::Instant;

fn stage_ready(state: &FlowRuntimeStateV1, ordinal: u32) {
    let session = SessionId::new(u64::from(100 + ordinal)).expect("nonzero test session");
    let now = Instant::now();
    let mut owner = lock_authority_or_shutdown(
        &state.session_pool_tx,
        "ready publication capacity allocation fixture",
    );
    let permit = owner
        .pool
        .reserve_candidate_permit
        .take()
        .expect("fixture reserve candidate permit");
    assert!(
        owner
            .pool
            .pending_ready_publication
            .replace(PendingReadyPublicationV1 {
                permit,
                session_key: SessionKey::for_tests_with(session, ordinal),
                started_at: now,
                publication_deadline: now + Duration::from_secs(1),
            })
            .is_none()
    );
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|tx-control-hot-failure-static|PUBLICATION-NO-ALLOC-001|production-core|native|net::flow_state::session_authority::tx_control_allocation_tests::rollover_hot_failure_construction_and_drop_are_allocation_free"]
#[doc = "pkthere-allocation-supplement|tx-rollover-hot-failure-v1"]
fn rollover_hot_failure_construction_and_drop_are_allocation_free() {
    let ((), allocations) = count_allocations(|| {
        for _ in 0..4 {
            let error = fixed_tx_control_error_for_test();
            assert_eq!(error.kind(), std::io::ErrorKind::Other);
            assert!(error.get_ref().is_none());
            drop(error);
        }
    });
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-evidence|ready-reserve-publication-preallocated|PUBLICATION-NO-ALLOC-001|production-core|native|net::flow_state::session_authority::tx_control_allocation_tests::ready_publication_near_full_is_allocation_free_and_full_target_fails_closed"]
#[doc = "pkthere-allocation-evidence|allocation-hot-flow-state-session-authority-boundreadysessioninsertion-execute|invoke"]
fn ready_publication_near_full_is_allocation_free_and_full_target_fails_closed() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    for ordinal in [1, 3, 4] {
        stage_ready(&state, ordinal);
        state
            .reserve_client_flow()
            .publish_admission_snapshot_and_cancel()
            .expect("pre-fill ready publication");
    }
    assert_eq!(state.session_pool_snapshot().pool.transmit_ready, 3);

    stage_ready(&state, 2);
    let (inserted, insertion_allocations) = count_allocations(|| {
        state
            .reserve_client_flow()
            .publish_admission_snapshot_and_cancel()
    });
    inserted.expect("preallocated final ready slot");
    assert_eq!(insertion_allocations, 0);
    assert_eq!(state.session_pool_snapshot().pool.transmit_ready, 4);

    stage_ready(&state, 5);
    let (rejected, rejection_allocations) = count_allocations(|| {
        state
            .reserve_client_flow()
            .publish_admission_snapshot_and_cancel()
    });
    assert!(rejected.is_err());
    assert_eq!(rejection_allocations, 0);
    assert_eq!(state.session_pool_snapshot().pool.transmit_ready, 4);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-tx-control-boundreadysessioninsertion-drop|drop"]
fn armed_ready_session_insertion_drop_is_fixed_and_retains_exact_session_owner() {
    let probe = std::sync::Arc::new(());
    let owner: BoundReadySessionInsertionV1<'static> =
        retained_ready_insertion_for_allocation_test(std::sync::Arc::clone(&probe));
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
}
