#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    MODELED_SEQUENCE_OWNER_STACK_BYTES, execute_modeled_rollover_evidence,
    execute_modeled_session_reset, flow_with_ready_tx,
};
use crate::flow_state::FlowMutationError;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
#[doc = "pkthere-evidence|session-pool-rollover-reset|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::rollover_reset::production_control_owner_orders_tx_rollover_and_reset_with_one_terminal_active_owner"]
fn production_control_owner_orders_tx_rollover_and_reset_with_one_terminal_active_owner() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let modeled = flow_with_ready_tx();
                let state = modeled.state;
                let cache = modeled.first_cache;
                let required = modeled.first_exhaustion;
                assert!(
                    state
                        .session_pool_snapshot()
                        .pool
                        .synchronized_transmit_runway_ready()
                );
                let first_event = Arc::new(AtomicU64::new(0));
                let rollover_order = Arc::clone(&first_event);
                let rollover_arrival = thread::spawn(move || {
                    rollover_order
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let reset_order = Arc::clone(&first_event);
                let reset_arrival = thread::spawn(move || {
                    reset_order
                        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let rollover_won = rollover_arrival.join().unwrap();
                let reset_won = reset_arrival.join().unwrap();
                assert_ne!(
                    rollover_won, reset_won,
                    "exactly one lifecycle event must arrive first"
                );
                let result = if first_event.load(Ordering::Acquire) == 1 {
                    let result = execute_modeled_rollover_evidence(&state, cache, required);
                    assert!(
                        state
                            .session_pool_snapshot()
                            .pool
                            .synchronized_transmit_runway_ready(),
                        "a handoff must retain generation-bound startup admission"
                    );
                    execute_modeled_session_reset(&state);
                    result
                } else {
                    execute_modeled_session_reset(&state);
                    execute_modeled_rollover_evidence(&state, cache, required)
                };
                assert!(
                    result.is_ok() || matches!(result, Err(FlowMutationError::Authority(_))),
                    "reset race must have a typed terminal outcome",
                );
                let snapshot = state.admission_snapshot();
                assert!(!snapshot.locked);
                assert_eq!(snapshot.upstream_transmit_session_id, None);
                assert_eq!(state.upstream_session_id(), None);
                assert!(
                    !snapshot
                        .session_pool
                        .pool
                        .synchronized_transmit_runway_ready(),
                    "reset must invalidate the preceding generation's runway admission"
                );
            })
            .expect("spawn full transmit-rollover reset composition")
            .join()
            .expect("full transmit-rollover reset composition");
    });
}

#[test]
#[should_panic(expected = "weakened runway retention reclosed admission after handoff")]
#[doc = "pkthere-evidence|icmp-runway-handoff-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::rollover_reset::weakened_runway_retention_recloses_admission_after_handoff"]
fn weakened_runway_retention_recloses_admission_after_handoff() {
    loom::model(|| {
        let admitted = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let modeled = flow_with_ready_tx();
                let owner = modeled
                    .state
                    .session_pool_tx
                    .try_lock()
                    .expect("exact pool owner");
                let mut owner = owner;
                // Exact weakened control: omit the retained publication fact,
                // restoring the old instantaneous-full-pool admission rule.
                owner.pool.synchronized_runway_generation = None;
                owner.terminal_release();
                execute_modeled_rollover_evidence(
                    &modeled.state,
                    modeled.first_cache,
                    modeled.first_exhaustion,
                )
                .expect("actual-core handoff");
                modeled
                    .state
                    .session_pool_snapshot()
                    .pool
                    .synchronized_transmit_runway_ready()
            })
            .expect("spawn actual-core runway model")
            .join()
            .expect("runway model");
        assert!(
            admitted,
            "weakened runway retention reclosed admission after handoff"
        );
    });
}
