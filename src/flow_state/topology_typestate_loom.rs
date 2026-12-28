#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    DEFAULT_FLOW_READER_LANES, FlowReaderLane, FlowRuntimeStateV1, FlowTopologyError,
    FlowTopologyV1,
};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;
use std::panic::{AssertUnwindSafe, catch_unwind};

// Loom's generator-backed root actor has a 4 KiB stack. The production
// topology owner has a deliberately deep consuming typestate/drop chain, so
// exercise abandonment on an explicitly sized modeled actor rather than
// letting scheduler stack capacity decide the evidence result.
const MODELED_TOPOLOGY_OWNER_STACK_BYTES: usize = 64 * 1024;

fn execute_on_sized_topology_actor(operation: impl FnOnce() + Send + 'static) {
    thread::Builder::new()
        .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
        .spawn(operation)
        .expect("sized topology model actor")
        .join()
        .expect("sized topology model actor join");
}

fn execute_real_reset(state: &FlowRuntimeStateV1) {
    let mut transaction = state.reserve_client_flow();
    let topology = transaction
        .reserve_topology()
        .expect("close production topology")
        .socket_transitions_applied()
        .expect("consume production socket phase")
        .manager_state_prepared()
        .expect("consume production manager phase");
    let (committed, dropped) = topology
        .commit_reset()
        .expect("commit production session reset");
    committed
        .stage_for_worker_publication()
        .expect("stage production visibility");
    transaction
        .into_staged_worker_publication()
        .expect("seal production worker publication")
        .complete_after_worker_ack()
        .expect("publish production topology");
    assert!(
        dropped.is_none(),
        "topology reset had no active reply-ID handshake"
    );
}

#[test]
#[doc = "pkthere-evidence|flow-topology-publication|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_flow_topology_typestate_publishes_only_after_session_commit"]
fn production_flow_topology_typestate_publishes_only_after_session_commit() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let state =
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
            let initial_epoch = state.flow_epoch();
            let reader_state = Arc::clone(&state);
            let reader = thread::Builder::new()
                .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                .spawn(move || {
                    if let Ok(permit) = reader_state.try_topology_read(FlowReaderLane::new(0)) {
                        let snapshot = reader_state
                            .admission_snapshot_with_read(&permit)
                            .expect("permit-bound production snapshot");
                        assert_eq!(snapshot.locked, reader_state.is_locked());
                        permit.release();
                    }
                })
                .expect("sized topology reader actor");
            execute_real_reset(&state);
            reader.join().expect("production topology reader");
            assert!(state.flow_epoch() > initial_epoch);
        });
    });
}

#[test]
#[doc = "pkthere-evidence|parked-flow-contender-release-loom|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_parked_publication_contender_cannot_poison_fifo"]
fn production_parked_publication_contender_cannot_poison_fifo() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let coordinator =
                Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
            let runtime = Arc::new(
                FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(
                    1,
                    DEFAULT_FLOW_READER_LANES,
                ),
            );
            let contender_coordinator = Arc::clone(&coordinator);
            let contender_runtime = Arc::clone(&runtime);
            let parked = coordinator
                .try_reserve_with_runtime_wake(&runtime)
                .expect("reserve production publication owner")
                .prepare_for_session_commit()
                .expect("prepare production publication owner")
                .commit_session(0, 1)
                .expect("commit production publication owner")
                .park_for_worker_publication()
                .expect("park production publication owner");
            let contender = thread::Builder::new()
                .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                .spawn(move || {
                    assert!(matches!(
                        contender_coordinator.try_reserve_with_runtime_wake(&contender_runtime),
                        Err(FlowTopologyError::Busy)
                    ));
                })
                .expect("sized parked-publication contender");
            contender.join().expect("parked publication contender");
            parked
                .publish()
                .expect("parked owner remains publishable after contention");
            coordinator
                .try_reserve_with_runtime_wake(&runtime)
                .expect("later production writer")
                .rollback()
                .expect("later production writer releases");
        });
    });
}

#[test]
#[doc = "pkthere-evidence|prepared-flow-socket-contention-retains-gate|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_prepared_socket_contention_cannot_reopen_flow_admission"]
fn production_prepared_socket_contention_cannot_reopen_flow_admission() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let state =
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
            let mut transaction = state.reserve_client_flow();
            let prepared = transaction
                .prepare_topology_reservation()
                .expect("prepare immutable flow visibility before socket closure");

            // A retryable socket-lane loss drops only this preparatory borrow. The
            // exact flow writer remains owned and admission must stay closed until
            // the retained control-plane transaction reaches a terminal.
            drop(prepared);
            let contender_state = Arc::clone(&state);
            let contender = thread::spawn(move || {
                assert!(matches!(
                    contender_state.try_topology_read(FlowReaderLane::new(0)),
                    Err(FlowTopologyError::Busy)
                ));
            });
            contender.join().expect("flow admission contender");

            transaction
                .cancel_unpublished()
                .expect("cancel retained prepared flow owner");
            let permit = state
                .try_topology_read(FlowReaderLane::new(0))
                .expect("cancelled owner reopens topology reads");
            permit.release();
        });
    });
}

#[test]
#[doc = "pkthere-evidence|reresolve-pre-manager-contention-rollback-loom|MANAGER-ACK-FINALITY-001|production-core|loom|net::flow_state::topology_typestate_loom::production_reresolve_manager_contention_returns_the_exact_flow_owner_before_retry"]
fn production_reresolve_manager_contention_returns_the_exact_flow_owner_before_retry() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let state =
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
            let mut transaction = state.reserve_client_flow();
            let prepared = transaction
                .prepare_topology_reservation()
                .expect("prepare topology without decomposing its outer flow owner");

            // This is the exact pre-manager-publication retry edge: manager
            // reservation reports contention while the flow is already closed.
            let contender_state = Arc::clone(&state);
            let contender = thread::spawn(move || {
                assert!(matches!(
                    contender_state.try_topology_read(FlowReaderLane::new(0)),
                    Err(FlowTopologyError::Busy)
                ));
            });
            contender.join().expect("closed-flow contender");
            // Only the borrow-only preparation token is discarded, after which
            // the complete outer transaction reaches its consuming cancellation.
            drop(prepared);
            transaction
                .cancel_unpublished()
                .expect("contention consumes the complete unpublished flow owner");

            // The next topology-preparation attempt must acquire and terminalize
            // the real production writer.  Poisoned here reproduces the former
            // Vec-drop bug where the raw topology writer had been moved out.
            let mut retry = state.reserve_client_flow();
            retry
                .reserve_topology()
                .expect("retry acquires an unpoisoned topology writer")
                .return_unapplied()
                .expect("retry returns the exact writer to its outer owner");
            retry
                .cancel_unpublished()
                .expect("retry consumes its reconstructed complete owner");
            let reader = state
                .try_topology_read(FlowReaderLane::new(0))
                .expect("retry rollback leaves topology readable");
            reader.release();
        });
    });
}

#[test]
#[should_panic(expected = "weakened pre-manager contention poisoned the retry")]
#[doc = "pkthere-evidence|reresolve-pre-manager-contention-rollback-weakened|MANAGER-ACK-FINALITY-001|negative-control|loom|net::flow_state::topology_typestate_loom::weakened_reresolve_contention_drops_the_decomposed_topology_writer"]
fn weakened_reresolve_contention_drops_the_decomposed_topology_writer() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let state =
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
            let mut transaction = state.reserve_client_flow();

            // Exact former ordering: topology authority was moved into the
            // visibility Vec before the fallible manager reservation.  Normal
            // Vec destruction then ran the fail-closed abandonment Drop.
            let decomposed_visibility = transaction
                .reserve_topology()
                .expect("old path decomposes topology before manager reservation");
            drop(decomposed_visibility);
            assert!(
                !matches!(
                    state.try_topology_read(FlowReaderLane::new(0)),
                    Err(FlowTopologyError::Poisoned)
                ),
                "weakened pre-manager contention poisoned the retry"
            );
        });
    });
}

#[test]
#[doc = "pkthere-evidence|flow-nonblocking-close-generation-guard-loom|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_nonblocking_writer_preserves_snapshot_generation_until_the_old_reader_releases"]
fn production_nonblocking_writer_preserves_snapshot_generation_until_the_old_reader_releases() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(1));
            let runtime = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
            let acquired = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            let reader_coordinator = Arc::clone(&coordinator);
            let reader_acquired = Arc::clone(&acquired);
            let reader_release = Arc::clone(&release);
            let reader = thread::Builder::new()
                .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                .spawn(move || {
                    let old_reader = reader_coordinator
                        .try_read_lane(FlowReaderLane::new(0))
                        .expect("old-generation reader");
                    reader_acquired.store(true, Ordering::Release);
                    while !reader_release.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    old_reader.release();
                })
                .expect("sized old-generation reader actor");
            while !acquired.load(Ordering::Acquire) {
                thread::yield_now();
            }

            assert!(matches!(
                coordinator.try_reserve_with_runtime_wake(&runtime),
                Err(FlowTopologyError::Busy)
            ));
            assert!(matches!(
                coordinator.try_reserve_with_runtime_wake(&runtime),
                Err(FlowTopologyError::Busy)
            ));

            release.store(true, Ordering::Release);
            reader.join().expect("join old reader");
            coordinator
                .try_reserve_with_runtime_wake(&runtime)
                .expect("writer after old-generation acknowledgement")
                .rollback()
                .expect("publish fresh generation");
            let current = coordinator
                .try_read_lane(FlowReaderLane::new(0))
                .expect("reader after fresh publication");
            assert_eq!(current.transaction_epoch(), 1);
        });
    });
}

#[test]
#[doc = "pkthere-evidence|flow-topology-unwind|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_unwind_during_flow_topology_transaction_fails_closed"]
fn production_unwind_during_flow_topology_transaction_fails_closed() {
    loom::model(|| {
        execute_on_sized_topology_actor(|| {
            let state =
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
            let unwind_state = Arc::clone(&state);
            let unwind = thread::Builder::new()
                .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                .spawn(move || {
                    catch_unwind(AssertUnwindSafe(|| {
                        let mut transaction = unwind_state.reserve_client_flow();
                        let _socket_applied = transaction
                            .reserve_topology()
                            .expect("close production topology")
                            .socket_transitions_applied()
                            .expect("consume production socket phase");
                        panic!("injected production topology abandonment");
                    }))
                })
                .expect("topology abandonment actor")
                .join()
                .expect("topology abandonment actor join");
            assert!(unwind.is_err());
            assert!(matches!(
                state.try_topology_read(FlowReaderLane::new(0)),
                Err(FlowTopologyError::Poisoned | FlowTopologyError::Busy)
            ));
        });
    });
}

#[test]
#[doc = "pkthere-evidence|flow-topology-armed-drop-owner-retention-loom|FLOW-TOPOLOGY-TYPESTATE-001|production-core|loom|net::flow_state::topology_typestate_loom::production_owned_topology_abandonment_retains_the_bound_arc_and_excludes_a_successor"]
fn production_owned_topology_abandonment_retains_the_bound_arc_and_excludes_a_successor() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
            .spawn(move || {
                let coordinator = std::sync::Arc::new(FlowTopologyV1::with_reader_lanes(1));
                let runtime = std::sync::Arc::new(
                    FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1),
                );
                let writer = coordinator
                    .try_reserve_owned_with_runtime_wake(&runtime)
                    .expect("reserve owned production topology writer");
                let retained_owner_count = std::sync::Arc::strong_count(&coordinator);
                let abandoned = Arc::new(AtomicBool::new(false));
                let abandonment_published = Arc::clone(&abandoned);
                let abandoner = thread::Builder::new()
                    .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                    .spawn(move || {
                        drop(writer);
                        abandonment_published.store(true, Ordering::Release);
                    })
                    .expect("owned topology abandoner actor");
                let successor_coordinator = std::sync::Arc::clone(&coordinator);
                let successor_runtime = std::sync::Arc::clone(&runtime);
                let successor_abandoned = Arc::clone(&abandoned);
                let successor = thread::Builder::new()
                    .stack_size(MODELED_TOPOLOGY_OWNER_STACK_BYTES)
                    .spawn(move || {
                        while !successor_abandoned.load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        assert!(matches!(
                            successor_coordinator
                                .try_reserve_owned_with_runtime_wake(&successor_runtime),
                            Err(FlowTopologyError::Poisoned)
                        ));
                    })
                    .expect("owned topology successor actor");
                abandoner.join().expect("owned topology abandoner");
                successor.join().expect("owned topology successor");
                assert_eq!(
                    std::sync::Arc::strong_count(&coordinator),
                    retained_owner_count,
                    "armed production Drop must retain every bound Arc owner"
                );
            })
            .expect("owned topology root actor")
            .join()
            .expect("owned topology root actor join");
    });
}

#[test]
#[should_panic(expected = "weakened armed drop released its physical owner")]
#[doc = "pkthere-evidence|flow-topology-armed-drop-owner-retention-weakened|FLOW-TOPOLOGY-TYPESTATE-001|negative-control|loom|net::flow_state::topology_typestate_loom::weakened_topology_drop_implicitly_releases_its_arc_owner"]
fn weakened_topology_drop_implicitly_releases_its_arc_owner() {
    struct WeakenedTopologyOwnerV1 {
        _owner: std::sync::Arc<FlowTopologyV1>,
    }

    loom::model(|| {
        let coordinator = std::sync::Arc::new(FlowTopologyV1::with_reader_lanes(1));
        let weakened = WeakenedTopologyOwnerV1 {
            _owner: std::sync::Arc::clone(&coordinator),
        };
        let retained_owner_count = std::sync::Arc::strong_count(&coordinator);
        drop(weakened);
        assert_eq!(
            std::sync::Arc::strong_count(&coordinator),
            retained_owner_count,
            "weakened armed drop released its physical owner"
        );
    });
}
