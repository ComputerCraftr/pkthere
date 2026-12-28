#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{Arc, AtomicBool, FlowRuntimeStateV1, Ordering};
use crate::authority::ModeledAuthorityContextV1;
use crate::authority::OperationId::RefcountClone;
use crate::authority::OperationId::ThreadJoin;
use crate::authority::modeled_operation;
use loom::thread;

const MODELED_TOPOLOGY_CONTENTION_STACK_BYTES: usize = 4 * 1024 * 1024;

#[test]
#[doc = "pkthere-evidence|flow-reservation-topology-contention-release|RESERVATION-TYPESTATE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::topology_contention::production_topology_contention_releases_the_exact_fifo_reservation"]
fn production_topology_contention_releases_the_exact_fifo_reservation() {
    check_production_topology_contention();
}

fn check_production_topology_contention() {
    loom::model(|| {
        let model_operations = ModeledAuthorityContextV1::new();
        let actor = thread::Builder::new()
            .stack_size(MODELED_TOPOLOGY_CONTENTION_STACK_BYTES)
            .spawn(|| {
                let operations = ModeledAuthorityContextV1::new();
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let ready = Arc::new(AtomicBool::new(false));
                let release = Arc::new(AtomicBool::new(false));
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_state = Arc::clone(&state);
                clone_operation.terminal_release();
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_ready = Arc::clone(&ready);
                clone_operation.terminal_release();
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_release = Arc::clone(&release);
                clone_operation.terminal_release();
                let holder = thread::Builder::new()
                    .stack_size(MODELED_TOPOLOGY_CONTENTION_STACK_BYTES)
                    .spawn(move || {
                        let topology = holder_state
                            .topology
                            .try_reserve_with_runtime_wake(holder_state.as_ref())
                            .expect("hold the physical topology writer");
                        holder_ready.store(true, Ordering::Release);
                        while !holder_release.load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        topology.cancel().expect("release topology contention");
                    })
                    .expect("spawn topology holder");
                while !ready.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                assert!(
                    matches!(
                        state.try_reserve_client_flow(),
                        Err(crate::net::sock_mgr::transaction_lock::ReservationError::TimedOut)
                    ),
                    "topology contention must reject the composed reservation"
                );
                release.store(true, Ordering::Release);
                let join_operation = modeled_operation(&operations, ThreadJoin);
                let holder_result = holder.join();
                join_operation.terminal_release();
                holder_result.expect("topology holder");
                state
                    .client_flow_reservation
                    .try_reserve()
                    .expect("failed composition must release its exact FIFO reservation")
                    .rollback()
                    .expect("release successor FIFO reservation");
            })
            .expect("spawn topology-contention transaction");
        let join_operation = modeled_operation(&model_operations, ThreadJoin);
        let actor_result = actor.join();
        join_operation.terminal_release();
        actor_result.expect("topology-contention transaction");
    });
}

#[test]
#[should_panic(expected = "weakened topology failure retained the FIFO reservation")]
#[doc = "pkthere-evidence|flow-reservation-topology-contention-weakened|RESERVATION-TYPESTATE-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::topology_contention::weakened_topology_failure_without_fifo_terminal_blocks_the_successor"]
fn weakened_topology_failure_without_fifo_terminal_blocks_the_successor() {
    check_weakened_topology_contention();
}

fn check_weakened_topology_contention() {
    loom::model(|| {
        let model_operations = ModeledAuthorityContextV1::new();
        let actor = thread::Builder::new()
            .stack_size(MODELED_TOPOLOGY_CONTENTION_STACK_BYTES)
            .spawn(|| {
                let operations = ModeledAuthorityContextV1::new();
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let ready = Arc::new(AtomicBool::new(false));
                let release = Arc::new(AtomicBool::new(false));
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_state = Arc::clone(&state);
                clone_operation.terminal_release();
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_ready = Arc::clone(&ready);
                clone_operation.terminal_release();
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let holder_release = Arc::clone(&release);
                clone_operation.terminal_release();
                let holder = thread::Builder::new()
                    .stack_size(MODELED_TOPOLOGY_CONTENTION_STACK_BYTES)
                    .spawn(move || {
                        let topology = holder_state
                            .topology
                            .try_reserve_with_runtime_wake(holder_state.as_ref())
                            .expect("hold the physical topology writer");
                        holder_ready.store(true, Ordering::Release);
                        while !holder_release.load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        topology.cancel().expect("release topology contention");
                    })
                    .expect("spawn weakened topology holder");
                while !ready.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                let reservation = state
                    .client_flow_reservation
                    .try_reserve()
                    .expect("claim the FIFO half of the weakened composition");
                drop(reservation);
                release.store(true, Ordering::Release);
                let join_operation = modeled_operation(&operations, ThreadJoin);
                let holder_result = holder.join();
                join_operation.terminal_release();
                holder_result.expect("topology holder");
                // Return the observation so actor-owned Loom resources retire
                // while the scheduler is still installed.
                match state.client_flow_reservation.try_reserve() {
                    Ok(successor) => {
                        successor
                            .rollback()
                            .expect("release successor FIFO reservation");
                        false
                    }
                    Err(_) => true,
                }
            })
            .expect("spawn weakened topology-contention transaction");
        let join_operation = modeled_operation(&model_operations, ThreadJoin);
        let actor_result = actor.join();
        join_operation.terminal_release();
        let blocked = actor_result.expect("weakened topology-contention transaction");
        assert!(
            !blocked,
            "weakened topology failure retained the FIFO reservation"
        );
    });
}
