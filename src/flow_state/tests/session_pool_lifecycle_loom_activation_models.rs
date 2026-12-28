#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{FlowReaderLane, FlowRuntimeStateV1};
use crate::diagnostics::PacketTraceId;
use crate::flow_state::tests::session_authority::abandon_session_activation_after_staging_for_test;
use crate::flow_state::tests::session_authority::weakened_rebind_activation_epoch_for_model;
use crate::flow_state::tests::session_pool_lifecycle_loom::execute_modeled_session_reset;
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::flow_state::tests::test_support::pending_client_lock;
use loom::sync::Arc;
use loom::thread;
use std::panic::{AssertUnwindSafe, catch_unwind};

const MODELED_SEQUENCE_OWNER_STACK_BYTES: usize = 4 * 1024 * 1024;

#[test]
#[doc = "pkthere-evidence|session-activation-concurrent-fresh-epochs|SESSION-POOL-GROUP-PUBLICATION-001|production-core|loom|net::flow_state::tests::session_pool_lifecycle_loom_activation_models::production_session_activation_control_owner_publishes_fresh_epochs_sequentially"]
fn production_session_activation_control_owner_publishes_fresh_epochs_sequentially() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let pending = pending_client_lock();
                state
                    .set_pending_icmp_client_lock(
                        pending,
                        PacketTraceId {
                            worker_id: 0,
                            c2u: true,
                            packet_id: 1,
                        },
                        0,
                    )
                    .expect("install modeled receive identity");
                let receive_publication = state
                    .try_reserve_client_flow()
                    .expect("candidate admission must release both flow owners");
                receive_publication
                    .publish_locked_retained_for_interleaving(pending.flow_key)
                    .expect("publish modeled receive identity");
                receive_publication
                    .cancel_unpublished()
                    .expect("receive publication must consume its exact FIFO owner");
                activate_upstream_session(&state, 17);
                let initial_epoch = state.flow_epoch();
                execute_modeled_session_reset(&state);
                let first_epoch = state.flow_epoch();
                assert!(first_epoch > initial_epoch);
                execute_modeled_session_reset(&state);
                assert!(state.flow_epoch() > first_epoch);
                let snapshot = state.admission_snapshot();
                assert!(!snapshot.locked);
                assert_eq!(snapshot.client_receive_session_id, None);
                assert_eq!(snapshot.upstream_transmit_session_id, None);
            })
            .expect("spawn concurrent grouped reset composition")
            .join()
            .expect("concurrent grouped reset composition");
    });
}

#[test]
#[doc = "pkthere-evidence|session-activation-exact-flow-binding|SESSION-POOL-GROUP-PUBLICATION-001|production-core|loom|net::flow_state::tests::session_pool_lifecycle_loom_activation_models::production_session_activation_same_numeric_epochs_remain_bound_to_their_exact_flow"]
fn production_session_activation_same_numeric_epochs_remain_bound_to_their_exact_flow() {
    loom::model(|| {
        let first_actor = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 17);
                let initial_epoch = state.flow_epoch();
                execute_modeled_session_reset(&state);
                (
                    initial_epoch,
                    state.flow_epoch(),
                    state.admission_snapshot().upstream_transmit_session_id,
                )
            })
            .expect("spawn first exact activation owner");
        let second_actor = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 29);
                let initial_epoch = state.flow_epoch();
                execute_modeled_session_reset(&state);
                (
                    initial_epoch,
                    state.flow_epoch(),
                    state.admission_snapshot().upstream_transmit_session_id,
                )
            })
            .expect("spawn second exact activation owner");
        let first = first_actor.join().expect("first bound activation owner");
        let second = second_actor.join().expect("second bound activation owner");
        assert!(first.1 > first.0);
        assert!(second.1 > second.0);
        assert_eq!(first.2, None);
        assert_eq!(second.2, None);
    });
}

#[test]
#[should_panic(expected = "weakened activation accepted a foreign same-numbered epoch")]
#[doc = "pkthere-evidence|session-activation-exact-flow-binding-weakened|SESSION-POOL-GROUP-PUBLICATION-001|negative-control|loom|net::flow_state::tests::session_pool_lifecycle_loom_activation_models::weakened_unbound_activation_accepts_a_foreign_same_numbered_epoch"]
fn weakened_unbound_activation_accepts_a_foreign_same_numbered_epoch() {
    loom::model(|| {
        let source = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1))
            })
            .expect("construct weakened source owner")
            .join()
            .expect("weakened source owner");
        let foreign = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1))
            })
            .expect("construct weakened foreign owner")
            .join()
            .expect("weakened foreign owner");
        let accepted = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(move || {
                let accepted = weakened_rebind_activation_epoch_for_model(&source, &foreign);
                drop(source);
                drop(foreign);
                accepted
            })
            .expect("spawn weakened activation rebinding owner")
            .join()
            .expect("weakened activation rebinding owner");
        assert!(
            !accepted,
            "weakened activation accepted a foreign same-numbered epoch",
        );
    });
}

#[test]
#[doc = "pkthere-evidence|session-activation-staging-unwind|SESSION-POOL-GROUP-PUBLICATION-001|production-core|loom|net::flow_state::tests::session_pool_lifecycle_loom_activation_models::production_session_activation_staging_unwind_keeps_admission_closed"]
fn production_session_activation_staging_unwind_keeps_admission_closed() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                let unwind = catch_unwind(AssertUnwindSafe(|| {
                    let mut transaction = state.reserve_client_flow();
                    let prepared = transaction
                        .reserve_topology()
                        .expect("close modeled topology")
                        .socket_transitions_applied()
                        .expect("record modeled socket phase")
                        .manager_state_prepared()
                        .expect("record modeled manager phase");
                    abandon_session_activation_after_staging_for_test(prepared);
                }));
                assert!(unwind.is_err(), "modeled activation unwind must run");
                assert!(
                    state.try_topology_read(FlowReaderLane::new(0)).is_err(),
                    "an abandoned staged activation must never reopen reader admission",
                );
            })
            .expect("spawn staged activation owner")
            .join()
            .expect("staged activation owner");
    });
}
