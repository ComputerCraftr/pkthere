#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{Arc, FlowRuntimeStateV1, MODELED_GROUP_TRANSACTION_STACK_BYTES, session, thread};
use crate::authority::ModeledAuthorityContextV1;
use crate::authority::OperationId::RefcountClone;
use crate::authority::OperationId::ThreadJoin;
use crate::authority::modeled_operation;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::test_support;

#[test]
#[doc = "pkthere-evidence|session-activation-paired-visibility|SESSION-POOL-GROUP-PUBLICATION-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::session_activation_visibility::production_session_activation_commits_both_directional_owners_before_visibility"]
fn production_session_activation_commits_both_directional_owners_before_visibility() {
    loom::model(|| {
        let model_operations = ModeledAuthorityContextV1::new();
        let actor = loom::thread::Builder::new()
            .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let operations = ModeledAuthorityContextV1::new();
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let pending = test_support::pending_client_lock();
                let expected_rx = pending.session_id().expect("modeled receive session");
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
                    .expect("admit modeled receive session through production transaction");
                let receive_publication = state
                    .try_reserve_client_flow()
                    .expect("candidate admission must release both flow owners");
                receive_publication
                    .publish_locked_retained_for_interleaving(pending.flow_key)
                    .expect("publish modeled receive session through production flow owner");
                receive_publication
                    .cancel_unpublished()
                    .expect("receive publication must consume its exact FIFO owner");
                test_support::activate_upstream_session(&state, 17);
                let expected_tx = session(17);
                let initial_epoch = state.flow_epoch();
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let reader_state = Arc::clone(&state);
                clone_operation.terminal_release();
                let reader = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let Ok(read) = reader_state.try_topology_read(FlowReaderLane::new(0))
                        else {
                            return;
                        };
                        let snapshot = reader_state
                            .admission_snapshot_with_read(&read)
                            .expect("production snapshot under one epoch");
                        let all_old = snapshot.locked
                            && snapshot.client_receive_session_id == Some(expected_rx)
                            && snapshot.upstream_transmit_session_id == Some(expected_tx);
                        let all_new = !snapshot.locked
                            && snapshot.client_receive_session_id.is_none()
                            && snapshot.upstream_transmit_session_id.is_none();
                        read.release();
                        assert!(all_old || all_new, "reader observed split Tx/Rx visibility");
                    })
                    .expect("spawn grouped activation reader");
                let clone_operation = modeled_operation(&operations, RefcountClone);
                let reset_state = Arc::clone(&state);
                clone_operation.terminal_release();
                let reset = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let mut transaction = reset_state.reserve_client_flow();
                        let topology = transaction
                            .reserve_topology()
                            .expect("close production topology")
                            .socket_transitions_applied()
                            .expect("record production socket phase")
                            .manager_state_prepared()
                            .expect("record production manager phase");
                        let (committed, dropped) = topology
                            .commit_reset()
                            .expect("commit directional session reset");
                        committed
                            .stage_for_worker_publication()
                            .expect("stage one fresh flow epoch");
                        transaction
                            .into_staged_worker_publication()
                            .expect("seal reset worker publication")
                            .complete_after_worker_ack()
                            .expect("release production flow reservation");
                        assert!(
                            dropped.is_none(),
                            "production reset had no active reply-ID handshake"
                        );
                    })
                    .expect("spawn grouped activation reset owner");
                let join_operation = modeled_operation(&operations, ThreadJoin);
                let reader_result = reader.join();
                join_operation.terminal_release();
                reader_result.expect("snapshot reader");
                let join_operation = modeled_operation(&operations, ThreadJoin);
                let reset_result = reset.join();
                join_operation.terminal_release();
                reset_result.expect("group reset writer");
                assert!(state.flow_epoch() > initial_epoch);
                assert!(!state.is_locked());
                let snapshot = state.admission_snapshot();
                assert_eq!(snapshot.client_receive_session_id, None);
                assert_eq!(snapshot.upstream_transmit_session_id, None);
            })
            .expect("spawn full group-publication actor");
        let join_operation = modeled_operation(&model_operations, ThreadJoin);
        let actor_result = actor.join();
        join_operation.terminal_release();
        actor_result.expect("full group-publication actor");
    });
}
