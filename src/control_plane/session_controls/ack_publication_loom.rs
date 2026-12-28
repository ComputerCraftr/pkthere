#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::authority::clone_shared_owner;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::session_controls::PendingTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::ack_publication::BoundHandshakeAckIngressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxHandshakeAckPublicationProgressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxPoolHandshakeDispatchV1;
use crate::control_plane::session_controls::ack_publication::weakened_ready_ack_without_snapshot_for_loom;
use crate::control_plane::session_controls::ack_publication_loom_support::terminal_release_pending_for_loom;
use crate::control_plane::session_controls::ack_publication_loom_support::{
    MODEL_ACTOR_STACK_BYTES, MODEL_OWNER_STACK_BYTES, MODEL_READER_STACK_BYTES,
    ack_sequence_owners, dispatch_ack_request, dispatch_pending_ack, duplicate_ack_observation,
    primary_ack_observation, reserve_ack_observation,
};
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::{FlowReaderLane, OwnedClientFlowReservationV1};
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|primary-ack-before-topology-writer|MANAGER-ACK-FINALITY-001|production-core|loom|control_plane::session_controls::ack_publication_loom::primary_matched_ack_completes_while_initial_handshake_writer_remains_held"]
fn primary_matched_ack_completes_while_initial_handshake_writer_remains_held() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(MODEL_ACTOR_STACK_BYTES)
            .spawn(|| {
                let flow =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
                let observation = primary_ack_observation(&flow);
                let OwnedClientFlowReservationV1::Ready(initial_writer) = flow
                    .begin_reserve_client_flow_owned()
                    .expect("reserve exact initial-handshake writer")
                else {
                    panic!("fresh initial-handshake writer unexpectedly waited")
                };

                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap =
                    super::tx_pool_control_lanes_v1(1, &wake).expect("primary ACK control lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("primary ACK worker lane")
                    .bind_flow_owner(clone_shared_owner(&flow));
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("primary ACK control lane");
                let request = match worker
                    .bind_handshake_ack_publication(observation)
                    .expect("bind exact primary ACK")
                {
                    BoundHandshakeAckIngressV1::Publish(request) => request,
                    BoundHandshakeAckIngressV1::BusyDuplicate(_) => {
                        panic!("first primary ACK was classified busy")
                    }
                };
                let mut sequences = ack_sequence_owners(&flow);
                let flows = [Arc::clone(&flow)];
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                let cfg = test_config(Default);
                let (handshake, flow_return) = match dispatch_ack_request(
                    request,
                    &mut worker,
                    &mut control,
                    &flows,
                    &mut sequences,
                    &mut identity,
                    &cfg,
                ) {
                    BoundTxHandshakeAckPublicationProgressV1::Ready(ready) => {
                        ready.terminalize().expect_matched_for_test()
                    }
                    BoundTxHandshakeAckPublicationProgressV1::Pending(_) => {
                        panic!("primary ACK attempted topology acquisition before sealed execution")
                    }
                    BoundTxHandshakeAckPublicationProgressV1::Failed(failed) => {
                        panic!("primary ACK acquisition failed: {}", failed.terminalize())
                    }
                };
                assert!(
                    initial_writer.assert_current().is_ok(),
                    "matched ACK completion displaced the held initial writer"
                );
                flow_return
                    .publish()
                    .expect("return primary ACK flow owner through exact lane");
                worker
                    .reclaim_flow_owner()
                    .expect("reclaim primary ACK flow owner");
                flow.own_upstream_reply_id_handshake_commit(handshake.into_token_for_test())
                    .rollback()
                    .expect("rollback exact matched handshake after observing completion")
                    .dispose_control_plane();
                initial_writer
                    .cancel_unpublished()
                    .expect("release held initial-handshake writer");
                worker
                    .terminal_release()
                    .expect("release primary ACK worker");
                control
                    .terminal_release()
                    .expect("release primary ACK control");
            })
            .expect("spawn primary ACK actor")
            .join()
            .expect("primary ACK actor completes");
    });
}

#[test]
#[should_panic(expected = "weakened writer-first primary ACK cannot pass its held initial writer")]
#[doc = "pkthere-evidence|primary-ack-before-topology-writer-weakened|MANAGER-ACK-FINALITY-001|negative-control|loom|control_plane::session_controls::ack_publication_loom::weakened_writer_first_primary_ack_cannot_pass_held_initial_writer"]
fn weakened_writer_first_primary_ack_cannot_pass_held_initial_writer() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(MODEL_ACTOR_STACK_BYTES)
            .spawn(|| {
                let flow =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
                let observation = primary_ack_observation(&flow);
                let OwnedClientFlowReservationV1::Ready(initial_writer) = flow
                    .begin_reserve_client_flow_owned()
                    .expect("reserve weakened initial-handshake writer")
                else {
                    panic!("fresh weakened writer unexpectedly waited")
                };

                // Exact former ordering: attempt to acquire a second production
                // topology writer before executing the sealed primary ACK. The
                // nonblocking reservation core must report contention; it must
                // never be converted into a wait that can hang this control.
                let writer_first_passed = match flow.begin_reserve_client_flow_owned() {
                    Ok(OwnedClientFlowReservationV1::Ready(unexpected)) => {
                        unexpected
                            .cancel_unpublished()
                            .expect("release impossible second writer");
                        true
                    }
                    Ok(OwnedClientFlowReservationV1::Pending(pending)) => {
                        pending.cancel().expect("cancel weakened pending writer");
                        false
                    }
                    Err(_) => false,
                };

                // Cleanly consume the real ACK and all rich owners before the
                // expected failure assertion. The positive test above proves
                // this same production ACK core reaches Matched while held.
                let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                    observation,
                    Arc::clone(&flow),
                );
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap =
                    super::tx_pool_control_lanes_v1(1, &wake).expect("weakened primary ACK lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("weakened primary ACK worker");
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("weakened primary ACK control");
                let flows = [Arc::clone(&flow)];
                let mut sequences = ack_sequence_owners(&flow);
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                let cfg = test_config(Default);
                let BoundTxHandshakeAckPublicationProgressV1::Ready(ready) = dispatch_pending_ack(
                    pending,
                    &mut worker,
                    &mut control,
                    &flows,
                    &mut sequences,
                    &mut identity,
                    &cfg,
                ) else {
                    panic!("recovered primary ACK did not reach its matched terminal")
                };
                let (handshake, flow_return) = ready.terminalize().expect_matched_for_test();
                flow_return
                    .publish()
                    .expect("return weakened primary ACK flow owner");
                worker
                    .reclaim_flow_owner()
                    .expect("reclaim weakened primary ACK flow owner");
                flow.own_upstream_reply_id_handshake_commit(handshake.into_token_for_test())
                    .rollback()
                    .expect("rollback weakened primary ACK")
                    .dispose_control_plane();
                initial_writer
                    .cancel_unpublished()
                    .expect("release weakened initial writer");
                worker
                    .terminal_release()
                    .expect("release weakened primary ACK worker");
                control
                    .terminal_release()
                    .expect("release weakened primary ACK control");
                assert!(
                    writer_first_passed,
                    "weakened writer-first primary ACK cannot pass its held initial writer"
                );
            })
            .expect("spawn weakened primary ACK actor")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    });
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-busy-duplicate-consumption|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::ack_publication_loom::duplicate_ack_while_exact_owner_is_held_consumes_only_duplicate_observation"]
fn duplicate_ack_while_exact_owner_is_held_consumes_only_duplicate_observation() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(MODEL_ACTOR_STACK_BYTES)
            .spawn(|| {
                let flow =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
                let (observation, mut sequences) = reserve_ack_observation(&flow);
                let duplicate = duplicate_ack_observation(&flow, &observation);
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap =
                    super::tx_pool_control_lanes_v1(1, &wake).expect("duplicate ACK control lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("duplicate ACK worker lane")
                    .bind_flow_owner(clone_shared_owner(&flow));
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("duplicate ACK control owner");

                let first = match worker
                    .bind_handshake_ack_publication(observation)
                    .expect("bind first ACK transaction")
                {
                    BoundHandshakeAckIngressV1::Publish(request) => request,
                    BoundHandshakeAckIngressV1::BusyDuplicate(_) => {
                        panic!("first ACK was classified busy")
                    }
                };
                assert!(
                    worker.flow.is_none(),
                    "first ACK must hold the exact flow owner"
                );
                let strong_while_first_held = Arc::strong_count(&flow);
                match worker
                    .bind_handshake_ack_publication(duplicate)
                    .expect("classify naturally duplicated ACK")
                {
                    BoundHandshakeAckIngressV1::BusyDuplicate(duplicate) => {
                        duplicate.terminalize();
                    }
                    BoundHandshakeAckIngressV1::Publish(_) => {
                        panic!("duplicate ACK acquired a second flow authority")
                    }
                }
                assert_eq!(
                    Arc::strong_count(&flow),
                    strong_while_first_held,
                    "busy duplicate must neither clone nor release flow authority",
                );

                worker
                    .publish_bound_tx_pool_request(first)
                    .expect("publish first exact ACK after duplicate consumption");
                let owned = control
                    .bind_next()
                    .execute()
                    .expect("dequeue first exact ACK")
                    .expect("first exact ACK remains published");
                let flows = [Arc::clone(&flow)];
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                let cfg = test_config(Default);
                {
                    let executed = owned
                        .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                        .execute()
                        .expect("terminalize first ACK after duplicate consumption");
                    assert!(executed.handshake.is_none());
                    assert!(!executed.send_completed);
                    assert!(!executed.retained);
                    executed
                        .flow_return
                        .expect("first ACK retains exact flow return")
                        .publish()
                        .expect("return first exact flow owner");
                    worker
                        .reclaim_flow_owner()
                        .expect("reclaim first exact flow owner");
                    assert!(Arc::ptr_eq(
                        worker.flow.as_ref().expect("worker reclaimed exact owner"),
                        &flow,
                    ));
                }
                worker
                    .terminal_release()
                    .expect("release duplicate ACK worker");
                control
                    .terminal_release()
                    .expect("release duplicate ACK control");
            })
            .expect("spawn duplicate ACK actor")
            .join()
            .expect("duplicate ACK actor completes");
    });
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-snapshot-publication-bounded|ICMP-SESSION-RESERVE-CAPACITY-001|bounded-model|loom|control_plane::session_controls::ack_publication_loom::reserve_ack_retains_exact_observation_until_stale_reader_drains_and_snapshot_publishes"]
fn reserve_ack_retains_exact_observation_until_stale_reader_drains_and_snapshot_publishes() {
    std::thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(|| {
            let mut model = loom::model::Builder::new();
            model.max_branches = 20_000;
            model.preemption_bound = Some(2);
            model.check(|| {
                loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(|| {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1),
                        );
                        let (wake, _wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                            .expect("reserve-ACK control lanes");
                        let mut worker = bootstrap
                            .take_worker(0)
                            .expect("exact reserve-ACK worker lane")
                            .bind_flow_owner(clone_shared_owner(&flow));
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("exact reserve-ACK control lane");
                        let (observation, mut sequences) = reserve_ack_observation(&flow);
                        let reader_flow = Arc::clone(&flow);
                        let (admitted_tx, admitted_rx) = loom::sync::mpsc::channel();
                        let (release_tx, release_rx) = loom::sync::mpsc::channel();
                        let reader = loom::thread::Builder::new()
                            .stack_size(MODEL_READER_STACK_BYTES)
                            .spawn(move || {
                                let stale = reader_flow
                                    .try_topology_read(FlowReaderLane::new(0))
                                    .expect("admit stale worker reader");
                                assert_eq!(
                                    reader_flow
                                        .admission_snapshot_with_read(&stale)
                                        .expect("old snapshot remains coherent")
                                        .session_pool
                                        .pool
                                        .transmit_ready,
                                    0,
                                );
                                admitted_tx
                                    .send(())
                                    .expect("publish stale-reader admission");
                                release_rx.recv().expect("receive stale-reader release");
                                stale.release();
                            })
                            .expect("spawn stale worker reader");
                        admitted_rx.recv().expect("observe stale-reader admission");

                        let request = match worker
                            .bind_handshake_ack_publication(observation)
                            .expect("move exact prebound owner into ACK publication")
                        {
                            BoundHandshakeAckIngressV1::Publish(request) => request,
                            BoundHandshakeAckIngressV1::BusyDuplicate(_) => {
                                panic!("first exact ACK was classified busy")
                            }
                        };
                        if worker.producer.try_push(request).is_err() {
                            panic!("publish ACK through exact worker lane");
                        }
                        let owned = control
                            .bind_next()
                            .execute()
                            .expect("dequeue ACK lane")
                            .expect("ACK lane contains request");
                        let flows = [Arc::clone(&flow)];
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        let cfg = test_config(Default);
                        let pending = match owned
                            .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                            .dispatch_handshake()
                        {
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Pending(pending),
                            ) => pending,
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Ready(_),
                            ) => {
                                panic!("writer passed an admitted stale reader")
                            }
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Failed(failed),
                            ) => {
                                panic!("ACK acquisition failed: {}", failed.terminalize())
                            }
                            BoundTxPoolHandshakeDispatchV1::Other(_) => {
                                panic!("exact lane returned a non-handshake request")
                            }
                        };
                        pending
                            .retain()
                            .expect("retain exact pending ACK in its dequeued lane");
                        release_tx.send(()).expect("release stale worker reader");
                        reader.join().expect("stale worker reader exits");

                        let owned = control
                            .bind_next()
                            .execute()
                            .expect("retry retained ACK lane")
                            .expect("retained ACK remains in its exact lane");
                        let ready = match owned
                            .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                            .dispatch_handshake()
                        {
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Ready(ready),
                            ) => ready,
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Pending(_),
                            ) => {
                                panic!("writer remained pending after stale reader drained")
                            }
                            BoundTxPoolHandshakeDispatchV1::Handshake(
                                BoundTxHandshakeAckPublicationProgressV1::Failed(failed),
                            ) => {
                                panic!("ACK reacquisition failed: {}", failed.terminalize())
                            }
                            BoundTxPoolHandshakeDispatchV1::Other(_) => {
                                panic!("retained ACK changed request kind")
                            }
                        };
                        let flow_return = ready.terminalize().expect_reserve_for_test();
                        flow_return
                            .publish()
                            .expect("return exact flow owner through bound lane");
                        worker
                            .reclaim_flow_owner()
                            .expect("worker reclaims exact returned flow owner");
                        assert!(Arc::ptr_eq(
                            worker.flow.as_ref().expect("worker owns returned flow"),
                            &flow,
                        ));
                        let successor = flow
                            .try_topology_read(FlowReaderLane::new(0))
                            .expect("admit successor worker");
                        assert_eq!(
                            flow.admission_snapshot_with_read(&successor)
                                .expect("published ready snapshot")
                                .session_pool
                                .pool
                                .transmit_ready,
                            1,
                        );
                        successor.release();

                        // Publishing ready state must also leave the next reserve generation
                        // eligible. This is the production maintenance core, not a test model.
                        let now = Instant::now();
                        let mut transport =
                            ScriptedControlSendHarnessV1::at_for_flow(&flow, now, 0);
                        assert_eq!(
                            flow.begin_tx_pool_maintenance_for_model(
                                2002,
                                now,
                                now + Duration::from_secs(3),
                            )
                            .execute(&mut transport)
                            .expect("stage successor reserve candidate"),
                            1,
                        );

                        // Prove the pending reservation did not manufacture a second writer.
                        let OwnedClientFlowReservationV1::Ready(successor_writer) = flow
                            .begin_reserve_client_flow_owned()
                            .expect("new reservation remains coherent")
                        else {
                            panic!("published writer authority did not admit its exact successor")
                        };
                        successor_writer
                            .cancel_unpublished()
                            .expect("release successor writer");
                        worker.terminal_release().expect("release worker lane");
                        control.terminal_release().expect("release control lane");
                    })
                    .expect("spawn production reserve-ACK actor")
                    .join()
                    .expect("production reserve-ACK actor completes");
            });
        })
        .expect("spawn deep reserve-ACK model owner")
        .join()
        .expect("deep reserve-ACK model completes");
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-snapshot-publication-deep|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::ack_publication_loom::uncapped_exact_reservation_core_excludes_stale_reader_before_publication"]
fn uncapped_exact_reservation_core_excludes_stale_reader_before_publication() {
    std::thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(|| {
            loom::model(|| {
                loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(|| {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1),
                        );
                        let (observation, mut sequences) = reserve_ack_observation(&flow);
                        let reader_flow = Arc::clone(&flow);
                        let (admitted_tx, admitted_rx) = loom::sync::mpsc::channel();
                        let (release_tx, release_rx) = loom::sync::mpsc::channel();
                        let reader = loom::thread::Builder::new()
                            .stack_size(MODEL_READER_STACK_BYTES)
                            .spawn(move || {
                                let read = reader_flow
                                    .try_topology_read(FlowReaderLane::new(0))
                                    .expect("admit old snapshot reader");
                                admitted_tx.send(()).expect("publish reader admission");
                                release_rx.recv().expect("receive reader release");
                                read.release();
                            })
                            .expect("spawn exact snapshot reader");
                        admitted_rx.recv().expect("observe old snapshot reader");

                        let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                            observation,
                            Arc::clone(&flow),
                        );
                        let (wake, _wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                            .expect("exact ACK control lanes");
                        let mut worker = bootstrap.take_worker(0).expect("exact ACK worker lane");
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("exact ACK control owner");
                        let flows = [Arc::clone(&flow)];
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        let cfg = test_config(Default);
                        let BoundTxHandshakeAckPublicationProgressV1::Pending(pending) =
                            dispatch_pending_ack(
                                pending,
                                &mut worker,
                                &mut control,
                                &flows,
                                &mut sequences,
                                &mut identity,
                                &cfg,
                            )
                        else {
                            panic!("writer passed an admitted reader");
                        };
                        pending.retain().expect("retain queued exact ACK");
                        release_tx.send(()).expect("release old snapshot reader");
                        reader.join().expect("old snapshot reader exits");
                        {
                            let owned = control
                                .bind_next()
                                .execute()
                                .expect("retry queued exact ACK")
                                .expect("queued exact ACK remains retained");
                            let BoundTxPoolHandshakeDispatchV1::Handshake(progress) = owned
                                .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                                .dispatch_handshake()
                            else {
                                panic!("queued ACK changed request kind");
                            };
                            let BoundTxHandshakeAckPublicationProgressV1::Ready(ready) = progress
                            else {
                                panic!("queued writer did not acquire after reader drain");
                            };
                            let flow_return = ready.terminalize().expect_reserve_for_test();
                            flow_return.publish().expect("return queued ACK flow owner");
                        }
                        worker
                            .reclaim_flow_owner()
                            .expect("reclaim queued ACK flow owner");
                        let successor = flow
                            .try_topology_read(FlowReaderLane::new(0))
                            .expect("publication admits successor reader");
                        let published = flow
                            .admission_snapshot_with_read(&successor)
                            .expect("successor observes one coherent publication");
                        assert_eq!(published.session_pool.pool.transmit_ready, 1);
                        successor.release();
                        worker
                            .terminal_release()
                            .expect("release exact ACK worker lane");
                        control
                            .terminal_release()
                            .expect("release exact ACK control lane");
                    })
                    .expect("spawn exact reservation-core actor")
                    .join()
                    .expect("exact reservation-core actor completes");
            });
        })
        .expect("spawn deep reservation-core model owner")
        .join()
        .expect("deep reservation-core model completes");
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-pending-cancellation|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::ack_publication_loom::pending_ack_cancellation_releases_exact_fifo_writer"]
fn pending_ack_cancellation_releases_exact_fifo_writer() {
    std::thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(|| {
            loom::model(|| {
                loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(|| {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1),
                        );
                        let (observation, mut sequences) = reserve_ack_observation(&flow);
                        let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                            observation,
                            Arc::clone(&flow),
                        );
                        let (wake, _wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                            .expect("cancellation ACK control lanes");
                        let mut worker = bootstrap
                            .take_worker(0)
                            .expect("cancellation ACK worker lane");
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("cancellation ACK control owner");
                        let reader_flow = Arc::clone(&flow);
                        let (admitted_tx, admitted_rx) = loom::sync::mpsc::channel();
                        let (release_tx, release_rx) = loom::sync::mpsc::channel();
                        let reader = loom::thread::Builder::new()
                            .stack_size(MODEL_READER_STACK_BYTES)
                            .spawn(move || {
                                let stale = reader_flow
                                    .try_topology_read(FlowReaderLane::new(0))
                                    .expect("admit stale reader before ACK cancellation");
                                admitted_tx
                                    .send(())
                                    .expect("publish stale-reader admission");
                                release_rx.recv().expect("receive stale-reader release");
                                stale.release();
                            })
                            .expect("spawn cancellation stale reader");
                        admitted_rx.recv().expect("observe stale-reader admission");
                        let flows = [Arc::clone(&flow)];
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        let cfg = test_config(Default);
                        let BoundTxHandshakeAckPublicationProgressV1::Pending(pending) =
                            dispatch_pending_ack(
                                pending,
                                &mut worker,
                                &mut control,
                                &flows,
                                &mut sequences,
                                &mut identity,
                                &cfg,
                            )
                        else {
                            panic!("ACK writer passed admitted stale reader")
                        };
                        terminal_release_pending_for_loom(pending)
                            .expect("explicit cancellation releases exact FIFO writer");
                        release_tx
                            .send(())
                            .expect("release cancellation stale reader");
                        reader.join().expect("cancellation stale reader exits");
                        let OwnedClientFlowReservationV1::Ready(successor) = flow
                            .begin_reserve_client_flow_owned()
                            .expect("cancelled FIFO writer admits one successor")
                        else {
                            panic!("cancelled FIFO writer stranded its successor")
                        };
                        successor
                            .cancel_unpublished()
                            .expect("release successor writer");
                        worker
                            .terminal_release()
                            .expect("release cancellation ACK worker lane");
                        control
                            .terminal_release()
                            .expect("release cancellation ACK control lane");
                    })
                    .expect("spawn cancellation actor")
                    .join()
                    .expect("cancellation actor")
            })
        })
        .expect("spawn cancellation model owner")
        .join()
        .expect("cancellation model owner");
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-existing-writer-contention|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::ack_publication_loom::ack_overlapping_existing_flow_writer_retains_then_publishes_and_closes_lane"]
fn ack_overlapping_existing_flow_writer_retains_then_publishes_and_closes_lane() {
    std::thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(|| {
            loom::model(|| {
                loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(|| {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1),
                        );
                        let (observation, mut sequences) = reserve_ack_observation(&flow);
                        let OwnedClientFlowReservationV1::Ready(existing_writer) = flow
                            .begin_reserve_client_flow_owned()
                            .expect("reserve the overlapping exact flow writer")
                        else {
                            panic!("fresh overlapping writer unexpectedly waited")
                        };
                        let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                            observation,
                            Arc::clone(&flow),
                        );
                        let (wake, _wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                            .expect("overlap ACK control lanes");
                        let mut worker = bootstrap.take_worker(0).expect("overlap ACK worker lane");
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("overlap ACK control owner");
                        let flows = [Arc::clone(&flow)];
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        let cfg = test_config(Default);

                        let BoundTxHandshakeAckPublicationProgressV1::Pending(pending) =
                            dispatch_pending_ack(
                                pending,
                                &mut worker,
                                &mut control,
                                &flows,
                                &mut sequences,
                                &mut identity,
                                &cfg,
                            )
                        else {
                            panic!("retryable existing-writer overlap became fatal or ready")
                        };
                        pending
                            .retain()
                            .expect("retain ACK with exact lane while writer is held");
                        existing_writer
                            .cancel_unpublished()
                            .expect("release overlapping exact writer");

                        let owned = control
                            .bind_next()
                            .execute()
                            .expect("retry retained overlap ACK")
                            .expect("retained overlap ACK remains in its exact lane");
                        let BoundTxPoolHandshakeDispatchV1::Handshake(
                            BoundTxHandshakeAckPublicationProgressV1::Ready(ready),
                        ) = owned
                            .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                            .dispatch_handshake()
                        else {
                            panic!("retained overlap ACK did not acquire the released writer")
                        };
                        let flow_return = ready.terminalize().expect_reserve_for_test();
                        flow_return
                            .publish()
                            .expect("return overlap ACK exact flow owner");
                        worker
                            .reclaim_flow_owner()
                            .expect("reclaim overlap ACK exact flow owner");
                        assert!(Arc::ptr_eq(
                            worker.flow.as_ref().expect("worker owns returned flow"),
                            &flow,
                        ));
                        worker
                            .terminal_release()
                            .expect("overlap ACK worker lane closes without retained ownership");
                        control.terminal_release().expect(
                            "overlap ACK control lane closes without outstanding ownership",
                        );
                    })
                    .expect("spawn overlap ACK actor")
                    .join()
                    .expect("overlap ACK actor completes");
            });
        })
        .expect("spawn overlap ACK model owner")
        .join()
        .expect("overlap ACK model owner completes");
}

#[test]
#[should_panic(expected = "weakened contention terminal discarded the exact ACK publication")]
#[doc = "pkthere-evidence|reserve-ack-existing-writer-contention-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|control_plane::session_controls::ack_publication_loom::weakened_retryable_writer_contention_terminalizes_instead_of_retaining_ack"]
fn weakened_retryable_writer_contention_terminalizes_instead_of_retaining_ack() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(MODEL_ACTOR_STACK_BYTES)
            .spawn(|| {
                let flow =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
                let (observation, mut sequences) = reserve_ack_observation(&flow);
                let OwnedClientFlowReservationV1::Ready(existing_writer) = flow
                    .begin_reserve_client_flow_owned()
                    .expect("reserve weakened overlapping writer")
                else {
                    panic!("fresh weakened writer unexpectedly waited")
                };
                let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                    observation,
                    Arc::clone(&flow),
                );
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap =
                    super::tx_pool_control_lanes_v1(1, &wake).expect("weakened overlap ACK lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("weakened overlap worker lane");
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("weakened overlap control lane");
                let flows = [Arc::clone(&flow)];
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                let cfg = test_config(Default);
                let BoundTxHandshakeAckPublicationProgressV1::Pending(pending) =
                    dispatch_pending_ack(
                        pending,
                        &mut worker,
                        &mut control,
                        &flows,
                        &mut sequences,
                        &mut identity,
                        &cfg,
                    )
                else {
                    panic!("weakened overlap did not reach the real pending core")
                };
                // Exact single weakening of the former edge: consume the real
                // ownership-preserving Pending result instead of retaining it in
                // its exact lane for retry.
                terminal_release_pending_for_loom(pending)
                    .expect("weakened pending terminal releases exact owners");
                existing_writer
                    .cancel_unpublished()
                    .expect("release weakened overlapping writer");
                assert!(
                    control
                        .bind_next()
                        .execute()
                        .expect("inspect weakened exact lane")
                        .is_some(),
                    "weakened contention terminal discarded the exact ACK publication"
                );
            })
            .expect("spawn weakened overlap ACK actor")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    });
}

#[test]
#[should_panic(expected = "weakened ACK mutation reopened admission without its ready snapshot")]
#[doc = "pkthere-evidence|reserve-ack-snapshot-publication-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|control_plane::session_controls::ack_publication_loom::weakened_ack_mutation_reopens_admission_without_publishing_ready_snapshot"]
fn weakened_ack_mutation_reopens_admission_without_publishing_ready_snapshot() {
    std::thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(|| {
            loom::model(|| {
                loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(|| {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1),
                        );
                        let (observation, mut sequences) = reserve_ack_observation(&flow);
                        let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
                            observation,
                            Arc::clone(&flow),
                        );
                        let (wake, _wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                            .expect("weakened ACK control lanes");
                        let mut worker =
                            bootstrap.take_worker(0).expect("weakened ACK worker lane");
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("weakened ACK control owner");
                        let flows = [Arc::clone(&flow)];
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        let cfg = test_config(Default);
                        let BoundTxHandshakeAckPublicationProgressV1::Ready(ready) =
                            dispatch_pending_ack(
                                pending,
                                &mut worker,
                                &mut control,
                                &flows,
                                &mut sequences,
                                &mut identity,
                                &cfg,
                            )
                        else {
                            panic!("fresh ACK writer unexpectedly contended")
                        };
                        // Exact weakening: retain the real ACK mutation and writer core, but
                        // reopen admission without copying the new pool state to the snapshot.
                        let _flow_return = weakened_ready_ack_without_snapshot_for_loom(ready);
                        let successor = flow
                            .try_topology_read(FlowReaderLane::new(0))
                            .expect("admit successor after weakened reopen");
                        let ready = flow
                            .admission_snapshot_with_read(&successor)
                            .map(|snapshot| snapshot.session_pool.pool.transmit_ready)
                            .unwrap_or(0);
                        successor.release();
                        assert_eq!(
                            ready, 1,
                            "weakened ACK mutation reopened admission without its ready snapshot"
                        );
                    })
                    .expect("spawn weakened ACK actor")
                    .join()
                    .expect("weakened ACK actor")
            })
        })
        .expect("spawn weakened ACK model owner")
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
}
