#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::tx_pool_control_lanes_v1;
use crate::atomic_core::WakePublicationV1::Owner;
use crate::atomic_core::clear_wake_pending;
use crate::atomic_core::publish_wake_generation;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::WorkerControlWakePermitV1;
use crate::control_plane::pending_control_wake_v1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::flow_state::TxPoolMaintenanceAttemptV1::Completed;
use crate::flow_state::activate_upstream_session;
use crate::net::managed_socket::wait_until_wake;
use crate::net::sock_mgr::SocketManager;
use crate::worker_support::admission_test_support::test_config;
use crate::worker_support::test_support::unused_manager;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::sync::mpsc;
use loom::thread;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

const MODEL_OWNER_STACK_BYTES: usize = 2 * 1024 * 1024;
const MODEL_ACTOR_STACK_BYTES: usize = 4 * 1024 * 1024;

fn weakened_publish_send_task_without_bound_wake(
    lane: &mut super::ControlTxPoolControlLaneV1,
    task: PreparedReplyIdControlSendV1,
) {
    if let Err(error) = lane.send_task_producer.try_push(task) {
        let _retained = std::mem::ManuallyDrop::new(error.into_value());
        panic!("weakened publication unexpectedly rejected its task");
    }
    lane.send_in_flight = true;
}

fn sequence_owners() -> IcmpSequenceControlOwnersV1 {
    IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("reserve-publication sequence owners")
}

fn manager() -> SocketManager {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind reserve-publication peer")
        .local_addr()
        .expect("reserve-publication peer address");
    unused_manager(peer)
}

#[test]
#[doc = "pkthere-evidence|reserve-task-post-publication-worker-wake-bounded|ICMP-SESSION-RESERVE-CAPACITY-001|bounded-model|loom|control_plane::session_controls::send_publication_loom::production_reserve_task_publication_wakes_worker_after_empty_prepublication_poll"]
fn production_reserve_task_publication_wakes_worker_after_empty_prepublication_poll() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            // The forced checkpoints select the old-wake-drained interleaving.
            // Bound repetition because every model iteration constructs a real
            // production ManagedWakePair and macOS has a finite descriptor
            // ceiling; this remains the actual publication transaction and
            // actual wake protocol, not a parallel toy core.
            let mut model = loom::model::Builder::new();
            model.max_permutations = Some(1);
            model.preemption_bound = Some(0);
            model.check(check_reserve_task_publication_wake);
        })
        .expect("spawn deep reserve-publication model")
        .join()
        .expect("deep reserve-publication model");
}

#[test]
#[doc = "pkthere-evidence|reserve-task-post-publication-worker-wake-deep|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::send_publication_loom::production_reserve_task_publication_wake_core_survives_old_wake_drain"]
fn production_reserve_task_publication_wake_core_survives_old_wake_drain() {
    loom::model(|| {
        let durable_task = loom::sync::Arc::new(AtomicBool::new(false));
        // The queued bit represents the earlier maintenance wake that the
        // worker is forced to consume before the reserve task exists.
        let wake_state = loom::sync::Arc::new(AtomicU64::new(1));
        let (old_drain_tx, old_drain_rx) = mpsc::channel();

        let worker_task = loom::sync::Arc::clone(&durable_task);
        let worker_wake = loom::sync::Arc::clone(&wake_state);
        let worker = thread::spawn(move || {
            let old = clear_wake_pending(worker_wake.as_ref());
            assert!(crate::atomic_core::wake_drain_is_stable(
                worker_wake.as_ref(),
                old
            ));
            assert!(!worker_task.load(Ordering::Acquire));
            old_drain_tx.send(()).expect("publish old-wake drain");
        });

        let publisher_task = loom::sync::Arc::clone(&durable_task);
        let publisher_wake = loom::sync::Arc::clone(&wake_state);
        let publisher = thread::spawn(move || {
            old_drain_rx.recv().expect("old wake drained");
            publisher_task.store(true, Ordering::Release);
            let Owner(owner) = publish_wake_generation(publisher_wake.as_ref())
                .expect("claim post-publication wake")
            else {
                panic!("drained wake state must grant exact publication ownership");
            };
            owner.bind_modeled_send(true).terminalize();
        });

        worker.join().expect("old-wake worker");
        publisher.join().expect("reserve-task publisher");
        let published = clear_wake_pending(wake_state.as_ref());
        assert!(durable_task.load(Ordering::Acquire));
        assert!(crate::atomic_core::wake_drain_is_stable(
            wake_state.as_ref(),
            published
        ));
    });
}

fn check_reserve_task_publication_wake() {
    let result = thread::Builder::new()
        .stack_size(MODEL_OWNER_STACK_BYTES)
        .spawn(run_reserve_task_publication_wake)
        .expect("spawn reserve-publication model owner")
        .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

fn run_reserve_task_publication_wake() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
    activate_upstream_session(&flow, 17);
    let cfg = test_config(Default);
    let mut sequences = sequence_owners();
    let maintenance = sequences
        .reserve_tx_maintenance(0, &flow, &manager(), &cfg)
        .expect("bind exact reserve maintenance")
        .execute()
        .expect("stage reserve candidate");
    let Completed(installation) = maintenance else {
        panic!("uncontended reserve maintenance must complete");
    };
    assert!(matches!(
        installation
            .install()
            .expect("install reserve sequence window"),
        super::super::sequence_owners::TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: 1,
            packet_retired: false,
        }
    ));

    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &control_wake).expect("Tx-control lanes");
    let mut worker_endpoint = bootstrap
        .take_worker(0)
        .expect("C2U worker endpoint")
        .bind_flow_owner(Arc::clone(&flow));
    let mut control = bootstrap
        .take_control_plane()
        .expect("control-plane endpoint");

    let (registered_tx, registered_rx) = mpsc::channel();
    let (old_wake_tx, old_wake_rx) = mpsc::channel();
    let (empty_poll_tx, empty_poll_rx) = mpsc::channel();
    let (published_tx, published_rx) = mpsc::channel();
    let (returned_tx, returned_rx) = mpsc::channel();

    let worker_flow = Arc::clone(&flow);
    let worker = thread::Builder::new()
        .stack_size(MODEL_ACTOR_STACK_BYTES)
        .spawn(move || {
            let wake = worker_flow
                .register_worker_command_wake(FlowReaderLane::new(0))
                .expect("register exact worker wake");
            registered_tx.send(()).expect("publish wake registration");

            old_wake_rx.recv().expect("old maintenance wake published");
            wake.drain().expect("drain old pre-publication wake");
            worker_endpoint
                .poll_control_send()
                .expect("pre-publication worker poll");
            assert!(
                !worker_endpoint.has_pending_control_send(),
                "the forced pre-publication poll must observe an empty task lane"
            );
            empty_poll_tx.send(()).expect("publish empty poll");

            published_rx
                .recv()
                .expect("reserve task publication completed");
            assert!(
                crate::net::managed_socket::wait_until_wake(
                    wake.receiver(),
                    Duration::from_millis(100),
                )
                .expect("observe post-publication worker wake"),
                "reserve task publication did not wake its exact worker"
            );
            wake.drain().expect("drain post-publication wake");
            worker_endpoint
                .poll_control_send()
                .expect("claim exact published reserve task");
            assert!(worker_endpoint.pending_control_send_is_background_reserve());
            worker_endpoint
                .finish_control_send_for_worker_shutdown()
                .expect("return exact unsubmitted reserve task");
            returned_tx.send(()).expect("publish task return");
            worker_endpoint
                .terminal_release()
                .expect("worker endpoint terminal release");
        })
        .expect("spawn worker actor");

    let control_flow = Arc::clone(&flow);
    let control_actor = thread::Builder::new()
        .stack_size(MODEL_ACTOR_STACK_BYTES)
        .spawn(move || {
            registered_rx.recv().expect("worker wake registered");
            control_flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
            old_wake_tx.send(()).expect("publish old wake checkpoint");
            empty_poll_rx
                .recv()
                .expect("worker drained and polled empty");

            assert_eq!(
                control
                    .service_due_sends(std::slice::from_ref(&control_flow), &sequences,)
                    .expect("publish bound reserve send task"),
                1
            );
            assert!(control.lanes[0].send_in_flight);
            published_tx.send(()).expect("publish task checkpoint");

            returned_rx.recv().expect("worker returned exact task");
            let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
            assert!(
                control
                    .finish_control_sends_for_shutdown(
                        std::slice::from_ref(&control_flow),
                        &mut sequences,
                        &mut identity,
                        &cfg,
                    )
                    .expect("consume exact reserve cancellation")
            );
            assert!(!control.lanes[0].send_in_flight);
            control
                .terminal_release()
                .expect("control endpoint terminal release");
        })
        .expect("spawn control actor");

    worker.join().expect("worker actor");
    control_actor.join().expect("control actor");
}

#[test]
#[should_panic(expected = "weakened queued reserve task had no bound post-publication wake")]
#[doc = "pkthere-evidence|reserve-task-publication-without-bound-wake-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|control_plane::session_controls::send_publication_loom::weakened_queued_reserve_task_without_bound_wake_strands_worker"]
fn weakened_queued_reserve_task_without_bound_wake_strands_worker() {
    let result = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let missed_wake = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let model_missed_wake = Arc::clone(&missed_wake);
            loom::model(move || {
                let actor_missed_wake = Arc::clone(&model_missed_wake);
                let result = loom::thread::Builder::new()
                    .stack_size(MODEL_ACTOR_STACK_BYTES)
                    .spawn(move || {
                        let flow = Arc::new(
                            FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1),
                        );
                        activate_upstream_session(&flow, 17);
                        let cfg = test_config(Default);
                        let mut sequences = sequence_owners();
                        let maintenance = sequences
                            .reserve_tx_maintenance(0, &flow, &manager(), &cfg)
                            .expect("bind weakened reserve maintenance")
                            .execute()
                            .expect("stage weakened reserve candidate");
                        let Completed(installation) = maintenance else {
                            panic!("weakened reserve maintenance must complete");
                        };
                        assert!(matches!(
            installation
                .install()
                .expect("install weakened reserve sequence window"),
            super::super::sequence_owners::TxPoolMaintenanceInstallationOutcomeV1::Installed {
                candidate_added: 1,
                packet_retired: false,
            }
        ));

                        let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
                        let mut bootstrap = tx_pool_control_lanes_v1(1, &control_wake)
                            .expect("weakened Tx-control lanes");
                        let mut worker =
                            bootstrap.take_worker(0).expect("weakened worker endpoint");
                        let mut control = bootstrap
                            .take_control_plane()
                            .expect("weakened control endpoint");
                        let wake = flow
                            .register_worker_command_wake(FlowReaderLane::new(0))
                            .expect("register weakened worker wake");
                        wake.drain().expect("drain all prepublication wakes");
                        worker
                            .poll_control_send()
                            .expect("weakened prepublication empty poll");

                        let sequence = sequences
                            .upstream_worker_capability_ref(0)
                            .expect("weakened sequence capability");
                        let task = flow
                            .prepare_due_reply_id_control_send_control_plane(sequence)
                            .expect("prepare weakened reserve send")
                            .expect("weakened reserve send is due");
                        weakened_publish_send_task_without_bound_wake(&mut control.lanes[0], task);
                        let woke = wait_until_wake(wake.receiver(), Duration::from_millis(1))
                            .expect("poll weakened worker wake");
                        actor_missed_wake.store(!woke, std::sync::atomic::Ordering::Release);

                        // Observe only the missing wake edge, then explicitly consume
                        // every real production owner so the negative model does not
                        // turn an omitted notification into an unrelated Arc leak.
                        worker
                            .poll_control_send()
                            .expect("claim weakened queued reserve task directly");
                        assert!(worker.pending_control_send_is_background_reserve());
                        worker
                            .finish_control_send_for_worker_shutdown()
                            .expect("return weakened reserve task");
                        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                        assert!(
                            control
                                .finish_control_sends_for_shutdown(
                                    std::slice::from_ref(&flow),
                                    &mut sequences,
                                    &mut identity,
                                    &cfg,
                                )
                                .expect("consume weakened reserve cancellation")
                        );
                        worker
                            .terminal_release()
                            .expect("release weakened worker endpoint");
                        control
                            .terminal_release()
                            .expect("release weakened control endpoint");
                    })
                    .expect("spawn weakened publication actor")
                    .join();
                if let Err(panic) = result {
                    std::panic::resume_unwind(panic);
                }
            });
            assert!(
                !missed_wake.load(std::sync::atomic::Ordering::Acquire),
                "weakened queued reserve task had no bound post-publication wake",
            );
        })
        .expect("spawn weakened publication model")
        .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
