use crate::cli::SupportedProtocol;
use crate::control_plane::InitialCandidatePacketV1;
use crate::control_plane::sync_payload::{
    sync_payload_lanes_v1,
    test_support::{
        begin_due_attempt, expire_stale, weakened_into_unbound_payload,
        weakened_restore_unbound_payload,
    },
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey::Udp;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::RxInitialCandidateActivationV1;
use crate::flow_state::pending_client_lock;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::net::session::HandledSendOutcome::Sent;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::ModeledSyncSocketBackendV1;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

#[cfg(all(test, loom))]
const SYNC_PAYLOAD_ACTOR_STACK_BYTES: usize = 4 * 1024 * 1024;

#[cfg(all(test, loom))]
fn spawn_actor<T: Send + 'static>(
    actor: impl FnOnce() -> T + Send + 'static,
) -> thread::JoinHandle<T> {
    match thread::Builder::new()
        .stack_size(SYNC_PAYLOAD_ACTOR_STACK_BYTES)
        .spawn(actor)
    {
        Ok(handle) => handle,
        Err(_) => fatal_invariant_or_shutdown_static("could not spawn sync-payload Loom actor"),
    }
}

#[cfg(all(test, loom))]
pub(crate) fn run_actor(actor: impl FnOnce() + Send + 'static) {
    if spawn_actor(actor).join().is_err() {
        fatal_invariant_or_shutdown_static("sync-payload Loom actor did not terminate normally");
    }
}

fn payload(bytes: &'static [u8]) -> BufferedPayload {
    BufferedPayload::from_event_at_with_identity_for_test(
        &PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes),
        None,
        std::time::Instant::now(),
        Some(AdmittedPacketIdentityV1::for_test(
            Udp(LogicalEndpoint::from_socket_addr(
                std::net::SocketAddr::from(([127, 0, 0, 1], 41000)),
            )),
            None,
        )),
    )
}

fn candidate_payload(
    bytes: &'static [u8],
    received_at: std::time::Instant,
    candidate: PendingIcmpClientLock,
) -> BufferedPayload {
    BufferedPayload::from_event_at_with_identity_for_test(
        &PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes),
        None,
        received_at,
        Some(AdmittedPacketIdentityV1::for_test_exact(
            candidate.flow_key,
            candidate.session_id(),
            7,
            11,
        )),
    )
}

#[test]
#[doc = "pkthere-evidence|sync-initial-activation-expiry-race|SYNC-PAYLOAD-FRESHNESS-001|production-core|loom|control_plane::sync_payload_loom::production_initial_ack_activation_cannot_renew_or_resurrect_an_expired_worker_local_packet"]
fn production_initial_ack_activation_cannot_renew_or_resurrect_an_expired_worker_local_packet() {
    loom::model(|| {
        let freshness = std::time::Duration::from_millis(10);
        let received_at = std::time::Instant::now();
        let candidate = pending_client_lock();
        let activation = RxInitialCandidateActivationV1::modeled_from_successful_ack(
            candidate.session_key.expect("candidate session key"),
        );
        let mut bootstrap = sync_payload_lanes_v1(1, freshness).expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        worker
            .admit_initial_candidate(
                candidate_payload(b"initial", received_at, candidate),
                candidate,
            )
            .expect_admitted("retain initial candidate packet");
        let reset = Arc::new(AtomicBool::new(false));

        let worker_reset = Arc::clone(&reset);
        let worker_thread = spawn_actor(move || {
            thread::yield_now();
            let observed_at = received_at + freshness + std::time::Duration::from_nanos(1);
            let activation_result = worker
                .take_for_initial_candidate_activation(&activation, observed_at)
                .expect("consume activation evidence");
            while !worker_reset.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let retired = worker
                .take_retired()
                .expect("observe reset")
                .map(|retired| retired.into_parts_for_test().0);
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("worker packet finality")
                .into_payloads();
            let expired = match activation_result {
                InitialCandidatePacketV1::Expired(expired) => {
                    let (payload, disposition) = expired.into_excluded_for_test();
                    assert_eq!(
                        disposition,
                        crate::worker_support::PacketDisposition::HandshakeTimeoutDrop
                    );
                    Some(payload)
                }
                InitialCandidatePacketV1::Ready { .. } => {
                    panic!("late ACK must not renew packet freshness")
                }
                InitialCandidatePacketV1::Missing => None,
            };
            assert_eq!(
                std::iter::once(expired.as_ref())
                    .chain(std::iter::once(retired.as_ref()))
                    .chain(terminal.iter().map(Option::as_ref))
                    .flatten()
                    .count(),
                1,
                "ACK/expiry/reset must leave exactly one physical packet owner"
            );
        });
        let control_thread = spawn_actor(move || {
            control.reset_flow(0).expect("publish reset");
            reset.store(true, Ordering::Release);
            control
        });
        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[should_panic(expected = "weakened activation renewed the packet receive deadline")]
#[doc = "pkthere-evidence|sync-initial-activation-freshness-weakened|SYNC-PAYLOAD-FRESHNESS-001|negative-control|loom|control_plane::sync_payload_loom::weakened_activation_uses_ack_time_as_packet_receive_time"]
fn weakened_activation_uses_ack_time_as_packet_receive_time() {
    let renewed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&renewed);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&observed);
        run_actor(move || {
            let freshness = std::time::Duration::from_millis(10);
            let received_at = std::time::Instant::now();
            let candidate = pending_client_lock();
            let activation = RxInitialCandidateActivationV1::modeled_from_successful_ack(
                candidate.session_key.expect("candidate session key"),
            );
            let mut bootstrap = sync_payload_lanes_v1(1, freshness).unwrap();
            let mut worker = bootstrap.take_worker(0).unwrap();
            let control = bootstrap.take_control_plane().unwrap();
            worker
                .admit_initial_candidate(
                    candidate_payload(b"initial", received_at, candidate),
                    candidate,
                )
                .expect_admitted("retain initial candidate packet");
            let actually_expired_at = received_at + freshness + std::time::Duration::from_nanos(1);
            let weakened_observed_at = actually_expired_at - freshness;
            let activation = worker
                .take_for_initial_candidate_activation(&activation, weakened_observed_at)
                .unwrap();
            observed.store(
                matches!(activation, InitialCandidatePacketV1::Ready { .. }),
                std::sync::atomic::Ordering::Relaxed,
            );
            let _terminal = worker.finish_for_worker_shutdown().unwrap().into_payloads();
            control.finish_for_shutdown();
        });
    });
    assert!(
        !renewed.load(std::sync::atomic::Ordering::Relaxed),
        "weakened activation renewed the packet receive deadline"
    );
}

#[test]
#[doc = "pkthere-evidence|sync-payload-reset-send-race|SYNC-PAYLOAD-FRESHNESS-001|production-core|loom|control_plane::sync_payload_loom::production_worker_local_sync_payload_has_one_owner_during_reset_and_send"]
fn production_worker_local_sync_payload_has_one_owner_during_reset_and_send() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    model.check(|| {
        let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
            .expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        let active = Arc::new(AtomicBool::new(false));
        let reset_published = Arc::new(AtomicBool::new(false));

        let worker_active = Arc::clone(&active);
        let worker_reset_published = Arc::clone(&reset_published);
        let worker_thread = spawn_actor(move || {
            assert!(
                worker
                    .admit_or_supersede(payload(b"owned"))
                    .expect_admitted("initial payload")
                    .is_none()
            );
            let task = begin_due_attempt(&mut worker).expect("active send owner");
            worker_active.store(true, Ordering::Release);
            thread::yield_now();
            worker.complete(task).expect("send completion");
            while !worker_reset_published.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let retired = worker
                .take_retired()
                .expect("apply reset")
                .map(|retired| retired.into_parts_for_test().0);
            let [pending, duplicate_retired, duplicate_completed] = worker
                .finish_for_worker_shutdown()
                .expect("consume worker-local finality")
                .into_payloads();
            assert!(duplicate_retired.is_none());
            assert!(duplicate_completed.is_none());
            let owned = retired.or(pending).expect("one terminal payload owner");
            assert_eq!(owned.payload_len(), 5);
        });

        let control_thread = spawn_actor(move || {
            while !active.load(Ordering::Acquire) {
                thread::yield_now();
            }
            control.reset_flow(0).expect("publish reset");
            reset_published.store(true, Ordering::Release);
            control
        });

        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-timeout-cause|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_handshake_timeout_retirement_preserves_worker_terminal_cause"]
fn production_handshake_timeout_retirement_preserves_worker_terminal_cause() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    model.check(|| {
        let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
            .expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        worker
            .admit_or_supersede(payload(b"timeout"))
            .expect_admitted("install timeout packet");
        let published = Arc::new(AtomicBool::new(false));

        let worker_published = Arc::clone(&published);
        let worker_thread = spawn_actor(move || {
            while !worker_published.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let retired = worker
                .take_retired()
                .expect("observe timeout retirement")
                .expect("timeout returns packet owner");
            let (payload, disposition) = retired.into_parts_for_test();
            assert_eq!(payload.payload_len(), 7);
            assert_eq!(
                disposition,
                crate::worker_support::PacketDisposition::HandshakeTimeoutDrop
            );
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("finish timeout worker owner")
                .into_payloads();
            assert!(terminal.into_iter().all(|payload| payload.is_none()));
        });

        let control_thread = spawn_actor(move || {
            control.timeout_flow(0).expect("publish timeout cause");
            published.store(true, Ordering::Release);
            control
        });

        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[doc = "pkthere-evidence|sync-payload-reset-replacement-race|SYNC-PAYLOAD-FRESHNESS-001|production-core|loom|control_plane::sync_payload_loom::production_worker_local_replacement_and_reset_preserve_both_packet_owners"]
fn production_worker_local_replacement_and_reset_preserve_both_packet_owners() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    model.check(|| {
        let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
            .expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        worker
            .admit_or_supersede(payload(b"first"))
            .expect_admitted("initial payload");
        let reset_published = Arc::new(AtomicBool::new(false));

        let worker_reset_published = Arc::clone(&reset_published);
        let worker_thread = spawn_actor(move || {
            let replaced = worker
                .admit_or_supersede(payload(b"second"))
                .expect_admitted("same-transition replacement");
            while !worker_reset_published.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let retired = worker
                .take_retired()
                .expect("apply concurrent reset")
                .map(|retired| retired.into_parts_for_test().0);
            let [pending, duplicate_retired, duplicate_completed] = worker
                .finish_for_worker_shutdown()
                .expect("consume worker-local finality")
                .into_payloads();
            assert!(duplicate_retired.is_none());
            assert!(duplicate_completed.is_none());
            let owners = [replaced, retired, pending];
            assert_eq!(owners.iter().flatten().count(), 2);
            assert_eq!(
                owners
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                11,
                "replacement/reset must return both distinct physical packets exactly once"
            );
        });

        let control_thread = spawn_actor(move || {
            control.reset_flow(0).expect("publish reset");
            reset_published.store(true, Ordering::Release);
            control
        });

        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[doc = "pkthere-evidence|sync-payload-reset-expiry-race|SYNC-PAYLOAD-FRESHNESS-001|production-core|loom|control_plane::sync_payload_loom::production_worker_local_expiry_and_reset_have_one_terminal_packet_owner"]
fn production_worker_local_expiry_and_reset_have_one_terminal_packet_owner() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    model.check(|| {
        let mut bootstrap =
            sync_payload_lanes_v1(1, std::time::Duration::ZERO).expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        worker
            .admit_or_supersede(payload(b"stale"))
            .expect_admitted("initial payload");
        let reset_published = Arc::new(AtomicBool::new(false));

        let worker_reset_published = Arc::clone(&reset_published);
        let worker_thread = spawn_actor(move || {
            let expiry_observation = std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(1))
                .expect("modeled expiry instant");
            let expired = expire_stale(&mut worker, expiry_observation).expect("expiry transition");
            while !worker_reset_published.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let retired = worker
                .take_retired()
                .expect("apply concurrent reset")
                .map(|retired| retired.into_parts_for_test().0);
            let [pending, duplicate_retired, duplicate_completed] = worker
                .finish_for_worker_shutdown()
                .expect("consume worker-local finality")
                .into_payloads();
            assert!(duplicate_retired.is_none());
            assert!(duplicate_completed.is_none());
            let expired = expired.map(|expired| expired.into_excluded_for_test().0);
            let owners = [expired, retired, pending];
            assert_eq!(
                owners.iter().flatten().count(),
                1,
                "expiry/reset must produce exactly one terminal packet owner"
            );
            assert_eq!(
                owners
                    .iter()
                    .flatten()
                    .next()
                    .map(BufferedPayload::payload_len),
                Some(5)
            );
        });

        let control_thread = spawn_actor(move || {
            control.reset_flow(0).expect("publish reset");
            reset_published.store(true, Ordering::Release);
            control
        });

        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-reset-race|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_worker_shutdown_and_reset_return_the_packet_exactly_once_before_stats_sealing"]
fn production_worker_shutdown_and_reset_return_the_packet_exactly_once_before_stats_sealing() {
    let mut model = loom::model::Builder::new();
    model.max_threads = 3;
    model.check(|| {
        let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
            .expect("sync payload owners");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let mut control = bootstrap.take_control_plane().expect("control owner");
        worker
            .admit_or_supersede(payload(b"shutdown"))
            .expect_admitted("install pending packet");
        let reset_published = Arc::new(AtomicBool::new(false));

        let worker_reset = Arc::clone(&reset_published);
        let worker_thread = spawn_actor(move || {
            while !worker_reset.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let finality = worker
                .finish_for_worker_shutdown()
                .expect("consume packet finality after reset");
            let payloads = finality.into_payloads();
            assert_eq!(payloads.iter().flatten().count(), 1);
            assert_eq!(
                payloads
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                8
            );
        });
        let control_thread = spawn_actor(move || {
            control.reset_flow(0).expect("publish reset");
            reset_published.store(true, Ordering::Release);
            control
        });

        worker_thread.join().expect("worker actor");
        control_thread
            .join()
            .expect("control actor")
            .finish_for_shutdown();
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-armed-send-rejection|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_worker_shutdown_rejects_an_armed_send_lease_instead_of_silently_sealing"]
fn production_worker_shutdown_rejects_an_armed_send_lease_instead_of_silently_sealing() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
                .expect("sync payload owners");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"armed"))
                .expect_admitted("install pending packet");
            let task = begin_due_attempt(&mut worker).expect("arm send lease");

            assert!(
                worker.active_send_blocks_shutdown_for_test(),
                "packet finality must not certify an owner while its send lease remains armed"
            );
            worker.complete(task).expect("return armed send lease");
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("finish worker after returning armed lease")
                .into_payloads();
            assert_eq!(terminal.iter().flatten().count(), 1);
            control.finish_for_shutdown();
        })
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-send-success|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_successful_send_returns_packet_before_worker_finality"]
fn production_successful_send_returns_packet_before_worker_finality() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
                .expect("sync payload owners");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"sent"))
                .expect_admitted("install pending packet");
            let task = begin_due_attempt(&mut worker).expect("send owner");
            let mut backend = ModeledSyncSocketBackendV1::new();
            let (send, close) = backend.into_owners();
            let completed = send.bind_task(task).execute();
            close.close();
            let sent = worker
                .complete_from_actual_send(completed)
                .expect("complete actual send evidence")
                .into_terminal_parts()
                .0
                .expect("successful send returns the packet to its worker");
            assert_eq!(sent.payload_len(), 4);
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("packet owner drained after successful send")
                .into_payloads();
            assert!(terminal.into_iter().all(|payload| payload.is_none()));
            control.finish_for_shutdown();
        })
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-send-failure|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_failed_send_restores_packet_before_worker_finality"]
fn production_failed_send_restores_packet_before_worker_finality() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
                .expect("sync payload owners");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"retry"))
                .expect_admitted("install pending packet");
            let task = begin_due_attempt(&mut worker).expect("send owner");
            let mut backend = ModeledSyncSocketBackendV1::new();
            let (send, close) = backend.into_owners();
            close.close();
            let completed = send.bind_task(task).execute();
            assert!(
                worker
                    .complete_from_actual_send(completed)
                    .expect("complete actual failure evidence")
                    .into_terminal_parts()
                    .0
                    .is_none(),
                "failed send must not return a packet as successfully sent"
            );
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("packet owner drained after failed send")
                .into_payloads();
            assert_eq!(terminal.iter().flatten().count(), 1);
            assert_eq!(
                terminal
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                5
            );
            control.finish_for_shutdown();
        })
    });
}

#[test]
#[doc = "pkthere-evidence|worker-sync-terminal-bound-at-execution|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_sync_backend_execution_binds_each_exact_task_before_return"]
fn production_sync_backend_execution_binds_each_exact_task_before_return() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(2, std::time::Duration::from_secs(1))
                .expect("two sync payload owners");
            let mut first = bootstrap.take_worker(0).expect("first worker owner");
            let mut second = bootstrap.take_worker(1).expect("second worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            first
                .admit_or_supersede(payload(b"first"))
                .expect_admitted("first packet");
            second
                .admit_or_supersede(payload(b"second"))
                .expect_admitted("second packet");
            let first_task = begin_due_attempt(&mut first).expect("first task");
            let second_task = begin_due_attempt(&mut second).expect("second task");
            let mut first_backend = ModeledSyncSocketBackendV1::new();
            let (first_send, first_close) = first_backend.into_owners();
            let first_completed = first_send.bind_task(first_task).execute();
            first_close.close();
            let mut second_backend = ModeledSyncSocketBackendV1::new();
            let (second_send, second_close) = second_backend.into_owners();
            second_close.close();
            let second_completed = second_send.bind_task(second_task).execute();
            assert!(
                first
                    .complete_from_actual_send(first_completed)
                    .expect("first bound completion")
                    .into_terminal_parts()
                    .0
                    .is_some()
            );
            assert!(
                second
                    .complete_from_actual_send(second_completed)
                    .expect("second bound completion")
                    .into_terminal_parts()
                    .0
                    .is_none()
            );
            let _first_terminal = first
                .finish_for_worker_shutdown()
                .expect("finish first worker owner")
                .into_payloads();
            let _second_terminal = second
                .finish_for_worker_shutdown()
                .expect("finish second worker owner")
                .into_payloads();
            control.finish_for_shutdown();
        });
    });
}

#[test]
#[doc = "pkthere-evidence|worker-sync-payload-permit-cross-lane|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_sync_payload_permit_restores_only_its_borrowed_exact_lane_with_equal_tokens"]
fn production_sync_payload_permit_restores_only_its_borrowed_exact_lane_with_equal_tokens() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(2, std::time::Duration::from_secs(1))
                .expect("two sync payload owners");
            let mut first = bootstrap.take_worker(0).expect("first worker owner");
            let mut second = bootstrap.take_worker(1).expect("second worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            first
                .admit_or_supersede(payload(b"first"))
                .expect_admitted("first packet");
            second
                .admit_or_supersede(payload(b"second"))
                .expect_admitted("second packet");
            let first_task = begin_due_attempt(&mut first).expect("first task");
            let second_task = begin_due_attempt(&mut second).expect("second task");
            let first_permit = first_task
                .claim_payload_for_send()
                .expect_present("first permit");
            let second_permit = second_task
                .claim_payload_for_send()
                .expect_present("second permit");
            let first_task = first_permit.restore();
            let second_task = second_permit.restore();
            assert_eq!(
                first_task.payload().map(BufferedPayload::payload_len),
                Some(5)
            );
            assert_eq!(
                second_task.payload().map(BufferedPayload::payload_len),
                Some(6)
            );
            first.complete(first_task).expect("first exact completion");
            second
                .complete(second_task)
                .expect("second exact completion");
            let first_terminal = first
                .finish_for_worker_shutdown()
                .expect("finish first exact worker owner")
                .into_payloads();
            let second_terminal = second
                .finish_for_worker_shutdown()
                .expect("finish second exact worker owner")
                .into_payloads();
            assert_eq!(
                first_terminal
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                5
            );
            assert_eq!(
                second_terminal
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                6
            );
            control.finish_for_shutdown();
        });
    });
}

#[test]
#[should_panic(expected = "weakened unbound sync payload crossed worker lanes")]
#[doc = "pkthere-evidence|worker-sync-payload-permit-cross-lane-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|control_plane::sync_payload_loom::weakened_unbound_sync_payload_can_cross_equal_token_worker_lanes"]
fn weakened_unbound_sync_payload_can_cross_equal_token_worker_lanes() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(2, std::time::Duration::from_secs(1))
                .expect("two sync payload owners");
            let mut first = bootstrap.take_worker(0).expect("first worker owner");
            let mut second = bootstrap.take_worker(1).expect("second worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            first
                .admit_or_supersede(payload(b"first"))
                .expect_admitted("first packet");
            second
                .admit_or_supersede(payload(b"second"))
                .expect_admitted("second packet");
            let first_task = begin_due_attempt(&mut first).expect("first task");
            let second_task = begin_due_attempt(&mut second).expect("second task");
            let (mut first_task, first_payload) = weakened_into_unbound_payload(
                first_task
                    .claim_payload_for_send()
                    .expect_present("first permit"),
            );
            let (mut second_task, second_payload) = weakened_into_unbound_payload(
                second_task
                    .claim_payload_for_send()
                    .expect_present("second permit"),
            );
            weakened_restore_unbound_payload(&mut first_task, second_payload);
            weakened_restore_unbound_payload(&mut second_task, first_payload);
            assert_eq!(
                first_task.payload().map(BufferedPayload::payload_len),
                Some(6)
            );
            first
                .complete(first_task)
                .expect("return first crossed task");
            second
                .complete(second_task)
                .expect("return second crossed task");
            let _first_terminal = first
                .finish_for_worker_shutdown()
                .expect("finish first crossed worker")
                .into_payloads();
            let _second_terminal = second
                .finish_for_worker_shutdown()
                .expect("finish second crossed worker")
                .into_payloads();
            control.finish_for_shutdown();
        });
        panic!("weakened unbound sync payload crossed worker lanes");
    });
}

#[test]
#[should_panic(expected = "weakened sync terminal crossed worker lanes")]
#[doc = "pkthere-evidence|worker-sync-terminal-cross-lane-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|control_plane::sync_payload_loom::weakened_sync_terminal_without_lane_identity_accepts_equal_numeric_token"]
fn weakened_sync_terminal_without_lane_identity_accepts_equal_numeric_token() {
    let crossed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&crossed);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&observed);
        run_actor(move || {
            let mut bootstrap = sync_payload_lanes_v1(2, std::time::Duration::from_secs(1))
                .expect("two sync payload owners");
            let mut first = bootstrap.take_worker(0).expect("first worker owner");
            let mut second = bootstrap.take_worker(1).expect("second worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            first
                .admit_or_supersede(payload(b"first"))
                .expect_admitted("first packet");
            second
                .admit_or_supersede(payload(b"second"))
                .expect_admitted("second packet");
            let first_task = begin_due_attempt(&mut first).expect("first task");
            let second_task = begin_due_attempt(&mut second).expect("second task");
            let mut backend = ModeledSyncSocketBackendV1::new();
            let (send, close) = backend.into_owners();
            let first_completed = send.bind_task(first_task).execute();
            close.close();
            let (crossed, first_task) =
                second_task.weakened_rebind_completed_without_identity_for_test(first_completed);
            first
                .complete(first_task)
                .expect("return first packet after weakened cross-lane extraction");
            observed.store(
                second.complete_from_actual_send(crossed).is_ok(),
                std::sync::atomic::Ordering::Relaxed,
            );
            let _first_terminal = first
                .finish_for_worker_shutdown()
                .expect("finish first weakened worker")
                .into_payloads();
            let _second_terminal = second
                .finish_for_worker_shutdown()
                .expect("finish second weakened worker")
                .into_payloads();
            control.finish_for_shutdown();
        });
    });
    assert!(
        !crossed.load(std::sync::atomic::Ordering::Relaxed),
        "weakened sync terminal crossed worker lanes"
    );
}

#[test]
#[should_panic(expected = "weakened caller fabricated sync submission")]
#[doc = "pkthere-evidence|worker-sync-caller-result-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|control_plane::sync_payload_loom::weakened_caller_provided_sync_result_can_replace_backend_disposition"]
fn weakened_caller_provided_sync_result_can_replace_backend_disposition() {
    let fabricated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&fabricated);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&observed);
        run_actor(move || {
            let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
                .expect("sync payload owner");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"caller"))
                .expect_admitted("packet");
            let task = begin_due_attempt(&mut worker).expect("task");
            let mut backend = ModeledSyncSocketBackendV1::new();
            let (send, close) = backend.into_owners();
            close.close();
            let failed_terminal = send.bind_send().execute();
            let caller_result = failed_terminal
                .into_result()
                .into_fabricated_sent_negative_control();
            let completed = task.weakened_bind_caller_result_for_test(caller_result);
            observed.store(
                worker
                    .complete_from_actual_send(completed)
                    .expect("weakened caller result accepted")
                    .into_terminal_parts()
                    .0
                    .is_some(),
                std::sync::atomic::Ordering::Relaxed,
            );
            let _terminal = worker
                .finish_for_worker_shutdown()
                .expect("finish weakened caller-result worker owner")
                .into_payloads();
            control.finish_for_shutdown();
        });
    });
    assert!(
        !fabricated.load(std::sync::atomic::Ordering::Relaxed),
        "weakened caller fabricated sync submission"
    );
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-freshness-expiry|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_freshness_expiry_consumes_packet_before_worker_finality"]
fn production_freshness_expiry_consumes_packet_before_worker_finality() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap =
                sync_payload_lanes_v1(1, std::time::Duration::ZERO).expect("sync payload owners");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"expired"))
                .expect_admitted("install pending packet");
            let now = std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(1))
                .expect("modeled expiry");
            let expired = expire_stale(&mut worker, now)
                .expect("expire stale packet")
                .expect("expired owner");
            assert_eq!(expired.into_excluded_for_test().0.payload_len(), 7);
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("finality after expiry")
                .into_payloads();
            assert!(terminal.into_iter().all(|payload| payload.is_none()));
            control.finish_for_shutdown();
        })
    });
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-replacement|WORKER-PACKET-FINALITY-001|production-core|loom|control_plane::sync_payload_loom::production_replacement_returns_old_packet_and_finalizes_new_packet"]
fn production_replacement_returns_old_packet_and_finalizes_new_packet() {
    loom::model(|| {
        run_actor(|| {
            let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
                .expect("sync payload owners");
            let mut worker = bootstrap.take_worker(0).expect("worker owner");
            let control = bootstrap.take_control_plane().expect("control owner");
            worker
                .admit_or_supersede(payload(b"old"))
                .expect_admitted("install old packet");
            let old = worker
                .admit_or_supersede(payload(b"newer"))
                .expect_admitted("replace same transition")
                .expect("old packet returned immediately");
            assert_eq!(old.payload_len(), 3);
            let terminal = worker
                .finish_for_worker_shutdown()
                .expect("finality after replacement")
                .into_payloads();
            assert_eq!(terminal.iter().flatten().count(), 1);
            assert_eq!(
                terminal
                    .iter()
                    .flatten()
                    .map(BufferedPayload::payload_len)
                    .sum::<usize>(),
                5
            );
            control.finish_for_shutdown();
        })
    });
}
