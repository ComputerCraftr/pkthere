use super::SyncPayloadRetirementV1;
use super::sync_payload_lanes_v1;
#[cfg(not(loom))]
use super::terminal::BoundPendingIcmpDatagramFinalityV1;
#[cfg(all(not(loom), not(miri)))]
use super::terminal::CompletedPendingSendV1;
use crate::allocation_test_support::count_allocations;
#[cfg(not(loom))]
use crate::allocation_test_support::count_deallocations;
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::cli::SupportedProtocol;
use crate::control_plane::sync_payload::InitialCandidatePacketV1;
use crate::control_plane::sync_payload::WorkerSyncPayloadClaimV1;
use crate::control_plane::sync_payload::test_support::begin_due_attempt;
use crate::control_plane::sync_payload::test_support::expire_stale;
use crate::control_plane::sync_payload_lanes_from_workspace_v1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::control_plane::sync_payload_loom::run_actor;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey::Udp;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::RxCandidateCompletionV1::Complete;
use crate::flow_state::RxCandidateCompletionV1::InitialActivation;
use crate::flow_state::pending_client_lock;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::managed_socket::wait_until_wake;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::stats::Stats;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::ReceiveBufferLocalReturnsV1;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::UtcPhaseAnchorV1;
use crate::worker_support::WorkerSyncPayloadFinalityV1;
use crate::worker_support::admission_test_support::test_config;

#[cfg(all(not(loom), not(miri)))]
use crate::flow_state::send_transaction_core::{
    CompletedWorkerSyncSendV1, OrdinaryPayloadSendResultV1,
};
#[cfg(all(not(loom), not(miri)))]
use crate::flow_state::{
    InitialSendOutcomeV1, RecoveryInitialSendCompletionV1, RecoveryPayloadRetentionV1,
};
#[cfg(all(not(loom), not(miri)))]
use crate::net::framing_shim::SessionId;
#[cfg(all(not(loom), not(miri)))]
use crate::net::session::HandledSendOutcome;
#[cfg(all(not(loom), not(miri)))]
use crate::worker_support::PayloadSendResult;
#[cfg(all(not(loom), not(miri)))]
use std::time::{Duration, Instant};

/// Controlled backend state exercises packet retention and reset ownership.
/// This fixture supplies no syscall or recovery-publication evidence.
#[cfg(all(not(loom), not(miri)))]
fn controlled_failed_recovery_backend(
    task: super::WorkerSyncSendTaskV1,
) -> CompletedWorkerSyncSendV1 {
    let now = Instant::now();
    CompletedWorkerSyncSendV1 {
        task,
        result: PayloadSendResult::Ordinary(OrdinaryPayloadSendResultV1 {
            outcome: HandledSendOutcome::Deferred,
            attempted_at: now,
            completed_at: now,
            recovery: Some(RecoveryPayloadRetentionV1 {
                deadline: now + Duration::from_secs(1),
                completion: RecoveryInitialSendCompletionV1 {
                    session: SessionId::for_tests(),
                    sequence: 7,
                    outcome: InitialSendOutcomeV1::Failed,
                    completed_at: now,
                },
            }),
            deferred_control: None,
            send_identity: None,
        }),
    }
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|completed-pending-worker-send-v1|drop"]
fn abandoned_completed_recovery_retains_packet_and_continuation_without_cleanup() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let mut lanes = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).unwrap();
    let mut worker = lanes.take_worker(0).unwrap();
    let control = lanes.take_control_plane().unwrap();
    assert!(
        worker
            .admit_or_supersede(payload(b"retained-recovery"))
            .expect_admitted("admit")
            .is_none()
    );
    let task = begin_due_attempt(&mut worker).expect("armed worker task");
    let completed: CompletedPendingSendV1 = worker
        .complete_from_actual_send(controlled_failed_recovery_backend(task))
        .expect("deferred packet and continuation");
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(completed)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 1);
    let remaining = worker.finish_for_worker_shutdown().unwrap().into_payloads();
    assert!(remaining.iter().all(Option::is_none));
    control.finish_for_shutdown();
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-supplement|deferred-recovery-packet-return-v1"]
fn controlled_deferred_recovery_returns_exact_packet_without_allocating() {
    let mut lanes = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).unwrap();
    let mut worker = lanes.take_worker(0).unwrap();
    let control = lanes.take_control_plane().unwrap();
    assert!(
        worker
            .admit_or_supersede(payload(b"recovery-owner"))
            .expect_admitted("admit")
            .is_none()
    );
    let task = begin_due_attempt(&mut worker).expect("exact task");
    let completed = controlled_failed_recovery_backend(task);
    let (finished, allocations) = count_allocations(|| worker.complete_from_actual_send(completed));
    assert_eq!(allocations, 0);
    let (packet, backend) = finished.expect("finish").into_terminal_parts();
    let packet = packet.expect("deferred recovery must preserve exact packet");
    assert_eq!(packet.payload_len(), b"recovery-owner".len());
    let (recovery, deferred) = backend.into_dispatch_continuations();
    assert!(recovery.is_some());
    assert!(deferred.is_none());
    assert!(
        worker
            .admit_or_supersede(packet)
            .expect_admitted("restore")
            .is_none()
    );
    let finality = worker.finish_for_worker_shutdown().unwrap().into_payloads();
    assert_eq!(finality.iter().flatten().count(), 1);
    control.finish_for_shutdown();
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-supplement|reset-recovery-packet-retirement-v1"]
fn controlled_reset_before_deferred_recovery_retires_exact_packet() {
    let mut lanes = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).unwrap();
    let mut worker = lanes.take_worker(0).unwrap();
    let mut control = lanes.take_control_plane().unwrap();
    assert!(
        worker
            .admit_or_supersede(payload(b"recovery-reset"))
            .expect_admitted("admit")
            .is_none()
    );
    let task = begin_due_attempt(&mut worker).expect("exact task");
    control.reset_flow(0).expect("queue actual reset");
    worker
        .apply_reset()
        .expect("apply reset while task is leased");
    let completed = controlled_failed_recovery_backend(task);
    let (finished, allocations) = count_allocations(|| worker.complete_from_actual_send(completed));
    assert_eq!(allocations, 0);
    let (packet, backend) = finished.expect("finish").into_terminal_parts();
    assert!(
        packet.is_none(),
        "reset packet must not be published as recovery"
    );
    let (recovery, deferred) = backend.into_dispatch_continuations();
    assert!(recovery.is_some());
    assert!(deferred.is_none());
    let (retired, disposition) = worker
        .take_retired()
        .unwrap()
        .expect("exact retired packet")
        .into_parts_for_test();
    assert_eq!(retired.payload_len(), b"recovery-reset".len());
    assert_eq!(
        disposition,
        crate::worker_support::PacketDisposition::HandshakeResetDrop
    );
    assert!(worker.take_retired().unwrap().is_none());
    let finality = worker.finish_for_worker_shutdown().unwrap().into_payloads();
    assert!(finality.iter().all(Option::is_none));
    control.finish_for_shutdown();
}

fn payload(bytes: &'static [u8]) -> BufferedPayload {
    payload_at(bytes, std::time::Instant::now(), 41000, 1, 1)
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-evidence|bound-pending-icmp-shutdown-finality-v1|drop"]
fn bound_shutdown_packet_batch_abandonment_retains_owners_without_allocation_or_cleanup() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let cfg = test_config(crate::cli::IcmpReplyIdRequest::Default);
    let mut lanes = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).unwrap();
    let mut worker = lanes.take_worker(0).unwrap();
    let control = lanes.take_control_plane().unwrap();
    worker
        .admit_or_supersede(payload(b"retained-shutdown-owner"))
        .expect_admitted("exact worker admission");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut returns = ReceiveBufferLocalReturnsV1::new(0).unwrap();
    let bound: BoundPendingIcmpDatagramFinalityV1<'_> = worker
        .finish_for_worker_shutdown()
        .unwrap()
        .bind_worker_finality(
            WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder),
            &cfg,
        );
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(bound)));
    assert_eq!((allocations, deallocations), (0, 0));
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 1);
    control.finish_for_shutdown();
    stats.terminal_release();
}

fn payload_at(
    bytes: &'static [u8],
    received_at: std::time::Instant,
    flow_port: u16,
    socket_generation: u64,
    transition_generation: u64,
) -> BufferedPayload {
    BufferedPayload::from_event_at_with_identity_for_test(
        &PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes),
        None,
        received_at,
        Some(AdmittedPacketIdentityV1::for_test_exact(
            Udp(LogicalEndpoint::from_socket_addr(
                std::net::SocketAddr::from(([127, 0, 0, 1], flow_port)),
            )),
            None,
            socket_generation,
            transition_generation,
        )),
    )
}

fn candidate_payload_at(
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

fn cancelled_preparation_requires_prior_finality(weakened: bool, queued_reset: bool) -> bool {
    let cfg = test_config(crate::cli::IcmpReplyIdRequest::Default);
    let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).unwrap();
    let mut worker = bootstrap.take_worker(0).unwrap();
    let mut control = bootstrap.take_control_plane().unwrap();
    #[cfg(not(loom))]
    let mut stats = Stats::with_worker_shards(1);
    #[cfg(not(loom))]
    let mut recorder = stats.recorder(0);
    // Native coverage above retains enabled receive frontiers. This model
    // isolates packet-owner ordering using the production disabled-stats mode;
    // shared frontier synchronization has its own actual-core model family.
    #[cfg(loom)]
    let stats = Stats::new(usize::MAX, false).unwrap();
    #[cfg(loom)]
    let mut recorder = stats.try_recorder(usize::MAX).unwrap();
    let mut returns = ReceiveBufferLocalReturnsV1::new(0).unwrap();
    let now = std::time::Instant::now();
    let mut prepared = None;
    for (index, bytes) in [(0, b"old".as_slice()), (1, b"newer".as_slice())] {
        let at = now + std::time::Duration::from_micros(index);
        let reserved = recorder.reserve_receive();
        let received = recorder.receive_succeeded(reserved, at).unwrap();
        let mut packet = BufferedPayload::from_event_with_stats_for_test(
            &PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes),
            Some(PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: index,
            }),
            received,
        );
        packet.rebind_after_worker_publication(AdmittedPacketIdentityV1::for_test_exact(
            Udp(LogicalEndpoint::from_socket_addr(
                ([127, 0, 0, 1], 41000).into(),
            )),
            None,
            1,
            1,
        ));
        worker
            .admit_or_supersede(packet)
            .expect_admitted("exact admission");
        if index == 0 {
            // Retain the actual task across the next ingress admission.
            prepared = Some(worker.bind_due_attempt().begin().unwrap());
        }
    }
    worker.complete(prepared.unwrap()).unwrap();
    assert!(worker.completed_retired.is_some());
    if queued_reset {
        control.reset_flow(0).unwrap();
    }
    let (next, allocations) = count_allocations(|| {
        if weakened {
            worker.bind_due_attempt().begin()
        } else {
            worker.bind_due_attempt().finalize_before_prepare(
                WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder),
                &cfg,
            )
        }
    });
    assert_eq!(allocations, 0);
    let issued_after_finality = next.is_ok() && worker.completed_retired.is_none();
    match next {
        Ok(task) => {
            assert_eq!(
                task.payload().map(BufferedPayload::payload_len),
                if queued_reset { None } else { Some(5) }
            );
            worker.complete(task).unwrap();
        }
        Err(_) => {
            // Clean up the exact failed-control owners before the outer model
            // assertion, so an abandonment panic cannot fake the failure.
        }
    }
    for packet in worker
        .finish_for_worker_shutdown()
        .unwrap()
        .into_payloads()
        .into_iter()
        .flatten()
    {
        packet.bind_retire_without_send(&mut recorder).terminalize();
    }
    control.finish_for_shutdown();
    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed
    );
    issued_after_finality
}

#[cfg(not(loom))]
#[test]
#[doc = "pkthere-evidence|sync-cancelled-preparation-finality-admission|WORKER-PACKET-FINALITY-001|production-core|native"]
#[doc = "pkthere-allocation-supplement|native-cancelled-preparation-predecessor-finality-v1"]
fn cancelled_preparation_finalizes_old_packet_before_next_task() {
    for queued_reset in [false, true] {
        assert!(cancelled_preparation_requires_prior_finality(
            false,
            queued_reset
        ));
    }
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|sync-cancelled-preparation-finality-model|WORKER-PACKET-FINALITY-001|production-core|loom"]
fn modeled_cancelled_preparation_finalizes_before_successor() {
    loom::model(|| {
        run_actor(|| {
            assert!(cancelled_preparation_requires_prior_finality(false, false));
            assert!(cancelled_preparation_requires_prior_finality(false, true));
        })
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "required prior packet finality was skipped")]
#[doc = "pkthere-evidence|sync-cancelled-preparation-finality-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom"]
fn weakened_preparation_skips_required_prior_finality() {
    let success = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&success);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&observed);
        run_actor(move || {
            observed.store(
                cancelled_preparation_requires_prior_finality(true, false),
                std::sync::atomic::Ordering::Relaxed,
            )
        });
    });
    assert!(
        success.load(std::sync::atomic::Ordering::Relaxed),
        "required prior packet finality was skipped"
    );
}

#[test]
#[doc = "pkthere-evidence|sync-retained-send-next-ingress|WORKER-PACKET-FINALITY-001|production-core|native"]
#[doc = "pkthere-allocation-supplement|sync-retained-send-ingress-progress-v1"]
fn retained_send_allows_next_ingress_without_overwriting_either_packet() {
    let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker");
    let control = bootstrap.take_control_plane().expect("control");
    let first_at = std::time::Instant::now();
    worker
        .admit_or_supersede(payload_at(b"first", first_at, 41000, 1, 1))
        .expect_admitted("first");
    let task = begin_due_attempt(&mut worker).expect("prepared task");
    let next = payload_at(
        b"second",
        first_at + std::time::Duration::from_micros(1),
        41000,
        1,
        1,
    );
    let (admission, allocations) = count_allocations(|| worker.admit_or_supersede(next));
    assert_eq!(allocations, 0);
    assert!(
        admission
            .expect_admitted("ingress progresses during preparation")
            .is_none()
    );
    assert_eq!(task.payload().map(BufferedPayload::payload_len), Some(5));
    let (result, allocations) = count_allocations(|| worker.complete(task));
    result.expect("cancel old task without overwriting newer packet");
    assert_eq!(allocations, 0);
    let retired = worker
        .take_retired()
        .expect("retirement")
        .expect("superseded old packet")
        .into_parts_for_test();
    assert_eq!(retired.0.payload_len(), 5);
    assert_eq!(
        retired.1,
        crate::worker_support::PacketDisposition::DropSyncReplaced
    );
    let next = begin_due_attempt(&mut worker).expect("next assigned task");
    assert_eq!(next.payload().map(BufferedPayload::payload_len), Some(6));
    worker.complete(next).expect("return next task");
    let finality = worker
        .finish_for_worker_shutdown()
        .expect("shutdown")
        .into_payloads();
    assert_eq!(finality.iter().flatten().count(), 1);
    assert_eq!(
        finality[0].as_ref().map(BufferedPayload::payload_len),
        Some(6)
    );
    control.finish_for_shutdown();
}

#[test]
fn reset_retires_prepared_and_next_packet_without_losing_post_reset_ingress() {
    let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker");
    let mut control = bootstrap.take_control_plane().expect("control");
    let first_at = std::time::Instant::now();
    worker
        .admit_or_supersede(payload_at(b"first", first_at, 41000, 1, 1))
        .expect_admitted("first");
    let task = begin_due_attempt(&mut worker).expect("prepared task");
    worker
        .admit_or_supersede(payload_at(
            b"second",
            first_at + std::time::Duration::from_micros(1),
            41000,
            1,
            1,
        ))
        .expect_admitted("second");
    control
        .reset_flow(0)
        .expect("reset both old-generation owners");
    worker
        .admit_or_supersede(payload_at(
            b"new",
            first_at + std::time::Duration::from_micros(2),
            41000,
            2,
            2,
        ))
        .expect_admitted("new generation");
    worker.complete(task).expect("cancel old prepared owner");
    let finality = worker
        .finish_for_worker_shutdown()
        .expect("shutdown all retained owners")
        .into_payloads();
    let lengths: Vec<_> = finality
        .iter()
        .flatten()
        .map(BufferedPayload::payload_len)
        .collect();
    assert_eq!(lengths, [3, 6, 5]);
    control.finish_for_shutdown();
}

#[test]
fn retained_task_cannot_be_displaced_by_older_or_foreign_ingress() {
    let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker");
    let control = bootstrap.take_control_plane().expect("control");
    let first_at = std::time::Instant::now();
    worker
        .admit_or_supersede(payload_at(b"first", first_at, 41000, 1, 1))
        .expect_admitted("first");
    let task = begin_due_attempt(&mut worker).expect("prepared task");
    assert!(
        worker
            .admit_or_supersede(payload_at(b"older", first_at, 41000, 1, 1))
            .is_rejected()
    );
    assert!(
        worker
            .admit_or_supersede(payload_at(
                b"foreign",
                first_at + std::time::Duration::from_micros(1),
                41001,
                1,
                1
            ))
            .is_rejected()
    );
    worker.complete(task).expect("restore original");
    let finality = worker
        .finish_for_worker_shutdown()
        .expect("shutdown")
        .into_payloads();
    assert_eq!(finality.iter().flatten().count(), 1);
    assert_eq!(
        finality[0].as_ref().map(BufferedPayload::payload_len),
        Some(5)
    );
    control.finish_for_shutdown();
}

#[test]
#[doc = "pkthere-evidence|sync-worker-affinity|PACKET-THREAD-AFFINITY-001|production-core|native"]
fn sync_payload_remains_worker_local_through_send_and_completion() {
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");

    assert!(
        worker
            .admit_or_supersede(payload(b"first"))
            .expect_admitted("first local packet")
            .is_none()
    );
    let replaced = worker
        .admit_or_supersede(payload(b"second"))
        .expect_admitted("same transition replacement")
        .expect("old payload returned to worker");
    assert_eq!(replaced.payload_len(), 5);
    let task = begin_due_attempt(&mut worker).expect("worker-local attempt");
    assert_eq!(task.payload().map(BufferedPayload::payload_len), Some(6));
    worker.complete(task).expect("return task");

    assert_eq!(worker.audit_evidence(), (1, 0));
    let retained = worker
        .finish_for_worker_shutdown()
        .expect("consume worker-local finality")
        .into_payloads();
    assert_eq!(
        retained[0].as_ref().map(BufferedPayload::payload_len),
        Some(6)
    );
}

#[test]
#[doc = "pkthere-miri|Worker sync payload ManuallyDrop permit restores exact borrowed task once"]
fn sync_payload_permit_normal_terminal_restores_exact_owner_once() {
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload(b"miri"))
        .expect_admitted("install exact packet");

    let task = begin_due_attempt(&mut worker).expect("exact task");
    let task = task
        .claim_payload_for_send()
        .expect_present("exact payload permit")
        .restore();
    assert_eq!(task.payload().map(BufferedPayload::payload_len), Some(4));
    worker.complete(task).expect("return exact task");
    let terminal = worker
        .finish_for_worker_shutdown()
        .expect("consume worker owner")
        .into_payloads();
    assert_eq!(
        terminal[0].as_ref().map(BufferedPayload::payload_len),
        Some(4)
    );
    control.finish_for_shutdown();
}

#[test]
#[doc = "pkthere-evidence|sync-payload-exact-permit-zero-allocation|WORKER-PACKET-FINALITY-001|production-core|native"]
fn exact_sync_payload_claim_and_restore_allocates_nothing() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let mut bootstrap =
        sync_payload_lanes_v1(4, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let mut abandoned_worker = bootstrap.take_worker(1).expect("abandoned worker owner");
    let mut empty_worker = bootstrap.take_worker(2).expect("empty worker owner");
    let mut task_drop_worker = bootstrap.take_worker(3).expect("task-drop worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload(b"owned"))
        .expect_admitted("install exact packet");
    abandoned_worker
        .admit_or_supersede(payload_at(
            b"retained",
            std::time::Instant::now(),
            41_001,
            2,
            2,
        ))
        .expect_admitted("install retained packet");
    let task: super::WorkerSyncSendTaskV1 = begin_due_attempt(&mut worker).expect("exact task");
    let restore = task
        .claim_payload_for_send()
        .expect_present("exact payload permit");
    let abandoned_task: super::WorkerSyncSendTaskV1 =
        begin_due_attempt(&mut abandoned_worker).expect("abandoned exact task");
    let abandoned_permit: super::WorkerSyncPayloadPermitV1 = abandoned_task
        .claim_payload_for_send()
        .expect_present("abandoned exact payload permit");
    let empty_task: super::WorkerSyncSendTaskV1 =
        begin_due_attempt(&mut empty_worker).expect("empty exact task");
    let absent: super::WorkerSyncPayloadAbsentV1 = match empty_task.claim_payload_for_send() {
        WorkerSyncPayloadClaimV1::Absent(absent) => absent,
        WorkerSyncPayloadClaimV1::Present(_) => {
            panic!("empty task fabricated a payload")
        }
    };
    let task_drop: super::WorkerSyncSendTaskV1 =
        begin_due_attempt(&mut task_drop_worker).expect("task-drop exact task");
    let (task, restore_allocations) = count_allocations(|| restore.restore());
    let ((), permit_drop_allocations) = count_allocations(|| drop(abandoned_permit));
    let ((), absent_drop_allocations) = count_allocations(|| drop(absent));
    let ((), task_drop_allocations) = count_allocations(|| drop(task_drop));
    assert_eq!(restore_allocations, 0);
    assert_eq!(permit_drop_allocations, 0);
    assert_eq!(absent_drop_allocations, 0);
    assert_eq!(task_drop_allocations, 0);
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 2);
    assert_eq!(task.payload().map(BufferedPayload::payload_len), Some(5));
    worker.complete(task).expect("complete exact task");
}

#[cfg(all(not(loom), not(miri)))]
#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-workersyncpayloadpermit-drop|drop"]
fn armed_payload_permit_abandonment_retains_packet_without_heap_work() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload(b"retained"))
        .expect_admitted("install packet");
    let task = begin_due_attempt(&mut worker).expect("actual send task");
    let owner: super::WorkerSyncPayloadPermitV1 = task
        .claim_payload_for_send()
        .expect_present("actual payload permit");
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 1);
}

#[cfg(all(not(loom), not(miri)))]
#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-workersyncpayloadabsent-drop|drop"]
fn armed_absent_payload_abandonment_retains_task_without_heap_work() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    let task = begin_due_attempt(&mut worker).expect("actual empty send task");
    let owner: super::WorkerSyncPayloadAbsentV1 = match task.claim_payload_for_send() {
        WorkerSyncPayloadClaimV1::Absent(owner) => owner,
        WorkerSyncPayloadClaimV1::Present(_) => panic!("empty task fabricated a payload"),
    };
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 1);
}

#[cfg(all(not(loom), not(miri)))]
#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-workersyncsendtask-drop|drop"]
fn armed_sync_send_task_abandonment_retains_packet_without_heap_work() {
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload(b"retained"))
        .expect_admitted("install packet");
    let owner: super::WorkerSyncSendTaskV1 =
        begin_due_attempt(&mut worker).expect("actual send task");
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
}

#[test]
#[doc = "pkthere-evidence|sync-payload-reset-terminal-exclusion|SYNC-PAYLOAD-FRESHNESS-001|production-core|native"]
fn control_reset_returns_physical_packet_to_worker_retirement() {
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let mut control = bootstrap.take_control_plane().expect("control owner");
    assert!(
        worker
            .admit_or_supersede(payload(b"first"))
            .expect_admitted("first local packet")
            .is_none()
    );
    assert!(
        worker
            .take_retired()
            .expect("pre-publication poll")
            .is_none()
    );
    control.reset_flow(0).expect("publish reset");
    // Freshness processing may consume the reset after the iteration's
    // retirement poll, while leaving finality for the next iteration.
    assert!(
        worker
            .expire_stale_now()
            .expect("observe reset during expiry")
            .is_none()
    );
    assert_eq!(
        worker
            .wait_until_stale(std::time::Instant::now())
            .expect("local finality deadline"),
        Some(std::time::Duration::ZERO),
        "a retired packet must not park awaiting unrelated ingress",
    );
    let rejected = worker
        .take_retired()
        .expect("observe reset")
        .expect("reset returns packet to worker")
        .into_parts_for_test()
        .0;
    assert!(matches!(
        rejected.as_event(),
        PayloadEvent::UserPayload { bytes, .. } if bytes == b"first"
    ));
}

#[cfg(not(miri))]
fn reset_publication_wakes_after_empty_poll(weakened: bool) -> bool {
    let flow =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
    let mut bootstrap = sync_payload_lanes_from_workspace_v1(
        RuntimeWorkspaceCapacityV1::for_test(1),
        std::time::Duration::from_secs(1),
        std::slice::from_ref(&flow),
    )
    .expect("reset lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker");
    let mut control = bootstrap.take_control_plane().expect("control");
    let wake = flow
        .register_worker_command_wake(FlowReaderLane::new(0))
        .expect("worker wake");
    worker
        .admit_or_supersede(payload(b"retained"))
        .expect_admitted("packet");
    assert!(
        worker
            .take_retired()
            .expect("empty prepublication poll")
            .is_none()
    );
    wake.drain().expect("consume any preceding wake");
    if weakened {
        control.lanes[0]
            .reset
            .try_push(SyncPayloadRetirementV1::Reset)
            .unwrap_or_else(|_| panic!("empty reset queue"));
    } else {
        control.reset_flow(0).expect("publish and wake exact owner");
    }
    // Successful UDP submission does not promise immediate socket
    // readability. Bound delivery, rather than testing a zero-time poll.
    let woke = wait_until_wake(wake.receiver(), std::time::Duration::from_millis(100))
        .expect("check exact post-publication wake");
    wake.drain().expect("consume reset wake");
    let retired = worker
        .take_retired()
        .expect("reset queue")
        .expect("retained packet");
    assert_eq!(retired.into_parts_for_test().0.payload_len(), 8);
    assert!(
        worker
            .finish_for_worker_shutdown()
            .expect("worker finality")
            .into_payloads()
            .iter()
            .all(Option::is_none)
    );
    control.finish_for_shutdown();
    woke
}

#[cfg(not(miri))]
#[test]
#[doc = "pkthere-evidence|sync-retirement-publication-wakes-exact-worker|WORKER-PACKET-FINALITY-001|production-core|native"]
fn reset_publication_wakes_parked_packet_owner() {
    let woke = reset_publication_wakes_after_empty_poll(false);
    assert!(woke);
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|sync-retirement-publication-wake-model|WORKER-PACKET-FINALITY-001|production-core|loom"]
fn modeled_reset_publication_wakes_parked_packet_owner() {
    loom::model(|| {
        run_actor(|| {
            let woke = reset_publication_wakes_after_empty_poll(false);
            assert!(woke);
        });
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "queued retirement stranded a parked packet owner")]
#[doc = "pkthere-evidence|sync-retirement-without-wake-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom"]
fn weakened_reset_without_wake_strands_packet_owner() {
    // Return the observation from the bounded-stack actor so the exact
    // weakened assertion, not an actor-join error, is the failure authority.
    let woke = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let model_woke = std::sync::Arc::clone(&woke);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&model_woke);
        run_actor(move || {
            observed.store(
                reset_publication_wakes_after_empty_poll(true),
                std::sync::atomic::Ordering::Relaxed,
            )
        });
    });
    assert!(
        woke.load(std::sync::atomic::Ordering::Relaxed),
        "queued retirement stranded a parked packet owner"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-boundicmpdatagramfinality-drop|drop"]
fn armed_bound_worker_packet_finality_drop_is_fixed_and_allocation_free() {
    super::reset_bound_icmp_datagram_abandonments_v1();
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let mut control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload(b"abandon"))
        .expect_admitted("retain worker packet");
    control.reset_flow(0).expect("publish reset");
    let retired = worker
        .take_retired()
        .expect("observe reset")
        .expect("retired packet owner");
    let stats = Stats::new(usize::MAX, false).expect("disabled stats");
    let mut recorder = stats.try_recorder(usize::MAX).expect("disabled recorder");
    let mut returns = ReceiveBufferLocalReturnsV1::new(0).expect("empty local returns");
    let finality = WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder);
    let bound: super::BoundIcmpDatagramFinalityV1<'_> =
        retired.bind_worker_finality_for_abandonment_test(finality);
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
    assert_eq!(super::bound_icmp_datagram_abandonments_v1(), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-retiredicmpdatagram-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-sync-payload-expiredicmpdatagram-drop|drop"]
fn armed_retired_and_expired_datagram_drop_is_fixed_and_retains_packet_ownership() {
    super::reset_retained_icmp_datagram_abandonments_v1();

    let mut retired_bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("retired sync lanes");
    let mut retired_worker = retired_bootstrap.take_worker(0).expect("retired worker");
    let mut retired_control = retired_bootstrap
        .take_control_plane()
        .expect("retired control");
    retired_worker
        .admit_or_supersede(payload(b"retired"))
        .expect_admitted("retain retired packet");
    retired_control.reset_flow(0).expect("publish retirement");
    let retired: super::RetiredIcmpDatagramV1 = retired_worker
        .take_retired()
        .expect("observe retirement")
        .expect("retired packet owner");

    let mut expired_bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::ZERO).expect("expired sync lanes");
    let mut expired_worker = expired_bootstrap.take_worker(0).expect("expired worker");
    let _expired_control = expired_bootstrap
        .take_control_plane()
        .expect("expired control");
    expired_worker
        .admit_or_supersede(payload(b"expired"))
        .expect_admitted("retain expiring packet");
    let expired: super::ExpiredIcmpDatagramV1 =
        expire_stale(&mut expired_worker, std::time::Instant::now())
            .expect("observe expiry")
            .expect("expired packet owner");

    let ((), allocations) = count_allocations(|| {
        drop(retired);
        drop(expired);
    });
    assert_eq!(allocations, 0);
    assert_eq!(super::retained_icmp_datagram_abandonments_v1(), 2);
}

#[test]
#[doc = "pkthere-evidence|sync-payload-original-receive-deadline|SYNC-PAYLOAD-FRESHNESS-001|production-core|native"]
fn retry_and_schedule_rebase_cannot_renew_the_original_receive_deadline() {
    let freshness = std::time::Duration::from_millis(10);
    let received_at = std::time::Instant::now();
    let mut bootstrap = sync_payload_lanes_v1(1, freshness).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload_at(b"first", received_at, 41000, 7, 11))
        .expect_admitted("install exact transition packet");
    let original_deadline = received_at + freshness;
    assert_eq!(
        worker.freshness_deadline_for_test(),
        Some(original_deadline)
    );

    for _ in 0..3 {
        let task = begin_due_attempt(&mut worker).expect("claim retry attempt");
        worker.complete(task).expect("restore failed attempt");
        assert_eq!(
            worker.freshness_deadline_for_test(),
            Some(original_deadline),
            "handshake/rekey retry must retain the original receive deadline"
        );
    }

    let _rebased =
        UtcPhaseAnchorV1::modeled_generation(2, 1, received_at + std::time::Duration::from_secs(1));
    assert_eq!(
        worker.freshness_deadline_for_test(),
        Some(original_deadline),
        "clock-phase rebase cannot renew packet freshness"
    );
    assert!(
        super::test_support::expire_stale(&mut worker, original_deadline)
            .expect("boundary observation")
            .is_none(),
        "the exact freshness boundary remains valid"
    );
    let expired = expire_stale(
        &mut worker,
        original_deadline + std::time::Duration::from_nanos(1),
    )
    .expect("expiry observation")
    .expect("packet expires immediately after its original deadline");
    let (payload, disposition) = expired.into_excluded_for_test();
    assert_eq!(payload.payload_len(), 5);
    assert_eq!(
        disposition,
        crate::worker_support::PacketDisposition::HandshakeTimeoutDrop
    );
}

#[test]
#[doc = "pkthere-evidence|sync-payload-exact-supersession-identity|SYNC-PAYLOAD-FRESHNESS-001|production-core|native"]
fn only_a_newer_exact_flow_transition_user_datagram_can_supersede() {
    let received_at = std::time::Instant::now();
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_or_supersede(payload_at(b"old", received_at, 41000, 7, 11))
        .expect_admitted("install exact transition packet");

    for rejected in [
        payload_at(
            b"flow",
            received_at + std::time::Duration::from_nanos(1),
            41001,
            7,
            11,
        ),
        payload_at(
            b"socket",
            received_at + std::time::Duration::from_nanos(2),
            41000,
            8,
            11,
        ),
        payload_at(
            b"transition",
            received_at + std::time::Duration::from_nanos(3),
            41000,
            7,
            12,
        ),
        payload_at(b"older", received_at, 41000, 7, 11),
    ] {
        assert!(
            worker.admit_or_supersede(rejected).is_rejected(),
            "mismatched or non-newer packet must retain its own terminal ownership"
        );
    }
    let replaced = worker
        .admit_or_supersede(payload_at(
            b"new",
            received_at + std::time::Duration::from_nanos(4),
            41000,
            7,
            11,
        ))
        .expect_admitted("exact supersession")
        .expect("old owner returned");
    assert_eq!(replaced.payload_len(), 3);
}

#[test]
#[doc = "pkthere-evidence|sync-initial-candidate-ack-activation|SYNC-PAYLOAD-FRESHNESS-001|production-core|native"]
fn successful_candidate_ack_releases_the_exact_worker_local_packet_without_renewing_freshness() {
    let freshness = std::time::Duration::from_millis(25);
    let received_at = std::time::Instant::now();
    let candidate = pending_client_lock();
    let flow = FlowRuntimeStateV1::new();
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let outcome = flow
        .begin_rx_candidate_for_test(
            &sequences,
            candidate,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            7,
            received_at,
        )
        .expect("admit initial candidate");
    let activation = match outcome
        .reply_owner
        .complete_control_plane(
            &flow,
            &sequences.worker_shared(),
            ScriptedCandidateAckSendHarnessV1::pass().execute(),
        )
        .expect("complete actual ACK evidence")
    {
        InitialActivation(activation) => activation,
        Complete => {
            panic!("initial successful ACK must return sealed activation evidence")
        }
    };

    let mut bootstrap = sync_payload_lanes_v1(1, freshness).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    worker
        .admit_initial_candidate(
            candidate_payload_at(b"initial", received_at, candidate),
            candidate,
        )
        .expect_admitted("retain initial packet");
    assert_eq!(
        worker.freshness_deadline_for_test(),
        Some(received_at + freshness),
        "freshness must be minted once from original admission time"
    );
    let packet = worker
        .take_for_initial_candidate_activation(
            &activation,
            received_at + std::time::Duration::from_millis(5),
        )
        .expect("consume activation evidence");
    let InitialCandidatePacketV1::Ready {
        payload,
        candidate: returned_candidate,
    } = packet
    else {
        panic!("successful ACK must release the exact retained packet")
    };
    assert_eq!(returned_candidate, candidate);
    assert_eq!(payload.received_at(), received_at);
}
