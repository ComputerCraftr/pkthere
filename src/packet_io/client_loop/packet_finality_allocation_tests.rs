use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::control_plane::{
    ClientFlowTransitionRequestV1, client_flow_transition_lanes_v1,
    deferred_upstream_control_lanes_v1, pending_control_wake_v1, recovery_payload_lanes_v1,
    reply_payload_lanes_v1, sync_payload_lanes_v1, tx_pool_control_lanes_v1,
};
use crate::deferred_observability::{
    DiagnosticCodeV1, DiagnosticRuntimeV1, install_worker_diagnostics_v1,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::admission_test_support::{
    pending_icmp_lock_candidate, test_config,
};
use crate::net::packet_transaction::client_loop::activated_freshness::{
    ActivatedPayloadFreshnessV1, inspect_retained_freshness,
};
use crate::net::packet_transaction::client_loop::test_support::{
    CompleteClientIterationFixtureV1, retained_test_execution_context, unused_manager,
};
use crate::net::packet_transaction::client_loop::{
    ClientFlowWorkerBeginV1, ClientFlowWorkerTransitionV1,
};
use crate::net::packet_transaction::dispatch::{IdleSyncCustodyV1, SyncWorkerCustodyV1};
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::receive_return::{
    receive_buffer_owner_abandonments_v1, receive_buffer_owner_terminal_retirements_v1,
    reset_receive_buffer_owner_abandonments_v1, reset_receive_buffer_owner_terminal_retirements_v1,
};
use crate::net::packet_transaction::{
    PacketReceiver, WorkerPublishedSendStateV1, WorkerSendCapabilityV1,
};
use crate::net::sock_mgr::ReceiverRole;
use crate::runtime_support::ShutdownControllerV1;
use crate::stats::{ProducerSealResult, Stats};
use crate::worker_support::PacketDisposition;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
enum RetainedShutdownCase {
    Pending,
    Reset,
    Timeout,
    Replaced,
    ExpiredActivation,
    Activated,
    AbandonedDispatch,
    ClientTransition,
    DeferredWaitGap,
    PublicationRejected,
}

fn actual_worker_shutdown_outcome(
    abandon: bool,
    case: RetainedShutdownCase,
) -> (
    Vec<(u64, PacketDisposition)>,
    Option<crate::runtime_support::RuntimeFailure>,
) {
    let now = Instant::now();
    let stop = ShutdownControllerV1::new(1).expect("bounded test stop core");
    let mut cfg = test_config(crate::cli::IcmpReplyIdRequest::Default);
    cfg.debug_logs.packet_dump = true;
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let mut manager = unused_manager("127.0.0.1:43199".parse().unwrap());
    let handles = manager.capture_startup_handles().unwrap();
    let mut receiver = PacketReceiver::new(
        manager.claim_receiver(ReceiverRole::Listener, 0).unwrap(),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .unwrap();
    let send = WorkerSendCapabilityV1::new(true, 0, &handles).unwrap();
    let arena = IcmpSequenceArenaOwnerV1::new();
    let anchor = arena.worker_capability();
    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut controls = tx_pool_control_lanes_v1(1, &wake).unwrap();
    let control = controls
        .take_worker(0)
        .unwrap()
        .bind_flow_owner(Arc::clone(&flow));
    let control_consumer = controls.take_control_plane().unwrap();
    let mut recovery = recovery_payload_lanes_v1(1, &wake).unwrap();
    let recovery_worker = recovery.take_client_worker(0).unwrap();
    let recovery_consumer = recovery.take_control_plane().unwrap();
    let mut replies = reply_payload_lanes_v1(1, &wake).unwrap();
    let reply_worker = replies.take_worker(0).unwrap();
    let reply_consumer = replies.take_control_plane().unwrap();
    let mut deferred = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
    let deferred_worker = deferred.take_worker(0).unwrap();
    let deferred_consumer = deferred.take_control_plane().unwrap();
    let mut pending = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
    let mut pending_worker = pending.take_worker(0).unwrap();
    let mut pending_consumer = pending.take_control_plane().unwrap();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).unwrap();
    let installed = install_worker_diagnostics_v1(diagnostics.take_worker(0).unwrap()).unwrap();
    let mut diagnostic_consumer = diagnostics.take_consumer().unwrap();
    diagnostics.take_supervisor().unwrap().finish();
    diagnostics.take_stats_output().unwrap().terminal_release();
    diagnostics.seal_unclaimed().unwrap();
    let mut activated_payload = None;
    let mut client_transition = None;
    let mut transition_bootstrap = None;
    if matches!(case, RetainedShutdownCase::ExpiredActivation) {
        let received_at = now
            .checked_sub(Duration::from_millis(
                cfg.buffered_datagram_freshness_ms + 1,
            ))
            .unwrap();
        let packet = receiver.retained_payload_received_at_for_test(&mut recorder, received_at);
        assert_eq!(packet.received_at(), received_at);
        receiver.assert_one_buffer_retained_for_test();
        let ((), allocations) = count_allocations(|| {
            match inspect_retained_freshness(packet, &mut receiver, &mut recorder, &cfg) {
                ActivatedPayloadFreshnessV1::Expired(terminal) => {
                    terminal.terminalize().expect("consume expired activation");
                }
                ActivatedPayloadFreshnessV1::Fresh(_) => panic!("expired packet admitted afresh"),
            }
        });
        assert_eq!(allocations, 0, "activated expiry terminal allocated");
        receiver.assert_all_buffers_returned_for_test();
    } else if matches!(
        case,
        RetainedShutdownCase::Activated | RetainedShutdownCase::AbandonedDispatch
    ) {
        activated_payload = Some(receiver.retained_payload_for_shutdown_test(&mut recorder));
    } else if matches!(case, RetainedShutdownCase::ClientTransition) {
        let payload = receiver.retained_payload_for_shutdown_test(&mut recorder);
        let mut bootstrap =
            client_flow_transition_lanes_v1(std::slice::from_ref(&flow), &wake).unwrap();
        let ready = bootstrap.take_worker(0).unwrap();
        let transition = ClientFlowWorkerTransitionV1::new(ready);
        let request = ClientFlowTransitionRequestV1::new(
            LogicalEndpoint::from_socket_addr("127.0.0.1:31002".parse().unwrap()),
            pending_icmp_lock_candidate(),
            0,
            &payload,
            payload.admitted_identity().unwrap(),
        );
        client_transition = Some(match transition.begin(request, payload) {
            ClientFlowWorkerBeginV1::Published { transition, .. } => transition,
            ClientFlowWorkerBeginV1::Rejected { .. } => {
                panic!("publish actual retained transition")
            }
        });
        transition_bootstrap = Some(bootstrap);
    } else {
        let packet = receiver.retained_payload_for_shutdown_test(&mut recorder);
        pending_worker
            .admit_or_supersede(packet)
            .expect_admitted("retain exact received packet");
    }
    match case {
        RetainedShutdownCase::Pending
        | RetainedShutdownCase::ExpiredActivation
        | RetainedShutdownCase::Activated
        | RetainedShutdownCase::AbandonedDispatch
        | RetainedShutdownCase::ClientTransition
        | RetainedShutdownCase::DeferredWaitGap
        | RetainedShutdownCase::PublicationRejected => {}
        RetainedShutdownCase::Reset => pending_consumer.reset_flow(0).unwrap(),
        RetainedShutdownCase::Timeout => pending_consumer.timeout_flow(0).unwrap(),
        RetainedShutdownCase::Replaced => {
            let task = pending_worker.bind_due_attempt().begin().unwrap();
            let newer = receiver.retained_payload_for_shutdown_test(&mut recorder);
            pending_worker
                .admit_or_supersede(newer)
                .expect_admitted("new ingress while old send is retained");
            pending_worker.complete(task).unwrap();
        }
    }
    let published = WorkerPublishedSendStateV1::new(
        receiver,
        handles,
        send,
        None,
        arena.worker_capability(),
        arena.worker_capability(),
    );
    let idle = IdleSyncCustodyV1::bootstrap(pending_worker, control, recovery_worker, reply_worker);
    let context = retained_test_execution_context(now, &cfg, &flow, &mut recorder, &anchor, &stop);
    let custody = SyncWorkerCustodyV1::Idle(idle);
    let mut fixture = if matches!(case, RetainedShutdownCase::PublicationRejected) {
        CompleteClientIterationFixtureV1::with_shutdown_publication_fault(
            context,
            published,
            custody,
            deferred_worker,
        )
    } else {
        CompleteClientIterationFixtureV1::new(context, published, custody, deferred_worker)
    };
    if let Some(payload) = activated_payload {
        if matches!(case, RetainedShutdownCase::AbandonedDispatch) {
            assert!(abandon);
            fixture.abandon_activated_dispatch(payload);
        } else {
            fixture.retain_activated_for_shutdown(payload);
        }
    }
    if let Some(transition) = client_transition {
        fixture.retain_transition_for_shutdown(transition);
    }
    if matches!(case, RetainedShutdownCase::DeferredWaitGap) {
        fixture.assert_deferred_wait_preserves_sampled_deadline();
    }
    let publication_failure = if matches!(case, RetainedShutdownCase::PublicationRejected) {
        Some(fixture.shutdown_with_publication_fault())
    } else {
        fixture.shutdown(abandon);
        None
    };
    drop(transition_bootstrap);
    installed.finish().unwrap().seal();
    let dispositions = diagnostic_consumer
        .drain_record_values_for_test()
        .into_iter()
        .filter(|record| record.code == DiagnosticCodeV1::PacketDisposition)
        .map(|record| {
            (
                record.packet,
                PacketDisposition::from_wire_code(record.values[0]).unwrap(),
            )
        })
        .collect();
    diagnostic_consumer.finish_for_test();
    if abandon {
        std::mem::forget((
            control_consumer,
            recovery_consumer,
            reply_consumer,
            deferred_consumer,
            pending_consumer,
            wake_consumer,
            anchor,
            arena,
            stats,
        ));
    } else {
        assert_eq!(
            recorder.publish_final(),
            ProducerSealResult::Sealed,
            "the worker consumed its own packet frontier"
        );
        control_consumer.terminal_release().unwrap();
        recovery_consumer.terminal_release().unwrap();
        reply_consumer.terminal_release().unwrap();
        deferred_consumer.terminal_release();
        pending_consumer.finish_for_shutdown();
        anchor.retire_control_plane();
        drop(wake_consumer);
        stats.terminal_release();
    }
    (dispositions, publication_failure)
}

#[test]
#[doc = "pkthere-allocation-evidence|complete-client-worker-abandonment|drop"]
fn armed_complete_client_worker_abandonment_retains_its_packet_and_resources() {
    let now = Instant::now();
    let stop = ShutdownControllerV1::new(1).expect("shutdown");
    let cfg = test_config(crate::cli::IcmpReplyIdRequest::Default);
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let mut manager = unused_manager("127.0.0.1:43199".parse().expect("peer address"));
    let handles = manager.capture_startup_handles().expect("startup handles");
    let mut receiver = PacketReceiver::new(
        manager
            .claim_receiver(ReceiverRole::Listener, 0)
            .expect("listener receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("packet receiver");
    let send = WorkerSendCapabilityV1::new(true, 0, &handles).expect("send capability");
    let arena = IcmpSequenceArenaOwnerV1::new();
    let anchor = arena.worker_capability();
    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut controls = tx_pool_control_lanes_v1(1, &wake).expect("control lanes");
    let control = controls
        .take_worker(0)
        .expect("control worker")
        .bind_flow_owner(Arc::clone(&flow));
    let control_consumer = controls.take_control_plane().expect("control consumer");
    let mut recovery = recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
    let recovery_worker = recovery.take_client_worker(0).expect("recovery worker");
    let recovery_consumer = recovery.take_control_plane().expect("recovery consumer");
    let mut replies = reply_payload_lanes_v1(1, &wake).expect("reply lanes");
    let reply_worker = replies.take_worker(0).expect("reply worker");
    let reply_consumer = replies.take_control_plane().expect("reply consumer");
    let mut deferred = deferred_upstream_control_lanes_v1(1, &wake).expect("deferred lanes");
    let deferred_worker = deferred.take_worker(0).expect("deferred worker");
    let deferred_consumer = deferred.take_control_plane().expect("deferred consumer");
    let mut pending = sync_payload_lanes_v1(1, Duration::from_secs(1)).expect("payload lanes");
    let mut pending_worker = pending.take_worker(0).expect("payload worker");
    let pending_consumer = pending.take_control_plane().expect("payload consumer");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let packet = receiver.retained_payload_for_shutdown_test(&mut recorder);
    pending_worker
        .admit_or_supersede(packet)
        .expect_admitted("retain exact worker packet");
    let published = WorkerPublishedSendStateV1::new(
        receiver,
        handles,
        send,
        None,
        arena.worker_capability(),
        arena.worker_capability(),
    );
    let custody = SyncWorkerCustodyV1::Idle(IdleSyncCustodyV1::bootstrap(
        pending_worker,
        control,
        recovery_worker,
        reply_worker,
    ));
    let context = retained_test_execution_context(now, &cfg, &flow, &mut recorder, &anchor, &stop);
    let fixture =
        CompleteClientIterationFixtureV1::new(context, published, custody, deferred_worker);
    fixture.abandon_complete_worker();
    std::mem::forget((
        control_consumer,
        recovery_consumer,
        reply_consumer,
        deferred_consumer,
        pending_consumer,
        wake_consumer,
        anchor,
        arena,
        stats,
    ));
}

fn actual_worker_shutdown(
    abandon: bool,
    case: RetainedShutdownCase,
) -> Vec<(u64, PacketDisposition)> {
    let (dispositions, failure) = actual_worker_shutdown_outcome(abandon, case);
    assert!(
        failure.is_none(),
        "ordinary shutdown retained a fatal failure"
    );
    dispositions
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-packet-finality-shutdownpacketfinalityowners-drop|drop"]
fn armed_shutdown_packet_finality_owners_drop_is_fixed_and_allocation_free() {
    assert!(actual_worker_shutdown(true, RetainedShutdownCase::Pending).is_empty());
}

#[test]
#[doc = "pkthere-allocation-supplement|pending-packet-shutdown-v1"]
fn complete_worker_shutdown_consumes_its_own_packet_stats_and_receiver_without_allocation() {
    assert_eq!(
        actual_worker_shutdown(false, RetainedShutdownCase::Pending),
        [(1, PacketDisposition::DropShutdown)]
    );
}

#[test]
#[doc = "pkthere-evidence|shutdown-publication-rejection-packet-finality|WORKER-PACKET-FINALITY-001|production-core|native"]
#[doc = "pkthere-allocation-supplement|rejected-packet-publication-v1"]
fn rejected_shutdown_publication_still_terminalizes_packet_and_stats() {
    let failure = corrupted_publication_retention_process_failure();
    assert_eq!(
        failure.message.as_str(),
        "sync shutdown lost worker receive ownership"
    );
}

pub(crate) fn corrupted_publication_retention_process_failure()
-> crate::runtime_support::RuntimeFailure {
    reset_receive_buffer_owner_abandonments_v1();
    reset_receive_buffer_owner_terminal_retirements_v1();
    let (dispositions, failure) =
        actual_worker_shutdown_outcome(false, RetainedShutdownCase::PublicationRejected);
    assert!(
        dispositions.is_empty(),
        "fatal retirement must not report a normal shutdown disposition"
    );
    assert_eq!(
        receive_buffer_owner_terminal_retirements_v1(),
        1,
        "rejected acquisition must terminally destroy its retained packet buffer"
    );
    assert_eq!(
        receive_buffer_owner_abandonments_v1(),
        0,
        "rejected acquisition must not abandon its retained packet owner"
    );
    let failure = failure.expect("rejected publication must return its actual causal failure");
    assert_eq!(
        failure.message.as_str(),
        "sync shutdown lost worker receive ownership",
        "the process-finality probe must retain the exact publication-acquisition failure"
    );
    failure
}

#[test]
#[doc = "pkthere-allocation-supplement|retired-packet-dispositions-v1"]
fn complete_worker_shutdown_preserves_exact_retired_packet_dispositions() {
    for (case, expected) in [
        (
            RetainedShutdownCase::Reset,
            vec![(1, PacketDisposition::HandshakeResetDrop)],
        ),
        (
            RetainedShutdownCase::Timeout,
            vec![(1, PacketDisposition::HandshakeTimeoutDrop)],
        ),
        (
            RetainedShutdownCase::Replaced,
            vec![
                (2, PacketDisposition::DropShutdown),
                (1, PacketDisposition::DropSyncReplaced),
            ],
        ),
    ] {
        assert_eq!(actual_worker_shutdown(false, case), expected);
    }
}

#[test]
#[doc = "pkthere-allocation-supplement|expired-activation-receive-finality-v1"]
fn expired_activation_terminal_preserves_original_receive_trace_and_reclaims_without_allocation() {
    assert_eq!(
        actual_worker_shutdown(false, RetainedShutdownCase::ExpiredActivation),
        [(1, PacketDisposition::HandshakeTimeoutDrop)]
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|activated-transition-shutdown-v1"]
fn complete_worker_shutdown_terminalizes_activated_and_pending_transition_packets_once() {
    for case in [
        RetainedShutdownCase::Activated,
        RetainedShutdownCase::ClientTransition,
    ] {
        assert_eq!(
            actual_worker_shutdown(false, case),
            [(1, PacketDisposition::DropShutdown)]
        );
    }
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-readiness-shutdown-v1"]
fn actual_worker_deferred_readiness_keeps_absolute_target_across_a_scheduling_gap() {
    assert_eq!(
        actual_worker_shutdown(false, RetainedShutdownCase::DeferredWaitGap),
        [(1, PacketDisposition::DropShutdown)]
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-activated-client-dispatch|drop"]
fn abandoned_activated_dispatch_retains_the_original_worker_buffer_and_stats() {
    assert!(actual_worker_shutdown(true, RetainedShutdownCase::AbandonedDispatch).is_empty());
}
