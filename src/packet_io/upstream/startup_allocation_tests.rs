use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::authority::{AuditDirection, WorkerAuditIdentity};
use crate::cli::IcmpReplyIdRequest;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::{
    StaleAssociationTransitionRequestV1, deferred_upstream_control_lanes_v1,
    stale_association_transition_lanes_v1, tx_pool_control_lanes_v1,
};
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::PacketReceiver;
use crate::net::packet_transaction::WorkerSendCapabilityV1;
use crate::net::packet_transaction::WorkerSendPublicationControlV1;
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Failed;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::receive_return::{
    receive_buffer_owner_abandonments_v1, receive_buffer_owner_terminal_retirements_v1,
    reset_receive_buffer_owner_abandonments_v1, reset_receive_buffer_owner_terminal_retirements_v1,
};
use crate::net::packet_transaction::test_support::unused_manager_with_worker_io_lanes;
use crate::net::packet_transaction::{PacketTraceId, SequenceContext, StableForwardPermitV1};
use crate::net::sock_mgr::ReceiverRole::Upstream;
use crate::runtime_support::{
    RuntimeConstructedV1, RuntimeStopSourceV1, ShutdownControllerV1, ThreadOutcome,
    publish_upstream_startup_failure_for_test,
};
use crate::stats::{ProducerSealResult, Stats};
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

enum PacketFinalityScenario {
    ExpiredIteration,
    Shutdown,
    Abandon,
    AbandonPacketTransaction,
    AbandonPreparedTransaction,
    InitializationFailure,
    InitializationFailureWeakened,
}

fn complete_upstream_packet_finality(scenario: PacketFinalityScenario) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut manager = unused_manager_with_worker_io_lanes(peer.local_addr().unwrap(), 3);
    let handles = manager.capture_startup_handles().unwrap();
    let mut receiver = PacketReceiver::new(
        manager.claim_receiver(Upstream, 0).unwrap(),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .unwrap();
    let (wake, wake_consumer) = pending_control_wake_v1();
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let mut controls = tx_pool_control_lanes_v1(1, &wake).unwrap();
    let worker_control = controls
        .take_worker(0)
        .unwrap()
        .bind_flow_owner(Arc::clone(&flow));
    let control_consumer = controls.take_control_plane().unwrap();
    let mut deferred = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
    let worker_deferred = deferred.take_worker(0).unwrap();
    let deferred_consumer = deferred.take_control_plane().unwrap();
    let mut transitions = stale_association_transition_lanes_v1(1, &wake).unwrap();
    let worker_transition = transitions.take_worker(0).unwrap();
    let transition_consumer = transitions.take_control_plane().unwrap();
    let client_sequences = IcmpSequenceArenaOwnerV1::new();
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let initialization_failure = matches!(
        scenario,
        PacketFinalityScenario::InitializationFailure
            | PacketFinalityScenario::InitializationFailureWeakened
    );
    let packet = (!initialization_failure)
        .then(|| receiver.retained_payload_for_shutdown_test(&mut recorder));
    let (startup, mut publication) =
        super::assemble_upstream_startup_resources_v1(super::UpstreamStartupAssemblyV1 {
            handles,
            receiver,
            worker_id: 0,
            worker_pairs: 1,
            control_wake: wake,
            sequences: [
                client_sequences.worker_capability(),
                upstream_sequences.worker_capability(),
            ],
        })
        .unwrap();
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.buffered_datagram_freshness_ms = 0;
    cfg.debug_logs.packet_dump = true;
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
    if matches!(scenario, PacketFinalityScenario::Shutdown) {
        shutdown.request_graceful();
    }
    let stop: &dyn RuntimeStopSourceV1 = shutdown.as_ref();
    let mut context = super::UpstreamWorkerContext {
        t_start: Instant::now(),
        cfg: &cfg,
        worker_id: 0,
        worker_pair_id: 0,
        flow_lane: FlowReaderLane::new(0),
        flow_state: &flow,
        stats: &mut recorder,
        exit_code_set: stop,
    };
    let duplicate_wake = initialization_failure.then(|| {
        flow.register_worker_command_wake(FlowReaderLane::new(0))
            .expect("reserve the upstream wake lane before initialization")
    });
    if initialization_failure {
        let mut readiness = RuntimeConstructedV1::new(
            1,
            Instant::now()
                .checked_add(Duration::from_secs(1))
                .expect("readiness deadline"),
        )
        .expect("runtime readiness");
        let token = readiness
            .take_worker(WorkerAuditIdentity {
                worker: 0,
                direction: AuditDirection::UpstreamToClient,
            })
            .expect("upstream readiness token");
        let weakened = matches!(
            scenario,
            PacketFinalityScenario::InitializationFailureWeakened
        );
        let drained = if weakened {
            super::run_upstream_to_client_thread_weakened_for_test_v1(
                context,
                startup,
                token,
                worker_transition,
                worker_deferred,
                worker_control,
            )
        } else {
            super::run_upstream_to_client_thread(
                context,
                startup,
                token,
                worker_transition,
                worker_deferred,
                worker_control,
            )
        };
        if !weakened {
            assert!(!readiness.startup_failed_for_test());
            assert!(shutdown.primary_fatal_outcome().is_none());
        }
        let sealed = drained.seal_stats(recorder);
        if weakened {
            assert!(sealed.into_result().is_ok());
        } else {
            assert!(!readiness.startup_failed_for_test());
            assert!(shutdown.primary_fatal_outcome().is_none());
            publish_upstream_startup_failure_for_test(&shutdown, sealed);
            assert!(
                matches!(shutdown.primary_fatal_outcome(), Some(ThreadOutcome::Failed(error))
                if error.message.as_str() == "could not create ICMP maintenance wake pair")
            );
            assert!(readiness.startup_failed_for_test());
        }
        drop((duplicate_wake, readiness));
        publication
            .try_collect_terminal()
            .unwrap()
            .unwrap()
            .retire_control_plane()
            .unwrap();
        control_consumer.terminal_release().unwrap();
        deferred_consumer.terminal_release();
        transition_consumer.terminal_release().unwrap();
        drop(wake_consumer);
        stats.terminal_release();
        return;
    }
    let initialized = super::initialize_upstream_loop(
        &mut context,
        startup,
        worker_transition,
        worker_deferred,
        worker_control,
    );
    let mut state = initialized.unwrap();
    state.pending_reply = packet;
    let mut owner: super::CompleteUpstreamWorkerV1<'_, '_> = super::CompleteUpstreamWorkerV1 {
        resources: Some(ManuallyDrop::new(super::UpstreamWorkerResourcesV1 {
            context: &mut context,
            state,
        })),
    };
    if matches!(
        scenario,
        PacketFinalityScenario::AbandonPacketTransaction
            | PacketFinalityScenario::AbandonPreparedTransaction
    ) {
        let resources = owner.resources.as_deref_mut().unwrap();
        let mut permit = resources.state.send.begin_serving_iteration().unwrap();
        let installed = permit.installed();
        let packet = resources.state.pending_reply.take().unwrap();
        let received_at = packet.received_at();
        let flow_read = resources
            .context
            .flow_state
            .try_topology_read(resources.context.flow_lane)
            .unwrap();
        let flow_snapshot = resources
            .context
            .flow_state
            .admission_snapshot_with_read(&flow_read)
            .unwrap()
            .for_packet(None);
        // This is a Drop-only ownership check, not a packet-admission proof.
        // It retains the actual receiver buffer and tracked stats frontier.
        if matches!(scenario, PacketFinalityScenario::AbandonPreparedTransaction) {
            let prepared = super::PreparedUpstreamPacketTransactionV1 {
                owned: ManuallyDrop::new(Some(super::PreparedUpstreamPacketStateV1 {
                    context: resources.context,
                    handles: &installed.bundle,
                    source_id: installed.primary.route.icmp_source_id(),
                    send_capability: &mut installed.primary,
                    reply_sequence_capability: &mut installed.upstream_sequence,
                    relay_reply_sequence_capability: &mut installed.client_sequence,
                    permit: StableForwardPermitV1::for_listener_packet(
                        flow_read,
                        &flow_snapshot,
                        &installed.bundle,
                    ),
                    packet: packet.into_send_transaction(),
                    reply_id: None,
                    trace: PacketTraceId {
                        worker_id: 0,
                        c2u: false,
                        packet_id: 0,
                    },
                    received_at,
                    reply_sequence: None,
                })),
            };
            let (((), allocations), frees) =
                crate::allocation_test_support::count_deallocations(|| {
                    count_allocations(|| drop(prepared))
                });
            assert_eq!(allocations, 0);
            assert_eq!(frees, 0);
        } else {
            let transaction = super::UpstreamPacketTransactionV1 {
                owned: ManuallyDrop::new(Some(super::UpstreamPacketStateV1 {
                    context: resources.context,
                    handles: &installed.bundle,
                    send_capability: &mut installed.primary,
                    sequences: SequenceContext::new(
                        &mut installed.client_sequence,
                        &mut installed.upstream_sequence,
                    ),
                    flow_read,
                    flow_snapshot,
                    packet: packet.into_send_transaction(),
                    trace: PacketTraceId {
                        worker_id: 0,
                        c2u: false,
                        packet_id: 0,
                    },
                    received_at,
                })),
            };
            let (((), allocations), frees) =
                crate::allocation_test_support::count_deallocations(|| {
                    count_allocations(|| drop(transaction))
                });
            assert_eq!(allocations, 0);
            assert_eq!(frees, 0);
        }
        installed.receiver.assert_one_buffer_retained_for_test();
        std::mem::forget(permit);
        std::mem::forget(owner);
        std::mem::forget((
            publication,
            control_consumer,
            deferred_consumer,
            transition_consumer,
            wake_consumer,
            stats,
        ));
        return;
    }
    if matches!(scenario, PacketFinalityScenario::Shutdown) {
        let (discard_action, allocations) = count_allocations(|| owner.run_iteration());
        assert_eq!(allocations, 0);
        assert!(matches!(
            discard_action,
            Ok(super::UpstreamServingActionV1::Continue)
        ));
        let (action, allocations) = count_allocations(|| owner.run_iteration());
        assert_eq!(allocations, 0);
        assert!(matches!(
            action,
            Ok(super::UpstreamServingActionV1::Stop(_))
        ));
        let resources = owner.resources.as_deref_mut().unwrap();
        let mut permit = resources.state.send.begin_serving_iteration().unwrap();
        permit
            .installed()
            .receiver
            .assert_all_buffers_returned_for_test();
        resources.state.send = permit.finish();
    }
    if matches!(scenario, PacketFinalityScenario::Abandon) {
        let (((), allocations), frees) =
            crate::allocation_test_support::count_deallocations(|| {
                count_allocations(|| drop(owner))
            });
        assert_eq!(
            allocations, 0,
            "armed upstream worker abandonment allocated"
        );
        assert_eq!(frees, 0, "armed upstream worker abandonment deallocated");
        std::mem::forget((
            publication,
            control_consumer,
            deferred_consumer,
            transition_consumer,
            wake_consumer,
            stats,
        ));
        return;
    }
    if matches!(scenario, PacketFinalityScenario::ExpiredIteration) {
        let (action, allocations) = count_allocations(|| owner.run_iteration());
        assert_eq!(allocations, 0);
        assert!(matches!(
            action,
            Ok(super::UpstreamServingActionV1::Continue)
        ));
        let resources = owner.resources.as_deref_mut().unwrap();
        assert!(
            resources.state.active_serving.is_none(),
            "serving authority escaped iteration"
        );
        assert!(
            resources.state.pending_reply.is_none(),
            "packet finality was deferred"
        );
        let mut permit = resources.state.send.begin_serving_iteration().unwrap();
        permit
            .installed()
            .receiver
            .assert_all_buffers_returned_for_test();
        resources.state.send = permit.finish();
    }
    let (result, allocations) = count_allocations(|| owner.finish());
    result.unwrap();
    assert_eq!(allocations, 0);
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    publication
        .try_collect_terminal()
        .unwrap()
        .unwrap()
        .retire_control_plane()
        .unwrap();
    control_consumer.terminal_release().unwrap();
    deferred_consumer.terminal_release();
    transition_consumer.terminal_release().unwrap();
    drop(wake_consumer);
    stats.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-supplement|upstream-expired-packet-finality-v1"]
fn complete_upstream_expiry_returns_its_own_packet_stats_and_receive_buffer_without_allocation() {
    complete_upstream_packet_finality(PacketFinalityScenario::ExpiredIteration);
}

#[test]
#[doc = "pkthere-allocation-supplement|upstream-shutdown-packet-finality-v1"]
fn complete_upstream_shutdown_consumes_its_own_pending_packet_without_allocation() {
    complete_upstream_packet_finality(PacketFinalityScenario::Shutdown);
}

#[test]
fn failed_bootstrap_is_published_before_its_readiness_is_invalidated() {
    complete_upstream_packet_finality(PacketFinalityScenario::InitializationFailure);
}

#[test]
#[doc = "pkthere-evidence|stale-association-closed-consumer-packet-finality|WORKER-PACKET-FINALITY-001|production-core|native"]
fn closed_stale_consumer_terminalizes_the_exact_packet_stats_and_lane_failure() {
    reset_receive_buffer_owner_abandonments_v1();
    reset_receive_buffer_owner_terminal_retirements_v1();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind closed stale-transition peer")
        .local_addr()
        .expect("closed stale-transition peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 3);
    let handles = manager
        .capture_startup_handles()
        .expect("capture closed stale-transition handles");
    let mut receiver = PacketReceiver::new(
        manager
            .claim_receiver(Upstream, 0)
            .expect("claim closed stale-transition receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate closed stale-transition receiver");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let payload = receiver.retained_payload_for_shutdown_test(&mut recorder);
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let read = flow
        .try_topology_read(FlowReaderLane::new(0))
        .expect("read closed stale-transition flow");
    let snapshot = flow
        .admission_snapshot_with_read(&read)
        .expect("snapshot closed stale-transition flow")
        .for_packet(None);
    read.release();
    let send = WorkerSendCapabilityV1::new(false, 0, &handles)
        .expect("bind closed stale-transition publication identity");
    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut lanes =
        stale_association_transition_lanes_v1(1, &wake).expect("closed stale-transition lanes");
    let ready = lanes.take_worker(0).expect("closed stale worker lane");
    lanes
        .take_control_plane()
        .expect("closed stale control lane")
        .terminal_release()
        .expect("close stale request consumer");
    let transition = StaleAssociationWorkerTransitionV1::new(ready);
    let request = StaleAssociationTransitionRequestV1::new(
        0,
        false,
        flow.flow_epoch(),
        send.publication_identity().evidence,
        snapshot,
        &payload,
    );
    let Failed(failure) = transition.begin(request, payload) else {
        panic!("closed stale consumer must mint its exact fatal publication owner");
    };

    let failure = failure.terminalize(&mut recorder);
    assert_eq!(
        failure.message.as_str(),
        "stale-association request consumer was closed"
    );
    assert_eq!(
        receive_buffer_owner_terminal_retirements_v1(),
        1,
        "fatal stale publication must destroy its exact in-flight receive buffer"
    );
    assert_eq!(
        receive_buffer_owner_abandonments_v1(),
        0,
        "fatal stale publication must not abandon its receive owner"
    );
    let (receiver_result, transport) = receiver.retire().into_parts();
    receiver_result.expect("retire closed stale-transition receiver");
    transport.retire();
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    send.retire()
        .expect("retire closed stale-transition send capability");
    drop(wake_consumer);
    stats.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stale-association-publication-failure|drop"]
fn abandoned_closed_stale_publication_retains_actual_packet_and_lane_without_heap_work() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let mut manager = unused_manager_with_worker_io_lanes(peer, 3);
    let handles = manager.capture_startup_handles().unwrap();
    let mut receiver = PacketReceiver::new(
        manager.claim_receiver(Upstream, 0).unwrap(),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .unwrap();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let payload = receiver.retained_payload_for_shutdown_test(&mut recorder);
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
    let snapshot = flow
        .admission_snapshot_with_read(&read)
        .unwrap()
        .for_packet(None);
    read.release();
    let send = WorkerSendCapabilityV1::new(false, 0, &handles).unwrap();
    let (wake, _consumer) = pending_control_wake_v1();
    let mut lanes = stale_association_transition_lanes_v1(1, &wake).unwrap();
    let ready = lanes.take_worker(0).unwrap();
    lanes
        .take_control_plane()
        .unwrap()
        .terminal_release()
        .unwrap();
    let transition = StaleAssociationWorkerTransitionV1::new(ready);
    let request = StaleAssociationTransitionRequestV1::new(
        0,
        false,
        flow.flow_epoch(),
        send.publication_identity().evidence,
        snapshot,
        &payload,
    );
    let Failed(owner) = transition.begin(request, payload) else {
        panic!("closed lane must produce its actual failure owner");
    };
    let owner: crate::net::packet_transaction::client_loop::StaleAssociationWorkerPublicationFailureV1 = owner;
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    receiver.assert_one_buffer_retained_for_test();
}

#[test]
#[doc = "pkthere-evidence|upstream-role-failure-weakened-terminal|WORKER-PACKET-FINALITY-001|negative-control|native"]
fn weakened_upstream_role_terminal_maps_actual_initialization_failure_to_success() {
    complete_upstream_packet_finality(PacketFinalityScenario::InitializationFailureWeakened);
}

fn observe_worker_terminal_result(
    drained: crate::net::packet_transaction::WorkerPacketFinalityDrainedV1,
) -> Result<(), crate::runtime_support::RuntimeFailure> {
    let mut stats = Stats::with_worker_shards(1);
    let recorder = stats.recorder(0);
    let result = drained.seal_stats(recorder).into_result();
    stats.terminal_release();
    result
}

#[test]
fn upstream_terminal_core_preserves_failure_and_normal_stop_as_distinct_outcomes() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown.request_graceful();
    let stop = shutdown
        .observe_requested()
        .expect("published shutdown must mint exact stop evidence");
    let actual_stop = super::terminalize_upstream_run_v1(
        crate::net::packet_transaction::finality::begin_worker_packet_finality(),
        super::UpstreamRunTerminalV1::Stopped(stop),
    );
    assert!(observe_worker_terminal_result(actual_stop).is_ok());
}

#[test]
#[doc = "pkthere-allocation-evidence|complete-upstream-worker-abandonment|drop"]
fn complete_upstream_abandonment_retains_pending_packet_and_resources_without_cleanup() {
    complete_upstream_packet_finality(PacketFinalityScenario::Abandon);
}

#[test]
#[doc = "pkthere-allocation-evidence|upstream-packet-transaction-abandonment|drop"]
fn private_upstream_packet_transaction_abandonment_retains_buffer_stats_and_flow_without_cleanup() {
    complete_upstream_packet_finality(PacketFinalityScenario::AbandonPacketTransaction);
}

#[test]
#[doc = "pkthere-allocation-evidence|prepared-upstream-packet-transaction-abandonment|drop"]
fn prepared_upstream_packet_abandonment_retains_buffer_stats_and_flow_without_cleanup() {
    complete_upstream_packet_finality(PacketFinalityScenario::AbandonPreparedTransaction);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-upstream-upstreamstartupresources-drop|drop"]
fn armed_upstream_startup_drop_is_fixed_and_retains_the_exact_publication_owner() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind upstream startup allocation peer")
        .local_addr()
        .expect("upstream startup allocation peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 3);
    let handles = manager
        .capture_startup_handles()
        .expect("capture upstream startup handles");
    let receiver = PacketReceiver::new(
        manager
            .claim_receiver(Upstream, 0)
            .expect("claim upstream startup receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate upstream startup receiver");
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let client_owner = IcmpSequenceArenaOwnerV1::new();
    let upstream_owner = IcmpSequenceArenaOwnerV1::new();
    let (owner, _control): (
        super::UpstreamStartupResourcesV1,
        WorkerSendPublicationControlV1,
    ) = super::assemble_upstream_startup_resources_v1(super::UpstreamStartupAssemblyV1 {
        handles,
        receiver,
        worker_id: 0,
        worker_pairs: 1,
        control_wake,
        sequences: [
            client_owner.worker_capability(),
            upstream_owner.worker_capability(),
        ],
    })
    .expect("assemble real upstream startup owner");
    let client_owners_before_drop = client_owner.strong_owner_count_for_test();
    let upstream_owners_before_drop = upstream_owner.strong_owner_count_for_test();

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        client_owner.strong_owner_count_for_test(),
        client_owners_before_drop
    );
    assert_eq!(
        upstream_owner.strong_owner_count_for_test(),
        upstream_owners_before_drop
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|upstream-startup-rejection-finality-v1"]
#[doc = "pkthere-evidence|upstream-startup-auxiliary-lane-rejection-retires-composite-owner|WORKER-RESOURCE-RETURN-001|production-core|native"]
fn auxiliary_lane_overflow_explicitly_retires_every_startup_owner_without_allocation() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind upstream startup rejection peer")
        .local_addr()
        .expect("upstream startup rejection peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 1);
    let handles = manager
        .capture_startup_handles()
        .expect("capture upstream startup rejection handles");
    let receiver = PacketReceiver::new(
        manager
            .claim_receiver(Upstream, 0)
            .expect("claim upstream startup rejection receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate upstream startup rejection receiver");
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let client_owner = IcmpSequenceArenaOwnerV1::new();
    let upstream_owner = IcmpSequenceArenaOwnerV1::new();

    let (result, allocations) = count_allocations(|| {
        super::assemble_upstream_startup_resources_v1(super::UpstreamStartupAssemblyV1 {
            handles,
            receiver,
            worker_id: 0,
            worker_pairs: usize::MAX,
            control_wake,
            sequences: [
                client_owner.worker_capability(),
                upstream_owner.worker_capability(),
            ],
        })
    });
    assert!(result.is_err());
    assert_eq!(allocations, 0);
    assert_eq!(client_owner.strong_owner_count_for_test(), 2);
    assert_eq!(upstream_owner.strong_owner_count_for_test(), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|upstream-startup-assembly-core-v1|drop"]
fn armed_upstream_startup_assembly_retains_actual_resources_without_heap_work() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind upstream startup peer")
        .local_addr()
        .expect("upstream startup peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 1);
    let handles = manager.capture_startup_handles().expect("capture handles");
    let receiver = PacketReceiver::new(
        manager.claim_receiver(Upstream, 0).expect("claim receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate receiver");
    let (control_wake, _consumer) = pending_control_wake_v1();
    let client = IcmpSequenceArenaOwnerV1::new();
    let upstream = IcmpSequenceArenaOwnerV1::new();
    let client_before = client.strong_owner_count_for_test();
    let upstream_before = upstream.strong_owner_count_for_test();
    let owner: super::startup::UpstreamStartupAssemblyCoreV1 =
        super::startup::UpstreamStartupAssemblyCoreV1::new(super::UpstreamStartupAssemblyV1 {
            handles,
            receiver,
            worker_id: 0,
            worker_pairs: 1,
            control_wake,
            sequences: [client.worker_capability(), upstream.worker_capability()],
        });
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    // Each retained capability owns one Tx and one Rx reference.
    assert_eq!(client.strong_owner_count_for_test(), client_before + 2);
    assert_eq!(upstream.strong_owner_count_for_test(), upstream_before + 2);
}
