use super::ManagerControlOwnerV1;
#[cfg(not(loom))]
use crate::allocation_test_support::count_allocation_bytes;
use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ControlDeadlineWorkspaceDimensionV1;
#[cfg(not(loom))]
use crate::app_runtime::ControlLaneWorkspaceDimensionsV1;
use crate::app_runtime::ControlManagerWorkspaceDimensionV1;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol::UDP;
use crate::control_plane::ClientFlowTransitionCompletionV1;
use crate::control_plane::ClientFlowTransitionRequestV1;
use crate::control_plane::ControlPlaneShutdownServiceV1;
use crate::control_plane::ControlPlaneThreadV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::WorkerClientFlowTransitionBeginV1;
use crate::control_plane::WorkerClientFlowTransitionProgressV1;
#[cfg(not(loom))]
use crate::control_plane::rx_controls::{
    rx_control_lanes_from_workspace_v1, workspace_bytes_v1 as rx_lane_bytes,
};
use crate::control_plane::schedule::ControlPlaneScheduleV1;
use crate::control_plane::sequence_owners::packet_control_lanes_workspace_bytes_v1;
#[cfg(not(loom))]
use crate::control_plane::session_controls::{
    deferred_upstream_control_lanes_from_workspace_v1, tx_pool_control_lanes_from_workspace_v1,
    workspace_bytes_v1 as session_lane_bytes,
};
use crate::control_plane::transitions::OwnedClientFlowTransitionV1;
#[cfg(not(loom))]
use crate::control_plane::transitions::{
    client_flow_transition_lanes_from_workspace_v1, client_flow_workspace_bytes_v1,
    stale_association_transition_lanes_from_workspace_v1, stale_association_workspace_bytes_v1,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::activate_upstream_session;
#[cfg(not(loom))]
use crate::net::packet_transaction::icmp_pipeline_fixture::publication_participant;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::net::payload::PayloadEvent::UserPayload;
use crate::net::sock_mgr::SocketManager;
use crate::runtime_support::RuntimeConstructedV1;
use crate::runtime_support::ShutdownControllerV1;
use crate::test_timing::TEST_THREAD_COMPLETION_WAIT;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::admission_test_support::pending_icmp_lock_candidate;
use crate::worker_support::admission_test_support::test_config;
use crate::worker_support::test_support::unused_manager;
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|control-lane-constructor-bytes|RUNTIME-WORKSPACE-PLAN-001|production-core|native|control_plane::tests::control_lane_budget_equals_constructor_bytes_in_each_ownership_domain"]
fn control_lane_budget_equals_constructor_bytes_in_each_ownership_domain() {
    for (pairs, shared_flow) in [(1, false), (3, false), (3, true)] {
        let forwarders = pairs * 2;
        let shared = Arc::new(FlowRuntimeStateV1::new());
        let flows: Vec<_> = (0..pairs)
            .map(|_| {
                if shared_flow {
                    Arc::clone(&shared)
                } else {
                    Arc::new(FlowRuntimeStateV1::new())
                }
            })
            .collect();
        let (wake, _wake_consumer) = super::pending_control_wake_v1();
        let dimensions = ControlLaneWorkspaceDimensionsV1::for_test(
            pairs,
            if shared_flow {
                crate::cli::WorkerFlowMode::SharedFlow
            } else {
                crate::cli::WorkerFlowMode::SingleFlow
            },
        );
        let (client, client_bytes) = count_allocation_bytes(|| {
            client_flow_transition_lanes_from_workspace_v1(dimensions.client_flow, &flows, &wake)
        });
        let mut client = client.expect("construct pair-owned client lanes");
        assert_eq!(client_bytes, pairs * client_flow_workspace_bytes_v1());
        let (rx, rx_bytes) =
            count_allocation_bytes(|| rx_control_lanes_from_workspace_v1(dimensions.rx, &wake));
        let mut rx = rx.expect("construct pair-owned receive lanes");
        assert_eq!(rx_bytes, pairs * rx_lane_bytes());
        let (stale, stale_bytes) = count_allocation_bytes(|| {
            stale_association_transition_lanes_from_workspace_v1(
                dimensions.stale_association,
                &wake,
            )
        });
        let mut stale = stale.expect("construct direction-owned stale-association lanes");
        assert_eq!(
            stale_bytes,
            forwarders * stale_association_workspace_bytes_v1()
        );
        let ((deferred, pool), session_bytes) = count_allocation_bytes(|| {
            (
                deferred_upstream_control_lanes_from_workspace_v1(
                    dimensions.deferred_upstream,
                    &wake,
                ),
                tx_pool_control_lanes_from_workspace_v1(dimensions.tx_pool, &wake),
            )
        });
        let mut deferred = deferred.expect("construct direction-owned deferred lanes");
        let mut pool = pool.expect("construct direction-owned pool lanes");
        assert_eq!(session_bytes, forwarders * session_lane_bytes());
        assert_eq!(
            client_bytes + rx_bytes + stale_bytes + session_bytes,
            packet_control_lanes_workspace_bytes_v1(pairs, forwarders),
            "shared flow identity must not shrink logical lane multiplicity",
        );

        for pair in 0..pairs {
            client
                .take_worker(pair)
                .expect("client endpoint")
                .terminal_release();
            assert!(
                rx.take_worker(pair)
                    .expect("receive endpoint")
                    .terminal_release()
                    .is_none()
            );
        }
        for direction in 0..forwarders {
            stale
                .take_worker(direction)
                .expect("stale endpoint")
                .terminal_release();
            deferred
                .take_worker(direction)
                .expect("deferred endpoint")
                .terminal_release();
            pool.take_worker(direction)
                .expect("pool endpoint")
                .terminal_release()
                .expect("release pool endpoint");
        }
        client
            .take_control_plane()
            .expect("client control")
            .terminal_release()
            .expect("release client control");
        rx.take_control_plane()
            .expect("receive control")
            .terminal_release()
            .expect("release receive control");
        stale
            .take_control_plane()
            .expect("stale control")
            .terminal_release()
            .expect("release stale control");
        deferred
            .take_control_plane()
            .expect("deferred control")
            .terminal_release();
        pool.take_control_plane()
            .expect("pool control")
            .terminal_release()
            .expect("release pool control");
        wake.terminal_release();
    }
}

#[test]
fn control_lane_budget_overflow_cannot_wrap_into_an_accepted_budget() {
    assert_eq!(
        packet_control_lanes_workspace_bytes_v1(usize::MAX, 1),
        usize::MAX
    );
    assert_eq!(
        packet_control_lanes_workspace_bytes_v1(1, usize::MAX),
        usize::MAX
    );
}

#[test]
fn worker_publication_deadline_prevents_an_indefinite_control_plane_sleep() {
    let now = std::time::Instant::now();
    let publication = now + std::time::Duration::from_millis(10);
    let unrelated = now + std::time::Duration::from_secs(30);
    let deadline = super::ControlPlaneWaitDeadlinesV1 {
        schedule: Some(unrelated),
        indexed: Some(unrelated),
        preparation_retry: None,
        worker_publication: Some(publication),
    }
    .earliest();
    assert_eq!(deadline, Some(publication));
}

#[test]
#[doc = "pkthere-evidence|control-plane-failure-terminal-releases-preparation|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|control_plane::tests::terminal_preparation_release_unblocks_waiting_topology_thread"]
fn terminal_preparation_release_unblocks_waiting_topology_thread() {
    let cfg = Arc::new(test_config(Default));
    let shutdown = ShutdownControllerV1::new(2).expect("topology preparation shutdown controller");
    let (control_wake, _control_wake_consumer) = super::pending_control_wake_v1();
    let (preparation, topology) = super::topology_preparation_v1(cfg, shutdown, control_wake)
        .expect("topology preparation owners");
    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    let thread = std::thread::spawn(move || {
        let result = topology.execute();
        finished_tx
            .send(result)
            .expect("publish topology terminal result");
    });

    preparation.terminal_release();
    let result = finished_rx
        .recv_timeout(TEST_THREAD_COMPLETION_WAIT)
        .expect("terminal release must unblock topology preparation wait");
    assert!(result.is_err(), "closed wake is explicit terminal evidence");
    thread.join().expect("join topology preparation thread");
}

#[test]
fn topology_prestart_cancellation_closes_the_exact_request_lane() {
    let cfg = Arc::new(test_config(Default));
    let shutdown = ShutdownControllerV1::new(1).expect("topology preparation shutdown controller");
    let (control_wake, _control_wake_consumer) = super::pending_control_wake_v1();
    let (mut preparation, topology) = super::topology_preparation_v1(cfg, shutdown, control_wake)
        .expect("topology preparation owners");

    topology
        .cancel_before_start()
        .expect("pre-start cancellation");

    assert!(
        preparation.try_request().is_err(),
        "a cancelled topology thread accepted a new request"
    );
    preparation.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-supplement|control-plane-shutdown-service-v1"]
fn shutdown_service_owner_is_preinitialized_and_begins_without_allocation() {
    let mut shutdown = ControlPlaneShutdownServiceV1::new();
    assert!(!shutdown.workers_woken());
    let ((), allocations) = count_allocations(|| {
        shutdown.begin_after_publication();
        shutdown.mark_workers_woken();
    });
    assert_eq!(allocations, 0);
    assert!(shutdown.workers_woken());
    assert!(shutdown.deadline_instant() >= std::time::Instant::now());

    let first_deadline = shutdown.deadline_instant();
    shutdown.begin_after_publication();
    assert_eq!(shutdown.deadline_instant(), first_deadline);
}

fn manager() -> SocketManager {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind control-plane peer")
        .local_addr()
        .expect("control-plane peer address");
    unused_manager(peer)
}

fn populated_control_plane_bootstrap() -> (
    Arc<ShutdownControllerV1>,
    Arc<FlowRuntimeStateV1>,
    super::ControlPlaneBootstrapV1,
) {
    let cfg = Arc::new(test_config(Default));
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
    let mut readiness = RuntimeConstructedV1::new(
        0,
        std::time::Instant::now() + std::time::Duration::from_secs(1),
    )
    .expect("control-plane readiness");
    let readiness = readiness
        .take_control_plane()
        .expect("control-plane readiness owner");
    let (wake_producer, wake) = super::pending_control_wake_v1();
    let (_deadline_registry, deadline_updates) =
        super::maintenance_deadline_invalidations_v1(1, &wake_producer)
            .expect("deadline invalidation lane");
    let mut client =
        super::client_flow_transition_lanes_v1(&[], &wake_producer).expect("client-flow lanes");
    let mut stale = super::stale_association_transition_lanes_v1(0, &wake_producer)
        .expect("stale-association lanes");
    let mut deferred = super::deferred_upstream_control_lanes_v1(0, &wake_producer)
        .expect("deferred-control lanes");
    let mut tx_pool = super::tx_pool_control_lanes_v1(0, &wake_producer).expect("Tx-pool lanes");
    let mut rollovers = super::tx_rollover_lanes_v1(0, &wake_producer).expect("rollover lanes");
    let mut sync = super::sync_payload_lanes_v1(0, std::time::Duration::from_secs(1))
        .expect("sync-payload lanes");
    let mut recovery = super::recovery_payload_lanes_v1(0, &wake_producer).expect("recovery lanes");
    let mut reply = super::reply_payload_lanes_v1(0, &wake_producer).expect("reply lanes");
    let mut rx = super::rx_control_lanes_v1(0, &wake_producer).expect("Rx-control lanes");
    let sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("control-plane sequence owners");
    let bootstrap = super::ControlPlaneBootstrapV1 {
        deadline_dimension: ControlDeadlineWorkspaceDimensionV1::for_test(1),
        manager_dimension: ControlManagerWorkspaceDimensionV1::for_test(1),
        cfg,
        managers: vec![manager()],
        socket_observations: None,
        flows: vec![Arc::clone(&flow)],
        sequences,
        flow_claims: None,
        shutdown: Arc::clone(&shutdown),
        readiness,
        preparation: None,
        client_flow_transitions: client.take_control_plane().expect("client control owner"),
        stale_association_transitions: stale.take_control_plane().expect("stale control owner"),
        deferred_upstream_controls: deferred
            .take_control_plane()
            .expect("deferred control owner"),
        tx_pool_controls: tx_pool.take_control_plane().expect("Tx-pool control owner"),
        tx_rollovers: rollovers
            .take_control_plane()
            .expect("rollover control owner"),
        sync_payloads: sync.take_control_plane().expect("sync control owner"),
        recovery_payloads: recovery
            .take_control_plane()
            .expect("recovery control owner"),
        reply_payloads: reply.take_control_plane().expect("reply control owner"),
        rx_controls: rx.take_control_plane().expect("Rx control owner"),
        wake,
        deadline_updates,
        worker_send_publications: Vec::new(),
    };
    (shutdown, flow, bootstrap)
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|populated-control-plane-initialization-panic|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|control_plane::tests::populated_control_plane_retains_exact_owners_at_each_initialization_panic_boundary"]
fn populated_control_plane_retains_exact_owners_at_each_initialization_panic_boundary() {
    for fault in [
        super::ControlPlaneInitializationFaultV1::BeforeOwnerConstruction,
        super::ControlPlaneInitializationFaultV1::DuringOwnerInitialization,
        super::ControlPlaneInitializationFaultV1::AfterOwnerInitialization,
    ] {
        let (shutdown, flow, bootstrap) = populated_control_plane_bootstrap();
        let retained = Arc::strong_count(&flow);
        let panic_shutdown = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            let _execution = crate::runtime_support::PanicTerminalGuardV1::begin_for_test(
                &panic_shutdown,
                1,
                crate::runtime_support::ThreadRole::ControlPlane,
            );
            match ControlPlaneThreadV1::new_with_initialization_panic_for_test(bootstrap, fault) {
                Ok(control) => control.cancel_before_start(),
                Err(failure) => Err(failure),
            }
        });
        let panic = thread
            .join()
            .expect_err("injected initialization panic returned normally");
        let expected = match fault {
            super::ControlPlaneInitializationFaultV1::BeforeOwnerConstruction => {
                "injected panic before control-plane owner construction"
            }
            super::ControlPlaneInitializationFaultV1::DuringOwnerInitialization => {
                "injected panic during control-plane owner initialization"
            }
            super::ControlPlaneInitializationFaultV1::AfterOwnerInitialization => {
                "injected panic after control-plane owner initialization"
            }
            super::ControlPlaneInitializationFaultV1::None => unreachable!("not an injected fault"),
        };
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&expected),
            "wrong {fault:?} panic"
        );
        assert!(matches!(
            shutdown.terminal_outcome_for_test(1),
            Some(crate::runtime_support::ThreadOutcome::Panicked(_))
        ));
        assert_eq!(
            Arc::strong_count(&flow),
            retained,
            "{fault:?} released the populated flow owner during unwind"
        );
    }
}

#[test]
#[cfg(not(loom))]
fn populated_control_plane_early_failure_runs_explicit_normal_cleanup() {
    let (_shutdown, flow, mut bootstrap) = populated_control_plane_bootstrap();
    let retained = Arc::strong_count(&flow);
    bootstrap.managers.clear();
    assert!(ControlPlaneThreadV1::new(bootstrap).is_err());
    assert_eq!(Arc::strong_count(&flow), retained - 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|control-plane-prestart-physical-retirement|MANAGER-ACK-FINALITY-001,WORKER-SEND-PUBLICATION-001,WORKER-RESOURCE-RETURN-001|production-core|native|control_plane::tests::populated_control_plane_prestart_cancellation_collects_worker_publication_and_retires_managers"]
fn populated_control_plane_prestart_cancellation_collects_worker_publication_and_retires_managers()
{
    let (_shutdown, _flow, mut bootstrap) = populated_control_plane_bootstrap();
    let wake = bootstrap.wake.producer_for_test();
    let sequences = bootstrap
        .sequences
        .worker_capability_pair(0)
        .expect("worker publication sequence capabilities");
    let (control, participant) = publication_participant(
        bootstrap
            .managers
            .first_mut()
            .expect("populated manager owner"),
        true,
        wake,
        sequences,
    );
    bootstrap.worker_send_publications.push(Some(control));
    let control = ControlPlaneThreadV1::new(bootstrap).expect("construct populated control plane");
    let worker = std::thread::spawn(move || participant.exit());

    control
        .cancel_before_start()
        .expect("prestart cancellation drains exact physical owners");
    worker
        .join()
        .expect("join publication participant")
        .expect("publish worker physical-resource exit");
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|control-plane-retained-publication-deadline|PROCESS-SHUTDOWN-FINALITY-001,WORKER-RESOURCE-RETURN-001|production-core|native|control_plane::tests::expired_prestart_finality_retains_the_original_publication_graph_without_replacement"]
#[doc = "pkthere-allocation-evidence|allocation-control-plane-prestart-resource-return|invoke"]
fn expired_prestart_finality_retains_the_original_publication_graph_without_replacement() {
    let (_shutdown, _flow, mut bootstrap) = populated_control_plane_bootstrap();
    let wake = bootstrap.wake.producer_for_test();
    let sequences = bootstrap
        .sequences
        .worker_capability_pair(0)
        .expect("worker capabilities");
    let (publication, participant) = publication_participant(
        bootstrap.managers.first_mut().expect("manager owner"),
        true,
        wake,
        sequences,
    );
    bootstrap.worker_send_publications.push(Some(publication));
    let mut control = ControlPlaneThreadV1::new(bootstrap).expect("populated control plane");

    // The actual absolute shutdown deadline expires while the worker retains
    // its physical owners. No fabricated clock or terminal observation is used.
    let (outcome, allocations) = count_allocations(|| control.finish_physical_owners());
    assert!(
        outcome.is_err(),
        "an unreturned worker cannot prove normal finality"
    );
    assert_eq!(
        allocations, 0,
        "failure must retain, not construct replacement owners"
    );
    assert!(
        control.worker_send_publications.any_owned(),
        "the exact unreturned publication graph was replaced"
    );

    participant
        .exit()
        .expect("return the original physical owners");
    control
        .cancel_before_start()
        .expect("normal retirement after actual worker return");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-hot-control-plane-controlplanethread-run-event-loop|invoke"]
fn shutdown_event_loop_root_is_allocation_free_after_all_workspace_preparation() {
    let (shutdown, _flow, bootstrap) = populated_control_plane_bootstrap();
    let mut control: super::ControlPlaneThreadV1 =
        ControlPlaneThreadV1::new(bootstrap).expect("construct control plane");
    #[cfg(not(loom))]
    {
        let (boxed, allocated_bytes) = count_allocation_bytes(|| Box::new(control));
        assert_eq!(allocated_bytes, super::control_thread_body_bytes_v1());
        control = *boxed;
    }
    control
        .scheduling
        .wake
        .register_current_thread()
        .expect("register control wake");
    let workspaces =
        ManuallyDrop::into_inner(control.workspaces.take().expect("prepared workspaces"));
    let mut manager_owner = ManagerControlOwnerV1::new_on_control_thread(
        std::mem::take(&mut control.managers),
        workspaces.maintenance_retries,
        workspaces.client_flow,
    );
    let mut schedule = ControlPlaneScheduleV1::new(None).expect("control-plane schedule");
    let mut deadline_index = workspaces.deadline_index;
    deadline_index
        .refresh_all(
            &control.flows,
            manager_owner.maintenance_retries(),
            &control.cfg,
        )
        .expect("precompute control deadlines");
    shutdown.request_graceful();

    let (result, allocations) = count_allocations(|| {
        control.run_event_loop(&mut manager_owner, &mut schedule, &mut deadline_index)
    });

    result.expect("shutdown event loop terminal");
    assert_eq!(allocations, 0);
    // This selector measures the event-loop root in isolation from the outer
    // control-thread retirement phase. Retain that physical manager owner;
    // running its normal retirement under the allocation-measurement test's
    // synthetic authority context would test a different lifecycle boundary.
    let _retained_manager_owner = ManuallyDrop::new(manager_owner);
}

#[test]
fn control_deadline_drives_tx_maintenance_without_worker_hint() {
    let manager = manager();
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target(2));
    activate_upstream_session(&flow, 17);
    let cfg = test_config(Default);
    let mut owner = ManagerControlOwnerV1::for_test(vec![manager]);
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("control-plane sequence owners");
    let mut sync_bootstrap = super::sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("sync payload lanes");
    let sync_worker = sync_bootstrap.take_worker(0).expect("sync worker owner");
    let mut sync_control = sync_bootstrap
        .take_control_plane()
        .expect("sync control owner");

    assert_eq!(
        owner
            .service_flow_maintenance(
                std::slice::from_ref(&flow),
                &cfg,
                &mut sequences,
                &mut sync_control,
                super::deadline_index::DueControlDeadlinesV1::for_test(0, true, false),
            )
            .expect("execute control-plane maintenance"),
        1
    );
    assert_eq!(
        flow.session_pool_snapshot().pool.negotiating,
        crate::flow_state::MAX_CONCURRENT_SESSION_CANDIDATES,
        "control-plane maintenance must not construct a second reserve candidate while the unique permit is live"
    );
    drop(sync_worker);
}

#[test]
#[doc = "pkthere-evidence|control-transition-no-allocation|HOTPATH-ALLOCATION-001|production-core|native|control_plane::tests::retryable_client_flow_contention_retains_one_packet_owner_until_completion"]
#[doc = "pkthere-allocation-supplement|control-transition-contention-v1"]
fn retryable_client_flow_contention_retains_one_packet_owner_until_completion() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let (wake, _wake_consumer) = super::pending_control_wake_v1();
    let mut bootstrap = super::client_flow_transition_lanes_v1(std::slice::from_ref(&flow), &wake)
        .expect("client-flow lanes");
    let worker = bootstrap.take_worker(0).expect("worker endpoint");
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let payload = BufferedPayload::from_event(
        &PayloadEvent::user_payload_plain(UDP, b"retained-across-contention"),
        None,
    );
    let candidate = pending_icmp_lock_candidate();
    let identity = AdmittedPacketIdentityV1::for_test(candidate.flow_key, candidate.session_id());
    let request = ClientFlowTransitionRequestV1::new(
        LogicalEndpoint::from_socket_addr("127.0.0.1:43210".parse().expect("source endpoint")),
        candidate,
        0,
        &payload,
        identity,
    );
    let pending = match worker.begin(request) {
        WorkerClientFlowTransitionBeginV1::Published { pending, .. } => pending,
        WorkerClientFlowTransitionBeginV1::Rejected(_) => {
            panic!("publish exact packet owner")
        }
    };
    let owned = control
        .try_take_one()
        .expect("consume request lane")
        .expect("owned request");
    control.retain_retry(owned).expect("retain exact owner");
    let owned = control
        .try_take_one()
        .expect("consume retained owner")
        .expect("retained request");
    let OwnedClientFlowTransitionV1 {
        flow_index,
        request,
        completion,
        ..
    } = owned;
    assert_eq!(flow_index, 0);
    assert!(request.initial.is_none());
    let (terminal, allocations) = count_allocations(|| {
        let completed = completion.terminalize_rejected_for_test()?;
        control.restore_completed(completed)
    });
    terminal.expect("return exact completion lane");
    assert_eq!(allocations, 0, "transition finality allocated");
    let WorkerClientFlowTransitionProgressV1::Complete { result, .. } =
        pending.try_complete().expect("consume completion")
    else {
        panic!("retained transition did not complete");
    };
    let ClientFlowTransitionCompletionV1::Rejected = result else {
        panic!("contention regression selected the wrong terminal variant");
    };
    let UserPayload { bytes, .. } = payload.as_event() else {
        panic!("returned request changed payload kind");
    };
    assert_eq!(bytes, b"retained-across-contention");
}
