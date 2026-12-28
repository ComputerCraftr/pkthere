use super::{
    ClearedWatchdogSequenceV1, PreparedWatchdogClearV1, WatchdogIdleFailureV1,
    WatchdogIdleLifecycleV1, WatchdogManagerIndexWorkspaceV1, WatchdogNoPublicationV1,
};
use crate::allocation_test_support::count_allocations;
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::cli::default_icmp_ready_session_target;
use crate::cli::{
    DebugBehavior, DebugLogs, IcmpReplyIdRequest, ListenMode, ReresolveMode, RuntimeConfig,
    RuntimeOptions, SupportedProtocol, TimeoutAction, WorkerFlowMode,
};
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::ManagerControlOwnerV1;
use crate::control_plane::WatchdogScheduleV1;
use crate::control_plane::WorkerSendPublicationCoordinatorV1;
use crate::control_plane::deadline_index::DueControlDeadlinesV1;
use crate::control_plane::publication::PublicationFixtureV1;
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::transitions::ControlClientFlowTransitionsV1;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, SocketLegFlow};
use crate::flow_state::{
    ControlTransactionKeyV1, FlowRuntimeStateV1, RxCandidateCompletionV1, pending_client_lock,
    publish_control_observation_fixture_v1,
};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceRxLifecycleV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::SequenceResetDirectionV1;
use crate::net::managed_socket::test_support::{FakeBackend, unconfigured_fake_socket};
use crate::net::packet_transaction::test_support::unused_manager_with_protocol;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::ClientFlowWorkspaceV1;
use crate::net::sock_mgr::ResolvedUpstreamSocketPlanV1;
use crate::net::sock_mgr::SequencePairResetPublicationV1;
use crate::net::sock_mgr::SocketObservationLaneV1;
use crate::net::sock_mgr::socket_observation_lane_v1;
use crate::net::sock_mgr::{ClientFlowUpdate, SocketManager, SocketManagerInit};
use crate::runtime_support::ShutdownControllerV1;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use pkthere_socket_policy::v1::{
    ProtocolPolicyIntent, SocketLifecycleContext, SocketPathContext, SocketPolicyContext,
    listener_worker_socket_policy, resolve_listener_socket_policy_for_creation_path_with_lifecycle,
};
use socket2::{Domain, Type};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-prepared-watchdog-clear|drop"]
fn armed_prepared_watchdog_retains_real_reservation_and_sequence_reset() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_liveness = client.liveness_probe_for_test();
    let upstream_liveness = upstream.liveness_probe_for_test();
    let mut sequences =
        IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
    let workers = sequences.worker_capabilities().unwrap();
    let reset = sequences.prepare_client_flow_reset(0, None).unwrap();
    let reservation = flow.try_reserve_client_flow_owned().unwrap();
    let owner: PreparedWatchdogClearV1<'_> = PreparedWatchdogClearV1 {
        reservation: std::mem::ManuallyDrop::new(Some(reservation)),
        protocol_reset: std::mem::ManuallyDrop::new(Some(reset)),
        worker_sequences: std::mem::ManuallyDrop::new(Some(workers)),
        flow_owner: std::mem::ManuallyDrop::new(Some(Arc::clone(&flow))),
        flow_index: 0,
        expired_handshake: None,
        prior_payload_retirement: None,
        payloads: None,
        coordinator: None,
    };
    let refs = Arc::strong_count(&flow);
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert_eq!(Arc::strong_count(&flow), refs);
    assert!(flow.try_reserve_client_flow_owned().is_err());
    assert_eq!(client_liveness.arenas_are_live(), [true, true]);
    assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
    std::mem::forget(sequences);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-cleared-watchdog-sequence|drop"]
fn armed_cleared_watchdog_retains_reservation_sequences_and_update_storage() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_liveness = client.liveness_probe_for_test();
    let upstream_liveness = upstream.liveness_probe_for_test();
    let owners = IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
    let workers = owners.worker_capabilities().unwrap();
    owners.retire_control_plane();
    let reservation = flow.try_reserve_client_flow_owned().unwrap();
    let owner: ClearedWatchdogSequenceV1<'_> = ClearedWatchdogSequenceV1 {
        reservation: std::mem::ManuallyDrop::new(Some(reservation)),
        cleared: std::mem::ManuallyDrop::new(Some(crate::net::sock_mgr::ClearedClientFlow {
            updates: Vec::with_capacity(4),
            dropped_handshake: None,
        })),
        worker_sequences: std::mem::ManuallyDrop::new(Some(workers)),
        flow_owner: std::mem::ManuallyDrop::new(Some(Arc::clone(&flow))),
        flow_index: 0,
        expired_handshake: None,
        prior_payload_retirement: None,
        payloads: None,
        coordinator: None,
    };
    let refs = Arc::strong_count(&flow);
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert_eq!(Arc::strong_count(&flow), refs);
    assert!(flow.try_reserve_client_flow_owned().is_err());
    assert_eq!(client_liveness.arenas_are_live(), [true, true]);
    assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
}

#[test]
fn watchdog_snapshot_consumes_its_exact_topology_read_permit() {
    let flow = FlowRuntimeStateV1::new();
    assert!(super::watchdog_flow_snapshot_at(&flow).is_ok());
    assert!(
        super::watchdog_flow_snapshot_at(&flow).is_ok(),
        "a completed watchdog snapshot must release its reader lane for the successor"
    );
}

#[test]
#[doc = "pkthere-evidence|watchdog-manager-index-workspace-no-allocation|HOTPATH-ALLOC-001|production-core|native|control_plane::publication::watchdog::tests::watchdog_manager_index_workspace_allocates_nothing_in_serving_modes"]
#[doc = "pkthere-allocation-supplement|watchdog-manager-index-workspace-v1"]
fn watchdog_manager_index_workspace_allocates_nothing_in_serving_modes() {
    let ((shared, independent), allocations) = count_allocations(|| {
        (
            WatchdogManagerIndexWorkspaceV1::prepare(WorkerFlowMode::SharedFlow, 4, 2)
                .expect("prepare shared watchdog indices"),
            WatchdogManagerIndexWorkspaceV1::prepare(WorkerFlowMode::SingleFlow, 4, 2)
                .expect("prepare independent watchdog index"),
        )
    });
    assert_eq!(allocations, 0);
    assert_eq!(shared.as_slice(), &[0, 1, 2, 3]);
    assert_eq!(independent.as_slice(), &[2]);
}

fn established_watchdog_manager(
    flow: &Arc<FlowRuntimeStateV1>,
    client: SocketAddr,
) -> SocketManager {
    let upstream_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind watchdog peer");
    let mut manager = unused_manager_with_protocol(
        upstream_peer.local_addr().expect("watchdog peer address"),
        2,
        SupportedProtocol::UDP,
    );
    let flow_key = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
    let mut workspace = ClientFlowWorkspaceV1::new(1).expect("watchdog flow workspace");
    let socket_slot = manager.socket_slot();
    let prepared = SocketManager::prepare_client_flow_group(
        &mut workspace,
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        ClientFlowUpdate {
            flow: flow_key,
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot: socket_slot,
            client,
        },
    )
    .expect("prepare watchdog manager flow");
    let client_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow);
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow);
    let (client_tx_arena, client_rx_arena) = client_sequences.directional_owners_for_test();
    let (upstream_tx_arena, upstream_rx_arena) = upstream_sequences.directional_owners_for_test();
    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
    let mut transaction = flow.reserve_client_flow();
    let publication = SocketManager::establish_client_flow_group(
        prepared,
        &mut transaction,
        None,
        SequencePairResetPublicationV1::new(
            SequenceResetDirectionV1::new(
                &client_tx_arena,
                &client_rx_arena,
                &mut client_tx,
                &mut client_rx,
            ),
            None,
            SequenceResetDirectionV1::new(
                &upstream_tx_arena,
                &upstream_rx_arena,
                &mut upstream_tx,
                &mut upstream_rx,
            ),
        ),
    )
    .expect("establish watchdog manager flow");
    let updates = publication
        .into_all_publications()
        .expect("complete watchdog manager publication");
    transaction
        .into_staged_worker_publication()
        .expect("stage watchdog manager visibility")
        .complete_after_worker_ack()
        .expect("publish watchdog manager visibility");
    for update in updates {
        update.retire_control_plane();
    }
    manager
}

#[test]
fn actual_watchdog_sequence_reset_failure_retires_every_temporary_worker_capability() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_002));
    let manager = established_watchdog_manager(&flow, client);
    let activity = Instant::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .expect("watchdog activity origin");
    flow.record_activity(activity, activity);
    let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_liveness = client.liveness_probe_for_test();
    let upstream_liveness = upstream.liveness_probe_for_test();
    let mut owners =
        IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
    let shutdown = ShutdownControllerV1::new(1).expect("watchdog shutdown owner");
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let mut cfg = exit_timeout_config(listen, upstream);
    cfg.options.on_timeout = TimeoutAction::Drop;
    let mut managers = vec![manager];
    let mut coordinator = super::WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let mut payload_bootstrap =
        crate::control_plane::sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
            .expect("watchdog payload lanes");
    let payload_worker = payload_bootstrap
        .take_worker(0)
        .expect("watchdog payload worker");
    let mut payload_control = payload_bootstrap
        .take_control_plane()
        .expect("watchdog payload control");

    let deadline = Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match (WatchdogIdleLifecycleV1 {
            deadline: super::WatchdogDeadlineAuthorityV1::from_runtime_policy(&flow, &cfg),
            flow_state: &flow,
            managers: &mut managers,
            manager_indices: &[0],
            shutdown: &shutdown,
            action: cfg.on_timeout,
            cfg: &cfg,
            flow_index: 1,
            sequences: &mut owners,
            worker_publications: &mut coordinator,
            sync_payloads: &mut payload_control,
        })
        .execute()
        {
            Err(WatchdogIdleFailureV1::SequenceReset) => break,
            Ok(Err(WatchdogNoPublicationV1::NotDue)) => {
                assert!(
                    Instant::now() < deadline,
                    "actual watchdog lifecycle never reached its timeout"
                );
                std::thread::yield_now();
            }
            Err(WatchdogIdleFailureV1::TimeoutAuthority) => {
                panic!("actual watchdog lifecycle lost timeout authority")
            }
            Err(WatchdogIdleFailureV1::HandshakeExpiry) => {
                panic!("actual watchdog lifecycle failed handshake expiry")
            }
            Err(WatchdogIdleFailureV1::ClientFlowClear(_)) => {
                panic!("actual watchdog lifecycle failed clear preflight")
            }
            Err(WatchdogIdleFailureV1::ReservationCompletion) => {
                panic!("actual watchdog lifecycle failed reservation completion")
            }
            Err(WatchdogIdleFailureV1::PayloadRetirement) => {
                panic!("actual watchdog lifecycle failed payload retirement")
            }
            Err(WatchdogIdleFailureV1::WorkerPublication) => {
                panic!("actual watchdog lifecycle failed worker publication")
            }
            Ok(Ok(_)) => panic!("actual watchdog lifecycle unexpectedly published"),
            Ok(Err(WatchdogNoPublicationV1::ExitRequested)) => {
                panic!("drop watchdog unexpectedly requested process exit")
            }
            Ok(Err(WatchdogNoPublicationV1::StopSharedFlow)) => {
                panic!("drop watchdog unexpectedly stopped shared-flow scanning")
            }
        }
    }
    payload_worker
        .cancel_before_worker_start()
        .expect("cancel watchdog payload worker");
    payload_control.finish_for_shutdown();
    owners.retire_control_plane();
    assert_eq!(client_liveness.arenas_are_live(), [false, false]);
    assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    for manager in managers {
        manager
            .retire_control_plane()
            .expect("retire watchdog manager owner");
    }
}

#[test]
#[doc = "pkthere-evidence|watchdog-bound-ordinary-payload-and-publication-finality|LIFECYCLE-API-SURFACE-001|production-core|native|control_plane::publication::watchdog::tests::ordinary_watchdog_transaction_binds_payload_sequence_and_publication_authority_once"]
fn ordinary_watchdog_transaction_binds_payload_sequence_and_publication_authority_once() {
    let mut fixture = PublicationFixtureV1::new();
    fixture.cfg.options.timeout_secs = 0;
    fixture.cfg.options.on_timeout = TimeoutAction::Drop;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind watchdog client")
        .local_addr()
        .expect("watchdog client address");
    let ready = fixture.activate_client(client);
    let old = Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("watchdog activity origin");
    fixture.flow.record_activity(old, old);

    let mut payload_bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("watchdog payload lanes");
    let payload_worker = payload_bootstrap
        .take_worker(0)
        .expect("watchdog payload worker");
    let mut payload_control = payload_bootstrap
        .take_control_plane()
        .expect("watchdog payload control");
    let shutdown = ShutdownControllerV1::new(1).expect("watchdog shutdown");
    let pending = fixture
        .manager
        .service_watchdog(
            WatchdogScheduleV1 {
                cfg: &fixture.cfg,
                due: DueControlDeadlinesV1::for_test(0, false, true),
            },
            std::slice::from_ref(&fixture.flow),
            &shutdown,
            &mut fixture.sequences,
            &mut fixture.coordinator,
            &mut payload_control,
        )
        .expect("execute bound watchdog transaction")
        .expect("ordinary watchdog publishes one exact generation");
    fixture.acknowledge();
    let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
    assert!(
        fixture
            .coordinator
            .complete_pending_generation(pending, &mut transitions, None)
            .expect("complete exact watchdog generation")
            .is_none()
    );
    fixture
        .flow
        .try_watchdog_topology_read()
        .expect("ordinary watchdog released exact flow topology")
        .release();
    ready.terminal_release();
    payload_worker
        .cancel_before_worker_start()
        .expect("consume ordinary watchdog reset before worker start");
    payload_control.finish_for_shutdown();
    fixture.finish();
}

#[test]
fn pending_client_expiry_consumes_real_receive_admission_and_payload_authority() {
    let flow = Arc::new(FlowRuntimeStateV1::with_handshake_timeout_for_test(
        std::time::Duration::ZERO,
    ));
    let pending = pending_client_lock();
    let inbound = pending
        .listener_flow
        .inbound
        .expect("pending client has an inbound tuple");
    let control = pending
        .full_observed_control()
        .expect("pending client has exact negotiate control");
    let observed_at = Instant::now();
    let transaction_key = ControlTransactionKeyV1::new(
        flow.flow_epoch(),
        true,
        Some(pending.flow_key),
        IcmpPayloadMeta::new_control(inbound.src.id(), inbound.dst.id(), 17, control),
    );
    let observation =
        publish_control_observation_fixture_v1(&flow, 0, true, observed_at, Some(transaction_key))
            .expect("publish exact receive observation")
            .expect("retain exact receive observation")
            .into_rx_candidate(pending)
            .expect("bind exact pending candidate")
            .into_owned(
                pending,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 91,
                },
            )
            .expect("transfer exact receive observation to control plane");
    let candidate_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let attempt = observation
        .try_execute_control_plane(&flow, &candidate_sequences.worker_shared())
        .expect("execute actual receive-candidate transaction");
    let outcome = match attempt {
        Ok(outcome) => outcome,
        Err(_) => panic!("uncontended receive-candidate transaction retained unexpectedly"),
    };
    let activation = match outcome
        .reply_owner
        .complete_control_plane(
            &flow,
            &candidate_sequences.worker_shared(),
            ScriptedCandidateAckSendHarnessV1::pass().execute(),
        )
        .expect("complete exact candidate acknowledgement")
    {
        RxCandidateCompletionV1::InitialActivation(activation) => activation,
        RxCandidateCompletionV1::Complete => {
            panic!("inactive candidate acknowledgement must retain initial activation")
        }
    };

    let mut payload_bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("pending expiry payload lanes");
    let mut payload_worker = payload_bootstrap
        .take_worker(0)
        .expect("pending expiry payload worker");
    assert!(matches!(
        payload_worker
            .take_for_initial_candidate_activation(&activation, Instant::now())
            .expect("consume exact activation against worker payload state"),
        crate::control_plane::InitialCandidatePacketV1::Missing
    ));
    let mut payload_control = payload_bootstrap
        .take_control_plane()
        .expect("pending expiry payload control");

    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let mut sequences =
        IcmpSequenceControlOwnersV1::new(vec![candidate_sequences, upstream], vec![[0, 1]], 1)
            .expect("pending expiry sequence owners");
    let shutdown = ShutdownControllerV1::new(1).expect("pending expiry shutdown");
    let cfg = exit_timeout_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
    );
    let mut managers = Vec::new();
    let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let attempted = (WatchdogIdleLifecycleV1 {
        deadline: super::WatchdogDeadlineAuthorityV1::from_runtime_policy(&flow, &cfg),
        flow_state: &flow,
        managers: &mut managers,
        manager_indices: &[],
        shutdown: &shutdown,
        action: TimeoutAction::Drop,
        cfg: &cfg,
        flow_index: 0,
        sequences: &mut sequences,
        worker_publications: &mut coordinator,
        sync_payloads: &mut payload_control,
    })
    .execute();
    let result = match attempted {
        Ok(result) => result,
        Err(_) => panic!("pending expiry watchdog lost bound authority"),
    };
    assert!(matches!(
        result,
        Err(WatchdogNoPublicationV1::StopSharedFlow)
    ));
    assert!(crate::flow_state::pending_icmp_client_lock_for_test(&flow).is_none());

    payload_worker
        .cancel_before_worker_start()
        .expect("retire pending expiry payload worker");
    payload_control.finish_for_shutdown();
    sequences.retire_control_plane();
}

fn exit_timeout_config(listen: SocketAddr, upstream: SocketAddr) -> RuntimeConfig {
    RuntimeConfig {
        listen: LogicalEndpoint::from_socket_addr(listen),
        listener_source_id_request: IcmpReplyIdRequest::Default,
        listener_reply_id_request: IcmpReplyIdRequest::Default,
        listen_proto: SupportedProtocol::UDP,
        listen_mode: ListenMode::Dynamic,
        listen_str: listen.to_string(),
        upstream: LogicalEndpoint::from_socket_addr(upstream),
        upstream_source_id_request: IcmpReplyIdRequest::Default,
        upstream_reply_id_request: IcmpReplyIdRequest::Default,
        upstream_proto: SupportedProtocol::UDP,
        upstream_str: upstream.to_string(),
        options: RuntimeOptions {
            workers: 1,
            worker_flow_mode: WorkerFlowMode::SharedFlow,
            timeout_secs: 0,
            icmp_handshake_timeout_secs: 1,
            on_timeout: TimeoutAction::Exit,
            stats_interval_mins: 0,
            max_payload: 1500,
            icmp_sync_pps: 0,
            icmp_ready_publication_gap_max_ms: 10_250,
            buffered_datagram_freshness_ms: 10_000,
            icmp_ready_session_target: default_icmp_ready_session_target(),
            reresolve_secs: 0,
            reresolve_mode: ReresolveMode::None,
            debug_reresolve_address_file: None,
            #[cfg(unix)]
            run_as_user: None,
            #[cfg(unix)]
            run_as_group: None,
            debug_behavior: DebugBehavior::default(),
            debug_logs: DebugLogs::default(),
        },
    }
}

#[test]
fn process_exit_timeout_performs_no_disconnect_replacement_or_flow_clear() {
    let backend = Arc::new(FakeBackend::default());
    let client_sock = unconfigured_fake_socket(Arc::clone(&backend));
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let upstream_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind upstream test peer");
    let upstream = upstream_peer.local_addr().expect("read upstream test peer");
    let worker_policy = listener_worker_socket_policy(1, false);
    let listen_policy = resolve_listener_socket_policy_for_creation_path_with_lifecycle(
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        TimeoutAction::Exit,
        false,
        SocketPolicyContext {
            path: SocketPathContext {
                family: Domain::IPV4,
                creation_path: pkthere_socket_policy::v1::SocketCreationPath::Datagram,
            },
            lifecycle: SocketLifecycleContext::for_requested_bind(
                listen,
                worker_policy.reuse_address,
                worker_policy.reuse_port,
            ),
        },
        worker_policy,
    );
    let mut manager = SocketManager::new(SocketManagerInit {
        socket_slot: 0,
        manager_capacity: RuntimeWorkspaceCapacityV1::for_test(1),
        worker_io_lanes: RuntimeWorkspaceCapacityV1::for_test(2),
        client_sock,
        listen_local_filter: LogicalEndpoint::from_socket_addr(listen),
        listen_local_kernel_addr: listen,
        listen_sock_type: Type::DGRAM,
        listen_target: listen.to_string(),
        listen_proto: SupportedProtocol::UDP,
        listen_policy,
        listen_worker_socket_policy: worker_policy,
        listen_debug_unconnected: false,
        upstream_target: upstream.to_string(),
        upstream_plan: ResolvedUpstreamSocketPlanV1::resolve(
            LogicalEndpoint::from_socket_addr(upstream),
            IcmpReplyIdRequest::Default,
            IcmpReplyIdRequest::Default,
            SupportedProtocol::UDP,
            false,
            1,
            false,
        )
        .expect("resolve lifecycle upstream plan"),
        upstream_debug_unconnected: false,
        upstream_icmp_kernel_echo_self_handshake: false,
        shared_upstream_identity: None,
        timeout_act: TimeoutAction::Exit,
        debug_sockets: false,
    })
    .expect("create exit-policy manager");
    let flow_state = Arc::new(FlowRuntimeStateV1::new());
    let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_001));
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
    let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate flow workspace");
    let prepared = SocketManager::prepare_client_flow_group(
        &mut workspace,
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        ClientFlowUpdate {
            flow,
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot: 0,
            client,
        },
    )
    .expect("prepare exit-policy flow");
    let mut transaction = flow_state.reserve_client_flow();
    let client_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let (client_tx_arena, client_rx_arena) = client_sequences.directional_owners_for_test();
    let (upstream_tx_arena, upstream_rx_arena) = upstream_sequences.directional_owners_for_test();
    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
    let publication = SocketManager::establish_client_flow_group(
        prepared,
        &mut transaction,
        None,
        SequencePairResetPublicationV1::new(
            SequenceResetDirectionV1::new(
                &client_tx_arena,
                &client_rx_arena,
                &mut client_tx,
                &mut client_rx,
            ),
            None,
            SequenceResetDirectionV1::new(
                &upstream_tx_arena,
                &upstream_rx_arena,
                &mut upstream_tx,
                &mut upstream_rx,
            ),
        ),
    )
    .expect("establish exit-policy flow");
    let updates = publication
        .into_all_publications()
        .expect("consume complete exit-policy publication");
    transaction
        .into_staged_worker_publication()
        .expect("seal exit-policy worker publication")
        .complete_after_worker_ack()
        .expect("finish exit-policy flow publication");
    assert_eq!(updates.len(), 1, "single manager publication");
    drop(updates);
    drop(workspace);
    let t_start = Instant::now();
    flow_state.record_activity(t_start, t_start);
    let before = manager.snapshot_state();
    let before_version = before.version;
    let calls_before = backend.state.lock().expect("fake backend").calls.clone();
    let shutdown = ShutdownControllerV1::new(1).expect("create shutdown controller");
    let cfg = exit_timeout_config(listen, upstream);
    let SocketObservationLaneV1 {
        owner: observation_owner,
        producer: mut observation_producer,
        consumer: mut observation_consumer,
    } = socket_observation_lane_v1(vec![before]).expect("create socket observation lane");

    let mut manager_owner = ManagerControlOwnerV1::for_test(vec![manager]);
    let mut sequence_owners = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("create exit-policy sequence owners");
    let mut worker_publications = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let mut sync_bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("create watchdog sync-payload lane");
    let _sync_worker = sync_bootstrap
        .take_worker(0)
        .expect("take sync worker owner");
    let mut sync_payloads = sync_bootstrap
        .take_control_plane()
        .expect("take sync control owner");
    let watchdog_deadline = Instant::now() + std::time::Duration::from_secs(1);
    while !shutdown.is_requested() {
        assert!(
            Instant::now() < watchdog_deadline,
            "zero-duration watchdog did not publish process exit"
        );
        manager_owner
            .service_watchdog(
                WatchdogScheduleV1 {
                    cfg: &cfg,
                    due: DueControlDeadlinesV1::for_test(0, false, true),
                },
                &[Arc::clone(&flow_state)],
                &shutdown,
                &mut sequence_owners,
                &mut worker_publications,
                &mut sync_payloads,
            )
            .expect("service exit-policy watchdog");
        std::thread::yield_now();
    }
    manager_owner
        .publish_observations(&mut observation_producer)
        .expect("publish post-watchdog manager observation");
    observation_consumer
        .drain()
        .expect("drain post-watchdog manager observation");
    let after = observation_consumer.snapshots()[0];

    assert_eq!(shutdown.exit_status(), Some(0));
    assert_eq!(
        backend.state.lock().expect("fake backend").calls,
        calls_before,
        "ProcessExit must not invoke the disconnect backend"
    );
    assert_eq!(after.version, before_version);
    assert_eq!(
        after.listen_evidence_key, before.listen_evidence_key,
        "ProcessExit must not replace the listener descriptor"
    );
    assert!(flow_state.is_locked());
    assert_eq!(after.locked_flow, Some(flow));
    drop(observation_owner);
}
