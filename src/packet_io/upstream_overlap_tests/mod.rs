#![cfg(all(test, not(miri), not(loom)))]

use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::cli::TimeoutAction::Drop;
use crate::cli::WorkerFlowMode;
use crate::cli::{IcmpReplyIdRequest, SupportedProtocol};
use crate::control_plane::PendingControlWakeProducerV1;
use crate::control_plane::WorkerControlWakePermitV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerSequenceOwnersV1;
use crate::control_plane::WorkerStaleAssociationTransitionReadyV1;
use crate::control_plane::WorkerStartupPlanV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::control_plane::client_flow_transition_lanes_v1;
use crate::control_plane::deferred_upstream_control_lanes_v1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::recovery_payload_lanes_v1;
use crate::control_plane::reply_payload_lanes_v1;
use crate::control_plane::rx_control_lanes_v1;
use crate::control_plane::stale_association_transition_lanes_v1;
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::tx_pool_control_lanes_v1;
use crate::control_plane::tx_rollover_lanes_v1;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceRxLifecycleV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::SequenceResetDirectionV1;
use crate::net::icmp_sequence::activate_receive_session_for_test;
use crate::net::icmp_sequence::admit_inbound_sequence;
use crate::net::icmp_sequence::bind_admitted_reply_sequence;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::packet_transaction::ClientStartupResourcesV1;
use crate::net::packet_transaction::PipelineStage;
use crate::net::packet_transaction::UpstreamStartupResourcesV1;
use crate::net::packet_transaction::WorkerPacketFinalityDrainedV1;
use crate::net::packet_transaction::WorkerSendPublicationControlV1;
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::pipeline_audit::{TestPipelinePause, TestPipelineThreadToken};
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::socket_io_owner_lane_count;
use crate::net::packet_transaction::test_support::forwarding_handles;
use crate::net::packet_transaction::test_support::udp_socket;
use crate::net::packet_transaction::upstream::UpstreamWorkerContext;
use crate::net::packet_transaction::{
    ClientWorkerContext, run_client_to_upstream_thread, run_upstream_to_client_thread,
};
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::ClientFlowUpdate;
use crate::net::sock_mgr::ClientFlowWorkspaceV1;
use crate::net::sock_mgr::ResolvedUpstreamSocketPlanV1;
use crate::net::sock_mgr::SequencePairResetPublicationV1;
use crate::net::sock_mgr::SocketManagerInit;
use crate::net::sock_mgr::{SocketManager, WorkerSocketBundleV1};
use crate::net::socket::RealizedUpstreamSocket;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::ShutdownControllerV1;
use crate::runtime_support::WorkerBootstrapTokenV1;
use crate::stats::Stats;
use crate::test_timing::PIPELINE_READINESS_WAIT;
use crate::test_timing::RUNTIME_READINESS_WAIT;
mod fixtures;
mod readiness_tests;
use super::upstream::OverlapContext;
use fixtures::{IcmpPipelineState, configure_icmp_flow, configure_icmp_pipeline};
use pkthere_socket_policy::v1::{ProtocolPolicyIntent, SocketRole, listener_worker_socket_policy};
use readiness_tests::{
    assert_opposite_sent, await_pipeline_readiness, pipeline_readiness_tokens, receive_exact,
    receive_icmp_payload,
};
use socket2::{Domain, Type};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

fn startup_plan(worker_id: usize) -> WorkerStartupPlanV1 {
    WorkerStartupPlanV1::new(
        worker_id,
        1,
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
}

fn bind_sequence_owners<'a>(
    flow: &'a FlowRuntimeStateV1,
    client: &'a IcmpSequenceArenaOwnerV1,
    upstream: &'a IcmpSequenceArenaOwnerV1,
    worker_id: usize,
    worker_mode: WorkerFlowMode,
) -> WorkerSequenceOwnersV1<'a> {
    WorkerSequenceOwnersV1::bind(
        flow,
        client,
        upstream,
        FlowReaderLane::for_worker(worker_id, worker_mode),
    )
    .expect("bind pipeline sequence owners")
}

pub(in crate::net::packet_transaction) fn arm_icmp_relay_reply_for_test(
    flow_state: &FlowRuntimeStateV1,
    client_sequences: &IcmpSequenceArenaOwnerV1,
    client_session: SessionId,
    client_sequence: u16,
    downstream_session: SessionId,
    downstream_sequence: u16,
) {
    let capability = client_sequences.worker_capability();
    let origin = IcmpPayloadMeta::new(1, 2, client_sequence, client_session, None);
    admit_inbound_sequence(&capability, &origin, None)
        .expect("admit exact overlap client request sequence");
    let origin = bind_admitted_reply_sequence(&capability, &origin)
        .expect("bind exact overlap client request sequence");
    flow_state
        .arm_keyed_relay_reply_for_test(
            origin,
            downstream_session,
            downstream_sequence,
            Instant::now(),
            PIPELINE_READINESS_WAIT,
        )
        .expect("arm exact overlap relay reply")
        .backend_sent_for_test()
        .expect("publish exact overlap relay reply");
}

fn prepare_client_startup<'a>(
    manager: &mut SocketManager,
    flow: &'a FlowRuntimeStateV1,
    client: &'a IcmpSequenceArenaOwnerV1,
    upstream: &'a IcmpSequenceArenaOwnerV1,
    cfg: &crate::RuntimeConfig,
    control_wake: &PendingControlWakeProducerV1,
) -> std::io::Result<(ClientStartupResourcesV1, WorkerSendPublicationControlV1)> {
    bind_sequence_owners(flow, client, upstream, 0, cfg.worker_flow_mode)
        .bind_client_startup(manager, startup_plan(0), control_wake.clone_for_transfer())
        .execute()
}

fn prepare_upstream_startup<'a>(
    manager: &mut SocketManager,
    flow: &'a FlowRuntimeStateV1,
    client: &'a IcmpSequenceArenaOwnerV1,
    upstream: &'a IcmpSequenceArenaOwnerV1,
    cfg: &crate::RuntimeConfig,
    control_wake: &PendingControlWakeProducerV1,
) -> Result<(UpstreamStartupResourcesV1, WorkerSendPublicationControlV1), RuntimeFailure> {
    bind_sequence_owners(flow, client, upstream, 1, cfg.worker_flow_mode)
        .bind_upstream_startup(manager, startup_plan(1), control_wake.clone_for_transfer())
        .execute()
}

fn prove_bidirectional_send_overlap(protocol: SupportedProtocol) {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind overlap client sink");
    let client_address = client.local_addr().expect("overlap client address");
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind overlap upstream sink");
    let upstream_address = upstream.local_addr().expect("overlap upstream address");
    let handles = forwarding_handles(protocol, client_address, upstream_address);
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = protocol;
    cfg.upstream_proto = protocol;
    let flow_state = Arc::new(FlowRuntimeStateV1::new());
    let client_endpoint = LogicalEndpoint::from_socket_addr(client_address);
    let session = (protocol == SupportedProtocol::ICMP)
        .then(|| SessionId::new(17).expect("nonzero overlap session"));
    if let Some(session) = session {
        configure_icmp_flow(&flow_state, &handles, client_endpoint, session);
    } else {
        flow_state
            .reserve_client_flow()
            .publish_locked(ClientFlowKey::Udp(client_endpoint))
            .expect("publish overlap UDP flow");
    }
    let stats = Stats::new(2, false).expect("disabled overlap stats");
    let shutdown = ShutdownControllerV1::new(2).expect("overlap shutdown controller");
    let client_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    if let Some(session) = session {
        activate_receive_session_for_test(&client_sequences, session);
        activate_receive_session_for_test(&upstream_sequences, session);
        install_outbound_request_session(&client_sequences, session)
            .expect("prepare U2C overlap transmit session");
        install_outbound_request_session(&upstream_sequences, session)
            .expect("prepare C2U overlap transmit session");
    }
    let overlap = OverlapContext {
        protocol,
        session,
        cfg: &cfg,
        handles: &handles,
        flow_state: &flow_state,
        client_sequences: &client_sequences,
        upstream_sequences: &upstream_sequences,
        shutdown: &shutdown,
    };

    for (index, (paused_c2u, stage)) in [true, false]
        .into_iter()
        .flat_map(|direction| {
            PipelineStage::ALL
                .into_iter()
                .filter(|stage| stage.is_send())
                .map(move |stage| (direction, stage))
        })
        .enumerate()
    {
        let sequence = if let Some(session) = session {
            let mut request_capability = upstream_sequences.worker_capability();
            let submitted = crate::net::icmp_sequence::reserve_and_publish_outbound_request_seq(
                &upstream_sequences,
                &mut request_capability,
                session,
            )
            .expect("complete independent prior request before pausing either direction");
            request_capability.retire_control_plane();
            submitted
        } else {
            u16::try_from(index + 1).expect("bounded overlap sequence")
        };
        let overlap_ref = &overlap;
        let mut pause =
            TestPipelinePause::arm(paused_c2u, stage).expect("arm production pipeline barrier");
        std::thread::scope(|scope| {
            let (other_done_tx, other_done_rx) = std::sync::mpsc::sync_channel(1);
            let token = pause.token();
            let mut paused_stats = stats
                .try_recorder(usize::from(!paused_c2u))
                .expect("paused overlap recorder");
            let paused = scope.spawn(move || {
                let token_guard = TestPipelineThreadToken::install(token);
                if paused_c2u {
                    overlap_ref.run_c2u(&mut paused_stats);
                } else {
                    overlap_ref.run_u2c(&mut paused_stats, sequence);
                }
                drop(token_guard);
            });
            assert!(
                pause.wait_until_arrived(crate::test_timing::RUNTIME_READINESS_WAIT),
                "{protocol:?} {stage:?} did not retain the production pipeline"
            );
            let mut progressing_stats = stats
                .try_recorder(usize::from(paused_c2u))
                .expect("progressing overlap recorder");
            scope.spawn(move || {
                if paused_c2u {
                    overlap_ref.run_u2c(&mut progressing_stats, sequence);
                } else {
                    overlap_ref.run_c2u(&mut progressing_stats);
                }
                other_done_tx.send(()).expect("report opposite progress");
            });
            let progressed = other_done_rx.recv_timeout(RUNTIME_READINESS_WAIT);
            pause.release();
            assert!(
                progressed.is_ok(),
                "{protocol:?} opposite direction could not pass {stage:?}"
            );
            paused.join().expect("paused production direction");
        });
    }
}

fn unconnected_pipeline_manager(
    protocol: SupportedProtocol,
    upstream_peer: std::net::SocketAddr,
) -> SocketManager {
    let client_sock = udp_socket();
    let listener_address = client_sock
        .local_addr()
        .expect("pipeline listener address")
        .as_socket()
        .expect("pipeline listener IP address");
    let upstream_sock = udp_socket();
    let upstream_local_address = upstream_sock
        .local_addr()
        .expect("pipeline upstream socket address")
        .as_socket()
        .expect("pipeline upstream socket IP address");
    let intent = match protocol {
        SupportedProtocol::UDP => ProtocolPolicyIntent::Udp,
        SupportedProtocol::ICMP => {
            ProtocolPolicyIntent::Icmp(pkthere_socket_policy::v1::IcmpPolicyIntent::default())
        }
    };
    let listener_policy = pkthere_socket_policy::v1::resolve_socket_policy_with_protocol_intent(
        SocketRole::Listener,
        intent,
        Type::DGRAM,
        Drop,
        true,
        Domain::IPV4,
    );
    let upstream_policy = pkthere_socket_policy::v1::resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        intent,
        Type::DGRAM,
        Drop,
        true,
        Domain::IPV4,
    );
    let init = SocketManagerInit {
        socket_slot: 0,
        manager_capacity: RuntimeWorkspaceCapacityV1::for_test(1),
        worker_io_lanes: RuntimeWorkspaceCapacityV1::for_test(
            socket_io_owner_lane_count(1).expect("one worker-pair worker-socket-I/O capacity"),
        ),
        client_sock,
        listen_local_filter: LogicalEndpoint::from_socket_addr(listener_address),
        listen_local_kernel_addr: listener_address,
        listen_sock_type: Type::DGRAM,
        listen_target: listener_address.to_string(),
        listen_proto: protocol,
        listen_policy: listener_policy,
        listen_worker_socket_policy: listener_worker_socket_policy(1, false),
        listen_debug_unconnected: true,
        upstream_target: upstream_peer.to_string(),
        upstream_plan: ResolvedUpstreamSocketPlanV1::resolve(
            LogicalEndpoint::from_socket_addr(upstream_peer),
            IcmpReplyIdRequest::Default,
            IcmpReplyIdRequest::Default,
            protocol,
            false,
            1,
            false,
        )
        .expect("resolve overlap upstream plan"),
        upstream_debug_unconnected: true,
        upstream_icmp_kernel_echo_self_handshake: false,
        shared_upstream_identity: None,
        timeout_act: Drop,
        debug_sockets: false,
    };
    SocketManager::from_realized_upstream(
        init,
        RealizedUpstreamSocket {
            socket: upstream_sock,
            local_filter: LogicalEndpoint::from_socket_addr(upstream_local_address),
            remote_filter: LogicalEndpoint::from_socket_addr(upstream_peer),
            local_kernel_addr: upstream_local_address,
            socket_type: Type::DGRAM,
            policy: upstream_policy,
        },
    )
    .expect("create unconnected UDP pipeline manager")
}

fn publish_pipeline_flow(
    manager: &mut SocketManager,
    flow_state: &FlowRuntimeStateV1,
    client: std::net::SocketAddr,
    protocol: SupportedProtocol,
    client_sequences: &mut IcmpSequenceArenaOwnerV1,
    upstream_sequences: &mut IcmpSequenceArenaOwnerV1,
    initial_payload: Option<IcmpPayloadMeta>,
) -> WorkerSocketBundleV1 {
    let initial = manager
        .capture_startup_handles()
        .expect("initial pipeline handles");
    let client_endpoint = LogicalEndpoint::from_socket_addr(client);
    let listener = initial.route.listener.listen_local_filter;
    let flow = match protocol {
        SupportedProtocol::UDP => ClientFlowKey::Udp(client_endpoint),
        SupportedProtocol::ICMP => ClientFlowKey::Icmp(client_endpoint),
    };
    let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate flow workspace");
    let socket_slot = manager.socket_slot();
    let prepared = SocketManager::prepare_client_flow_group(
        &mut workspace,
        std::slice::from_mut(manager),
        std::iter::once(0),
        ClientFlowUpdate {
            flow,
            listener_flow: SocketLegFlow::new(
                Some(FlowTuple::new(client_endpoint, listener)),
                Some(FlowTuple::new(listener, client_endpoint)),
            ),
            admitting_listener_slot: socket_slot,
            client,
        },
    )
    .expect("prepare pipeline flow");
    let mut transaction = flow_state.reserve_client_flow();
    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
    let (client_tx_arena, client_rx_arena) = client_sequences.directional_owners_for_test();
    let (upstream_tx_arena, upstream_rx_arena) = upstream_sequences.directional_owners_for_test();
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
            initial_payload,
            SequenceResetDirectionV1::new(
                &upstream_tx_arena,
                &upstream_rx_arena,
                &mut upstream_tx,
                &mut upstream_rx,
            ),
        ),
    )
    .expect("publish pipeline flow");
    let mut updates = publication
        .into_all_publications()
        .expect("consume complete pipeline publication");
    transaction
        .into_staged_worker_publication()
        .expect("seal pipeline worker publication")
        .complete_after_worker_ack()
        .expect("finish pipeline flow publication");
    assert_eq!(updates.len(), 1, "single manager publication");
    updates.pop().expect("single manager handles").handles
}

fn prove_udp_complete_pipeline_overlap<C2uRun, U2cRun>(
    paused_c2u: bool,
    stage: PipelineStage,
    run_c2u: C2uRun,
    run_u2c: U2cRun,
) where
    C2uRun: for<'worker> FnOnce(
            ClientWorkerContext<'worker>,
            ClientStartupResourcesV1,
            WorkerBootstrapTokenV1,
        ) -> WorkerPacketFinalityDrainedV1
        + Send,
    U2cRun: for<'worker> FnOnce(
            UpstreamWorkerContext<'worker>,
            UpstreamStartupResourcesV1,
            WorkerBootstrapTokenV1,
            WorkerStaleAssociationTransitionReadyV1,
            WorkerDeferredUpstreamControlProducerV1,
            WorkerTxPoolControlProducerV1,
        ) -> WorkerPacketFinalityDrainedV1
        + Send,
{
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind pipeline client");
    client
        .set_read_timeout(Some(PIPELINE_READINESS_WAIT))
        .expect("set pipeline client timeout");
    let client_address = client.local_addr().expect("pipeline client address");
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind pipeline upstream");
    upstream
        .set_read_timeout(Some(PIPELINE_READINESS_WAIT))
        .expect("set pipeline upstream timeout");
    let upstream_address = upstream.local_addr().expect("pipeline upstream address");
    let mut manager = unconnected_pipeline_manager(SupportedProtocol::UDP, upstream_address);
    let flow_state = Arc::new(FlowRuntimeStateV1::new());
    let mut client_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let mut upstream_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let handles = publish_pipeline_flow(
        &mut manager,
        &flow_state,
        client_address,
        SupportedProtocol::UDP,
        &mut client_sequences,
        &mut upstream_sequences,
        None,
    );
    let listener_address = handles.route.listener.listen_local_kernel_addr;
    let upstream_local_address = handles.route.upstream.upstream_local_kernel_addr;
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::UDP;
    let shutdown = ShutdownControllerV1::new(2).expect("pipeline shutdown controller");
    let (startup, control_plane_readiness, c2u_readiness, u2c_readiness) =
        pipeline_readiness_tokens(&shutdown);
    let mut pause =
        TestPipelinePause::arm(paused_c2u, stage).expect("arm complete pipeline barrier");
    let token = pause.token();
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let mut client_flow_transitions =
        client_flow_transition_lanes_v1(std::slice::from_ref(&flow_state), &control_wake)
            .expect("prepare pipeline client-flow transition lane");
    let c2u_client_flow_transitions = client_flow_transitions
        .take_worker(0)
        .expect("pipeline client-flow transition producer");
    let _client_flow_transition_control = client_flow_transitions
        .take_control_plane()
        .expect("pipeline client-flow transition control owner");
    let mut stale_association_transitions = stale_association_transition_lanes_v1(2, &control_wake)
        .expect("pipeline stale-association transition lanes");
    let c2u_stale_association_transitions = stale_association_transitions
        .take_worker(0)
        .expect("pipeline C2U stale-association transition producer");
    let u2c_stale_association_transitions = stale_association_transitions
        .take_worker(1)
        .expect("pipeline U2C stale-association transition producer");
    let _stale_association_transition_control = stale_association_transitions
        .take_control_plane()
        .expect("pipeline stale-association transition control owner");
    let mut deferred_controls = deferred_upstream_control_lanes_v1(2, &control_wake)
        .expect("pipeline deferred-control lanes");
    let c2u_deferred_control = deferred_controls
        .take_worker(0)
        .expect("pipeline C2U deferred-control producer");
    let u2c_deferred_control = deferred_controls
        .take_worker(1)
        .expect("pipeline U2C deferred-control producer");
    let _deferred_control_owner = deferred_controls
        .take_control_plane()
        .expect("pipeline deferred-control owner");
    let mut tx_pool_controls =
        tx_pool_control_lanes_v1(2, &control_wake).expect("pipeline Tx-pool control lanes");
    let c2u_tx_pool_control = tx_pool_controls
        .take_worker(0)
        .expect("pipeline C2U Tx-pool control producer")
        .bind_flow_owner(Arc::clone(&flow_state));
    let u2c_tx_pool_control = tx_pool_controls
        .take_worker(1)
        .expect("pipeline U2C Tx-pool control producer")
        .bind_flow_owner(Arc::clone(&flow_state));
    let _tx_pool_control_owner = tx_pool_controls
        .take_control_plane()
        .expect("pipeline Tx-pool control owner");
    let mut tx_rollovers =
        tx_rollover_lanes_v1(1, &control_wake).expect("pipeline Tx rollover lanes");
    let c2u_tx_rollover = tx_rollovers
        .take_worker(0)
        .expect("pipeline C2U Tx rollover producer");
    let _tx_rollover_owner = tx_rollovers
        .take_control_plane()
        .expect("pipeline Tx rollover owner");
    let mut sync_payloads = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("pipeline sync payload lanes");
    let c2u_sync_payload = sync_payloads
        .take_worker(0)
        .expect("pipeline C2U sync payload endpoint");
    let _sync_payload_owner = sync_payloads
        .take_control_plane()
        .expect("pipeline sync payload owner");
    let mut recovery_payloads =
        recovery_payload_lanes_v1(1, &control_wake).expect("pipeline recovery payload lanes");
    let c2u_recovery_payload = recovery_payloads
        .take_client_worker(0)
        .expect("pipeline C2U recovery endpoint");
    let _recovery_payload_owner = recovery_payloads
        .take_control_plane()
        .expect("pipeline recovery owner");
    let mut reply_payloads =
        reply_payload_lanes_v1(1, &control_wake).expect("pipeline reply-payload lanes");
    let u2c_reply_payload = reply_payloads
        .take_worker(0)
        .expect("pipeline U2C reply-payload endpoint");
    let _reply_payload_owner = reply_payloads
        .take_control_plane()
        .expect("pipeline reply-payload owner");
    let mut rx_controls = rx_control_lanes_v1(1, &control_wake).expect("pipeline Rx-control lanes");
    let c2u_rx_control = rx_controls
        .take_worker(0)
        .expect("pipeline C2U Rx-control endpoint");
    let _rx_control_owner = rx_controls
        .take_control_plane()
        .expect("pipeline Rx-control owner");
    let (c2u_startup, mut c2u_send_control) = prepare_client_startup(
        &mut manager,
        &flow_state,
        &client_sequences,
        &upstream_sequences,
        &cfg,
        &control_wake,
    )
    .expect("prepare pipeline C2U resources");
    let (u2c_startup, mut u2c_send_control) = prepare_upstream_startup(
        &mut manager,
        &flow_state,
        &client_sequences,
        &upstream_sequences,
        &cfg,
        &control_wake,
    )
    .expect("prepare pipeline U2C resources");
    let stats = Stats::new(2, false).expect("disabled pipeline stats");
    let mut c2u_stats = stats.try_recorder(0).expect("pipeline C2U recorder");
    let mut u2c_stats = stats.try_recorder(1).expect("pipeline U2C recorder");
    let sequence_anchor = upstream_sequences.worker_capability();
    std::thread::scope(|scope| {
        let cfg_ref = &cfg;
        let flow_state_ref = &flow_state;
        let shutdown_ref = &shutdown;
        let sequence_anchor_ref = &sequence_anchor;
        let c2u = scope.spawn(move || {
            let token_guard = TestPipelineThreadToken::install(token);
            let drained = run_c2u(
                ClientWorkerContext {
                    t_start: Instant::now(),
                    cfg: cfg_ref,
                    worker_id: 0,
                    flow_lane: FlowReaderLane::new(0),
                    flow_state: flow_state_ref,
                    stats: &mut c2u_stats,
                    sync_schedule: None,
                    sync_custody_storage: Some(
                        crate::net::packet_transaction::SyncCustodyBootstrapV1::for_test(),
                    ),
                    sequence_anchor: sequence_anchor_ref,
                    worker_pair_id: 0,
                    exit_code_set: shutdown_ref,
                    client_flow_transitions: Some(c2u_client_flow_transitions),
                    stale_association_transitions: Some(c2u_stale_association_transitions),
                    deferred_upstream_control: Some(c2u_deferred_control),
                    tx_pool_control: Some(c2u_tx_pool_control),
                    tx_rollover: Some(c2u_tx_rollover),
                    sync_payload: Some(c2u_sync_payload),
                    recovery_payload: Some(c2u_recovery_payload),
                    rx_control: Some(c2u_rx_control),
                    reply_payload: Some(u2c_reply_payload),
                },
                c2u_startup,
                c2u_readiness,
            );
            drained
                .seal_stats(c2u_stats)
                .into_result()
                .expect("pipeline C2U worker");
            drop(token_guard);
        });
        let u2c = scope.spawn(move || {
            let token_guard = TestPipelineThreadToken::install(token);
            let drained = run_u2c(
                UpstreamWorkerContext {
                    t_start: Instant::now(),
                    cfg: cfg_ref,
                    worker_id: 1,
                    worker_pair_id: 0,
                    flow_lane: FlowReaderLane::new(1),
                    flow_state: flow_state_ref,
                    stats: &mut u2c_stats,
                    exit_code_set: shutdown_ref,
                },
                u2c_startup,
                u2c_readiness,
                u2c_stale_association_transitions,
                u2c_deferred_control,
                u2c_tx_pool_control,
            );
            drained
                .seal_stats(u2c_stats)
                .into_result()
                .expect("pipeline U2C worker");
            drop(token_guard);
        });

        let pipeline_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _serving = await_pipeline_readiness(
                startup,
                control_plane_readiness,
                shutdown_ref,
                "complete UDP pipeline",
            );
            let (paused_source, paused_destination, paused_payload) = if paused_c2u {
                (&client, listener_address, b"paused-c2u".as_slice())
            } else {
                (&upstream, upstream_local_address, b"paused-u2c".as_slice())
            };
            paused_source
                .send_to(paused_payload, paused_destination)
                .expect("send paused pipeline packet");
            assert!(
                pause.wait_until_arrived(crate::test_timing::PIPELINE_READINESS_WAIT),
                "paused UDP direction did not reach {stage:?}"
            );

            if paused_c2u {
                upstream
                    .send_to(b"progress-u2c", upstream_local_address)
                    .expect("send progressing U2C packet");
            } else {
                client
                    .send_to(b"progress-c2u", listener_address)
                    .expect("send progressing C2U packet");
            }
            assert_opposite_sent(&mut pause, paused_c2u, stage);
            if paused_c2u {
                receive_exact(&client, b"progress-u2c");
            } else {
                receive_exact(&upstream, b"progress-c2u");
            }

            pause.release();
            if paused_c2u {
                receive_exact(&upstream, paused_payload);
            } else {
                receive_exact(&client, paused_payload);
            }
        }));
        pause.release();
        shutdown_ref.request_graceful();
        flow_state_ref.notify_worker_control_plane(WorkerControlWakePermitV1::for_test());
        c2u.join().expect("join complete pipeline C2U worker");
        u2c.join().expect("join complete pipeline U2C worker");
        c2u_send_control
            .try_collect_terminal()
            .expect("collect pipeline C2U send owner")
            .expect("pipeline C2U worker returned send owner")
            .retire_control_plane()
            .expect("retire pipeline C2U send owner");
        u2c_send_control
            .try_collect_terminal()
            .expect("collect pipeline U2C send owner")
            .expect("pipeline U2C worker returned send owner")
            .retire_control_plane()
            .expect("retire pipeline U2C send owner");
        if let Err(payload) = pipeline_result {
            std::panic::resume_unwind(payload);
        }
    });
    sequence_anchor.retire_control_plane();
}

mod icmp_overlap;
use icmp_overlap::{IcmpPipelineOverlapV1, exercise_icmp_pipeline_overlap};

fn prove_icmp_complete_pipeline_overlap(paused_c2u: bool, stage: PipelineStage) {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP pipeline client");
    client
        .set_read_timeout(Some(PIPELINE_READINESS_WAIT))
        .expect("set ICMP pipeline client timeout");
    let client_address = client.local_addr().expect("ICMP pipeline client address");
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP pipeline upstream");
    upstream
        .set_read_timeout(Some(PIPELINE_READINESS_WAIT))
        .expect("set ICMP pipeline upstream timeout");
    let upstream_address = upstream
        .local_addr()
        .expect("ICMP pipeline upstream address");
    let mut manager = unconnected_pipeline_manager(SupportedProtocol::ICMP, upstream_address);
    let flow_state = Arc::new(FlowRuntimeStateV1::new());
    let mut client_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let mut upstream_sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow_state);
    let IcmpPipelineState {
        handles,
        cfg,
        session,
        upstream_receive_session,
        client_endpoint,
    } = configure_icmp_pipeline(
        &mut manager,
        &flow_state,
        &mut client_sequences,
        &mut upstream_sequences,
        client_address,
        upstream_address,
    );
    let listener_address = handles.route.listener.listen_local_kernel_addr;
    let upstream_local_address = handles.route.upstream.upstream_local_kernel_addr;
    let shutdown = ShutdownControllerV1::new(2).expect("ICMP pipeline shutdown controller");
    let (startup, control_plane_readiness, c2u_readiness, u2c_readiness) =
        pipeline_readiness_tokens(&shutdown);
    let mut pause =
        TestPipelinePause::arm(paused_c2u, stage).expect("arm complete ICMP pipeline barrier");
    let token = pause.token();
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let mut client_flow_transitions =
        client_flow_transition_lanes_v1(std::slice::from_ref(&flow_state), &control_wake)
            .expect("prepare ICMP pipeline client-flow transition lane");
    let c2u_client_flow_transitions = client_flow_transitions
        .take_worker(0)
        .expect("ICMP pipeline client-flow transition producer");
    let _client_flow_transition_control = client_flow_transitions
        .take_control_plane()
        .expect("ICMP pipeline client-flow transition control owner");
    let mut stale_association_transitions = stale_association_transition_lanes_v1(2, &control_wake)
        .expect("ICMP pipeline stale-association transition lanes");
    let c2u_stale_association_transitions = stale_association_transitions
        .take_worker(0)
        .expect("ICMP pipeline C2U stale-association transition producer");
    let u2c_stale_association_transitions = stale_association_transitions
        .take_worker(1)
        .expect("ICMP pipeline U2C stale-association transition producer");
    let _stale_association_transition_control = stale_association_transitions
        .take_control_plane()
        .expect("ICMP pipeline stale-association transition control owner");
    let mut deferred_controls = deferred_upstream_control_lanes_v1(2, &control_wake)
        .expect("ICMP pipeline deferred-control lanes");
    let c2u_deferred_control = deferred_controls
        .take_worker(0)
        .expect("ICMP pipeline C2U deferred-control producer");
    let u2c_deferred_control = deferred_controls
        .take_worker(1)
        .expect("ICMP pipeline U2C deferred-control producer");
    let _deferred_control_owner = deferred_controls
        .take_control_plane()
        .expect("ICMP pipeline deferred-control owner");
    let mut tx_pool_controls =
        tx_pool_control_lanes_v1(2, &control_wake).expect("ICMP pipeline Tx-pool control lanes");
    let c2u_tx_pool_control = tx_pool_controls
        .take_worker(0)
        .expect("ICMP pipeline C2U Tx-pool control producer")
        .bind_flow_owner(Arc::clone(&flow_state));
    let u2c_tx_pool_control = tx_pool_controls
        .take_worker(1)
        .expect("ICMP pipeline U2C Tx-pool control producer")
        .bind_flow_owner(Arc::clone(&flow_state));
    let _tx_pool_control_owner = tx_pool_controls
        .take_control_plane()
        .expect("ICMP pipeline Tx-pool control owner");
    let mut tx_rollovers =
        tx_rollover_lanes_v1(1, &control_wake).expect("ICMP pipeline Tx rollover lanes");
    let c2u_tx_rollover = tx_rollovers
        .take_worker(0)
        .expect("ICMP pipeline C2U Tx rollover producer");
    let _tx_rollover_owner = tx_rollovers
        .take_control_plane()
        .expect("ICMP pipeline Tx rollover owner");
    let mut sync_payloads = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("ICMP pipeline sync payload lanes");
    let c2u_sync_payload = sync_payloads
        .take_worker(0)
        .expect("ICMP pipeline C2U sync payload endpoint");
    let _sync_payload_owner = sync_payloads
        .take_control_plane()
        .expect("ICMP pipeline sync payload owner");
    let mut recovery_payloads =
        recovery_payload_lanes_v1(1, &control_wake).expect("ICMP pipeline recovery payload lanes");
    let c2u_recovery_payload = recovery_payloads
        .take_client_worker(0)
        .expect("ICMP pipeline C2U recovery endpoint");
    let _recovery_payload_owner = recovery_payloads
        .take_control_plane()
        .expect("ICMP pipeline recovery owner");
    let mut reply_payloads =
        reply_payload_lanes_v1(1, &control_wake).expect("ICMP pipeline reply-payload lanes");
    let u2c_reply_payload = reply_payloads
        .take_worker(0)
        .expect("ICMP pipeline U2C reply-payload endpoint");
    let _reply_payload_owner = reply_payloads
        .take_control_plane()
        .expect("ICMP pipeline reply-payload owner");
    let mut rx_controls =
        rx_control_lanes_v1(1, &control_wake).expect("ICMP pipeline Rx-control lanes");
    let c2u_rx_control = rx_controls
        .take_worker(0)
        .expect("ICMP pipeline C2U Rx-control endpoint");
    let _rx_control_owner = rx_controls
        .take_control_plane()
        .expect("ICMP pipeline Rx-control owner");
    let (c2u_startup, mut c2u_send_control) = prepare_client_startup(
        &mut manager,
        &flow_state,
        &client_sequences,
        &upstream_sequences,
        &cfg,
        &control_wake,
    )
    .expect("prepare ICMP pipeline C2U resources");
    let (u2c_startup, mut u2c_send_control) = prepare_upstream_startup(
        &mut manager,
        &flow_state,
        &client_sequences,
        &upstream_sequences,
        &cfg,
        &control_wake,
    )
    .expect("prepare ICMP pipeline U2C resources");
    let stats = Stats::new(2, false).expect("disabled ICMP pipeline stats");
    let mut c2u_stats = stats.try_recorder(0).expect("ICMP pipeline C2U recorder");
    let mut u2c_stats = stats.try_recorder(1).expect("ICMP pipeline U2C recorder");
    let sequence_anchor = upstream_sequences.worker_capability();
    std::thread::scope(|scope| {
        let cfg_ref = &cfg;
        let flow_state_ref = &flow_state;
        let shutdown_ref = &shutdown;
        let sequence_anchor_ref = &sequence_anchor;
        let c2u = scope.spawn(move || {
            let token_guard = TestPipelineThreadToken::install(token);
            let drained = run_client_to_upstream_thread(
                ClientWorkerContext {
                    t_start: Instant::now(),
                    cfg: cfg_ref,
                    worker_id: 0,
                    flow_lane: FlowReaderLane::new(0),
                    flow_state: flow_state_ref,
                    stats: &mut c2u_stats,
                    sync_schedule: None,
                    sync_custody_storage: Some(
                        crate::net::packet_transaction::SyncCustodyBootstrapV1::for_test(),
                    ),
                    sequence_anchor: sequence_anchor_ref,
                    worker_pair_id: 0,
                    exit_code_set: shutdown_ref,
                    client_flow_transitions: Some(c2u_client_flow_transitions),
                    stale_association_transitions: Some(c2u_stale_association_transitions),
                    deferred_upstream_control: Some(c2u_deferred_control),
                    tx_pool_control: Some(c2u_tx_pool_control),
                    tx_rollover: Some(c2u_tx_rollover),
                    sync_payload: Some(c2u_sync_payload),
                    recovery_payload: Some(c2u_recovery_payload),
                    rx_control: Some(c2u_rx_control),
                    reply_payload: Some(u2c_reply_payload),
                },
                c2u_startup,
                c2u_readiness,
            );
            drained
                .seal_stats(c2u_stats)
                .into_result()
                .expect("ICMP pipeline C2U worker");
            drop(token_guard);
        });
        let u2c = scope.spawn(move || {
            let token_guard = TestPipelineThreadToken::install(token);
            let drained = run_upstream_to_client_thread(
                UpstreamWorkerContext {
                    t_start: Instant::now(),
                    cfg: cfg_ref,
                    worker_id: 1,
                    worker_pair_id: 0,
                    flow_lane: FlowReaderLane::new(1),
                    flow_state: flow_state_ref,
                    stats: &mut u2c_stats,
                    exit_code_set: shutdown_ref,
                },
                u2c_startup,
                u2c_readiness,
                u2c_stale_association_transitions,
                u2c_deferred_control,
                u2c_tx_pool_control,
            );
            drained
                .seal_stats(u2c_stats)
                .into_result()
                .expect("ICMP pipeline U2C worker");
            drop(token_guard);
        });

        let pipeline_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            exercise_icmp_pipeline_overlap(IcmpPipelineOverlapV1 {
                startup,
                control_plane: control_plane_readiness,
                shutdown_ref,
                handles: &handles,
                flow_state: flow_state_ref,
                client_sequences: &client_sequences,
                client_endpoint,
                session,
                upstream_receive_session,
                client: &client,
                upstream: &upstream,
                listener_address,
                upstream_local_address,
                pause: &mut pause,
                paused_c2u,
                stage,
            })
        }));
        pause.release();
        shutdown_ref.request_graceful();
        flow_state_ref.notify_worker_control_plane(WorkerControlWakePermitV1::for_test());
        c2u.join().expect("join complete ICMP pipeline C2U worker");
        u2c.join().expect("join complete ICMP pipeline U2C worker");
        c2u_send_control
            .try_collect_terminal()
            .expect("collect ICMP C2U send owner")
            .expect("ICMP C2U worker returned send owner")
            .retire_control_plane()
            .expect("retire ICMP C2U send owner");
        u2c_send_control
            .try_collect_terminal()
            .expect("collect ICMP U2C send owner")
            .expect("ICMP U2C worker returned send owner")
            .retire_control_plane()
            .expect("retire ICMP U2C send owner");
        let (progressed, paused_completed) = match pipeline_result {
            Ok(result) => result,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        assert!(
            matches!(progressed, Ok(true)),
            "opposite ICMP direction did not forward at {stage:?}: {progressed:?}; fatal={:?}",
            shutdown_ref.primary_fatal_outcome()
        );
        assert!(
            matches!(paused_completed, Ok(true)),
            "paused ICMP direction did not complete at {stage:?}: {paused_completed:?}; fatal={:?}",
            shutdown_ref.primary_fatal_outcome()
        );
    });
    sequence_anchor.retire_control_plane();
}
mod entry_tests;
