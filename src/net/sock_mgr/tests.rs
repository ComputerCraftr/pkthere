use super::{ClientFlowUpdate, ManagerError, SocketManager};
use crate::allocation_test_support::count_allocations;
use crate::cli::{IcmpReplyIdRequest, ReresolveMode, SupportedProtocol, TimeoutAction::Drop};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::SequenceResetDirectionV1;
use crate::net::managed_socket::AssociationState;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::sock_mgr::ClientFlowWorkspaceV1;
use crate::net::sock_mgr::PreparedReresolveGroupV1;
use crate::net::sock_mgr::SequencePairResetPublicationV1;
use crate::net::sock_mgr::receiver_slot::ReceiverRole;
use crate::net::sock_mgr::state::{
    ReresolveAction, SocketUpdateKind, decide_listener_reresolve, decide_upstream_reresolve,
};
use crate::worker_support::ReceiveAuthority;
use crate::worker_support::SocketLeg::UpstreamFacing;
use pkthere_socket_policy::v1::{
    IcmpPolicyIntent, ProtocolPolicyIntent, SocketRole, listener_worker_socket_policy,
    resolve_socket_policy_with_protocol_intent,
};
use socket2::{Domain, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub(crate) use crate::net::sock_mgr::manager_helpers::test_fixtures::{
    PreparedSequencePairResetPublicationV1, establish_prepared_client_flow_transaction,
};
pub(super) use crate::net::sock_mgr::manager_helpers::test_fixtures::{
    clear_test_client_flow, establish_test_client_flow, listener_policy_connects_after_lock,
    make_mgr, make_mgr_with_slot, make_mgr_with_slot_and_worker_policy,
    make_mgr_with_slot_worker_policy_and_debug,
    make_mgr_with_slot_worker_policy_debug_and_source_request, set_test_upstream_peer_ids,
};

fn reresolve_for_test(
    manager: &mut SocketManager,
    upstream: Option<SocketAddr>,
) -> Result<super::ReresolveSummary, ManagerError> {
    let preflight = SocketManager::preflight_reresolve_group_with_addresses(
        std::slice::from_mut(manager),
        std::iter::once(0),
        true,
        false,
        None,
        upstream,
    )?;
    SocketManager::begin_reresolve_group_with_preflight(std::slice::from_mut(manager), preflight)?
        .publish()
        .map(|mut summaries| {
            summaries
                .pop()
                .expect("one-manager production transaction must publish one summary")
        })
}

#[test]
fn physical_publication_keeps_flow_admission_closed_until_owner_completion() {
    let mut manager = make_mgr_with_slot(0);
    let flow_state = FlowRuntimeStateV1::new();
    let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_002));
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
    let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate flow workspace");
    let socket_slot = manager.socket_slot();
    let prepared = SocketManager::prepare_client_flow_group(
        &mut workspace,
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        ClientFlowUpdate {
            flow,
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot: socket_slot,
            client,
        },
    )
    .expect("prepare client flow");
    let mut reset = PreparedSequencePairResetPublicationV1::new(&flow_state);
    let mut transaction = flow_state.reserve_client_flow();
    let publication = SocketManager::establish_client_flow_group(
        prepared,
        &mut transaction,
        None,
        SequencePairResetPublicationV1::new(
            SequenceResetDirectionV1::new(
                &reset.client_tx_arena,
                &reset.client_rx_arena,
                &mut reset.client_tx,
                &mut reset.client_rx,
            ),
            None,
            SequenceResetDirectionV1::new(
                &reset.upstream_tx_arena,
                &reset.upstream_rx_arena,
                &mut reset.upstream_tx,
                &mut reset.upstream_rx,
            ),
        ),
    )
    .expect("stage manager and flow publication");
    let updates = publication
        .into_all_publications()
        .expect("retain physical worker bundle");

    assert!(matches!(
        flow_state.try_topology_read(crate::flow_state::FlowReaderLane::new(0)),
        Err(crate::flow_state::FlowTopologyError::Busy)
    ));
    transaction
        .into_staged_worker_publication()
        .expect("seal physical ownership handoff")
        .complete_after_worker_ack()
        .expect("publish visibility after physical ownership handoff");
    let read = flow_state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("reader enters only after the owning completion");
    let snapshot = flow_state
        .admission_snapshot_with_read(&read)
        .expect("read committed packed snapshot");
    assert_eq!(snapshot.client_flow, Some(flow));
    drop(read);
    drop(updates);
}

#[test]
fn same_family_worker_pairs_have_distinct_evidence_slots() {
    let first = make_mgr_with_slot(0).snapshot_state();
    let second = make_mgr_with_slot(1).snapshot_state();

    for (first_key, second_key) in [
        (first.listen_evidence_key, second.listen_evidence_key),
        (first.upstream_evidence_key, second.upstream_evidence_key),
    ] {
        assert_eq!(first_key.process_id, second_key.process_id);
        assert_eq!(first_key.role, second_key.role);
        assert_eq!(first_key.domain, second_key.domain);
        assert_eq!(first_key.generation, second_key.generation);
        assert_eq!(first_key.socket_slot, 0);
        assert_eq!(second_key.socket_slot, 1);
        assert_ne!(first_key, second_key);
    }
}

#[test]
fn replacement_preserves_socket_slot_and_advances_generation() {
    let mut mgr = make_mgr_with_slot(4);
    let before_state = mgr.snapshot_state();
    let before = before_state.upstream_evidence_key;
    let original_target_guard =
        UdpSocket::bind(before_state.upstream_remote_filter.to_socket_addr())
            .expect("retain the original upstream target address during replacement");
    let replacement = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind replacement upstream");
    let replacement_addr = replacement.local_addr().expect("replacement upstream addr");

    let handles = reresolve_for_test(&mut mgr, Some(replacement_addr))
        .expect("UDP replacement")
        .handles;

    assert_eq!(handles.route.upstream.evidence_key.socket_slot, 4);
    assert_eq!(
        handles.route.upstream.evidence_key.generation,
        before.generation + 1
    );
    drop(original_target_guard);
}

#[test]
#[doc = "pkthere-allocation-supplement|udp-reconnect-source-port-v1"]
fn reconnect_preserves_required_udp_source_port_or_replaces_the_socket() {
    let reservation = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("reserve explicit UDP source port");
    let requested_port = reservation
        .local_addr()
        .expect("reserved UDP source address")
        .port();
    drop(reservation);

    let mut mgr = make_mgr_with_slot_worker_policy_debug_and_source_request(
        7,
        listener_worker_socket_policy(2, false),
        false,
        IcmpReplyIdRequest::Fixed(requested_port),
    );
    let before = mgr.test_handle_snapshot();
    let before_generation = before.route.upstream.evidence_key.generation;
    assert_eq!(
        before.route.upstream.upstream_local_kernel_addr.port(),
        requested_port
    );
    drop(before);

    let replacement_peer = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind replacement peer");
    let replacement_peer_addr = replacement_peer
        .local_addr()
        .expect("replacement peer address");
    let preflight = SocketManager::preflight_reresolve_group_with_addresses(
        std::slice::from_mut(&mut mgr),
        std::iter::once(0),
        true,
        false,
        None,
        Some(replacement_peer_addr),
    )
    .expect("preallocate fixed-source replacement");
    let (published, allocations) = count_allocations(|| {
        SocketManager::begin_reresolve_group_with_preflight(
            std::slice::from_mut(&mut mgr),
            preflight,
        )
        .and_then(PreparedReresolveGroupV1::publish)
    });
    let mut published = published.expect("reconnect or recover with replacement");
    let summary = published
        .pop()
        .expect("single-manager replacement publishes one summary");
    assert_eq!(
        allocations, 0,
        "fixed-source replacement allocated after topology admission closed"
    );

    assert_eq!(
        summary
            .handles
            .route
            .upstream
            .upstream_local_kernel_addr
            .port(),
        requested_port,
        "a required local UDP source port must survive the topology update"
    );
    assert_eq!(summary.upstream_update, SocketUpdateKind::Replaced);
    assert_eq!(
        summary.handles.route.upstream.evidence_key.generation,
        before_generation + 1
    );
}

#[test]
fn handle_snapshot_observes_raced_updates() {
    let mut mgr = make_mgr();
    let flow_state = FlowRuntimeStateV1::new();
    let mut cached = mgr.test_handle_snapshot();

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33333);
    establish_test_client_flow(
        &mut mgr,
        &flow_state,
        ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(addr)),
        SocketLegFlow::empty(),
        addr,
    )
    .expect("establish client flow");
    clear_test_client_flow(&mut mgr, &flow_state).expect("clear client flow");

    assert_ne!(
        cached.route.version,
        mgr.test_handle_snapshot().route.version
    );
    cached = mgr.test_handle_snapshot();
    assert_eq!(
        cached.route.version,
        mgr.test_handle_snapshot().route.version
    );
    assert_eq!(cached.route.listener.flow, None);
    assert!(!cached.listener_connected());
}

#[test]
fn cached_handles_keep_immutable_metadata_and_share_socket_association() {
    let mut mgr = make_mgr();
    let connects_after_lock = listener_policy_connects_after_lock(&mgr);
    let flow_state = FlowRuntimeStateV1::new();
    let old = mgr.test_handle_snapshot();
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33333);

    establish_test_client_flow(
        &mut mgr,
        &flow_state,
        ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client)),
        SocketLegFlow::empty(),
        client,
    )
    .expect("establish client flow");
    let fresh = mgr.test_handle_snapshot();

    assert!(old.route.listener != fresh.route.listener);
    assert_eq!(old.route.listener.flow, None);
    assert_eq!(old.listener_connected(), connects_after_lock);
    assert_eq!(
        fresh.route.listener.flow,
        Some(ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(
            client
        )))
    );
    assert_eq!(fresh.listener_connected(), connects_after_lock);
    assert_eq!(
        old.route.listener.evidence_key,
        fresh.route.listener.evidence_key
    );
}

#[test]
fn listener_reresolve_uses_logical_endpoint_refresh_rules() {
    let prev = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7777),
        8888,
    );
    let resolved = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 1234);
    let (fresh, action) = decide_listener_reresolve(prev, resolved);

    assert_eq!(action, ReresolveAction::ReplaceSocket);
    assert_eq!(fresh.id(), 8888);
    assert_eq!(fresh.ip(), resolved.ip());
}

#[test]
#[doc = "pkthere-evidence|reresolve-publication-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::tests::preflighted_reresolve_publication_allocates_nothing_after_gate_closure"]
#[doc = "pkthere-allocation-supplement|reresolve-publication-gate-v1"]
fn preflighted_reresolve_publication_allocates_nothing_after_gate_closure() {
    let mut manager = make_mgr_with_slot(0);
    let preflight = SocketManager::preflight_reresolve_group_with_addresses(
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        false,
        false,
        None,
        None,
    )
    .expect("preallocate re-resolution transaction");

    let (summaries, allocations) = count_allocations(|| {
        SocketManager::begin_reresolve_group_with_preflight(
            std::slice::from_mut(&mut manager),
            preflight,
        )
        .and_then(PreparedReresolveGroupV1::publish)
    });
    assert_eq!(
        allocations, 0,
        "preflighted re-resolution allocated after publication gates closed"
    );
    assert_eq!(
        summaries.expect("publish preflighted re-resolution").len(),
        1
    );
}

#[test]
fn unconnected_client_flow_publishes_metadata_without_socket_association() {
    let mut mgr = make_mgr_with_slot_worker_policy_and_debug(
        0,
        listener_worker_socket_policy(2, false),
        true,
    );
    let flow_state = FlowRuntimeStateV1::new();
    let before = mgr.test_handle_snapshot().route.version;
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33334);
    let key = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));

    let published =
        establish_test_client_flow(&mut mgr, &flow_state, key, SocketLegFlow::empty(), client)
            .expect("establish an explicitly unconnected client flow");
    let handles = mgr.test_handle_snapshot();

    assert_eq!(published.get(), before.get() + 1);
    assert_eq!(handles.route.listener.flow, Some(key));
    assert!(!handles.listener_connected());
}

#[test]
fn rejected_client_transaction_preserves_existing_flow_and_version() {
    let mut mgr = make_mgr();
    let connects_after_lock = listener_policy_connects_after_lock(&mgr);
    let flow_state = FlowRuntimeStateV1::new();
    let first_client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33335);
    let first_key = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(first_client));
    let first_version = establish_test_client_flow(
        &mut mgr,
        &flow_state,
        first_key,
        SocketLegFlow::empty(),
        first_client,
    )
    .expect("establish connected client flow");
    let rejected_client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33336);
    let rejected_key = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(rejected_client));
    assert!(
        establish_test_client_flow(
            &mut mgr,
            &flow_state,
            rejected_key,
            SocketLegFlow::empty(),
            rejected_client,
        )
        .is_err()
    );
    let handles = mgr.test_handle_snapshot();
    assert_eq!(handles.route.version, first_version);
    assert_eq!(handles.route.listener.flow, Some(first_key));
    assert_eq!(handles.listener_connected(), connects_after_lock);
}

#[test]
fn replacement_resets_association_epoch_and_advances_socket_generation() {
    let mut mgr = make_mgr_with_slot(5);
    let flow_state = FlowRuntimeStateV1::new();
    let mut receiver = mgr
        .claim_receiver(ReceiverRole::Upstream, 1)
        .expect("claim upstream receiver")
        .activate()
        .expect("activate upstream receiver");
    let old_handles = mgr.test_handle_snapshot();
    let authority = ReceiveAuthority::capture_observed(
        &old_handles,
        UpstreamFacing,
        flow_state.flow_epoch(),
        receiver.generation(),
        receiver.topology_epoch(),
    );
    let before = mgr.snapshot_state().upstream_evidence_key;
    let replacement = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        .expect("bind IPv6 replacement upstream");
    let replacement_addr = replacement.local_addr().expect("IPv6 replacement address");

    let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind receiver wake socket");
    let result = std::thread::scope(|scope| {
        let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
        let mgr = &mut mgr;
        scope.spawn(move || {
            result_tx
                .send(reresolve_for_test(mgr, Some(replacement_addr)))
                .expect("publish re-resolution result");
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut descriptor_serviced = false;
        loop {
            match result_rx.try_recv() {
                Ok(result) => break result.expect("replace upstream socket across families"),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!(
                        "re-resolution worker exited without a result; descriptor_serviced={descriptor_serviced}"
                    );
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            assert!(
                std::time::Instant::now() < deadline,
                "re-resolution did not complete after receiver publication service"
            );
            let prepared = match receiver.prepare_for_flow_admission() {
                Ok(prepared) => prepared,
                Err(error) if descriptor_publication_is_transitioning(&error) => {
                    descriptor_serviced = true;
                    continue;
                }
                Err(error) => panic!("prepare upstream receiver during replacement: {error}"),
            };
            if !descriptor_serviced {
                // A serving worker returns to its nonblocking loop while admission is closed.
                drop(prepared);
                std::thread::yield_now();
                continue;
            }
            match receiver.wait_until_readable_or_wake(prepared, &wake, Duration::from_millis(5)) {
                Ok(readiness) => drop(readiness),
                Err(error) if descriptor_publication_is_transitioning(&error) => {}
                Err(error) => panic!("service upstream receiver during replacement: {error}"),
            }
        }
    });

    assert_eq!(
        result.upstream_update,
        SocketUpdateKind::ReplacedCrossFamily
    );
    assert_eq!(result.handles.route.upstream.evidence_key.generation, 2);
    assert_eq!(result.handles.route.upstream.evidence_key.socket_slot, 5);
    assert_ne!(result.handles.route.upstream.evidence_key, before);
    let replacement_association = result.handles.io.upstream_sock.association();
    assert!(
        matches!(
            replacement_association,
            AssociationState::Connected { epoch: 1, .. }
        ),
        "replacement association was {replacement_association:?}"
    );
    assert!(
        !authority.matches(
            &result.handles,
            crate::worker_support::SocketLeg::UpstreamFacing,
            flow_state.flow_epoch(),
            mgr.receiver_generation(ReceiverRole::Upstream),
        ),
        "upstream replacement must invalidate pre-commit receive authority"
    );
    let (result, retired) = receiver.retire().into_parts();
    if let Some(retired) = retired {
        retired
            .retire_control_plane()
            .expect("retire returned upstream receiver publication");
    }
    result.expect("retire replaced upstream receiver");
}

#[test]
fn snapshot_preserves_role_specific_identity_names() {
    let mgr = make_mgr();
    let snapshot = mgr.snapshot_state();

    assert_eq!(snapshot.listener_flow, SocketLegFlow::empty());
    assert_eq!(snapshot.client_proto, SupportedProtocol::UDP);
    assert_eq!(snapshot.upstream_proto, SupportedProtocol::UDP);
    assert_ne!(snapshot.listen_local_filter.id(), 0);
    assert_ne!(snapshot.upstream_remote_filter.id(), 0);
    assert_eq!(
        snapshot.listener_connected,
        snapshot.listen_policy.reuse.starts_connected()
    );
    assert_eq!(
        snapshot.upstream_connected,
        snapshot.upstream_policy.reuse.starts_connected()
    );
}

#[test]
fn upstream_peer_update_applies_source_id_when_reply_id_is_unchanged() {
    let mut mgr = make_mgr();
    let v0 = mgr.test_handle_snapshot().route.version;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    {
        let up = &mut mgr.upstream_state;
        up.upstream_remote_filter = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 9999);
        up.upstream_flow = SocketLegFlow::new(
            Some(FlowTuple::new(
                LogicalEndpoint::new(ip, 9999),
                LogicalEndpoint::new(ip, 40001),
            )),
            Some(FlowTuple::new(
                LogicalEndpoint::new(ip, 40000),
                LogicalEndpoint::new(ip, 9999),
            )),
        );
    }

    let topology_epoch = mgr.test_handle_snapshot().io.upstream_sock.topology_epoch();
    let update = set_test_upstream_peer_ids(&mut mgr, topology_epoch, 7777, 9999)
        .expect("publish upstream peer IDs");
    assert_ne!(update.handles.route.version, v0);
    let handles = mgr.test_handle_snapshot();
    assert_eq!(handles.route.upstream.upstream_remote_filter.id(), 9999);
    assert_eq!(
        handles
            .route
            .upstream
            .upstream_flow
            .inbound
            .expect("inbound flow")
            .src
            .id(),
        7777
    );
    assert_eq!(
        handles
            .route
            .upstream
            .upstream_flow
            .outbound
            .expect("outbound flow")
            .dst
            .id(),
        9999
    );
}

#[test]
fn upstream_peer_id_no_op_returns_one_coherent_snapshot_without_incrementing() {
    let mut mgr = make_mgr();
    let before = mgr.test_handle_snapshot();
    let source_id = before
        .route
        .upstream
        .upstream_flow
        .inbound
        .expect("initial inbound flow")
        .src
        .id();
    let reply_id = before.route.upstream.upstream_remote_filter.id();

    let update = set_test_upstream_peer_ids(
        &mut mgr,
        before.io.upstream_sock.topology_epoch(),
        source_id,
        reply_id,
    )
    .expect("no-op upstream peer IDs");

    assert_eq!(update.handles.route.version, before.route.version);
    assert_eq!(
        update.handles.route.upstream.upstream_remote_filter,
        before.route.upstream.upstream_remote_filter
    );
}

#[test]
fn upstream_same_family_connected_uses_policy_authorized_replacement() {
    let prev = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444),
        5555,
    );
    let resolved = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 9999);
    let policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        Drop,
        false,
        Domain::IPV4,
    );
    let (fresh, action) = decide_upstream_reresolve(prev, resolved, true, policy);

    assert_eq!(fresh.id(), 5555);
    assert_eq!(fresh.ip(), resolved.ip());
    assert_eq!(action, ReresolveAction::ReplaceSocket);
}

#[test]
fn upstream_raw_same_family_change_falls_back_to_replace() {
    let prev = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444),
        5555,
    );
    let resolved = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 9999);
    let policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        ProtocolPolicyIntent::Icmp(IcmpPolicyIntent::default()),
        Type::RAW,
        Drop,
        false,
        Domain::IPV4,
    );
    let (_, action) = decide_upstream_reresolve(prev, resolved, true, policy);

    assert_eq!(action, ReresolveAction::ReplaceSocket);
}

#[test]
fn upstream_unconnected_same_family_change_only_updates_metadata() {
    let prev = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444),
        5555,
    );
    let resolved = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 9999);
    let policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        Drop,
        true,
        Domain::IPV4,
    );
    let (_, action) = decide_upstream_reresolve(prev, resolved, false, policy);

    assert_eq!(action, ReresolveAction::UpdateMetadataOnly);
}

#[test]
fn reresolve_mode_side_gating_is_complete() {
    for (mode, expect_upstream, expect_listen) in [
        (ReresolveMode::None, false, false),
        (ReresolveMode::Upstream, true, false),
        (ReresolveMode::Listen, false, true),
        (ReresolveMode::Both, true, true),
    ] {
        assert_eq!(mode.allow_upstream(), expect_upstream);
        assert_eq!(mode.allow_listen(), expect_listen);
    }
}

#[test]
fn socket_manager_reresolve_respects_side_gating() {
    let mut mgr = make_mgr();
    mgr.listen_target = String::from("invalid-listen-target.invalid:1");
    mgr.upstream_target = String::from("invalid-upstream-target.invalid:1");
    let mut reresolve = |mode: ReresolveMode| {
        let preflight = SocketManager::preflight_reresolve_group_with_addresses(
            std::slice::from_mut(&mut mgr),
            std::iter::once(0),
            mode.allow_upstream(),
            mode.allow_listen(),
            None,
            None,
        )?;
        SocketManager::begin_reresolve_group_with_preflight(
            std::slice::from_mut(&mut mgr),
            preflight,
        )
        .and_then(PreparedReresolveGroupV1::publish)
    };

    assert!(
        reresolve(ReresolveMode::None).is_ok(),
        "none must skip both invalid targets"
    );
    assert!(
        reresolve(ReresolveMode::Upstream).is_err(),
        "upstream mode must attempt only the invalid upstream target"
    );
    assert!(
        reresolve(ReresolveMode::Listen).is_err(),
        "listen mode must attempt only the invalid listen target"
    );
    assert!(
        reresolve(ReresolveMode::Both).is_err(),
        "both mode must attempt at least one invalid target"
    );
}
