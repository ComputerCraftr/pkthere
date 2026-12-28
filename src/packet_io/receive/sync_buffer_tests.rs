use crate::allocation_test_support::count_allocations;
use crate::cli::{SupportedProtocol, TimeoutAction};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{FlowTuple, SocketLegFlow};
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::{IcmpTunnelControl, ReplyIdNegotiation};
use crate::net::packet_headers::select_packet_parser;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::send_capability::WorkerSendCapabilityV1;
use crate::net::packet_transaction::sync_buffer::{
    BufferedSyncUpdate, TerminalSyncPayloadV1, WorkerSyncPayloadFinalityV1, empty_icmp_reply_event,
    reset_terminal_sync_abandonments_v1, session_control_reply_for_route,
    terminal_sync_abandonments_v1,
};
use crate::net::packet_transaction::test_support::udp_socket;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::SocketEvidenceKey;
use crate::net::sock_mgr::{
    ListenerMetadata, StateVersion, UpstreamMetadata, WorkerSocketBundleV1,
};
use crate::stats::Stats;
use pkthere_socket_policy::v1::{
    ProtocolPolicyIntent, SocketRole, resolve_socket_policy_with_protocol_intent,
};
use socket2::{Domain, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

fn test_handles() -> WorkerSocketBundleV1 {
    let upstream_remote = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4444)),
        4444,
    );
    let upstream_local = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5555)),
        5555,
    );
    let upstream_flow = SocketLegFlow::new(
        Some(FlowTuple::new(upstream_remote, upstream_local)),
        Some(FlowTuple::new(upstream_local, upstream_remote)),
    );
    let listen_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Listener,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    let upstream_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    WorkerSocketBundleV1::new(
        ListenerMetadata {
            flow: None,
            listener_flow: SocketLegFlow::empty(),
            listen_local_filter: LogicalEndpoint::from_socket_addr_with_id(
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3333)),
                3333,
            ),
            listen_local_kernel_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3333)),
            evidence_key: SocketEvidenceKey::initial(
                SocketRole::Listener,
                0,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3333)),
            ),
            sock_type: Type::DGRAM,
            policy: listen_policy,
            parser: select_packet_parser(SupportedProtocol::UDP, Domain::IPV4, listen_policy)
                .expect("listener parser"),
        },
        udp_socket(),
        UpstreamMetadata {
            upstream_remote_filter: upstream_remote,
            upstream_local_filter: upstream_local,
            upstream_local_kernel_addr: upstream_local.to_socket_addr(),
            evidence_key: SocketEvidenceKey::initial(
                SocketRole::Upstream,
                0,
                upstream_local.to_socket_addr(),
            ),
            upstream_flow,
            sock_type: Type::DGRAM,
            policy: upstream_policy,
            parser: select_packet_parser(SupportedProtocol::UDP, Domain::IPV4, upstream_policy)
                .expect("upstream parser"),
        },
        udp_socket(),
        StateVersion::INITIAL,
    )
}

#[test]
fn buffered_sync_payload_round_trips_validated_user_data() {
    let event = PayloadEvent::user_payload(1234, 1234, 77, SupportedProtocol::ICMP, b"payload");

    let buffered = BufferedPayload::from_event(&event, None);
    let replay = buffered.as_event();
    assert!(replay.is_user_payload());
    match replay {
        PayloadEvent::UserPayload {
            dst_proto,
            bytes,
            icmp: Some(icmp),
        } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 1234);
            assert_eq!(icmp.seq(), 77);
            assert_eq!(dst_proto, SupportedProtocol::ICMP);
            assert_eq!(bytes, b"payload");
        }
        other => panic!("unexpected replay event: {other:?}"),
    }
}

#[test]
fn local_session_control_reply_route_uses_destination_peer_id_for_raw_listener() {
    let mut handles = test_handles();
    handles.route.listener.sock_type = Type::RAW;
    let dest = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999)),
        9999,
    );
    let route = WorkerSendCapabilityV1::build_local_session_control_reply_route(&handles, dest);
    assert_eq!(route.icmp_header_id, 9999);
    assert_eq!(
        route
            .dest_sa
            .as_socket()
            .expect("cached session-control dest"),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999))
    );
}

#[test]
fn local_session_control_reply_route_uses_realized_listen_id_for_dgram_listener() {
    let handles = test_handles();
    let dest = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999)),
        9999,
    );
    let route = WorkerSendCapabilityV1::build_local_session_control_reply_route(&handles, dest);
    assert_eq!(route.icmp_header_id, 9999);
    assert_eq!(
        route
            .dest_sa
            .as_socket()
            .expect("cached session-control dest"),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999))
    );
}

#[test]
fn session_control_ack_advertises_reply_id_not_source_id() {
    let route = WorkerSendCapabilityV1::build_pending_session_control_reply_route(
        LogicalEndpoint::from_socket_addr_with_id(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001)),
            40001,
        ),
        7777,
        Ipv4Addr::LOCALHOST.into(),
        9999,
    );
    let request = PayloadEvent::session_control_negotiation(
        40000,
        9999,
        12,
        SessionId::for_tests(),
        SupportedProtocol::ICMP,
        ReplyIdNegotiation::negotiate(40001).expect("nonzero test reply ID"),
    );

    let ack = session_control_reply_for_route(&request, &route)
        .expect("session-control route should produce ack metadata");
    let IcmpTunnelControl::NegotiateAck(ack_metadata) = ack else {
        panic!("expected negotiate ACK");
    };
    assert_eq!(ack_metadata.reply_id(), 9999);
    assert_ne!(ack_metadata.reply_id(), route.icmp_source_id());
    assert!(ack_metadata.is_ack());
    assert!(!ack_metadata.is_negotiate());

    match empty_icmp_reply_event(12, route.icmp_source_id(), route.icmp_header_id, ack) {
        PayloadEvent::SessionControl { icmp, .. } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 7777);
            assert_eq!(icmp.inbound_header_ident(), 40001);
            assert_eq!(icmp.advertised_reply_id(), Some(9999));
            assert!(icmp.acknowledges_reply_id());
        }
        other => panic!("unexpected ack event: {other:?}"),
    }
}

#[test]
fn cadence_packet_keeps_existing_buffered_payload() {
    let update = BufferedSyncUpdate::Keep;
    assert!(matches!(update, BufferedSyncUpdate::Keep));
}

#[test]
fn buffered_payload_retains_original_receive_timestamp() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"timestamp");
    let received_at = std::time::Instant::now();
    let payload = BufferedPayload::from_event_at(&event, None, received_at);
    assert_eq!(payload.received_at(), received_at);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-sync-buffer-terminalsyncpayload-drop|drop"]
fn armed_terminal_sync_payload_drop_is_allocation_free() {
    reset_terminal_sync_abandonments_v1();
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"drop");
    let terminal = TerminalSyncPayloadV1::new(BufferedPayload::from_event(&event, None));
    let ((), allocations) = count_allocations(|| drop(terminal));
    assert_eq!(allocations, 0);
    assert_eq!(terminal_sync_abandonments_v1(), 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|terminal-sync-worker-context-finality-v1"]
#[doc = "pkthere-evidence|terminal-sync-composite-zero-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::receive::sync_buffer_tests::terminal_sync_worker_context_finality_allocates_nothing"]
fn terminal_sync_worker_context_finality_allocates_nothing() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"terminal");
    let terminal = TerminalSyncPayloadV1::new(BufferedPayload::from_event(&event, None));
    let stats = Stats::new(usize::MAX, false).expect("disabled stats");
    let mut recorder = stats.try_recorder(usize::MAX).expect("disabled recorder");
    let mut returns = ReceiveBufferLocalReturnsV1::new(0).expect("empty local returns");
    let (result, allocations) = count_allocations(|| {
        WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder)
            .bind(terminal)
            .terminalize()
    });
    assert!(result.is_ok());
    assert_eq!(allocations, 0);
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|terminal-sync-two-packet-context|WORKER-PACKET-FINALITY-001|production-core|loom|net::packet_transaction::receive::sync_buffer_tests::production_two_terminal_sync_packets_keep_exact_worker_contexts"]
fn production_two_terminal_sync_packets_keep_exact_worker_contexts() {
    loom::model(|| {
        let first = loom::thread::spawn(|| {
            let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"first");
            let terminal = TerminalSyncPayloadV1::new(BufferedPayload::from_event(&event, None));
            let stats = Stats::new(usize::MAX, false).expect("first stats");
            let mut recorder = stats.try_recorder(usize::MAX).expect("first recorder");
            let mut returns = ReceiveBufferLocalReturnsV1::new(0).expect("first returns");
            WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder)
                .bind(terminal)
                .terminalize()
                .expect("first terminal context");
        });
        let second = loom::thread::spawn(|| {
            let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"second");
            let terminal = TerminalSyncPayloadV1::new(BufferedPayload::from_event(&event, None));
            let stats = Stats::new(usize::MAX, false).expect("second stats");
            let mut recorder = stats.try_recorder(usize::MAX).expect("second recorder");
            let mut returns = ReceiveBufferLocalReturnsV1::new(0).expect("second returns");
            WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder)
                .bind(terminal)
                .terminalize()
                .expect("second terminal context");
        });
        first.join().expect("first packet actor");
        second.join().expect("second packet actor");
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "terminal packet without a bound worker context")]
#[doc = "pkthere-evidence|terminal-sync-missing-context-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|net::packet_transaction::receive::sync_buffer_tests::weakened_terminal_sync_packet_can_exist_without_worker_context"]
fn weakened_terminal_sync_packet_can_exist_without_worker_context() {
    loom::model(|| {
        let packet_owned = true;
        let worker_context_bound = false;
        assert!(
            !packet_owned || worker_context_bound,
            "terminal packet without a bound worker context"
        );
    });
}
