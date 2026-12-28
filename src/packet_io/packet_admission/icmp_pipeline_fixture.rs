#![cfg(all(test, not(miri)))]

use crate::net::packet_transaction::packet_admission::test_support::set_test_ipv4_receive_length;

use crate::cli::RuntimeConfig;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::net::framing_shim::{
    ICMP_TUNNEL_SHIM_MAX_LEN, IcmpTunnelFrameKind, SessionId, encode_icmp_tunnel_prefix_with_source,
};
use crate::net::packet_headers::ReceiveParserKernel;
use crate::net::packet_transaction::packet_admission::{
    TransportAdmission, admit_packet_with_parsed, admit_transport_packet, client_receive_context,
    upstream_receive_context,
};
use crate::net::payload::build_test_ipv4_icmp_packet;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use pkthere_wire::packet_headers::ReceiveHeaderMode;
use std::net::{Ipv4Addr, SocketAddr};

pub(crate) fn publication_participant(
    manager: &mut crate::net::sock_mgr::SocketManager,
    c2u: bool,
    wake: crate::control_plane::PendingControlWakeProducerV1,
    sequences: [crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1; 2],
) -> (
    crate::net::packet_transaction::WorkerSendPublicationControlV1,
    crate::net::packet_transaction::WorkerSendPublicationParticipantV1,
) {
    use crate::net::packet_transaction::{
        PacketReceiver, WorkerPublishedSendStateV1, WorkerSendCapabilityV1,
        worker_send_publication_v1,
    };
    use crate::net::sock_mgr::ReceiverRole;
    let worker_id = usize::from(!c2u);
    let handles = manager.capture_startup_handles().unwrap();
    let receiver = PacketReceiver::new(
        manager
            .claim_receiver(
                if c2u {
                    ReceiverRole::Listener
                } else {
                    ReceiverRole::Upstream
                },
                worker_id,
            )
            .unwrap(),
        crate::app_runtime::ReceiveWorkspaceDimensionV1::for_test(
            crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1,
        ),
    )
    .unwrap();
    let primary = WorkerSendCapabilityV1::new(c2u, worker_id, &handles).unwrap();
    let [client_sequence, upstream_sequence] = sequences;
    let state = WorkerPublishedSendStateV1::new(
        receiver,
        handles,
        primary,
        None,
        client_sequence,
        upstream_sequence,
    );
    let (control, mut worker) = worker_send_publication_v1(state, wake);
    worker.service_initial_publication().unwrap();
    (control, worker)
}

/// Builds a control request through the real parser and admission path using
/// a manager-produced socket policy. This is admission evidence, not a claim
/// that a kernel receive syscall occurred.
pub(crate) fn admitted_client_request(
    cfg: &RuntimeConfig,
    handles: &WorkerSocketBundleV1,
    flow: &crate::flow_state::FlowRuntimeStateV1,
    packet: &[u8],
    source: SocketAddr,
) -> crate::control_plane::ClientFlowTransitionRequestV1 {
    let snapshot = flow.admission_snapshot();
    let context = client_receive_context(cfg, handles, &snapshot);
    let network = context.socket.parser.parse_network(packet);
    let parsed = context.socket.parser.parse_transport(packet, network);
    let TransportAdmission::Accepted(transport) =
        admit_packet_with_parsed(context, packet, Some(source), &parsed)
    else {
        panic!("actual client transport admission rejected the fixture packet");
    };
    let admitted = admit_transport_packet(true, cfg, context, transport)
        .expect("actual client framing admission");
    let candidate = admitted
        .lock_candidate()
        .expect("initial client lock candidate");
    let authority = crate::net::packet_transaction::ReceiveAuthority::capture_observed(
        handles,
        super::SocketLeg::ClientFacing,
        flow.flow_epoch(),
        0,
        flow.flow_epoch(),
    );
    let identity = super::AdmittedPacketIdentityV1::from_admission(
        true,
        &authority,
        &snapshot.for_packet(candidate.session_id()),
        &admitted,
    );
    let payload = crate::net::payload::BufferedPayload::from_event(&admitted.event, None);
    crate::control_plane::ClientFlowTransitionRequestV1::new(
        crate::endpoint::LogicalEndpoint::from_socket_addr(source),
        candidate,
        0,
        &payload,
        identity,
    )
}

pub(in crate::net::packet_transaction) fn packet(
    destination_id: u16,
    source_id: u16,
    sequence: u16,
    session: SessionId,
    reply: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut shim_storage = [0_u8; ICMP_TUNNEL_SHIM_MAX_LEN];
    let prefix = encode_icmp_tunnel_prefix_with_source(
        IcmpTunnelFrameKind::UserPayload,
        destination_id,
        source_id,
        session,
        None,
        payload.len(),
        &mut shim_storage,
    )
    .expect("encode production ICMP-v3 pipeline prefix");
    let mut packet = Vec::with_capacity(8 + prefix.len() + payload.len());
    let mut header = [
        if reply { 0 } else { 8 },
        0,
        0,
        0,
        (destination_id >> 8) as u8,
        destination_id as u8,
        (sequence >> 8) as u8,
        sequence as u8,
    ];
    let checksum =
        pkthere_wire::checksum::checksum16_header_parts(&header, prefix, payload).to_be_bytes();
    header[2] = checksum[0];
    header[3] = checksum[1];
    packet.extend_from_slice(&header);
    packet.extend_from_slice(prefix);
    packet.extend_from_slice(payload);
    packet
}

pub(in crate::net::packet_transaction) fn receive_packet(
    parser: ReceiveParserKernel,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    icmp: Vec<u8>,
) -> Vec<u8> {
    if parser.mode() != ReceiveHeaderMode::IpHeaderIncluded {
        return icmp;
    }
    let mut packet = build_test_ipv4_icmp_packet(source, destination, &icmp);
    set_test_ipv4_receive_length(&mut packet);
    packet
}

pub(in crate::net::packet_transaction) fn assert_admitted(
    c2u: bool,
    cfg: &RuntimeConfig,
    handles: &WorkerSocketBundleV1,
    snapshot: &FlowAdmissionSnapshot,
    packet: &[u8],
    source: SocketAddr,
) {
    let context = if c2u {
        client_receive_context(cfg, handles, snapshot)
    } else {
        upstream_receive_context(handles, snapshot)
    };
    let network = context.socket.parser.parse_network(packet);
    let parsed = context.socket.parser.parse_transport(packet, network);
    let admitted = admit_packet_with_parsed(context, packet, Some(source), &parsed);
    let TransportAdmission::Accepted(transport) = admitted else {
        panic!("production ICMP pipeline fixture was rejected: {admitted:?}");
    };
    let wire = admit_transport_packet(c2u, cfg, context, transport);
    assert!(
        wire.is_ok(),
        "production ICMP pipeline framing was rejected: {wire:?}"
    );
}
