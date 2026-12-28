use crate::endpoint::LogicalEndpoint;
use crate::net::packet_headers::ParsedPacketHeaders;
use crate::net::packet_transaction::packet_admission::endpoint_evidence::resolve_source_endpoint;
use crate::net::packet_transaction::packet_admission::transport::DecodedIngressPayloadV1::Plain;
use crate::net::packet_transaction::packet_admission::transport::{
    DecodedIngressIdentityV1, DecodedIngressPacketV1, ReceiveContext, RejectedPacket,
    RejectionReason, TransportAdmission, parsed_transport_has_ip,
};
use socket2::Type;
use std::net::SocketAddr;

pub(super) fn admit_udp_packet<'a>(
    spec: ReceiveContext<'_>,
    payload: &'a [u8],
    socket_source: Option<SocketAddr>,
    parsed: &ParsedPacketHeaders,
    logical_src_id: u16,
    logical_dst_id: u16,
) -> TransportAdmission<'a> {
    if spec.admission.locked_flow.is_some()
        && spec.socket.sock_type == Type::DGRAM
        && let (Some(expected), Some(source)) = (spec.expected_remote(), socket_source)
    {
        if !expected.matches_socket_addr_filter(source) {
            return TransportAdmission::Filtered(RejectedPacket {
                normalized_source: Some(LogicalEndpoint::from_socket_addr(source)),
                actual_dst_id: Some(logical_dst_id),
                reason: RejectionReason::UnexpectedRemotePeer,
            });
        }
        return admit_udp_payload(spec, payload, parsed, logical_dst_id, None);
    }
    let normalized_source = match resolve_source_endpoint(
        spec,
        socket_source,
        parsed,
        logical_src_id,
        logical_dst_id,
    ) {
        Ok(source) => source,
        Err(rejected) => return TransportAdmission::Filtered(rejected),
    };
    if parsed_transport_has_ip(parsed)
        && parsed
            .source_ip()
            .is_some_and(|source| normalized_source.is_some_and(|actual| source != actual.ip()))
    {
        return TransportAdmission::Filtered(RejectedPacket {
            normalized_source,
            actual_dst_id: Some(logical_dst_id),
            reason: RejectionReason::UnexpectedRemotePeer,
        });
    }
    if let (Some(expected), Some(source)) = (spec.expected_remote(), normalized_source)
        && !expected.matches_filter(source)
    {
        return TransportAdmission::Filtered(RejectedPacket {
            normalized_source: Some(source),
            actual_dst_id: Some(logical_dst_id),
            reason: RejectionReason::UnexpectedRemotePeer,
        });
    }
    admit_udp_payload(spec, payload, parsed, logical_dst_id, normalized_source)
}

fn admit_udp_payload<'a>(
    spec: ReceiveContext<'_>,
    payload: &'a [u8],
    parsed: &ParsedPacketHeaders,
    logical_dst_id: u16,
    normalized_source: Option<LogicalEndpoint>,
) -> TransportAdmission<'a> {
    let (payload_start, payload_end) = if spec.socket.sock_type == Type::DGRAM {
        (0, payload.len())
    } else {
        let Some(extent) = parsed.declared_extent(payload) else {
            return TransportAdmission::Filtered(RejectedPacket {
                normalized_source,
                actual_dst_id: Some(logical_dst_id),
                reason: RejectionReason::InvalidPayloadBounds,
            });
        };
        (extent.payload.start, extent.payload.end)
    };
    if payload_start > payload_end || payload_end > payload.len() {
        return TransportAdmission::Filtered(RejectedPacket {
            normalized_source,
            actual_dst_id: Some(logical_dst_id),
            reason: RejectionReason::InvalidPayloadBounds,
        });
    }
    TransportAdmission::Accepted(DecodedIngressPacketV1 {
        normalized_source,
        identity: DecodedIngressIdentityV1::Udp {
            local_destination_id: logical_dst_id,
        },
        seq: 0,
        session_id: None,
        frame: Plain(&payload[payload_start..payload_end]),
        reply_id_negotiation: None,
        allows_control_identity_learning: false,
    })
}
