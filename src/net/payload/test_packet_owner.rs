#![cfg(test)]

use super::{
    BufferedPayload, PacketSendOwnerV1, PacketSendTransactionV1, PacketStatsFrontierSourceV1,
    PayloadEvent,
};
use crate::authority::OperationId::RefcountClone;
use crate::authority::audited_operation;
use crate::cli::default_icmp_ready_session_target;
use crate::cli::{
    DebugBehavior, DebugLogs, IcmpReplyIdRequest, ListenMode, ReresolveMode, RuntimeConfig,
    RuntimeOptions, SupportedProtocol, TimeoutAction, WorkerFlowMode,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple};
use crate::net::framing_shim::{
    ICMP_TUNNEL_SHIM_MAX_LEN, IcmpTunnelFrameKind, ReplyIdNegotiation, SessionId,
    encode_icmp_tunnel_prefix_with_source,
};
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, activate_receive_session_for_test, publish_outbound_request_through,
};
use crate::net::payload::BufferedBytesV1::Shared;
use crate::net::payload::BufferedEvent::UserPayload;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::PacketStatsFrontierV1;
use crate::net::payload::PacketStatsObligationV1;
use crate::net::payload::packet_send_owner_seal::Sealed;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::Stats;
use crate::stats::StatsBootstrapV1;
use crate::stats::StatsReceivedPacketV1;
use crate::stats::StatsRecorder;
use crate::worker_support::WirePacketRejection::Filtered;
use crate::worker_support::WirePacketRejection::ReceiveNoise;
use crate::worker_support::admission_test_support::{icmp_wire_spec, synthetic_receive_context};
use crate::worker_support::{RejectionReason, SocketLeg, admit_wire_packet};
use pkthere_socket_policy::v1::{
    PeerSourceRequirement, ProtocolIdRequirement, ReceiveEvidencePolicy,
};
use socket2::Type;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

#[must_use]
pub(crate) struct RetainedPacketStatsOwnerV1 {
    pub(crate) physical_owner: std::sync::Arc<()>,
}

impl Sealed for RetainedPacketStatsOwnerV1 {}

impl super::PacketSendOwnerV1 for RetainedPacketStatsOwnerV1 {
    fn packet_event(&self) -> super::PayloadEvent<'_> {
        PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained")
    }

    fn into_packet_stats_obligation(self) -> super::PacketStatsObligationV1<Self> {
        PacketStatsObligationV1::bind(self, PacketStatsFrontierV1::untracked_for_test())
    }

    fn restore_packet_stats_frontier(self, frontier: super::PacketStatsFrontierV1) -> Self {
        terminalize_untracked_frontier_for_test(frontier);
        self
    }
}

pub(crate) fn terminalize_untracked_frontier_for_test(mut frontier: super::PacketStatsFrontierV1) {
    if frontier.received.is_some() {
        fatal_invariant_or_shutdown_static(
            "tracked frontier cannot enter the untracked test terminal",
        );
    }
    if let Some(finality) = frontier.send_finality.take() {
        drop(finality);
    }
}

pub(crate) fn buffered_payload_with_probe() -> (BufferedPayload, std::sync::Arc<[u8]>) {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained payload");
    let payload = BufferedPayload::from_event(&event, None);
    let UserPayload {
        bytes: Shared(bytes),
        ..
    } = &payload.event
    else {
        panic!("test buffering did not retain shared packet bytes");
    };
    let clone_operation = audited_operation(RefcountClone);
    let probe = std::sync::Arc::clone(bytes);
    clone_operation.terminal_release();
    (payload, probe)
}

pub(crate) fn enabled_stats() -> (Stats, StatsRecorder) {
    let StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator: _aggregator,
    } = Stats::bootstrap(1, true).expect("bootstrap production stats owners");
    let recorder = stats
        .take_recorder(&mut recorders, 0)
        .expect("claim exact stats producer");
    (stats, recorder)
}

pub(crate) fn tracked_frontier(
    recorder: &mut StatsRecorder,
    received_at: Instant,
) -> super::PacketStatsFrontierV1 {
    let reservation = recorder.reserve_receive();
    recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish exact receive frontier")
        .into_packet_stats_frontier()
}

pub(crate) fn test_icmp_echo_header(logical_dst_id: u16, seq: u16, is_req: bool) -> [u8; 8] {
    let mut hdr = [0; 8];
    hdr[0] = if is_req { 8 } else { 0 };
    hdr[4..6].copy_from_slice(&logical_dst_id.to_be_bytes());
    hdr[6..8].copy_from_slice(&seq.to_be_bytes());
    hdr
}

pub(crate) fn test_config(
    listen_proto: SupportedProtocol,
    upstream_proto: SupportedProtocol,
) -> RuntimeConfig {
    RuntimeConfig {
        listen: LogicalEndpoint::from_socket_addr_with_id(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001)),
            1001,
        ),
        listener_source_id_request: IcmpReplyIdRequest::Default,
        listener_reply_id_request: IcmpReplyIdRequest::Default,
        listen_proto,
        listen_mode: ListenMode::Fixed,
        listen_str: String::from("test-listen"),
        upstream: LogicalEndpoint::from_socket_addr_with_id(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4321)),
            4321,
        ),
        upstream_source_id_request: IcmpReplyIdRequest::Default,
        upstream_reply_id_request: IcmpReplyIdRequest::Default,
        upstream_proto,
        upstream_str: String::from("test-upstream"),
        options: RuntimeOptions {
            workers: 1,
            worker_flow_mode: WorkerFlowMode::SharedFlow,
            timeout_secs: 10,
            icmp_handshake_timeout_secs: 10,
            on_timeout: TimeoutAction::Drop,
            stats_interval_mins: 0,
            max_payload: 1500,
            icmp_sync_pps:
                pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            icmp_ready_publication_gap_max_ms: 10_250,
            buffered_datagram_freshness_ms: 10_000,
            icmp_ready_session_target: default_icmp_ready_session_target(),
            reresolve_secs: 0,
            reresolve_mode: ReresolveMode::Upstream,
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

pub(crate) fn test_sequence_state() -> IcmpSequenceArenaOwnerV1 {
    let state = IcmpSequenceArenaOwnerV1::new();
    activate_receive_session_for_test(&state, SessionId::for_tests());
    state
}

pub(crate) fn publish_through(state: &IcmpSequenceArenaOwnerV1, sequence: u16) {
    publish_outbound_request_through(state, SessionId::for_tests(), sequence);
}

pub(crate) fn validate_payload<'a>(
    c2u: bool,
    cfg: &RuntimeConfig,
    buf: &'a [u8],
    locked_icmp_remote_source_id: Option<u16>,
    is_locked: bool,
) -> Result<PayloadEvent<'a>, RejectionReason> {
    const DEFAULT_REMOTE_SOURCE_ID: u16 = 0x2002;
    let mut expected_local_id = 1001;
    let mut logical_src_id = match locked_icmp_remote_source_id {
        Some(id) => id,
        None => DEFAULT_REMOTE_SOURCE_ID,
    };

    let proto = if c2u {
        cfg.listen_proto
    } else {
        cfg.upstream_proto
    };
    let role = if c2u {
        SocketLeg::ClientFacing
    } else {
        SocketLeg::UpstreamFacing
    };
    let mut spec = if proto == SupportedProtocol::ICMP {
        let mut spec = icmp_wire_spec(None, None);
        spec.socket.role = role;
        spec
    } else {
        synthetic_receive_context(
            role,
            proto,
            Type::DGRAM,
            ReceiveEvidencePolicy {
                peer_source: PeerSourceRequirement::SourceMetadata,
                protocol_id: ProtocolIdRequirement::None,
            },
            None,
            None,
            None,
        )
    };

    if proto == SupportedProtocol::ICMP && !buf.is_empty() && buf.len() >= 8 {
        let network = spec.socket.parser.parse_network(buf);
        let parsed = spec.socket.parser.parse_transport(buf, network);
        if let Some(icmp) = parsed.icmp {
            expected_local_id = icmp.identity.destination_id;
            if let Some(source_id) = icmp.identity.source_id {
                logical_src_id = source_id;
            }
        }
    }

    if let Some(icmp) = spec.socket.policy.icmp.as_mut() {
        icmp.id_capability = pkthere_socket_policy::v1::IcmpSocketIdCapability::DisjointIds;
    }

    spec.admission.expected_local = Some(LogicalEndpoint::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        expected_local_id,
    ));
    spec.socket.local_filter = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, expected_local_id);

    if is_locked {
        let remote_id = match locked_icmp_remote_source_id {
            Some(id) => id,
            None => DEFAULT_REMOTE_SOURCE_ID,
        };
        let remote = LogicalEndpoint::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), remote_id);
        let local = LogicalEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), expected_local_id);
        spec.admission.locked_flow = Some(ClientFlowKey::Icmp(LogicalEndpoint::from_v4(
            Ipv4Addr::new(127, 0, 0, 2),
            remote_id,
        )));
        spec.admission.expected_inbound = Some(FlowTuple::new(remote, local));
        spec.admission.expected_session_id = Some(SessionId::for_tests());
    }

    let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), logical_src_id).into();

    if buf.is_empty() && proto == SupportedProtocol::ICMP {
        return Ok(PayloadEvent::cadence_packet(
            expected_local_id,
            0,
            SessionId::for_tests(),
        ));
    }

    match admit_wire_packet(c2u, cfg, spec, buf, Some(&source)) {
        Ok(admitted) => Ok(admitted.event),
        Err(Filtered(rej)) => Err(rej.reason),
        Err(ReceiveNoise(_)) => Err(RejectionReason::MalformedIcmpHeader(None)),
    }
}

pub(crate) fn encode_icmp_frame(
    logical_dst_id: u16,
    kind: IcmpTunnelFrameKind,
    reply_id: Option<u16>,
    payload: &[u8],
    is_req: bool,
) -> Vec<u8> {
    let mut scratch = [0; ICMP_TUNNEL_SHIM_MAX_LEN];
    let source_id = reply_id.unwrap_or(0x2002);
    let advertised_reply_id = match reply_id {
        Some(id) => id,
        None => source_id,
    };
    let prefix = encode_icmp_tunnel_prefix_with_source(
        kind,
        logical_dst_id,
        source_id,
        SessionId::for_tests(),
        (kind == IcmpTunnelFrameKind::SessionControl)
            .then(|| ReplyIdNegotiation::negotiate(advertised_reply_id))
            .flatten(),
        payload.len(),
        &mut scratch,
    )
    .expect("test ICMP tunnel frame should serialize");
    let mut buf = Vec::with_capacity(8 + prefix.len() + payload.len());
    buf.extend_from_slice(&test_icmp_echo_header(logical_dst_id, 9, is_req));
    buf.extend_from_slice(prefix);
    buf.extend_from_slice(payload);
    buf
}

pub(crate) fn encode_icmp_user_payload(
    logical_dst_id: u16,
    payload: &[u8],
    is_req: bool,
) -> Vec<u8> {
    encode_icmp_frame(
        logical_dst_id,
        IcmpTunnelFrameKind::UserPayload,
        Some(0x2002),
        payload,
        is_req,
    )
}

pub(crate) fn encode_icmp_user_payload_with_reply_id(
    logical_dst_id: u16,
    reply_id: u16,
    payload: &[u8],
    is_req: bool,
) -> Vec<u8> {
    encode_icmp_frame(
        logical_dst_id,
        IcmpTunnelFrameKind::UserPayload,
        Some(reply_id),
        payload,
        is_req,
    )
}

pub(crate) fn check_validate_payload_with_mismatched_raw_id(
    logical_dst_id: u16,
    reply_id: u16,
    locked_id: Option<u16>,
) -> IcmpPayloadMeta {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_user_payload_with_reply_id(logical_dst_id, reply_id, &[], true);
    let event = validate_payload(true, &cfg, &buf, locked_id, true)
        .expect("payload decoding should succeed");
    match event {
        PayloadEvent::UserPayload {
            icmp: Some(icmp), ..
        } => icmp,
        other => panic!("unexpected event: {other:?}"),
    }
}

pub(crate) fn bind_receive_backed_frontier_for_test(
    mut payload: super::ReceiveBackedPayloadV1,
    received: StatsReceivedPacketV1,
) -> super::ReceiveBackedPayloadV1 {
    let placeholder = payload.stats_frontier.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static(
            "test receive-backed payload lost its untracked stats placeholder",
        )
    });
    terminalize_untracked_frontier_for_test(placeholder);
    *payload.stats_frontier = Some(PacketStatsFrontierSourceV1::into_packet_stats_frontier(
        received,
    ));
    payload
}

#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct BorrowedTestPacketOwnerV1<'a> {
    event: &'a PayloadEvent<'a>,
    stats_frontier: Option<super::PacketStatsFrontierV1>,
}

impl<'a> BorrowedTestPacketOwnerV1<'a> {
    pub(crate) fn new(event: &'a PayloadEvent<'a>, at: Instant) -> Self {
        Self {
            event,
            stats_frontier: Some(PacketStatsFrontierSourceV1::into_packet_stats_frontier(
                StatsReceivedPacketV1::for_test(at),
            )),
        }
    }

    pub(crate) fn into_transaction(self) -> PacketSendTransactionV1<Self> {
        PacketSendTransactionV1::from_owner(self)
    }
}

impl PacketSendOwnerV1 for BorrowedTestPacketOwnerV1<'_> {
    fn packet_event(&self) -> PayloadEvent<'_> {
        match self.event {
            PayloadEvent::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => PayloadEvent::UserPayload {
                dst_proto: *dst_proto,
                bytes,
                icmp: *icmp,
            },
            PayloadEvent::SessionControl {
                dst_proto,
                bytes,
                icmp,
            } => PayloadEvent::SessionControl {
                dst_proto: *dst_proto,
                bytes,
                icmp: *icmp,
            },
            PayloadEvent::CadencePacket { icmp } => PayloadEvent::CadencePacket { icmp: *icmp },
        }
    }

    fn into_packet_stats_obligation(mut self) -> super::PacketStatsObligationV1<Self> {
        let frontier = self.stats_frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("test packet owner lost its exact stats frontier")
        });
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: super::PacketStatsFrontierV1) -> Self {
        if self.stats_frontier.replace(frontier).is_some() {
            panic!("test packet owner already retained its stats frontier");
        }
        self
    }
}
