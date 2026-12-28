use crate::cli::RuntimeConfig;
use crate::cli::SupportedProtocol;
use crate::cli::SupportedProtocol::ICMP;
use crate::deferred_observability::DiagnosticCodeV1;
use crate::deferred_observability::DiagnosticCodeV1::PacketAdmission;
use crate::deferred_observability::DiagnosticCodeV1::PacketObserved;
use crate::deferred_observability::DiagnosticDirectionV1::ClientToUpstream;
use crate::deferred_observability::DiagnosticDirectionV1::UpstreamToClient;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticPacketParseV1;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::publish_worker_record;
use crate::diagnostics::PacketTraceId;
use crate::net::packet_headers::{NetworkParseOutcome, ParsedNetworkLayer, ParsedPacketHeaders};
use crate::net::packet_transaction::packet_admission::WirePacketRejection::Filtered as WireFiltered;
use crate::net::packet_transaction::packet_admission::WirePacketRejection::ReceiveNoise as WireReceiveNoise;
use crate::net::packet_transaction::packet_admission::{
    ReceiveContext, TransportAdmission, WirePacketAdmission, admit_network_layer,
    admit_packet_with_parsed, admit_transport_packet, transport_requires_authenticated_work,
};
use crate::net::packet_transaction::work_budget::AuthenticatedFrameBudget;
use crate::net::packet_transaction::work_budget::PacketDumpDetailBudget;
use crate::net::packet_transaction::work_budget::PacketDumpDetailClass::Accepted;
use crate::net::packet_transaction::work_budget::PacketDumpDetailClass::Filtered as DetailFiltered;
use crate::net::packet_transaction::work_budget::PacketDumpDetailClass::ReceiveNoise as DetailReceiveNoise;
use crate::net::payload::PayloadEvent;
use crate::net::payload::PayloadEvent::CadencePacket;
use crate::net::payload::PayloadEvent::SessionControl;
use crate::net::payload::PayloadEvent::UserPayload;
use crate::runtime_support::publish_process_fatal_static;
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Clone, Copy)]
struct PacketDumpContext {
    proto: SupportedProtocol,
    evidence_key: pkthere_socket_policy::v1::SocketEvidenceKey,
    parser_kernel: &'static str,
    receive_header: pkthere_wire::packet_headers::ReceiveHeaderMode,
}

impl PacketDumpContext {
    fn capture(spec: ReceiveContext<'_>) -> Self {
        Self {
            proto: spec.socket.proto,
            evidence_key: spec.socket.evidence_key,
            parser_kernel: spec.socket.parser.name(),
            receive_header: spec.socket.parser.mode(),
        }
    }
}

#[derive(Clone, Copy)]
struct PacketDumpRecord {
    worker_id: usize,
    c2u: bool,
    packet_id: u64,
    context: PacketDumpContext,
    byte_count: usize,
    socket_source: Option<SocketAddr>,
    include_detail: bool,
    parse: DiagnosticPacketParseV1,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketAdmissionKind {
    Accepted,
    ReceiveNoise,
    Filtered,
}

#[derive(Clone, Copy)]
struct PacketAdmissionSummary {
    kind: PacketAdmissionKind,
    event_kind: Option<PacketEventKind>,
}

#[derive(Clone, Copy)]
enum PacketEventKind {
    UserPayload,
    SessionControl,
    Cadence,
}

impl PacketEventKind {
    const fn capture(event: &PayloadEvent<'_>) -> Self {
        match event {
            UserPayload { .. } => Self::UserPayload,
            SessionControl { .. } => Self::SessionControl,
            CadencePacket { .. } => Self::Cadence,
        }
    }

    const fn wire_code(self) -> u64 {
        match self {
            Self::UserPayload => 1,
            Self::SessionControl => 2,
            Self::Cadence => 3,
        }
    }
}

impl PacketAdmissionSummary {
    fn capture(admission: &WirePacketAdmission<'_>) -> Self {
        match admission {
            Ok(_) => Self {
                kind: PacketAdmissionKind::Accepted,
                event_kind: admission
                    .as_ref()
                    .ok()
                    .map(|admitted| PacketEventKind::capture(&admitted.event)),
            },
            Err(WireReceiveNoise(_)) => Self {
                kind: PacketAdmissionKind::ReceiveNoise,
                event_kind: None,
            },
            Err(WireFiltered(_)) => Self {
                kind: PacketAdmissionKind::Filtered,
                event_kind: None,
            },
        }
    }
}

pub(crate) struct DeferredPacketDump {
    record: PacketDumpRecord,
    admission: PacketAdmissionSummary,
}

impl DeferredPacketDump {
    pub(crate) fn emit(self, cfg: &RuntimeConfig, bytes: &[u8]) {
        {
            log_packet_dump_received(cfg, self.record, bytes);
            log_packet_dump_admission(cfg, self.record, self.admission);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PacketDumpAdmissionContext<'a, 'snapshot> {
    pub(crate) cfg: &'a RuntimeConfig,
    pub(crate) trace: PacketTraceId,
    pub(crate) spec: ReceiveContext<'snapshot>,
    pub(crate) received_at: Instant,
}

pub(crate) fn admit_received_packet_with_dump<'a>(
    context: PacketDumpAdmissionContext<'_, '_>,
    bytes: &'a [u8],
    socket_source: Option<SocketAddr>,
    authenticated_frame_budget: &mut AuthenticatedFrameBudget,
    packet_dump_detail_budget: &mut PacketDumpDetailBudget,
) -> ReceivedPacketAdmission<'a> {
    let PacketDumpAdmissionContext {
        cfg,
        trace,
        spec,
        received_at,
    } = context;
    let c2u = trace.c2u;
    let network = spec.socket.parser.parse_network(bytes);
    let network_layer = match network {
        NetworkParseOutcome::NotPresent => ParsedNetworkLayer::NotPresent,
        NetworkParseOutcome::Valid(validated) => ParsedNetworkLayer::Valid(validated.header),
        NetworkParseOutcome::Rejected(layer) => layer,
    };
    let network_admission = admit_network_layer(spec, network_layer);
    let parsed = match network_admission {
        Some(_) => ParsedPacketHeaders::network_only(network_layer),
        None => spec.socket.parser.parse_transport(bytes, network),
    };
    let (mut admission, authenticated_work_charged): (WirePacketAdmission<'_>, bool) =
        match network_admission {
            Some(TransportAdmission::Filtered(rejected)) => (Err(WireFiltered(rejected)), false),
            Some(TransportAdmission::ReceiveNoise(reason)) => {
                (Err(WireReceiveNoise(reason)), false)
            }
            Some(TransportAdmission::Accepted(_)) => {
                publish_process_fatal_static(
                    "network-layer admission returned an accepted transport outcome",
                );
                return ReceivedPacketAdmission {
                    admission: None,
                    authenticated_work_charged: false,
                    deferred_dump: None,
                };
            }
            None => match admit_packet_with_parsed(spec, bytes, socket_source, &parsed) {
                TransportAdmission::Accepted(transport) => {
                    let charge = transport_requires_authenticated_work(spec, &transport);
                    if charge && !authenticated_frame_budget.take(received_at) {
                        return ReceivedPacketAdmission {
                            admission: None,
                            authenticated_work_charged: false,
                            deferred_dump: None,
                        };
                    }
                    let mut admission = admit_transport_packet(c2u, cfg, spec, transport);
                    if let Ok(admitted) = &mut admission {
                        admitted.trace = Some(trace);
                    }
                    let deferred_dump = deferred_packet_dump(
                        context,
                        bytes,
                        socket_source,
                        &parsed,
                        &admission,
                        packet_dump_detail_budget,
                    );
                    return ReceivedPacketAdmission {
                        admission: Some(admission),
                        authenticated_work_charged: charge,
                        deferred_dump,
                    };
                }
                TransportAdmission::Filtered(rejected) => (Err(WireFiltered(rejected)), false),
                TransportAdmission::ReceiveNoise(reason) => (Err(WireReceiveNoise(reason)), false),
            },
        };
    if let Ok(admitted) = &mut admission {
        admitted.trace = Some(trace);
    }
    let deferred_dump = deferred_packet_dump(
        context,
        bytes,
        socket_source,
        &parsed,
        &admission,
        packet_dump_detail_budget,
    );
    ReceivedPacketAdmission {
        admission: Some(admission),
        authenticated_work_charged,
        deferred_dump,
    }
}

#[inline]
fn deferred_packet_dump(
    context: PacketDumpAdmissionContext<'_, '_>,
    bytes: &[u8],
    socket_source: Option<SocketAddr>,
    parsed: &ParsedPacketHeaders,
    admission: &WirePacketAdmission<'_>,
    packet_dump_detail_budget: &mut PacketDumpDetailBudget,
) -> Option<DeferredPacketDump> {
    if !context.cfg.debug_logs.packet_dump {
        return None;
    }
    let PacketTraceId {
        worker_id,
        c2u,
        packet_id,
    } = context.trace;
    let detail_class = match admission {
        Ok(_) => Accepted,
        Err(WireReceiveNoise(_)) => DetailReceiveNoise,
        Err(WireFiltered(_)) => DetailFiltered,
    };
    Some(DeferredPacketDump {
        record: PacketDumpRecord {
            worker_id,
            c2u,
            packet_id,
            context: PacketDumpContext::capture(context.spec),
            byte_count: bytes.len(),
            socket_source,
            include_detail: packet_dump_detail_budget.take(detail_class, context.received_at),
            parse: diagnostic_parse_summary(*parsed),
        },
        admission: PacketAdmissionSummary::capture(admission),
    })
}

fn diagnostic_parse_summary(parsed: ParsedPacketHeaders) -> DiagnosticPacketParseV1 {
    let ip_version = match parsed.network {
        ParsedNetworkLayer::Valid(header) | ParsedNetworkLayer::Unsupported { header, .. } => {
            Some(header.version)
        }
        ParsedNetworkLayer::NotPresent
        | ParsedNetworkLayer::Malformed(_)
        | ParsedNetworkLayer::UnexpectedVersion { .. } => None,
    };
    DiagnosticPacketParseV1 {
        ip_version,
        icmp_source_id: parsed.icmp.and_then(|icmp| icmp.identity.source_id),
        icmp_destination_id: parsed.icmp.map(|icmp| icmp.identity.destination_id),
        icmp_sequence: parsed.icmp.map(|icmp| icmp.seq),
    }
}

pub(crate) struct ReceivedPacketAdmission<'a> {
    pub(crate) admission: Option<WirePacketAdmission<'a>>,
    pub(crate) authenticated_work_charged: bool,
    pub(crate) deferred_dump: Option<DeferredPacketDump>,
}

macro_rules! packet_dispositions {
    ($($variant:ident = $code:literal => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub(crate) enum PacketDisposition {
            $($variant = $code),+
        }

        impl PacketDisposition {
            #[cfg(all(test, not(loom), not(miri)))]
            pub(crate) const ALL: [Self; packet_dispositions!(@count $($variant),+)] = [
                $(Self::$variant),+
            ];

            #[inline]
            pub(crate) fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            pub(crate) const fn wire_code(self) -> u64 {
                self as u64
            }

            pub(crate) const fn from_wire_code(code: u64) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
    (@count $($variant:ident),+) => {
        <[()]>::len(&[$(packet_dispositions!(@unit $variant)),+])
    };
    (@unit $variant:ident) => { () };
}

packet_dispositions!(
    Forwarded = 0 => "forwarded",
    SendFailed = 1 => "send-failed",
    DropDuplicate = 2 => "drop-duplicate",
    DropRateLimited = 3 => "drop-rate-limited",
    DropHandshakePending = 4 => "drop-handshake-pending",
    DropSyncReplaced = 5 => "drop-sync-replaced",
    DropFlowConflict = 6 => "drop-flow-conflict",
    DropStaleAuthority = 7 => "drop-stale-authority",
    DropSyncInvalid = 8 => "drop-sync-invalid",
    DropNoActiveFlow = 9 => "drop-no-active-flow",
    ConsumeCadence = 10 => "consume-cadence",
    ConsumeSessionControl = 11 => "consume-session-control",
    ReplySessionControl = 12 => "reply-session-control",
    ReplyFailed = 13 => "reply-failed",
    ReceiveNoise = 14 => "receive-noise",
    Filtered = 15 => "filtered",
    HandshakeTimeoutDrop = 16 => "handshake-timeout-drop",
    HandshakeResetDrop = 17 => "handshake-reset-drop",
    DropShutdown = 18 => "drop-shutdown",
);

pub(crate) fn log_packet_disposition(
    cfg: &RuntimeConfig,
    trace: PacketTraceId,
    disposition: PacketDisposition,
) {
    log_packet_disposition_with_retry(cfg, trace, disposition, None);
}

pub(crate) fn log_packet_send_disposition(
    cfg: &RuntimeConfig,
    trace: PacketTraceId,
    disposition: PacketDisposition,
    retried_unconnected: bool,
) {
    log_packet_disposition_with_retry(cfg, trace, disposition, Some(retried_unconnected));
}

fn log_packet_disposition_with_retry(
    cfg: &RuntimeConfig,
    trace: PacketTraceId,
    disposition: PacketDisposition,
    retried_unconnected: Option<bool>,
) {
    if !cfg.debug_logs.packet_dump {
        return;
    }
    let mut record = packet_trace_record(
        DiagnosticCodeV1::PacketDisposition,
        trace.worker_id,
        trace.c2u,
        trace.packet_id,
    );
    record.values[0] = disposition.wire_code();
    record.values[1] = match retried_unconnected {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    publish_worker_record(record, None).discard_observational();
}

fn log_packet_dump_received(cfg: &RuntimeConfig, record: PacketDumpRecord, bytes: &[u8]) {
    if !cfg.debug_logs.packet_dump {
        return;
    }
    let mut diagnostic = packet_trace_record(
        PacketObserved,
        record.worker_id,
        record.c2u,
        record.packet_id,
    );
    diagnostic.values[0] = u64::try_from(record.byte_count).unwrap_or(u64::MAX);
    diagnostic.values[1] = u64::from(record.context.proto == ICMP);
    diagnostic.source = record.socket_source;
    diagnostic.socket_evidence = Some(record.context.evidence_key);
    diagnostic.parser_kernel = Some(record.context.parser_kernel);
    diagnostic.receive_header = Some(record.context.receive_header);
    diagnostic.packet_parse = Some(record.parse);
    let detail = record.include_detail.then_some(bytes);
    publish_worker_record(diagnostic, detail).discard_observational();
}

fn log_packet_dump_admission(
    cfg: &RuntimeConfig,
    record: PacketDumpRecord,
    admission: PacketAdmissionSummary,
) {
    if !cfg.debug_logs.packet_dump {
        return;
    }
    let mut diagnostic = packet_trace_record(
        PacketAdmission,
        record.worker_id,
        record.c2u,
        record.packet_id,
    );
    diagnostic.values[0] = match admission.kind {
        PacketAdmissionKind::Accepted => 0,
        PacketAdmissionKind::ReceiveNoise => 1,
        PacketAdmissionKind::Filtered => 2,
    };
    diagnostic.values[1] = u64::from(record.context.proto == ICMP);
    diagnostic.values[2] = admission.event_kind.map_or(0, PacketEventKind::wire_code);
    diagnostic.packet_parse = Some(record.parse);
    publish_worker_record(diagnostic, None).discard_observational();
}

fn packet_trace_record(
    code: DiagnosticCodeV1,
    worker_id: usize,
    c2u: bool,
    packet_id: u64,
) -> DiagnosticRecordV1 {
    let mut record = DiagnosticRecordV1::worker(
        Debug,
        code,
        worker_id / 2,
        if c2u {
            ClientToUpstream
        } else {
            UpstreamToClient
        },
    );
    record.packet = packet_id;
    record
}
