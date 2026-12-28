use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum DiagnosticDirectionV1 {
    None,
    ClientToUpstream,
    UpstreamToClient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum DiagnosticLevelV1 {
    Debug,
    Info,
    Warning,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum DiagnosticSinkRouteV1 {
    Stdout,
    Stderr,
}

impl DiagnosticLevelV1 {
    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warning => "WARN",
            Self::Error => "ERROR",
        }
    }

    pub(crate) const fn route(self) -> DiagnosticSinkRouteV1 {
        match self {
            Self::Info => DiagnosticSinkRouteV1::Stdout,
            Self::Debug | Self::Warning | Self::Error => DiagnosticSinkRouteV1::Stderr,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiagnosticCodeV1 {
    WorkerObservation,
    StartupListening,
    StartupRuntimeConfig,
    StartupWorkerSocketPolicy,
    StartupWorkerFlowMode,
    StartupSingleWorker,
    StartupListenerMode,
    StartupUdpUpstream,
    StartupIcmpUpstreamMode,
    StartupSocketModes,
    StartupSyncPace,
    PacketObserved,
    PacketAdmission,
    PacketDisposition,
    HandshakeTrace,
    SocketTransition,
    ResolverEvidence,
    FlowClearCommitted,
    DiagnosticCorrelationSummary,
    RuntimeServing,
    RuntimeExiting,
    RuntimeFatal,
    #[cfg(any(test, feature = "authority-audit"))]
    WorkerAuditEvidence,
    IcmpRealtimeEvidence,
    #[cfg(any(test, feature = "authority-audit"))]
    AuditAggregationFailure,
    ShutdownDeadline,
    #[cfg(feature = "authority-audit")]
    RuntimeWaitSnapshot,
    #[cfg(feature = "authority-audit")]
    RuntimeWaitCycle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub(crate) enum DiagnosticReasonV1 {
    ReceiveFailure = 1,
    PacketRejected = 2,
    ProtocolState = 3,
    Handshake = 4,
    Lifecycle = 5,
    Resolver = 6,
    SocketTransition = 7,
    FlowTransition = 8,
    Retry = 9,
    StaleAuthority = 10,
    SyncBuffer = 11,
    Control = 12,
    FlowLocked = 13,
    SyncMissedRange = 14,
    SyncCalibration = 15,
    SyncCalibrationSettings = 16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[must_use]
pub(crate) enum SocketTransitionActionV1 {
    Create,
    ReplaceListenerOnClear,
    MetadataUpdated,
    ReconnectedInPlace,
    Replaced,
    ReplacedCrossFamily,
}

impl SocketTransitionActionV1 {
    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::ReplaceListenerOnClear => "replace-listener-on-clear",
            Self::MetadataUpdated => "metadata-updated",
            Self::ReconnectedInPlace => "reconnected-in-place",
            Self::Replaced => "replaced",
            Self::ReplacedCrossFamily => "replaced-cross-family",
        }
    }

    pub(super) const fn from_wire(value: u64) -> Option<Self> {
        match value {
            value if value == Self::Create as u64 => Some(Self::Create),
            value if value == Self::ReplaceListenerOnClear as u64 => {
                Some(Self::ReplaceListenerOnClear)
            }
            value if value == Self::MetadataUpdated as u64 => Some(Self::MetadataUpdated),
            value if value == Self::ReconnectedInPlace as u64 => Some(Self::ReconnectedInPlace),
            value if value == Self::Replaced as u64 => Some(Self::Replaced),
            value if value == Self::ReplacedCrossFamily as u64 => Some(Self::ReplacedCrossFamily),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[must_use]
pub(crate) struct DiagnosticRecordV1 {
    pub(crate) level: DiagnosticLevelV1,
    pub(crate) code: DiagnosticCodeV1,
    pub(crate) worker: usize,
    pub(crate) direction: DiagnosticDirectionV1,
    pub(crate) flow: u64,
    pub(crate) session: u64,
    pub(crate) packet: u64,
    pub(crate) values: [u64; 29],
    pub(crate) source: Option<SocketAddr>,
    pub(crate) destination: Option<SocketAddr>,
    pub(crate) socket_evidence: Option<pkthere_socket_policy::v1::SocketEvidenceKey>,
    pub(crate) parser_kernel: Option<&'static str>,
    pub(crate) receive_header: Option<pkthere_wire::packet_headers::ReceiveHeaderMode>,
    pub(crate) packet_parse: Option<DiagnosticPacketParseV1>,
}

#[derive(Clone, Copy, Debug)]
#[must_use]
pub(crate) struct DiagnosticPacketParseV1 {
    pub(crate) ip_version: Option<pkthere_wire::packet_headers::IpVersion>,
    pub(crate) icmp_source_id: Option<u16>,
    pub(crate) icmp_destination_id: Option<u16>,
    pub(crate) icmp_sequence: Option<u16>,
}

impl DiagnosticRecordV1 {
    pub(crate) const fn worker(
        level: DiagnosticLevelV1,
        code: DiagnosticCodeV1,
        worker: usize,
        direction: DiagnosticDirectionV1,
    ) -> Self {
        Self {
            level,
            code,
            worker,
            direction,
            flow: 0,
            session: 0,
            packet: 0,
            values: [0; 29],
            source: None,
            destination: None,
            socket_evidence: None,
            parser_kernel: None,
            receive_header: None,
            packet_parse: None,
        }
    }
}
