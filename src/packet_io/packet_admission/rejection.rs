use crate::cli::RuntimeConfig;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticReasonV1::PacketRejected;
use crate::deferred_observability::publish_worker_reason;
use crate::endpoint::LogicalEndpoint;
use crate::net::packet_headers::{
    IcmpMalformedReason, IpMalformedReason, IpMalformedReason as Malformed, IpUnsupportedReason,
    IpUnsupportedReason as Unsupported,
};
use crate::net::packet_transaction::packet_admission::{ReceiveContext, SocketLeg};
use crate::stats::PacketRejectionCategory;
use crate::stats::StatsRecorder;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RejectionLogContext {
    expected_remote_id: Option<u16>,
    expected_local_id: Option<u16>,
}

impl RejectionLogContext {
    #[inline]
    pub(crate) fn capture(spec: ReceiveContext<'_>) -> Self {
        Self {
            expected_remote_id: spec.expected_remote().map(LogicalEndpoint::id),
            expected_local_id: spec.expected_local_id(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RejectionReason {
    UnexpectedRemotePeer,
    UnexpectedLocalReceiveId,
    UnexpectedLocalReceiveAddress,
    MalformedIpHeader(IpMalformedReason),
    UnsupportedIpLayout(IpUnsupportedReason),
    MalformedIcmpHeader(Option<IcmpMalformedReason>),
    MissingSourceEvidence,
    IcmpReplyIdNegotiationRequired,
    IcmpSourceEndpointMismatch,
    IcmpReplyIdRenegotiationMismatch,
    IcmpSessionMismatch,
    UnsupportedDisjointReplyId,
    PayloadOversize,
    InvalidPayloadBounds,
}

impl RejectionReason {
    pub(crate) const LOG_BUCKET_COUNT: usize = 14;

    pub(crate) const fn log_bucket_index(self) -> usize {
        match self {
            Self::UnexpectedRemotePeer => 0,
            Self::UnexpectedLocalReceiveId => 1,
            Self::UnexpectedLocalReceiveAddress => 2,
            Self::MalformedIpHeader(_) => 3,
            Self::UnsupportedIpLayout(_) => 4,
            Self::MalformedIcmpHeader(_) => 5,
            Self::MissingSourceEvidence => 6,
            Self::IcmpReplyIdNegotiationRequired => 7,
            Self::IcmpSourceEndpointMismatch => 8,
            Self::IcmpReplyIdRenegotiationMismatch => 9,
            Self::IcmpSessionMismatch => 10,
            Self::UnsupportedDisjointReplyId => 11,
            Self::PayloadOversize => 12,
            Self::InvalidPayloadBounds => 13,
        }
    }

    /// Whether basic packet shape and endpoint identity were established
    /// before this rejection. These frames consume the bounded authenticated
    /// work budget before session/replay/allocation work or diagnostics.
    pub(crate) const fn consumes_authenticated_work(self) -> bool {
        matches!(
            self,
            Self::IcmpReplyIdNegotiationRequired
                | Self::IcmpSourceEndpointMismatch
                | Self::IcmpReplyIdRenegotiationMismatch
                | Self::IcmpSessionMismatch
                | Self::UnsupportedDisjointReplyId
                | Self::PayloadOversize
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RejectedPacket {
    pub(crate) normalized_source: Option<LogicalEndpoint>,
    pub(crate) actual_dst_id: Option<u16>,
    pub(crate) reason: RejectionReason,
}

#[inline]
pub(crate) fn log_rejected_packet(
    cfg: &RuntimeConfig,
    role: SocketLeg,
    rejected: RejectedPacket,
    context: RejectionLogContext,
) {
    if !cfg.debug_logs.drops {
        return;
    }
    let role_code = match role {
        SocketLeg::ClientFacing => 0,
        SocketLeg::UpstreamFacing => 1,
    };
    let remote_identity_rejection = matches!(
        rejected.reason,
        RejectionReason::UnexpectedRemotePeer | RejectionReason::IcmpSourceEndpointMismatch
    );
    let actual_id = if remote_identity_rejection {
        rejected.normalized_source.map(LogicalEndpoint::id)
    } else {
        rejected.actual_dst_id
    }
    .map_or(u64::MAX, u64::from);
    let expected_id = if remote_identity_rejection {
        context.expected_remote_id
    } else {
        context.expected_local_id
    }
    .map_or(u64::MAX, u64::from);
    publish_worker_reason(
        Debug,
        PacketRejected,
        [
            u64::try_from(rejected.reason.log_bucket_index()).unwrap_or(u64::MAX),
            role_code,
            actual_id,
            expected_id,
        ],
    )
    .discard_observational();
}

#[inline]
pub(crate) fn record_rejection_stats(
    stats: &mut StatsRecorder,
    c2u: bool,
    rejected: RejectedPacket,
) {
    let category = match rejected.reason {
        RejectionReason::MalformedIpHeader(Malformed::MissingHeader) => {
            Some(PacketRejectionCategory::IpMissingHeader)
        }
        RejectionReason::MalformedIpHeader(Malformed::InvalidVersion { .. }) => {
            Some(PacketRejectionCategory::IpInvalidVersion)
        }
        RejectionReason::MalformedIpHeader(Malformed::TruncatedHeader) => {
            Some(PacketRejectionCategory::IpTruncatedHeader)
        }
        RejectionReason::MalformedIpHeader(
            Malformed::InvalidHeaderLength | Malformed::InvalidPacketLength,
        ) => Some(PacketRejectionCategory::IpDeclaredLengthInvalid),
        RejectionReason::MalformedIpHeader(Malformed::CaptureTruncated) => {
            Some(PacketRejectionCategory::IpCaptureTruncated)
        }
        RejectionReason::MalformedIpHeader(Malformed::ReservedIpv4Flag) => {
            Some(PacketRejectionCategory::IpReservedFlag)
        }
        RejectionReason::MalformedIpHeader(Malformed::TruncatedExtension) => {
            Some(PacketRejectionCategory::IpExtensionChain)
        }
        RejectionReason::UnsupportedIpLayout(Unsupported::Fragmented) => {
            Some(PacketRejectionCategory::IpFragmented)
        }
        RejectionReason::UnsupportedIpLayout(Unsupported::RoutingHeaderWithSegments) => {
            Some(PacketRejectionCategory::IpRoutingUnsupported)
        }
        RejectionReason::UnsupportedIpLayout(Unsupported::Jumbogram) => {
            Some(PacketRejectionCategory::IpJumbogramUnsupported)
        }
        RejectionReason::UnsupportedIpLayout(
            Unsupported::ExtensionChain
            | Unsupported::AuthenticationHeader
            | Unsupported::EncryptedPayload,
        ) => Some(PacketRejectionCategory::IpExtensionChain),
        RejectionReason::UnexpectedRemotePeer => Some(PacketRejectionCategory::IpSourceMismatch),
        RejectionReason::UnexpectedLocalReceiveAddress => {
            Some(PacketRejectionCategory::IpDestinationMismatch)
        }
        RejectionReason::MalformedIcmpHeader(_) | RejectionReason::InvalidPayloadBounds => {
            Some(PacketRejectionCategory::IcmpMalformed)
        }
        _ => None,
    };
    if let Some(category) = category {
        stats.packet_rejection(category);
    }
    if matches!(
        rejected.reason,
        RejectionReason::MalformedIcmpHeader(Some(
            crate::net::packet_headers::IcmpMalformedReason::InvalidSessionControlFlags
                | crate::net::packet_headers::IcmpMalformedReason::InvalidSessionControlDirection
                | crate::net::packet_headers::IcmpMalformedReason::ZeroReplyId
                | crate::net::packet_headers::IcmpMalformedReason::ZeroSourceId
        ))
    ) {
        stats.handshake_invalid_control();
    }
    match rejected.reason {
        RejectionReason::PayloadOversize => stats.drop_oversize(c2u),
        RejectionReason::UnexpectedRemotePeer => stats.wrong_peer_drop(c2u),
        RejectionReason::UnexpectedLocalReceiveId
        | RejectionReason::UnexpectedLocalReceiveAddress
        | RejectionReason::MissingSourceEvidence
        | RejectionReason::IcmpSourceEndpointMismatch => stats.wrong_source_drop(c2u),
        RejectionReason::MalformedIpHeader(_)
        | RejectionReason::UnsupportedIpLayout(_)
        | RejectionReason::MalformedIcmpHeader(_)
        | RejectionReason::InvalidPayloadBounds => {
            stats.malformed_packet(c2u);
        }
        RejectionReason::IcmpReplyIdNegotiationRequired
        | RejectionReason::IcmpReplyIdRenegotiationMismatch => {
            stats.handshake_invalid_drop(c2u);
        }
        RejectionReason::IcmpSessionMismatch => stats.stale_session_drop(c2u),
        RejectionReason::UnsupportedDisjointReplyId => stats.admission_drop(c2u),
    }
}
