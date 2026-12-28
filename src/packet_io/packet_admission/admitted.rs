use crate::cli::SupportedProtocol;
#[cfg(test)]
use crate::cli::SupportedProtocol::UDP;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::PendingIcmpClientLock;
use crate::net::framing_shim::SessionId;
use crate::net::packet_transaction::receive::ReceiveAuthority;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use std::io;
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmittedPayloadClassV1 {
    UserDatagram,
    Cadence,
    Control,
}

/// Immutable packet identity minted only from a successful production
/// admission plus its socket and flow-publication evidence. Later lifecycle
/// code can compare this token but cannot rebuild it from endpoint scalars.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "admitted packet identity must remain bound to its packet lifecycle"]
pub(crate) struct AdmittedPacketIdentityV1 {
    flow_identity: Option<ClientFlowKey>,
    flow_claim_generation: Option<std::num::NonZeroU64>,
    c2u: bool,
    socket_generation: u64,
    transition_generation: u64,
    session_identity: Option<SessionId>,
    payload_class: AdmittedPayloadClassV1,
}

impl AdmittedPacketIdentityV1 {
    pub(crate) fn matches_retained_upstream_publication(
        self,
        snapshot: &PacketFlowSnapshot,
        bundle: &WorkerSocketBundleV1,
    ) -> bool {
        !self.c2u
            && snapshot.locked
            && self.flow_identity == snapshot.client_flow
            && self.flow_claim_generation == snapshot.flow_claim_generation
            && self.transition_generation == snapshot.flow_transition_generation
            && self.socket_generation == bundle.route.upstream.evidence_key.generation
    }
    pub(crate) fn from_admission(
        c2u: bool,
        authority: &ReceiveAuthority,
        flow: &PacketFlowSnapshot,
        admitted: &AdmittedWirePacket<'_>,
    ) -> Self {
        let payload_class = match admitted.event {
            PayloadEvent::UserPayload { .. } => AdmittedPayloadClassV1::UserDatagram,
            PayloadEvent::CadencePacket { .. } => AdmittedPayloadClassV1::Cadence,
            PayloadEvent::SessionControl { .. } => AdmittedPayloadClassV1::Control,
        };
        Self {
            flow_identity: admitted.candidate_flow_key().or(flow.client_flow),
            flow_claim_generation: flow.flow_claim_generation,
            c2u,
            socket_generation: authority.evidence_generation,
            // Only an actual flow lock/reset changes this owner-controlled
            // binding. Handshake retries, snapshot republication, and clock
            // rebases cannot renew retained-packet freshness or identity.
            transition_generation: flow.flow_transition_generation,
            session_identity: admitted.event.icmp_meta().map(|meta| meta.session_id()),
            payload_class,
        }
    }

    pub(crate) fn can_supersede(self, older: Self) -> bool {
        matches!(self.payload_class, AdmittedPayloadClassV1::UserDatagram) && self == older
    }

    pub(crate) fn matches_initial_candidate(self, candidate: PendingIcmpClientLock) -> bool {
        matches!(self.payload_class, AdmittedPayloadClassV1::UserDatagram)
            && self.c2u
            && self.flow_identity == Some(candidate.flow_key)
            && self.session_identity == candidate.session_id()
    }

    /// Rebinds the first admitted packet to the exact publication that made
    /// its flow visible.  The caller supplies resource owners, not scalar
    /// generations, and the identity is not exposed until worker ACK-gated
    /// publication completes.
    pub(crate) fn prepare_client_flow_activation(
        self,
        transition: &ClientFlowTransactionV1<'_>,
        snapshot: &PacketFlowSnapshot,
        bundle: &WorkerSocketBundleV1,
    ) -> Result<PreparedAdmittedPacketActivationV1, &'static str> {
        if !matches!(self.payload_class, AdmittedPayloadClassV1::UserDatagram)
            || !self.c2u
            || !snapshot.locked
            || snapshot.client_flow != self.flow_identity
            || snapshot.client_receive_session_id != self.session_identity
        {
            return Err("client-flow activation did not preserve admitted packet identity");
        }
        transition
            .publication_epoch()
            .map_err(|_| "client-flow activation lost its publication generation")?;
        Ok(PreparedAdmittedPacketActivationV1 {
            identity: Self {
                flow_identity: snapshot.client_flow,
                flow_claim_generation: snapshot.flow_claim_generation,
                c2u: true,
                socket_generation: bundle.route.listener.evidence_key.generation,
                transition_generation: snapshot.flow_transition_generation,
                session_identity: self.session_identity,
                payload_class: AdmittedPayloadClassV1::UserDatagram,
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        flow_identity: ClientFlowKey,
        session_identity: Option<SessionId>,
    ) -> Self {
        Self {
            flow_identity: Some(flow_identity),
            flow_claim_generation: None,
            c2u: true,
            socket_generation: 0,
            transition_generation: 0,
            session_identity,
            payload_class: AdmittedPayloadClassV1::UserDatagram,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_exact(
        flow_identity: ClientFlowKey,
        session_identity: Option<SessionId>,
        socket_generation: u64,
        transition_generation: u64,
    ) -> Self {
        Self {
            flow_identity: Some(flow_identity),
            flow_claim_generation: None,
            c2u: true,
            socket_generation,
            transition_generation,
            session_identity,
            payload_class: AdmittedPayloadClassV1::UserDatagram,
        }
    }
}

/// Packet identity staged together with the physical worker publication.
/// Only the ACK-gated control-plane transaction may reveal it to the worker.
#[must_use = "prepared packet activation must be published or abandoned fatally"]
pub(crate) struct PreparedAdmittedPacketActivationV1 {
    identity: AdmittedPacketIdentityV1,
}

impl PreparedAdmittedPacketActivationV1 {
    pub(crate) fn complete_after_worker_ack(self) -> AdmittedPacketIdentityV1 {
        self.identity
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AdmittedWirePacket<'a> {
    pub(crate) trace: Option<PacketTraceId>,
    pub(crate) normalized_source: Option<LogicalEndpoint>,
    pub(crate) event: PayloadEvent<'a>,
    pub(super) candidate: ClientAdmissionCandidate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ClientAdmissionKind {
    #[default]
    None,
    Lock,
    Negotiation,
    Reset,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientAdmissionCandidate {
    kind: ClientAdmissionKind,
    candidate: Option<PendingIcmpClientLock>,
}

impl ClientAdmissionCandidate {
    pub(super) const fn none() -> Self {
        Self {
            kind: ClientAdmissionKind::None,
            candidate: None,
        }
    }

    pub(super) const fn lock(candidate: PendingIcmpClientLock) -> Self {
        Self {
            kind: ClientAdmissionKind::Lock,
            candidate: Some(candidate),
        }
    }

    pub(super) const fn negotiation(candidate: PendingIcmpClientLock) -> Self {
        Self {
            kind: ClientAdmissionKind::Negotiation,
            candidate: Some(candidate),
        }
    }

    pub(super) const fn reset(candidate: Option<PendingIcmpClientLock>) -> Self {
        Self {
            kind: ClientAdmissionKind::Reset,
            candidate,
        }
    }

    pub(crate) fn candidate_flow_key(&self) -> Option<ClientFlowKey> {
        self.candidate.map(|candidate| candidate.flow_key)
    }

    pub(crate) fn lock_candidate(&self) -> Option<PendingIcmpClientLock> {
        (self.kind == ClientAdmissionKind::Lock)
            .then_some(self.candidate)
            .flatten()
    }

    pub(crate) fn pending_negotiation(&self) -> Option<PendingIcmpClientLock> {
        (self.kind == ClientAdmissionKind::Negotiation)
            .then_some(self.candidate)
            .flatten()
    }

    pub(crate) fn reset_candidate(&self) -> Option<PendingIcmpClientLock> {
        (self.kind == ClientAdmissionKind::Reset)
            .then_some(self.candidate)
            .flatten()
    }

    pub(crate) fn unknown_session_for_reset(&self) -> bool {
        self.kind == ClientAdmissionKind::Reset
    }
}

impl std::ops::Deref for AdmittedWirePacket<'_> {
    type Target = ClientAdmissionCandidate;

    fn deref(&self) -> &Self::Target {
        &self.candidate
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct OwnedAdmittedWirePacketV1 {
    pub(crate) trace: Option<PacketTraceId>,
    pub(crate) normalized_source: Option<LogicalEndpoint>,
    event: OwnedPayloadEventV1,
    candidate: ClientAdmissionCandidate,
}

#[derive(Debug, PartialEq, Eq)]
enum OwnedPayloadEventV1 {
    UserPayload {
        dst_proto: SupportedProtocol,
        bytes: Range<usize>,
        icmp: Option<IcmpPayloadMeta>,
    },
    SessionControl {
        dst_proto: SupportedProtocol,
        bytes: Range<usize>,
        icmp: IcmpPayloadMeta,
    },
    CadencePacket {
        icmp: IcmpPayloadMeta,
    },
}

/// Closed classification of one admitted event before any receive storage or
/// stats authority is extracted.  The classification carries only immutable
/// packet metadata; the exact receive composite remains owned by the caller
/// until it selects and constructs the matching buffered-payload owner.
#[must_use = "admitted buffer classification must enter its matching packet-finality owner"]
pub(crate) enum AdmittedBufferKindV1 {
    UserPayload {
        dst_proto: SupportedProtocol,
        bytes: Range<usize>,
        icmp: Option<IcmpPayloadMeta>,
        trace: Option<PacketTraceId>,
    },
    Cadence {
        icmp: IcmpPayloadMeta,
        trace: Option<PacketTraceId>,
    },
    SessionControl,
}

impl AdmittedWirePacket<'_> {
    pub(crate) fn into_owned(self, packet: &[u8]) -> io::Result<OwnedAdmittedWirePacketV1> {
        Ok(OwnedAdmittedWirePacketV1 {
            trace: self.trace,
            normalized_source: self.normalized_source,
            event: OwnedPayloadEventV1::capture(self.event, packet)?,
            candidate: self.candidate,
        })
    }
}

impl OwnedPayloadEventV1 {
    fn capture(event: PayloadEvent<'_>, packet: &[u8]) -> io::Result<Self> {
        match event {
            PayloadEvent::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => Ok(Self::UserPayload {
                dst_proto,
                bytes: packet_subslice_range(packet, bytes)?,
                icmp,
            }),
            PayloadEvent::SessionControl {
                dst_proto,
                bytes,
                icmp,
            } => Ok(Self::SessionControl {
                dst_proto,
                bytes: packet_subslice_range(packet, bytes)?,
                icmp,
            }),
            PayloadEvent::CadencePacket { icmp } => Ok(Self::CadencePacket { icmp }),
        }
    }

    fn borrow<'packet>(&self, packet: &'packet [u8]) -> PayloadEvent<'packet> {
        match self {
            Self::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => PayloadEvent::UserPayload {
                dst_proto: *dst_proto,
                bytes: &packet[bytes.clone()],
                icmp: *icmp,
            },
            Self::SessionControl {
                dst_proto,
                bytes,
                icmp,
            } => PayloadEvent::SessionControl {
                dst_proto: *dst_proto,
                bytes: &packet[bytes.clone()],
                icmp: *icmp,
            },
            Self::CadencePacket { icmp } => PayloadEvent::CadencePacket { icmp: *icmp },
        }
    }
}

impl OwnedAdmittedWirePacketV1 {
    #[cfg(test)]
    pub(crate) fn empty_user_payload_for_receive_finality_test() -> Self {
        Self {
            trace: None,
            normalized_source: None,
            event: OwnedPayloadEventV1::UserPayload {
                dst_proto: UDP,
                bytes: 0..0,
                icmp: None,
            },
            candidate: ClientAdmissionCandidate::none(),
        }
    }

    pub(crate) fn borrow<'packet>(&self, packet: &'packet [u8]) -> AdmittedWirePacket<'packet> {
        AdmittedWirePacket {
            trace: self.trace,
            normalized_source: self.normalized_source,
            event: self.event.borrow(packet),
            candidate: self.candidate,
        }
    }

    pub(crate) fn into_buffer_kind(self) -> AdmittedBufferKindV1 {
        match self.event {
            OwnedPayloadEventV1::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => AdmittedBufferKindV1::UserPayload {
                dst_proto,
                bytes,
                icmp,
                trace: self.trace,
            },
            OwnedPayloadEventV1::CadencePacket { icmp } => AdmittedBufferKindV1::Cadence {
                icmp,
                trace: self.trace,
            },
            OwnedPayloadEventV1::SessionControl { .. } => AdmittedBufferKindV1::SessionControl,
        }
    }
}

impl std::ops::Deref for OwnedAdmittedWirePacketV1 {
    type Target = ClientAdmissionCandidate;

    fn deref(&self) -> &Self::Target {
        &self.candidate
    }
}

fn packet_subslice_range(packet: &[u8], bytes: &[u8]) -> io::Result<Range<usize>> {
    if bytes.is_empty() {
        return Ok(0..0);
    }
    let packet_start = packet.as_ptr().addr();
    let packet_end = packet_start
        .checked_add(packet.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    let bytes_start = bytes.as_ptr().addr();
    let bytes_end = bytes_start
        .checked_add(bytes.len())
        .ok_or(io::ErrorKind::InvalidData)?;
    if bytes_start < packet_start || bytes_end > packet_end {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((bytes_start - packet_start)..(bytes_end - packet_start))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WirePacketRejection {
    Filtered(RejectedPacket),
    ReceiveNoise(ReceiveNoiseReason),
}

pub(crate) type WirePacketAdmission<'a> = Result<AdmittedWirePacket<'a>, WirePacketRejection>;
use crate::net::packet_transaction::packet_admission::transport::{
    ReceiveNoiseReason, RejectedPacket,
};
