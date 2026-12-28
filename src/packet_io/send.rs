#[cfg(test)]
pub(crate) use super::send_test_packets::{
    build_test_icmp_echo_packet, build_test_ipv4_icmp_packet,
};
use super::{BoundPreparedDataProtocolV1, PayloadEvent, PreparedWirePacketV1};
use crate::cli::SupportedProtocol;
use crate::flow_state::RelayReplyRejectionV1;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::framing_shim::{
    ICMP_TUNNEL_SHIM_MAX_LEN, IcmpTunnelControl, IcmpTunnelFrameKind, ReplyIdNegotiation,
    SessionId, encode_icmp_control_prefix_with_source, encode_icmp_tunnel_prefix_with_source,
};
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::OutboundDataProtocol;
use crate::net::icmp_sequence::OutboundDataReservationV1;
use crate::net::icmp_sequence::OutboundDataSendIdentityV1;
use crate::net::icmp_sequence::OutboundReplySequence;
use crate::net::icmp_sequence::PreparedOutboundSession;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::icmp_sequence::TxSequenceReservationErrorV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::bind_admitted_reply_sequence;
use crate::net::icmp_sequence::claim_prepared_outbound_session;
use crate::net::icmp_sequence::outbound_data_reservation;
use crate::net::icmp_sequence::reserve_outbound_reply_seq;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::managed_socket::{ManagedSendLeaseV1, ManagedSocket};
use crate::net::packet_headers::WireIcmpIdentity;
use crate::net::packet_transaction::AcquiredRelayTransportPublicationV1;
use crate::net::packet_transaction::StableProtocolReservationV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
pub(crate) use pkthere_socket_policy::v1::{IcmpChecksumMode, IpHeaderMode, SocketSendPolicy};
use pkthere_wire::checksum::{checksum16_bytes, checksum16_header, checksum16_header_parts};
use socket2::SockAddr;
use std::io::{self, IoSlice};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug)]
pub(crate) struct OutboundPayloadEvent<'a> {
    body: OutboundPayloadBody<'a>,
    pub(crate) icmp: Option<OutboundIcmpMeta>,
}

impl<'payload> OutboundPayloadEvent<'payload> {
    pub(crate) fn prepare_wire(
        &self,
        destination: &SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<PreparedWirePacketV1<'payload>> {
        prepare_wire_packet(destination, send_policy, source_ip, self)
    }
}

#[derive(Clone, Copy, Debug)]
enum OutboundPayloadBody<'a> {
    Event(&'a PayloadEvent<'a>),
    Control(IcmpTunnelControl),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutboundIcmpMeta {
    pub(crate) identity: WireIcmpIdentity,
    pub(crate) seq: u16,
    pub(crate) session_id: SessionId,
    pub(crate) reply: bool,
    pub(crate) reply_id_negotiation: Option<ReplyIdNegotiation>,
    pub(crate) control: Option<IcmpTunnelControl>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum PreparedOutboundPayloadEvent<'a> {
    Icmp {
        event: &'a PayloadEvent<'a>,
        identity: WireIcmpIdentity,
        session_id: SessionId,
        reply: bool,
        reply_id_negotiation: Option<ReplyIdNegotiation>,
        control: Option<IcmpTunnelControl>,
    },
    Transport(OutboundPayloadEvent<'a>),
}

impl PreparedOutboundPayloadEvent<'_> {
    /// Exercise the production encoder without a sequence reservation or a
    /// backend capability. The probe never returns transmissible ownership.
    pub(crate) fn probe_wire_layout(
        self,
        destination: &SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<()> {
        let outbound = match self {
            Self::Icmp {
                event,
                identity,
                session_id,
                reply,
                reply_id_negotiation,
                control,
            } => OutboundPayloadEvent {
                body: OutboundPayloadBody::Event(event),
                icmp: Some(OutboundIcmpMeta {
                    identity,
                    seq: 0,
                    session_id,
                    reply,
                    reply_id_negotiation,
                    control,
                }),
            },
            Self::Transport(outbound) => outbound,
        };
        let wire = prepare_wire_packet(destination, send_policy, source_ip, &outbound)?;
        let _observed_wire = std::hint::black_box(wire);
        Ok(())
    }
}

enum PreparedReplyReservationInnerV1<'event, 'capability> {
    Icmp {
        event: &'event PayloadEvent<'event>,
        identity: WireIcmpIdentity,
        session_id: SessionId,
        reply: bool,
        reply_id_negotiation: Option<ReplyIdNegotiation>,
        control: Option<IcmpTunnelControl>,
        capability: &'capability WorkerIcmpSequenceCapabilityV1,
        reply_sequence: AdmittedReplySequenceV1,
    },
    Transport(OutboundPayloadEvent<'event>),
}

/// Sealed pairing between one prepared reply and the exact protocol authority
/// needed to frame it. The caller cannot independently choose whether an ICMP
/// sequence exists after socket authority has been acquired.
#[must_use]
pub(crate) struct PreparedReplyReservationV1<'event, 'capability> {
    inner: PreparedReplyReservationInnerV1<'event, 'capability>,
}

enum PreparedReplyProtocolInnerV1<'event> {
    Icmp {
        outbound: OutboundPayloadEvent<'event>,
        _sequence: OutboundReplySequence,
    },
    Transport(OutboundPayloadEvent<'event>),
}

/// Protocol phase produced only by
/// [`StableProtocolReservationV1::acquire_protocol`](crate::net::packet_transaction::StableProtocolReservationV1::acquire_protocol).
/// It retains ICMP transmit authority through the send syscall.
#[must_use]
pub(crate) struct PreparedReplyProtocolV1<'event> {
    inner: PreparedReplyProtocolInnerV1<'event>,
}

/// Prepared data framing paired with the exact session claim derived from the
/// prepared ICMP variant. A worker cannot independently pair an ICMP payload
/// with a transport/no-sequence reservation.
#[must_use]
pub(crate) struct PreparedDataSendV1<'event, 'capability> {
    prepared: PreparedOutboundPayloadEvent<'event>,
    prepared_session: Option<PreparedOutboundSession<'capability>>,
}

#[must_use]
pub(crate) struct PreparedDataReservationV1<'event, 'capability> {
    prepared: PreparedOutboundPayloadEvent<'event>,
    reservation: OutboundDataReservationV1<'capability>,
}

#[must_use]
pub(crate) struct PreparedDataProtocolV1<'event, 'capability> {
    outbound: OutboundPayloadEvent<'event>,
    protocol: OutboundDataProtocol<'capability>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundManagedPayloadBackendV1<'socket, 'destination, 'event> {
    lease: ManagedSendLeaseV1<'socket>,
    destination: &'destination SockAddr,
    send_policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
    outbound: OutboundPayloadEvent<'event>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPreparedDataPayloadBackendV1<'event, 'capability, 'socket, 'destination> {
    protocol: BoundPreparedDataProtocolV1<'event, 'capability>,
    lease: ManagedSendLeaseV1<'socket>,
    destination: &'destination SockAddr,
    send_policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPreparedReplyPayloadBackendV1<'event, 'socket, 'destination> {
    protocol: PreparedReplyProtocolV1<'event>,
    lease: ManagedSendLeaseV1<'socket>,
    destination: &'destination SockAddr,
    send_policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
}

/// Immutable iovec arguments built before realtime authorization.
#[must_use = "prepared iovecs must be submitted while their wire owner is alive"]
pub(crate) struct PreparedWireSlicesV1<'wire> {
    slices: [IoSlice<'wire>; 4],
    start: usize,
}

impl<'wire> PreparedWireSlicesV1<'wire> {
    pub(super) fn from_icmp_parts(
        ip: Option<&'wire [u8; 20]>,
        icmp: &'wire [u8; 8],
        shim: &'wire [u8],
        payload: &'wire [u8],
    ) -> Self {
        let mut slices = [
            IoSlice::new(&[]),
            IoSlice::new(icmp),
            IoSlice::new(shim),
            IoSlice::new(payload),
        ];
        let start = if let Some(ip) = ip {
            slices[0] = IoSlice::new(ip);
            0
        } else {
            1
        };
        Self { slices, start }
    }

    pub(crate) fn as_slice(&self) -> &[IoSlice<'_>] {
        &self.slices[self.start..]
    }
}

impl PreparedWirePacketV1<'_> {
    pub(crate) fn slices(&self) -> PreparedWireSlicesV1<'_> {
        match self {
            Self::Transport { payload } => PreparedWireSlicesV1 {
                slices: [
                    IoSlice::new(payload),
                    IoSlice::new(&[]),
                    IoSlice::new(&[]),
                    IoSlice::new(&[]),
                ],
                start: 0,
            },
            Self::Icmp {
                ip_header,
                icmp_header,
                shim,
                shim_len,
                payload,
            } => PreparedWireSlicesV1::from_icmp_parts(
                ip_header.as_ref(),
                icmp_header,
                &shim[..*shim_len],
                payload,
            ),
        }
    }
}

impl<'event, 'capability> PreparedDataSendV1<'event, 'capability> {
    pub(crate) fn activation_recovery_already_claimed(&self) -> io::Result<bool> {
        self.prepared_session
            .as_ref()
            .map(PreparedOutboundSession::activation_recovery_already_claimed)
            .transpose()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))
            .map(Option::unwrap_or_default)
    }

    pub(crate) const fn has_session(&self) -> bool {
        self.prepared_session.is_some()
    }

    pub(crate) fn bind_protocol(
        self,
        tracked: bool,
        claim_activation_recovery: bool,
    ) -> PreparedDataReservationV1<'event, 'capability> {
        PreparedDataReservationV1 {
            prepared: self.prepared,
            reservation: outbound_data_reservation(
                self.prepared_session,
                tracked,
                claim_activation_recovery,
            ),
        }
    }
}

impl<'event, 'capability> PreparedDataProtocolV1<'event, 'capability> {
    /// Bind relay custody from the exact original packet already carried by
    /// this protocol. Locally generated cadence and plain ingress have no
    /// upstream request to reply to; a tunneled user packet does.
    pub(crate) fn bind_packet_relay_reply(
        self,
        flow_state: &'capability WorkerFlowSharedV1,
        client_sequence: &WorkerIcmpSequenceCapabilityV1,
        transport_publication: AcquiredRelayTransportPublicationV1,
        received_at: std::time::Instant,
        freshness: std::time::Duration,
    ) -> io::Result<BoundPreparedDataProtocolV1<'event, 'capability>> {
        let icmp = match self.outbound.body {
            OutboundPayloadBody::Event(PayloadEvent::UserPayload { icmp, .. }) => *icmp,
            _ => None,
        };
        let Some(icmp) = icmp else {
            return Ok(self.seal_without_relay());
        };
        let origin = match bind_admitted_reply_sequence(client_sequence, &icmp) {
            Ok(origin) => origin,
            Err(_) => {
                self.protocol.terminalize_pre_backend_rejection();
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
        };
        self.bind_relay_reply_origin(
            flow_state,
            origin,
            transport_publication,
            received_at,
            freshness,
        )
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }

    pub(crate) fn bind_relay_reply_origin(
        self,
        flow_state: &'capability WorkerFlowSharedV1,
        origin: AdmittedReplySequenceV1,
        transport_publication: AcquiredRelayTransportPublicationV1,
        received_at: std::time::Instant,
        freshness: std::time::Duration,
    ) -> Result<BoundPreparedDataProtocolV1<'event, 'capability>, RelayReplyRejectionV1> {
        let protocol = self.protocol.bind_relay_reply_origin(
            flow_state,
            origin,
            transport_publication,
            received_at,
            freshness,
        )?;
        Ok(BoundPreparedDataProtocolV1 {
            outbound: self.outbound,
            protocol,
        })
    }

    pub(crate) fn seal_without_relay(self) -> BoundPreparedDataProtocolV1<'event, 'capability> {
        BoundPreparedDataProtocolV1 {
            outbound: self.outbound,
            protocol: self.protocol.seal_without_relay(),
        }
    }
}

impl<'event, 'capability> BoundPreparedDataProtocolV1<'event, 'capability> {
    pub(crate) const fn activation_recovery_claimed(&self) -> bool {
        self.protocol.activation_recovery_claimed()
    }

    pub(crate) const fn send_identity(&self) -> Option<OutboundDataSendIdentityV1> {
        self.protocol.send_identity()
    }

    pub(crate) fn prepare_wire(
        &self,
        destination: &SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<PreparedWirePacketV1<'event>> {
        prepare_wire_packet(destination, send_policy, source_ip, &self.outbound)
    }

    /// Explicit terminal for a wire-preparation rejection. The protocol core
    /// mints its own fixed failure evidence; callers cannot provide a result or
    /// disposition.
    pub(crate) fn terminalize_pre_backend_rejection(self) {
        self.protocol.terminalize_pre_backend_rejection();
    }

    pub(crate) fn bind_backend<'socket, 'destination>(
        self,
        lease: ManagedSendLeaseV1<'socket>,
        destination: &'destination SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> BoundPreparedDataPayloadBackendV1<'event, 'capability, 'socket, 'destination> {
        BoundPreparedDataPayloadBackendV1 {
            protocol: self,
            lease,
            destination,
            send_policy,
            source_ip,
        }
    }
}

impl BoundPreparedDataPayloadBackendV1<'_, '_, '_, '_> {
    pub(crate) fn execute(
        self,
    ) -> (
        ManagedPacketBackendCompletionV1,
        Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired>,
    ) {
        let BoundPreparedDataProtocolV1 { outbound, protocol } = self.protocol;
        protocol
            .bind_ordinary_backend(
                self.lease,
                self.destination,
                self.send_policy,
                self.source_ip,
                &outbound,
            )
            .execute()
    }
}

impl<'event, 'capability> StableProtocolReservationV1
    for PreparedDataReservationV1<'event, 'capability>
{
    type Protocol = PreparedDataProtocolV1<'event, 'capability>;
    type Error = TxSequenceReservationErrorV1;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        let protocol = StableProtocolReservationV1::acquire_protocol(self.reservation)?;
        let outbound = self
            .prepared
            .finish_with_sequence(protocol.framing_sequence())
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "allocator-minted data protocol did not match its prepared payload",
                )
            });
        Ok(PreparedDataProtocolV1 { outbound, protocol })
    }
}

impl<'event> PreparedReplyProtocolV1<'event> {
    /// Executes the exact prepared reply and consumes its packet-bound
    /// protocol authority only after the backend has returned terminal syscall
    /// evidence. The caller cannot separate the reply sequence from the send.
    pub(crate) fn bind_backend<'socket, 'destination>(
        self,
        lease: ManagedSendLeaseV1<'socket>,
        destination: &'destination SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> BoundPreparedReplyPayloadBackendV1<'event, 'socket, 'destination> {
        BoundPreparedReplyPayloadBackendV1 {
            protocol: self,
            lease,
            destination,
            send_policy,
            source_ip,
        }
    }
}

impl BoundPreparedReplyPayloadBackendV1<'_, '_, '_> {
    pub(crate) fn execute(self) -> ManagedPacketBackendCompletionV1 {
        match self.protocol.inner {
            PreparedReplyProtocolInnerV1::Icmp {
                outbound,
                _sequence: sequence,
            } => {
                // The socket lease precedes the packet-bound reply authority.
                // Execute while both are live, terminalize the exact reply
                // sequence, and only then release SocketIo.
                let completion =
                    match outbound.prepare_wire(self.destination, self.send_policy, self.source_ip)
                    {
                        Ok(wire) => {
                            let slices = wire.slices();
                            self.lease
                                .observe_packet_backend(slices.as_slice(), self.destination)
                        }
                        Err(error) => {
                            ManagedPacketBackendCompletionV1::from_pre_backend_io_failure(error)
                        }
                    };
                sequence.terminal_release();
                self.lease.release();
                completion
            }
            PreparedReplyProtocolInnerV1::Transport(outbound) => self
                .lease
                .bind_payload_backend(self.destination, self.send_policy, self.source_ip, outbound)
                .execute(),
        }
    }
}

impl<'event, 'capability> StableProtocolReservationV1
    for PreparedReplyReservationV1<'event, 'capability>
{
    type Protocol = PreparedReplyProtocolV1<'event>;
    type Error = std::convert::Infallible;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        let inner = match self.inner {
            PreparedReplyReservationInnerV1::Icmp {
                event,
                identity,
                session_id,
                reply,
                reply_id_negotiation,
                control,
                capability,
                reply_sequence,
            } => {
                let sequence = reserve_outbound_reply_seq(capability, reply_sequence)
                    .unwrap_or_else(|_| {
                        fatal_invariant_or_shutdown_static(
                            "packet-bound ICMP reply sequence became stale before send",
                        )
                    });
                let outbound = OutboundPayloadEvent {
                    body: OutboundPayloadBody::Event(event),
                    icmp: Some(OutboundIcmpMeta {
                        identity,
                        seq: sequence.framing_sequence(),
                        session_id,
                        reply,
                        reply_id_negotiation,
                        control,
                    }),
                };
                PreparedReplyProtocolInnerV1::Icmp {
                    outbound,
                    _sequence: sequence,
                }
            }
            PreparedReplyReservationInnerV1::Transport(outbound) => {
                PreparedReplyProtocolInnerV1::Transport(outbound)
            }
        };
        Ok(PreparedReplyProtocolV1 { inner })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MissingPreparedIcmpSequence;

impl<'a> PreparedOutboundPayloadEvent<'a> {
    pub(crate) fn bind_reply_protocol<'capability>(
        self,
        capability: &'capability WorkerIcmpSequenceCapabilityV1,
        reply_sequence: Option<AdmittedReplySequenceV1>,
    ) -> Result<PreparedReplyReservationV1<'a, 'capability>, MissingPreparedIcmpSequence> {
        let inner = match self {
            Self::Icmp {
                event,
                identity,
                session_id,
                reply,
                reply_id_negotiation,
                control,
            } => {
                let reply_sequence = reply_sequence.ok_or(MissingPreparedIcmpSequence)?;
                PreparedReplyReservationInnerV1::Icmp {
                    event,
                    identity,
                    session_id,
                    reply,
                    reply_id_negotiation,
                    control,
                    capability,
                    reply_sequence,
                }
            }
            Self::Transport(outbound) => PreparedReplyReservationInnerV1::Transport(outbound),
        };
        Ok(PreparedReplyReservationV1 { inner })
    }

    #[inline]
    pub(crate) fn finish_control_reply(
        self,
    ) -> Result<OutboundPayloadEvent<'a>, MissingPreparedIcmpSequence> {
        let sequence = match self {
            Self::Icmp { event, .. } => event.icmp_meta().map(|meta| meta.seq()),
            Self::Transport(_) => None,
        };
        self.finish_with_sequence(sequence)
    }

    fn finish_with_sequence(
        self,
        icmp_seq: Option<u16>,
    ) -> Result<OutboundPayloadEvent<'a>, MissingPreparedIcmpSequence> {
        match self {
            Self::Icmp {
                event,
                identity,
                session_id,
                reply,
                reply_id_negotiation,
                control,
            } => {
                let seq = icmp_seq.ok_or(MissingPreparedIcmpSequence)?;
                Ok(OutboundPayloadEvent {
                    body: OutboundPayloadBody::Event(event),
                    icmp: Some(OutboundIcmpMeta {
                        identity,
                        seq,
                        session_id,
                        reply,
                        reply_id_negotiation,
                        control,
                    }),
                })
            }
            Self::Transport(outbound) => Ok(outbound),
        }
    }
}

pub(crate) fn prepare_outbound_payload_event<'a>(
    event: &'a PayloadEvent<'a>,
    icmp_header_id: u16,
    c2u: bool,
    source_id: u16,
    session_id: Option<SessionId>,
    reply_id_negotiation: Option<ReplyIdNegotiation>,
) -> io::Result<PreparedOutboundPayloadEvent<'a>> {
    if event.dst_proto() != SupportedProtocol::ICMP {
        if !event.is_user_payload() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        return Ok(PreparedOutboundPayloadEvent::Transport(
            OutboundPayloadEvent {
                body: OutboundPayloadBody::Event(event),
                icmp: None,
            },
        ));
    }

    let session_id = session_id.ok_or(io::ErrorKind::InvalidInput)?;
    let control = match reply_id_negotiation {
        Some(negotiation) if negotiation.is_negotiate() => {
            Some(IcmpTunnelControl::Negotiate(negotiation))
        }
        Some(negotiation) => Some(IcmpTunnelControl::NegotiateAck(negotiation)),
        None => event.icmp_meta().and_then(|icmp| icmp.control()),
    };
    Ok(PreparedOutboundPayloadEvent::Icmp {
        event,
        identity: WireIcmpIdentity {
            source_id: Some(source_id),
            destination_id: icmp_header_id,
        },
        session_id,
        reply: !c2u,
        reply_id_negotiation,
        control,
    })
}

pub(crate) fn prepare_outbound_data_event<'event, 'capability>(
    event: &'event PayloadEvent<'event>,
    icmp_header_id: u16,
    c2u: bool,
    source_id: u16,
    session_id: Option<SessionId>,
    reply_id_negotiation: Option<ReplyIdNegotiation>,
    capability: &'capability WorkerIcmpSequenceCapabilityV1,
) -> io::Result<PreparedDataSendV1<'event, 'capability>> {
    let prepared = prepare_outbound_payload_event(
        event,
        icmp_header_id,
        c2u,
        source_id,
        session_id,
        reply_id_negotiation,
    )?;
    let prepared_session = match prepared {
        PreparedOutboundPayloadEvent::Icmp { session_id, .. } => Some(
            claim_prepared_outbound_session(capability, session_id)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        ),
        PreparedOutboundPayloadEvent::Transport(_) => None,
    };
    Ok(PreparedDataSendV1 {
        prepared,
        prepared_session,
    })
}

pub(crate) fn outbound_control_payload_event(
    control: IcmpTunnelControl,
    icmp_header_id: u16,
    c2u: bool,
    icmp_seq: u16,
    source_id: u16,
    session_id: SessionId,
) -> OutboundPayloadEvent<'static> {
    OutboundPayloadEvent {
        body: OutboundPayloadBody::Control(control),
        icmp: Some(OutboundIcmpMeta {
            identity: WireIcmpIdentity {
                source_id: Some(source_id),
                destination_id: icmp_header_id,
            },
            seq: icmp_seq,
            session_id,
            reply: !c2u,
            reply_id_negotiation: None,
            control: Some(control),
        }),
    }
}

impl<'socket> ManagedSendLeaseV1<'socket> {
    pub(crate) fn bind_payload_backend<'destination, 'event>(
        self,
        dest_sa: &'destination SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
        outbound: OutboundPayloadEvent<'event>,
    ) -> BoundManagedPayloadBackendV1<'socket, 'destination, 'event> {
        BoundManagedPayloadBackendV1 {
            lease: self,
            destination: dest_sa,
            send_policy,
            source_ip,
            outbound,
        }
    }
}

impl BoundManagedPayloadBackendV1<'_, '_, '_> {
    pub(crate) fn execute(self) -> ManagedPacketBackendCompletionV1 {
        let wire = match prepare_wire_packet(
            self.destination,
            self.send_policy,
            self.source_ip,
            &self.outbound,
        ) {
            Ok(wire) => wire,
            Err(error) => {
                self.lease.release();
                return ManagedPacketBackendCompletionV1::from_pre_backend_io_failure(error);
            }
        };
        let slices = wire.slices();
        self.lease
            .bind_packet_backend(slices.as_slice(), self.destination)
            .execute()
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedControlPayloadBackendV1<'a, 'event> {
    socket: &'a ManagedSocket,
    destination: &'a SockAddr,
    send_policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
    event: &'a OutboundPayloadEvent<'event>,
}

impl<'a, 'event> PreparedControlPayloadBackendV1<'a, 'event> {
    pub(crate) fn bind(
        socket: &'a ManagedSocket,
        destination: &'a SockAddr,
        send_policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
        event: &'a OutboundPayloadEvent<'event>,
    ) -> Self {
        Self {
            socket,
            destination,
            send_policy,
            source_ip,
            event,
        }
    }

    pub(crate) fn execute(self) -> ManagedPacketBackendCompletionV1 {
        let lease = match self.socket.acquire_control_send_lease() {
            Ok(lease) => lease,
            Err(error) => {
                return ManagedPacketBackendCompletionV1::from_pre_backend_io_failure(error);
            }
        };
        let wire = match prepare_wire_packet(
            self.destination,
            self.send_policy,
            self.source_ip,
            self.event,
        ) {
            Ok(wire) => wire,
            Err(error) => {
                lease.release();
                return ManagedPacketBackendCompletionV1::from_pre_backend_io_failure(error);
            }
        };
        let slices = wire.slices();
        lease
            .bind_control_backend(slices.as_slice(), self.destination)
            .execute()
    }
}

fn prepare_wire_packet<'payload>(
    dest_sa: &SockAddr,
    send_policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
    event: &OutboundPayloadEvent<'payload>,
) -> io::Result<PreparedWirePacketV1<'payload>> {
    let Some(meta) = event.icmp else {
        return match event.body {
            OutboundPayloadBody::Event(PayloadEvent::UserPayload { bytes, .. }) => {
                Ok(PreparedWirePacketV1::Transport { payload: bytes })
            }
            OutboundPayloadBody::Event(
                PayloadEvent::SessionControl { .. } | PayloadEvent::CadencePacket { .. },
            )
            | OutboundPayloadBody::Control(_) => Err(io::ErrorKind::InvalidInput.into()),
        };
    };
    let mut hdr = [
        0,
        0,
        0,
        0,
        meta.identity.destination_id.to_be_bytes()[0],
        meta.identity.destination_id.to_be_bytes()[1],
        meta.seq.to_be_bytes()[0],
        meta.seq.to_be_bytes()[1],
    ];

    let mut shim_storage = [0u8; ICMP_TUNNEL_SHIM_MAX_LEN];
    let (prefix, payload): (&[u8], &[u8]) = match event.body {
        OutboundPayloadBody::Event(PayloadEvent::UserPayload { bytes, .. }) => {
            let source_id = meta.identity.source_id.ok_or(io::ErrorKind::InvalidInput)?;
            let prefix = encode_icmp_tunnel_prefix_with_source(
                IcmpTunnelFrameKind::UserPayload,
                meta.identity.destination_id,
                source_id,
                meta.session_id,
                meta.reply_id_negotiation,
                bytes.len(),
                &mut shim_storage,
            )?;
            (prefix, *bytes)
        }
        OutboundPayloadBody::Event(PayloadEvent::SessionControl { icmp, .. }) => {
            let source_id = meta.identity.source_id.ok_or(io::ErrorKind::InvalidInput)?;
            let control = meta
                .control
                .or_else(|| icmp.control())
                .ok_or(io::ErrorKind::InvalidInput)?;
            if control.session_id() != meta.session_id {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            (
                encode_icmp_control_prefix_with_source(
                    control,
                    meta.identity.destination_id,
                    source_id,
                    &mut shim_storage,
                )?,
                &[],
            )
        }
        OutboundPayloadBody::Control(control) => {
            let source_id = meta.identity.source_id.ok_or(io::ErrorKind::InvalidInput)?;
            if control.session_id() != meta.session_id {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            (
                encode_icmp_control_prefix_with_source(
                    control,
                    meta.identity.destination_id,
                    source_id,
                    &mut shim_storage,
                )?,
                &[],
            )
        }
        OutboundPayloadBody::Event(PayloadEvent::CadencePacket { .. }) => (
            encode_icmp_tunnel_prefix_with_source(
                IcmpTunnelFrameKind::Cadence,
                meta.identity.destination_id,
                meta.identity.source_id.ok_or(io::ErrorKind::InvalidInput)?,
                meta.session_id,
                None,
                0,
                &mut shim_storage,
            )?,
            &[],
        ),
    };

    hdr[0] = if dest_sa.is_ipv6() {
        128u8 | (meta.reply as u8)
    } else {
        8u8 * (!meta.reply as u8)
    };
    let cksum = match send_policy.icmp_checksum {
        IcmpChecksumMode::KernelComputed => 0u16,
        IcmpChecksumMode::ApplicationComputed => {
            if dest_sa.is_ipv6() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if prefix.is_empty() {
                checksum16_header(&hdr, payload)
            } else {
                checksum16_header_parts(&hdr, prefix, payload)
            }
        }
    };

    let cksum_bytes = cksum.to_be_bytes();
    hdr[2] = cksum_bytes[0];
    hdr[3] = cksum_bytes[1];

    let ip_header = match send_policy.ip_header {
        IpHeaderMode::PayloadOnly => None,
        IpHeaderMode::Ipv4HeaderIncluded => {
            let total_len = 20usize + hdr.len() + prefix.len() + payload.len();
            let src = match source_ip {
                Some(IpAddr::V4(ip)) if !ip.is_unspecified() => ip,
                _ => {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
            };
            let dst = dest_sa
                .as_socket_ipv4()
                .map(|addr| *addr.ip())
                .ok_or(io::ErrorKind::InvalidInput)?;

            let len_bytes = u16::try_from(total_len)
                .map_err(|_| io::ErrorKind::InvalidInput)?
                .to_be_bytes();
            let src_bytes = src.octets();
            let dst_bytes = dst.octets();

            let mut ip_hdr = [
                0x45,
                0,
                len_bytes[0],
                len_bytes[1],
                0,
                0,
                0,
                0,
                64,
                1,
                0,
                0,
                src_bytes[0],
                src_bytes[1],
                src_bytes[2],
                src_bytes[3],
                dst_bytes[0],
                dst_bytes[1],
                dst_bytes[2],
                dst_bytes[3],
            ];
            let checksum = checksum16_bytes(&ip_hdr).to_be_bytes();
            ip_hdr[10] = checksum[0];
            ip_hdr[11] = checksum[1];

            Some(ip_hdr)
        }
    };

    let shim_len = prefix.len();
    Ok(PreparedWirePacketV1::Icmp {
        ip_header,
        icmp_header: hdr,
        shim: shim_storage,
        shim_len,
        payload,
    })
}
