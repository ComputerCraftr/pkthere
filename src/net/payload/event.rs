use super::IcmpPayloadMeta;
use crate::cli::SupportedProtocol;
#[cfg(test)]
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::{IcmpTunnelControl, ResetRequired, SessionId};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PayloadEvent<'a> {
    UserPayload {
        dst_proto: SupportedProtocol,
        bytes: &'a [u8],
        icmp: Option<IcmpPayloadMeta>,
    },
    SessionControl {
        dst_proto: SupportedProtocol,
        bytes: &'a [u8],
        icmp: IcmpPayloadMeta,
    },
    CadencePacket {
        icmp: IcmpPayloadMeta,
    },
}

impl<'a> PayloadEvent<'a> {
    #[inline]
    pub(crate) fn icmp_meta(&self) -> Option<&IcmpPayloadMeta> {
        match self {
            Self::UserPayload { icmp, .. } => icmp.as_ref(),
            Self::SessionControl { icmp, .. } => Some(icmp),
            Self::CadencePacket { icmp } => Some(icmp),
        }
    }

    #[inline]
    pub(crate) const fn is_user_payload(&self) -> bool {
        matches!(self, Self::UserPayload { .. })
    }

    #[inline]
    pub(crate) const fn is_session_control(&self) -> bool {
        matches!(self, Self::SessionControl { .. })
    }

    #[inline]
    pub(crate) const fn is_cadence_packet(&self) -> bool {
        matches!(self, Self::CadencePacket { .. })
    }

    #[inline]
    pub(crate) const fn payload_len(&self) -> usize {
        match self {
            Self::UserPayload { bytes, .. } | Self::SessionControl { bytes, .. } => bytes.len(),
            Self::CadencePacket { .. } => 0,
        }
    }

    #[inline]
    pub(crate) const fn dst_proto(&self) -> SupportedProtocol {
        match self {
            Self::UserPayload { dst_proto, .. } | Self::SessionControl { dst_proto, .. } => {
                *dst_proto
            }
            Self::CadencePacket { .. } => SupportedProtocol::ICMP,
        }
    }

    #[inline]
    #[cfg(test)]
    pub(crate) const fn user_payload(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        dst_proto: SupportedProtocol,
        bytes: &'a [u8],
    ) -> Self {
        Self::UserPayload {
            dst_proto,
            bytes,
            icmp: Some(IcmpPayloadMeta::new(
                remote_source_id,
                inbound_header_ident,
                seq,
                SessionId::for_tests(),
                None,
            )),
        }
    }

    #[inline]
    pub(crate) fn icmp_user_payload(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        session_id: SessionId,
        dst_proto: SupportedProtocol,
        bytes: &'a [u8],
    ) -> Self {
        Self::UserPayload {
            dst_proto,
            bytes,
            icmp: Some(IcmpPayloadMeta::new(
                remote_source_id,
                inbound_header_ident,
                seq,
                session_id,
                None,
            )),
        }
    }

    #[inline]
    pub(crate) const fn user_payload_plain(dst_proto: SupportedProtocol, bytes: &'a [u8]) -> Self {
        Self::UserPayload {
            dst_proto,
            bytes,
            icmp: None,
        }
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn session_control(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        dst_proto: SupportedProtocol,
        bytes: &'a [u8],
        advertised_reply_id: Option<u16>,
    ) -> Self {
        Self::SessionControl {
            dst_proto,
            bytes,
            icmp: IcmpPayloadMeta::new(
                remote_source_id,
                inbound_header_ident,
                seq,
                SessionId::for_tests(),
                match advertised_reply_id {
                    Some(reply_id) => ReplyIdNegotiation::negotiate(reply_id),
                    None => None,
                },
            ),
        }
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn session_control_negotiation(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        session_id: SessionId,
        dst_proto: SupportedProtocol,
        reply_id: ReplyIdNegotiation,
    ) -> Self {
        Self::SessionControl {
            dst_proto,
            bytes: &[],
            icmp: IcmpPayloadMeta::new(
                remote_source_id,
                inbound_header_ident,
                seq,
                session_id,
                Some(reply_id),
            ),
        }
    }

    pub(crate) fn session_reset_required(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        dst_proto: SupportedProtocol,
        reset_required: ResetRequired,
    ) -> Self {
        Self::SessionControl {
            dst_proto,
            bytes: &[],
            icmp: IcmpPayloadMeta::new_reset(
                remote_source_id,
                inbound_header_ident,
                seq,
                reset_required,
            ),
        }
    }

    pub(crate) fn session_control_v3(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        dst_proto: SupportedProtocol,
        control: IcmpTunnelControl,
    ) -> Self {
        Self::SessionControl {
            dst_proto,
            bytes: &[],
            icmp: IcmpPayloadMeta::new_control(
                remote_source_id,
                inbound_header_ident,
                seq,
                control,
            ),
        }
    }

    #[inline]
    pub(crate) const fn cadence_packet(
        inbound_header_ident: u16,
        seq: u16,
        session_id: SessionId,
    ) -> Self {
        Self::cadence_packet_with_source(
            inbound_header_ident,
            inbound_header_ident,
            seq,
            session_id,
        )
    }

    #[inline]
    pub(crate) const fn cadence_packet_with_source(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        session_id: SessionId,
    ) -> Self {
        Self::CadencePacket {
            icmp: IcmpPayloadMeta::new(
                remote_source_id,
                inbound_header_ident,
                seq,
                session_id,
                None,
            ),
        }
    }
}
