use super::{AdmittedIcmpIdentity, IcmpControlMeta, IcmpPayloadMeta};
use crate::net::framing_shim::{IcmpTunnelControl, ReplyIdNegotiation, ResetRequired, SessionId};

impl IcmpPayloadMeta {
    #[inline]
    pub(crate) const fn new(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        session_id: SessionId,
        reply_id_negotiation: Option<ReplyIdNegotiation>,
    ) -> Self {
        Self {
            flow_identity: AdmittedIcmpIdentity {
                remote_source_id,
                local_destination_id: inbound_header_ident,
            },
            seq,
            session_id,
            control: match reply_id_negotiation {
                Some(negotiation) if negotiation.is_negotiate() => {
                    IcmpControlMeta::Control(IcmpTunnelControl::Negotiate(negotiation))
                }
                Some(negotiation) => {
                    IcmpControlMeta::Control(IcmpTunnelControl::NegotiateAck(negotiation))
                }
                None => IcmpControlMeta::None,
            },
        }
    }

    pub(crate) const fn new_reset(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        reset_required: ResetRequired,
    ) -> Self {
        Self {
            flow_identity: AdmittedIcmpIdentity {
                remote_source_id,
                local_destination_id: inbound_header_ident,
            },
            seq,
            session_id: reset_required.rejected_session(),
            control: IcmpControlMeta::Control(IcmpTunnelControl::ResetRequired(reset_required)),
        }
    }

    pub(crate) const fn new_control(
        remote_source_id: u16,
        inbound_header_ident: u16,
        seq: u16,
        control: IcmpTunnelControl,
    ) -> Self {
        Self {
            flow_identity: AdmittedIcmpIdentity {
                remote_source_id,
                local_destination_id: inbound_header_ident,
            },
            seq,
            session_id: control.session_id(),
            control: IcmpControlMeta::Control(control),
        }
    }

    #[inline]
    pub(crate) const fn flow_identity(self) -> AdmittedIcmpIdentity {
        self.flow_identity
    }

    #[inline]
    pub(crate) const fn inbound_header_ident(self) -> u16 {
        self.flow_identity.local_destination_id()
    }

    #[inline]
    pub(crate) const fn seq(self) -> u16 {
        self.seq
    }

    #[inline]
    pub(crate) const fn session_id(self) -> SessionId {
        self.session_id
    }

    #[inline]
    pub(crate) const fn reply_id_negotiation(self) -> Option<ReplyIdNegotiation> {
        match self.control {
            IcmpControlMeta::Control(
                IcmpTunnelControl::Negotiate(negotiation)
                | IcmpTunnelControl::NegotiateAck(negotiation),
            ) => Some(negotiation),
            IcmpControlMeta::None | IcmpControlMeta::Control(_) => None,
        }
    }

    pub(crate) const fn reset_required(self) -> Option<ResetRequired> {
        match self.control {
            IcmpControlMeta::Control(IcmpTunnelControl::ResetRequired(reset)) => Some(reset),
            IcmpControlMeta::None | IcmpControlMeta::Control(_) => None,
        }
    }

    pub(crate) const fn control(self) -> Option<IcmpTunnelControl> {
        match self.control {
            IcmpControlMeta::Control(control) => Some(control),
            IcmpControlMeta::None => None,
        }
    }

    #[inline]
    pub(crate) const fn advertised_reply_id(self) -> Option<u16> {
        match self.control {
            IcmpControlMeta::Control(
                IcmpTunnelControl::Negotiate(negotiation)
                | IcmpTunnelControl::NegotiateAck(negotiation),
            ) => Some(negotiation.reply_id()),
            IcmpControlMeta::Control(IcmpTunnelControl::ChallengeNegotiate(challenge))
            | IcmpControlMeta::Control(IcmpTunnelControl::ChallengeAck(challenge)) => {
                Some(challenge.reply_id())
            }
            IcmpControlMeta::None | IcmpControlMeta::Control(_) => None,
        }
    }

    #[inline]
    pub(crate) const fn negotiates_reply_id(self) -> bool {
        matches!(
            self.control,
            IcmpControlMeta::Control(IcmpTunnelControl::Negotiate(
                ReplyIdNegotiation::Negotiate { .. }
            )) | IcmpControlMeta::Control(IcmpTunnelControl::ChallengeNegotiate(_))
        )
    }

    #[inline]
    pub(crate) const fn acknowledges_reply_id(self) -> bool {
        matches!(
            self.control,
            IcmpControlMeta::Control(IcmpTunnelControl::NegotiateAck(
                ReplyIdNegotiation::Acknowledge { .. }
            )) | IcmpControlMeta::Control(IcmpTunnelControl::ChallengeAck(_))
        )
    }
}
