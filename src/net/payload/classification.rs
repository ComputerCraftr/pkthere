use super::{C2uSessionControlDecision, PayloadEvent, U2cDecision};
use crate::cli::{RuntimeConfig, SupportedProtocol};
use crate::net::framing_shim::{IcmpTunnelControl, ReplyIdNegotiation};
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::SequenceAdmissionError;
use crate::net::icmp_sequence::SequenceAdmissionError::UnexpectedEventKind;
use crate::net::icmp_sequence::{
    WorkerIcmpSequenceCapabilityV1, admit_inbound_sequence, admit_reply_sequence,
    bind_admitted_reply_sequence,
};
use crate::net::sync_icmp::sync_catchup_window;
use std::io;

#[derive(Debug)]
#[must_use = "U2C admission must drive disposition and consume packet-bound reply evidence"]
pub(crate) struct U2cAdmissionV1 {
    pub(super) decision: U2cDecision,
    pub(super) reply_sequence: Option<AdmittedReplySequenceV1>,
}

impl U2cAdmissionV1 {
    pub(crate) const fn decision(&self) -> U2cDecision {
        self.decision
    }

    pub(crate) const fn should_send(&self) -> bool {
        self.decision.should_send()
    }

    pub(crate) fn into_reply_sequence(self) -> Option<AdmittedReplySequenceV1> {
        self.reply_sequence
    }
}

impl PartialEq<U2cDecision> for U2cAdmissionV1 {
    fn eq(&self, other: &U2cDecision) -> bool {
        self.decision == *other
    }
}

#[inline]
pub(crate) fn reply_id_negotiation_for_c2u(
    event: &PayloadEvent<'_>,
    reply_id_acked: bool,
    advertised_local_reply_id: u16,
) -> io::Result<Option<ReplyIdNegotiation>> {
    let dst_proto = match event {
        PayloadEvent::UserPayload { dst_proto, .. } => *dst_proto,
        _ => return Ok(None),
    };
    if dst_proto != SupportedProtocol::ICMP {
        return Ok(None);
    }
    if advertised_local_reply_id == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    if reply_id_acked {
        Ok(None)
    } else {
        ReplyIdNegotiation::fresh_negotiation(advertised_local_reply_id)
    }
}

#[inline]
pub(crate) fn reply_id_negotiation_for_u2c_listener_reply(
    event: &PayloadEvent<'_>,
    advertised_local_reply_id: Option<u16>,
) -> Option<ReplyIdNegotiation> {
    let icmp = match event {
        PayloadEvent::SessionControl { icmp, .. } => icmp,
        _ => return None,
    };

    if !icmp.negotiates_reply_id() {
        return None;
    }

    let reply_id = match advertised_local_reply_id {
        Some(id) => id,
        None => icmp.flow_identity().remote_source_id(),
    };
    if reply_id == 0 {
        return None;
    }

    icmp.reply_id_negotiation().and_then(|negotiation| {
        ReplyIdNegotiation::acknowledge_key_and_challenge(
            reply_id,
            negotiation.session_key(),
            negotiation.reset_challenge(),
        )
    })
}

pub(crate) fn classify_u2c_event(
    cfg: &RuntimeConfig,
    event: &PayloadEvent<'_>,
    sequence_capability: &WorkerIcmpSequenceCapabilityV1,
) -> Result<U2cAdmissionV1, SequenceAdmissionError> {
    if event.is_session_control() {
        return if cfg.listen_proto == SupportedProtocol::ICMP && cfg.is_icmp_sync_enabled() {
            let icmp = event.icmp_meta().ok_or(UnexpectedEventKind)?;
            Ok(U2cAdmissionV1 {
                decision: U2cDecision::ForwardSessionControl,
                reply_sequence: Some(bind_admitted_reply_sequence(sequence_capability, icmp)?),
            })
        } else {
            Ok(U2cAdmissionV1 {
                decision: U2cDecision::ConsumeSessionControl,
                reply_sequence: None,
            })
        };
    }

    let icmp = match event {
        PayloadEvent::UserPayload {
            icmp: Some(icmp), ..
        } => icmp,
        PayloadEvent::UserPayload { icmp: None, .. } => {
            return Ok(U2cAdmissionV1 {
                decision: U2cDecision::ForwardPayload,
                reply_sequence: None,
            });
        }
        PayloadEvent::SessionControl { .. } => {
            return Ok(U2cAdmissionV1 {
                decision: U2cDecision::ConsumeSessionControl,
                reply_sequence: None,
            });
        }
        PayloadEvent::CadencePacket { icmp } => icmp,
    };

    let catchup_window = if cfg.is_icmp_sync_enabled() {
        Some(sync_catchup_window(cfg).map_err(|_| SequenceAdmissionError::StaleSync)?)
    } else {
        None
    };
    admit_reply_sequence(sequence_capability, icmp, catchup_window)?;

    if event.is_cadence_packet() {
        Ok(U2cAdmissionV1 {
            decision: U2cDecision::ConsumeCadence,
            reply_sequence: None,
        })
    } else {
        Ok(U2cAdmissionV1 {
            decision: U2cDecision::ForwardPayload,
            reply_sequence: Some(bind_admitted_reply_sequence(sequence_capability, icmp)?),
        })
    }
}

pub(crate) fn classify_c2u_session_control_event(
    cfg: &RuntimeConfig,
    event: &PayloadEvent<'_>,
) -> io::Result<C2uSessionControlDecision> {
    let (icmp, dst_proto) = match event {
        PayloadEvent::SessionControl {
            icmp, dst_proto, ..
        } => (icmp, *dst_proto),
        _ => {
            return Err(io::ErrorKind::InvalidData.into());
        }
    };
    match icmp.control() {
        Some(
            IcmpTunnelControl::Negotiate(_)
            | IcmpTunnelControl::ChallengeNegotiate(_)
            | IcmpTunnelControl::GenerationAdvance(_),
        ) => return Ok(C2uSessionControlDecision::ReplyLocally),
        Some(
            IcmpTunnelControl::NegotiateAck(_)
            | IcmpTunnelControl::ResetRequired(_)
            | IcmpTunnelControl::ChallengeAck(_)
            | IcmpTunnelControl::GenerationAdvanceAck(_)
            | IcmpTunnelControl::SessionActivated(_),
        ) => return Ok(C2uSessionControlDecision::Consume),
        None => {}
    }
    if dst_proto == SupportedProtocol::ICMP && cfg.is_icmp_sync_enabled() {
        Ok(C2uSessionControlDecision::Forward)
    } else {
        Ok(C2uSessionControlDecision::Consume)
    }
}

pub(crate) fn classify_c2u_data_or_cadence_event(
    event: &PayloadEvent<'_>,
    capability: &mut WorkerIcmpSequenceCapabilityV1,
) -> Result<(), SequenceAdmissionError> {
    let icmp = match event {
        PayloadEvent::UserPayload {
            icmp: Some(icmp), ..
        }
        | PayloadEvent::CadencePacket { icmp } => icmp,
        PayloadEvent::UserPayload { icmp: None, .. } => return Ok(()),
        PayloadEvent::SessionControl { .. } => {
            return Err(UnexpectedEventKind);
        }
    };
    admit_inbound_sequence(capability, icmp, None)?;
    Ok(())
}
