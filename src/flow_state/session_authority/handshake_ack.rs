use crate::authority::{ControlPlaneCellV1, tags::SessionPoolTxV1};
use crate::diagnostics::PacketTraceId;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedTxHandshakeObservationV1;
use crate::flow_state::ReplyIdHandshakeAck;
use crate::flow_state::ReplyIdHandshakeAckIgnored;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::TxHandshakeAckObservationV1;
#[cfg(test)]
use crate::flow_state::TxHandshakeAckRouteV1;
#[cfg(test)]
use crate::flow_state::TxHandshakeControlClassificationV1;
#[cfg(test)]
use crate::flow_state::VerifiedTxControlObservationV1;
use crate::net::framing_shim::ChallengeControl;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeAck;
use crate::net::framing_shim::IcmpTunnelControl::NegotiateAck;
use crate::net::framing_shim::SessionKey;
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::Instant;
impl OwnedTxHandshakeObservationV1 {
    pub(crate) fn execute_handshake_ack(
        self,
        state: &FlowRuntimeStateV1,
    ) -> TxHandshakeAckExecutionV1 {
        let (_flow_epoch, icmp, observed_at, route, trace) = self.into_parts();
        let observed_ack_destination_id = icmp.inbound_header_ident();
        let peer_source_id = icmp.flow_identity().remote_source_id();
        if icmp.acknowledges_reply_id()
            && !icmp.negotiates_reply_id()
            && observed_ack_destination_id == route.expected_destination_id
        {
            let Some((control, peer_reply_id, session_key)) = (match icmp.control() {
                Some(control @ NegotiateAck(negotiation)) => {
                    Some((control, negotiation.reply_id(), negotiation.session_key()))
                }
                Some(control @ ChallengeAck(challenge)) => {
                    Some((control, challenge.reply_id(), challenge.new_session()))
                }
                _ => None,
            }) else {
                return TxHandshakeAckExecutionV1::NotAck;
            };
            let acknowledgement = state.ack_upstream_icmp_control(
                observed_ack_destination_id,
                control,
                icmp.seq(),
                observed_at,
                Some(trace),
            );
            return TxHandshakeAckExecutionV1::Observed(TxHandshakeAckObservationV1 {
                acknowledgement,
                peer_source_id,
                peer_reply_id,
                #[cfg(test)]
                observed_ack_destination_id,
                observed_topology_epoch: route.observed_topology_epoch,
                flow_owner: state.ownership_id(),
                session_key,
            });
        }

        let reflected = route.reflected_kernel_echo
            && icmp.reply_id_negotiation().is_some_and(|negotiation| {
                negotiation.is_negotiate()
                    && negotiation.reply_id() == route.expected_destination_id
            })
            && peer_source_id == route.expected_destination_id;
        let Some(negotiation) = reflected.then(|| icmp.reply_id_negotiation()).flatten() else {
            return TxHandshakeAckExecutionV1::NotAck;
        };
        let peer_reply_id = negotiation.reply_id();
        let acknowledgement = state.ack_upstream_reply_id_handshake_key(
            observed_ack_destination_id,
            negotiation.session_key(),
            icmp.seq(),
            negotiation.reset_challenge(),
            observed_at,
            Some(trace),
        );
        TxHandshakeAckExecutionV1::Observed(TxHandshakeAckObservationV1 {
            acknowledgement,
            peer_source_id: peer_reply_id,
            peer_reply_id,
            #[cfg(test)]
            observed_ack_destination_id,
            observed_topology_epoch: route.observed_topology_epoch,
            flow_owner: state.ownership_id(),
            session_key: negotiation.session_key(),
        })
    }
}

fn execute_handshake_control_observation(
    state: &ControlPlaneCellV1<SessionPoolTxV1, SessionPoolTxLifecycleV1>,
    observed_ack_destination_id: u16,
    observed_key: SessionKey,
    observed_sequence: u16,
    observed_challenge: Option<ChallengeControl>,
    observed_at: Instant,
    trigger_trace: Option<PacketTraceId>,
) -> ReplyIdHandshakeAck {
    let mut owner = lock_authority_or_shutdown(state, "transmit session pool");
    let acknowledgement = owner.acknowledge_handshake_control(
        observed_ack_destination_id,
        observed_key,
        observed_sequence,
        observed_challenge,
        observed_at,
        trigger_trace,
    );
    owner.terminal_release();
    acknowledgement
}

#[cfg(test)]
impl VerifiedTxControlObservationV1<'_> {
    pub(crate) fn execute_handshake_ack(
        self,
        state: &FlowRuntimeStateV1,
        route: TxHandshakeAckRouteV1,
        trace: PacketTraceId,
    ) -> TxHandshakeAckExecutionV1 {
        match self.classify_handshake_control(route, trace) {
            TxHandshakeControlClassificationV1::Handshake(observation) => {
                observation.execute_handshake_ack(state)
            }
            TxHandshakeControlClassificationV1::NotHandshake(_) => {
                TxHandshakeAckExecutionV1::NotAck
            }
        }
    }
}

impl FlowRuntimeStateV1 {
    fn ack_upstream_reply_id_handshake_key(
        &self,
        observed_ack_destination_id: u16,
        observed_key: SessionKey,
        observed_sequence: u16,
        observed_reset_challenge: u64,
        observed_at: std::time::Instant,
        trigger_trace: Option<PacketTraceId>,
    ) -> ReplyIdHandshakeAck {
        let observed_challenge = {
            let sessions = lock_authority_or_shutdown(&self.session_pool_tx, "flow session");
            let candidate_challenge = match sessions.pool.upstream_reserve_handshake.as_ref() {
                Some(owner) if owner.candidate.session_key == observed_key => {
                    owner.candidate.challenge
                }
                _ => None,
            };
            let pending_challenge = if sessions.control.upstream_pending_key == Some(observed_key) {
                sessions.control.upstream_pending_challenge
            } else {
                None
            };
            let challenge = match candidate_challenge {
                Some(challenge) => Some(challenge),
                None => pending_challenge,
            };
            let challenge = match challenge {
                Some(challenge) if challenge.challenge().get() == observed_reset_challenge => {
                    Some(challenge)
                }
                _ => None,
            };
            sessions.terminal_release();
            challenge
        };
        if observed_reset_challenge != 0 && observed_challenge.is_none() {
            return ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongInstance {
                expected_instance: observed_key.session_id().get(),
                observed_instance: observed_key.session_id().get(),
                buffered_trace: None,
                trigger_trace,
            });
        }
        execute_handshake_control_observation(
            &self.session_pool_tx,
            observed_ack_destination_id,
            observed_key,
            observed_sequence,
            observed_challenge,
            observed_at,
            trigger_trace,
        )
    }

    fn ack_upstream_icmp_control(
        &self,
        observed_ack_destination_id: u16,
        observed_control: IcmpTunnelControl,
        observed_sequence: u16,
        observed_at: std::time::Instant,
        trigger_trace: Option<PacketTraceId>,
    ) -> ReplyIdHandshakeAck {
        let (observed_key, observed_challenge) = match observed_control {
            NegotiateAck(negotiation) => (negotiation.session_key(), None),
            ChallengeAck(challenge) => (challenge.new_session(), Some(challenge)),
            _ => {
                return ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::NoPending {
                    trigger_trace,
                });
            }
        };
        execute_handshake_control_observation(
            &self.session_pool_tx,
            observed_ack_destination_id,
            observed_key,
            observed_sequence,
            observed_challenge,
            observed_at,
            trigger_trace,
        )
    }
}
use super::{
    PendingReadySessionAckV1, TxHandshakeAckPublicationV1, UpstreamHandshakeCommitRequestV1,
};

impl TxHandshakeAckObservationV1 {
    pub(crate) fn into_publication(self) -> TxHandshakeAckPublicationV1 {
        match self.acknowledgement {
            ReplyIdHandshakeAck::Matched { token, .. } => {
                TxHandshakeAckPublicationV1::Matched(UpstreamHandshakeCommitRequestV1 {
                    observed_topology_epoch: self.observed_topology_epoch,
                    peer_source_id: self.peer_source_id,
                    peer_reply_id: self.peer_reply_id,
                    flow_owner: self.flow_owner,
                    session_key: self.session_key,
                    token: Some(token),
                    armed: true,
                })
            }
            ReplyIdHandshakeAck::ReserveReady { .. } => {
                TxHandshakeAckPublicationV1::ReserveReady(PendingReadySessionAckV1 {
                    flow_owner: self.flow_owner,
                    session_key: self.session_key,
                })
            }
            ReplyIdHandshakeAck::Ignored(_) => TxHandshakeAckPublicationV1::Ignored,
        }
    }

    #[cfg(test)]
    pub(crate) fn into_parts(self) -> (ReplyIdHandshakeAck, u16, u16, u16, u64) {
        (
            self.acknowledgement,
            self.peer_source_id,
            self.peer_reply_id,
            self.observed_ack_destination_id,
            self.observed_topology_epoch,
        )
    }

    #[cfg(test)]
    pub(crate) fn publishes_reserve_for_test(&self) -> bool {
        matches!(
            self.acknowledgement,
            ReplyIdHandshakeAck::ReserveReady { .. }
        )
    }
}
