use super::SessionAuthority;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::HandshakeAsyncCauseOwnerV1::Timeout;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::observations::ExactControlObservation;
use crate::flow_state::observations::ExpectedControlAckV1::Negotiation;
use crate::flow_state::{ControlObservationLanes, ExpiredReplyIdHandshakeV1, ReplyIdHandshake};
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::HandshakeShutdownEvidenceV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::Instant;

impl ReplyIdHandshake {
    fn bind_timeout_cause(self) -> Self {
        match self {
            Self::Sending {
                identity,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                attempts,
                ..
            } => Self::Sending {
                identity,
                cancellation: Some(Timeout),
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                attempts,
            },
            Self::Committing {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                ..
            } => Self::Committing {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation: Some(Timeout),
            },
            Self::ManagerPublished {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                ..
            } => Self::ManagerPublished {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation: Some(Timeout),
            },
            other => other,
        }
    }
}

pub(in crate::net::flow_state) fn expire_handshake(
    state: &SessionAuthority,
    control_observations: &ControlObservationLanes,
    flow_epoch: u64,
    peer_flow: Option<ClientFlowKey>,
    now: Instant,
) -> Option<ExpiredReplyIdHandshakeV1> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let async_timeout_due = match &sessions.control.upstream_reply_id_handshake {
        ReplyIdHandshake::Sending {
            absolute_deadline, ..
        }
        | ReplyIdHandshake::Committing {
            absolute_deadline, ..
        }
        | ReplyIdHandshake::ManagerPublished {
            absolute_deadline, ..
        } => now >= *absolute_deadline,
        _ => false,
    };
    if async_timeout_due {
        let previous = std::mem::replace(
            &mut sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired,
        );
        sessions.control.upstream_reply_id_handshake = previous.bind_timeout_cause();
        sessions.terminal_release();
        return None;
    }
    let pending_key = sessions.control.upstream_pending_key;
    let pending_challenge = sessions.control.upstream_pending_challenge;
    let expired = match &mut sessions.control.upstream_reply_id_handshake {
        ReplyIdHandshake::Pending {
            expected_ack_destination_id,
            instance,
            started_s,
            absolute_deadline,
            payload,
            control,
            ..
        } if !match pending_key {
            Some(session_key) => control_observations.blocks_exact_control_ack(
                ExactControlObservation {
                    flow_epoch,
                    c2u: false,
                    peer_flow,
                    remote_source_id: *expected_ack_destination_id,
                    local_destination_id: *expected_ack_destination_id,
                    deadline: *absolute_deadline,
                },
                control,
                Negotiation {
                    session_key,
                    challenge: pending_challenge,
                },
            ),
            None => false,
        } && !control.in_flight()
            && now >= *absolute_deadline =>
        {
            Some(ExpiredReplyIdHandshakeV1 {
                expected_ack_destination_id: *expected_ack_destination_id,
                instance: *instance,
                started_s: *started_s,
                buffered_len: payload.payload_len(),
                buffered_trace: payload.trace(),
            })
        }
        ReplyIdHandshake::AckedRetryable {
            commit,
            expected_ack_destination_id,
            instance,
            started_s,
            absolute_deadline,
            ..
        } if now >= *absolute_deadline => {
            let payload = commit.payload();
            Some(ExpiredReplyIdHandshakeV1 {
                expected_ack_destination_id: *expected_ack_destination_id,
                instance: *instance,
                started_s: *started_s,
                buffered_len: payload.payload_len(),
                buffered_trace: payload.trace(),
            })
        }
        ReplyIdHandshake::Pending { .. }
        | ReplyIdHandshake::Committing { .. }
        | ReplyIdHandshake::ManagerPublished { .. }
        | ReplyIdHandshake::Sending { .. }
        | ReplyIdHandshake::AckedRetryable { .. }
        | ReplyIdHandshake::NotRequired
        | ReplyIdHandshake::Acked { .. } => None,
    };
    let mut terminal_payload = None;
    if expired.is_some() {
        sessions.clear_transmit_session();
        let previous = std::mem::replace(
            &mut sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired,
        );
        match previous {
            ReplyIdHandshake::Pending {
                control, payload, ..
            } => {
                sessions.pool.recycle_control_send(control);
                terminal_payload = Some(payload);
            }
            ReplyIdHandshake::AckedRetryable { commit, .. } => {
                terminal_payload = Some(commit.terminalize_expired().unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static(
                        "handshake expiry lost its verified absolute deadline",
                    )
                }));
            }
            other => {
                sessions.control.upstream_reply_id_handshake = other;
            }
        }
    }
    sessions.terminal_release();
    if let Some(payload) = terminal_payload {
        payload.finish();
    }
    expired
}

#[must_use]
pub(in crate::net::flow_state) struct HandshakeShutdownFinalityV1 {
    pub(in crate::net::flow_state) payload: Option<ControlPacketProxyV1>,
    pub(in crate::net::flow_state) awaiting_send_completion: bool,
}

pub(in crate::net::flow_state) fn finish_handshake_for_shutdown(
    sessions: &mut SessionPoolTxLifecycleV1,
    evidence: HandshakeShutdownEvidenceV1,
) -> HandshakeShutdownFinalityV1 {
    let previous = std::mem::replace(
        &mut sessions.control.upstream_reply_id_handshake,
        ReplyIdHandshake::NotRequired,
    );
    let mut payload = None;
    let mut awaiting_send_completion = false;
    match previous {
        ReplyIdHandshake::Pending {
            control,
            payload: owned_payload,
            ..
        } => {
            sessions.pool.recycle_control_send(control);
            payload = Some(owned_payload);
        }
        ReplyIdHandshake::Committing {
            commit, control, ..
        } => {
            sessions.pool.recycle_control_send(control);
            payload = Some(commit.bind_shutdown(evidence).terminalize());
        }
        owner @ ReplyIdHandshake::ManagerPublished { .. } => {
            sessions.control.upstream_reply_id_handshake = owner.bind_timeout_cause();
            awaiting_send_completion = true;
        }
        ReplyIdHandshake::AckedRetryable { commit, .. } => {
            payload = Some(commit.bind_shutdown(evidence).terminalize());
        }
        owner @ ReplyIdHandshake::Sending { .. } => {
            sessions.control.upstream_reply_id_handshake = owner.bind_timeout_cause();
            awaiting_send_completion = true;
        }
        ReplyIdHandshake::NotRequired | ReplyIdHandshake::Acked { .. } => {}
    }
    if !awaiting_send_completion {
        sessions.control.upstream_pending_key = None;
        sessions.control.upstream_pending_challenge = None;
    }
    HandshakeShutdownFinalityV1 {
        payload,
        awaiting_send_completion,
    }
}
