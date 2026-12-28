use super::ReplyIdHandshake;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionKey;
use std::time::Instant;

pub(in crate::net::flow_state) fn rollover_challenge_matches(
    sessions: &SessionPoolTxLifecycleV1,
    reset: ResetRequired,
    expected_ack_destination_id: u16,
    now: Instant,
) -> bool {
    let receiver_generation_matches = reset.receiver_generation().is_none()
        || reset.receiver_generation()
            == sessions
                .pool
                .upstream_active_key
                .map(SessionKey::generation);
    receiver_generation_matches
        && (sessions
            .pool
            .upstream_reserve_handshake
            .as_ref()
            .map(|owner| &owner.candidate)
            .is_some_and(|candidate| {
                now < candidate.control.deadline()
                    && candidate.expected_ack_destination_id == expected_ack_destination_id
                    && candidate.session_key.session_id() == reset.rejected_session()
                    && candidate.control.acknowledges(reset.rejected_sequence())
            })
            || (sessions
                .control
                .upstream_pending_key
                .is_some_and(|key| key.session_id() == reset.rejected_session())
                && matches!(
                    &sessions.control.upstream_reply_id_handshake,
                    ReplyIdHandshake::Pending {
                        expected_ack_destination_id: pending_destination,
                        control,
                        ..
                    } if *pending_destination == expected_ack_destination_id
                        && control.acknowledges(reset.rejected_sequence())
                )))
}

pub(in crate::net::flow_state) fn rollover_challenge_is_in_flight(
    sessions: &SessionPoolTxLifecycleV1,
    reset: ResetRequired,
    expected_ack_destination_id: u16,
    now: Instant,
) -> bool {
    sessions
        .pool
        .upstream_reserve_handshake
        .as_ref()
        .map(|owner| &owner.candidate)
        .is_some_and(|candidate| {
            now < candidate.control.deadline()
                && candidate.expected_ack_destination_id == expected_ack_destination_id
                && candidate.session_key.session_id() == reset.rejected_session()
                && candidate
                    .control
                    .sequence_in_flight(reset.rejected_sequence())
        })
        || (sessions
            .control
            .upstream_pending_key
            .is_some_and(|key| key.session_id() == reset.rejected_session())
            && matches!(
                &sessions.control.upstream_reply_id_handshake,
                ReplyIdHandshake::Pending {
                    expected_ack_destination_id: pending_destination,
                    control,
                    ..
                } if *pending_destination == expected_ack_destination_id
                    && control.sequence_in_flight(reset.rejected_sequence())
            ))
}
