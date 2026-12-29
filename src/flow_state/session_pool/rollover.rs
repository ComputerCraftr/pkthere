use super::evidence::{rollover_challenge_is_in_flight, rollover_challenge_matches};
use crate::flow_state::{FlowRuntimeState, ReplyIdHandshake, SessionKey};
use std::io;
use std::time::Instant;

impl FlowRuntimeState {
    pub(crate) fn accept_upstream_rollover_challenge(
        &self,
        sequences: &crate::net::icmp_sequence::SharedIcmpSequenceState,
        reset: crate::net::framing_shim::ResetRequired,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
    ) -> io::Result<bool> {
        if reset.rejected_kind() != crate::net::framing_shim::RejectedFrameKind::Negotiate {
            return Ok(false);
        }
        {
            let mut sessions =
                crate::runtime_support::lock_authority_or_shutdown(&self.sessions, "flow session");
            if !rollover_challenge_matches(&sessions, reset, expected_ack_destination_id, now) {
                return Ok(false);
            }
            if rollover_challenge_is_in_flight(&sessions, reset, expected_ack_destination_id, now) {
                let deferred = crate::flow_state::DeferredPeerControl::ResetRequired {
                    control: reset,
                    observed_at: now,
                };
                if !sessions.defer_peer_control(deferred) {
                    return Ok(false);
                }
                return Ok(true);
            }
        }

        let replacement = SessionKey::fresh_initial()?;
        let mut sessions =
            crate::runtime_support::lock_authority_or_shutdown(&self.sessions, "flow session");
        if !rollover_challenge_matches(&sessions, reset, expected_ack_destination_id, now) {
            return Ok(false);
        }
        if let Some(rejected_key) = sessions
            .control
            .upstream_pending_key
            .filter(|key| key.session_id() == reset.rejected_session())
        {
            let previous = std::mem::replace(
                &mut sessions.control.upstream_reply_id_handshake,
                ReplyIdHandshake::NotRequired,
            );
            let ReplyIdHandshake::Pending {
                expected_ack_destination_id: pending_destination,
                started_s,
                absolute_deadline,
                payload,
                mut control,
                ..
            } = previous
            else {
                sessions.control.upstream_reply_id_handshake = previous;
                return Ok(false);
            };
            if pending_destination != expected_ack_destination_id
                || !control.was_sent(reset.rejected_sequence())
            {
                control.restart(now).map_err(|_| {
                    io::Error::other("cannot restart an in-flight handshake control")
                })?;
                sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                    expected_ack_destination_id: pending_destination,
                    instance: reset.rejected_session().get(),
                    started_s,
                    absolute_deadline,
                    payload,
                    control,
                };
                return Ok(false);
            }
            let Some(challenge) = crate::net::framing_shim::ChallengeControl::new(
                expected_ack_destination_id,
                reset.challenge(),
                reset.receiver_generation(),
                crate::net::framing_shim::RejectedFrameEvidence::Negotiate {
                    candidate: rejected_key,
                    sequence: reset.rejected_sequence(),
                },
                replacement,
            ) else {
                control.restart(now).map_err(|_| {
                    io::Error::other("cannot restart an in-flight handshake control")
                })?;
                sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                    expected_ack_destination_id: pending_destination,
                    instance: rejected_key.session_id().get(),
                    started_s,
                    absolute_deadline,
                    payload,
                    control,
                };
                return Err(io::Error::other(
                    "challenge negotiation requires nonzero reply ID",
                ));
            };
            // One rejected primary, the bounded ready queue and one candidate.
            let mut retired =
                [rejected_key.session_id(); crate::cli::MAX_ICMP_SESSION_POOL_SIZE + 2];
            let mut count = 1;
            for key in sessions
                .upstream_pool
                .upstream_ready_sessions
                .iter()
                .map(|entry| entry.session_key)
                .chain(
                    sessions
                        .upstream_pool
                        .upstream_reserve_handshake
                        .iter()
                        .map(|entry| entry.session_key),
                )
            {
                retired[count] = key.session_id();
                count += 1;
            }
            if !sessions.upstream_pool.upstream_ready_sessions.is_empty() {
                sessions.upstream_pool.upstream_ready_sessions.clear();
                sessions.publish_upstream_pool_change();
            }
            sessions.invalidate_control_leases();
            sessions.upstream_pool.clear_reserve_handshakes();
            sessions.upstream_pool.clear_generation_advance();
            sessions.control.upstream_pending_key = Some(replacement);
            sessions.control.upstream_pending_challenge = Some(challenge);
            control.reset_for_new_transaction(now, absolute_deadline);
            sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance: replacement.session_id().get(),
                started_s,
                absolute_deadline,
                payload,
                control,
            };
            sessions.reset_recovery.reset_responses_accepted = sessions
                .reset_recovery
                .reset_responses_accepted
                .saturating_add(1);
            drop(sessions);
            sequences.retire_outbound_sessions(&retired[..count]);
            return Ok(true);
        }
        let Some(candidate) = sessions
            .upstream_pool
            .upstream_reserve_handshake
            .as_mut()
            .filter(|candidate| {
                candidate.session_key.session_id() == reset.rejected_session()
                    && candidate.control.was_sent(reset.rejected_sequence())
            })
        else {
            return Ok(false);
        };
        let rejected_key = candidate.session_key;
        let challenge = crate::net::framing_shim::ChallengeControl::new(
            expected_ack_destination_id,
            reset.challenge(),
            reset.receiver_generation(),
            crate::net::framing_shim::RejectedFrameEvidence::Negotiate {
                candidate: rejected_key,
                sequence: reset.rejected_sequence(),
            },
            replacement,
        )
        .ok_or_else(|| io::Error::other("challenge negotiation requires nonzero reply ID"))?;
        candidate
            .control
            .reset_for_new_transaction(now, candidate_deadline);
        candidate.session_key = replacement;
        candidate.started_at = now;
        candidate.challenge = Some(challenge);
        sessions.invalidate_control_leases();
        drop(sessions);
        sequences.retire_outbound_sessions(&[rejected_key.session_id()]);
        Ok(true)
    }
}
