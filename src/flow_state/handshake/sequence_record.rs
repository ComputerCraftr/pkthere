use super::{BoundReplyIdControlSendLeaseV1, BoundSequencedReplyIdControlSendLeaseV1};
use crate::authority::AuthorityTryLockError::Authority;
use crate::authority::AuthorityTryLockError::WouldBlock;
use crate::flow_state::{
    ReplyIdControlSendLeaseV1, ReplyIdControlSequenceRecordV1, ReplyIdHandshake,
    ReplyIdHandshakeInvariantError, SequencedReplyIdControlSendLeaseV1,
};
use crate::runtime_support::publish_process_fatal_static;

#[must_use]
pub(in crate::net::flow_state) enum BoundReplyIdControlSequenceRecordV1 {
    Recorded(BoundSequencedReplyIdControlSendLeaseV1),
    HandshakeAdvanced,
    ResetWon,
}

#[must_use]
pub(in crate::net::flow_state) enum HandshakeControlSequenceAttemptV1 {
    Resolved(BoundReplyIdControlSequenceRecordV1),
    Contended(BoundReplyIdControlSendLeaseV1),
}

#[must_use]
enum RawHandshakeControlSequenceAttemptV1 {
    Resolved(ReplyIdControlSequenceRecordV1),
    Contended(ReplyIdControlSendLeaseV1),
}

pub(in crate::net::flow_state) fn record_handshake_control_sequence(
    bound: BoundReplyIdControlSendLeaseV1,
    sequence: u16,
) -> Result<HandshakeControlSequenceAttemptV1, ReplyIdHandshakeInvariantError> {
    let BoundReplyIdControlSendLeaseV1 { authority, lease } = bound;
    Ok(
        match record_handshake_control_sequence_core(&authority, lease, sequence)? {
            RawHandshakeControlSequenceAttemptV1::Resolved(record) => {
                HandshakeControlSequenceAttemptV1::Resolved(match record {
                    ReplyIdControlSequenceRecordV1::Recorded(lease) => {
                        BoundReplyIdControlSequenceRecordV1::Recorded(
                            BoundSequencedReplyIdControlSendLeaseV1 { authority, lease },
                        )
                    }
                    ReplyIdControlSequenceRecordV1::HandshakeAdvanced => {
                        BoundReplyIdControlSequenceRecordV1::HandshakeAdvanced
                    }
                    ReplyIdControlSequenceRecordV1::ResetWon => {
                        BoundReplyIdControlSequenceRecordV1::ResetWon
                    }
                })
            }
            RawHandshakeControlSequenceAttemptV1::Contended(lease) => {
                HandshakeControlSequenceAttemptV1::Contended(authority.bind_unsequenced(lease))
            }
        },
    )
}

fn record_handshake_control_sequence_core(
    authority: &super::ReplyIdControlCompletionAuthorityV1,
    lease: ReplyIdControlSendLeaseV1,
    sequence: u16,
) -> Result<RawHandshakeControlSequenceAttemptV1, ReplyIdHandshakeInvariantError> {
    let lock_attempt = {
        let state = authority.state()?;
        match state.session_pool_tx.try_lock() {
            Ok(sessions) => Some(sessions),
            Err(WouldBlock) => None,
            Err(Authority(_)) => {
                publish_process_fatal_static(
                    "control-send sequence publication violated its authority contract",
                );
                return Err(ReplyIdHandshakeInvariantError);
            }
        }
    };
    let Some(mut sessions) = lock_attempt else {
        return Ok(RawHandshakeControlSequenceAttemptV1::Contended(lease));
    };
    let resolved = 'resolved: {
        if sessions.control.control_lease_epoch_exhausted
            || lease.owner.control_lease_epoch != sessions.control.control_lease_epoch
        {
            break 'resolved Ok(ReplyIdControlSequenceRecordV1::ResetWon);
        }
        if lease.owner.generation_advance {
            let Some(advance) = sessions.pool.upstream_generation_advance.as_mut() else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            if advance.current != lease.owner.session_key {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            }
            let ReplyIdControlSendLeaseV1 { owner, attempt } = lease;
            let attempt = match advance.control.record_sequence(attempt, sequence) {
                Ok(attempt) => attempt,
                Err(error) => break 'resolved Err(error),
            };
            break 'resolved Ok(ReplyIdControlSequenceRecordV1::Recorded(
                SequencedReplyIdControlSendLeaseV1 { owner, attempt },
            ));
        }
        if lease.owner.reserve {
            let candidate_matches = match sessions.pool.upstream_reserve_handshake.as_ref() {
                Some(owner) => owner.candidate.session_key == lease.owner.session_key,
                None => false,
            };
            if !candidate_matches {
                let mut ready = false;
                for session in &sessions.pool.upstream_ready_sessions {
                    if session.session_key == lease.owner.session_key {
                        ready = true;
                        break;
                    }
                }
                break 'resolved if ready {
                    Ok(ReplyIdControlSequenceRecordV1::HandshakeAdvanced)
                } else {
                    Err(ReplyIdHandshakeInvariantError)
                };
            }
            let Some(owner) = sessions.pool.upstream_reserve_handshake.as_mut() else {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            };
            let candidate = &mut owner.candidate;
            if candidate.expected_ack_destination_id != lease.owner.expected_ack_destination_id {
                break 'resolved Err(ReplyIdHandshakeInvariantError);
            }
            let ReplyIdControlSendLeaseV1 { owner, attempt } = lease;
            let attempt = match candidate.control.record_sequence(attempt, sequence) {
                Ok(attempt) => attempt,
                Err(error) => break 'resolved Err(error),
            };
            break 'resolved Ok(ReplyIdControlSequenceRecordV1::Recorded(
                SequencedReplyIdControlSendLeaseV1 { owner, attempt },
            ));
        }
        let ReplyIdHandshake::Pending {
            expected_ack_destination_id,
            instance,
            control,
            ..
        } = &mut sessions.control.upstream_reply_id_handshake
        else {
            break 'resolved if matches!(
                sessions.control.upstream_reply_id_handshake,
                ReplyIdHandshake::Committing { instance, .. }
                    | ReplyIdHandshake::ManagerPublished { instance, .. }
                    | ReplyIdHandshake::Sending { instance, .. }
                    | ReplyIdHandshake::AckedRetryable { instance, .. }
                    | ReplyIdHandshake::Acked { instance }
                if instance == lease.owner.session_id.get()
            ) {
                Ok(ReplyIdControlSequenceRecordV1::HandshakeAdvanced)
            } else {
                Err(ReplyIdHandshakeInvariantError)
            };
        };
        if *instance != lease.owner.session_id.get()
            || *expected_ack_destination_id != lease.owner.expected_ack_destination_id
        {
            break 'resolved Err(ReplyIdHandshakeInvariantError);
        }
        let ReplyIdControlSendLeaseV1 { owner, attempt } = lease;
        let attempt = match control.record_sequence(attempt, sequence) {
            Ok(attempt) => attempt,
            Err(error) => break 'resolved Err(error),
        };
        break 'resolved Ok(ReplyIdControlSequenceRecordV1::Recorded(
            SequencedReplyIdControlSendLeaseV1 { owner, attempt },
        ));
    };
    sessions.terminal_release();
    resolved.map(RawHandshakeControlSequenceAttemptV1::Resolved)
}
