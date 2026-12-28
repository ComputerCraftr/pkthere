use super::{
    ConsumedHandshakeRollbackResolutionV1, ConsumedHandshakeSendResolutionV1,
    HandshakeRetryPreparationResolutionV1, HandshakeTerminalCauseV1, RetryableHandshakeV1,
};
use crate::flow_state::HandshakeAsyncCauseOwnerV1::{Reset, Timeout};
use crate::flow_state::handshake::{SessionAuthority, retry_backoff};
use crate::flow_state::{
    HandshakeAsyncCauseOwnerV1, HandshakeRollbackOutcome, ReplyIdControlCompletionAuthorityV1,
    ReplyIdHandshake, ReplyIdHandshakeCommitTokenV1, ReplyIdHandshakeInvariantError,
    ReplyIdHandshakeTransitionError, ReplyIdPayloadSendLeaseV1, ReplyPayloadDisposition,
};
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::worker_support::ReplyPayloadSendCompletionV1;
use std::time::Instant;

pub(in crate::net::flow_state) fn lease_due_handshake_payload(
    state: &SessionAuthority,
    now: Instant,
) -> Option<ReplyIdPayloadSendLeaseV1> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let guard = &mut sessions.control.upstream_reply_id_handshake;
    let previous = std::mem::replace(guard, ReplyIdHandshake::NotRequired);
    let result = match previous {
        ReplyIdHandshake::AckedRetryable {
            commit,
            expected_ack_destination_id,
            instance,
            started_s,
            absolute_deadline,
            next_attempt,
            attempts,
        } if now >= next_attempt => {
            let lease = commit.begin_send();
            let identity = lease.identity();
            *guard = ReplyIdHandshake::Sending {
                identity,
                cancellation: None,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                attempts: attempts.saturating_add(1),
            };
            Some(lease)
        }
        other => {
            *guard = other;
            None
        }
    };
    sessions.terminal_release();
    result
}

/// Exact flow authority moved with one leased reply-payload send.
#[must_use = "bound reply payload lease must reach its exact terminal core"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundReplyIdPayloadSendLeaseV1 {
    authority: ReplyIdControlCompletionAuthorityV1,
    lease: ReplyIdPayloadSendLeaseV1,
}

impl ReplyIdControlCompletionAuthorityV1 {
    pub(in crate::net::flow_state) fn bind_payload(
        self,
        lease: ReplyIdPayloadSendLeaseV1,
    ) -> BoundReplyIdPayloadSendLeaseV1 {
        BoundReplyIdPayloadSendLeaseV1 {
            authority: self,
            lease,
        }
    }
}

impl BoundReplyIdPayloadSendLeaseV1 {
    pub(crate) fn into_reply_task(
        self,
    ) -> crate::flow_state::send_transaction_core::ReplyPayloadSendTaskV1 {
        crate::flow_state::send_transaction_core::ReplyPayloadSendTaskV1 {
            lease: std::mem::ManuallyDrop::new(Some(self)),
            terminal: false,
        }
    }
    #[cfg(test)]
    pub(in crate::net::flow_state) fn payload(&self) -> &ControlPacketProxyV1 {
        self.lease.payload()
    }
}

impl crate::flow_state::send_transaction_core::CompletedReplyPayloadSendV1 {
    pub(crate) fn terminalize_control_plane(
        self,
    ) -> Result<
        (
            ReplyPayloadSendResolutionV1,
            Option<crate::worker_support::RecoveryPayloadRetentionV1>,
        ),
        ReplyIdHandshakeInvariantError,
    > {
        let Self {
            mut task,
            completion,
            recovery,
        } = self;
        let lease = task.lease.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "reply payload send task lost its terminal lease",
            )
        });
        if matches!(
            completion.terminal,
            crate::flow_state::send_transaction_core::ReplyPayloadSendTerminalV1::NotSubmitted
        ) {
            lease.authority.state()?.invalidate_maintenance_schedule();
        }
        let result = finish_handshake_send(lease, completion);
        task.terminal = true;
        result.map(|resolution| (resolution, recovery))
    }
}

impl HandshakeTerminalCauseV1 {
    fn bind_rollback_payload(self, payload: ControlPacketProxyV1) -> HandshakeRollbackOutcome {
        match self {
            Self::Reset => HandshakeRollbackOutcome::ResetApplied { payload },
            Self::Timeout => HandshakeRollbackOutcome::TimedOut { payload },
        }
    }
}

pub(in crate::net::flow_state) fn rollback_handshake(
    state: &SessionAuthority,
    token: ReplyIdHandshakeCommitTokenV1,
) -> Result<HandshakeRollbackOutcome, ReplyIdHandshakeTransitionError> {
    let mut sessions = lock_authority_or_shutdown(state, "flow session");
    let guard = &mut sessions.control.upstream_reply_id_handshake;
    let previous = std::mem::replace(guard, ReplyIdHandshake::NotRequired);
    let result = 'resolved: {
        match previous {
            ReplyIdHandshake::Committing {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation,
            } => {
                if commit.identity() != token.instance {
                    *guard = ReplyIdHandshake::Committing {
                        commit,
                        control,
                        expected_ack_destination_id,
                        instance,
                        started_s,
                        absolute_deadline,
                        cancellation,
                    };
                    break 'resolved Err(ReplyIdHandshakeTransitionError::StaleToken);
                }
                let rollback = match cancellation {
                    Some(cause) => commit.resolve_cancellation(cause),
                    None => commit.resolve_rollback(),
                };
                match rollback.consume() {
                    ConsumedHandshakeRollbackResolutionV1::Terminal(terminal) => {
                        sessions.pool.recycle_control_send(control);
                        sessions.clear_transmit_session();
                        let (payload, cause) = terminal.into_parts();
                        Ok(cause.bind_rollback_payload(payload))
                    }
                    ConsumedHandshakeRollbackResolutionV1::Retryable(owner) => {
                        let prepared = match owner.bind_control(control).prepare() {
                            HandshakeRetryPreparationResolutionV1::Prepared(prepared) => prepared,
                            failure @ HandshakeRetryPreparationResolutionV1::Failed(_) => {
                                break 'resolved Err(failure.terminalize_failed_retained());
                            }
                        };
                        let (payload, control) = prepared.into_pending_parts();
                        *guard = ReplyIdHandshake::Pending {
                            expected_ack_destination_id,
                            instance,
                            started_s,
                            absolute_deadline,
                            payload,
                            control,
                        };
                        Ok(HandshakeRollbackOutcome::Retryable)
                    }
                }
            }
            other => {
                *guard = other;
                Err(ReplyIdHandshakeTransitionError::InvalidPhase)
            }
        }
    };
    sessions.terminal_release();
    result
}

#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ReplyPayloadSendResolutionV1 {
    #[cfg(test)]
    disposition: ReplyPayloadDisposition,
    terminal_payload: Option<ControlPacketProxyV1>,
}

impl ReplyPayloadSendResolutionV1 {
    fn from_core(
        disposition: ReplyPayloadDisposition,
        terminal_payload: Option<ControlPacketProxyV1>,
    ) -> Self {
        // The disposition is diagnostic-only outside tests. Its lifecycle decision
        // has already been applied to the exact bound session by this core.
        disposition.discard_observational();
        Self {
            #[cfg(test)]
            disposition,
            terminal_payload,
        }
    }

    #[cfg(test)]
    pub(crate) const fn disposition(&self) -> ReplyPayloadDisposition {
        self.disposition
    }

    pub(crate) fn into_terminal_payload(mut self) -> Option<ControlPacketProxyV1> {
        self.terminal_payload.take()
    }
}

#[must_use = "bound async handshake cause must terminalize its exact retryable owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundAsyncRetryableTerminationV1 {
    cause: HandshakeAsyncCauseOwnerV1,
    retryable: RetryableHandshakeV1<ControlPacketProxyV1>,
}

impl HandshakeAsyncCauseOwnerV1 {
    fn into_reply_payload_disposition(self) -> ReplyPayloadDisposition {
        match self {
            Self::Timeout => ReplyPayloadDisposition::FailedTerminal,
            Self::Reset => ReplyPayloadDisposition::Reset,
        }
    }

    fn bind_retryable(
        self,
        retryable: RetryableHandshakeV1<ControlPacketProxyV1>,
    ) -> BoundAsyncRetryableTerminationV1 {
        BoundAsyncRetryableTerminationV1 {
            cause: self,
            retryable,
        }
    }
}

impl BoundAsyncRetryableTerminationV1 {
    fn terminalize(self) -> (ReplyPayloadDisposition, ControlPacketProxyV1) {
        let disposition = match &self.cause {
            Timeout => ReplyPayloadDisposition::FailedTerminal,
            Reset => ReplyPayloadDisposition::Reset,
        };
        let payload = self.retryable.bind_terminal_cause(self.cause).terminalize();
        (disposition, payload)
    }
}

pub(in crate::net::flow_state) fn finish_handshake_send(
    bound: BoundReplyIdPayloadSendLeaseV1,
    completion: ReplyPayloadSendCompletionV1,
) -> Result<ReplyPayloadSendResolutionV1, ReplyIdHandshakeInvariantError> {
    let BoundReplyIdPayloadSendLeaseV1 { authority, lease } = bound;
    let state = authority.state()?;
    let mut sessions = lock_authority_or_shutdown(&state.session_pool_tx, "flow session");
    let result = 'resolved: {
        let previous = std::mem::replace(
            &mut sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired,
        );
        let ReplyIdHandshake::Sending {
            identity,
            cancellation,
            expected_ack_destination_id,
            instance,
            started_s,
            absolute_deadline,
            attempts,
        } = previous
        else {
            sessions.control.upstream_reply_id_handshake = previous;
            break 'resolved Err(ReplyIdHandshakeInvariantError);
        };
        if lease.identity() != identity {
            sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Sending {
                identity,
                cancellation,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                attempts,
            };
            break 'resolved Err(ReplyIdHandshakeInvariantError);
        }
        break 'resolved match lease.resolve(completion).consume() {
            ConsumedHandshakeSendResolutionV1::Terminal(terminal_payload) => {
                let disposition = match cancellation {
                    None => {
                        sessions.control.upstream_reply_id_handshake =
                            ReplyIdHandshake::Acked { instance };
                        ReplyPayloadDisposition::Sent
                    }
                    Some(reason) => {
                        sessions.clear_transmit_session();
                        reason.into_reply_payload_disposition()
                    }
                };
                Ok(ReplyPayloadSendResolutionV1::from_core(
                    disposition,
                    Some(terminal_payload.into_payload()),
                ))
            }
            ConsumedHandshakeSendResolutionV1::Retryable(retryable) => match cancellation {
                None => {
                    sessions.control.upstream_reply_id_handshake =
                        ReplyIdHandshake::AckedRetryable {
                            commit: retryable,
                            expected_ack_destination_id,
                            instance,
                            started_s,
                            absolute_deadline,
                            next_attempt: Instant::now() + retry_backoff(),
                            attempts,
                        };
                    Ok(ReplyPayloadSendResolutionV1::from_core(
                        ReplyPayloadDisposition::FailedRetryable,
                        None,
                    ))
                }
                Some(reason) => {
                    sessions.clear_transmit_session();
                    let (disposition, payload) = reason.bind_retryable(retryable).terminalize();
                    Ok(ReplyPayloadSendResolutionV1::from_core(
                        disposition,
                        Some(payload),
                    ))
                }
            },
        };
    };
    sessions.terminal_release();
    result
}
