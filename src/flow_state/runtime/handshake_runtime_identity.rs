use super::{
    ClientFlowTransactionV1, Instant, ReplyIdHandshake, ReplyIdHandshakeBegin,
    ReplyIdHandshakeInvariantError, SessionId, SessionKey,
};
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::flow_state::runtime::FlowAuthorityError;
use crate::flow_state::runtime::FlowMutationError;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::lock_authority_or_shutdown;

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a prepared Tx identity must be consumed by its bound replacement transaction"]
pub(crate) struct PreparedTxSessionIdentityV1 {
    replaces: SessionId,
    replacement: SessionKey,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound Tx identity must be consumed by its exact replacement transaction"]
pub(in crate::net::flow_state) struct BoundTxSessionIdentityV1 {
    replacement: SessionKey,
}

impl ControlPlaneTxIdentityAuthorityV1 {
    pub(crate) fn mint_bound_replacement(
        &mut self,
        replaces: SessionId,
    ) -> std::io::Result<PreparedTxSessionIdentityV1> {
        Ok(PreparedTxSessionIdentityV1 {
            replaces,
            replacement: SessionKey::fresh_initial()?,
        })
    }
}

impl PreparedTxSessionIdentityV1 {
    pub(in crate::net::flow_state) fn bind_owner(
        self,
        replaces: SessionId,
    ) -> Result<BoundTxSessionIdentityV1, ReplyIdHandshakeInvariantError> {
        if self.replaces != replaces {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(BoundTxSessionIdentityV1 {
            replacement: self.replacement,
        })
    }

    #[cfg(test)]
    pub(crate) const fn prepared_for_test(replaces: SessionId, replacement: SessionKey) -> Self {
        Self {
            replaces,
            replacement,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(in crate::net::flow_state) fn weakened_duplicate_for_test(&self) -> Self {
        Self {
            replaces: self.replaces,
            replacement: self.replacement,
        }
    }
}

impl BoundTxSessionIdentityV1 {
    pub(in crate::net::flow_state) fn consume(self) -> SessionKey {
        self.replacement
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "an upstream rekey request must consume its prepared identity and packet"]
pub(in crate::net::flow_state) struct UpstreamRekeyRequestV1 {
    old_session_id: SessionId,
    identity: BoundTxSessionIdentityV1,
    expected_ack_destination_id: u16,
    started_s: u64,
    absolute_deadline: Instant,
    payload: ControlPacketProxyV1,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound upstream rekey must execute its exact flow authority"]
pub(in crate::net::flow_state) struct BoundUpstreamRekeyV1<'state> {
    transition: ClientFlowTransactionV1<'state>,
    request: UpstreamRekeyRequestV1,
}

impl UpstreamRekeyRequestV1 {
    pub(in crate::net::flow_state) const fn new(
        old_session_id: SessionId,
        identity: BoundTxSessionIdentityV1,
        expected_ack_destination_id: u16,
        started_s: u64,
        absolute_deadline: Instant,
        payload: ControlPacketProxyV1,
    ) -> Self {
        Self {
            old_session_id,
            identity,
            expected_ack_destination_id,
            started_s,
            absolute_deadline,
            payload,
        }
    }

    pub(in crate::net::flow_state) fn bind_execution<'state>(
        self,
        transition: ClientFlowTransactionV1<'state>,
    ) -> BoundUpstreamRekeyV1<'state> {
        BoundUpstreamRekeyV1 {
            transition,
            request: self,
        }
    }
}

impl BoundUpstreamRekeyV1<'_> {
    pub(in crate::net::flow_state) fn execute(
        self,
    ) -> Result<ReplyIdHandshakeBegin, super::FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let Self {
            transition,
            request,
        } = self;
        let state = transition.runtime_state();
        let UpstreamRekeyRequestV1 {
            old_session_id,
            identity,
            expected_ack_destination_id,
            started_s,
            absolute_deadline,
            payload,
        } = request;
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        let mut sessions = lock_authority_or_shutdown(&state.session_pool_tx, "flow session");
        let result = (|| {
            let ReplyIdHandshake::Acked { instance } = sessions.control.upstream_reply_id_handshake
            else {
                return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
            };
            if instance != old_session_id.get() || sessions.active.transmit != Some(old_session_id)
            {
                return Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError));
            }
            sessions
                .authorize_primary_rekey_admission()
                .map_err(FlowMutationError::Operation)?;
            let buffered_len = payload.payload_len();
            let buffered_trace = payload.trace();
            let new_session_key = identity.consume();
            let new_session_id = new_session_key.session_id();
            let control = sessions
                .pool
                .take_control_send(payload.received_at(), absolute_deadline)
                .map_err(|_| ReplyIdHandshakeInvariantError)?;
            sessions.clear_transmit_session();
            sessions.control.upstream_pending_key = Some(new_session_key);
            sessions.control.upstream_pending_challenge = None;
            sessions.pool.upstream_pool_generation = Some(new_session_key.generation());
            sessions.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance: new_session_id.get(),
                started_s,
                absolute_deadline,
                payload,
                control,
            };
            Ok(ReplyIdHandshakeBegin::Started {
                expected_ack_destination_id,
                instance: new_session_id.get(),
                buffered_len,
                buffered_trace,
            })
        })();
        sessions.terminal_release();
        if result.is_ok() {
            state
                .invalidate_flow_authority_under(&transition)
                .map_err(FlowMutationError::Authority)?;
        }
        let release = transition
            .cancel_unpublished()
            .map_err(FlowMutationError::Authority);
        match release {
            Err(error) => Err(error),
            Ok(()) => result,
        }
    }
}
