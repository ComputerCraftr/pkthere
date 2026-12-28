use super::{ExpiredPendingIcmpClientLock, FlowRuntimeStateV1, Instant, SessionId};
use crate::flow_state::runtime::FlowAuthorityError;
use crate::runtime_support::lock_authority_or_shutdown;

impl FlowRuntimeStateV1 {
    #[inline]
    pub(crate) fn clear_pending_icmp_client_lock_under(
        &self,
        transition: &super::ClientFlowTransactionV1<'_>,
    ) -> Result<Option<SessionId>, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let mut sessions =
            lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
        let session = sessions.take_pending_client_lock();
        sessions.terminal_release();
        Ok(session)
    }

    #[cfg(test)]
    pub(crate) fn expire_pending_icmp_client_lock(
        &self,
        now: Instant,
    ) -> Option<ExpiredPendingIcmpClientLock> {
        self.expire_pending_icmp_client_lock_inner(now)
    }

    pub(crate) fn expire_pending_icmp_client_lock_under(
        &self,
        transition: &super::ClientFlowTransactionV1<'_>,
        now: Instant,
    ) -> Result<Option<ExpiredPendingIcmpClientLock>, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        Ok(self.expire_pending_icmp_client_lock_inner(now))
    }

    pub(crate) fn expire_pending_icmp_client_lock_control_plane(
        &self,
        now: Instant,
    ) -> Result<Option<ExpiredPendingIcmpClientLock>, super::FlowAuthorityError> {
        let transition = self
            .try_reserve_client_flow()
            .map_err(FlowAuthorityError::from)?;
        let expired = self.expire_pending_icmp_client_lock_under(&transition, now)?;
        transition.cancel_rx_unpublished()?;
        Ok(expired)
    }

    fn expire_pending_icmp_client_lock_inner(
        &self,
        now: Instant,
    ) -> Option<ExpiredPendingIcmpClientLock> {
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_rx, "flow session");
        let expired = sessions.expire_pending_client_lock(now, &self.control_observations);
        sessions.terminal_release();
        expired
    }
}
