use super::{
    ProductionTransmitCompletionWindowV1, RekeyRequired, SessionId, TransmitSequenceWindow,
    UNPUBLISHED_SEQUENCE,
};
use crate::authority::AtomicProtocolId::TransmitCompletion;
use crate::authority::AuthorityAtomic;
#[cfg(test)]
use crate::cli::MAX_FORWARDING_THREADS;
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::sync::atomic::Ordering;

impl TransmitSequenceWindow {
    #[cfg(test)]
    pub(super) fn new(session_id: SessionId, authority_flow: u64) -> Self {
        let session = Self::new_unbound(
            authority_flow,
            MAX_FORWARDING_THREADS,
            usize::from(u16::MAX) + 1,
        );
        session.bind(session_id).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "new ICMP transmit session could not bind its identity",
            )
        });
        session.publish_activation();
        session
    }

    #[cfg(test)]
    pub(super) fn new_unbound(
        authority_flow: u64,
        deferred_capacity: usize,
        sequence_count: usize,
    ) -> Self {
        Self::new_unbound_with_wake(authority_flow, deferred_capacity, sequence_count, None)
    }

    pub(super) fn new_unbound_with_wake(
        authority_flow: u64,
        deferred_capacity: usize,
        sequence_count: usize,
        wake: Option<crate::flow_state::WorkerFlowCapabilityV1>,
    ) -> Self {
        let states = super::ProductionCompletionStates::new(sequence_count, deferred_capacity);
        let states = match wake {
            Some(wake) => states.with_wake_transport(wake),
            None => states,
        };
        Self {
            authority_id: authority_flow,
            completion_window: ProductionTransmitCompletionWindowV1::new_unbound(
                states,
                deferred_capacity,
            ),
            latest_published_seq: AuthorityAtomic::new_u32(
                UNPUBLISHED_SEQUENCE,
                TransmitCompletion,
            ),
            activation_recovery_claimed: AuthorityAtomic::new_bool(false, TransmitCompletion),
            published: AuthorityAtomic::new_bool(false, TransmitCompletion),
        }
    }

    pub(super) fn session_id(&self) -> Option<SessionId> {
        self.completion_window.session_id()
    }

    pub(super) fn bind(&self, session_id: SessionId) -> Result<(), RekeyRequired> {
        self.published.store(false, Ordering::Release);
        self.completion_window
            .bind(session_id)
            .map_err(|_| RekeyRequired::for_authority(self.authority_id, session_id))?;
        Ok(())
    }

    pub(super) fn prepare_rebind(&self, next_session_id: SessionId) -> Result<(), RekeyRequired> {
        self.published.store(false, Ordering::Release);
        let session_id = self
            .session_id()
            .ok_or_else(|| RekeyRequired::for_authority(self.authority_id, next_session_id))?;
        let rebind = self
            .completion_window
            .begin_rebind(next_session_id)
            .map_err(|_| RekeyRequired::for_authority(self.authority_id, session_id))?;
        self.latest_published_seq
            .store(UNPUBLISHED_SEQUENCE, Ordering::Release);
        self.activation_recovery_claimed
            .store(false, Ordering::Release);
        rebind
            .commit()
            .map_err(|_| RekeyRequired::for_authority(self.authority_id, session_id))
    }
}
