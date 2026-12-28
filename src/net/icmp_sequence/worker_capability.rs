use super::{
    DataSequenceEvidenceState, DeferredDataControlOutcome, IcmpSequenceRxArenaV1,
    IcmpSequenceTxArenaV1, SessionId,
};
use crate::authority::AuthorityAtomic;
use crate::authority::clone_shared_owner;
use crate::authority::tags::DiagnosticCounter;
use crate::flow_state::DeferredPeerControl;
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicU64, Ordering};

#[must_use]
pub(crate) struct WorkerIcmpSequenceCapabilityV1 {
    pub(super) tx: ManuallyDrop<std::sync::Arc<IcmpSequenceTxArenaV1>>,
    pub(super) rx: ManuallyDrop<std::sync::Arc<IcmpSequenceRxArenaV1>>,
}

impl WorkerIcmpSequenceCapabilityV1 {
    pub(super) fn tx(&self) -> &IcmpSequenceTxArenaV1 {
        self.tx.as_ref()
    }

    pub(super) fn rx(&self) -> &IcmpSequenceRxArenaV1 {
        self.rx.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn identity(&self) -> u64 {
        self.tx().authority_id
    }

    #[cfg(test)]
    pub(crate) fn physical_owner_strong_count_for_test(&self) -> usize {
        std::sync::Arc::strong_count(&self.tx)
    }

    /// Consumes the capability on the control-plane retirement path. Ordinary
    /// worker Drop is inert, so a worker can never decrement or finalize the
    /// physical sequence arena during unwind.
    pub(crate) fn retire_control_plane(self) {
        drop(ManuallyDrop::into_inner(self.tx));
        drop(ManuallyDrop::into_inner(self.rx));
    }

    pub(crate) fn request_outbound_session_retirement(&self, session_id: SessionId) {
        if let Some(window) = self
            .tx()
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session_id))
        {
            window.supersede();
        }
    }

    pub(super) fn count_replay_future(&self) {
        saturating_increment(&self.rx().future_rejections);
    }

    pub(super) fn count_replay_stale(&self) {
        saturating_increment(&self.rx().stale_rejections);
    }

    pub(super) fn count_replay_duplicate(&self) {
        saturating_increment(&self.rx().duplicate_rejections);
    }

    pub(crate) fn outbound_data_evidence(
        &self,
        session_id: SessionId,
        sequence: u16,
    ) -> DataSequenceEvidenceState {
        self.tx()
            .transmit_windows
            .iter()
            .find(|session| session.session_id() == Some(session_id))
            .map_or(DataSequenceEvidenceState::Unknown, |session| {
                session.data_evidence(session_id, sequence)
            })
    }

    pub(crate) fn defer_outbound_reset_control(
        &self,
        reset: crate::net::framing_shim::ResetRequired,
        observed_at: std::time::Instant,
    ) -> DeferredDataControlOutcome {
        self.defer_data_control(
            reset.rejected_session(),
            DeferredPeerControl::ResetRequired {
                control: reset,
                observed_at,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn defer_outbound_data_control(
        &self,
        session_id: SessionId,
        control: DeferredPeerControl,
    ) -> DeferredDataControlOutcome {
        self.defer_data_control(session_id, control)
    }

    fn defer_data_control(
        &self,
        session_id: SessionId,
        control: DeferredPeerControl,
    ) -> DeferredDataControlOutcome {
        self.tx()
            .transmit_windows
            .iter()
            .find(|session| session.session_id() == Some(session_id))
            .map_or(DeferredDataControlOutcome::Rejected, |session| {
                session.defer_control(session_id, control)
            })
    }
}

fn saturating_increment(counter: &AuthorityAtomic<DiagnosticCounter, AtomicU64>) {
    counter.saturating_add(1, Ordering::Relaxed, Ordering::Relaxed);
}

/// Creates another armed worker-local strong owner for the same published
/// sequence arena. Only the control-plane retirement path may decrement this
/// reference; ordinary worker drop and unwind are inert.
pub(crate) fn duplicate_worker_sequence_capability_v1(
    capability: &WorkerIcmpSequenceCapabilityV1,
) -> WorkerIcmpSequenceCapabilityV1 {
    WorkerIcmpSequenceCapabilityV1 {
        tx: ManuallyDrop::new(clone_shared_owner(&capability.tx)),
        rx: ManuallyDrop::new(clone_shared_owner(&capability.rx)),
    }
}
