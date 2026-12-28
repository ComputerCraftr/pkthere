#[cfg(test)]
use super::ControlTransactionKeyV1;
use super::{
    BoundControlObservationPublicationV1, ControlObservationBinding,
    ControlObservationBindingEvidenceV1, ControlObservationGuardV1, ControlObservationLane,
    MAX_OBSERVATION_GENERATION, OBSERVATION_OBSERVED, OBSERVATION_PHASE_MASK, OBSERVATION_POLLING,
    ObservationAtomicV1, ObservedControlSnapshot, PollingControlObservationV1, PollingLaneTokenV1,
    ReceivedControlObservationV1, RetainedControlObservationV1, RxCandidateObservationV1,
    RxGenerationObservationV1, TxControlObservationV1, control_transaction_key, runtime,
};
use crate::authority::AtomicProtocolId::ControlObservation;
use crate::authority::AuthorityAtomic;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::PendingIcmpClientLockMismatch;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::observation_core::ControlObservationConstructionV1;
use crate::flow_state::observation_core::ControlObservationV1;
use crate::flow_state::observation_core::ObservationLifecycleError;
use crate::flow_state::observation_core::ObservationLifecycleError::GenerationExhausted;
use crate::flow_state::observation_core::ObservationLifecycleError::Occupied;
use crate::flow_state::observation_core::ObservationLifecycleError::OwnershipLost;
use crate::flow_state::observation_core::ObservationLifecycleError::StateOverflow;
use crate::flow_state::observation_core::ObservationLifecycleError::WidthMismatch;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance as GenerationAdvanceControl;
use crate::net::managed_socket::ManagedControlReceiveEvidenceV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::AdmittedWirePacket;
use std::mem::ManuallyDrop;

impl ControlObservationLane {
    pub(super) fn new() -> Self {
        fn atomic() -> ObservationAtomicV1 {
            AuthorityAtomic::new_u64(0, ControlObservation)
        }
        Self {
            core: ControlObservationV1::new(ControlObservationConstructionV1 {
                next_generation: atomic(),
                state: atomic(),
                observed_tick: atomic(),
                binding: std::array::from_fn(|_| atomic()),
                maximum_generation: MAX_OBSERVATION_GENERATION,
                generation_shift: 2,
                phase_mask: OBSERVATION_PHASE_MASK,
                polling_state_tag: OBSERVATION_POLLING,
                observed_state_tag: OBSERVATION_OBSERVED,
            }),
        }
    }

    pub(in crate::net::flow_state) fn begin(&self) -> std::io::Result<PollingLaneTokenV1<'_>> {
        self.core.begin().map_err(observation_lifecycle_error)
    }

    pub(super) fn observed(&self) -> Option<ObservedControlSnapshot> {
        let (words, observed_tick) = self.core.observed()?;
        Some(ObservedControlSnapshot {
            binding: ControlObservationBinding { words },
            observed_tick,
        })
    }
}

fn observation_lifecycle_error(error: ObservationLifecycleError) -> std::io::Error {
    std::io::Error::from(match error {
        Occupied => std::io::ErrorKind::WouldBlock,
        GenerationExhausted | StateOverflow => std::io::ErrorKind::InvalidData,
        OwnershipLost | WidthMismatch => std::io::ErrorKind::Other,
    })
}

impl<'a> PollingControlObservationV1<'a> {
    pub(crate) fn receive_succeeded(
        mut self,
        observation: ManagedControlReceiveEvidenceV1,
    ) -> ReceivedControlObservationV1<'a> {
        let observed_at = observation.observed_at();
        let observed_tick = runtime::monotonic_tick_ns(self.state.maintenance_origin, observed_at);
        let observation = ManuallyDrop::into_inner(self.observation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "polling control observation ownership was already consumed",
            )
        }))
        .receive_succeeded(observed_tick);
        ReceivedControlObservationV1 {
            state: self.state,
            observation: Some(ManuallyDrop::new(observation)),
            flow_epoch: self.flow_epoch,
            c2u: self.c2u,
            observed_at,
        }
    }
}

impl<'a> ReceivedControlObservationV1<'a> {
    #[cfg(test)]
    pub(super) fn publish_key_for_test(
        self,
        key: Option<ControlTransactionKeyV1>,
    ) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
        let Some(key) = key else {
            return self.clear_without_binding();
        };
        BoundControlObservationPublicationV1 {
            received: self,
            key,
        }
        .execute()
    }

    /// Consumes a received observation when packet admission cannot proceed.
    /// The receive evidence is already bound in this typestate, so callers do
    /// not select or describe the terminal cause.
    pub(crate) fn reject_before_classification(mut self) -> std::io::Result<()> {
        ManuallyDrop::into_inner(self.observation.take().ok_or(std::io::ErrorKind::Other)?)
            .clear()
            .map_err(observation_lifecycle_error)?
            .complete();
        self.state.invalidate_maintenance_schedule();
        Ok(())
    }

    pub(crate) fn classify_admitted(
        self,
        admitted: &AdmittedWirePacket<'_>,
        snapshot: &FlowAdmissionSnapshot,
    ) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
        if self.observation.is_none() {
            return Err(std::io::ErrorKind::Other.into());
        }
        let key = control_transaction_key(admitted, snapshot, self.flow_epoch, self.c2u);
        let Some(key) = key else {
            return self.clear_without_binding();
        };
        BoundControlObservationPublicationV1 {
            received: self,
            key,
        }
        .execute()
    }

    pub(crate) fn classify_unadmitted(
        self,
    ) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
        if self.observation.is_none() {
            return Err(std::io::ErrorKind::Other.into());
        }
        self.clear_without_binding()
    }

    fn clear_without_binding(mut self) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
        let observation =
            ManuallyDrop::into_inner(self.observation.take().ok_or(std::io::ErrorKind::Other)?);
        observation
            .clear()
            .map_err(observation_lifecycle_error)?
            .complete();
        self.state.invalidate_maintenance_schedule();
        Ok(None)
    }
}

impl<'a> BoundControlObservationPublicationV1<'a> {
    fn execute(self) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
        let mut received = self.received;
        let observation = ManuallyDrop::into_inner(
            received
                .observation
                .take()
                .ok_or(std::io::ErrorKind::Other)?,
        );
        let binding =
            ControlObservationBindingEvidenceV1(ControlObservationBinding::from_key(self.key));
        let observation = observation
            .publish_control_binding(binding)
            .map_err(observation_lifecycle_error)?;
        Ok(Some(ControlObservationGuardV1 {
            state: received.state,
            observation: Some(ManuallyDrop::new(observation)),
            key: self.key,
            observed_at: received.observed_at,
        }))
    }
}

impl<'a> ControlObservationGuardV1<'a> {
    pub(crate) fn release_unhandled(mut self) -> std::io::Result<()> {
        ManuallyDrop::into_inner(self.observation.take().ok_or(std::io::ErrorKind::Other)?)
            .release()
            .map_err(observation_lifecycle_error)?
            .complete();
        self.state.invalidate_maintenance_schedule();
        Ok(())
    }

    pub(crate) fn into_tx_control(
        mut self,
    ) -> Result<TxControlObservationV1<'a>, ReplyIdHandshakeInvariantError> {
        if self.key.c2u || self.key.icmp.control().is_none() {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let retained = RetainedControlObservationV1 {
            state: self.state,
            observation: self.observation.take(),
        };
        Ok(TxControlObservationV1 {
            retained,
            transaction_key: self.key,
            observed_at: self.observed_at,
        })
    }

    pub(crate) fn into_rx_candidate(
        mut self,
        pending: PendingIcmpClientLock,
    ) -> Result<RxCandidateObservationV1<'a>, PendingIcmpClientLockMismatch> {
        let expected_control = pending
            .full_observed_control()
            .ok_or(PendingIcmpClientLockMismatch)?;
        let expected_session = pending.session_id().ok_or(PendingIcmpClientLockMismatch)?;
        if !self.key.c2u
            || self.key.peer_flow != Some(pending.flow_key)
            || self.key.icmp.control() != Some(expected_control)
            || self.key.icmp.session_id() != expected_session
        {
            return Err(PendingIcmpClientLockMismatch);
        }
        let retained = RetainedControlObservationV1 {
            state: self.state,
            observation: self.observation.take(),
        };
        Ok(RxCandidateObservationV1 {
            _retained: retained,
            transaction_key: self.key,
            observed_at: self.observed_at,
        })
    }

    pub(crate) fn into_rx_generation(
        mut self,
        expected: GenerationAdvance,
    ) -> Result<RxGenerationObservationV1<'a>, PendingIcmpClientLockMismatch> {
        if !self.key.c2u || self.key.icmp.control() != Some(GenerationAdvanceControl(expected)) {
            return Err(PendingIcmpClientLockMismatch);
        }
        let retained = RetainedControlObservationV1 {
            state: self.state,
            observation: self.observation.take(),
        };
        Ok(RxGenerationObservationV1 {
            _retained: retained,
            transaction_key: self.key,
            observed_at: self.observed_at,
        })
    }
}
