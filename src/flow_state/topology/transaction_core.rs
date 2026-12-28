#[cfg(test)]
use super::PreparedTopology;
use super::{
    FlowEpochGatePermitV1, FlowTopologyError, FlowTopologyOwnerV1, FlowTopologyWriteTransactionV1,
    SocketTransitionsAppliedTopology, TransitionPhase,
};
#[cfg(not(test))]
use crate::authority::flow_topology_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::topology_typestate::ReservedTopologyTransactionV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::sync::atomic::Ordering;

impl<'a> FlowTopologyWriteTransactionV1<'a> {
    pub(super) fn coordinator(&self) -> &FlowTopologyOwnerV1<'a> {
        let Some(coordinator) = self.coordinator.as_deref() else {
            fatal_invariant_or_shutdown_static(
                "flow topology transaction lost its bound coordinator",
            );
        };
        coordinator
    }

    pub(super) fn release_coordinator(&mut self) {
        let Some(coordinator) = self.coordinator.take() else {
            fatal_invariant_or_shutdown_static(
                "flow topology transaction released its coordinator twice",
            );
        };
        drop(ManuallyDrop::into_inner(coordinator));
    }

    pub(super) fn finish_published(&mut self) {
        self.phase = TransitionPhase::Published;
        self.release_coordinator();
    }

    pub(super) fn acknowledge_reader_lanes(&self) -> Result<bool, FlowTopologyError> {
        let Some(FlowEpochGatePermitV1::Closing(permit)) = self.gate_permit.as_ref() else {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        };
        self.coordinator().acknowledge_reader_lanes(permit)
    }

    pub(crate) const fn previous_epoch(&self) -> u64 {
        self.previous_epoch
    }

    pub(crate) const fn publication_epoch(&self) -> u64 {
        self.next_epoch
    }

    #[cfg(test)]
    pub(crate) fn phase(&self) -> TransitionPhase {
        self.phase
    }

    pub(in crate::net::flow_state) fn advance_to(
        &mut self,
        phase: TransitionPhase,
    ) -> Result<(), FlowTopologyError> {
        if self.phase == TransitionPhase::Poisoned || self.phase == TransitionPhase::Published {
            return Err(FlowTopologyError::AlreadyCommitted);
        }
        if (phase as u8) != (self.phase as u8).saturating_add(1) {
            self.phase = TransitionPhase::Poisoned;
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        self.phase = phase;
        Ok(())
    }

    pub(crate) fn socket_transitions_applied(
        self,
    ) -> Result<SocketTransitionsAppliedTopology<'a>, FlowTopologyError> {
        ReservedTopologyTransactionV1::new(self).socket_transitions_applied()
    }

    #[cfg(test)]
    pub(crate) fn prepare_for_session_commit(
        self,
    ) -> Result<PreparedTopology<'a>, FlowTopologyError> {
        self.socket_transitions_applied()?.manager_state_prepared()
    }

    pub(in crate::net::flow_state) fn publish_manager_state(
        mut self,
    ) -> Result<(), FlowTopologyError> {
        if self.phase != TransitionPhase::ManagerStatePrepared {
            self.phase = TransitionPhase::Poisoned;
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        self.reopen()?;
        self.finish_published();
        Ok(())
    }

    pub(crate) fn cancel(mut self) -> Result<(), FlowTopologyError> {
        if self.phase >= TransitionPhase::SessionCommitted {
            self.phase = TransitionPhase::Poisoned;
            return Err(self
                .coordinator()
                .corrupt(FlowTopologyError::AlreadyCommitted));
        }
        self.rollback_internal()
    }

    #[cfg(test)]
    pub(crate) fn rollback(self) -> Result<(), FlowTopologyError> {
        self.cancel()
    }

    pub(super) fn rollback_internal(&mut self) -> Result<(), FlowTopologyError> {
        if self.phase == TransitionPhase::Reserved {
            // `cancel_closing` consumes the closing gate, commits the writer
            // reservation, and terminalizes the coordinator itself.
            return self.cancel_closing();
        }
        self.reopen()?;
        self.finish_published();
        Ok(())
    }

    pub(super) fn finish_closing(&mut self) -> Result<(), FlowTopologyError> {
        if self.phase != TransitionPhase::Reserved {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        let Some(FlowEpochGatePermitV1::Closing(permit)) = self.gate_permit.take() else {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        };
        let closed = permit
            .finish()
            .map_err(|_| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?;
        self.gate_permit = Some(FlowEpochGatePermitV1::Closed(closed));
        self.phase = TransitionPhase::GatesClosed;
        Ok(())
    }

    pub(super) fn cancel_closing(&mut self) -> Result<(), FlowTopologyError> {
        if self.phase != TransitionPhase::Reserved {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        let Some(FlowEpochGatePermitV1::Closing(permit)) = self.gate_permit.take() else {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        };
        permit
            .cancel()
            .map_err(|_| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?;
        self.finish_writer_ownership()?;
        self.finish_published();
        Ok(())
    }

    pub(super) fn reopen(&mut self) -> Result<(), FlowTopologyError> {
        let Some(FlowEpochGatePermitV1::Closed(permit)) = self.gate_permit.take() else {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        };
        permit
            .reopen()
            .map_err(|_| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?;
        self.finish_writer_ownership()?;
        Ok(())
    }

    pub(super) fn finish_writer_ownership(&mut self) -> Result<(), FlowTopologyError> {
        self.writer_reservation
            .as_deref()
            .ok_or_else(|| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?
            .validate()
            .map_err(|error| self.coordinator().map_reservation_error(error))?;
        let writer_reservation = self
            .writer_reservation
            .take()
            .ok_or_else(|| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?;
        ManuallyDrop::into_inner(writer_reservation)
            .commit()
            .map_err(|error| self.coordinator().map_reservation_error(error))?
            .confirm();
        if self.writer_announced {
            self.coordinator().withdraw_writer()?;
            self.writer_announced = false;
        } else {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        Ok(())
    }

    pub(super) fn fail_closed_after_drain_timeout(&mut self) {
        self.phase = TransitionPhase::Poisoned;
        if self.writer_announced {
            if self.coordinator().withdraw_writer().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(flow_topology_emergency_failure_code(1));
            }
            self.writer_announced = false;
        }
        self.coordinator().corrupted.store(true, Ordering::Release);
    }
}
