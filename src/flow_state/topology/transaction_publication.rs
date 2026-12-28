use super::{
    FlowTopologyError, FlowTopologyWriteTransactionV1, OwnedFlowTopologyReservationV1,
    ParkedFlowTopologyPublicationV1, ResetReceipt, TransitionPhase,
};
#[cfg(not(test))]
use crate::authority::flow_topology_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::topology::FlowEpochGatePermitV1;
use std::mem::ManuallyDrop;
use std::sync::atomic::Ordering;

impl FlowTopologyWriteTransactionV1<'static> {
    pub(in crate::net::flow_state) fn try_finish_pending(
        mut self,
    ) -> Result<OwnedFlowTopologyReservationV1, FlowTopologyError> {
        if self.phase != TransitionPhase::Reserved {
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        if self.acknowledge_reader_lanes()? {
            self.finish_closing()?;
            Ok(OwnedFlowTopologyReservationV1::Ready(self))
        } else {
            Ok(OwnedFlowTopologyReservationV1::Pending(self))
        }
    }
}

impl<'state> FlowTopologyWriteTransactionV1<'state> {
    pub(super) fn finish_parked_publication(mut self) -> Result<(), FlowTopologyError> {
        if self.phase != TransitionPhase::Parked
            || self.writer_reservation.is_some()
            || self.writer_announced
        {
            self.phase = TransitionPhase::Poisoned;
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        let Some(FlowEpochGatePermitV1::Closed(permit)) = self.gate_permit.take() else {
            self.phase = TransitionPhase::Poisoned;
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        };
        permit
            .reopen()
            .map_err(|_| self.coordinator().corrupt(FlowTopologyError::OwnershipLost))?;
        self.finish_published();
        Ok(())
    }

    pub(in crate::net::flow_state) fn park_manager_publication(
        mut self,
    ) -> Result<ParkedFlowTopologyPublicationV1<'state>, FlowTopologyError> {
        if self.phase != TransitionPhase::ManagerStatePrepared {
            self.phase = TransitionPhase::Poisoned;
            return Err(self.coordinator().corrupt(FlowTopologyError::OwnershipLost));
        }
        self.finish_writer_ownership()?;
        self.phase = TransitionPhase::Parked;
        Ok(ParkedFlowTopologyPublicationV1 {
            transaction: Some(ManuallyDrop::new(self)),
        })
    }

    pub(in crate::net::flow_state) fn park_committed_publication(
        mut self,
        receipt: ResetReceipt,
    ) -> Result<ParkedFlowTopologyPublicationV1<'state>, FlowTopologyError> {
        if self.phase != TransitionPhase::SessionCommitted
            || receipt.transaction_token != self.token
            || self.committed_flow_epochs
                != Some((receipt.expected_flow_epoch, receipt.resulting_flow_epoch))
            || receipt.resulting_flow_epoch < receipt.expected_flow_epoch
        {
            self.phase = TransitionPhase::Poisoned;
            return Err(self
                .coordinator()
                .corrupt(FlowTopologyError::ForeignReceipt));
        }
        self.finish_writer_ownership()?;
        self.phase = TransitionPhase::Parked;
        Ok(ParkedFlowTopologyPublicationV1 {
            transaction: Some(ManuallyDrop::new(self)),
        })
    }

    pub(in crate::net::flow_state) fn abandon_fatally(mut self) {
        self.phase = TransitionPhase::Poisoned;
        self.coordinator().corrupted.store(true, Ordering::Release);
        self.writer_announced = false;
        if let Some(reservation) = self.writer_reservation.take() {
            ManuallyDrop::into_inner(reservation).abandon_fatally();
        }
        #[cfg(not(test))]
        latch_emergency_failure_code(flow_topology_emergency_failure_code(1));
    }

    pub(in crate::net::flow_state) fn apply_socket_transitions(
        &mut self,
    ) -> Result<(), FlowTopologyError> {
        self.advance_to(TransitionPhase::SocketTransitionsApplied)
    }

    pub(in crate::net::flow_state) fn prepare_manager_state(
        &mut self,
    ) -> Result<(), FlowTopologyError> {
        self.advance_to(TransitionPhase::ManagerStatePrepared)
    }

    pub(in crate::net::flow_state) fn commit_session_state(
        &mut self,
        expected_flow_epoch: u64,
        resulting_flow_epoch: u64,
    ) -> Result<ResetReceipt, FlowTopologyError> {
        self.advance_to(TransitionPhase::SessionCommitted)?;
        self.committed_flow_epochs = Some((expected_flow_epoch, resulting_flow_epoch));
        Ok(ResetReceipt {
            transaction_token: self.token,
            expected_flow_epoch,
            resulting_flow_epoch,
        })
    }

    pub(in crate::net::flow_state) fn publish_committed_state(
        mut self,
        receipt: ResetReceipt,
    ) -> Result<(), FlowTopologyError> {
        if self.phase != TransitionPhase::SessionCommitted
            || receipt.transaction_token != self.token
            || self.committed_flow_epochs
                != Some((receipt.expected_flow_epoch, receipt.resulting_flow_epoch))
            || receipt.resulting_flow_epoch < receipt.expected_flow_epoch
        {
            self.phase = TransitionPhase::Poisoned;
            return Err(self
                .coordinator()
                .corrupt(FlowTopologyError::ForeignReceipt));
        }
        self.reopen()?;
        self.finish_published();
        Ok(())
    }
}
