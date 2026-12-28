use crate::flow_state::FlowTopologyError;
use crate::flow_state::topology::ParkedFlowTopologyPublicationV1;
use crate::flow_state::topology::{FlowTopologyWriteTransactionV1, ResetReceipt};

#[must_use]
pub(super) struct ReservedTopologyTransactionV1<'state> {
    resource: FlowTopologyWriteTransactionV1<'state>,
}

#[must_use]
pub(crate) struct SocketTransitionsAppliedTopology<'state> {
    resource: FlowTopologyWriteTransactionV1<'state>,
}

#[must_use]
pub(crate) struct PreparedTopology<'state> {
    resource: FlowTopologyWriteTransactionV1<'state>,
}

#[must_use]
pub(crate) struct SessionCommittedTopology<'state> {
    resource: FlowTopologyWriteTransactionV1<'state>,
    receipt: ResetReceipt,
}

impl<'state> ReservedTopologyTransactionV1<'state> {
    pub(super) const fn new(owner: FlowTopologyWriteTransactionV1<'state>) -> Self {
        Self { resource: owner }
    }

    pub(super) fn socket_transitions_applied(
        mut self,
    ) -> Result<SocketTransitionsAppliedTopology<'state>, FlowTopologyError> {
        self.resource.apply_socket_transitions()?;
        Ok(SocketTransitionsAppliedTopology {
            resource: self.resource,
        })
    }
}

impl<'state> SocketTransitionsAppliedTopology<'state> {
    pub(crate) fn manager_state_prepared(
        mut self,
    ) -> Result<PreparedTopology<'state>, FlowTopologyError> {
        self.resource.prepare_manager_state()?;
        Ok(PreparedTopology {
            resource: self.resource,
        })
    }
}

impl<'state> PreparedTopology<'state> {
    pub(in crate::net::flow_state) fn abandon_after_manager_publication(self) {
        self.resource.abandon_fatally();
    }

    pub(crate) fn commit_session(
        mut self,
        expected_flow_epoch: u64,
        resulting_flow_epoch: u64,
    ) -> Result<SessionCommittedTopology<'state>, FlowTopologyError> {
        let receipt = self
            .resource
            .commit_session_state(expected_flow_epoch, resulting_flow_epoch)?;
        Ok(SessionCommittedTopology {
            resource: self.resource,
            receipt,
        })
    }

    pub(crate) fn publish_manager_only(self) -> Result<(), FlowTopologyError> {
        self.resource.publish_manager_state()
    }

    pub(crate) fn park_for_worker_publication(
        self,
    ) -> Result<ParkedFlowTopologyPublicationV1<'state>, FlowTopologyError> {
        self.resource.park_manager_publication()
    }
}

impl<'state> SessionCommittedTopology<'state> {
    pub(crate) fn publish(self) -> Result<(), FlowTopologyError> {
        self.resource.publish_committed_state(self.receipt)
    }

    pub(crate) fn park_for_worker_publication(
        self,
    ) -> Result<ParkedFlowTopologyPublicationV1<'state>, FlowTopologyError> {
        self.resource.park_committed_publication(self.receipt)
    }
}
