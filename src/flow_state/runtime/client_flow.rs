use crate::authority::clone_shared_owner;
use crate::flow_state::FlowAuthorityError;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::FlowTopologyError;
#[cfg(test)]
use crate::flow_state::Instant;
use crate::flow_state::topology::OwnedFlowTopologyReservationV1;
use crate::flow_state::{
    ClientFlowReservationOwnerV1, ClientFlowStateOwnerV1, ClientFlowTransactionResourcesV1,
    ClientFlowTransactionV1, FlowRuntimeStateV1,
};
use crate::net::sock_mgr::transaction_lock::{CommittedReservationV1, ReservationError};
use crate::runtime_support::FailureClass::FatalInvariant;
use crate::runtime_support::FailureClass::OperationFailed;
use crate::runtime_support::FailureClass::PacketRejected;
use crate::runtime_support::FailureClass::RetryableContention;
use crate::runtime_support::FailureClass::Shutdown;
use std::sync::Arc;

#[must_use]
pub(crate) enum OwnedClientFlowReservationV1 {
    Pending(PendingClientFlowReservationV1),
    Ready(ClientFlowTransactionV1<'static>),
}

#[must_use = "a pending flow reservation must be completed or cancelled by its control owner"]
pub(crate) struct PendingClientFlowReservationV1 {
    transaction: Option<ClientFlowTransactionV1<'static>>,
}

impl PendingClientFlowReservationV1 {
    pub(crate) fn try_complete(
        mut self,
    ) -> Result<OwnedClientFlowReservationV1, FlowAuthorityError> {
        let mut transaction = self.transaction.take().ok_or(FlowAuthorityError::Topology(
            FlowTopologyError::OwnershipLost,
        ))?;
        let topology =
            transaction
                .resources
                .topology
                .take()
                .ok_or(FlowAuthorityError::Topology(
                    FlowTopologyError::OwnershipLost,
                ))?;
        match topology.try_finish_pending()? {
            OwnedFlowTopologyReservationV1::Pending(topology) => {
                transaction.resources.topology = Some(topology);
                self.transaction = Some(transaction);
                Ok(OwnedClientFlowReservationV1::Pending(self))
            }
            OwnedFlowTopologyReservationV1::Ready(topology) => {
                transaction.resources.topology = Some(topology);
                Ok(OwnedClientFlowReservationV1::Ready(transaction))
            }
        }
    }

    pub(crate) fn cancel(mut self) -> Result<(), FlowAuthorityError> {
        self.transaction
            .take()
            .ok_or(FlowAuthorityError::Topology(
                FlowTopologyError::OwnershipLost,
            ))?
            .cancel_unpublished()
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) const fn ownership_id(&self) -> FlowOwnershipIdV1 {
        self.ownership_id
    }

    #[cfg(test)]
    pub(crate) fn try_reserve_client_flow_until(
        &self,
        deadline: Instant,
    ) -> Result<ClientFlowTransactionV1<'_>, ReservationError> {
        let reservation = self.client_flow_reservation.reserve_until(deadline)?;
        let topology = self
            .topology
            .reserve_until_with_runtime_wake(deadline, self);
        let topology = match topology {
            Ok(topology) => topology,
            Err(error) => {
                reservation
                    .commit()
                    .map(CommittedReservationV1::confirm)
                    .map_err(|_| ReservationError::OwnershipLost)?;
                return Err(match error.class() {
                    RetryableContention => ReservationError::TimedOut,
                    Shutdown => ReservationError::Shutdown,
                    PacketRejected | OperationFailed | FatalInvariant => {
                        ReservationError::OwnershipLost
                    }
                });
            }
        };
        let expected_epoch = topology.previous_epoch();
        let publication_epoch = topology.publication_epoch();
        Ok(ClientFlowTransactionV1 {
            state: std::mem::ManuallyDrop::new(ClientFlowStateOwnerV1::Borrowed(self)),
            resources: std::mem::ManuallyDrop::new(ClientFlowTransactionResourcesV1 {
                ready_publication: None,
                topology: Some(topology),
                pending_visibility: None,
                reservation: Some(ClientFlowReservationOwnerV1::Borrowed(reservation)),
            }),
            expected_epoch,
            publication_epoch,
            state_armed: true,
        })
    }

    #[doc = "pkthere-authority-operation|transition-only"]
    pub(crate) fn try_reserve_client_flow(
        &self,
    ) -> Result<ClientFlowTransactionV1<'_>, ReservationError> {
        let reservation = self.client_flow_reservation.try_reserve()?;
        let topology = match self.topology.try_reserve_with_runtime_wake(self) {
            Ok(topology) => topology,
            Err(error) => {
                reservation
                    .commit()
                    .map(CommittedReservationV1::confirm)
                    .map_err(|_| ReservationError::OwnershipLost)?;
                return Err(match error.class() {
                    RetryableContention => ReservationError::TimedOut,
                    Shutdown => ReservationError::Shutdown,
                    PacketRejected | OperationFailed | FatalInvariant => {
                        ReservationError::OwnershipLost
                    }
                });
            }
        };
        let expected_epoch = topology.previous_epoch();
        let publication_epoch = topology.publication_epoch();
        Ok(ClientFlowTransactionV1 {
            state: std::mem::ManuallyDrop::new(ClientFlowStateOwnerV1::Borrowed(self)),
            resources: std::mem::ManuallyDrop::new(ClientFlowTransactionResourcesV1 {
                ready_publication: None,
                topology: Some(topology),
                pending_visibility: None,
                reservation: Some(ClientFlowReservationOwnerV1::Borrowed(reservation)),
            }),
            expected_epoch,
            publication_epoch,
            state_armed: true,
        })
    }

    /// Reserves a flow writer that can remain armed across control-plane
    /// event-loop turns while physical worker acknowledgements are collected.
    pub(crate) fn try_reserve_client_flow_owned(
        self: &Arc<Self>,
    ) -> Result<ClientFlowTransactionV1<'static>, ReservationError> {
        let reservation = self.client_flow_reservation.try_reserve_owned()?;
        let topology = match self
            .topology
            .try_reserve_owned_with_runtime_wake(self.as_ref())
        {
            Ok(topology) => topology,
            Err(error) => {
                reservation
                    .commit()
                    .map(CommittedReservationV1::confirm)
                    .map_err(|_| ReservationError::OwnershipLost)?;
                return Err(match error.class() {
                    RetryableContention => ReservationError::TimedOut,
                    Shutdown => ReservationError::Shutdown,
                    PacketRejected | OperationFailed | FatalInvariant => {
                        ReservationError::OwnershipLost
                    }
                });
            }
        };
        let expected_epoch = topology.previous_epoch();
        let publication_epoch = topology.publication_epoch();
        Ok(ClientFlowTransactionV1 {
            state: std::mem::ManuallyDrop::new(ClientFlowStateOwnerV1::Owned(clone_shared_owner(
                self,
            ))),
            resources: std::mem::ManuallyDrop::new(ClientFlowTransactionResourcesV1 {
                ready_publication: None,
                topology: Some(topology),
                pending_visibility: None,
                reservation: Some(ClientFlowReservationOwnerV1::Owned(reservation)),
            }),
            expected_epoch,
            publication_epoch,
            state_armed: true,
        })
    }

    pub(crate) fn begin_reserve_client_flow_owned(
        self: &Arc<Self>,
    ) -> Result<OwnedClientFlowReservationV1, FlowAuthorityError> {
        let reservation = self.client_flow_reservation.try_reserve_owned()?;
        let topology = match self
            .topology
            .begin_reserve_owned_with_runtime_wake(self.as_ref())
        {
            Ok(topology) => topology,
            Err(error) => {
                reservation
                    .commit()
                    .map(CommittedReservationV1::confirm)
                    .map_err(FlowAuthorityError::from)?;
                return Err(FlowAuthorityError::Topology(error));
            }
        };
        let (topology, pending) = match topology {
            OwnedFlowTopologyReservationV1::Pending(topology) => (topology, true),
            OwnedFlowTopologyReservationV1::Ready(topology) => (topology, false),
        };
        let expected_epoch = topology.previous_epoch();
        let publication_epoch = topology.publication_epoch();
        let transaction = ClientFlowTransactionV1 {
            state: std::mem::ManuallyDrop::new(ClientFlowStateOwnerV1::Owned(clone_shared_owner(
                self,
            ))),
            resources: std::mem::ManuallyDrop::new(ClientFlowTransactionResourcesV1 {
                ready_publication: None,
                topology: Some(topology),
                pending_visibility: None,
                reservation: Some(ClientFlowReservationOwnerV1::Owned(reservation)),
            }),
            expected_epoch,
            publication_epoch,
            state_armed: true,
        };
        if pending {
            Ok(OwnedClientFlowReservationV1::Pending(
                PendingClientFlowReservationV1 {
                    transaction: Some(transaction),
                },
            ))
        } else {
            Ok(OwnedClientFlowReservationV1::Ready(transaction))
        }
    }

    #[cfg(test)]
    pub(crate) fn reserve_client_flow(&self) -> ClientFlowTransactionV1<'_> {
        #[cfg(loom)]
        loop {
            match self.try_reserve_client_flow() {
                Ok(transaction) => return transaction,
                Err(ReservationError::TimedOut) => loom::thread::yield_now(),
                Err(error) => panic!("reserve client-flow transaction for Loom test: {error:?}"),
            }
        }
        #[cfg(not(loom))]
        {
            self.try_reserve_client_flow_until(Instant::now() + std::time::Duration::from_secs(1))
                .expect("reserve client-flow transaction for test")
        }
    }
}
