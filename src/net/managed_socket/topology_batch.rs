use super::{DescriptorRetirementV1, ManagedSocketError, TopologyReservationV1};
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use std::collections::TryReserveError;

enum AcquiredTopologyReservationV1 {
    Listener {
        index: usize,
        reservation: TopologyReservationV1,
    },
    Upstream {
        index: usize,
        replace: bool,
        reservation: TopologyReservationV1,
    },
}

/// Owns the physical topology reservations acquired by one grouped manager
/// transition until they are parked or irreversibly retired in LIFO order.
///
/// This is intentionally not generic: callers cannot supply a callback that
/// chooses a terminal operation for an owned reservation.
#[must_use]
pub(in crate::net) struct AcquiredTopologyReservationBatchV1 {
    resources: Vec<AcquiredTopologyReservationV1>,
}

pub(in crate::net) struct AcquiredTopologyBatchFailureV1 {
    pub(in crate::net) source: ManagedSocketError,
    pub(in crate::net) remaining: AcquiredTopologyReservationBatchV1,
}

impl AcquiredTopologyReservationBatchV1 {
    pub(in crate::net) fn try_with_capacity(
        capacity: RuntimeWorkspaceCapacityV1,
    ) -> Result<Self, TryReserveError> {
        let mut resources = Vec::new();
        resources.try_reserve_exact(capacity.get())?;
        Ok(Self { resources })
    }

    pub(in crate::net) fn push_listener(
        &mut self,
        index: usize,
        reservation: TopologyReservationV1,
    ) {
        self.resources
            .push(AcquiredTopologyReservationV1::Listener { index, reservation });
    }

    pub(in crate::net) fn push_upstream(
        &mut self,
        index: usize,
        replace: bool,
        reservation: TopologyReservationV1,
    ) {
        self.resources
            .push(AcquiredTopologyReservationV1::Upstream {
                index,
                replace,
                reservation,
            });
    }

    pub(in crate::net) fn finish_reverse(
        mut self,
        parked_upstream: &mut [Option<TopologyReservationV1>],
        retired_listener: &mut [Option<DescriptorRetirementV1>],
        retired_upstream: &mut [Option<DescriptorRetirementV1>],
    ) -> Result<(), AcquiredTopologyBatchFailureV1> {
        while let Some(resource) = self.resources.pop() {
            let result = match resource {
                AcquiredTopologyReservationV1::Listener { index, reservation } => reservation
                    .into_retired_for_replacement()
                    .map(|reservation| retired_listener[index] = Some(reservation)),
                AcquiredTopologyReservationV1::Upstream {
                    index,
                    replace,
                    reservation,
                } => {
                    if replace {
                        reservation
                            .into_retired_for_replacement()
                            .map(|reservation| retired_upstream[index] = Some(reservation))
                    } else {
                        reservation
                            .into_park_permit()
                            .park()
                            .map(|reservation| parked_upstream[index] = Some(reservation))
                    }
                }
            };
            if let Err(source) = result {
                return Err(AcquiredTopologyBatchFailureV1 {
                    source,
                    remaining: self,
                });
            }
        }
        Ok(())
    }

    pub(in crate::net) fn rollback_reverse(mut self) -> Option<ManagedSocketError> {
        let mut first_error = None;
        while let Some(resource) = self.resources.pop() {
            let reservation = match resource {
                AcquiredTopologyReservationV1::Listener { reservation, .. }
                | AcquiredTopologyReservationV1::Upstream { reservation, .. } => reservation,
            };
            if let Err(source) = reservation.rollback()
                && first_error.is_none()
            {
                first_error = Some(source);
            }
        }
        first_error
    }
}
