use super::{ClearTransitionPhase, ManagedSocketError, TopologyReservationV1};
use crate::runtime_support::fatal_invariant_or_shutdown_static;

#[must_use = "drained topology access must be consumed by descriptor retirement"]
pub(super) struct TopologyDescriptorAccessV1(());

impl TopologyDescriptorAccessV1 {
    pub(super) const fn after_gate_drain() -> Self {
        Self(())
    }

    pub(super) const fn consume(self) {}
}

pub(in crate::net) trait ParkableTopologyReservationV1 {
    type Parked;
    fn park_topology_authority(self) -> Result<Self::Parked, ManagedSocketError>;
    fn restore_parked(parked: Self::Parked) -> Self;
}

#[must_use = "parked topology authority must return to its exact batch owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net) struct ParkedTopologyReservationV1(pub(super) TopologyReservationV1);

#[must_use = "parked replacement authority must return to its exact publication pair"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net) struct ParkedReplacementPublicationReservationV1(
    pub(super) super::ReplacementPublicationReservationV1,
);

impl ParkableTopologyReservationV1 for TopologyReservationV1 {
    type Parked = ParkedTopologyReservationV1;

    fn park_topology_authority(self) -> Result<Self::Parked, ManagedSocketError> {
        self.into_park_permit()
            .park()
            .map(ParkedTopologyReservationV1)
    }

    fn restore_parked(parked: Self::Parked) -> Self {
        parked.0
    }
}

impl ParkableTopologyReservationV1 for super::ReplacementPublicationReservationV1 {
    type Parked = ParkedReplacementPublicationReservationV1;

    fn park_topology_authority(self) -> Result<Self::Parked, ManagedSocketError> {
        self.park_authority()
    }

    fn restore_parked(parked: Self::Parked) -> Self {
        parked.0
    }
}

/// Unique consuming authority for parking one closed topology reservation.
/// It is unforgeable outside the managed-socket implementation.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "the topology park permit must be consumed exactly once"]
pub(in crate::net) struct TopologyParkPermitV1 {
    pub(super) reservation: TopologyReservationV1,
}

impl TopologyParkPermitV1 {
    pub(in crate::net) fn park(mut self) -> Result<TopologyReservationV1, ManagedSocketError> {
        if self.reservation.state.completed || self.reservation.state.authority.is_none() {
            let source = ManagedSocketError::TopologyReservationLost {
                operation: self.reservation.operation,
            };
            return match self.reservation.finish_failed_transition() {
                Ok(()) => Err(source),
                Err(finalization) => Err(finalization),
            };
        }
        let authority = self.reservation.state.authority.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("topology park permit lost its exact authority")
        });
        std::mem::ManuallyDrop::into_inner(authority).terminal_release();
        Ok(self.reservation)
    }
}

/// Unique consuming authority for binding one retired topology to its
/// replacement publication.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "the replacement binding permit must be consumed exactly once"]
pub(in crate::net::managed_socket) struct ReplacementBindingPermitV1 {
    pub(super) reservation: TopologyReservationV1,
}

impl ReplacementBindingPermitV1 {
    pub(in crate::net::managed_socket) fn bind(
        mut self,
    ) -> Result<TopologyReservationV1, ManagedSocketError> {
        if let Err(source) = self.reservation.replacement_is_bindable() {
            return match self.reservation.finish_failed_transition() {
                Ok(()) => Err(source),
                Err(finalization) => Err(finalization),
            };
        }
        self.reservation.state.phase = ClearTransitionPhase::ReplacementBound;
        Ok(self.reservation)
    }
}
