use super::{
    ActiveIoGuard, AssociationOperation, AssociationState, ClearTransitionPhase, IoKind,
    IoLeaseAcquireError, ManagedSocket, ManagedSocketError, PeerVerification, PublishedAssociation,
    PublishedAssociationMode, SocketIoLane, TopologyAuthorityLeaseV1, TopologyReservationV1,
    next_association_epoch,
};
use crate::atomic_core::ClosedEpochGateV1;
use crate::atomic_core::LaneAdmissionError::Closed;
use crate::atomic_core::LaneAdmissionError::EpochExhausted;
use crate::atomic_core::LaneAdmissionError::Occupied;
use crate::atomic_core::acquire_contended_epoch_lane;
use crate::atomic_core::acquire_epoch_lane;
use crate::atomic_core::close_expected_epoch_gate;
use crate::atomic_core::epoch_gate_is_closed;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityId::SocketIo;
use crate::authority::AuthorityId::SocketTopology;
use crate::authority::AuthorityScope;
use crate::authority::tags::SocketAssociation;
use crate::net::managed_socket::association_state::ClaimedAssociationStateV1;
use crate::net::managed_socket::association_state::StdAssociationStateStorageV1;
use crate::net::managed_socket::worker_io_owner::WorkerSocketIoBorrowV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use socket2::Socket;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

fn association_publication_identity(
    association: AssociationState,
) -> (PublishedAssociationMode, u64) {
    match association {
        AssociationState::Unconnected { epoch } => (PublishedAssociationMode::Unconnected, epoch),
        AssociationState::Connected { epoch, .. } => (PublishedAssociationMode::Connected, epoch),
        AssociationState::Poisoned { epoch, .. } => (PublishedAssociationMode::Poisoned, epoch),
        AssociationState::Retired { epoch } => (PublishedAssociationMode::Retired, epoch),
    }
}

/// Binds post-claim publication evidence to the association state protected by
/// that same claim. An optimistic publication read made before the claim is
/// never authority for gate or lane generations.
pub(super) fn claimed_association_epoch(
    published: PublishedAssociation,
    association: AssociationState,
) -> Result<u64, ()> {
    let (expected_mode, expected_epoch) = association_publication_identity(association);
    (published.mode() == expected_mode && published.epoch() == expected_epoch)
        .then_some(expected_epoch)
        .ok_or(())
}

impl ManagedSocket {
    #[cfg(all(test, not(miri)))]
    pub(crate) fn connect_unconnected(&self, peer: SocketAddr) -> Result<(), ManagedSocketError> {
        self.reserve_topology_waiting(AssociationOperation::Connect)?
            .attempt_connect(peer)?
            .commit()
    }

    #[inline]
    pub(in crate::net::managed_socket) fn load_published_association(
        &self,
    ) -> PublishedAssociation {
        PublishedAssociation(self.inner.published_association.load(Ordering::Acquire))
    }

    pub(in crate::net::managed_socket) fn claim_association_state(
        &self,
    ) -> Result<
        ClaimedAssociationStateV1<
            '_,
            AuthorityAtomic<SocketAssociation, AtomicU8>,
            StdAssociationStateStorageV1,
        >,
        ManagedSocketError,
    > {
        self.inner.association_state.try_claim().ok_or(
            ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::PublishMetadata,
            },
        )
    }

    #[inline]
    pub(in crate::net::managed_socket) fn publish_connected_association(
        permit: ClosedEpochGateV1<ManagedSocket>,
    ) -> Result<(), ManagedSocketError> {
        let epoch = permit.next_epoch();
        let socket = permit.owner();
        let Some(published) = PublishedAssociation::new(PublishedAssociationMode::Connected, epoch)
        else {
            publish_process_fatal_static("managed socket association epoch cannot be published");
            return Err(ManagedSocketError::PublishedAssociationExhausted { epoch });
        };
        socket
            .inner
            .published_association
            .store(published.0, Ordering::Release);
        permit.reopen().map_err(|_| {
            publish_process_fatal_static(
                "socket topology writer lost the closed generational gate while publishing",
            );
            ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::PublishMetadata,
            }
        })?;
        Ok(())
    }

    pub(in crate::net::managed_socket) fn publish_unconnected_association(
        permit: ClosedEpochGateV1<ManagedSocket>,
    ) -> Result<(), ManagedSocketError> {
        let epoch = permit.next_epoch();
        let socket = permit.owner();
        let Some(published) =
            PublishedAssociation::new(PublishedAssociationMode::Unconnected, epoch)
        else {
            return Err(ManagedSocketError::PublishedAssociationExhausted { epoch });
        };
        socket
            .inner
            .published_association
            .store(published.0, Ordering::Release);
        permit
            .reopen()
            .map_err(|_| ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::PublishMetadata,
            })?;
        Ok(())
    }

    pub(in crate::net::managed_socket) fn publish_poisoned_association(
        permit: ClosedEpochGateV1<ManagedSocket>,
    ) -> Result<(), ManagedSocketError> {
        let epoch = permit.next_epoch();
        let socket = permit.owner();
        let Some(published) = PublishedAssociation::new(PublishedAssociationMode::Poisoned, epoch)
        else {
            return Err(ManagedSocketError::PublishedAssociationExhausted { epoch });
        };
        socket
            .inner
            .published_association
            .store(published.0, Ordering::Release);
        permit
            .retain_closed()
            .map_err(|_| ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::PublishMetadata,
            })?;
        Ok(())
    }

    pub(in crate::net::managed_socket) fn publish_retired_association(
        permit: ClosedEpochGateV1<ManagedSocket>,
    ) -> Result<(), ManagedSocketError> {
        let epoch = permit.next_epoch();
        let socket = permit.owner();
        let Some(published) = PublishedAssociation::new(PublishedAssociationMode::Retired, epoch)
        else {
            return Err(ManagedSocketError::PublishedAssociationExhausted { epoch });
        };
        socket
            .inner
            .published_association
            .store(published.0, Ordering::Release);
        permit
            .retain_closed()
            .map_err(|_| ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::PublishMetadata,
            })?;
        Ok(())
    }

    pub(in crate::net::managed_socket) fn begin_transition(
        &self,
        state: ClaimedAssociationStateV1<
            '_,
            AuthorityAtomic<SocketAssociation, AtomicU8>,
            StdAssociationStateStorageV1,
        >,
        previous: AssociationState,
        epoch: u64,
        operation: AssociationOperation,
    ) -> Result<ClosedEpochGateV1<ManagedSocket>, ManagedSocketError> {
        macro_rules! release_error {
            ($error:expr) => {{
                state.release();
                return Err($error);
            }};
        }
        let (stable_mode, stable_epoch) = match previous {
            AssociationState::Unconnected { epoch } => {
                (PublishedAssociationMode::Unconnected, epoch)
            }
            AssociationState::Connected { epoch, .. } => {
                (PublishedAssociationMode::Connected, epoch)
            }
            AssociationState::Poisoned { epoch, .. } => (PublishedAssociationMode::Poisoned, epoch),
            AssociationState::Retired { epoch } => (PublishedAssociationMode::Retired, epoch),
        };
        let Some(stable) = PublishedAssociation::new(stable_mode, stable_epoch) else {
            release_error!(ManagedSocketError::PublishedAssociationExhausted {
                epoch: stable_epoch,
            });
        };
        let Some(transitioning) =
            PublishedAssociation::new(PublishedAssociationMode::Transitioning, epoch)
        else {
            release_error!(ManagedSocketError::PublishedAssociationExhausted { epoch });
        };
        if self
            .inner
            .published_association
            .compare_exchange(
                stable.0,
                transitioning.0,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            release_error!(ManagedSocketError::TopologyReservationLost { operation });
        }
        let transition = match close_expected_epoch_gate(self.clone(), stable_epoch) {
            Ok(transition) if transition.next_epoch() == epoch => transition,
            Ok(_) | Err(_) => {
                if self
                    .inner
                    .published_association
                    .compare_exchange(
                        transitioning.0,
                        stable.0,
                        Ordering::Release,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    publish_process_fatal_static(
                        "socket association rollback lost publication ownership",
                    );
                }
                release_error!(ManagedSocketError::TopologyReservationLost { operation });
            }
        };
        let all_acknowledged = match self.inner.acknowledge_idle_io_lanes(&transition) {
            Ok(all_acknowledged) => all_acknowledged,
            Err(()) => {
                release_error!(ManagedSocketError::TopologyReservationLost { operation });
            }
        };
        if !all_acknowledged {
            // The control plane never waits for a serving worker. Abort this
            // closure at a fresh generation and return the exact prepared
            // topology to its retained transaction. That transaction owns its
            // retry deadline; old permits acknowledge the fresh generation in
            // `epoch`, and no periodic fallback scan participates in safety.
            let stable_state = match previous {
                AssociationState::Unconnected { .. } => AssociationState::Unconnected { epoch },
                AssociationState::Connected { peer, .. } => {
                    AssociationState::Connected { peer, epoch }
                }
                AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    ..
                } => AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    epoch,
                },
                AssociationState::Retired { .. } => AssociationState::Retired { epoch },
            };
            let required_local_bind = state.required_local_bind();
            state.publish(stable_state, required_local_bind).release();
            let stable_mode = match stable_state {
                AssociationState::Unconnected { .. } => PublishedAssociationMode::Unconnected,
                AssociationState::Connected { .. } => PublishedAssociationMode::Connected,
                AssociationState::Poisoned { .. } => PublishedAssociationMode::Poisoned,
                AssociationState::Retired { .. } => PublishedAssociationMode::Retired,
            };
            let stable = PublishedAssociation::new(stable_mode, epoch)
                .ok_or(ManagedSocketError::PublishedAssociationExhausted { epoch })?;
            self.inner
                .published_association
                .store(stable.0, Ordering::Release);
            transition
                .cancel()
                .map_err(|_| ManagedSocketError::TopologyReservationLost { operation })?;
            return Err(ManagedSocketError::TopologyBusy { operation, epoch });
        }
        state.release();
        transition
            .finish()
            .map_err(|_| ManagedSocketError::TopologyReservationLost { operation })
    }

    pub(in crate::net::managed_socket) fn acquire_io_lease<'socket>(
        &'socket self,
        kind: IoKind,
        lane: SocketIoLane,
        worker_cache: Option<WorkerSocketIoBorrowV1>,
    ) -> io::Result<TopologyAuthorityLeaseV1<'socket>> {
        match (lane, worker_cache.as_ref()) {
            (SocketIoLane::Worker(_), Some(cache)) if cache.lane() == lane => {}
            (SocketIoLane::Worker(_), Some(_)) => {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            (SocketIoLane::Worker(_), None) => {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            (SocketIoLane::Control, None) => {}
            (SocketIoLane::Control, Some(_)) => {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
        }
        let Some(lane_slot) = self.inner.io_lane(lane) else {
            return Err(io::Error::from(io::ErrorKind::OutOfMemory));
        };
        let epoch_result = match lane {
            SocketIoLane::Worker(_) => {
                acquire_epoch_lane(&self.inner.io_gate, &lane_slot.active_epoch)
            }
            SocketIoLane::Control => {
                acquire_contended_epoch_lane(&self.inner.io_gate, &lane_slot.active_epoch)
            }
        };
        let permit = match epoch_result {
            Ok(permit) => permit,
            Err(Closed) => {
                return Err(match self.load_published_association().mode() {
                    PublishedAssociationMode::Poisoned => io::Error::from(io::ErrorKind::Other),
                    PublishedAssociationMode::Retired => io::Error::from(io::ErrorKind::BrokenPipe),
                    PublishedAssociationMode::Transitioning
                    | PublishedAssociationMode::Connected
                    | PublishedAssociationMode::Unconnected => {
                        io::Error::from(io::ErrorKind::WouldBlock)
                    }
                });
            }
            Err(Occupied) => {
                return Err(io::Error::from(io::ErrorKind::ResourceBusy));
            }
            Err(EpochExhausted) => {
                return Err(io::Error::from(io::ErrorKind::Other));
            }
        };
        let epoch = permit.epoch();
        let active_io = ActiveIoGuard {
            inner: self.inner.as_ref(),
            permit: Some(std::mem::ManuallyDrop::new(permit)),
        };
        let published = self.load_published_association();
        let association_error = match published.mode() {
            PublishedAssociationMode::Connected | PublishedAssociationMode::Unconnected
                if published.epoch() == epoch =>
            {
                None
            }
            PublishedAssociationMode::Transitioning => Some(IoLeaseAcquireError::Busy),
            PublishedAssociationMode::Poisoned => Some(IoLeaseAcquireError::Poisoned),
            PublishedAssociationMode::Retired => Some(IoLeaseAcquireError::Retired),
            PublishedAssociationMode::Connected | PublishedAssociationMode::Unconnected => {
                Some(IoLeaseAcquireError::Busy)
            }
        };
        if let Some(error) = association_error {
            active_io.release();
            return Err(match error {
                IoLeaseAcquireError::Busy => io::Error::from(io::ErrorKind::WouldBlock),
                IoLeaseAcquireError::Poisoned => io::Error::from(io::ErrorKind::Other),
                IoLeaseAcquireError::Retired => io::Error::from(io::ErrorKind::BrokenPipe),
            });
        }
        if self.inner.descriptor.borrow(&active_io).is_none() {
            active_io.release();
            publish_process_fatal_static(
                "stable managed socket topology lost its persistent descriptor owner",
            );
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        let lease = TopologyAuthorityLeaseV1 {
            published,
            lane,
            _kind: kind,
            _authority: Some(std::mem::ManuallyDrop::new(
                AuthorityScope::enter(self.authority_instance(
                    SocketIo,
                    match kind {
                        IoKind::Receive => 0,
                        IoKind::Send => 1,
                    },
                    match lane {
                        SocketIoLane::Worker(index) => index as u64,
                        SocketIoLane::Control => u64::MAX,
                    },
                ))
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static("socket I/O authority order was violated")
                }),
            )),
            _active_io: Some(std::mem::ManuallyDrop::new(active_io)),
        };
        Ok(lease)
    }

    pub(in crate::net::managed_socket) fn active_io_count(&self) -> usize {
        self.inner.active_io_count()
    }

    pub(crate) fn reserve_replacement(&self) -> Result<TopologyReservationV1, ManagedSocketError> {
        self.reserve_topology(AssociationOperation::Replace)
    }

    pub(crate) fn reserve_replacement_publication(
        &self,
    ) -> Result<super::ReplacementPublicationReservationV1, ManagedSocketError> {
        self.reserve_topology(AssociationOperation::Replace)
            .map(|reservation| super::ReplacementPublicationReservationV1 {
                reservation: Some(reservation),
            })
    }

    #[cfg(all(test, not(miri)))]
    pub(in crate::net::managed_socket) fn reserve_topology_waiting(
        &self,
        operation: AssociationOperation,
    ) -> Result<TopologyReservationV1, ManagedSocketError> {
        self.reserve_topology(operation)
    }

    pub(crate) fn reserve_topology(
        &self,
        operation: AssociationOperation,
    ) -> Result<TopologyReservationV1, ManagedSocketError> {
        let published = self.load_published_association();
        if published.mode() == PublishedAssociationMode::Retired {
            return Err(ManagedSocketError::Retired {
                operation,
                epoch: published.epoch(),
            });
        }
        if published.mode() == PublishedAssociationMode::Transitioning {
            return Err(ManagedSocketError::TopologyBusy {
                operation,
                epoch: published.epoch(),
            });
        }
        let topology_authority = AuthorityScope::enter(self.authority_instance(
            SocketTopology,
            0,
            self.topology_epoch(),
        ))
        .unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("socket topology authority order was violated")
        });
        let state =
            self.claim_association_state()
                .map_err(|_| ManagedSocketError::TopologyBusy {
                    operation,
                    epoch: published.epoch(),
                })?;
        macro_rules! release_reservation_error {
            ($error:expr) => {{
                state.release();
                topology_authority.terminal_release();
                return Err($error);
            }};
        }
        let claimed_publication = self.load_published_association();
        if claimed_publication.mode() == PublishedAssociationMode::Transitioning {
            release_reservation_error!(ManagedSocketError::TopologyBusy {
                operation,
                epoch: claimed_publication.epoch(),
            });
        }
        let previous = state.association();
        let claimed_epoch = match claimed_association_epoch(claimed_publication, previous) {
            Ok(epoch) => epoch,
            Err(()) => {
                release_reservation_error!(ManagedSocketError::TopologyReservationLost {
                    operation,
                });
            }
        };
        match previous {
            AssociationState::Connected { .. }
                if matches!(operation, AssociationOperation::Connect) =>
            {
                release_reservation_error!(ManagedSocketError::InvalidTransition {
                    operation,
                    current: previous,
                });
            }
            AssociationState::Unconnected { .. }
                if matches!(
                    operation,
                    AssociationOperation::Disconnect | AssociationOperation::Reconnect
                ) =>
            {
                release_reservation_error!(ManagedSocketError::InvalidTransition {
                    operation,
                    current: previous,
                });
            }
            AssociationState::Poisoned {
                operation: poisoned_by,
                epoch,
                ..
            } if !matches!(
                operation,
                AssociationOperation::Replace | AssociationOperation::PublishMetadata
            ) =>
            {
                release_reservation_error!(ManagedSocketError::Poisoned {
                    operation,
                    poisoned_by,
                    epoch,
                });
            }
            AssociationState::Retired { epoch } => {
                release_reservation_error!(ManagedSocketError::Retired { operation, epoch });
            }
            _ => {}
        }
        if epoch_gate_is_closed(self.inner.io_gate.load(Ordering::Acquire)) {
            release_reservation_error!(ManagedSocketError::TopologyBusy {
                operation,
                epoch: claimed_epoch,
            });
        }
        match self.inner.io_lanes_ready_for_close(claimed_epoch) {
            Ok(true) => {}
            Ok(false) => {
                release_reservation_error!(ManagedSocketError::TopologyBusy {
                    operation,
                    epoch: claimed_epoch,
                });
            }
            Err(()) => {
                release_reservation_error!(ManagedSocketError::TopologyReservationLost {
                    operation,
                });
            }
        }
        let epoch = match previous {
            AssociationState::Unconnected { epoch }
            | AssociationState::Connected { epoch, .. }
            | AssociationState::Poisoned { epoch, .. } => {
                match next_association_epoch(previous, operation, epoch) {
                    Ok(epoch) => epoch,
                    Err(error) => release_reservation_error!(error),
                }
            }
            AssociationState::Retired { epoch } => {
                release_reservation_error!(ManagedSocketError::Retired { operation, epoch });
            }
        };
        let previous_local_bind = state.required_local_bind();
        let gate_permit = match self.begin_transition(state, previous, epoch, operation) {
            Ok(permit) => permit,
            Err(error) => {
                topology_authority.terminal_release();
                return Err(error);
            }
        };
        Ok(TopologyReservationV1 {
            socket: std::mem::ManuallyDrop::new(self.clone()),
            gate_permit: Some(std::mem::ManuallyDrop::new(gate_permit)),
            previous,
            previous_local_bind,
            epoch,
            operation,
            staged: None,
            staged_local_bind: None,
            state: super::TopologyReservationStateCoreV1 {
                phase: ClearTransitionPhase::GateClosed,
                completed: false,
                socket_armed: true,
                authority: Some(std::mem::ManuallyDrop::new(topology_authority)),
            },
        })
    }

    pub(crate) fn disconnect_expected_association(&self, expected_epoch: u64) -> io::Result<bool> {
        let topology_authority = AuthorityScope::enter(self.authority_instance(
            SocketTopology,
            0,
            self.topology_epoch(),
        ))
        .unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("socket topology authority order was violated")
        });
        let state = self
            .claim_association_state()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        macro_rules! release_io_error {
            ($kind:expr) => {{
                state.release();
                topology_authority.terminal_release();
                return Err(io::Error::from($kind));
            }};
        }
        let previous = state.association();
        let next_epoch = match previous {
            AssociationState::Connected { epoch, .. } if epoch == expected_epoch => {
                match next_association_epoch(previous, AssociationOperation::Disconnect, epoch) {
                    Ok(epoch) => epoch,
                    Err(_) => release_io_error!(io::ErrorKind::Other),
                }
            }
            AssociationState::Unconnected { .. } => {
                state.release();
                topology_authority.terminal_release();
                return Ok(false);
            }
            AssociationState::Connected { .. } => {
                release_io_error!(io::ErrorKind::WouldBlock);
            }
            AssociationState::Poisoned { .. } => {
                release_io_error!(io::ErrorKind::Other);
            }
            AssociationState::Retired { .. } => {
                release_io_error!(io::ErrorKind::BrokenPipe);
            }
        };
        let previous_local_bind = state.required_local_bind();
        let gate_permit = match self.begin_transition(
            state,
            previous,
            next_epoch,
            AssociationOperation::Disconnect,
        ) {
            Ok(permit) => permit,
            Err(error) => {
                topology_authority.terminal_release();
                return Err(io::Error::from(match error {
                    ManagedSocketError::TopologyReservationLost { .. } => io::ErrorKind::WouldBlock,
                    _ => io::ErrorKind::Other,
                }));
            }
        };
        let reservation = TopologyReservationV1 {
            socket: std::mem::ManuallyDrop::new(self.clone()),
            gate_permit: Some(std::mem::ManuallyDrop::new(gate_permit)),
            previous,
            previous_local_bind,
            epoch: next_epoch,
            operation: AssociationOperation::Disconnect,
            staged: Some(AssociationState::Unconnected { epoch: next_epoch }),
            staged_local_bind: None,
            state: super::TopologyReservationStateCoreV1 {
                phase: ClearTransitionPhase::DisconnectVerified,
                completed: false,
                socket_armed: true,
                authority: Some(std::mem::ManuallyDrop::new(topology_authority)),
            },
        };
        reservation
            .commit()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))?;
        Ok(true)
    }

    pub(in crate::net::managed_socket) fn verify_connected_peer(
        &self,
        socket: &Socket,
        requested_peer: SocketAddr,
    ) -> io::Result<()> {
        if self.inner.peer_verification == PeerVerification::ConnectSuccess {
            return Ok(());
        }
        let observed_peer = self
            .backend_peer_addr(socket)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        let peer_matches = self
            .inner
            .peer_verification
            .accepts_observation(Some(requested_peer), Some(observed_peer));
        if peer_matches {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::InvalidData))
        }
    }
}
