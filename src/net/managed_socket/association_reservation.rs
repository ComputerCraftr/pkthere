use super::{
    AssociationOperation, AssociationState, ClearTransitionPhase, DescriptorRetirementV1,
    DisconnectOutcome, ManagedSocket, ManagedSocketError, PeerVerification,
    ReplacementPublicationReservationV1, TopologyReservationV1, peer_network_address_matches,
};
use crate::authority::OperationId::SocketDisconnect;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::socket_topology_emergency_failure_code;
use crate::net::managed_socket::AppliedTopologyReservationV1;
use crate::net::managed_socket::retirement_core::retire_socket;
use crate::net::managed_socket::topology_permits::{
    ReplacementBindingPermitV1, TopologyDescriptorAccessV1, TopologyParkPermitV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use socket2::{SockAddr, Socket};
use std::io;
use std::net::SocketAddr;

impl TopologyReservationV1 {
    fn terminal_release_socket(&mut self) {
        if !self.state.socket_armed {
            fatal_invariant_or_shutdown_static(
                "topology reservation repeated managed-socket terminal release",
            );
        }
        // SAFETY: `socket_armed` is cleared in the same consuming terminal,
        // and armed Drop deliberately retains this field without touching it.
        let socket = unsafe { std::mem::ManuallyDrop::take(&mut self.socket) };
        self.state.socket_armed = false;
        socket.terminal_release();
    }

    fn descriptor(&self) -> Result<&Socket, ManagedSocketError> {
        self.socket
            .inner
            .descriptor
            .borrow(self)
            .ok_or(ManagedSocketError::Retired {
                operation: self.operation,
                epoch: self.epoch,
            })
    }

    /// Releases dynamic co-hold tracking while retaining the closed topology
    /// gate and this reservation's exclusive typestate ownership.
    ///
    /// Group transactions park reservations in reverse acquisition order
    /// before applying socket operations. Final publication remains consuming,
    /// and no other reservation can enter while the gate is closed.
    pub(in crate::net) fn into_park_permit(self) -> TopologyParkPermitV1 {
        TopologyParkPermitV1 { reservation: self }
    }

    pub(in crate::net::managed_socket) fn into_replacement_binding_permit(
        self,
    ) -> ReplacementBindingPermitV1 {
        ReplacementBindingPermitV1 { reservation: self }
    }

    pub(in crate::net::managed_socket) fn replacement_is_bindable(
        &self,
    ) -> Result<(), ManagedSocketError> {
        if self.state.completed || self.state.phase != ClearTransitionPhase::DescriptorRetired {
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            });
        }
        Ok(())
    }

    fn retire_descriptor_owner(&mut self) -> Result<(), ManagedSocketError> {
        if self.socket.active_io_count() != 0 {
            return Err(ManagedSocketError::TopologyQuiescenceLost {
                operation: self.operation,
                active_io: self.socket.active_io_count(),
                epoch: self.epoch,
            });
        }
        if let Some(authority) = self.state.authority.take() {
            std::mem::ManuallyDrop::into_inner(authority).terminal_release();
        }
        let descriptor = self
            .socket
            .inner
            .descriptor
            .take_after_drain(TopologyDescriptorAccessV1::after_gate_drain())
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "managed socket descriptor was already physically retired",
            })?;
        drop(descriptor);
        Ok(())
    }

    fn connect_unconnected(&mut self, peer: SocketAddr) -> Result<(), ManagedSocketError> {
        if !matches!(self.previous, AssociationState::Unconnected { .. }) || self.staged.is_some() {
            return Err(ManagedSocketError::InvalidTransition {
                operation: AssociationOperation::Connect,
                current: self.staged.unwrap_or(self.previous),
            });
        }
        let descriptor = self.descriptor()?;
        let transition = self
            .socket
            .backend_connect(descriptor, &SockAddr::from(peer))
            .and_then(|()| self.socket.verify_connected_peer(descriptor, peer))
            .and_then(|()| self.socket.backend_local_addr(descriptor));
        let local_bind = match transition {
            Ok(local_bind) => local_bind,
            Err(source) => {
                self.staged = Some(AssociationState::Poisoned {
                    operation: AssociationOperation::Connect,
                    previous_peer: None,
                    epoch: self.epoch,
                });
                return Err(ManagedSocketError::Syscall {
                    operation: AssociationOperation::Connect,
                    source,
                });
            }
        };
        self.staged = Some(AssociationState::Connected {
            peer,
            epoch: self.epoch,
        });
        self.staged_local_bind = Some(local_bind);
        Ok(())
    }

    fn disconnect_connected(&mut self) -> Result<(), ManagedSocketError> {
        let AssociationState::Connected {
            peer: previous_peer,
            ..
        } = self.previous
        else {
            return Err(ManagedSocketError::InvalidTransition {
                operation: AssociationOperation::Disconnect,
                current: self.staged.unwrap_or(self.previous),
            });
        };
        if self.staged.is_some() {
            return Err(ManagedSocketError::InvalidTransition {
                operation: AssociationOperation::Disconnect,
                current: self.staged.unwrap_or(self.previous),
            });
        }
        match self.observe_disconnect(previous_peer)? {
            DisconnectOutcome::ExactDisconnected => {
                self.state.phase = ClearTransitionPhase::DisconnectVerified;
                self.staged = Some(AssociationState::Unconnected { epoch: self.epoch });
                Ok(())
            }
            DisconnectOutcome::UnchangedConnected {
                local_after,
                peer_after,
                syscall_error,
            } => {
                self.state.phase = ClearTransitionPhase::GateClosed;
                self.rollback_inner()?;
                Err(ManagedSocketError::DisconnectUnchanged {
                    local: local_after,
                    peer: peer_after,
                    syscall_error,
                })
            }
            DisconnectOutcome::ChangedUnexpectedly {
                local_after,
                peer_after,
                syscall_error,
            } => {
                self.retire_after_irreversible_disconnect()?;
                Err(ManagedSocketError::DisconnectChangedUnexpectedly {
                    local: local_after,
                    peer: peer_after,
                    syscall_error,
                })
            }
            DisconnectOutcome::Indeterminate {
                source,
                syscall_error,
            } => {
                self.retire_after_irreversible_disconnect()?;
                Err(ManagedSocketError::DisconnectIndeterminate {
                    cause: source,
                    syscall_error,
                })
            }
        }
    }

    fn reconnect_connected(&mut self, new_peer: SocketAddr) -> Result<(), ManagedSocketError> {
        let AssociationState::Connected {
            peer: previous_peer,
            ..
        } = self.previous
        else {
            return Err(ManagedSocketError::InvalidTransition {
                operation: AssociationOperation::Reconnect,
                current: self.staged.unwrap_or(self.previous),
            });
        };
        if self.staged.is_some() {
            return Err(ManagedSocketError::InvalidTransition {
                operation: AssociationOperation::Reconnect,
                current: self.staged.unwrap_or(self.previous),
            });
        }
        match self.observe_disconnect(previous_peer)? {
            DisconnectOutcome::ExactDisconnected => {
                self.state.phase = ClearTransitionPhase::DisconnectVerified;
            }
            DisconnectOutcome::UnchangedConnected {
                local_after,
                peer_after,
                syscall_error,
            } => {
                self.state.phase = ClearTransitionPhase::GateClosed;
                self.rollback_inner()?;
                return Err(ManagedSocketError::DisconnectUnchanged {
                    local: local_after,
                    peer: peer_after,
                    syscall_error,
                });
            }
            DisconnectOutcome::ChangedUnexpectedly {
                local_after,
                peer_after,
                syscall_error,
            } => {
                self.retire_after_irreversible_disconnect()?;
                return Err(ManagedSocketError::DisconnectChangedUnexpectedly {
                    local: local_after,
                    peer: peer_after,
                    syscall_error,
                });
            }
            DisconnectOutcome::Indeterminate {
                source,
                syscall_error,
            } => {
                self.retire_after_irreversible_disconnect()?;
                return Err(ManagedSocketError::DisconnectIndeterminate {
                    cause: source,
                    syscall_error,
                });
            }
        }
        let transition = {
            let descriptor = self.descriptor()?;
            self.socket
                .backend_connect(descriptor, &SockAddr::from(new_peer))
                .and_then(|()| self.socket.verify_connected_peer(descriptor, new_peer))
                .and_then(|()| {
                    let local = self.socket.backend_local_addr(descriptor)?;
                    if local == self.previous_local_bind {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "reconnect changed the required local bind",
                        ))
                    }
                })
        };
        match transition {
            Ok(()) => {
                self.staged = Some(AssociationState::Connected {
                    peer: new_peer,
                    epoch: self.epoch,
                });
                Ok(())
            }
            Err(source) => {
                self.retire_after_irreversible_disconnect()?;
                Err(ManagedSocketError::Syscall {
                    operation: AssociationOperation::Reconnect,
                    source,
                })
            }
        }
    }

    fn observe_disconnect(
        &mut self,
        previous_peer: SocketAddr,
    ) -> Result<DisconnectOutcome, ManagedSocketError> {
        let access = TopologyDescriptorAccessV1::after_gate_drain();
        let Self {
            socket,
            previous_local_bind,
            state,
            operation,
            epoch,
            ..
        } = self;
        let descriptor =
            socket
                .inner
                .descriptor
                .borrow(&access)
                .ok_or(ManagedSocketError::Retired {
                    operation: *operation,
                    epoch: *epoch,
                })?;
        let local_before = match socket.backend_local_addr(descriptor) {
            Ok(local) => local,
            Err(source) => {
                state.phase = ClearTransitionPhase::Poisoned;
                return Ok(DisconnectOutcome::Indeterminate {
                    source,
                    syscall_error: None,
                });
            }
        };
        let syscall_error = {
            state.phase = ClearTransitionPhase::DisconnectAttempted;
            let operation = ManagedSocket::socket_operation_scope(SocketDisconnect);
            let result = socket
                .inner
                .backend
                .perform_observed_disconnect(descriptor)
                .err();
            operation.terminal_release();
            result
        };
        let local_after = match socket.backend_local_addr(descriptor) {
            Ok(local) => local,
            Err(source) => {
                return Ok(DisconnectOutcome::Indeterminate {
                    source,
                    syscall_error,
                });
            }
        };
        let peer_after = match socket.backend_peer_addr(descriptor) {
            Ok(peer) => peer,
            Err(source) => {
                return Ok(DisconnectOutcome::Indeterminate {
                    source,
                    syscall_error,
                });
            }
        };
        Ok(match peer_after {
            None if local_after == *previous_local_bind
                && !matches!(
                    socket.inner.peer_verification,
                    PeerVerification::ConnectSuccess
                ) =>
            {
                DisconnectOutcome::ExactDisconnected
            }
            None if local_after == *previous_local_bind
                && matches!(
                    socket.inner.peer_verification,
                    PeerVerification::ConnectSuccess
                ) =>
            {
                DisconnectOutcome::Indeterminate {
                    source: io::Error::new(
                        io::ErrorKind::Unsupported,
                        "disconnect peer inspection is unavailable for this socket path",
                    ),
                    syscall_error,
                }
            }
            Some(peer)
                if local_after == local_before
                    && match socket.inner.peer_verification {
                        PeerVerification::RequirePeerAddr => peer == previous_peer,
                        PeerVerification::RequirePeerNetworkAddress => {
                            peer_network_address_matches(previous_peer, peer)
                        }
                        PeerVerification::ConnectSuccess => false,
                    } =>
            {
                DisconnectOutcome::UnchangedConnected {
                    local_after,
                    peer_after: peer,
                    syscall_error,
                }
            }
            peer_after => DisconnectOutcome::ChangedUnexpectedly {
                local_after,
                peer_after,
                syscall_error,
            },
        })
    }

    pub(in crate::net::managed_socket) fn observe_rollback_disconnect(
        &mut self,
        staged_peer: SocketAddr,
    ) -> Result<(), ManagedSocketError> {
        match self.observe_disconnect(staged_peer)? {
            DisconnectOutcome::ExactDisconnected => {
                self.state.phase = ClearTransitionPhase::GateClosed;
                Ok(())
            }
            DisconnectOutcome::UnchangedConnected {
                local_after,
                peer_after,
                syscall_error,
            } => Err(ManagedSocketError::DisconnectUnchanged {
                local: local_after,
                peer: peer_after,
                syscall_error,
            }),
            DisconnectOutcome::ChangedUnexpectedly {
                local_after,
                peer_after,
                syscall_error,
            } => Err(ManagedSocketError::DisconnectChangedUnexpectedly {
                local: local_after,
                peer: peer_after,
                syscall_error,
            }),
            DisconnectOutcome::Indeterminate {
                source,
                syscall_error,
            } => Err(ManagedSocketError::DisconnectIndeterminate {
                cause: source,
                syscall_error,
            }),
        }
    }

    pub(in crate::net::managed_socket) fn verify_required_local_bind(
        &self,
        descriptor: &Socket,
    ) -> Result<(), ManagedSocketError> {
        let local = self
            .socket
            .backend_local_addr(descriptor)
            .map_err(|source| ManagedSocketError::DisconnectIndeterminate {
                cause: source,
                syscall_error: None,
            })?;
        if local == self.previous_local_bind {
            Ok(())
        } else {
            let peer = self
                .socket
                .backend_peer_addr(descriptor)
                .map_err(|source| ManagedSocketError::DisconnectIndeterminate {
                    cause: source,
                    syscall_error: None,
                })?;
            Err(ManagedSocketError::DisconnectChangedUnexpectedly {
                local,
                peer,
                syscall_error: None,
            })
        }
    }

    pub(in crate::net::managed_socket) fn retire_after_irreversible_disconnect(
        &mut self,
    ) -> Result<(), ManagedSocketError> {
        self.state.phase = ClearTransitionPhase::Poisoned;
        self.retire_descriptor_owner()?;
        self.state.phase = ClearTransitionPhase::DescriptorRetired;
        self.staged = Some(AssociationState::Retired { epoch: self.epoch });
        Ok(())
    }

    pub(in crate::net::managed_socket) fn retire_descriptor_for_replacement(
        &mut self,
    ) -> Result<(), ManagedSocketError> {
        if self.state.completed
            || !matches!(
                self.state.phase,
                ClearTransitionPhase::GateClosed
                    | ClearTransitionPhase::DisconnectVerified
                    | ClearTransitionPhase::Poisoned
            )
        {
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            });
        }
        if let Err(error) = self.retire_descriptor_owner() {
            self.state.phase = ClearTransitionPhase::Poisoned;
            return Err(error);
        }
        self.state.phase = ClearTransitionPhase::DescriptorRetired;
        self.staged = Some(AssociationState::Retired { epoch: self.epoch });
        Ok(())
    }

    pub(crate) fn into_retired_for_replacement(
        self,
    ) -> Result<DescriptorRetirementV1, ManagedSocketError> {
        retire_socket(self)
    }

    pub(crate) fn attempt_connect(
        mut self,
        peer: SocketAddr,
    ) -> Result<super::AppliedTopologyReservationV1, ManagedSocketError> {
        match self.connect_unconnected(peer) {
            Ok(()) => Ok(AppliedTopologyReservationV1::new(self)),
            Err(source) => self.finish_attempt_failure(source),
        }
    }

    pub(crate) fn attempt_disconnect(
        mut self,
    ) -> Result<super::AppliedTopologyReservationV1, ManagedSocketError> {
        match self.disconnect_connected() {
            Ok(()) => Ok(AppliedTopologyReservationV1::new(self)),
            Err(source) => self.finish_attempt_failure(source),
        }
    }

    pub(crate) fn attempt_reconnect(
        mut self,
        new_peer: SocketAddr,
    ) -> Result<super::AppliedTopologyReservationV1, ManagedSocketError> {
        match self.reconnect_connected(new_peer) {
            Ok(()) => Ok(AppliedTopologyReservationV1::new(self)),
            Err(source) => self.finish_attempt_failure(source),
        }
    }

    fn finish_attempt_failure(
        self,
        source: ManagedSocketError,
    ) -> Result<super::AppliedTopologyReservationV1, ManagedSocketError> {
        match self.finish_failed_transition() {
            Ok(()) => Err(source),
            Err(finalization) => Err(finalization),
        }
    }

    pub(in crate::net) fn terminate_after_group_failure(self) -> Result<(), ManagedSocketError> {
        self.finish_failed_transition()
    }

    pub(in crate::net::managed_socket) const fn descriptor_is_retired(&self) -> bool {
        matches!(
            self.state.phase,
            ClearTransitionPhase::DescriptorRetired | ClearTransitionPhase::ReplacementBound
        )
    }

    pub(in crate::net::managed_socket) fn verify_unpublished_replacement(
        &self,
    ) -> Result<(), ManagedSocketError> {
        if self.state.completed
            || self.operation != AssociationOperation::Replace
            || self.state.phase != ClearTransitionPhase::GateClosed
            || self.staged.is_some()
        {
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::Replace,
            });
        }
        Ok(())
    }

    pub(in crate::net::managed_socket) const fn crossed_irreversible_point(&self) -> bool {
        matches!(
            self.state.phase,
            ClearTransitionPhase::DisconnectAttempted
                | ClearTransitionPhase::DisconnectVerified
                | ClearTransitionPhase::DescriptorRetired
                | ClearTransitionPhase::ReplacementBound
                | ClearTransitionPhase::Poisoned
        )
    }

    pub(crate) fn transition_local_addr(&self) -> Result<SocketAddr, ManagedSocketError> {
        let descriptor = self.descriptor()?;
        self.socket
            .backend_local_addr(descriptor)
            .map_err(|source| ManagedSocketError::Syscall {
                operation: self.operation,
                source,
            })
    }

    pub(crate) fn commit(mut self) -> Result<(), ManagedSocketError> {
        let result = (|| {
            if let AssociationState::Retired { epoch } = self.previous {
                return Err(ManagedSocketError::Retired {
                    operation: self.operation,
                    epoch,
                });
            }
            let committed = self.staged.unwrap_or(match self.previous {
                AssociationState::Unconnected { .. } => {
                    AssociationState::Unconnected { epoch: self.epoch }
                }
                AssociationState::Connected { peer, .. } => AssociationState::Connected {
                    peer,
                    epoch: self.epoch,
                },
                AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    ..
                } => AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    epoch: self.epoch,
                },
                AssociationState::Retired { .. } => self.previous,
            });
            self.finish_inner(committed)?;
            self.state.phase = ClearTransitionPhase::Published;
            Ok(())
        })();
        self.terminal_release_socket();
        result
    }

    fn commit_replacement_publication(mut self) -> Result<(), ManagedSocketError> {
        let result = (|| {
            if let AssociationState::Retired { epoch } = self.previous {
                return Err(ManagedSocketError::Retired {
                    operation: self.operation,
                    epoch,
                });
            }
            let committed = self.staged.unwrap_or(match self.previous {
                AssociationState::Unconnected { .. } => {
                    AssociationState::Unconnected { epoch: self.epoch }
                }
                AssociationState::Connected { peer, .. } => AssociationState::Connected {
                    peer,
                    epoch: self.epoch,
                },
                AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    ..
                } => AssociationState::Poisoned {
                    operation,
                    previous_peer,
                    epoch: self.epoch,
                },
                AssociationState::Retired { .. } => self.previous,
            });
            self.finish_inner(committed)?;
            self.socket.mark_authority_identity_published();
            self.state.phase = ClearTransitionPhase::Published;
            Ok(())
        })();
        self.terminal_release_socket();
        result
    }

    pub(in crate::net::managed_socket) fn publish_retired(
        mut self,
    ) -> Result<(), ManagedSocketError> {
        let result = (|| {
            if !matches!(
                self.state.phase,
                ClearTransitionPhase::DescriptorRetired | ClearTransitionPhase::ReplacementBound
            ) {
                return Err(ManagedSocketError::TopologyReservationLost {
                    operation: self.operation,
                });
            }
            self.finish_inner(AssociationState::Retired { epoch: self.epoch })?;
            self.state.phase = ClearTransitionPhase::Published;
            Ok(())
        })();
        self.terminal_release_socket();
        result
    }

    /// Consumes a failed transition and chooses its only legal terminal
    /// disposition from the owned phase. Callers cannot inspect a Boolean and
    /// then invoke rollback or retirement independently.
    pub(super) fn finish_failed_transition(mut self) -> Result<(), ManagedSocketError> {
        if self.state.phase == ClearTransitionPhase::GateClosed
            && let Some(poisoned @ AssociationState::Poisoned { .. }) = self.staged
        {
            let result = self.finish_inner(poisoned);
            self.state.phase = ClearTransitionPhase::Poisoned;
            self.terminal_release_socket();
            return result;
        }
        if !self.crossed_irreversible_point() {
            return self.rollback();
        }
        if !matches!(
            self.state.phase,
            ClearTransitionPhase::DescriptorRetired | ClearTransitionPhase::ReplacementBound
        ) {
            self.state.phase = ClearTransitionPhase::Poisoned;
            if let Err(source) = self.retire_descriptor_owner() {
                self.state.completed = true;
                self.terminal_release_socket();
                return Err(source);
            }
            self.state.phase = ClearTransitionPhase::DescriptorRetired;
            self.staged = Some(AssociationState::Retired { epoch: self.epoch });
        }
        retire_socket(self)?.publish_retired()
    }

    pub(crate) fn rollback(mut self) -> Result<(), ManagedSocketError> {
        let result = self.rollback_inner();
        self.terminal_release_socket();
        result
    }

    pub(in crate::net::managed_socket) fn rollback_inner(
        &mut self,
    ) -> Result<(), ManagedSocketError> {
        if self.state.completed {
            return Ok(());
        }
        self.staged_local_bind = None;
        if matches!(
            self.state.phase,
            ClearTransitionPhase::DisconnectAttempted
                | ClearTransitionPhase::DisconnectVerified
                | ClearTransitionPhase::Poisoned
        ) {
            self.retire_descriptor_owner()?;
            self.state.phase = ClearTransitionPhase::DescriptorRetired;
            self.finish_inner(AssociationState::Retired { epoch: self.epoch })?;
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            });
        }
        if matches!(
            self.state.phase,
            ClearTransitionPhase::DescriptorRetired | ClearTransitionPhase::ReplacementBound
        ) {
            self.state.phase = ClearTransitionPhase::DescriptorRetired;
            self.finish_inner(AssociationState::Retired { epoch: self.epoch })?;
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            });
        }
        if let Some(staged) = self.staged {
            if matches!(staged, AssociationState::Poisoned { .. }) {
                self.finish_inner(staged)?;
                return Err(ManagedSocketError::TopologyReservationLost {
                    operation: self.operation,
                });
            }
            let restored = match (self.previous, staged) {
                (
                    AssociationState::Unconnected { .. },
                    AssociationState::Connected {
                        peer: staged_peer, ..
                    },
                ) => self.observe_rollback_disconnect(staged_peer),
                (
                    AssociationState::Connected { peer, .. },
                    AssociationState::Unconnected { .. },
                ) => {
                    let descriptor = self.descriptor()?;
                    self.socket
                        .backend_connect(descriptor, &SockAddr::from(peer))
                        .and_then(|()| self.socket.verify_connected_peer(descriptor, peer))
                        .map_err(|source| ManagedSocketError::Syscall {
                            operation: self.operation,
                            source,
                        })
                        .and_then(|()| self.verify_required_local_bind(descriptor))
                }
                (
                    AssociationState::Connected {
                        peer: previous_peer,
                        ..
                    },
                    AssociationState::Connected {
                        peer: staged_peer, ..
                    },
                ) if previous_peer != staged_peer => self
                    .observe_rollback_disconnect(staged_peer)
                    .and_then(|()| {
                        let descriptor = self.descriptor()?;
                        self.socket
                            .backend_connect(descriptor, &SockAddr::from(previous_peer))
                            .map_err(|source| ManagedSocketError::Syscall {
                                operation: self.operation,
                                source,
                            })
                    })
                    .and_then(|()| {
                        let descriptor = self.descriptor()?;
                        self.socket
                            .verify_connected_peer(descriptor, previous_peer)
                            .map_err(|source| ManagedSocketError::Syscall {
                                operation: self.operation,
                                source,
                            })
                    })
                    .and_then(|()| {
                        let descriptor = self.descriptor()?;
                        self.verify_required_local_bind(descriptor)
                    }),
                _ => Ok(()),
            };
            if let Err(source) = restored {
                self.retire_after_irreversible_disconnect()?;
                self.finish_inner(AssociationState::Retired { epoch: self.epoch })?;
                return Err(source);
            }
        }
        let restored = match self.previous {
            AssociationState::Unconnected { .. } => {
                AssociationState::Unconnected { epoch: self.epoch }
            }
            AssociationState::Connected { peer, .. } => AssociationState::Connected {
                peer,
                epoch: self.epoch,
            },
            AssociationState::Poisoned {
                operation,
                previous_peer,
                ..
            } => AssociationState::Poisoned {
                operation,
                previous_peer,
                epoch: self.epoch,
            },
            AssociationState::Retired { .. } => {
                return Err(ManagedSocketError::TopologyReservationLost {
                    operation: self.operation,
                });
            }
        };
        self.finish_inner(restored)
    }

    pub(in crate::net::managed_socket) fn finish_inner(
        &mut self,
        association: AssociationState,
    ) -> Result<(), ManagedSocketError> {
        let state = self.socket.claim_association_state()?;
        if state.association() != self.previous {
            let previous_peer = match state.association() {
                AssociationState::Connected { peer, .. } => Some(peer),
                AssociationState::Poisoned { previous_peer, .. } => previous_peer,
                AssociationState::Unconnected { .. } | AssociationState::Retired { .. } => None,
            };
            let required_local_bind = state.required_local_bind();
            state
                .publish(
                    AssociationState::Poisoned {
                        operation: self.operation,
                        previous_peer,
                        epoch: self.epoch,
                    },
                    required_local_bind,
                )
                .release();
            let gate_permit = std::mem::ManuallyDrop::into_inner(self.gate_permit.take().ok_or(
                ManagedSocketError::TopologyReservationLost {
                    operation: self.operation,
                },
            )?);
            ManagedSocket::publish_poisoned_association(gate_permit)?;
            if let Some(authority) = self.state.authority.take() {
                std::mem::ManuallyDrop::into_inner(authority).terminal_release();
            }
            self.state.completed = true;
            return Err(ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            });
        }
        let resulting_local_bind = self
            .staged_local_bind
            .unwrap_or_else(|| state.required_local_bind());
        state.publish(association, resulting_local_bind).release();
        let gate_permit = std::mem::ManuallyDrop::into_inner(self.gate_permit.take().ok_or(
            ManagedSocketError::TopologyReservationLost {
                operation: self.operation,
            },
        )?);
        match association {
            AssociationState::Unconnected { .. } => {
                ManagedSocket::publish_unconnected_association(gate_permit)?;
            }
            AssociationState::Connected { .. } => {
                ManagedSocket::publish_connected_association(gate_permit)?;
            }
            AssociationState::Poisoned { .. } => {
                ManagedSocket::publish_poisoned_association(gate_permit)?;
            }
            AssociationState::Retired { .. } => {
                ManagedSocket::publish_retired_association(gate_permit)?;
            }
        }
        if let Some(authority) = self.state.authority.take() {
            std::mem::ManuallyDrop::into_inner(authority).terminal_release();
        }
        self.state.completed = true;
        Ok(())
    }
}

impl Drop for TopologyReservationV1 {
    #[doc = "pkthere-allocation-owner|managed-topology-reservation-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.state.completed && !self.state.socket_armed {
            return;
        }

        // Drop is deliberately evidence-only. It must never allocate, format,
        // lock, perform socket I/O, wait, or run the rollback engine. Every
        // recoverable cancellation is an explicit consuming operation.
        self.state.phase = ClearTransitionPhase::Poisoned;
        self.state.completed = true;
        #[cfg(test)]
        super::TOPOLOGY_RESERVATION_ABANDONMENTS_V1
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        #[cfg(not(test))]
        latch_emergency_failure_code(socket_topology_emergency_failure_code(2));
    }
}

impl ReplacementPublicationReservationV1 {
    pub(super) fn park_authority(
        mut self,
    ) -> Result<super::ParkedReplacementPublicationReservationV1, ManagedSocketError> {
        let reservation =
            self.reservation
                .take()
                .ok_or(ManagedSocketError::TopologyReservationLost {
                    operation: AssociationOperation::Replace,
                })?;
        self.reservation = Some(reservation.into_park_permit().park()?);
        Ok(super::ParkedReplacementPublicationReservationV1(self))
    }

    pub(in crate::net) fn verify_unpublished_replacement(&self) -> Result<(), ManagedSocketError> {
        self.reservation
            .as_ref()
            .ok_or(ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::Replace,
            })?
            .verify_unpublished_replacement()
    }

    pub(in crate::net) fn publish(mut self) -> Result<(), ManagedSocketError> {
        self.reservation
            .take()
            .ok_or(ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::Replace,
            })?
            .commit_replacement_publication()
    }

    pub(in crate::net) fn cancel_before_publication(mut self) -> Result<(), ManagedSocketError> {
        self.reservation
            .take()
            .ok_or(ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::Replace,
            })?
            .rollback()
    }
}

impl super::AppliedTopologyReservationV1 {
    const fn new(reservation: TopologyReservationV1) -> Self {
        Self {
            reservation: Some(reservation),
        }
    }

    fn take(&mut self) -> TopologyReservationV1 {
        self.reservation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "applied topology reservation lost its terminal resource",
            )
        })
    }

    pub(crate) fn transition_local_addr(&self) -> Result<SocketAddr, ManagedSocketError> {
        self.reservation
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "applied topology reservation lost its observable resource",
                )
            })
            .transition_local_addr()
    }

    pub(crate) fn commit(mut self) -> Result<(), ManagedSocketError> {
        self.take().commit()
    }

    pub(in crate::net) fn terminate_after_group_failure(
        mut self,
    ) -> Result<(), ManagedSocketError> {
        self.take().finish_failed_transition()
    }
}
