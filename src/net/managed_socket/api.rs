use super::{
    AssociationOperation, AssociationState, IoKind, ManagedReadinessObservationV1,
    ManagedSendLeaseV1, ManagedSocket, ManagedSocketError, PreparedManagedReadinessPollV1,
    PublishedAssociation, PublishedAssociationMode, SocketAuthorityIdentity, SocketIoLane,
    SocketIoLaneSlot, TransitionBackendV1, WorkerSocketIoOwnerV1, platform,
};
#[cfg(all(test, not(miri)))]
use super::{ManagedReadinessV1, PeerVerification};
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::authority::AuthorityId::SocketTopology;
use crate::authority::OperationId::SocketConnect;
#[cfg(all(test, not(miri)))]
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::{AuditedOperationScope, AuthorityId, AuthorityInstance, OperationId};
use crate::net::managed_socket::prepared_terminal::ManagedSocketConstructionPartsV1;
use crate::net::managed_socket::realization::SocketEvidenceId;
use crate::net::managed_socket::worker_io_owner::WorkerSocketIoBorrowV1;
use crate::net::socket::configure_unpublished_upstream_socket;
use crate::net::socket::finish_unpublished_listener_socket_bind;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(windows)]
use crate::windows_restricted_runtime::WindowsSocketTransferV1;
use pkthere_socket_policy::v1::SocketRole;
use pkthere_socket_policy::v1::{
    SocketCreateSpec, UpstreamSocketBindPolicy, UpstreamWorkerSocketPolicy,
};
use socket2::{SockAddr, Socket};
use std::io;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(all(test, not(miri)))]
use crate::authority::IdentityGenerationV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::refcount_emergency_failure_code;
#[cfg(all(test, not(miri)))]
use std::sync::atomic::AtomicU64;

#[cfg(all(test, not(miri)))]
static NEXT_MANAGED_SOCKET_AUTHORITY_ID: IdentityGenerationV1<AtomicU64> =
    IdentityGenerationV1::new_u64(0);

#[cfg(all(test, not(miri)))]
fn allocate_test_managed_socket_authority_identity()
-> Result<SocketAuthorityIdentity, ManagedSocketError> {
    let previous = NEXT_MANAGED_SOCKET_AUTHORITY_ID
        .checked_add(1, Ordering::Relaxed, Ordering::Relaxed)
        .map_err(|_| ManagedSocketError::DescriptorOwnershipLost {
            stage: "managed socket authority identity exhaustion",
        })?;
    let flow = previous
        .checked_add(1)
        .ok_or(ManagedSocketError::DescriptorOwnershipLost {
            stage: "managed socket authority identity wrap",
        })?;
    Ok(SocketAuthorityIdentity {
        flow,
        direction: 0,
        generation: 0,
    })
}

#[must_use = "prepared listener ownership must be bound and verified or retired"]
pub(in crate::net) struct PreparedManagedListenerSocketV1 {
    pub(super) socket: Option<ManuallyDrop<ManagedSocket>>,
    pub(super) post_bind: pkthere_socket_policy::v1::SocketPostBindPolicy,
    #[cfg(windows)]
    policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
    #[cfg(windows)]
    pub(super) transfer: Option<ManuallyDrop<WindowsSocketTransferV1>>,
}

impl Drop for PreparedManagedListenerSocketV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-api-preparedmanagedlistenersocket-drop|drop"]
    fn drop(&mut self) {
        #[cfg(windows)]
        let armed = self.socket.is_some() || self.transfer.is_some();
        #[cfg(not(windows))]
        let armed = self.socket.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(refcount_emergency_failure_code(3));
        }
    }
}

impl PreparedManagedListenerSocketV1 {
    #[cfg(all(test, not(miri), not(windows)))]
    pub(super) fn armed_for_allocation_test(
        socket: ManagedSocket,
        post_bind: pkthere_socket_policy::v1::SocketPostBindPolicy,
    ) -> Self {
        Self {
            socket: Some(ManuallyDrop::new(socket)),
            post_bind,
        }
    }

    pub(in crate::net) fn configure_worker_publication(
        self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<PreparedWorkerManagedListenerSocketV1, ManagedSocketError> {
        if let Err(error) =
            self.try_configure_worker_publication(socket_slot, generation, worker_count)
        {
            return match self.retire_unpublished() {
                Ok(()) => Err(error),
                Err(retirement_error) => Err(retirement_error),
            };
        }
        Ok(PreparedWorkerManagedListenerSocketV1 {
            prepared: Some(ManuallyDrop::new(self)),
        })
    }

    fn try_configure_worker_publication(
        &self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<(), ManagedSocketError> {
        let socket = self
            .socket
            .as_ref()
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener lost descriptor before worker configuration",
            })?;
        socket.configure_worker_io_lanes_from_workspace(worker_count)?;
        socket.bind_authority_identity(SocketRole::Listener, socket_slot, generation, true)?;
        Ok(())
    }

    pub(in crate::net) fn bind_and_verify(
        self,
        bind_addr: SocketAddr,
    ) -> Result<(ManagedSocket, SocketAddr), ManagedSocketError> {
        self.bind_and_verify_inner(bind_addr)
    }

    fn bind_and_verify_inner(
        mut self,
        bind_addr: SocketAddr,
    ) -> Result<(ManagedSocket, SocketAddr), ManagedSocketError> {
        let required_local_bind = match self.try_bind_and_verify(bind_addr) {
            Ok(required_local_bind) => required_local_bind,
            Err(error) => {
                return match self.retire_unpublished() {
                    Ok(()) => Err(error),
                    Err(retirement_error) => Err(retirement_error),
                };
            }
        };
        let socket = ManuallyDrop::into_inner(self.socket.take().ok_or(
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener ownership lost after bind",
            },
        )?);
        Ok((socket, required_local_bind))
    }

    fn try_bind_and_verify(
        &mut self,
        bind_addr: SocketAddr,
    ) -> Result<SocketAddr, ManagedSocketError> {
        let socket = self
            .socket
            .as_ref()
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener lost descriptor before bind",
            })?;
        let access = super::UnpublishedDescriptorAccessV1(());
        let descriptor = socket
            .inner
            .descriptor
            .socket
            .borrow_after_admission(&access)
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener descriptor unavailable before bind",
            })?;
        finish_unpublished_listener_socket_bind(descriptor, bind_addr, self.post_bind)
            .map_err(ManagedSocketError::NonblockingSetup)?;
        let required_local_bind = socket.backend_local_addr(descriptor).map_err(|_| {
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener local-address verification failed",
            }
        })?;
        let association = socket.inner.association_state.try_claim().ok_or(
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener association claim unavailable",
            },
        )?;
        association
            .publish(
                AssociationState::Unconnected { epoch: 0 },
                required_local_bind,
            )
            .release();
        #[cfg(windows)]
        if let Some(transfer) = self.transfer.take() {
            ManuallyDrop::into_inner(transfer)
                .bind_expected_identity(
                    SocketRole::Listener,
                    required_local_bind,
                    None,
                    self.policy,
                )
                .bind_descriptor(descriptor)
                .execute()
                .map_err(ManagedSocketError::NonblockingSetup)?;
        }
        Ok(required_local_bind)
    }

    /// Terminal for an unpublished listener consumes descriptor and broker transfer.
    /// here; abandonment `Drop` remains fixed-evidence only.
    pub(in crate::net) fn retire_unpublished(mut self) -> Result<(), ManagedSocketError> {
        #[cfg(windows)]
        let transfer_result = self.transfer.take().map_or(Ok(()), |transfer| {
            ManuallyDrop::into_inner(transfer)
                .cancel_unpublished()
                .map_err(ManagedSocketError::NonblockingSetup)
        });
        let socket_result = match self.socket.take() {
            Some(socket) => {
                ManuallyDrop::into_inner(socket).terminal_release();
                Ok(())
            }
            None => Err(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared listener lost descriptor before retirement",
            }),
        };
        #[cfg(windows)]
        transfer_result?;
        socket_result
    }
}

#[must_use = "worker-prepared listener must be bound and verified or retired"]
pub(in crate::net) struct PreparedWorkerManagedListenerSocketV1 {
    pub(super) prepared: Option<ManuallyDrop<PreparedManagedListenerSocketV1>>,
}

impl Drop for PreparedWorkerManagedListenerSocketV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-api-preparedworkermanagedlistenersocket-drop|drop"]
    fn drop(&mut self) {
        if self.prepared.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(refcount_emergency_failure_code(4));
        }
    }
}

#[must_use = "prepared upstream ownership must be bound, connected, and verified or retired"]
pub(in crate::net) struct PreparedManagedUpstreamSocketV1 {
    pub(super) socket: Option<ManuallyDrop<ManagedSocket>>,
    spec: SocketCreateSpec,
    requested_bind: SocketAddr,
    peer: SocketAddr,
    bind_policy: UpstreamSocketBindPolicy,
    worker_policy: UpstreamWorkerSocketPolicy,
    policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
    #[cfg(windows)]
    pub(super) transfer: Option<ManuallyDrop<WindowsSocketTransferV1>>,
}

impl Drop for PreparedManagedUpstreamSocketV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-api-preparedmanagedupstreamsocket-drop|drop"]
    fn drop(&mut self) {
        #[cfg(windows)]
        let armed = self.socket.is_some() || self.transfer.is_some();
        #[cfg(not(windows))]
        let armed = self.socket.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(refcount_emergency_failure_code(5));
        }
    }
}

#[must_use = "authority-bound upstream preparation must be realized or retired"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net) struct AuthorityBoundManagedUpstreamSocketV1(
    pub(super) PreparedManagedUpstreamSocketV1,
);

#[must_use = "worker-configured upstream preparation must be realized or retired"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net) struct WorkerConfiguredManagedUpstreamSocketV1(
    pub(super) PreparedManagedUpstreamSocketV1,
);

#[must_use = "prepared upstream realization parameters must be consumed with their descriptor"]
pub(in crate::net) struct PreparedUpstreamRealizationPartsV1 {
    pub(in crate::net) policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
    pub(in crate::net) evidence: SocketEvidenceId,
    pub(in crate::net) spec: SocketCreateSpec,
    pub(in crate::net) requested_bind: SocketAddr,
    pub(in crate::net) peer: SocketAddr,
    pub(in crate::net) bind_policy: UpstreamSocketBindPolicy,
    pub(in crate::net) worker_policy: UpstreamWorkerSocketPolicy,
}

impl PreparedManagedUpstreamSocketV1 {
    #[cfg(all(test, not(miri), not(windows)))]
    pub(super) fn armed_for_allocation_test(
        socket: ManagedSocket,
        parts: PreparedUpstreamRealizationPartsV1,
    ) -> Self {
        Self {
            socket: Some(ManuallyDrop::new(socket)),
            spec: parts.spec,
            requested_bind: parts.requested_bind,
            peer: parts.peer,
            bind_policy: parts.bind_policy,
            worker_policy: parts.worker_policy,
            policy: parts.policy,
        }
    }

    pub(in crate::net) fn bind_authority_identity(
        self,
        socket_slot: u32,
        generation: u64,
        unpublished_replacement: bool,
    ) -> Result<AuthorityBoundManagedUpstreamSocketV1, ManagedSocketError> {
        if let Err(error) =
            self.try_bind_authority_identity(socket_slot, generation, unpublished_replacement)
        {
            return match self.retire_unpublished() {
                Ok(()) => Err(error),
                Err(retirement_error) => Err(retirement_error),
            };
        }
        Ok(AuthorityBoundManagedUpstreamSocketV1(self))
    }

    fn try_bind_authority_identity(
        &self,
        socket_slot: u32,
        generation: u64,
        unpublished_replacement: bool,
    ) -> Result<(), ManagedSocketError> {
        let socket = self
            .socket
            .as_ref()
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream lost descriptor before identity binding",
            })?;
        socket.bind_authority_identity(
            SocketRole::Upstream,
            socket_slot,
            generation,
            unpublished_replacement,
        )?;
        Ok(())
    }

    pub(in crate::net) fn configure_worker_publication(
        self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<WorkerConfiguredManagedUpstreamSocketV1, ManagedSocketError> {
        if let Err(error) =
            self.try_configure_worker_publication(socket_slot, generation, worker_count)
        {
            return match self.retire_unpublished() {
                Ok(()) => Err(error),
                Err(retirement_error) => Err(retirement_error),
            };
        }
        Ok(WorkerConfiguredManagedUpstreamSocketV1(self))
    }

    fn try_configure_worker_publication(
        &self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<(), ManagedSocketError> {
        let socket = self
            .socket
            .as_ref()
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream lost descriptor before worker configuration",
            })?;
        socket.configure_worker_io_lanes_from_workspace(worker_count)?;
        socket.bind_authority_identity(SocketRole::Upstream, socket_slot, generation, true)?;
        Ok(())
    }

    pub(in crate::net) fn bind_connect_and_verify(
        mut self,
    ) -> Result<(ManagedSocket, SocketAddr), ManagedSocketError> {
        let local = match self.try_bind_connect_and_verify() {
            Ok(local) => local,
            Err(error) => {
                return match self.retire_unpublished() {
                    Ok(()) => Err(error),
                    Err(retirement_error) => Err(retirement_error),
                };
            }
        };
        let socket = ManuallyDrop::into_inner(self.socket.take().ok_or(
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream ownership lost after verification",
            },
        )?);
        Ok((socket, local))
    }

    fn try_bind_connect_and_verify(&mut self) -> Result<SocketAddr, ManagedSocketError> {
        let socket = self
            .socket
            .as_ref()
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream lost descriptor before bind",
            })?;
        let access = super::UnpublishedDescriptorAccessV1(());
        let descriptor = socket
            .inner
            .descriptor
            .socket
            .borrow_after_admission(&access)
            .ok_or(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream descriptor unavailable before bind",
            })?;
        configure_unpublished_upstream_socket(
            descriptor,
            self.spec,
            self.requested_bind,
            self.bind_policy,
            self.worker_policy,
            self.policy.reuse.starts_connected(),
        )
        .map_err(ManagedSocketError::NonblockingSetup)?;
        if self.policy.reuse.starts_connected() {
            let operation = ManagedSocket::socket_operation_scope(SocketConnect);
            let result = socket
                .backend_connect(descriptor, &SockAddr::from(self.peer))
                .map_err(|source| ManagedSocketError::Syscall {
                    operation: AssociationOperation::Connect,
                    source,
                });
            operation.terminal_release();
            result?;
        }
        let local = socket
            .backend_local_addr(descriptor)
            .map_err(ManagedSocketError::NonblockingSetup)?;
        let expected_peer = self.policy.reuse.starts_connected().then_some(self.peer);
        let observed_peer = if self.policy.peer_verification
            == pkthere_socket_policy::v1::PeerVerification::ConnectSuccess
            && expected_peer.is_some()
        {
            None
        } else {
            socket
                .backend_peer_addr(descriptor)
                .map_err(ManagedSocketError::PeerInspection)?
        };
        if !self
            .policy
            .peer_verification
            .accepts_observation(expected_peer, observed_peer)
        {
            return Err(ManagedSocketError::UnexpectedInitialAssociation {
                expected_peer,
                observed_peer,
            });
        }
        let association = socket.inner.association_state.try_claim().ok_or(
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream association claim unavailable",
            },
        )?;
        association
            .publish(
                expected_peer.map_or(AssociationState::Unconnected { epoch: 0 }, |peer| {
                    AssociationState::Connected { peer, epoch: 0 }
                }),
                local,
            )
            .release();
        let published_mode = expected_peer.map_or(PublishedAssociationMode::Unconnected, |_| {
            PublishedAssociationMode::Connected
        });
        let published = PublishedAssociation::new(published_mode, 0)
            .ok_or(ManagedSocketError::PublishedAssociationExhausted { epoch: 0 })?;
        socket
            .inner
            .published_association
            .store(published.0, Ordering::Release);
        #[cfg(windows)]
        if let Some(transfer) = self.transfer.take() {
            ManuallyDrop::into_inner(transfer)
                .bind_expected_identity(SocketRole::Upstream, local, expected_peer, self.policy)
                .bind_descriptor(descriptor)
                .execute()
                .map_err(ManagedSocketError::NonblockingSetup)?;
        }
        Ok(local)
    }

    /// Explicit terminal for an upstream descriptor that never became
    /// worker-visible. Broker transfer and descriptor ownership are consumed
    /// here; abandonment `Drop` remains fixed-evidence only.
    pub(in crate::net) fn retire_unpublished(mut self) -> Result<(), ManagedSocketError> {
        #[cfg(windows)]
        let transfer_result = self.transfer.take().map_or(Ok(()), |transfer| {
            ManuallyDrop::into_inner(transfer)
                .cancel_unpublished()
                .map_err(ManagedSocketError::NonblockingSetup)
        });
        let socket_result = match self.socket.take() {
            Some(socket) => {
                ManuallyDrop::into_inner(socket).terminal_release();
                Ok(())
            }
            None => Err(ManagedSocketError::DescriptorOwnershipLost {
                stage: "prepared upstream lost descriptor before retirement",
            }),
        };
        #[cfg(windows)]
        transfer_result?;
        socket_result
    }
}

impl ManagedSocket {
    pub(super) fn clone_for_socket_io_owner(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    pub(super) fn socket_operation_scope(operation: OperationId) -> AuditedOperationScope {
        AuditedOperationScope::enter(operation).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "socket operation scope rejected its held authorities",
            )
        })
    }

    pub(super) fn backend_connect(&self, socket: &Socket, peer: &SockAddr) -> io::Result<()> {
        self.inner.backend.connect(socket, peer)
    }

    pub(super) fn backend_peer_addr(&self, socket: &Socket) -> io::Result<Option<SocketAddr>> {
        self.inner.backend.peer_addr(socket)
    }

    pub(super) fn backend_local_addr(&self, socket: &Socket) -> io::Result<SocketAddr> {
        self.inner.backend.local_addr(socket)
    }

    fn configure_worker_io_lanes_inner(
        &self,
        worker_capacity: RuntimeWorkspaceCapacityV1,
    ) -> Result<(), ManagedSocketError> {
        let worker_count = worker_capacity.get();
        if worker_count == 0 {
            return Err(ManagedSocketError::ActiveIoExhausted);
        }
        let mut lanes = Vec::new();
        lanes
            .try_reserve_exact(worker_count)
            .map_err(|_| ManagedSocketError::ActiveIoExhausted)?;
        lanes.resize_with(worker_count, SocketIoLaneSlot::new);
        self.inner
            .worker_io_lanes
            .set(lanes.into_boxed_slice())
            .map_err(|_| ManagedSocketError::ActiveIoExhausted)
    }

    pub(crate) fn configure_worker_io_lanes_from_workspace(
        &self,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<(), ManagedSocketError> {
        self.configure_worker_io_lanes_inner(worker_count)
    }

    #[cfg(test)]
    pub(crate) fn configure_worker_io_lanes(
        &self,
        worker_count: usize,
    ) -> Result<(), ManagedSocketError> {
        self.configure_worker_io_lanes_inner(RuntimeWorkspaceCapacityV1::for_test(worker_count))
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn descriptor_reload_count(&self, lane: SocketIoLane) -> u64 {
        self.inner
            .io_lane(lane)
            .map_or(0, SocketIoLaneSlot::descriptor_reload_count)
    }

    #[inline]
    pub(crate) fn same_descriptor(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(super) fn from_prepared_listener_realization(
        socket: Socket,
        construction_authority_identity: SocketAuthorityIdentity,
        policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
        evidence: SocketEvidenceId,
        anticipated_local_bind: SocketAddr,
        post_bind: pkthere_socket_policy::v1::SocketPostBindPolicy,
        #[cfg(windows)] transfer: Option<WindowsSocketTransferV1>,
    ) -> Result<PreparedManagedListenerSocketV1, ManagedSocketError> {
        Self::from_parts_checked(ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity,
            backend: TransitionBackendV1::System,
            peer_verification: policy.peer_verification,
            expected_peer: None,
            required_local_bind: anticipated_local_bind,
            realization_evidence: Some(evidence),
            resolved_policy: Some(policy),
        })
        .map(|socket| PreparedManagedListenerSocketV1 {
            socket: Some(ManuallyDrop::new(socket)),
            post_bind,
            #[cfg(windows)]
            policy,
            #[cfg(windows)]
            transfer: transfer.map(ManuallyDrop::new),
        })
    }

    pub(super) fn from_prepared_upstream_realization(
        socket: Socket,
        construction_authority_identity: SocketAuthorityIdentity,
        parts: PreparedUpstreamRealizationPartsV1,
        #[cfg(windows)] transfer: Option<WindowsSocketTransferV1>,
    ) -> Result<PreparedManagedUpstreamSocketV1, ManagedSocketError> {
        let PreparedUpstreamRealizationPartsV1 {
            policy,
            evidence,
            spec,
            requested_bind,
            peer,
            bind_policy,
            worker_policy,
        } = parts;
        Self::from_parts_checked(ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity,
            backend: TransitionBackendV1::System,
            peer_verification: policy.peer_verification,
            expected_peer: None,
            required_local_bind: requested_bind,
            realization_evidence: Some(evidence),
            resolved_policy: Some(policy),
        })
        .map(|socket| PreparedManagedUpstreamSocketV1 {
            socket: Some(ManuallyDrop::new(socket)),
            spec,
            requested_bind,
            peer,
            bind_policy,
            worker_policy,
            policy,
            #[cfg(windows)]
            transfer: transfer.map(ManuallyDrop::new),
        })
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn from_unconnected(
        socket: Socket,
        peer_verification: PeerVerification,
        required_local_bind: SocketAddr,
    ) -> Result<Self, ManagedSocketError> {
        Self::from_parts_checked(ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity: allocate_test_managed_socket_authority_identity()?,
            backend: TransitionBackendV1::System,
            peer_verification,
            expected_peer: None,
            required_local_bind,
            realization_evidence: None,
            resolved_policy: None,
        })
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn from_connected(
        socket: Socket,
        expected_peer: SocketAddr,
        required_local_bind: SocketAddr,
    ) -> Result<Self, ManagedSocketError> {
        Self::from_parts_checked(ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity: allocate_test_managed_socket_authority_identity()?,
            backend: TransitionBackendV1::System,
            peer_verification: PeerVerification::RequirePeerAddr,
            expected_peer: Some(expected_peer),
            required_local_bind,
            realization_evidence: None,
            resolved_policy: None,
        })
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn with_backend_checked(
        socket: Socket,
        backend: super::TestTransitionBackendV1,
        peer_verification: PeerVerification,
        expected_peer: Option<SocketAddr>,
        required_local_bind: SocketAddr,
    ) -> Result<Self, ManagedSocketError> {
        Self::from_parts_checked(ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity: allocate_test_managed_socket_authority_identity()?,
            backend: TransitionBackendV1::Test(backend),
            peer_verification,
            expected_peer,
            required_local_bind,
            realization_evidence: None,
            resolved_policy: None,
        })
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn has_verified_realization_evidence(&self) -> bool {
        self.inner.realization_evidence.is_some()
    }

    pub(crate) fn bind_authority_identity(
        &self,
        role: SocketRole,
        socket_slot: u32,
        generation: u64,
        unpublished_replacement: bool,
    ) -> Result<(), ManagedSocketError> {
        let identity = SocketAuthorityIdentity::for_role(role, socket_slot, generation);
        let result = match self.inner.authority_identity.set(identity) {
            Ok(()) => Ok(()),
            Err(rejected) => self.inner.authority_identity.get().map_or(
                Err(ManagedSocketError::DescriptorOwnershipLost {
                    stage: "socket authority identity publication",
                }),
                |observed| {
                    if *observed == rejected {
                        Ok(())
                    } else {
                        Err(ManagedSocketError::AuthorityIdentityConflict {
                            expected_flow: rejected.flow,
                            expected_direction: rejected.direction,
                            expected_generation: rejected.generation,
                            observed_flow: observed.flow,
                            observed_direction: observed.direction,
                            observed_generation: observed.generation,
                        })
                    }
                },
            ),
        };
        if result.is_ok() {
            self.inner
                .authority_phase
                .store(u8::from(unpublished_replacement), Ordering::Release);
        }
        result
    }

    pub(super) fn authority_instance(
        &self,
        id: AuthorityId,
        kind: u8,
        fallback_session: u64,
    ) -> AuthorityInstance {
        self.inner.authority_identity.get().map_or(
            AuthorityInstance {
                id,
                flow: self.inner.construction_authority_identity.flow,
                direction: self.inner.construction_authority_identity.direction,
                kind,
                session: self
                    .inner
                    .construction_authority_identity
                    .generation
                    .max(fallback_session),
            },
            |identity| AuthorityInstance {
                id,
                flow: identity.flow,
                direction: identity.direction,
                kind: if id == SocketTopology {
                    self.inner.authority_phase.load(Ordering::Acquire)
                } else {
                    kind
                },
                session: identity.generation,
            },
        )
    }

    pub(super) fn mark_authority_identity_published(&self) {
        self.inner.authority_phase.store(0, Ordering::Release);
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn with_backend(
        socket: Socket,
        backend: super::TestTransitionBackendV1,
        peer_verification: PeerVerification,
        required_local_bind: SocketAddr,
    ) -> Self {
        let managed = Self::with_backend_checked(
            socket,
            backend,
            peer_verification,
            None,
            required_local_bind,
        )
        .expect("fake socket starts unconnected");
        managed
            .configure_worker_io_lanes(16)
            .expect("configure fake worker I/O lanes");
        managed
            .bind_authority_identity(SocketRole::Listener, 0, 1, false)
            .expect("bind fake socket authority identity");
        managed
    }

    #[inline]
    pub(crate) fn association(&self) -> AssociationState {
        let claim = self.claim_association_state().unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "managed socket association observation lost CAS ownership",
            )
        });
        let association = claim.snapshot().0;
        claim.release();
        association
    }

    #[inline]
    pub(crate) fn topology_epoch(&self) -> u64 {
        self.load_published_association().epoch()
    }

    #[inline]
    pub(crate) fn is_connected(&self) -> bool {
        matches!(
            self.load_published_association().mode(),
            PublishedAssociationMode::Connected
        )
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn local_addr(&self) -> io::Result<SockAddr> {
        let lease = self.acquire_io_lease(IoKind::Receive, SocketIoLane::Control, None)?;
        let operation = Self::socket_operation_scope(SocketLocalInspection);
        let result = lease.descriptor().local_addr();
        operation.terminal_release();
        lease.release();
        result
    }

    pub(super) fn acquire_send_lease_from_owner<'socket>(
        &'socket self,
        io_owner: WorkerSocketIoBorrowV1,
    ) -> io::Result<ManagedSendLeaseV1<'socket>> {
        let lane = io_owner.lane();
        self.acquire_io_lease(IoKind::Send, lane, Some(io_owner))
            .map(|authority| ManagedSendLeaseV1 { authority })
    }

    pub(crate) fn wait_until_readable_or_wake<'socket>(
        &'socket self,
        io_owner: &'socket mut WorkerSocketIoOwnerV1,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.wait_until_readable_or_wake_deadline(io_owner, wake, deadline)
    }

    pub(in crate::net) fn wait_until_readable_or_wake_deadline<'socket>(
        &'socket self,
        io_owner: &'socket mut WorkerSocketIoOwnerV1,
        wake: &std::net::UdpSocket,
        deadline: Instant,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        self.prepare_readiness_poll(io_owner)?
            .wait_until(wake, deadline)
    }

    pub(super) fn prepare_readiness_poll<'socket>(
        &'socket self,
        io_owner: &'socket mut WorkerSocketIoOwnerV1,
    ) -> io::Result<PreparedManagedReadinessPollV1<'socket>> {
        let lane = io_owner.lane();
        let io_borrow = io_owner.borrow_for(self)?;
        let lease = self.acquire_io_lease(IoKind::Receive, lane, Some(io_borrow))?;
        let epoch = lease.epoch();
        lease.release();
        Ok(PreparedManagedReadinessPollV1 {
            socket: self,
            owner: io_owner,
            epoch,
        })
    }

    pub(crate) fn acquire_control_send_lease(&self) -> io::Result<ManagedSendLeaseV1<'_>> {
        self.acquire_io_lease(IoKind::Send, SocketIoLane::Control, None)
            .map(|authority| ManagedSendLeaseV1 { authority })
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn wait_until_readable_or_wake_control(
        &self,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessV1<'_>> {
        let lease = self.acquire_io_lease(IoKind::Receive, SocketIoLane::Control, None)?;
        let (packet_ready, wake_ready) =
            match platform::wait_until_readable_or_wake(lease.descriptor(), wake, timeout) {
                Ok(readiness) => readiness,
                Err(error) => {
                    lease.release();
                    return Err(error);
                }
            };
        Ok(ManagedReadinessV1 {
            lease,
            packet_ready,
            wake_ready,
        })
    }
}

impl<'socket> PreparedManagedReadinessPollV1<'socket> {
    #[cfg(all(test, not(miri)))]
    pub(super) fn wait(
        self,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.wait_until(wake, deadline)
    }

    fn wait_until(
        self,
        wake: &std::net::UdpSocket,
        deadline: Instant,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        let lane = self.owner.lane();
        let io_borrow = self.owner.borrow_for(self.socket)?;
        let lease = self
            .socket
            .acquire_io_lease(IoKind::Receive, lane, Some(io_borrow))?;
        if lease.epoch() != self.epoch {
            lease.release();
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let registration = platform::PreparedReadinessPollV1::capture(lease.descriptor());
        let pin = lease.into_readiness_pin();
        let result = registration.wait_until(wake, deadline);
        pin.release();
        let (packet_ready, wake_ready) = result?;
        Ok(ManagedReadinessObservationV1 {
            socket: self.socket,
            owner: self.owner,
            epoch: self.epoch,
            packet_ready,
            wake_ready,
        })
    }
}
