use super::AssociationState;
use super::AssociationStateV1;
use super::ManagedSocket;
use super::ManagedSocketDescriptorV1;
use super::ManagedSocketError;
use super::ManagedSocketInnerV1;
use super::PeerVerification;
use super::PublishedAssociation;
use super::PublishedAssociationMode;
use super::SocketAuthorityIdentity;
use super::SocketIoLaneSlot;
use super::TransitionBackendV1;
use crate::authority::AtomicProtocolId::SocketGateAssociation;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::OperationId::SocketConfigure;
use crate::authority::OperationId::SocketPeerInspection;
use crate::net::managed_socket::api::AuthorityBoundManagedUpstreamSocketV1;
use crate::net::managed_socket::api::PreparedManagedListenerSocketV1;
use crate::net::managed_socket::api::PreparedManagedUpstreamSocketV1;
use crate::net::managed_socket::api::PreparedWorkerManagedListenerSocketV1;
use crate::net::managed_socket::api::WorkerConfiguredManagedUpstreamSocketV1;
use crate::net::managed_socket::association_state::ProductionAssociationStateCoreV1;
use crate::net::managed_socket::realization::SocketEvidenceId;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_socket_policy::v1::ResolvedSocketPolicy;
use socket2::Socket;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::sync::Arc;

/// Inputs consumed together when a realized descriptor becomes a managed core.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ManagedSocketConstructionPartsV1 {
    pub(super) socket: Socket,
    pub(super) construction_authority_identity: SocketAuthorityIdentity,
    pub(super) backend: TransitionBackendV1,
    pub(super) peer_verification: PeerVerification,
    pub(super) expected_peer: Option<SocketAddr>,
    pub(super) required_local_bind: SocketAddr,
    pub(super) realization_evidence: Option<SocketEvidenceId>,
    pub(super) resolved_policy: Option<ResolvedSocketPolicy>,
}

impl ManagedSocket {
    pub(super) fn from_parts_checked(
        parts: ManagedSocketConstructionPartsV1,
    ) -> Result<Self, ManagedSocketError> {
        let ManagedSocketConstructionPartsV1 {
            socket,
            construction_authority_identity,
            backend,
            peer_verification,
            expected_peer,
            required_local_bind,
            realization_evidence,
            resolved_policy,
        } = parts;
        {
            let operation = Self::socket_operation_scope(SocketConfigure);
            let configured = socket
                .set_nonblocking(true)
                .map_err(ManagedSocketError::NonblockingSetup);
            operation.terminal_release();
            configured?;
        }
        let observed_peer = {
            let operation = Self::socket_operation_scope(SocketPeerInspection);
            let observed = backend
                .peer_addr(&socket)
                .map_err(ManagedSocketError::PeerInspection);
            operation.terminal_release();
            observed?
        };
        if !peer_verification.accepts_observation(expected_peer, observed_peer) {
            return Err(ManagedSocketError::UnexpectedInitialAssociation {
                expected_peer,
                observed_peer,
            });
        }
        let association = match expected_peer {
            Some(peer) => AssociationState::Connected { peer, epoch: 0 },
            None => AssociationState::Unconnected { epoch: 0 },
        };
        let published_mode = match expected_peer {
            None => PublishedAssociationMode::Unconnected,
            Some(_) => PublishedAssociationMode::Connected,
        };
        let published_association = PublishedAssociation::new(published_mode, 0)
            .ok_or(ManagedSocketError::PublishedAssociationExhausted { epoch: 0 })?;
        let inner = Arc::new(ManagedSocketInnerV1 {
            construction_authority_identity,
            descriptor: ManagedSocketDescriptorV1::new(socket),
            realization_evidence,
            resolved_policy,
            association_state: ProductionAssociationStateCoreV1::new(AssociationStateV1::new(
                association,
                required_local_bind,
            )),
            published_association: AuthorityAtomic::new_u64(
                published_association.0,
                SocketGateAssociation,
            ),
            io_gate: AuthorityAtomic::new_u64(0, SocketGateAssociation),
            worker_io_lanes: AuthorityOnceLock::new(),
            control_io_lane: SocketIoLaneSlot::new(),
            authority_identity: AuthorityOnceLock::new(),
            authority_phase: AuthorityAtomic::new_u8(0, SocketGateAssociation),
            peer_verification,
            backend,
        });
        if inner.realization_evidence.is_none() && !cfg!(test) {
            return Err(ManagedSocketError::DescriptorOwnershipLost {
                stage: "managed socket publication without verified realization evidence",
            });
        }
        Ok(Self {
            inner: ManuallyDrop::new(inner),
            armed: true,
        })
    }
}

#[cfg(all(test, not(miri), not(windows)))]
impl PreparedWorkerManagedListenerSocketV1 {
    pub(super) fn armed_for_allocation_test(prepared: PreparedManagedListenerSocketV1) -> Self {
        Self {
            prepared: Some(ManuallyDrop::new(prepared)),
        }
    }
}

impl PreparedWorkerManagedListenerSocketV1 {
    pub(in crate::net) fn into_prepared(mut self) -> PreparedManagedListenerSocketV1 {
        ManuallyDrop::into_inner(self.prepared.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("worker-prepared listener lost its socket owner")
        }))
    }

    pub(in crate::net) fn retire_unpublished(mut self) -> Result<(), ManagedSocketError> {
        let prepared = ManuallyDrop::into_inner(self.prepared.take().ok_or(
            ManagedSocketError::DescriptorOwnershipLost {
                stage: "worker-prepared listener lost owner before retirement",
            },
        )?);
        prepared.retire_unpublished()
    }
}

impl AuthorityBoundManagedUpstreamSocketV1 {
    pub(in crate::net) fn into_prepared(self) -> PreparedManagedUpstreamSocketV1 {
        self.0
    }
}

impl WorkerConfiguredManagedUpstreamSocketV1 {
    pub(in crate::net) fn into_prepared(self) -> PreparedManagedUpstreamSocketV1 {
        self.0
    }
}
