use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::authority::AuthorityOnceLock;
use crate::authority::tags::IdentityAllocation;
use crate::cli::{SupportedProtocol, TimeoutAction};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, SocketLegFlow};
use crate::flow_state::DroppedReplyIdHandshakeV1;
use crate::net::managed_socket::ManagedSocket;
use crate::net::sock_mgr::receiver_slot::PreparedReceiverPublicationV1;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationResourceV1, WorkerPublicationResponseV1, WorkerStagedResourceV1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::net::sock_mgr::worker_publication_loom::DropResource;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::WorkerPublishedSendStateV1;
use pkthere_socket_policy::v1::{
    ListenerWorkerSocketPolicy, ResolvedSocketPolicy, SocketEvidenceKey,
};
use socket2::Type;
use std::net::SocketAddr;
use std::sync::Arc;

use super::StateVersion;
use crate::net::sock_mgr::state::{ListenerMetadata, UpstreamMetadata};

pub(super) const PUBLICATION_CAPACITY: usize = 1;
pub(super) const ACK_CAPACITY: usize = 2;

pub(super) struct WorkerPublicationBundleV1<Resource: WorkerPublicationResourceV1> {
    pub(super) generation: u64,
    pub(super) resource: WorkerStagedResourceV1<Resource>,
}

pub(super) const fn publication_workspace_bytes_v1<Resource: WorkerPublicationResourceV1>() -> usize
{
    deferred_spsc_workspace_bytes_v1::<WorkerPublicationBundleV1<Resource>, PUBLICATION_CAPACITY>(
        false,
    )
    .saturating_add(deferred_spsc_workspace_bytes_v1::<
        WorkerPublicationResponseV1<Resource>,
        ACK_CAPACITY,
    >(false))
    .saturating_add(deferred_spsc_workspace_bytes_v1::<
        Resource::Retired,
        ACK_CAPACITY,
    >(false))
}

/// Private finite marker for resources admitted to worker publication.  It is
/// deliberately defined beside the physical worker bundle rather than in an
/// inline module, keeping module resolution ordinary and preventing external
/// implementations.
pub(crate) trait SealedWorkerPublicationResourceV1 {}

impl SealedWorkerPublicationResourceV1 for WorkerPublishedSendStateV1 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl SealedWorkerPublicationResourceV1 for u64 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl SealedWorkerPublicationResourceV1 for DropResource {}

/// Immutable worker-visible routing and parser facts. This value is metadata
/// only and may be copied without touching physical socket ownership.
#[derive(Clone, Copy)]
pub(crate) struct WorkerRouteSnapshotV1 {
    pub listener: ListenerMetadata,
    pub upstream: UpstreamMetadata,
    pub version: StateVersion,
}

/// Physical I/O resources installed in one serving worker. This owner is
/// deliberately non-cloneable; replacement must transfer it back through a
/// worker-publication acknowledgement.
pub(crate) struct WorkerSocketIoV1 {
    pub client_sock: ManagedSocket,
    pub upstream_sock: ManagedSocket,
}

/// Transitional aggregate used while manager call sites migrate to separate
/// metadata and physical-resource publications. The two ownership domains are
/// explicit and cannot be copied together.
#[must_use]
pub(crate) struct WorkerSocketBundleV1 {
    pub route: WorkerRouteSnapshotV1,
    pub io: WorkerSocketIoV1,
}

impl WorkerSocketBundleV1 {
    pub(crate) fn from_parts(
        listener: ListenerMetadata,
        client_sock: ManagedSocket,
        upstream: UpstreamMetadata,
        upstream_sock: ManagedSocket,
        version: StateVersion,
    ) -> Self {
        Self {
            route: WorkerRouteSnapshotV1 {
                listener,
                upstream,
                version,
            },
            io: WorkerSocketIoV1 {
                client_sock,
                upstream_sock,
            },
        }
    }

    /// Creates another control-plane-owned publication bundle. Serving
    /// workers cannot clone physical socket ownership; only the control plane
    /// duplicates the manager's physical handles before transferring one
    /// unique bundle to each fixed participant.
    pub(crate) fn duplicate_for_control_plane(&self) -> Self {
        Self::from_parts(
            self.route.listener,
            self.io.client_sock.clone(),
            self.route.upstream,
            self.io.upstream_sock.clone(),
            self.route.version,
        )
    }

    #[inline]
    pub(crate) fn listener_connected(&self) -> bool {
        self.io.client_sock.is_connected()
    }

    #[inline]
    pub(crate) fn upstream_connected(&self) -> bool {
        self.io.upstream_sock.is_connected()
    }

    pub(crate) fn retire_control_plane(self) {
        let WorkerSocketIoV1 {
            client_sock,
            upstream_sock,
        } = self.io;
        client_sock.terminal_release();
        upstream_sock.terminal_release();
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn new(
        listener: ListenerMetadata,
        client_sock: ManagedSocket,
        upstream: UpstreamMetadata,
        upstream_sock: ManagedSocket,
        version: StateVersion,
    ) -> Self {
        Self::from_parts(listener, client_sock, upstream, upstream_sock, version)
    }
}

pub(crate) struct PublishedUpdate {
    pub(crate) handles: WorkerSocketBundleV1,
    pub(crate) listener_receiver: Option<PreparedReceiverPublicationV1>,
    pub(crate) upstream_receiver: Option<PreparedReceiverPublicationV1>,
}

pub(crate) struct ClearedClientFlow {
    pub(crate) updates: Vec<PublishedUpdate>,
    pub(crate) dropped_handshake: Option<DroppedReplyIdHandshakeV1>,
}

impl PublishedUpdate {
    pub(crate) fn new(
        handles: WorkerSocketBundleV1,
        listener_receiver: Option<PreparedReceiverPublicationV1>,
        upstream_receiver: Option<PreparedReceiverPublicationV1>,
    ) -> Self {
        Self {
            handles,
            listener_receiver,
            upstream_receiver,
        }
    }

    pub(crate) fn retire_control_plane(self) {
        if let Some(receiver) = self.listener_receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_process_fatal_static(
                "listener receiver retirement failed during publication cleanup",
            );
        }
        if let Some(receiver) = self.upstream_receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_process_fatal_static(
                "upstream receiver retirement failed during publication cleanup",
            );
        }
        self.handles.retire_control_plane();
    }
}

pub(crate) struct SocketManagerInit {
    pub(crate) socket_slot: u32,
    pub(crate) manager_capacity: RuntimeWorkspaceCapacityV1,
    pub(crate) worker_io_lanes: RuntimeWorkspaceCapacityV1,
    pub(crate) client_sock: ManagedSocket,
    pub(crate) listen_local_filter: LogicalEndpoint,
    pub(crate) listen_local_kernel_addr: SocketAddr,
    pub(crate) listen_sock_type: Type,
    pub(crate) listen_target: String,
    pub(crate) listen_proto: SupportedProtocol,
    pub(crate) listen_policy: ResolvedSocketPolicy,
    pub(crate) listen_worker_socket_policy: ListenerWorkerSocketPolicy,
    pub(crate) listen_debug_unconnected: bool,
    pub(crate) upstream_target: String,
    pub(crate) upstream_plan: super::ResolvedUpstreamSocketPlanV1,
    pub(crate) upstream_debug_unconnected: bool,
    pub(crate) upstream_icmp_kernel_echo_self_handshake: bool,
    pub(crate) shared_upstream_identity:
        Option<Arc<AuthorityOnceLock<IdentityAllocation, SharedUpstreamIdentity>>>,
    pub(crate) timeout_act: TimeoutAction,
    pub(crate) debug_sockets: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SharedUpstreamIdentity {
    pub(crate) source_id: u16,
    pub(crate) reply_id: u16,
    pub(crate) remote_id: u16,
}

#[derive(Clone, Copy)]
pub(crate) struct SocketStateSnapshot {
    pub version: StateVersion,
    pub locked_flow: Option<ClientFlowKey>,
    pub listener_flow: SocketLegFlow,
    pub listener_connected: bool,
    pub client_proto: SupportedProtocol,
    pub listen_local_filter: LogicalEndpoint,
    pub listen_evidence_key: SocketEvidenceKey,
    pub listen_sock_type: Type,
    pub listen_policy: ResolvedSocketPolicy,
    pub listener_worker_socket_policy: ListenerWorkerSocketPolicy,
    pub upstream_remote_filter: LogicalEndpoint,
    pub upstream_local_filter: LogicalEndpoint,
    pub upstream_evidence_key: SocketEvidenceKey,
    pub upstream_flow: SocketLegFlow,
    pub upstream_connected: bool,
    pub upstream_proto: SupportedProtocol,
    pub upstream_sock_type: Type,
    pub upstream_policy: ResolvedSocketPolicy,
}
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
