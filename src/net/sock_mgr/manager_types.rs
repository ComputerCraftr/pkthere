use super::{
    ManagerError, PublishedUpdate, SocketEvidenceKey, TransactionJournalEntry, WorkerSocketBundleV1,
};
use crate::app_runtime::ClientFlowWorkspaceDimensionV1;
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
#[cfg(not(test))]
use crate::authority::flow_claim_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::{SupportedProtocol, TimeoutAction};
use crate::flow_key::{ClientFlowKey, SocketLegFlow};
use crate::flow_state::ClientFlowTransactionV1;
use crate::net::icmp_sequence::SequenceResetDirectionV1;
use crate::net::icmp_sequence::execute_sequence_pair_reset_v1;
use crate::net::managed_socket::AppliedTopologyReservationV1;
use crate::net::managed_socket::AssociationState;
use crate::net::managed_socket::ManagedSocket;
use crate::net::managed_socket::TopologyReservationV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::ManagerError::Poisoned;
use crate::net::sock_mgr::receiver_slot::PreparedReceiverPublicationV1;
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::ReceiverRegistryV1;
use crate::net::sock_mgr::state::{
    ClientListenState, ListenerMetadata, SocketUpdateKind, UpstreamState,
};
use crate::net::sock_mgr::version::{VersionCapacityGuard, VersionClock};
use crate::runtime_support::publish_process_fatal_static;
use pkthere_socket_policy::v1::ListenerWorkerSocketPolicy;
use std::io;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};

pub(crate) struct ReresolveSummary {
    pub(crate) socket_slot: u32,
    pub(crate) handles: WorkerSocketBundleV1,
    pub(crate) listener_receiver: Option<PreparedReceiverPublicationV1>,
    pub(crate) upstream_receiver: Option<PreparedReceiverPublicationV1>,
    pub(crate) listener_update: SocketUpdateKind,
    pub(crate) upstream_update: SocketUpdateKind,
    pub(crate) old_listener_key: SocketEvidenceKey,
    pub(crate) new_listener_key: SocketEvidenceKey,
    pub(crate) old_upstream_key: SocketEvidenceKey,
    pub(crate) new_upstream_key: SocketEvidenceKey,
}

#[derive(Clone, Copy)]
pub(crate) struct ClientFlowUpdate {
    pub(crate) flow: ClientFlowKey,
    pub(crate) listener_flow: SocketLegFlow,
    /// Socket that admitted the flow. The manager's resolved listener
    /// lifecycle—not the caller—decides whether this slot becomes the sole
    /// connected owner.
    pub(crate) admitting_listener_slot: u32,
    pub(crate) client: SocketAddr,
}

impl ReresolveSummary {
    pub(crate) const fn listener_replaced(&self) -> bool {
        matches!(
            self.listener_update,
            SocketUpdateKind::Replaced | SocketUpdateKind::ReplacedCrossFamily
        )
    }

    pub(crate) fn retire_control_plane(self) {
        if let Some(receiver) = self.listener_receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_process_fatal_static("listener summary retained an unretired receiver");
        }
        if let Some(receiver) = self.upstream_receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_process_fatal_static("upstream summary retained an unretired receiver");
        }
        self.handles.retire_control_plane();
    }
}

/// Control-plane-owned listener and upstream socket state.
///
/// This type is moved into `ControlPlaneThreadV1` before serving begins.  Its
/// mutable lifecycle fields are ordinary state: forwarding workers receive
/// only published physical capabilities and cannot lock or borrow this owner.
pub(crate) struct SocketManager {
    pub(super) socket_slot: u32,
    pub(super) manager_capacity: RuntimeWorkspaceCapacityV1,
    pub(super) worker_io_lanes: RuntimeWorkspaceCapacityV1,
    pub(super) client_listen: ClientListenState,
    pub(super) listener_receiver: ReceiverRegistryV1,
    pub(super) listen_target: String,
    pub(super) listen_proto: SupportedProtocol,
    pub(super) listen_debug_unconnected: bool,
    pub(super) listen_worker_socket_policy: ListenerWorkerSocketPolicy,
    pub(super) upstream_state: UpstreamState,
    pub(super) upstream_receiver: ReceiverRegistryV1,
    pub(super) upstream_target: String,
    pub(super) upstream_plan: super::ResolvedUpstreamSocketPlanV1,
    pub(super) upstream_debug_unconnected: bool,
    pub(super) upstream_icmp_kernel_echo_self_handshake: bool,
    pub(super) debug_sockets: bool,
    pub(super) timeout_action: TimeoutAction,
    pub(super) version: VersionClock,
}

impl SocketManager {
    pub(super) fn workspace_capacity_for_group(
        managers: &[Self],
    ) -> Result<RuntimeWorkspaceCapacityV1, ManagerError> {
        let capacity = managers
            .first()
            .map(|manager| manager.manager_capacity)
            .ok_or_else(|| {
                ManagerError::io(
                    "resolve manager workspace authority",
                    std::io::Error::other("manager group is empty"),
                )
            })?;
        if managers.len() > capacity.get()
            || managers
                .iter()
                .any(|manager| manager.manager_capacity != capacity)
        {
            return Err(ManagerError::io(
                "resolve manager workspace authority",
                std::io::Error::other("manager group differs from checked workspace authority"),
            ));
        }
        Ok(capacity)
    }

    pub(crate) fn retire_control_plane(self) -> std::io::Result<()> {
        let Self {
            client_listen,
            listener_receiver,
            upstream_state,
            upstream_receiver,
            ..
        } = self;
        let listener_result = listener_receiver.retire_control_plane();
        let upstream_result = upstream_receiver.retire_control_plane();
        client_listen.terminal_release();
        upstream_state.terminal_release();
        listener_result.and(upstream_result)
    }
}

#[must_use]
pub(crate) struct ClientFlowWorkspaceV1 {
    /// Exact manager dimension approved by `RuntimeWorkspacePlanV1`.  Vec
    /// allocator over-reservation is not additional serving capacity.
    manager_capacity: usize,
    /// Indices into the uniquely borrowed control-plane manager slice.
    pub(super) ordered: Vec<usize>,
    pub(super) versions: Vec<super::StateVersion>,
    pub(super) listener_states: Vec<ClientListenState>,
    pub(super) upstream_states: Vec<UpstreamState>,
    pub(super) upstream_sockets: Vec<ManagedSocket>,
    pub(super) changed: Vec<bool>,
    pub(super) listener_associations: Vec<AssociationState>,
    pub(super) published_listener_metadata: Vec<ListenerMetadata>,
    pub(super) capacities: Vec<Option<VersionCapacityGuard>>,
    pub(super) transition_statuses: Vec<ClientFlowSocketTransitionPhase>,
    pub(super) journal: Vec<TransactionJournalEntry>,
    pub(super) topology: Vec<Option<TopologyReservationV1>>,
    pub(super) applied_topology: Vec<Option<AppliedTopologyReservationV1>>,
    pub(super) published: Vec<PublishedUpdate>,
    pub(super) recovery_listener_states: Vec<ClientListenState>,
    pub(super) recovery_replacements: Vec<bool>,
    pub(super) recovery_retired_states: Vec<ClientListenState>,
    pub(super) recovery_receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
}

pub(super) const fn runtime_workspace_bytes_v1(worker_pairs: usize) -> usize {
    let one_client_flow_workspace = std::mem::size_of::<usize>()
        .saturating_add(std::mem::size_of::<super::StateVersion>())
        .saturating_add(std::mem::size_of::<ClientListenState>())
        .saturating_add(std::mem::size_of::<UpstreamState>())
        .saturating_add(std::mem::size_of::<ManagedSocket>())
        .saturating_add(std::mem::size_of::<bool>())
        .saturating_add(std::mem::size_of::<AssociationState>())
        .saturating_add(std::mem::size_of::<ListenerMetadata>())
        .saturating_add(std::mem::size_of::<Option<VersionCapacityGuard>>())
        .saturating_add(std::mem::size_of::<ClientFlowSocketTransitionPhase>())
        .saturating_add(std::mem::size_of::<TransactionJournalEntry>())
        .saturating_add(std::mem::size_of::<Option<TopologyReservationV1>>())
        .saturating_add(std::mem::size_of::<Option<AppliedTopologyReservationV1>>())
        .saturating_add(std::mem::size_of::<PublishedUpdate>())
        .saturating_add(std::mem::size_of::<ClientListenState>())
        .saturating_add(std::mem::size_of::<bool>())
        .saturating_add(std::mem::size_of::<ClientListenState>())
        .saturating_add(std::mem::size_of::<ReceiverPublicationRetirementV1>());
    worker_pairs
        .saturating_mul(std::mem::size_of::<SocketManager>())
        .saturating_add(worker_pairs.saturating_mul(one_client_flow_workspace))
        .saturating_add(std::mem::size_of::<ClientFlowWorkspaceV1>())
}

// This helper is private to the consuming scratch constructor. The dimension
// cannot be converted into the reusable capacity accepted by other domains.
fn reserved_workspace_vec<T>(
    dimension: &ClientFlowWorkspaceDimensionV1,
    operation: &'static str,
) -> Result<Vec<T>, ManagerError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(dimension.manager_slots())
        .map_err(|source| ManagerError::io(operation, io::Error::other(source)))?;
    Ok(values)
}

impl ClientFlowWorkspaceV1 {
    pub(crate) fn from_workspace(
        dimension: ClientFlowWorkspaceDimensionV1,
    ) -> Result<Self, super::ManagerError> {
        Self::new_inner(dimension)
    }

    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> Result<Self, super::ManagerError> {
        Self::new_inner(ClientFlowWorkspaceDimensionV1::for_test(capacity))
    }

    fn new_inner(capacity: ClientFlowWorkspaceDimensionV1) -> Result<Self, super::ManagerError> {
        Ok(Self {
            manager_capacity: capacity.manager_slots(),
            ordered: reserved_workspace_vec(&capacity, "allocate client-flow manager workspace")?,
            versions: reserved_workspace_vec(&capacity, "allocate client-flow version workspace")?,
            listener_states: reserved_workspace_vec(
                &capacity,
                "allocate client-flow listener workspace",
            )?,
            upstream_states: reserved_workspace_vec(
                &capacity,
                "allocate client-flow upstream workspace",
            )?,
            upstream_sockets: reserved_workspace_vec(
                &capacity,
                "allocate client-flow upstream-socket workspace",
            )?,
            changed: reserved_workspace_vec(&capacity, "allocate client-flow change workspace")?,
            listener_associations: reserved_workspace_vec(
                &capacity,
                "allocate client-flow association workspace",
            )?,
            published_listener_metadata: reserved_workspace_vec(
                &capacity,
                "allocate client-flow metadata workspace",
            )?,
            capacities: reserved_workspace_vec(
                &capacity,
                "allocate client-flow capacity workspace",
            )?,
            transition_statuses: reserved_workspace_vec(
                &capacity,
                "allocate client-flow status workspace",
            )?,
            journal: reserved_workspace_vec(&capacity, "allocate client-flow journal workspace")?,
            topology: reserved_workspace_vec(&capacity, "allocate client-flow topology workspace")?,
            applied_topology: reserved_workspace_vec(
                &capacity,
                "allocate applied client-flow topology workspace",
            )?,
            published: reserved_workspace_vec(
                &capacity,
                "allocate client-flow publication workspace",
            )?,
            recovery_listener_states: reserved_workspace_vec(
                &capacity,
                "allocate client-flow recovery-state workspace",
            )?,
            recovery_replacements: reserved_workspace_vec(
                &capacity,
                "allocate client-flow recovery-replacement workspace",
            )?,
            recovery_retired_states: reserved_workspace_vec(
                &capacity,
                "allocate client-flow retired-state workspace",
            )?,
            recovery_receiver_retirements: reserved_workspace_vec(
                &capacity,
                "allocate client-flow receiver-retirement workspace",
            )?,
        })
    }

    /// One preflight predicate for every vector populated while preparing or
    /// publishing a client-flow transaction.  This deliberately checks the
    /// plan dimension as well as physical Vec capacities: allocator rounding
    /// must never turn into undeclared runtime workspace headroom.
    pub(super) fn can_prepare_client_flow_group(&self, count: usize) -> bool {
        count != 0
            && count <= self.manager_capacity
            && self.ordered.capacity() >= count
            && self.versions.capacity() >= count
            && self.listener_states.capacity() >= count
            && self.upstream_states.capacity() >= count
            && self.upstream_sockets.capacity() >= count
            && self.changed.capacity() >= count
            && self.listener_associations.capacity() >= count
            && self.published_listener_metadata.capacity() >= count
            && self.capacities.capacity() >= count
            && self.applied_topology.capacity() >= count
            && self.transition_statuses.capacity() >= count
            && self.journal.capacity() >= count
            && self.topology.capacity() >= count
            && self.published.capacity() >= count
            && self.recovery_listener_states.capacity() >= count
            && self.recovery_replacements.capacity() >= count
            && self.recovery_retired_states.capacity() >= count
            && self.recovery_receiver_retirements.capacity() >= count
    }

    #[cfg(test)]
    pub(super) const fn manager_capacity_for_test(&self) -> usize {
        self.manager_capacity
    }

    #[cfg(test)]
    pub(super) fn reserved_capacities_for_test(&self) -> [usize; 18] {
        [
            self.ordered.capacity(),
            self.versions.capacity(),
            self.listener_states.capacity(),
            self.upstream_states.capacity(),
            self.upstream_sockets.capacity(),
            self.changed.capacity(),
            self.listener_associations.capacity(),
            self.published_listener_metadata.capacity(),
            self.capacities.capacity(),
            self.transition_statuses.capacity(),
            self.journal.capacity(),
            self.topology.capacity(),
            self.applied_topology.capacity(),
            self.published.capacity(),
            self.recovery_listener_states.capacity(),
            self.recovery_replacements.capacity(),
            self.recovery_retired_states.capacity(),
            self.recovery_receiver_retirements.capacity(),
        ]
    }

    pub(super) fn clear_values(&mut self) {
        self.ordered.clear();
        self.versions.clear();
        for state in self.listener_states.drain(..) {
            state.terminal_release();
        }
        for state in self.upstream_states.drain(..) {
            state.terminal_release();
        }
        for socket in self.upstream_sockets.drain(..) {
            socket.terminal_release();
        }
        self.changed.clear();
        self.listener_associations.clear();
        self.published_listener_metadata.clear();
        self.capacities.clear();
        self.transition_statuses.clear();
        self.journal.clear();
        for reservation in self.applied_topology.drain(..).rev().flatten() {
            if reservation.terminate_after_group_failure().is_err() {
                publish_process_fatal_static(
                    "client-flow workspace could not terminalize applied socket topology",
                );
            }
        }
        for reservation in self.topology.drain(..).rev().flatten() {
            if reservation.rollback().is_err() {
                publish_process_fatal_static(
                    "client-flow workspace could not terminalize reserved socket topology",
                );
            }
        }
        for publication in self.published.drain(..) {
            publication.retire_control_plane();
        }
        for state in self.recovery_listener_states.drain(..) {
            state.terminal_release();
        }
        self.recovery_replacements.clear();
        for state in self.recovery_retired_states.drain(..) {
            state.terminal_release();
        }
        for retirement in self.recovery_receiver_retirements.drain(..) {
            if retirement.retire_control_plane().is_err() {
                publish_process_fatal_static(
                    "client-flow workspace could not retire recovered receiver ownership",
                );
            }
        }
    }

    pub(crate) fn retire_control_plane(mut self) {
        self.clear_values();
    }

    pub(crate) fn published_is_empty(&self) -> bool {
        self.published.is_empty()
    }

    pub(crate) fn restore_published_capacity(
        &mut self,
        publications: Vec<PublishedUpdate>,
    ) -> Result<(), super::ManagerError> {
        if !self.published.is_empty() || !publications.is_empty() {
            return Err(Poisoned {
                authority: "client-flow publication workspace capacity return",
            });
        }
        self.published = publications;
        Ok(())
    }
}

pub(crate) struct PreparedClientFlowGroup<'workspace, 'manager> {
    pub(super) workspace: &'workspace mut ClientFlowWorkspaceV1,
    pub(super) managers: &'manager mut [SocketManager],
    pub(super) update: ClientFlowUpdate,
}

#[must_use = "published client-flow group ownership must reach manager finality"]
pub(crate) struct PublishedClientFlowGroupV1<'workspace, 'manager> {
    prepared: Option<PreparedClientFlowGroup<'workspace, 'manager>>,
}

#[must_use = "published peer-ID ownership must reach manager finality"]
pub(crate) struct PublishedUpstreamPeerIdsV1<'workspace> {
    workspace: Option<&'workspace mut ClientFlowWorkspaceV1>,
}

impl<'workspace> PublishedUpstreamPeerIdsV1<'workspace> {
    pub(super) const fn new(workspace: &'workspace mut ClientFlowWorkspaceV1) -> Self {
        Self {
            workspace: Some(workspace),
        }
    }

    /// Consumes the complete manager publication as one control-plane bundle.
    /// No per-worker caller may select one update and silently discard the
    /// other participants.
    pub(crate) fn into_all_publications(
        mut self,
    ) -> Result<Vec<PublishedUpdate>, super::ManagerError> {
        let workspace = self.workspace.take().ok_or(Poisoned {
            authority: "published upstream peer IDs",
        })?;
        let publications = std::mem::take(&mut workspace.published);
        workspace.clear_values();
        Ok(publications)
    }
}

impl Drop for PublishedUpstreamPeerIdsV1<'_> {
    #[doc = "pkthere-allocation-owner|published-upstream-peer-ids-v1|drop"]
    fn drop(&mut self) {
        if self.workspace.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_claim_emergency_failure_code(8));
        }
    }
}

impl<'workspace, 'manager> PublishedClientFlowGroupV1<'workspace, 'manager> {
    pub(super) fn new(prepared: PreparedClientFlowGroup<'workspace, 'manager>) -> Self {
        Self {
            prepared: Some(prepared),
        }
    }

    pub(crate) fn into_all_publications(
        mut self,
    ) -> Result<Vec<PublishedUpdate>, super::ManagerError> {
        let prepared = self.prepared.take().ok_or(Poisoned {
            authority: "published client-flow group",
        })?;
        let publications = std::mem::take(&mut prepared.workspace.published);
        prepared.workspace.clear_values();
        Ok(publications)
    }
}

impl Drop for PublishedClientFlowGroupV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|published-client-flow-group-v1|drop"]
    fn drop(&mut self) {
        if self.prepared.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_claim_emergency_failure_code(5));
        }
    }
}

impl<'workspace, 'manager> PreparedClientFlowGroup<'workspace, 'manager> {
    pub(super) fn begin(
        workspace: &'workspace mut ClientFlowWorkspaceV1,
        managers: &'manager mut [SocketManager],
        update: ClientFlowUpdate,
    ) -> Self {
        workspace.clear_values();
        Self {
            workspace,
            managers,
            update,
        }
    }
}

impl<'manager> Deref for PreparedClientFlowGroup<'_, 'manager> {
    type Target = ClientFlowWorkspaceV1;

    fn deref(&self) -> &Self::Target {
        self.workspace
    }
}

impl DerefMut for PreparedClientFlowGroup<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.workspace
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClientFlowSocketTransitionPhase {
    Reserved,
    Attempted,
    Completed,
}

#[must_use]
pub(crate) struct SequencePairResetPublicationV1<'a> {
    client: SequenceResetDirectionV1<'a>,
    initial: Option<IcmpPayloadMeta>,
    upstream: SequenceResetDirectionV1<'a>,
}

/// One reset publication bound to the exact drained flow transaction that it
/// is permitted to mutate.  Execution accepts no caller-selected authority.
#[must_use = "a bound sequence reset publication must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundSequencePairResetPublicationV1<'reset, 'flow> {
    reset: SequencePairResetPublicationV1<'reset>,
    transition: &'flow ClientFlowTransactionV1<'flow>,
}

impl<'a> SequencePairResetPublicationV1<'a> {
    pub(crate) fn new(
        client: SequenceResetDirectionV1<'a>,
        initial: Option<IcmpPayloadMeta>,
        upstream: SequenceResetDirectionV1<'a>,
    ) -> Self {
        Self {
            client,
            initial,
            upstream,
        }
    }

    pub(crate) fn bind_transition<'flow>(
        self,
        transition: &'flow ClientFlowTransactionV1<'flow>,
    ) -> BoundSequencePairResetPublicationV1<'a, 'flow> {
        BoundSequencePairResetPublicationV1 {
            reset: self,
            transition,
        }
    }
}

impl BoundSequencePairResetPublicationV1<'_, '_> {
    pub(crate) fn execute(self) -> std::io::Result<()> {
        execute_sequence_pair_reset_v1(
            self.transition,
            self.reset.client,
            self.reset.initial.as_ref(),
            self.reset.upstream,
        )
    }
}
#[cfg(all(test, not(loom), not(miri)))]
mod manager_types_allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::{ClientFlowKey, SocketLegFlow};
    use crate::net::sock_mgr::manager_types::{
        PreparedClientFlowGroup, PublishedClientFlowGroupV1, PublishedUpstreamPeerIdsV1,
    };
    use crate::net::sock_mgr::tests::make_mgr_with_slot;
    use crate::net::sock_mgr::{ClientFlowUpdate, ClientFlowWorkspaceV1};
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    #[doc = "pkthere-allocation-evidence|published-upstream-peer-ids-v1|drop"]
    fn upstream_peer_publication_abandonment_retains_workspace_without_allocation() {
        let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate workspace");
        workspace.ordered.push(0);
        let publication: PublishedUpstreamPeerIdsV1<'_> =
            PublishedUpstreamPeerIdsV1::new(&mut workspace);
        let ((), allocations) = count_allocations(|| drop(publication));
        assert_eq!(allocations, 0, "upstream publication Drop allocated");
        assert_eq!(
            workspace.ordered,
            [0],
            "Drop cleared the retained workspace"
        );
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|published-client-flow-group-v1|drop"]
    fn client_flow_publication_abandonment_retains_workspace_without_allocation() {
        let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate workspace");
        let mut managers = [make_mgr_with_slot(0)];
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_211));
        let update = ClientFlowUpdate {
            flow: ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client)),
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot: managers[0].socket_slot(),
            client,
        };
        let prepared = PreparedClientFlowGroup::begin(&mut workspace, &mut managers, update);
        prepared.workspace.ordered.push(0);
        let publication: PublishedClientFlowGroupV1<'_, '_> =
            PublishedClientFlowGroupV1::new(prepared);
        let ((), allocations) = count_allocations(|| drop(publication));
        assert_eq!(allocations, 0, "client-flow publication Drop allocated");
        assert_eq!(
            workspace.ordered,
            [0],
            "Drop cleared the retained workspace"
        );
    }
}
pub(crate) mod manager_access {
    use crate::endpoint::LogicalEndpoint;
    use crate::net::icmp_support::choose_upstream_icmp_ids;
    use crate::net::managed_socket::ManagedSocket;
    use crate::net::sock_mgr::manager_types::SocketManager;
    use crate::net::sock_mgr::receiver_slot::{
        PreparedReceiverPublicationV1, PublishedReceiverV1, ReceiverClaimV1,
        ReceiverPublicationRetirementV1, ReceiverRole, StagedReceiverV1,
    };
    use crate::net::sock_mgr::{ManagerError, SocketStateSnapshot, WorkerSocketBundleV1};
    use std::io;
    use std::net::SocketAddr;

    impl SocketManager {
        pub(in crate::net::sock_mgr) fn normalized_upstream_local_after_getsockname(
            &self,
            requested_local_id: u16,
            remote: LogicalEndpoint,
            actual_local_addr: SocketAddr,
            policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
        ) -> LogicalEndpoint {
            let id = if let Some(icmp_policy) = policy.icmp {
                choose_upstream_icmp_ids(
                    requested_local_id,
                    remote.id(),
                    actual_local_addr.port(),
                    icmp_policy,
                )
                .local_id
            } else {
                actual_local_addr.port()
            };
            LogicalEndpoint::from_socket_addr_with_id(actual_local_addr, id)
        }

        pub(in crate::net::sock_mgr) fn take_worker_receiver_publications(
            &mut self,
        ) -> (
            Option<PreparedReceiverPublicationV1>,
            Option<PreparedReceiverPublicationV1>,
        ) {
            (
                self.listener_receiver.take_worker_publication(),
                self.upstream_receiver.take_worker_publication(),
            )
        }

        pub(crate) fn claim_receiver(
            &mut self,
            role: ReceiverRole,
            worker_id: usize,
        ) -> io::Result<ReceiverClaimV1> {
            match role {
                ReceiverRole::Listener => self.listener_receiver.claim(worker_id),
                ReceiverRole::Upstream => self.upstream_receiver.claim(worker_id),
            }
        }

        #[cfg(all(test, not(miri)))]
        pub(crate) fn receiver_generation(&self, role: ReceiverRole) -> u64 {
            match role {
                ReceiverRole::Listener => self.listener_receiver.generation(),
                ReceiverRole::Upstream => self.upstream_receiver.generation(),
            }
            .expect("read managed receiver generation in test")
        }

        pub(in crate::net::sock_mgr) fn publish_receiver_socket(
            &mut self,
            role: ReceiverRole,
            socket: &ManagedSocket,
        ) -> Result<ReceiverPublicationRetirementV1, ManagerError> {
            let registry = match role {
                ReceiverRole::Listener => &mut self.listener_receiver,
                ReceiverRole::Upstream => &mut self.upstream_receiver,
            };
            registry
                .publish_socket(socket)
                .map(PublishedReceiverV1::into_retirement)
                .map_err(|error| ManagerError::io("publish managed receiver", error))
        }

        pub(in crate::net::sock_mgr) fn publish_staged_receiver(
            &mut self,
            role: ReceiverRole,
            socket: &ManagedSocket,
            receiver: StagedReceiverV1,
        ) -> Result<ReceiverPublicationRetirementV1, ManagerError> {
            let registry = match role {
                ReceiverRole::Listener => &mut self.listener_receiver,
                ReceiverRole::Upstream => &mut self.upstream_receiver,
            };
            registry
                .bind_staged_publication(socket, receiver)
                .execute()
                .map(PublishedReceiverV1::into_retirement)
                .map_err(|error| ManagerError::io("publish staged managed receiver", error))
        }

        pub(in crate::net::sock_mgr) fn stage_receiver(
            &mut self,
            role: ReceiverRole,
            socket: &ManagedSocket,
        ) -> Result<StagedReceiverV1, ManagerError> {
            let registry = match role {
                ReceiverRole::Listener => &mut self.listener_receiver,
                ReceiverRole::Upstream => &mut self.upstream_receiver,
            };
            registry
                .stage_replacement(socket)
                .map_err(|error| ManagerError::io("stage managed receiver", error))
        }

        pub(in crate::net::sock_mgr) fn precheck_receiver_publication(
            &mut self,
            role: ReceiverRole,
        ) -> Result<(), ManagerError> {
            let registry = match role {
                ReceiverRole::Listener => &mut self.listener_receiver,
                ReceiverRole::Upstream => &mut self.upstream_receiver,
            };
            registry.precheck_publication().map_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    ManagerError::contention("precheck managed receiver publication")
                } else {
                    ManagerError::io("precheck managed receiver publication", error)
                }
            })
        }

        #[inline]
        pub(crate) fn try_snapshot_state(&self) -> Result<SocketStateSnapshot, ManagerError> {
            Ok(self.snapshot_state_control_plane())
        }

        fn snapshot_state_control_plane(&self) -> SocketStateSnapshot {
            let listener = &self.client_listen;
            let upstream = &self.upstream_state;
            SocketStateSnapshot {
                version: self.version.current(),
                locked_flow: listener.flow,
                listener_flow: listener.listener_flow,
                listener_connected: listener.sock.is_connected(),
                client_proto: self.listen_proto,
                listen_local_filter: listener.listen_local_filter,
                listen_evidence_key: listener.evidence_key,
                listen_sock_type: listener.sock_type,
                listen_policy: listener.policy,
                listener_worker_socket_policy: self.listen_worker_socket_policy,
                upstream_remote_filter: upstream.upstream_remote_filter,
                upstream_local_filter: upstream.upstream_local_filter,
                upstream_evidence_key: upstream.evidence_key,
                upstream_flow: upstream.upstream_flow,
                upstream_connected: upstream.sock.is_connected(),
                upstream_proto: self.upstream_plan.protocol(),
                upstream_sock_type: upstream.sock_type,
                upstream_policy: upstream.policy,
            }
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn capture_handles_without_flow_read(
            &self,
        ) -> Result<WorkerSocketBundleV1, ManagerError> {
            Ok(self.snapshot_handles_control_plane())
        }

        pub(crate) fn capture_startup_handles(&self) -> Result<WorkerSocketBundleV1, ManagerError> {
            self.capture_handles_without_flow_read()
        }

        #[cfg(all(test, not(miri)))]
        pub(crate) fn snapshot_state(&self) -> SocketStateSnapshot {
            self.try_snapshot_state().expect("manager snapshot")
        }

        #[cfg(test)]
        pub(crate) fn test_handle_snapshot(&self) -> WorkerSocketBundleV1 {
            self.capture_handles_without_flow_read()
                .expect("manager snapshot")
        }

        fn snapshot_handles_control_plane(&self) -> WorkerSocketBundleV1 {
            let listener = &self.client_listen;
            let upstream = &self.upstream_state;
            WorkerSocketBundleV1::from_parts(
                listener.metadata,
                listener.sock.clone(),
                upstream.metadata,
                upstream.sock.clone(),
                self.version.current(),
            )
        }
    }
}
