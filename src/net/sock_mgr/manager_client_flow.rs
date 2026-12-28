use super::{
    ClearedClientFlow, ManagerError, ManagerFailureCode, PublishedUpdate, RecoveryOutcome,
    SequencePairResetPublicationV1, TransactionJournalEntry, TransactionLeg, WorkerSocketBundleV1,
};
use crate::flow_key::SocketLegFlow;
use crate::flow_state::ClientFlowTopologyTransactionV1;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::DroppedReplyIdHandshakeV1;
use crate::net::managed_socket::AppliedTopologyReservationV1;
use crate::net::managed_socket::AssociationOperation;
use crate::net::managed_socket::DescriptorRetirementV1;
use crate::net::managed_socket::ReplacementBoundTopologyReservationV1;
use crate::net::managed_socket::ReplacementPublicationReservationV1;
use crate::net::managed_socket::TopologyReservationV1;
use crate::net::sock_mgr::PublishedUpstreamPeerIdsV1;
use crate::net::sock_mgr::error::ManagerFailureMessage;
use crate::net::sock_mgr::group_publication::{fail_group_publication, publish_cleared_group};
use crate::net::sock_mgr::manager::BoundPreparedListenerClearV1;
use crate::net::sock_mgr::manager::ListenerClearRetirementV1;
use crate::net::sock_mgr::manager::ListenerClearWorkspaceV1;
use crate::net::sock_mgr::manager::{
    ListenerClearTransactionV1, reserved_vec, transaction_failure,
};
use crate::net::sock_mgr::manager_listener_replacement::PreparedListenerReplacementV1;
use crate::net::sock_mgr::manager_types::{
    ClientFlowSocketTransitionPhase, ClientFlowUpdate, PreparedClientFlowGroup, SocketManager,
};
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::ReceiverRole;
use crate::net::sock_mgr::receiver_slot::StagedReceiverV1;
use crate::net::sock_mgr::state::ClientListenState;
use crate::net::sock_mgr::version::VersionCapacityGuard;
use crate::runtime_support::publish_process_fatal;
use crate::runtime_support::publish_process_fatal_static;
use std::io;

/// Allocation-only storage for a client-flow clear. It is built before the
/// flow writer closes admission and is consumed by the physical transaction.
#[must_use = "preallocated clear storage must enter the consuming transaction"]
pub(crate) struct ClientFlowClearPreflightV1 {
    ordered: Vec<usize>,
    metadata_changed: Vec<bool>,
    may_need_publication: Vec<bool>,
    capacities: Vec<Option<VersionCapacityGuard>>,
    journal: Vec<TransactionJournalEntry>,
    transitioned_states: Vec<ClientListenState>,
    was_connected: Vec<bool>,
    topology: Vec<Option<TopologyReservationV1>>,
    applied_topology: Vec<Option<AppliedTopologyReservationV1>>,
    replacement_publication: Vec<Option<ReplacementPublicationReservationV1>>,
    retired_topology: Vec<Option<DescriptorRetirementV1>>,
    bound_topology: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    prepared_replacements: Vec<Option<PreparedListenerReplacementV1>>,
    staged_receivers: Vec<Option<StagedReceiverV1>>,
    receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
    updates: Vec<PublishedUpdate>,
}

#[cfg(all(test, not(loom), not(miri)))]
mod clear_preflight_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::app_runtime::RuntimeWorkspaceCapacityV1;
    use crate::net::sock_mgr::manager_types::SocketManager;
    use crate::net::sock_mgr::tests::make_mgr_with_slot;

    #[test]
    #[doc = "pkthere-allocation-supplement|clear-preflight-owner-slots-v1"]
    fn clear_preflight_initializes_every_indexed_destination_before_gate_closure() {
        for count in [1, 3] {
            let mut managers = (0..count)
                .map(|slot| {
                    let mut manager = make_mgr_with_slot(slot);
                    manager.manager_capacity = RuntimeWorkspaceCapacityV1::for_test(count as usize);
                    manager
                })
                .collect::<Vec<_>>();
            let preflight =
                SocketManager::preflight_client_flow_clear(&mut managers, 0..count as usize)
                    .expect("prepare exact manager group");
            let expected = count as usize;
            assert_eq!(preflight.ordered.len(), expected);
            assert_eq!(preflight.applied_topology.len(), expected);
            assert_eq!(preflight.replacement_publication.len(), expected);
            assert_eq!(preflight.retired_topology.len(), expected);
            assert_eq!(preflight.bound_topology.len(), expected);
            assert_eq!(preflight.staged_receivers.len(), expected);
            assert_eq!(preflight.prepared_replacements.len(), expected);
            assert!(preflight.applied_topology.iter().all(Option::is_none));
            let (result, allocations) = count_allocations(|| preflight.retire_unpublished());
            assert!(result.is_ok());
            assert_eq!(allocations, 0);
            for manager in managers {
                manager
                    .retire_control_plane()
                    .expect("retire fixture manager");
            }
        }
    }
}

/// Exact owner of the prepared listener-replacement prefix. Both preparation
/// failure and a revalidated not-due decision consume this owner through the
/// same explicit retirement terminal.
#[must_use = "prepared listener replacements must enter clear or be retired"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundPreparedListenerReplacementRetirementV1 {
    prepared: std::mem::ManuallyDrop<Vec<Option<PreparedListenerReplacementV1>>>,
}

impl BoundPreparedListenerReplacementRetirementV1 {
    const fn bind(prepared: Vec<Option<PreparedListenerReplacementV1>>) -> Self {
        Self {
            prepared: std::mem::ManuallyDrop::new(prepared),
        }
    }

    fn prepare(
        managers: &[SocketManager],
        ordered: &[usize],
        prepared: Vec<Option<PreparedListenerReplacementV1>>,
    ) -> Result<Self, ManagerError> {
        let mut owner = Self::bind(prepared);
        for index in ordered {
            let state = &managers[*index].client_listen;
            let replace = matches!(
                state.policy.listener_lifecycle,
                Some(
                    pkthere_socket_policy::v1::ListenerLockLifecycle::StayUnconnectedReplaceOnClear
                ) | Some(
                    pkthere_socket_policy::v1::ListenerLockLifecycle::Connected {
                        clear:
                            pkthere_socket_policy::v1::ListenerClearStrategy::ReplaceOwnerSameBind,
                    }
                )
            );
            let prepared = match replace
                .then(|| managers[*index].prepare_listener_replacement_on_clear(state))
                .transpose()
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    if let Err(retirement_error) = owner.terminalize() {
                        publish_process_fatal_static("partial clear replacement retirement failed");
                        return Err(ManagerError::io(
                            "retire partial clear replacement sockets",
                            retirement_error,
                        ));
                    }
                    return Err(ManagerError::io("prepare clear replacement socket", error));
                }
            };
            owner.prepared.push(prepared);
        }
        Ok(owner)
    }

    fn into_prepared(self) -> Vec<Option<PreparedListenerReplacementV1>> {
        std::mem::ManuallyDrop::into_inner(self.prepared)
    }

    fn terminalize(self) -> io::Result<()> {
        let mut first_error = None;
        for prepared in std::mem::ManuallyDrop::into_inner(self.prepared)
            .into_iter()
            .rev()
            .flatten()
        {
            if let Err(error) = prepared.retire_unpublished()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl ClientFlowClearPreflightV1 {
    pub(crate) fn retire_unpublished(self) -> Result<(), ManagerError> {
        BoundPreparedListenerReplacementRetirementV1::bind(self.prepared_replacements)
            .terminalize()
            .map_err(|error| {
                publish_process_fatal_static("prepared client-flow clear retirement failed");
                ManagerError::io("retire prepared client-flow clear", error)
            })
    }
}

fn group_publication_failure() -> ManagerError {
    fail_group_publication()
}

fn fixed_prepare_error(kind: io::ErrorKind) -> io::Error {
    io::Error::from(kind)
}

#[must_use]
pub(super) struct SocketGroupClearV1<'borrow, 'manager, 'reservation, 'flow> {
    pub(super) managers: &'manager mut [SocketManager],
    pub(super) ordered: &'borrow [usize],
    pub(super) metadata_changed: &'borrow [bool],
    pub(super) capacities: &'borrow mut [Option<VersionCapacityGuard>],
    pub(super) listener_clear: Option<BoundPreparedListenerClearV1<'reservation, 'flow>>,
    pub(super) updates: &'borrow mut Vec<PublishedUpdate>,
    pub(super) dropped_handshake: Option<Option<DroppedReplyIdHandshakeV1>>,
    pub(super) next_changed_manager: usize,
}

/// Exact rollback owner for the still-recoverable acquisition prefix of a
/// client-flow clear. It returns every socket reservation in reverse order and
/// then restores the flow-topology owner to its enclosing transaction. Armed
/// `Drop` is never used as a rollback engine.
#[must_use = "recoverable clear acquisition must be terminalized explicitly"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundClientFlowClearAcquisitionRollbackV1<'borrow, 'reservation, 'flow> {
    visibility: ClientFlowTopologyTransactionV1<'reservation, 'flow>,
    topology: &'borrow mut Vec<Option<TopologyReservationV1>>,
    transitioned_states: &'borrow mut Vec<ClientListenState>,
    prepared_replacements: &'borrow mut Vec<Option<PreparedListenerReplacementV1>>,
}

impl BoundClientFlowClearAcquisitionRollbackV1<'_, '_, '_> {
    fn terminalize(self) -> Result<(), ManagerError> {
        let mut socket_rollback_error = None;
        while let Some(reservation) = self.topology.pop().flatten() {
            if let Err(error) = reservation.rollback()
                && socket_rollback_error.is_none()
            {
                socket_rollback_error = Some(error);
            }
        }
        let prepared_retirement = BoundPreparedListenerReplacementRetirementV1::bind(
            std::mem::take(self.prepared_replacements),
        )
        .terminalize();
        for state in self.transitioned_states.drain(..).rev() {
            state.terminal_release();
        }
        let flow_rollback = self.visibility.return_unapplied();
        if let Some(error) = socket_rollback_error {
            publish_process_fatal_static("client-flow clear socket acquisition rollback failed");
            return Err(ManagerError::io(
                "rollback shared listener clear topology",
                io::Error::other(error),
            ));
        }
        if let Err(error) = prepared_retirement {
            publish_process_fatal_static("client-flow clear prepared replacement rollback failed");
            return Err(ManagerError::io(
                "retire shared listener clear preparation",
                error,
            ));
        }
        flow_rollback.map_err(|error| {
            publish_process_fatal_static("client-flow clear topology acquisition rollback failed");
            ManagerError::io(
                "rollback shared client-flow topology",
                io::Error::other(error),
            )
        })
    }
}

#[must_use]
pub(super) struct ClearedGroupPublicationOutputV1 {
    pub(super) dropped_handshake: Option<DroppedReplyIdHandshakeV1>,
    pub(super) retirement: ListenerClearRetirementV1,
}

impl ClearedGroupPublicationOutputV1 {
    fn retire_control_plane(self) -> Result<Option<DroppedReplyIdHandshakeV1>, ManagerError> {
        match self.retirement.retire_control_plane() {
            Err(error) => Err(ManagerError::io(
                "retire cleared receiver publication",
                error,
            )),
            Ok(()) => Ok(self.dropped_handshake),
        }
    }
}

impl SocketManager {
    pub(crate) fn prepare_client_flow_group<'workspace, 'manager>(
        workspace: &'workspace mut super::ClientFlowWorkspaceV1,
        managers: &'manager mut [Self],
        manager_indices: impl ExactSizeIterator<Item = usize>,
        update: ClientFlowUpdate,
    ) -> Result<PreparedClientFlowGroup<'workspace, 'manager>, ManagerError> {
        let count = manager_indices.len();
        if !workspace.can_prepare_client_flow_group(count) || count > managers.len() {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::InvalidInput),
            ));
        }
        let mut prepared = PreparedClientFlowGroup::begin(workspace, managers, update);
        for index in manager_indices {
            if prepared.ordered.len() == count || index >= prepared.managers.len() {
                return Err(ManagerError::io(
                    "prepare shared client flow",
                    fixed_prepare_error(io::ErrorKind::InvalidInput),
                ));
            }
            prepared.ordered.push(index);
        }
        if prepared.ordered.len() != count {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::InvalidInput),
            ));
        }
        {
            let managers = &*prepared.managers;
            prepared
                .workspace
                .ordered
                .sort_unstable_by_key(|index| managers[*index].socket_slot);
        }
        if prepared.ordered.is_empty() {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::InvalidInput),
            ));
        }
        if prepared.ordered.windows(2).any(|pair| {
            prepared.managers[pair[0]].socket_slot == prepared.managers[pair[1]].socket_slot
        }) {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::InvalidInput),
            ));
        }
        if !prepared
            .ordered
            .iter()
            .any(|index| prepared.managers[*index].socket_slot == update.admitting_listener_slot)
        {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::InvalidInput),
            ));
        }

        for index in 0..prepared.ordered.len() {
            let version = prepared.managers[prepared.ordered[index]].version.current();
            prepared.versions.push(version);
        }
        if prepared
            .ordered
            .iter()
            .zip(&prepared.versions)
            .any(|(index, version)| prepared.managers[*index].version.current() != *version)
        {
            return Err(ManagerError::io(
                "prepare shared client flow",
                fixed_prepare_error(io::ErrorKind::WouldBlock),
            ));
        }

        // These are audited refcount retains, not heap allocation.  They are
        // intentionally staged only after the last fallible validation so an
        // error path never needs Drop-based resource cleanup.
        for position in 0..prepared.ordered.len() {
            let index = prepared.ordered[position];
            let listener = prepared.managers[index].client_listen.clone();
            let upstream = prepared.managers[index].upstream_state.clone();
            prepared.listener_states.push(listener);
            prepared.upstream_states.push(upstream);
        }

        for index in 0..prepared.listener_states.len() {
            let state = &prepared.listener_states[index];
            let association = state.sock.association();
            let mut metadata = state.metadata;
            prepared.listener_associations.push(association);
            metadata.flow = Some(update.flow);
            metadata.listener_flow = update.listener_flow;
            prepared.published_listener_metadata.push(metadata);
        }

        prepared.applied_topology.resize_with(count, || None);
        prepared
            .transition_statuses
            .resize(count, ClientFlowSocketTransitionPhase::Reserved);
        for index in 0..prepared.ordered.len() {
            let socket_slot = prepared.managers[prepared.ordered[index]].socket_slot;
            prepared.journal.push(TransactionJournalEntry {
                socket_slot,
                leg: TransactionLeg::Listener,
                transition_attempted: false,
                transition_completed: false,
                recovery: RecoveryOutcome::NotRequired,
                forced_replacement: false,
                recovery_version: None,
            });
        }

        Ok(prepared)
    }

    /// Control-plane form of stale-association reconciliation. The worker
    /// supplies only the immutable evidence identity it actually used; it
    /// cannot transport or clone a manager-owned socket handle.
    pub(crate) fn reconcile_stale_send_association_control_plane(
        &self,
        expected_evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
        c2u: bool,
        expected_epoch: u64,
    ) -> Result<bool, ManagerError> {
        let current = self.capture_handles_without_flow_read()?;
        let (evidence, socket) = if c2u {
            (
                current.route.upstream.evidence_key,
                &current.io.upstream_sock,
            )
        } else {
            (current.route.listener.evidence_key, &current.io.client_sock)
        };
        if evidence != expected_evidence {
            return Err(ManagerError::io(
                "reconcile stale send association",
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "socket evidence changed before association recovery",
                ),
            ));
        }
        socket
            .disconnect_expected_association(expected_epoch)
            .map_err(|error| ManagerError::io("reconcile stale send association", error))
    }

    pub(crate) fn set_upstream_peer_ids_group_at_topology<'workspace>(
        workspace: &'workspace mut super::ClientFlowWorkspaceV1,
        managers: &mut [Self],
        manager_indices: impl ExactSizeIterator<Item = usize>,
        observed_socket_slot: u32,
        observed_topology_epoch: u64,
        source_id: u16,
        reply_id: u16,
    ) -> Result<super::PublishedUpstreamPeerIdsV1<'workspace>, ManagerError> {
        let count = manager_indices.len();
        workspace.clear_values();
        if workspace.ordered.capacity() < count {
            return Err(ManagerError::io(
                "prepare shared upstream peer IDs",
                io::Error::other("upstream peer-ID workspace has insufficient manager capacity"),
            ));
        }
        workspace.ordered.extend(manager_indices);
        workspace
            .ordered
            .sort_unstable_by_key(|index| managers[*index].socket_slot);
        if workspace.ordered.is_empty() {
            return Err(ManagerError::io(
                "clear shared client flow",
                io::Error::other("shared-flow transaction requires at least one socket manager"),
            ));
        }
        if workspace
            .ordered
            .windows(2)
            .any(|pair| managers[pair[0]].socket_slot == managers[pair[1]].socket_slot)
        {
            return Err(ManagerError::io(
                "set shared upstream peer IDs",
                io::Error::other("duplicate socket slot in shared peer-ID transaction"),
            ));
        }
        if !workspace
            .ordered
            .iter()
            .any(|index| managers[*index].socket_slot == observed_socket_slot)
        {
            return Err(ManagerError::io(
                "set shared upstream peer IDs",
                io::Error::other("observed upstream socket slot is not a transaction participant"),
            ));
        }

        for index in &workspace.ordered {
            let manager = &managers[*index];
            if manager.socket_slot == observed_socket_slot
                && manager.upstream_state.sock.topology_epoch() != observed_topology_epoch
            {
                return Err(ManagerError::io(
                    "set upstream peer IDs at observed topology",
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "upstream topology changed before commit",
                    ),
                ));
            }
        }
        for index in &workspace.ordered {
            let upstream = &managers[*index].upstream_state;
            workspace.changed.push(
                upstream.upstream_remote_filter.id() != reply_id
                    || upstream
                        .upstream_flow
                        .inbound
                        .is_some_and(|inbound| inbound.src.id() != source_id)
                    || upstream
                        .upstream_flow
                        .outbound
                        .is_some_and(|outbound| outbound.dst.id() != reply_id),
            );
        }
        for (index, changed) in workspace.ordered.iter().zip(&workspace.changed) {
            workspace.capacities.push(
                changed
                    .then(|| managers[*index].precheck_version_capacity())
                    .transpose()?,
            );
        }

        for (index, changed) in workspace.ordered.iter().zip(&workspace.changed) {
            if !changed {
                continue;
            }
            let upstream = &mut managers[*index].upstream_state;
            upstream.upstream_remote_filter = upstream.upstream_remote_filter.with_id(reply_id);
            if let Some(mut inbound) = upstream.upstream_flow.inbound {
                inbound.src = inbound.src.with_id(source_id);
                upstream.upstream_flow.inbound = Some(inbound);
            }
            if let Some(mut outbound) = upstream.upstream_flow.outbound {
                outbound.dst = outbound.dst.with_id(reply_id);
                upstream.upstream_flow.outbound = Some(outbound);
            }
        }

        for index in 0..workspace.ordered.len() {
            let version = if workspace.changed[index] {
                let capacity = workspace
                    .capacities
                    .get_mut(index)
                    .and_then(Option::take)
                    .ok_or_else(|| {
                        transaction_failure(
                            "publish upstream peer IDs",
                            ManagerFailureCode::VersionCapacityMissing,
                            Vec::new(),
                        )
                    })?;
                managers[workspace.ordered[index]].publish_prechecked(capacity)?
            } else {
                managers[workspace.ordered[index]].version.current()
            };
            let manager = &mut managers[workspace.ordered[index]];
            let handles = WorkerSocketBundleV1::from_parts(
                manager.client_listen.metadata,
                manager.client_listen.sock.clone(),
                manager.upstream_state.metadata,
                manager.upstream_state.sock.clone(),
                version,
            );
            let (listener_receiver, upstream_receiver) =
                manager.take_worker_receiver_publications();
            workspace.published.push(PublishedUpdate::new(
                handles,
                listener_receiver,
                upstream_receiver,
            ));
        }
        Ok(PublishedUpstreamPeerIdsV1::new(workspace))
    }

    pub(crate) fn preflight_client_flow_clear(
        managers: &mut [Self],
        manager_indices: impl ExactSizeIterator<Item = usize>,
    ) -> Result<ClientFlowClearPreflightV1, ManagerError> {
        let mut ordered = manager_indices.collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|index| managers[*index].socket_slot);
        if ordered.is_empty() {
            return Err(ManagerError::io(
                "clear shared client flow",
                io::Error::other("shared-flow clear requires at least one socket manager"),
            ));
        }
        if ordered
            .windows(2)
            .any(|pair| managers[pair[0]].socket_slot == managers[pair[1]].socket_slot)
        {
            return Err(ManagerError::io(
                "clear shared client flow",
                io::Error::other("duplicate socket slot in shared-flow transaction"),
            ));
        }
        for index in &ordered {
            managers[*index].precheck_receiver_publication(ReceiverRole::Listener)?;
        }
        let workspace_capacity = Self::workspace_capacity_for_group(managers)?;
        // Complete every fallible workspace reservation before creating a
        // descriptor-bearing replacement. After this point, partial socket
        // preparation has one explicit consuming retirement terminal.
        let metadata_changed = reserved_vec(workspace_capacity, "prepare clear metadata flags")?;
        let may_need_publication =
            reserved_vec(workspace_capacity, "prepare clear publication flags")?;
        let capacities = reserved_vec(workspace_capacity, "prepare clear versions")?;
        let journal = reserved_vec(workspace_capacity, "prepare clear recovery journal")?;
        let transitioned_states =
            reserved_vec(workspace_capacity, "prepare clear listener states")?;
        let was_connected = reserved_vec(workspace_capacity, "prepare clear associations")?;
        let topology = reserved_vec(workspace_capacity, "prepare clear topology")?;
        let mut applied_topology =
            reserved_vec(workspace_capacity, "prepare applied clear topology")?;
        let mut replacement_publication =
            reserved_vec(workspace_capacity, "prepare clear replacement publication")?;
        let mut retired_topology =
            reserved_vec(workspace_capacity, "prepare clear retired topology")?;
        let mut bound_topology = reserved_vec(workspace_capacity, "prepare bound clear topology")?;
        let mut staged_receivers =
            reserved_vec(workspace_capacity, "prepare clear receiver publication")?;
        let receiver_retirements =
            reserved_vec(workspace_capacity, "prepare clear receiver retirements")?;
        let updates = reserved_vec(workspace_capacity, "prepare clear manager updates")?;
        let prepared_replacements =
            reserved_vec(workspace_capacity, "prepare clear replacement sockets")?;
        // Capacity is not an initialized owner slot. Establish every indexed
        // destination before the flow/socket gates close, including the applied
        // lane needed by both successful disconnect and partial-failure finality.
        applied_topology.resize_with(ordered.len(), || None);
        replacement_publication.resize_with(ordered.len(), || None);
        retired_topology.resize_with(ordered.len(), || None);
        bound_topology.resize_with(ordered.len(), || None);
        staged_receivers.resize_with(ordered.len(), || None);
        let prepared_replacements = BoundPreparedListenerReplacementRetirementV1::prepare(
            managers,
            &ordered,
            prepared_replacements,
        )?;
        Ok(ClientFlowClearPreflightV1 {
            ordered,
            metadata_changed,
            may_need_publication,
            capacities,
            journal,
            transitioned_states,
            was_connected,
            topology,
            applied_topology,
            replacement_publication,
            retired_topology,
            bound_topology,
            prepared_replacements: prepared_replacements.into_prepared(),
            staged_receivers,
            receiver_retirements,
            updates,
        })
    }

    pub(crate) fn clear_client_flow_group_with_preflight(
        managers: &mut [Self],
        preflight: ClientFlowClearPreflightV1,
        flow_transaction: &mut ClientFlowTransactionV1<'_>,
        protocol_reset: SequencePairResetPublicationV1<'_>,
    ) -> Result<ClearedClientFlow, ManagerError> {
        let visibility = match flow_transaction.reserve_topology() {
            Ok(visibility) => visibility,
            Err(_) => {
                preflight.retire_unpublished()?;
                return Err(ManagerError::TransactionFailed {
                    operation: "clear shared client flow",
                    cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyReservation),
                    journal: Vec::new(),
                });
            }
        };
        let ClientFlowClearPreflightV1 {
            ordered,
            mut metadata_changed,
            mut may_need_publication,
            mut capacities,
            mut journal,
            mut transitioned_states,
            mut was_connected,
            mut topology,
            applied_topology,
            replacement_publication,
            retired_topology,
            bound_topology,
            mut prepared_replacements,
            staged_receivers,
            receiver_retirements,
            updates,
        } = preflight;
        for index in &ordered {
            let state = &managers[*index].client_listen;
            let changed = state.flow.is_some() || state.listener_flow != SocketLegFlow::empty();
            metadata_changed.push(changed);
            may_need_publication.push(changed || state.sock.is_connected());
        }
        for (index, changed) in ordered.iter().zip(&may_need_publication) {
            let capacity = match changed
                .then(|| managers[*index].precheck_version_capacity())
                .transpose()
            {
                Ok(capacity) => capacity,
                Err(error) => {
                    BoundClientFlowClearAcquisitionRollbackV1 {
                        visibility,
                        topology: &mut topology,
                        transitioned_states: &mut transitioned_states,
                        prepared_replacements: &mut prepared_replacements,
                    }
                    .terminalize()?;
                    return Err(error);
                }
            };
            capacities.push(capacity);
        }
        journal.extend(ordered.iter().map(|index| TransactionJournalEntry {
            socket_slot: managers[*index].socket_slot,
            leg: TransactionLeg::Listener,
            transition_attempted: false,
            transition_completed: false,
            recovery: RecoveryOutcome::NotRequired,
            forced_replacement: false,
            recovery_version: None,
        }));
        transitioned_states.extend(
            ordered
                .iter()
                .map(|index| managers[*index].client_listen.clone()),
        );
        was_connected.extend(
            transitioned_states
                .iter()
                .map(|state| state.sock.is_connected()),
        );
        for (state, connected) in transitioned_states.iter().zip(&was_connected) {
            let operation = if *connected {
                AssociationOperation::Disconnect
            } else {
                AssociationOperation::PublishMetadata
            };
            match state.sock.reserve_topology(operation) {
                Ok(reservation) => topology.push(Some(reservation)),
                Err(error) => {
                    BoundClientFlowClearAcquisitionRollbackV1 {
                        visibility,
                        topology: &mut topology,
                        transitioned_states: &mut transitioned_states,
                        prepared_replacements: &mut prepared_replacements,
                    }
                    .terminalize()?;
                    return Err(ManagerError::io(
                        "reserve shared listener clear topology",
                        io::Error::other(error),
                    ));
                }
            }
        }

        let listener_clear = ListenerClearTransactionV1::new(ListenerClearWorkspaceV1 {
            states: transitioned_states,
            was_connected,
            topology,
            applied_topology,
            retired_topology,
            bound_topology,
            journal,
            replacements: replacement_publication,
            prepared_replacements,
            receiver_retirements,
        })
        .execute(managers, &ordered, staged_receivers);
        let listener_clear = match listener_clear {
            Ok(listener_clear) => listener_clear,
            Err(error) => {
                visibility.return_unapplied().map_err(|rollback| {
                    publish_process_fatal_static(
                        "client-flow clear flow acquisition rollback failed",
                    );
                    ManagerError::io(
                        "rollback shared client-flow topology",
                        io::Error::other(rollback),
                    )
                })?;
                return Err(error);
            }
        };
        let changed_manager_count = may_need_publication
            .iter()
            .filter(|changed| **changed)
            .count();
        let mut updates = updates;
        if updates.capacity() < changed_manager_count {
            return Err(ManagerError::transaction_failed(
                "prepare shared client-flow clear publication",
                ManagerFailureCode::VersionCapacityMissing,
                Vec::new(),
            ));
        }

        let listener_clear = listener_clear.bind_flow_visibility(visibility)?;
        protocol_reset
            .bind_transition(listener_clear.drained_flow_transaction())
            .execute()
            .map_err(|error| {
                publish_process_fatal(format_args!(
                    "clear protocol reset failed after socket transition: {error}"
                ));
                ManagerError::io("reset clear protocol resources", error)
            })?;
        let publication_output = publish_cleared_group(SocketGroupClearV1 {
            managers,
            ordered: &ordered,
            metadata_changed: &metadata_changed,
            capacities: &mut capacities,
            listener_clear: Some(listener_clear),
            updates: &mut updates,
            dropped_handshake: None,
            next_changed_manager: 0,
        })
        .map_err(|_| group_publication_failure())?;
        let dropped_handshake = publication_output.retire_control_plane()?;
        Ok(ClearedClientFlow {
            updates,
            dropped_handshake,
        })
    }
}
