use crate::app_runtime::RuntimeWorkspaceCapacityV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::reresolve_emergency_failure_code;
use crate::deferred_observability::DiagnosticLevelV1::Info;
use crate::deferred_observability::DiagnosticReasonV1::Resolver;
use crate::deferred_observability::publish_worker_reason;
use crate::endpoint::LogicalEndpoint;
use crate::net::managed_socket::park_replacement_publication_pairs;
use crate::net::managed_socket::{
    AcquiredTopologyReservationBatchV1, AppliedTopologyReservationV1, AssociationOperation,
    DescriptorRetirementV1, ManagedSocket, ManagedSocketError,
    ReplacementBoundTopologyReservationV1, ReplacementPublicationReservationV1,
    TopologyReservationV1,
};
use crate::net::sock_mgr::ManagerFailureCode::ListenerTransition;
use crate::net::sock_mgr::ManagerFailureCode::ReresolutionPlanChanged;
use crate::net::sock_mgr::error::ManagerFailureMessage;
use crate::net::sock_mgr::manager::publish_socket_evidence;
use crate::net::sock_mgr::manager::reserved_vec;
use crate::net::sock_mgr::manager_types::{ReresolveSummary, SocketManager};
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::StagedReceiverV1;
use crate::net::sock_mgr::state::{
    ClientListenState, ListenerMetadata, ReresolveAction, SocketUpdateKind, UpstreamMetadata,
    UpstreamState, decide_listener_endpoint_update, decide_upstream_endpoint_update,
};
use crate::net::sock_mgr::version::VersionCapacityGuard;
use crate::net::sock_mgr::{ManagerError, ReceiverRole, TransactionJournalEntry};
use crate::net::socket::PreparedUpstreamSocketV1;
use crate::net::socket::PreparedWorkerListenerSocketV1;
use crate::net::socket::resolve_first;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::io;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;

pub(super) struct PreparedListenerReplacement {
    pub(super) socket: ManagedSocket,
    pub(super) receiver: StagedReceiverV1,
    pub(super) metadata: ListenerMetadata,
    pub(super) update: SocketUpdateKind,
    pub(super) publication_gate: ReplacementPublicationReservationV1,
}

#[must_use = "prepared listener storage must enter grouped topology publication"]
pub(super) struct PreparedListenerReplacementSocketV1 {
    pub(super) socket: PreparedWorkerListenerSocketV1,
    pub(super) evidence: super::SocketEvidenceKey,
    pub(super) update: SocketUpdateKind,
}

impl PreparedListenerReplacementSocketV1 {
    pub(super) fn retire_unpublished(self) -> io::Result<()> {
        self.socket.retire_unpublished()
    }
}

pub(super) struct AppliedListenerPlan {
    pub(super) replacement: Option<PreparedListenerReplacement>,
}

impl AppliedListenerPlan {
    pub(super) const fn unchanged() -> Self {
        Self { replacement: None }
    }

    pub(super) fn replacement(replacement: PreparedListenerReplacement) -> Self {
        Self {
            replacement: Some(replacement),
        }
    }
}

pub(super) enum ListenerReresolvePlan {
    Unchanged,
    Replace {
        destination: LogicalEndpoint,
        update: SocketUpdateKind,
    },
}

impl ListenerReresolvePlan {
    pub(super) const fn replacement(&self) -> Option<(LogicalEndpoint, SocketUpdateKind)> {
        match self {
            Self::Unchanged => None,
            Self::Replace {
                destination,
                update,
            } => Some((*destination, *update)),
        }
    }
}

pub(super) struct PreparedUpstreamReplacement {
    pub(super) socket: ManagedSocket,
    pub(super) receiver: StagedReceiverV1,
    pub(super) metadata: UpstreamMetadata,
    pub(super) update: SocketUpdateKind,
}

#[must_use = "prepared upstream replacement must be realized after old-resource retirement"]
pub(super) struct PreparedUpstreamReplacementSocketV1 {
    pub(super) socket: PreparedUpstreamSocketV1,
    pub(super) evidence: super::SocketEvidenceKey,
    pub(super) update: SocketUpdateKind,
}

impl PreparedUpstreamReplacementSocketV1 {
    pub(super) fn retire_unpublished(self) -> io::Result<()> {
        self.socket.retire_unpublished()
    }
}

#[must_use = "armed upstream replacement must enter grouped publication"]
pub(super) struct ArmedUpstreamReplacementV1 {
    pub(super) socket: ManagedSocket,
    pub(super) receiver: StagedReceiverV1,
    pub(super) metadata: UpstreamMetadata,
    pub(super) update: SocketUpdateKind,
    pub(super) publication_gate: ReplacementPublicationReservationV1,
}

impl PreparedUpstreamReplacement {
    pub(super) fn arm_publication(self) -> io::Result<ArmedUpstreamReplacementV1> {
        let publication_gate = self
            .socket
            .reserve_replacement_publication()
            .map_err(io::Error::other)?;
        Ok(ArmedUpstreamReplacementV1 {
            socket: self.socket,
            receiver: self.receiver,
            metadata: self.metadata,
            update: self.update,
            publication_gate,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[must_use]
pub(super) enum UpstreamReresolvePlanKindV1 {
    Unchanged,
    Metadata,
    Reconnect,
    Replace,
}

pub(super) struct UpstreamReresolvePlan {
    kind: UpstreamReresolvePlanKindV1,
    metadata: Option<UpstreamMetadata>,
    destination: Option<LogicalEndpoint>,
    prepared_replacement: Option<PreparedUpstreamReplacementSocketV1>,
}

impl UpstreamReresolvePlan {
    pub(super) const fn unchanged() -> Self {
        Self {
            kind: UpstreamReresolvePlanKindV1::Unchanged,
            metadata: None,
            destination: None,
            prepared_replacement: None,
        }
    }

    pub(super) const fn metadata(metadata: UpstreamMetadata) -> Self {
        Self {
            kind: UpstreamReresolvePlanKindV1::Metadata,
            metadata: Some(metadata),
            destination: None,
            prepared_replacement: None,
        }
    }

    pub(super) const fn reconnect(destination: LogicalEndpoint) -> Self {
        Self {
            kind: UpstreamReresolvePlanKindV1::Reconnect,
            metadata: None,
            destination: Some(destination),
            prepared_replacement: None,
        }
    }

    pub(super) const fn replace(destination: LogicalEndpoint) -> Self {
        Self {
            kind: UpstreamReresolvePlanKindV1::Replace,
            metadata: None,
            destination: Some(destination),
            prepared_replacement: None,
        }
    }

    pub(super) const fn is_unchanged(&self) -> bool {
        matches!(self.kind, UpstreamReresolvePlanKindV1::Unchanged)
    }

    pub(super) const fn replaces_socket(&self) -> bool {
        matches!(self.kind, UpstreamReresolvePlanKindV1::Replace)
    }

    pub(super) const fn reconnects_in_place(&self) -> bool {
        matches!(self.kind, UpstreamReresolvePlanKindV1::Reconnect)
    }

    pub(super) const fn replacement_destination(&self) -> Option<LogicalEndpoint> {
        if self.replaces_socket() {
            self.destination
        } else {
            None
        }
    }

    pub(super) fn install_prepared_replacement(
        &mut self,
        replacement: PreparedUpstreamReplacementSocketV1,
    ) {
        self.prepared_replacement = Some(replacement);
    }

    pub(super) fn retire_unpublished(self) -> io::Result<()> {
        match self.prepared_replacement {
            Some(replacement) => replacement.retire_unpublished(),
            None => Ok(()),
        }
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        UpstreamReresolvePlanKindV1,
        Option<UpstreamMetadata>,
        Option<LogicalEndpoint>,
        Option<PreparedUpstreamReplacementSocketV1>,
    ) {
        (
            self.kind,
            self.metadata,
            self.destination,
            self.prepared_replacement,
        )
    }
}

pub(super) struct AppliedUpstreamPlan {
    pub(super) socket: Option<ManagedSocket>,
    pub(super) receiver: Option<StagedReceiverV1>,
    pub(super) metadata: Option<UpstreamMetadata>,
    pub(super) update: SocketUpdateKind,
    /// Executable transition state. Journal fields are diagnostics only.
    pub(super) journal: TransactionJournalEntry,
    pub(super) publication_gate: Option<ReplacementPublicationReservationV1>,
}

#[must_use]
pub(super) struct GroupTopologyReservationsV1 {
    pub(super) listener: Vec<Option<TopologyReservationV1>>,
    pub(super) upstream: Vec<Option<TopologyReservationV1>>,
    pub(super) retired_listener: Vec<Option<DescriptorRetirementV1>>,
    pub(super) retired_upstream: Vec<Option<DescriptorRetirementV1>>,
}

pub(super) struct PreparedGroupTopologyStorage {
    reservations: GroupTopologyReservationsV1,
    acquired: AcquiredTopologyReservationBatchV1,
}

pub(super) struct GroupPlanApplication<'a> {
    pub(super) managers: &'a mut [SocketManager],
    pub(super) ordered: &'a [usize],
    pub(super) upstream_snapshots: &'a [UpstreamState],
    pub(super) listener_plans: Vec<ListenerReresolvePlan>,
    pub(super) upstream_plans: Vec<UpstreamReresolvePlan>,
    pub(super) prepared_listener_sockets: Vec<Option<PreparedListenerReplacementSocketV1>>,
}

#[must_use]
pub(super) struct PreparingGroupTopology {
    resources: ManuallyDrop<Option<ReresolveTopologyResources>>,
}

#[must_use = "applied topology and both directional plan journals must remain together"]
pub(super) struct AppliedGroupPlansV1 {
    pub(super) topology: AppliedGroupTopology,
    pub(super) listeners: Vec<AppliedListenerPlan>,
    pub(super) upstreams: Vec<AppliedUpstreamPlan>,
}

#[must_use]
pub(super) struct AppliedGroupTopology {
    resources: ManuallyDrop<Option<ReresolveTopologyResources>>,
}

struct ReresolveTopologyResources {
    listener: Vec<Option<TopologyReservationV1>>,
    upstream: Vec<Option<TopologyReservationV1>>,
    applied_upstream: Vec<Option<AppliedTopologyReservationV1>>,
    retired_listener: Vec<Option<DescriptorRetirementV1>>,
    retired_upstream: Vec<Option<DescriptorRetirementV1>>,
    bound_listener: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    bound_upstream: Vec<Option<ReplacementBoundTopologyReservationV1>>,
}

#[must_use]
pub(crate) struct PreparedReresolveGroupV1<'manager> {
    pub(super) managers: &'manager mut [SocketManager],
    pub(super) ordered: Vec<usize>,
    pub(super) summaries: Vec<ReresolveSummary>,
    pub(super) listener_states: Vec<ClientListenState>,
    pub(super) upstream_states: Vec<UpstreamState>,
    pub(super) capacities: Vec<Option<VersionCapacityGuard>>,
    pub(super) listener_receivers: Vec<Option<(ManagedSocket, StagedReceiverV1)>>,
    pub(super) upstream_receivers: Vec<Option<(ManagedSocket, StagedReceiverV1)>>,
    pub(super) receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
    pub(super) topology_commit: Option<GroupTopologyCommit>,
}

#[must_use]
pub(super) struct GroupTopologyCommit {
    resources: ManuallyDrop<Option<ReresolveTopologyResources>>,
    listener_publication: ManuallyDrop<Vec<Option<ReplacementPublicationReservationV1>>>,
    upstream_publication: ManuallyDrop<Vec<Option<ReplacementPublicationReservationV1>>>,
    terminal: bool,
}

fn rollback_group_topology_reservations(
    acquired: AcquiredTopologyReservationBatchV1,
) -> Option<ManagedSocketError> {
    acquired.rollback_reverse()
}

pub(super) fn grouped_topology_reservation_error(
    operation: &'static str,
    source: ManagedSocketError,
    rollback_error: Option<ManagedSocketError>,
) -> ManagerError {
    if source.is_retryable_topology_contention() && rollback_error.is_none() {
        return ManagerError::contention(operation);
    }
    ManagerError::transaction_failed(operation, ListenerTransition, Vec::new())
}

pub(super) fn validate_group_plan_consistency(
    listener_updates: &[SocketUpdateKind],
    applied_upstreams: Vec<AppliedUpstreamPlan>,
    changed: &[bool],
    mut journal: Vec<super::TransactionJournalEntry>,
) -> Result<Vec<AppliedUpstreamPlan>, ManagerError> {
    let is_consistent = listener_updates
        .iter()
        .zip(&applied_upstreams)
        .zip(changed)
        .all(|((listener_update, applied), expected_changed)| {
            (listener_update.changed() || applied.update.changed()) == *expected_changed
        });
    if is_consistent {
        return Ok(applied_upstreams);
    }
    journal.extend(applied_upstreams.into_iter().map(|applied| applied.journal));
    Err(ManagerError::TransactionFailed {
        operation: "publish grouped re-resolution",
        cause: ManagerFailureMessage::new(ReresolutionPlanChanged),
        journal,
    })
}

impl PreparingGroupTopology {
    pub(super) fn new(
        reservations: GroupTopologyReservationsV1,
        bound_listener: Vec<Option<ReplacementBoundTopologyReservationV1>>,
        bound_upstream: Vec<Option<ReplacementBoundTopologyReservationV1>>,
        applied_upstream: Vec<Option<AppliedTopologyReservationV1>>,
    ) -> Self {
        if applied_upstream.len() != reservations.upstream.len() {
            fatal_invariant_or_shutdown_static(
                "preallocated applied-upstream topology storage has the wrong length",
            );
        }
        Self {
            resources: ManuallyDrop::new(Some(ReresolveTopologyResources {
                listener: reservations.listener,
                upstream: reservations.upstream,
                applied_upstream,
                retired_listener: reservations.retired_listener,
                retired_upstream: reservations.retired_upstream,
                bound_listener,
                bound_upstream,
            })),
        }
    }

    fn resources_mut(&mut self) -> &mut ReresolveTopologyResources {
        self.resources.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "preparing re-resolution lost its topology resources",
            )
        })
    }

    pub(super) fn into_applied(mut self) -> AppliedGroupTopology {
        AppliedGroupTopology {
            resources: ManuallyDrop::new(self.resources.take()),
        }
    }
}

impl AppliedGroupTopology {
    pub(super) fn into_commit(
        mut self,
        listener_publication: Vec<Option<ReplacementPublicationReservationV1>>,
        upstream_publication: Vec<Option<ReplacementPublicationReservationV1>>,
    ) -> GroupTopologyCommit {
        GroupTopologyCommit {
            resources: ManuallyDrop::new(self.resources.take()),
            listener_publication: ManuallyDrop::new(listener_publication),
            upstream_publication: ManuallyDrop::new(upstream_publication),
            terminal: false,
        }
    }
}

impl GroupTopologyCommit {
    fn prepare_publication(&mut self) -> Result<(), ManagerError> {
        park_replacement_publication_pairs(
            &mut self.listener_publication,
            &mut self.upstream_publication,
        )
        .map_err(|error| {
            ManagerError::io(
                "park replacement publication before manager reacquisition",
                io::Error::other(error),
            )
        })?;
        Ok(())
    }

    fn execute(mut self) -> Result<(), ManagerError> {
        let result = self.execute_inner();
        if result.is_ok() {
            self.terminal = true;
            let resources = std::mem::replace(&mut self.resources, ManuallyDrop::new(None));
            let listener_publication = std::mem::replace(
                &mut self.listener_publication,
                ManuallyDrop::new(Vec::new()),
            );
            let upstream_publication = std::mem::replace(
                &mut self.upstream_publication,
                ManuallyDrop::new(Vec::new()),
            );
            drop(ManuallyDrop::into_inner(resources));
            drop(ManuallyDrop::into_inner(listener_publication));
            drop(ManuallyDrop::into_inner(upstream_publication));
        } else {
            publish_process_fatal_static(
                "group re-resolution failed after irreversible preparation",
            );
        }
        result
    }

    fn execute_inner(&mut self) -> Result<(), ManagerError> {
        for index in (0..self.listener_publication.len()).rev() {
            if let Some(reservation) = self.listener_publication[index].take() {
                reservation.publish().map_err(|error| {
                    ManagerError::io(
                        "activate grouped listener replacement",
                        io::Error::other(error),
                    )
                })?;
            }
        }
        for index in (0..self.upstream_publication.len()).rev() {
            if let Some(reservation) = self.upstream_publication[index].take() {
                reservation.publish().map_err(|error| {
                    ManagerError::io(
                        "activate grouped upstream replacement",
                        io::Error::other(error),
                    )
                })?;
            }
        }
        let resources = self.resources.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "group re-resolution lost its topology resources before commit",
            )
        });
        for index in (0..resources.upstream.len()).rev() {
            if let Some(reservation) = resources.bound_upstream[index].take() {
                reservation.publish_retired().map_err(|error| {
                    ManagerError::io(
                        "publish retired grouped upstream topology",
                        io::Error::other(error),
                    )
                })?;
            }
            if let Some(reservation) = resources.upstream[index].take() {
                reservation.commit().map_err(|error| {
                    ManagerError::io("publish grouped upstream topology", io::Error::other(error))
                })?;
            } else if let Some(reservation) = resources.applied_upstream[index].take() {
                reservation.commit().map_err(|error| {
                    ManagerError::io(
                        "publish applied grouped upstream topology",
                        io::Error::other(error),
                    )
                })?;
            }
            if let Some(reservation) = resources.bound_listener[index].take() {
                reservation.publish_retired().map_err(|error| {
                    ManagerError::io(
                        "publish retired grouped listener topology",
                        io::Error::other(error),
                    )
                })?;
            }
            if let Some(reservation) = resources.listener[index].take() {
                reservation.commit().map_err(|error| {
                    ManagerError::io("publish grouped listener topology", io::Error::other(error))
                })?;
            }
        }
        Ok(())
    }
}

impl Drop for GroupTopologyCommit {
    #[doc = "pkthere-allocation-owner|group-topology-commit|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(reresolve_emergency_failure_code(1));
        }
    }
}

impl Drop for PreparingGroupTopology {
    #[doc = "pkthere-allocation-owner|preparing-group-topology|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(reresolve_emergency_failure_code(2));
        }
    }
}

impl Drop for AppliedGroupTopology {
    #[doc = "pkthere-allocation-owner|applied-group-topology|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(reresolve_emergency_failure_code(2));
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ResolvedReresolveAddresses {
    pub(super) listener: Option<SocketAddr>,
    pub(super) upstream: Option<SocketAddr>,
}

pub(super) fn resolve_group_addresses(
    managers: &[SocketManager],
    ordered: &[usize],
    allow_upstream: bool,
    allow_listen_rebind: bool,
    listen_addr: Option<SocketAddr>,
    upstream_addr: Option<SocketAddr>,
) -> Result<Vec<ResolvedReresolveAddresses>, ManagerError> {
    ordered
        .iter()
        .map(|index| {
            let manager = &managers[*index];
            let listener = if allow_listen_rebind {
                Some(match listen_addr {
                    Some(address) => address,
                    None => resolve_first(&manager.listen_target)
                        .map_err(|error| ManagerError::io("resolve listener", error))?,
                })
            } else {
                None
            };
            let upstream = if allow_upstream {
                Some(match upstream_addr {
                    Some(address) => address,
                    None => resolve_first(&manager.upstream_target)
                        .map_err(|error| ManagerError::io("resolve upstream", error))?,
                })
            } else {
                None
            };
            Ok(ResolvedReresolveAddresses { listener, upstream })
        })
        .collect()
}

pub(super) fn manager_reresolve_changed(
    listener: &ClientListenState,
    upstream: &UpstreamState,
    resolved: ResolvedReresolveAddresses,
    preserve_listener_id: bool,
    preserve_upstream_id: bool,
) -> bool {
    let listener_changed = resolved.listener.is_some_and(|address| {
        let fresh = if preserve_listener_id {
            listener.listen_local_filter.with_resolved_ip(address)
        } else {
            LogicalEndpoint::from_socket_addr(address)
        };
        decide_listener_endpoint_update(listener.listen_local_filter, fresh).1
            != ReresolveAction::NoChange
    });
    let upstream_changed = resolved.upstream.is_some_and(|address| {
        let fresh = if preserve_upstream_id {
            upstream.upstream_remote_filter.with_resolved_ip(address)
        } else {
            LogicalEndpoint::from_socket_addr(address)
        };
        decide_upstream_endpoint_update(
            upstream.upstream_remote_filter,
            fresh,
            upstream.sock.is_connected(),
            upstream.policy,
        )
        .1 != ReresolveAction::NoChange
    });
    listener_changed || upstream_changed
}

pub(super) fn reserve_group_topology(
    ordered: &[usize],
    listener_snapshots: &[ClientListenState],
    upstream_snapshots: &[UpstreamState],
    listener_plans: &[ListenerReresolvePlan],
    upstream_plans: &[UpstreamReresolvePlan],
    storage: PreparedGroupTopologyStorage,
) -> Result<GroupTopologyReservationsV1, ManagerError> {
    let PreparedGroupTopologyStorage {
        mut reservations,
        mut acquired,
    } = storage;
    for index in 0..ordered.len() {
        if matches!(listener_plans[index], ListenerReresolvePlan::Replace { .. }) {
            match listener_snapshots[index]
                .sock
                .reserve_topology(AssociationOperation::Replace)
            {
                Ok(reservation) => {
                    acquired.push_listener(index, reservation);
                }
                Err(source) => {
                    let rollback_error = rollback_group_topology_reservations(acquired);
                    return Err(grouped_topology_reservation_error(
                        "reserve grouped listener topology",
                        source,
                        rollback_error,
                    ));
                }
            }
        }
        if !upstream_plans[index].is_unchanged() {
            let operation = if upstream_plans[index].reconnects_in_place() {
                AssociationOperation::Reconnect
            } else {
                AssociationOperation::Replace
            };
            match upstream_snapshots[index].sock.reserve_topology(operation) {
                Ok(reservation) => {
                    acquired.push_upstream(
                        index,
                        upstream_plans[index].replaces_socket(),
                        reservation,
                    );
                }
                Err(source) => {
                    let rollback_error = rollback_group_topology_reservations(acquired);
                    return Err(grouped_topology_reservation_error(
                        "reserve grouped upstream topology",
                        source,
                        rollback_error,
                    ));
                }
            }
        }
    }
    // Dynamic authority scopes are stack-disciplined. Park or retire every
    // old-socket reservation in exact reverse acquisition order before any
    // replacement socket publishes its own closed topology gate.
    if let Err(failure) = acquired.finish_reverse(
        &mut reservations.upstream,
        &mut reservations.retired_listener,
        &mut reservations.retired_upstream,
    ) {
        let rollback_error = rollback_group_topology_reservations(failure.remaining);
        return Err(grouped_topology_reservation_error(
            "park grouped topology reservations",
            failure.source,
            rollback_error,
        ));
    }
    Ok(reservations)
}

pub(super) fn prepare_group_topology_storage(
    workspace_capacity: RuntimeWorkspaceCapacityV1,
) -> Result<PreparedGroupTopologyStorage, ManagerError> {
    let manager_count = workspace_capacity.get();
    let acquired_capacity = workspace_capacity.checked_mul(2).ok_or_else(|| {
        ManagerError::io(
            "prepare grouped topology reservations",
            io::Error::other("grouped topology reservation capacity overflow"),
        )
    })?;
    let mut listener_topology = reserved_vec(
        workspace_capacity,
        "prepare grouped listener topology reservations",
    )?;
    let mut upstream_topology = reserved_vec(
        workspace_capacity,
        "prepare grouped upstream topology reservations",
    )?;
    let acquired = AcquiredTopologyReservationBatchV1::try_with_capacity(acquired_capacity)
        .map_err(|source| {
            ManagerError::io(
                "prepare grouped topology rollback journal",
                io::Error::other(source),
            )
        })?;
    listener_topology.resize_with(manager_count, || None);
    upstream_topology.resize_with(manager_count, || None);
    let mut retired_listener = reserved_vec(
        workspace_capacity,
        "prepare grouped retired listener topology reservations",
    )?;
    let mut retired_upstream = reserved_vec(
        workspace_capacity,
        "prepare grouped retired upstream topology reservations",
    )?;
    retired_listener.resize_with(manager_count, || None);
    retired_upstream.resize_with(manager_count, || None);
    Ok(PreparedGroupTopologyStorage {
        reservations: GroupTopologyReservationsV1 {
            listener: listener_topology,
            upstream: upstream_topology,
            retired_listener,
            retired_upstream,
        },
        acquired,
    })
}

impl PreparingGroupTopology {
    pub(super) fn apply_group_plans(
        mut self,
        application: GroupPlanApplication<'_>,
        mut applied_listeners: Vec<AppliedListenerPlan>,
        mut applied_upstreams: Vec<AppliedUpstreamPlan>,
    ) -> Result<AppliedGroupPlansV1, ManagerError> {
        let GroupPlanApplication {
            managers,
            ordered,
            upstream_snapshots,
            listener_plans,
            upstream_plans,
            mut prepared_listener_sockets,
        } = application;
        for (index, (listener_plan, upstream_plan)) in
            listener_plans.into_iter().zip(upstream_plans).enumerate()
        {
            let manager = &mut managers[ordered[index]];
            let applied_listener = match listener_plan {
                ListenerReresolvePlan::Unchanged => AppliedListenerPlan::unchanged(),
                ListenerReresolvePlan::Replace { .. } => {
                    let retired = self.resources_mut().retired_listener[index]
                        .take()
                        .ok_or_else(|| {
                            ManagerError::io(
                                "record bound listener replacement",
                                io::Error::other("retired listener topology was not retained"),
                            )
                        })?;
                    let prepared = prepared_listener_sockets[index].take().ok_or_else(|| {
                        ManagerError::io(
                            "complete listener replacement after quiescence",
                            io::Error::other("listener replacement lost preallocated socket"),
                        )
                    })?;
                    let replacement =
                        manager
                            .complete_listener_replacement(prepared)
                            .map_err(|error| {
                                ManagerError::io(
                                    "prepare listener replacement after quiescence",
                                    error,
                                )
                            })?;
                    self.resources_mut().bound_listener[index] = Some(
                        retired
                            .record_replacement_bound(&replacement.publication_gate)
                            .map_err(|error| {
                                ManagerError::io(
                                    "record bound listener replacement",
                                    io::Error::other(error),
                                )
                            })?,
                    );
                    AppliedListenerPlan::replacement(replacement)
                }
            };
            applied_listeners.push(applied_listener);

            let resources = self.resources_mut();
            let (upstream, applied_upstream, retired_upstream, bound_upstream) = (
                &mut resources.upstream,
                &mut resources.applied_upstream,
                &mut resources.retired_upstream,
                &mut resources.bound_upstream,
            );
            let applied_upstream = manager.apply_upstream_reresolve(
                &upstream_snapshots[index],
                upstream_plan,
                &mut upstream[index],
                &mut applied_upstream[index],
                &mut retired_upstream[index],
                &mut bound_upstream[index],
            )?;
            applied_upstreams.push(applied_upstream);
        }
        Ok(AppliedGroupPlansV1 {
            topology: self.into_applied(),
            listeners: applied_listeners,
            upstreams: applied_upstreams,
        })
    }
}

impl<'manager> PreparedReresolveGroupV1<'manager> {
    pub(crate) fn summaries(&self) -> &[ReresolveSummary] {
        &self.summaries
    }

    pub(crate) fn publish(mut self) -> Result<Vec<ReresolveSummary>, ManagerError> {
        for index in 0..self.ordered.len() {
            if let Some((socket, receiver)) = self.listener_receivers[index].take() {
                let retirement = self.managers[self.ordered[index]].publish_staged_receiver(
                    ReceiverRole::Listener,
                    &socket,
                    receiver,
                );
                socket.terminal_release();
                let retirement = retirement?;
                self.receiver_retirements.push(retirement);
            }
            if let Some((socket, receiver)) = self.upstream_receivers[index].take() {
                let retirement = self.managers[self.ordered[index]].publish_staged_receiver(
                    ReceiverRole::Upstream,
                    &socket,
                    receiver,
                );
                socket.terminal_release();
                let retirement = retirement?;
                self.receiver_retirements.push(retirement);
            }
        }
        self.topology_commit
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "prepared re-resolution lost its topology commit owner",
                )
            })
            .prepare_publication()?;
        for index in 0..self.ordered.len() {
            let manager = &mut self.managers[self.ordered[index]];
            std::mem::swap(&mut manager.client_listen, &mut self.listener_states[index]);
            std::mem::swap(
                &mut manager.upstream_state,
                &mut self.upstream_states[index],
            );
            let version = match self.capacities[index].take() {
                Some(capacity) => manager.publish_prechecked(capacity)?,
                None => manager.version.current(),
            };
            self.summaries[index].handles.route.version = version;
            let (listener_receiver, upstream_receiver) =
                manager.take_worker_receiver_publications();
            self.summaries[index].listener_receiver = listener_receiver;
            self.summaries[index].upstream_receiver = upstream_receiver;
        }
        self.topology_commit
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "staged re-resolution lost its topology commit owner",
                )
            })
            .execute()?;
        let mut retirement_error = None;
        for retirement in std::mem::take(&mut self.receiver_retirements) {
            if let Err(error) = retirement.retire_control_plane()
                && retirement_error.is_none()
            {
                retirement_error = Some(error);
            }
        }
        for state in self.listener_states.drain(..) {
            state.terminal_release();
        }
        for state in self.upstream_states.drain(..) {
            state.terminal_release();
        }
        if let Some(error) = retirement_error {
            return Err(ManagerError::io(
                "retire re-resolved receiver publication",
                error,
            ));
        }
        Ok(std::mem::take(&mut self.summaries))
    }
}

impl SocketManager {
    pub(crate) fn log_reresolve_summary(&self, summary: &ReresolveSummary) {
        if summary.listener_update.changed() {
            publish_worker_reason(Info, Resolver, [0, summary.listener_update as u64, 0, 0])
                .discard_observational();
            if self.debug_sockets
                && let Some(action) = summary.listener_update.diagnostic_action()
            {
                publish_socket_evidence(
                    summary.handles.route.listener.evidence_key,
                    action,
                    summary.handles.route.listener.listen_local_kernel_addr,
                );
            }
        }
        if summary.upstream_update.changed() {
            publish_worker_reason(Info, Resolver, [1, summary.upstream_update as u64, 0, 0])
                .discard_observational();
            if self.debug_sockets
                && let Some(action) = summary.upstream_update.diagnostic_action()
            {
                publish_socket_evidence(
                    summary.handles.route.upstream.evidence_key,
                    action,
                    summary.handles.route.upstream.upstream_local_kernel_addr,
                );
            }
        }
    }
}
