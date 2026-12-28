use super::{
    ManagerError, ReceiverRole, RecoveryOutcome, TransactionJournalEntry, TransactionLeg,
    WorkerSocketBundleV1,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::SocketLegFlow;
use crate::net::managed_socket::ManagedSocket;
use crate::net::managed_socket::{
    AppliedTopologyReservationV1, DescriptorRetirementV1, ReplacementBoundTopologyReservationV1,
    ReplacementPublicationReservationV1, TopologyReservationV1,
};
use crate::net::packet_headers::select_packet_parser;
use crate::net::sock_mgr::ManagerFailureCode::ListenerTransition;
use crate::net::sock_mgr::manager::{reserved_vec, upstream_leg_flow};
use crate::net::sock_mgr::manager_reresolve::AppliedGroupPlansV1;
use crate::net::sock_mgr::manager_reresolve::AppliedListenerPlan;
use crate::net::sock_mgr::manager_reresolve::PreparingGroupTopology;
use crate::net::sock_mgr::manager_reresolve::UpstreamReresolvePlanKindV1::Metadata;
use crate::net::sock_mgr::manager_reresolve::UpstreamReresolvePlanKindV1::Reconnect;
use crate::net::sock_mgr::manager_reresolve::UpstreamReresolvePlanKindV1::Replace;
use crate::net::sock_mgr::manager_reresolve::UpstreamReresolvePlanKindV1::Unchanged;
use crate::net::sock_mgr::manager_reresolve::{
    AppliedUpstreamPlan, GroupPlanApplication, ListenerReresolvePlan, PreparedGroupTopologyStorage,
    PreparedListenerReplacement, PreparedListenerReplacementSocketV1, PreparedReresolveGroupV1,
    PreparedUpstreamReplacement, PreparedUpstreamReplacementSocketV1, UpstreamReresolvePlan,
    manager_reresolve_changed, prepare_group_topology_storage, reserve_group_topology,
    resolve_group_addresses, validate_group_plan_consistency,
};
use crate::net::sock_mgr::manager_types::{ReresolveSummary, SocketManager};
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::StagedReceiverV1;
use crate::net::sock_mgr::state::{
    ClientListenState, ListenerMetadata, ReresolveAction, SocketUpdateKind, UpstreamMetadata,
    UpstreamState, decide_listener_endpoint_update, decide_upstream_endpoint_update,
};
use crate::net::sock_mgr::version::VersionCapacityGuard;
use crate::net::socket::ListenerSocketRequestV1;
use crate::net::socket::RealizedListenerSocketV1;
use crate::net::socket::RealizedUpstreamSocket;
use crate::net::socket::prepare_socket;
use crate::net::socket::{family_changed, prepare_upstream_socket_for};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::io;
use std::net::SocketAddr;

/// Allocation-only preparation for grouped re-resolution.
///
/// The control plane constructs this value before acquiring a flow or socket
/// publication gate. The consuming transaction may fill and move the storage,
/// but performs no capacity growth after admission closes.
#[must_use = "preallocated re-resolution storage must enter the consuming transaction"]
pub(crate) struct ReresolveGroupPreflightV1 {
    ordered: Vec<usize>,
    listener_snapshots: Vec<ClientListenState>,
    upstream_snapshots: Vec<UpstreamState>,
    old_evidence_keys: Vec<(super::SocketEvidenceKey, super::SocketEvidenceKey)>,
    changed: Vec<bool>,
    capacities: Vec<Option<VersionCapacityGuard>>,
    plans: ReresolvePlanWorkspaceV1,
    topology_storage: PreparedGroupTopologyStorage,
    applied_listener_storage: Vec<AppliedListenerPlan>,
    applied_upstream_storage: Vec<AppliedUpstreamPlan>,
    listener_updates: Vec<SocketUpdateKind>,
    listener_publication_gates: Vec<Option<ReplacementPublicationReservationV1>>,
    upstream_publication_gates: Vec<Option<ReplacementPublicationReservationV1>>,
    listener_receivers: Vec<Option<(ManagedSocket, StagedReceiverV1)>>,
    upstream_receivers: Vec<Option<(ManagedSocket, StagedReceiverV1)>>,
    summaries: Vec<ReresolveSummary>,
    bound_listener_topology: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    bound_upstream_topology: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    applied_upstream_topology: Vec<Option<AppliedTopologyReservationV1>>,
    receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
    consistency_journal: Vec<TransactionJournalEntry>,
}

struct ReresolvePlanWorkspaceV1 {
    listener: Vec<ListenerReresolvePlan>,
    upstream: Vec<UpstreamReresolvePlan>,
    prepared_listener: Vec<Option<PreparedListenerReplacementSocketV1>>,
}

impl ReresolveGroupPreflightV1 {
    /// Consumes every physical owner prepared before any manager or flow gate
    /// closes. Retryable control-plane rejection must use this terminal rather
    /// than ordinary field Drop, which is abandonment-only for prepared worker
    /// sockets and cloned manager states.
    pub(crate) fn retire_unpublished(self) -> Result<(), ManagerError> {
        let Self {
            listener_snapshots,
            upstream_snapshots,
            plans,
            ..
        } = self;
        let ReresolvePlanWorkspaceV1 {
            listener: _,
            upstream: upstream_plans,
            prepared_listener,
        } = plans;
        ReresolvePreflightPhysicalOwnersV1 {
            listener_snapshots: std::mem::ManuallyDrop::new(listener_snapshots),
            upstream_snapshots: std::mem::ManuallyDrop::new(upstream_snapshots),
            prepared_listener: std::mem::ManuallyDrop::new(prepared_listener),
            upstream_plans: std::mem::ManuallyDrop::new(upstream_plans),
        }
        .retire_unpublished()
        .map_err(|error| ManagerError::io("retire unused re-resolution preflight", error))
    }
}

/// Exact owner of every physical reference and unpublished descriptor created
/// while grouped re-resolution is still fallible. A failed prefix consumes
/// this owner through one allocation-free terminal; `Drop` is never cleanup.
#[must_use = "grouped re-resolution preparation must publish or retire its physical owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReresolvePreflightPhysicalOwnersV1 {
    pub(super) listener_snapshots: std::mem::ManuallyDrop<Vec<ClientListenState>>,
    pub(super) upstream_snapshots: std::mem::ManuallyDrop<Vec<UpstreamState>>,
    pub(super) prepared_listener:
        std::mem::ManuallyDrop<Vec<Option<PreparedListenerReplacementSocketV1>>>,
    pub(super) upstream_plans: std::mem::ManuallyDrop<Vec<UpstreamReresolvePlan>>,
}

impl ReresolvePreflightPhysicalOwnersV1 {
    pub(super) fn retire_unpublished(self) -> io::Result<()> {
        let Self {
            listener_snapshots,
            upstream_snapshots,
            prepared_listener,
            upstream_plans,
        } = self;
        let listener_snapshots = std::mem::ManuallyDrop::into_inner(listener_snapshots);
        let upstream_snapshots = std::mem::ManuallyDrop::into_inner(upstream_snapshots);
        let prepared_listener = std::mem::ManuallyDrop::into_inner(prepared_listener);
        let upstream_plans = std::mem::ManuallyDrop::into_inner(upstream_plans);
        let mut first_error = None;
        for plan in upstream_plans.into_iter().rev() {
            if let Err(error) = plan.retire_unpublished()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for prepared in prepared_listener.into_iter().rev().flatten() {
            if let Err(error) = prepared.retire_unpublished()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for state in upstream_snapshots.into_iter().rev() {
            state.terminal_release();
        }
        for state in listener_snapshots.into_iter().rev() {
            state.terminal_release();
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl SocketManager {
    pub(super) fn prepare_listener_reresolve(
        &self,
        state: &ClientListenState,
        resolved: Option<SocketAddr>,
        preserve_logical_id: bool,
    ) -> io::Result<ListenerReresolvePlan> {
        let Some(resolved) = resolved else {
            return Ok(ListenerReresolvePlan::Unchanged);
        };
        let previous = state.listen_local_filter;
        let fresh = if preserve_logical_id {
            previous.with_resolved_ip(resolved)
        } else {
            LogicalEndpoint::from_socket_addr(resolved)
        };
        let (_, action) = decide_listener_endpoint_update(previous, fresh);
        if action == ReresolveAction::NoChange {
            return Ok(ListenerReresolvePlan::Unchanged);
        }

        let update = if family_changed(previous.to_socket_addr(), fresh.to_socket_addr()) {
            SocketUpdateKind::ReplacedCrossFamily
        } else {
            SocketUpdateKind::Replaced
        };
        Ok(ListenerReresolvePlan::Replace {
            destination: fresh,
            update,
        })
    }

    pub(super) fn prepare_listener_replacement_before_quiescence(
        &self,
        state: &ClientListenState,
        destination: LogicalEndpoint,
        update: SocketUpdateKind,
    ) -> io::Result<PreparedListenerReplacementSocketV1> {
        let replacement_evidence = state
            .evidence_key
            .replacement(destination.to_socket_addr())
            .map_err(io::Error::other)?;
        let socket = prepare_socket(ListenerSocketRequestV1 {
            bind_addr: destination.to_socket_addr(),
            socket_slot: self.socket_slot,
            generation: replacement_evidence.generation,
            protocol: self.listen_proto,
            worker_policy: self.listen_worker_socket_policy,
            timeout_action: self.timeout_action,
            debug_unconnected: self.listen_debug_unconnected,
            allow_debug_kernel_echo_self_handshake: self.upstream_icmp_kernel_echo_self_handshake,
        })?
        .configure_worker_publication(
            self.socket_slot,
            replacement_evidence.generation,
            self.worker_io_lanes,
        )?;
        Ok(PreparedListenerReplacementSocketV1 {
            socket,
            evidence: replacement_evidence,
            update,
        })
    }

    pub(super) fn complete_listener_replacement(
        &mut self,
        prepared: PreparedListenerReplacementSocketV1,
    ) -> io::Result<PreparedListenerReplacement> {
        let RealizedListenerSocketV1 {
            socket,
            logical_local,
            kernel_local: kernel_addr,
            socket_type: sock_type,
            policy,
        } = prepared.socket.bind_and_verify()?;
        let parser = select_packet_parser(
            self.listen_proto,
            socket2::Domain::for_address(kernel_addr),
            policy,
        )?;
        let receiver = self
            .stage_receiver(ReceiverRole::Listener, &socket)
            .map_err(io::Error::other)?;
        let publication_gate = socket
            .reserve_replacement_publication()
            .map_err(io::Error::other)?;
        Ok(PreparedListenerReplacement {
            socket,
            receiver,
            metadata: ListenerMetadata {
                listen_local_filter: logical_local,
                listen_local_kernel_addr: kernel_addr,
                evidence_key: prepared.evidence,
                flow: None,
                listener_flow: SocketLegFlow::empty(),
                sock_type,
                policy,
                parser,
            },
            update: prepared.update,
            publication_gate,
        })
    }

    pub(super) fn prepare_upstream_replacement(
        &self,
        state: &UpstreamState,
        destination: LogicalEndpoint,
    ) -> io::Result<PreparedUpstreamReplacementSocketV1> {
        let replacement_evidence = state
            .evidence_key
            .replacement(destination.to_socket_addr())
            .map_err(io::Error::other)?;
        let plan = self.upstream_plan.for_destination(destination)?;
        let request = plan
            .bind_socket_request(
                self.timeout_action,
                self.upstream_debug_unconnected,
                self.upstream_icmp_kernel_echo_self_handshake,
                (self.socket_slot, replacement_evidence.generation, true),
            )
            .execute();
        let socket = prepare_upstream_socket_for(request)?.configure_worker_publication(
            self.socket_slot,
            replacement_evidence.generation,
            self.worker_io_lanes,
        )?;
        let update = if family_changed(
            state.upstream_remote_filter.to_socket_addr(),
            destination.to_socket_addr(),
        ) {
            SocketUpdateKind::ReplacedCrossFamily
        } else {
            SocketUpdateKind::Replaced
        };
        Ok(PreparedUpstreamReplacementSocketV1 {
            socket,
            evidence: replacement_evidence,
            update,
        })
    }

    pub(super) fn complete_upstream_replacement(
        &mut self,
        prepared: PreparedUpstreamReplacementSocketV1,
    ) -> io::Result<PreparedUpstreamReplacement> {
        let realized = prepared.socket.realize()?;
        let RealizedUpstreamSocket {
            socket,
            local_filter,
            remote_filter,
            local_kernel_addr: kernel_addr,
            socket_type: sock_type,
            policy,
        } = realized;
        let parser = select_packet_parser(
            self.upstream_plan.protocol(),
            socket2::Domain::for_address(kernel_addr),
            policy,
        )?;
        let receiver = self
            .stage_receiver(ReceiverRole::Upstream, &socket)
            .map_err(io::Error::other)?;
        Ok(PreparedUpstreamReplacement {
            socket,
            receiver,
            metadata: UpstreamMetadata {
                upstream_remote_filter: remote_filter,
                upstream_local_filter: local_filter,
                upstream_local_kernel_addr: kernel_addr,
                evidence_key: prepared.evidence,
                upstream_flow: upstream_leg_flow(
                    local_filter,
                    self.upstream_plan.source_request(),
                    remote_filter,
                ),
                sock_type,
                policy,
                parser,
            },
            update: prepared.update,
        })
    }

    pub(super) fn prepare_upstream_reresolve(
        &self,
        state: &UpstreamState,
        resolved: Option<SocketAddr>,
        preserve_logical_id: bool,
    ) -> io::Result<UpstreamReresolvePlan> {
        let Some(resolved) = resolved else {
            return Ok(UpstreamReresolvePlan::unchanged());
        };
        let previous = state.upstream_remote_filter;
        let fresh = if preserve_logical_id {
            previous.with_resolved_ip(resolved)
        } else {
            LogicalEndpoint::from_socket_addr(resolved)
        };
        let (_, action) = decide_upstream_endpoint_update(
            previous,
            fresh,
            state.sock.is_connected(),
            state.policy,
        );
        match action {
            ReresolveAction::NoChange => Ok(UpstreamReresolvePlan::unchanged()),
            ReresolveAction::UpdateMetadataOnly => {
                let mut metadata = state.metadata;
                metadata.upstream_remote_filter = fresh;
                metadata.upstream_flow = upstream_leg_flow(
                    metadata.upstream_local_filter,
                    self.upstream_plan.source_request(),
                    fresh,
                );
                Ok(UpstreamReresolvePlan::metadata(metadata))
            }
            ReresolveAction::ReconnectInPlace => Ok(UpstreamReresolvePlan::reconnect(fresh)),
            ReresolveAction::ReplaceSocket => Ok(UpstreamReresolvePlan::replace(fresh)),
        }
    }

    pub(super) fn apply_upstream_reresolve(
        &mut self,
        state: &UpstreamState,
        plan: UpstreamReresolvePlan,
        reservation: &mut Option<TopologyReservationV1>,
        applied_reservation: &mut Option<AppliedTopologyReservationV1>,
        retired_reservation: &mut Option<DescriptorRetirementV1>,
        bound_reservation: &mut Option<ReplacementBoundTopologyReservationV1>,
    ) -> Result<AppliedUpstreamPlan, ManagerError> {
        let mut journal = TransactionJournalEntry {
            socket_slot: self.socket_slot,
            leg: TransactionLeg::Upstream,
            transition_attempted: false,
            transition_completed: false,
            recovery: RecoveryOutcome::NotRequired,
            forced_replacement: false,
            recovery_version: None,
        };
        let (kind, metadata, destination, prepared_replacement) = plan.into_parts();
        match kind {
            Unchanged => Ok(AppliedUpstreamPlan {
                socket: None,
                receiver: None,
                metadata: None,
                update: SocketUpdateKind::Unchanged,
                journal,
                publication_gate: None,
            }),
            Metadata => Ok(AppliedUpstreamPlan {
                socket: None,
                receiver: None,
                metadata,
                update: SocketUpdateKind::MetadataUpdated,
                journal,
                publication_gate: None,
            }),
            Replace => {
                if destination.is_none() {
                    return Err(ManagerError::io(
                        "complete upstream replacement after quiescence",
                        io::Error::other("upstream replacement plan lost its destination"),
                    ));
                }
                journal.transition_attempted = true;
                let retired = retired_reservation.take().ok_or_else(|| {
                    ManagerError::io(
                        "record bound upstream replacement",
                        io::Error::other("retired upstream topology was not retained"),
                    )
                })?;
                let prepared = prepared_replacement.ok_or_else(|| {
                    ManagerError::io(
                        "complete upstream replacement after quiescence",
                        io::Error::other("upstream replacement lost preallocated socket"),
                    )
                })?;
                let replacement = self
                    .complete_upstream_replacement(prepared)
                    .map_err(|error| {
                        ManagerError::io("complete upstream replacement after retirement", error)
                    })?
                    .arm_publication()
                    .map_err(|error| {
                        ManagerError::io("arm upstream replacement publication", error)
                    })?;
                *bound_reservation = Some(
                    retired
                        .record_replacement_bound(&replacement.publication_gate)
                        .map_err(|error| {
                            ManagerError::io(
                                "record bound upstream replacement",
                                io::Error::other(error),
                            )
                        })?,
                );
                journal.transition_completed = true;
                Ok(AppliedUpstreamPlan {
                    socket: Some(replacement.socket),
                    receiver: Some(replacement.receiver),
                    metadata: Some(replacement.metadata),
                    update: replacement.update,
                    journal,
                    publication_gate: Some(replacement.publication_gate),
                })
            }
            Reconnect => {
                let destination = destination.unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "upstream reconnect plan lost its destination",
                    )
                });
                journal.transition_attempted = true;
                let requested_local_id = self.upstream_plan.requested_local_socket_id();
                let owned_reservation = reservation.take().ok_or_else(|| {
                    ManagerError::io(
                        "apply upstream reconnect",
                        io::Error::other("upstream topology was not reserved"),
                    )
                })?;
                let transition = owned_reservation.attempt_reconnect(destination.to_socket_addr());
                let kernel_addr = match transition {
                    Ok(staged) => {
                        let local_addr = staged.transition_local_addr();
                        *applied_reservation = Some(staged);
                        match local_addr {
                            Ok(kernel_addr)
                                if requested_local_id == 0
                                    || kernel_addr.port() == requested_local_id =>
                            {
                                kernel_addr
                            }
                            Ok(..) => {
                                return Err(ManagerError::transaction_failed(
                                    "reject reconnect with changed local identity",
                                    ListenerTransition,
                                    Vec::new(),
                                ));
                            }
                            Err(error) => {
                                return Err(ManagerError::io(
                                    "inspect reconnect local identity",
                                    io::Error::other(error),
                                ));
                            }
                        }
                    }
                    Err(error) => {
                        return Err(ManagerError::io(
                            "reconnect upstream without preauthorized mismatch recovery",
                            io::Error::other(error),
                        ));
                    }
                };
                journal.transition_completed = true;
                let mut metadata = state.metadata;
                let local_filter = self.normalized_upstream_local_after_getsockname(
                    requested_local_id,
                    destination,
                    kernel_addr,
                    metadata.policy,
                );
                metadata.upstream_remote_filter = destination;
                metadata.upstream_local_filter = local_filter;
                metadata.upstream_local_kernel_addr = kernel_addr;
                metadata.upstream_flow = upstream_leg_flow(
                    local_filter,
                    self.upstream_plan.source_request(),
                    destination,
                );
                Ok(AppliedUpstreamPlan {
                    socket: None,
                    receiver: None,
                    metadata: Some(metadata),
                    update: SocketUpdateKind::ReconnectedInPlace,
                    journal,
                    publication_gate: None,
                })
            }
        }
    }

    pub(crate) fn preflight_reresolve_group_with_addresses(
        managers: &mut [Self],
        manager_indices: impl ExactSizeIterator<Item = usize>,
        allow_upstream: bool,
        allow_listen_rebind: bool,
        listen_addr: Option<SocketAddr>,
        upstream_addr: Option<SocketAddr>,
    ) -> Result<ReresolveGroupPreflightV1, ManagerError> {
        let preserve_listener_id = listen_addr.is_none();
        let preserve_upstream_id = upstream_addr.is_none();
        let mut ordered = manager_indices.collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|index| managers[*index].socket_slot);
        if ordered
            .windows(2)
            .any(|pair| managers[pair[0]].socket_slot == managers[pair[1]].socket_slot)
        {
            return Err(ManagerError::io(
                "prepare grouped re-resolution",
                io::Error::other("duplicate socket slot in re-resolution transaction"),
            ));
        }
        let resolved = resolve_group_addresses(
            managers,
            &ordered,
            allow_upstream,
            allow_listen_rebind,
            listen_addr,
            upstream_addr,
        )?;
        for index in &ordered {
            managers[*index].precheck_receiver_publication(ReceiverRole::Listener)?;
            managers[*index].precheck_receiver_publication(ReceiverRole::Upstream)?;
        }
        let capacity = ordered.len();
        let workspace_capacity = Self::workspace_capacity_for_group(managers)?;
        let mut old_evidence_keys =
            reserved_vec(workspace_capacity, "prepare grouped old-evidence workspace")?;
        let mut changed = reserved_vec(workspace_capacity, "prepare grouped change set")?;
        let mut capacities =
            reserved_vec(workspace_capacity, "prepare grouped version capacities")?;
        let mut listener_plans =
            reserved_vec(workspace_capacity, "prepare grouped listener plans")?;
        let mut bound_listener_topology = reserved_vec(
            workspace_capacity,
            "prepare replacement-bound listener topology storage",
        )?;
        let mut bound_upstream_topology = reserved_vec(
            workspace_capacity,
            "prepare replacement-bound upstream topology storage",
        )?;
        let mut applied_upstream_topology = reserved_vec(
            workspace_capacity,
            "prepare applied upstream topology storage",
        )?;
        bound_listener_topology.resize_with(capacity, || None);
        bound_upstream_topology.resize_with(capacity, || None);
        applied_upstream_topology.resize_with(capacity, || None);
        let topology_storage = prepare_group_topology_storage(workspace_capacity)?;
        let applied_listener_storage =
            reserved_vec(workspace_capacity, "apply grouped listener plans")?;
        let applied_upstream_storage =
            reserved_vec(workspace_capacity, "apply grouped upstream plans")?;
        let listener_updates =
            reserved_vec(workspace_capacity, "prepare grouped listener updates")?;
        let listener_publication_gates = reserved_vec(
            workspace_capacity,
            "prepare grouped listener publication gates",
        )?;
        let upstream_publication_gates = reserved_vec(
            workspace_capacity,
            "prepare grouped upstream publication gates",
        )?;
        let listener_receivers =
            reserved_vec(workspace_capacity, "stage grouped listener receivers")?;
        let upstream_receivers =
            reserved_vec(workspace_capacity, "stage grouped upstream receivers")?;
        let summaries = reserved_vec(
            workspace_capacity,
            "prepare grouped re-resolution summaries",
        )?;
        let receiver_retirements = reserved_vec(
            workspace_capacity.checked_mul(2).ok_or_else(|| {
                ManagerError::io(
                    "prepare grouped receiver retirements",
                    io::Error::other("receiver-retirement workspace capacity overflowed"),
                )
            })?,
            "prepare grouped receiver retirements",
        )?;
        let consistency_journal =
            reserved_vec(workspace_capacity, "prepare grouped consistency journal")?;
        let mut physical = ReresolvePreflightPhysicalOwnersV1 {
            listener_snapshots: std::mem::ManuallyDrop::new(reserved_vec(
                workspace_capacity,
                "prepare grouped listener state snapshots",
            )?),
            upstream_snapshots: std::mem::ManuallyDrop::new(reserved_vec(
                workspace_capacity,
                "prepare grouped upstream state snapshots",
            )?),
            prepared_listener: std::mem::ManuallyDrop::new(reserved_vec(
                workspace_capacity,
                "prepare grouped listener replacement sockets",
            )?),
            upstream_plans: std::mem::ManuallyDrop::new(reserved_vec(
                workspace_capacity,
                "prepare grouped upstream plans",
            )?),
        };
        for index in &ordered {
            physical
                .listener_snapshots
                .push(managers[*index].client_listen.clone());
            physical
                .upstream_snapshots
                .push(managers[*index].upstream_state.clone());
            old_evidence_keys.push((
                managers[*index].client_listen.evidence_key,
                managers[*index].upstream_state.evidence_key,
            ));
        }
        let prepare_result = (|| -> Result<(), ManagerError> {
            for (((index, listener), upstream), addresses) in ordered
                .iter()
                .zip(physical.listener_snapshots.iter())
                .zip(physical.upstream_snapshots.iter())
                .zip(&resolved)
            {
                let manager = &mut managers[*index];
                let manager_changed = manager_reresolve_changed(
                    listener,
                    upstream,
                    *addresses,
                    preserve_listener_id,
                    preserve_upstream_id,
                );
                changed.push(manager_changed);
                capacities.push(
                    manager_changed
                        .then(|| manager.precheck_version_capacity())
                        .transpose()?,
                );
                let listener_plan = manager
                    .prepare_listener_reresolve(listener, addresses.listener, preserve_listener_id)
                    .map_err(|error| ManagerError::io("prepare listener re-resolution", error))?;
                physical.prepared_listener.push(
                    listener_plan
                        .replacement()
                        .map(|(destination, update)| {
                            manager.prepare_listener_replacement_before_quiescence(
                                listener,
                                destination,
                                update,
                            )
                        })
                        .transpose()
                        .map_err(|error| {
                            ManagerError::io("preallocate listener replacement", error)
                        })?,
                );
                listener_plans.push(listener_plan);
                let mut upstream_plan = manager
                    .prepare_upstream_reresolve(upstream, addresses.upstream, preserve_upstream_id)
                    .map_err(|error| ManagerError::io("prepare upstream re-resolution", error))?;
                if let Some(destination) = upstream_plan.replacement_destination() {
                    let replacement = manager
                        .prepare_upstream_replacement(upstream, destination)
                        .map_err(|error| {
                            ManagerError::io("preallocate upstream replacement", error)
                        })?;
                    upstream_plan.install_prepared_replacement(replacement);
                }
                physical.upstream_plans.push(upstream_plan);
            }
            Ok(())
        })();
        if let Err(error) = prepare_result {
            if let Err(retirement_error) = physical.retire_unpublished() {
                publish_process_fatal_static("grouped re-resolution preflight retirement failed");
                return Err(ManagerError::io(
                    "retire grouped re-resolution preflight",
                    retirement_error,
                ));
            }
            return Err(error);
        }
        let ReresolvePreflightPhysicalOwnersV1 {
            listener_snapshots,
            upstream_snapshots,
            prepared_listener,
            upstream_plans,
        } = physical;
        let listener_snapshots = std::mem::ManuallyDrop::into_inner(listener_snapshots);
        let upstream_snapshots = std::mem::ManuallyDrop::into_inner(upstream_snapshots);
        let prepared_listener = std::mem::ManuallyDrop::into_inner(prepared_listener);
        let upstream_plans = std::mem::ManuallyDrop::into_inner(upstream_plans);
        Ok(ReresolveGroupPreflightV1 {
            ordered,
            listener_snapshots,
            upstream_snapshots,
            old_evidence_keys,
            changed,
            capacities,
            plans: ReresolvePlanWorkspaceV1 {
                listener: listener_plans,
                upstream: upstream_plans,
                prepared_listener,
            },
            topology_storage,
            applied_listener_storage,
            applied_upstream_storage,
            listener_updates,
            listener_publication_gates,
            upstream_publication_gates,
            listener_receivers,
            upstream_receivers,
            summaries,
            bound_listener_topology,
            bound_upstream_topology,
            applied_upstream_topology,
            receiver_retirements,
            consistency_journal,
        })
    }

    pub(crate) fn begin_reresolve_group_with_preflight<'manager>(
        managers: &'manager mut [Self],
        preflight: ReresolveGroupPreflightV1,
    ) -> Result<PreparedReresolveGroupV1<'manager>, ManagerError> {
        let ReresolveGroupPreflightV1 {
            ordered,
            listener_snapshots,
            upstream_snapshots,
            old_evidence_keys,
            changed,
            capacities,
            plans,
            topology_storage,
            applied_listener_storage,
            applied_upstream_storage,
            mut listener_updates,
            mut listener_publication_gates,
            mut upstream_publication_gates,
            mut listener_receivers,
            mut upstream_receivers,
            mut summaries,
            bound_listener_topology,
            bound_upstream_topology,
            applied_upstream_topology,
            receiver_retirements,
            consistency_journal,
        } = preflight;
        let ReresolvePlanWorkspaceV1 {
            listener: listener_plans,
            upstream: upstream_plans,
            prepared_listener: prepared_listener_sockets,
        } = plans;
        // Keep every preallocated descriptor and cloned state inside the exact
        // consuming physical-owner transaction across the retryable topology
        // reservation edge. A normal Vec drop here abandons an armed
        // PreparedWorkerManagedListenerSocketV1 and latches refcount emergency
        // 1043 instead of returning a retryable manager contention.
        let physical = ReresolvePreflightPhysicalOwnersV1 {
            listener_snapshots: std::mem::ManuallyDrop::new(listener_snapshots),
            upstream_snapshots: std::mem::ManuallyDrop::new(upstream_snapshots),
            prepared_listener: std::mem::ManuallyDrop::new(prepared_listener_sockets),
            upstream_plans: std::mem::ManuallyDrop::new(upstream_plans),
        };
        let topology_reservations = match reserve_group_topology(
            &ordered,
            &physical.listener_snapshots,
            &physical.upstream_snapshots,
            &listener_plans,
            &physical.upstream_plans,
            topology_storage,
        ) {
            Ok(reservations) => reservations,
            Err(error) => {
                return match physical.retire_unpublished() {
                    Ok(()) => Err(error),
                    Err(retirement_error) => {
                        publish_process_fatal_static(
                            "grouped re-resolution topology-contention retirement failed",
                        );
                        Err(ManagerError::io(
                            "retire topology-contended re-resolution preflight",
                            retirement_error,
                        ))
                    }
                };
            }
        };
        let ReresolvePreflightPhysicalOwnersV1 {
            listener_snapshots,
            upstream_snapshots,
            prepared_listener,
            upstream_plans,
        } = physical;
        let listener_snapshots = std::mem::ManuallyDrop::into_inner(listener_snapshots);
        let upstream_snapshots = std::mem::ManuallyDrop::into_inner(upstream_snapshots);
        let prepared_listener_sockets = std::mem::ManuallyDrop::into_inner(prepared_listener);
        let upstream_plans = std::mem::ManuallyDrop::into_inner(upstream_plans);
        let preparing_topology = PreparingGroupTopology::new(
            topology_reservations,
            bound_listener_topology,
            bound_upstream_topology,
            applied_upstream_topology,
        );
        let AppliedGroupPlansV1 {
            topology: applied_topology,
            listeners: applied_listeners,
            upstreams: mut applied_upstreams,
        } = preparing_topology.apply_group_plans(
            GroupPlanApplication {
                managers,
                ordered: &ordered,
                upstream_snapshots: &upstream_snapshots,
                listener_plans,
                upstream_plans,
                prepared_listener_sockets,
            },
            applied_listener_storage,
            applied_upstream_storage,
        )?;
        for applied in &applied_listeners {
            listener_updates.push(
                applied
                    .replacement
                    .as_ref()
                    .map_or(SocketUpdateKind::Unchanged, |replacement| {
                        replacement.update
                    }),
            );
        }
        applied_upstreams = validate_group_plan_consistency(
            &listener_updates,
            applied_upstreams,
            &changed,
            consistency_journal,
        )?;

        let mut listener_states = listener_snapshots;
        let mut upstream_states = upstream_snapshots;

        for (listener, applied) in listener_states.iter_mut().zip(applied_listeners) {
            match applied.replacement {
                None => {
                    listener_publication_gates.push(None);
                    listener_receivers.push(None);
                }
                Some(replacement) => {
                    listener_receivers
                        .push(Some((replacement.socket.clone(), replacement.receiver)));
                    let old_socket = std::mem::replace(&mut listener.sock, replacement.socket);
                    old_socket.terminal_release();
                    listener.metadata = replacement.metadata;
                    listener_publication_gates.push(Some(replacement.publication_gate));
                }
            }
        }

        for (upstream, applied) in upstream_states.iter_mut().zip(&mut applied_upstreams) {
            if let Some(socket) = applied.socket.take() {
                upstream_receivers.push(Some((
                    socket.clone(),
                    applied.receiver.take().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "upstream replacement lost its staged receiver bundle",
                        )
                    }),
                )));
                let old_socket = std::mem::replace(&mut upstream.sock, socket);
                old_socket.terminal_release();
            } else {
                upstream_receivers.push(None);
            }
            upstream_publication_gates.push(applied.publication_gate.take());
            if let Some(metadata) = applied.metadata.take() {
                upstream.metadata = metadata;
            }
        }

        for index in 0..ordered.len() {
            let manager = &managers[ordered[index]];
            let version = manager.version.current();
            let handles = WorkerSocketBundleV1::from_parts(
                listener_states[index].metadata,
                listener_states[index].sock.clone(),
                upstream_states[index].metadata,
                upstream_states[index].sock.clone(),
                version,
            );
            summaries.push(ReresolveSummary {
                socket_slot: manager.socket_slot,
                old_listener_key: old_evidence_keys[index].0,
                new_listener_key: handles.route.listener.evidence_key,
                old_upstream_key: old_evidence_keys[index].1,
                new_upstream_key: handles.route.upstream.evidence_key,
                handles,
                listener_receiver: None,
                upstream_receiver: None,
                listener_update: listener_updates[index],
                upstream_update: applied_upstreams[index].update,
            });
        }
        Ok(PreparedReresolveGroupV1 {
            managers,
            ordered,
            summaries,
            listener_states,
            upstream_states,
            capacities,
            listener_receivers,
            upstream_receivers,
            receiver_retirements,
            topology_commit: Some(
                applied_topology
                    .into_commit(listener_publication_gates, upstream_publication_gates),
            ),
        })
    }
}
