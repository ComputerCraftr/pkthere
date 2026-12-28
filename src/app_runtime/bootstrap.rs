use super::{
    AppRuntime, ControlRuntimeV1, FlowClaimTableV1, FlowRuntimeStateV1,
    IcmpRealtimeScheduleBootstrapV1, MAX_AUTHORITY_LANE_BYTES, ObservabilityRuntimeV1,
    ResolvedUpstreamSocketPlanV1, RuntimeConfig, RuntimeConstructedV1, ShutdownControllerV1,
    SocketManager, SocketManagerInit, Stats, SupportedProtocol, WorkerFlowMode,
    WorkerSocketPolicies, cli, endpoint, listener_worker_socket_policy, make_socket, net,
    parse_args, realize_config, register_shutdown_controller,
};
use crate::app_runtime::{RuntimeWorkspaceCapacityV1, RuntimeWorkspacePlanV1};
use crate::authority::AuthorityOnceLock;
use crate::authority::clone_shared_owner;
use crate::control_plane::MaintenanceDeadlineInvalidationRegistryV1;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::control_plane::client_flow_transition_lanes_from_workspace_v1;
use crate::control_plane::deferred_upstream_control_lanes_from_workspace_v1;
use crate::control_plane::maintenance_deadline_invalidations_from_workspace_v1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::recovery_payload_lanes_from_workspace_v1;
use crate::control_plane::reply_payload_lanes_from_workspace_v1;
use crate::control_plane::rx_control_lanes_from_workspace_v1;
use crate::control_plane::stale_association_transition_lanes_from_workspace_v1;
use crate::control_plane::sync_payload_lanes_from_workspace_v1;
use crate::control_plane::topology_preparation_v1;
use crate::control_plane::tx_pool_control_lanes_from_workspace_v1;
use crate::control_plane::tx_rollover_lanes_from_workspace_v1;
use crate::deferred_observability::DiagnosticRuntimeV1;
use crate::flow_state::ACTIVITY_LANE_BYTES;
use crate::flow_state::CONTROL_OBSERVATION_LANE_BYTES;
use crate::flow_state::FLOW_READER_LANE_BYTES;
use crate::flow_state::initialize_global_reset_response_budget;
use crate::logging::StartupSinkTransactionV1;
use crate::net::framing_shim::initialize_session_identity_allocator;
use crate::net::icmp_sequence::{FlowSequenceBootstrapV1, IcmpSequenceArenaOwnerV1};
use crate::net::managed_socket::SOCKET_IO_LANE_BYTES;
use crate::net::sock_mgr::SocketObservationLaneV1;
use crate::net::sock_mgr::socket_observation_lane_v1;
use crate::net::socket::ListenerSocketRequestV1;
use crate::net::socket::RealizedListenerSocketV1;
#[cfg(unix)]
use crate::privilege::drop_privileges;
use crate::runtime_support::RUNTIME_STARTUP_DEADLINE;
use crate::runtime_support::publish_process_fatal_static;
#[cfg(unix)]
use crate::runtime_support::signals::ShutdownSignalTaskV1;
#[cfg(windows)]
use crate::runtime_support::signals::install_console_handler;
use crate::stats::StatsBootstrapV1;
use crate::worker_support::socket_io_owner_lane_count;
use std::io;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) fn initialize() -> io::Result<AppRuntime> {
    initialize_requested(parse_args())
}

pub(super) fn initialize_requested(
    requested: super::cli::RequestedConfig,
) -> io::Result<AppRuntime> {
    initialize_requested_inner(
        requested,
        #[cfg(all(test, not(loom), not(miri)))]
        None,
    )
}

#[cfg(all(test, not(loom), not(miri)))]
pub(super) fn initialize_requested_with_client_publication_fault_for_test(
    requested: super::cli::RequestedConfig,
) -> io::Result<AppRuntime> {
    initialize_requested_inner(requested, Some(super::ClientStartupPublicationFaultV1))
}

fn initialize_requested_inner(
    requested: super::cli::RequestedConfig,
    #[cfg(all(test, not(loom), not(miri)))] client_startup_publication_fault: Option<
        super::ClientStartupPublicationFaultV1,
    >,
) -> io::Result<AppRuntime> {
    initialize_session_identity_allocator()?;
    initialize_global_reset_response_budget().map_err(io::Error::other)?;
    let worker_count = requested.workers.max(1);
    validate_authority_lane_capacity(worker_count, requested.worker_flow_mode)?;
    let worker_thread_count = worker_count
        .checked_mul(2)
        .ok_or_else(|| io::Error::other("worker thread count exceeds usize"))?;
    if worker_thread_count > cli::MAX_FORWARDING_THREADS {
        return Err(io::Error::other(format!(
            "worker thread count {worker_thread_count} exceeds {}",
            cli::MAX_FORWARDING_THREADS
        )));
    }
    let policies = resolve_worker_socket_policies(&requested, worker_count)?;
    let mut workspace = RuntimeWorkspacePlanV1::resolve_requested(&requested)?;
    workspace.validate_internal()?;
    let worker_pair_capacity = workspace.worker_pair_capacity();
    let (cfg, sock_mgrs) = create_socket_managers(
        requested,
        worker_pair_capacity,
        workspace.socket_io_lane_capacity(),
        &policies,
    )?;
    let mut socket_observations = Vec::with_capacity(worker_pair_capacity.get());
    for manager in &sock_mgrs {
        socket_observations.push(manager.try_snapshot_state().map_err(io::Error::other)?);
    }
    workspace.validate_realized_sockets(&socket_observations)?;
    let worker_send_publications = workspace
        .issue_worker_publication_dimension()?
        .allocate_empty()?;
    #[cfg(unix)]
    drop_privileges(&cfg)?.complete();

    let stats_enabled = cfg.debug_behavior.fast_stats || cfg.stats_interval_mins != 0;
    let (socket_observation_owner, socket_observation_producer, socket_observation_consumer) =
        if stats_enabled {
            let SocketObservationLaneV1 {
                owner,
                producer,
                consumer,
            } = socket_observation_lane_v1(socket_observations.clone()).map_err(|error| {
                io::Error::other(format!(
                    "could not create socket observation lane: {error:?}"
                ))
            })?;
            (Some(owner), Some(producer), Some(consumer))
        } else {
            (None, None, None)
        };
    let StatsBootstrapV1 {
        stats,
        recorders: stats_recorders,
        aggregator: stats_aggregator,
    } = Stats::bootstrap_from_workspace(workspace.issue_stats_dimension()?, stats_enabled)?;
    let stats = Arc::new(stats);
    let mut diagnostics =
        DiagnosticRuntimeV1::bootstrap_from_workspace(workspace.issue_diagnostic_dimension()?)?;
    let supervisor_diagnostics = diagnostics.take_supervisor()?;
    let stats_output = diagnostics.take_stats_output()?;
    let (shutdown, supervisor_wake) =
        ShutdownControllerV1::bootstrap_from_workspace(workspace.issue_shutdown_dimension()?)?;
    let (control_wake_producer, control_wake_consumer) = pending_control_wake_v1();
    let (deadline_invalidation_registry, deadline_updates) =
        maintenance_deadline_invalidations_from_workspace_v1(
            worker_pair_capacity,
            &control_wake_producer,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    shutdown.register_control_wake(control_wake_producer.clone_for_transfer())?;
    let startup = RuntimeConstructedV1::from_workspace(
        workspace.issue_readiness_dimension()?,
        Instant::now() + RUNTIME_STARTUP_DEADLINE,
    )
    .map_err(|error| io::Error::other(error.to_string()))?;
    shutdown.register_startup_wake(startup.wake_producer())?;
    let (control_preparation, topology_preparation) = if cfg.reresolve_secs != 0
        && (cfg.reresolve_mode.allow_upstream() || cfg.reresolve_mode.allow_listen())
    {
        let (control, preparation) = topology_preparation_v1(
            clone_shared_owner(&cfg),
            clone_shared_owner(&shutdown),
            control_wake_producer.clone_for_transfer(),
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
        (Some(control), Some(preparation))
    } else {
        (None, None)
    };
    register_shutdown_controller(&shutdown)?;
    let fatal_publisher = shutdown.runtime_fatal_publisher();
    let (flow_states, sequence_bootstrap) = create_flow_states(
        &mut workspace,
        Duration::from_secs(cfg.icmp_handshake_timeout_secs),
        &control_wake_producer,
        &deadline_invalidation_registry,
    )?;
    let control_lane_dimensions = workspace.issue_control_lane_dimensions()?;
    let client_flow_transitions = client_flow_transition_lanes_from_workspace_v1(
        control_lane_dimensions.client_flow,
        &flow_states,
        &control_wake_producer,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let stale_association_transitions = stale_association_transition_lanes_from_workspace_v1(
        control_lane_dimensions.stale_association,
        &control_wake_producer,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let deferred_upstream_control = deferred_upstream_control_lanes_from_workspace_v1(
        control_lane_dimensions.deferred_upstream,
        &control_wake_producer,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let tx_pool_control = tx_pool_control_lanes_from_workspace_v1(
        control_lane_dimensions.tx_pool,
        &control_wake_producer,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let tx_rollover =
        tx_rollover_lanes_from_workspace_v1(worker_pair_capacity, &control_wake_producer)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let sync_payload = sync_payload_lanes_from_workspace_v1(
        worker_pair_capacity,
        std::time::Duration::from_millis(cfg.buffered_datagram_freshness_ms),
        &flow_states,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let recovery_payload =
        recovery_payload_lanes_from_workspace_v1(worker_pair_capacity, &control_wake_producer)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let reply_payload =
        reply_payload_lanes_from_workspace_v1(worker_pair_capacity, &control_wake_producer)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let rx_control =
        rx_control_lanes_from_workspace_v1(control_lane_dimensions.rx, &control_wake_producer)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let flow_claims =
        matches!(cfg.worker_flow_mode, WorkerFlowMode::SingleFlow).then(FlowClaimTableV1::new);
    let global_sync_schedules =
        if cfg.icmp_sync_pps > 0 && cfg.upstream_proto == SupportedProtocol::ICMP {
            Some(
                IcmpRealtimeScheduleBootstrapV1::from_workspace(
                    cfg.icmp_sync_pps,
                    worker_pair_capacity,
                    cfg.worker_flow_mode,
                )
                .map_err(|error| io::Error::other(format!("ICMP realtime profile: {error:?}")))?,
            )
        } else {
            None
        };
    #[cfg(unix)]
    let signal_task = ShutdownSignalTaskV1::prepare(&shutdown)?;
    #[cfg(windows)]
    install_console_handler(&shutdown)?;
    Ok(AppRuntime {
        #[cfg(unix)]
        signal_task: Some(signal_task),
        cfg,
        workspace,
        sock_mgrs,
        socket_observations,
        _socket_observation_owner: socket_observation_owner,
        socket_observation_consumer,
        stats,
        stats_recorders,
        stats_aggregator,
        observability: ObservabilityRuntimeV1 {
            diagnostics: Some(diagnostics),
            supervisor: Some(supervisor_diagnostics),
            stats_output: Some(stats_output),
            startup_sink: Some(StartupSinkTransactionV1::new()),
        },
        shutdown,
        fatal_publisher,
        supervisor_wake: Some(supervisor_wake),
        flow_states,
        sequence_bootstrap: Some(sequence_bootstrap),
        flow_claims,
        global_sync_schedules,
        startup: Some(startup),
        control: ControlRuntimeV1 {
            socket_observation_producer,
            preparation: control_preparation,
            topology_preparation,
            client_flow: client_flow_transitions,
            stale_association: stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
            tx_rollover,
            sync_payload,
            recovery_payload,
            reply_payload,
            rx_control,
            wake: Some(control_wake_consumer),
            deadline_updates: Some(deadline_updates),
            wake_producer: control_wake_producer,
            worker_send_publications,
        },
        #[cfg(all(test, not(loom), not(miri)))]
        client_startup_publication_fault,
        #[cfg(all(test, not(loom), not(miri)))]
        consumed_client_startup_publication_fault: None,
    })
}

pub(super) fn validate_authority_lane_capacity(
    worker_count: usize,
    flow_mode: WorkerFlowMode,
) -> io::Result<()> {
    if !(1..=cli::MAX_WORKER_PAIRS).contains(&worker_count) {
        return Err(io::Error::other(format!(
            "worker pair count must be between 1 and {}",
            cli::MAX_WORKER_PAIRS
        )));
    }
    let worker_lanes = worker_count
        .checked_mul(2)
        .ok_or_else(|| io::Error::other("worker lane count exceeds usize"))?;
    let socket_io_owner_lanes = socket_io_owner_lane_count(worker_count)
        .ok_or_else(|| io::Error::other("worker-socket-I/O lane count exceeds usize"))?;
    let socket_gates = worker_count
        .checked_mul(2)
        .ok_or_else(|| io::Error::other("socket gate count exceeds usize"))?;
    let socket_lane_count = socket_gates
        .checked_mul(
            socket_io_owner_lanes
                .checked_add(1)
                .ok_or_else(|| io::Error::other("socket control lane count exceeds usize"))?,
        )
        .ok_or_else(|| io::Error::other("socket authority lane count exceeds usize"))?;
    let flow_lane_count = match flow_mode {
        WorkerFlowMode::SharedFlow => worker_lanes
            .checked_add(2)
            .ok_or_else(|| io::Error::other("shared-flow lane count exceeds usize"))?,
        WorkerFlowMode::SingleFlow => worker_count
            .checked_mul(4)
            .ok_or_else(|| io::Error::other("single-flow lane count exceeds usize"))?,
    };
    let socket_bytes = socket_lane_count
        .checked_mul(SOCKET_IO_LANE_BYTES)
        .ok_or_else(|| io::Error::other("socket authority lane memory exceeds usize"))?;
    // Each logical flow lane owns one topology slot, one activity slot, and
    // one control-observation slot. Use the concrete aligned type sizes so
    // additions to any lane cannot silently bypass the 64 MiB startup gate.
    let flow_lane_bytes = FLOW_READER_LANE_BYTES
        .checked_add(ACTIVITY_LANE_BYTES)
        .and_then(|bytes| bytes.checked_add(CONTROL_OBSERVATION_LANE_BYTES))
        .ok_or_else(|| io::Error::other("flow authority lane width exceeds usize"))?;
    let flow_bytes = flow_lane_count
        .checked_mul(flow_lane_bytes)
        .ok_or_else(|| io::Error::other("flow authority lane memory exceeds usize"))?;
    let bytes = socket_bytes
        .checked_add(flow_bytes)
        .ok_or_else(|| io::Error::other("authority lane memory exceeds usize"))?;
    if bytes > MAX_AUTHORITY_LANE_BYTES {
        return Err(io::Error::other(format!(
            "authority lane memory {bytes} exceeds {MAX_AUTHORITY_LANE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn resolve_worker_socket_policies(
    requested: &cli::RequestedConfig,
    worker_count: usize,
) -> io::Result<WorkerSocketPolicies> {
    let single_flow = requested.worker_flow_mode == WorkerFlowMode::SingleFlow;
    let listener = listener_worker_socket_policy(worker_count, single_flow);
    let upstream = ResolvedUpstreamSocketPlanV1::resolve(
        requested.upstream_request,
        requested.upstream_source_id_request,
        requested.upstream_reply_id_request,
        requested.upstream_proto,
        requested.debug_behavior.force_raw_icmp_wildcard_upstream,
        worker_count,
        single_flow,
    )?;
    if !listener.supports_requested_distribution() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "single-flow with {worker_count} workers requires kernel reuse-port flow affinity on this platform"
            ),
        ));
    }
    if !upstream.worker_policy().supports_requested_distribution() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "shared-flow ICMP with {worker_count} workers requires a platform policy with shared upstream transport identity"
            ),
        ));
    }
    let shared_upstream_identity = upstream
        .worker_policy()
        .shares_icmp_identity()
        .then(|| Arc::new(AuthorityOnceLock::new()));
    Ok(WorkerSocketPolicies {
        listener,
        upstream,
        shared_upstream_identity,
    })
}

fn create_socket_managers(
    requested: cli::RequestedConfig,
    worker_capacity: RuntimeWorkspaceCapacityV1,
    worker_io_lanes: RuntimeWorkspaceCapacityV1,
    policies: &WorkerSocketPolicies,
) -> io::Result<(Arc<RuntimeConfig>, Vec<SocketManager>)> {
    let worker_count = worker_capacity.get();
    if socket_io_owner_lane_count(worker_count) != Some(worker_io_lanes.get()) {
        return Err(io::Error::other(
            "socket I/O lane count differs from checked workspace capacity",
        ));
    }
    let RealizedListenerSocketV1 {
        socket: client_sock,
        logical_local: actual_listen,
        kernel_local: kernel_addr,
        socket_type,
        policy: capability,
    } = make_socket(ListenerSocketRequestV1 {
        bind_addr: requested.listen_request.to_socket_addr(),
        socket_slot: 0,
        generation: 1,
        protocol: requested.listen_proto,
        worker_policy: policies.listener,
        timeout_action: requested.on_timeout,
        debug_unconnected: requested.debug_behavior.client_unconnected,
        allow_debug_kernel_echo_self_handshake: requested
            .debug_behavior
            .icmp_kernel_echo_self_handshake,
    })
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("listener socket setup failed: {error}"),
        )
    })?;
    if let Err(error) = validate_listener_ids(&requested, actual_listen, socket_type, capability) {
        client_sock.terminal_release();
        return Err(error);
    }
    let cfg = match realize_config(requested, actual_listen) {
        Ok(cfg) => Arc::new(cfg),
        Err(error) => {
            client_sock.terminal_release();
            return Err(error);
        }
    };
    let mut managers = Vec::with_capacity(worker_capacity.get());
    let first_manager = create_manager(
        ManagerSocketSetup {
            socket_slot: 0,
            manager_capacity: worker_capacity,
            worker_io_lanes,
            client_sock,
            listen_local_kernel_addr: kernel_addr,
            listen_sock_type: socket_type,
            listen_policy: capability,
        },
        &cfg,
        policies,
    )?;
    managers.push(first_manager);
    for worker_slot in 1..worker_count {
        let socket_slot = u32::try_from(worker_slot)
            .map_err(|_| io::Error::other("worker socket slot exceeds u32"))?;
        let RealizedListenerSocketV1 {
            socket,
            kernel_local: kernel_addr,
            socket_type,
            policy: capability,
            ..
        } = make_socket(ListenerSocketRequestV1 {
            bind_addr: cfg.listen.to_socket_addr(),
            socket_slot,
            generation: 1,
            protocol: cfg.listen_proto,
            worker_policy: policies.listener,
            timeout_action: cfg.on_timeout,
            debug_unconnected: cfg.debug_behavior.client_unconnected,
            allow_debug_kernel_echo_self_handshake: cfg
                .debug_behavior
                .icmp_kernel_echo_self_handshake,
        })?;
        let manager = match create_manager(
            ManagerSocketSetup {
                socket_slot,
                manager_capacity: worker_capacity,
                worker_io_lanes,
                client_sock: socket,
                listen_local_kernel_addr: kernel_addr,
                listen_sock_type: socket_type,
                listen_policy: capability,
            },
            &cfg,
            policies,
        ) {
            Ok(manager) => manager,
            Err(error) => {
                for manager in managers {
                    if manager.retire_control_plane().is_err() {
                        publish_process_fatal_static("bootstrap manager retirement failed");
                    }
                }
                return Err(error);
            }
        };
        managers.push(manager);
    }
    Ok((cfg, managers))
}

fn validate_listener_ids(
    requested: &cli::RequestedConfig,
    actual_listen: endpoint::LogicalEndpoint,
    socket_type: socket2::Type,
    capability: pkthere_socket_policy::v1::ResolvedSocketPolicy,
) -> io::Result<()> {
    if requested.listen_proto == SupportedProtocol::ICMP
        && let cli::IcmpReplyIdRequest::Fixed(source_id) = requested.listener_source_id_request
        && source_id != actual_listen.id()
        && !capability
            .icmp
            .is_some_and(|policy| policy.can_honor_disjoint_ids())
    {
        return Err(io::Error::other(format!(
            "ICMP listener requested independent listen/source ids {} -> {} but socket type {:?} cannot preserve disjoint ICMP ids; use a raw-capable deployment",
            actual_listen.id(),
            source_id,
            socket_type
        )));
    }
    Ok(())
}

struct ManagerSocketSetup {
    socket_slot: u32,
    manager_capacity: RuntimeWorkspaceCapacityV1,
    worker_io_lanes: RuntimeWorkspaceCapacityV1,
    client_sock: net::managed_socket::ManagedSocket,
    listen_local_kernel_addr: std::net::SocketAddr,
    listen_sock_type: socket2::Type,
    listen_policy: pkthere_socket_policy::v1::ResolvedSocketPolicy,
}

fn create_manager(
    setup: ManagerSocketSetup,
    cfg: &RuntimeConfig,
    policies: &WorkerSocketPolicies,
) -> io::Result<SocketManager> {
    let ManagerSocketSetup {
        socket_slot,
        manager_capacity,
        worker_io_lanes,
        client_sock,
        listen_local_kernel_addr,
        listen_sock_type,
        listen_policy,
    } = setup;
    SocketManager::new(SocketManagerInit {
        socket_slot,
        manager_capacity,
        worker_io_lanes,
        client_sock,
        listen_local_filter: cfg.listen,
        listen_local_kernel_addr,
        listen_sock_type,
        listen_target: cfg.listen_str.clone(),
        listen_proto: cfg.listen_proto,
        listen_policy,
        listen_worker_socket_policy: policies.listener,
        listen_debug_unconnected: cfg.debug_behavior.client_unconnected,
        upstream_target: cfg.upstream_str.clone(),
        upstream_plan: policies.upstream.clone(),
        upstream_debug_unconnected: cfg.debug_behavior.upstream_unconnected,
        upstream_icmp_kernel_echo_self_handshake: cfg
            .debug_behavior
            .icmp_kernel_echo_self_handshake,
        shared_upstream_identity: policies.shared_upstream_identity.clone(),
        timeout_act: cfg.on_timeout,
        debug_sockets: cfg.debug_logs.sockets,
    })
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("upstream socket setup failed: {error}"),
        )
    })
}

/// One arena pair per physical flow, with a separate logical worker map. This
/// inventory moves to spawning once; spawning cannot reconstruct arenas from
/// shared flow references. The allocations formerly performed there happen
/// here while the directional constructor permits still exist.
#[must_use = "prepared sequence inventory must transfer to runtime workers"]
pub(super) struct PreparedSequenceInventoryV1 {
    owners: Option<ManuallyDrop<Vec<IcmpSequenceArenaOwnerV1>>>,
    pairs: Option<ManuallyDrop<Vec<[usize; 2]>>>,
}

impl PreparedSequenceInventoryV1 {
    pub(super) fn owners(&self) -> &[IcmpSequenceArenaOwnerV1] {
        self.owners.as_deref().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "prepared sequence inventory lost its owners",
            )
        })
    }

    pub(super) fn pairs(&self) -> &[[usize; 2]] {
        self.pairs.as_deref().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "prepared sequence inventory lost its pair map",
            )
        })
    }

    pub(super) fn into_parts(mut self) -> (Vec<IcmpSequenceArenaOwnerV1>, Vec<[usize; 2]>) {
        let owners = ManuallyDrop::into_inner(self.owners.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "prepared sequence inventory owners were consumed twice",
            )
        }));
        let pairs = ManuallyDrop::into_inner(self.pairs.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "prepared sequence inventory pair map was consumed twice",
            )
        }));
        (owners, pairs)
    }
}

impl Drop for PreparedSequenceInventoryV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-app-runtime-bootstrap-preparedsequenceinventory-drop|drop"]
    fn drop(&mut self) {
        #[cfg(not(test))]
        if self.owners.is_some() || self.pairs.is_some() {
            crate::authority::latch_emergency_failure_code(
                crate::authority::sequence_emergency_failure_code(15),
            );
        }
    }
}

pub(super) fn create_flow_states(
    workspace: &mut RuntimeWorkspacePlanV1,
    handshake_timeout: Duration,
    control_wake: &PendingControlWakeProducerV1,
    deadline_invalidations: &MaintenanceDeadlineInvalidationRegistryV1,
) -> io::Result<(Vec<Arc<FlowRuntimeStateV1>>, PreparedSequenceInventoryV1)> {
    workspace.require_unissued_sequence_inventory()?;
    let worker_count = workspace.worker_pairs;
    let mut states = Vec::new();
    states
        .try_reserve_exact(worker_count)
        .map_err(|_| io::Error::other("could not allocate checked logical flow owners"))?;
    let mut owners = Vec::new();
    owners
        .try_reserve_exact(workspace.sequence_arena_count)
        .map_err(|_| io::Error::other("could not allocate checked sequence arena owners"))?;
    let mut pairs = Vec::new();
    pairs
        .try_reserve_exact(worker_count)
        .map_err(|_| io::Error::other("could not allocate checked sequence pair map"))?;
    for flow_index in 0..workspace.flow_count {
        let [client_dimension, upstream_dimension] = workspace.issue_sequence_arena_pair()?;
        let flow_dimension = workspace.issue_flow_state()?;
        let flow = FlowRuntimeStateV1::with_runtime_workspace_dimensions(
            flow_dimension,
            handshake_timeout,
        );
        flow.install_control_wake(control_wake.clone_for_transfer())
            .map_err(|error| io::Error::other(error.to_string()))?;
        let logical_range = match workspace.worker_flow_mode {
            WorkerFlowMode::SharedFlow => 0..worker_count,
            WorkerFlowMode::SingleFlow => flow_index..flow_index + 1,
        };
        flow.install_maintenance_deadline_invalidation(
            deadline_invalidations
                .producer_for_indices(logical_range.clone())
                .map_err(|error| io::Error::other(error.to_string()))?,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
        let (flow, client, upstream) = FlowSequenceBootstrapV1::new(flow).into_parts();
        let client_index = owners.len();
        owners.push(IcmpSequenceArenaOwnerV1::new_client_from_bootstrap(
            client,
            client_dimension,
        ));
        let upstream_index = owners.len();
        owners.push(IcmpSequenceArenaOwnerV1::new_upstream_from_bootstrap(
            upstream,
            upstream_dimension,
        ));
        for _ in logical_range {
            states.push(clone_shared_owner(&flow));
            pairs.push([client_index, upstream_index]);
        }
    }
    Ok((
        states,
        PreparedSequenceInventoryV1 {
            owners: Some(ManuallyDrop::new(owners)),
            pairs: Some(ManuallyDrop::new(pairs)),
        },
    ))
}

#[cfg(all(test, not(loom), not(miri)))]
mod sequence_inventory_tests {
    use super::PreparedSequenceInventoryV1;
    use crate::allocation_test_support::{count_allocations, count_deallocations};
    use std::mem::ManuallyDrop;

    #[test]
    #[doc = "pkthere-evidence|prepared-sequence-inventory-fixed-abandonment|WORKER-RESOURCE-RETURN-001|production-core|native|app_runtime::bootstrap::sequence_inventory_tests::prepared_sequence_inventory_abandonment_retains_without_heap_work"]
    #[doc = "pkthere-allocation-supplement|prepared-sequence-empty-storage-abandonment-v1"]
    fn prepared_sequence_inventory_abandonment_retains_without_heap_work() {
        let inventory = PreparedSequenceInventoryV1 {
            owners: Some(ManuallyDrop::new(Vec::with_capacity(1))),
            pairs: Some(ManuallyDrop::new(Vec::with_capacity(1))),
        };
        let ((), allocations) = count_allocations(|| drop(inventory));
        assert_eq!(allocations, 0);

        let inventory = PreparedSequenceInventoryV1 {
            owners: Some(ManuallyDrop::new(Vec::with_capacity(1))),
            pairs: Some(ManuallyDrop::new(Vec::with_capacity(1))),
        };
        let ((), deallocations) = count_deallocations(|| drop(inventory));
        assert_eq!(deallocations, 0);

        let inventory = PreparedSequenceInventoryV1 {
            owners: Some(ManuallyDrop::new(Vec::with_capacity(1))),
            pairs: Some(ManuallyDrop::new(Vec::with_capacity(1))),
        };
        let ((owners, pairs), deallocations) = count_deallocations(|| inventory.into_parts());
        assert_eq!(deallocations, 0);
        drop(owners);
        drop(pairs);
    }
}
