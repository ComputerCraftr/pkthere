use super::{
    ClientWorkerContext, FlowClaimTableV1, FlowRuntimeStateV1, IcmpRealtimeScheduleBootstrapV1,
    IcmpSequenceArenaOwnerV1, ResolvedUpstreamSocketPlanV1, RuntimeConfig, SharedUpstreamIdentity,
    SocketManager, SocketManagerInit, Stats, SupportedProtocol, UpstreamWorkerContext,
    WorkerFlowMode, cli, endpoint, listener_worker_socket_policy, make_socket, net, parse_args,
    print_startup, realize_config, run_client_to_upstream_thread, run_upstream_to_client_thread,
};
use crate::authority::AuditDirection::ClientToUpstream;
use crate::authority::AuditDirection::UpstreamToClient;
use crate::authority::AuthorityOnceLock;
use crate::authority::WorkerAuditIdentity;
use crate::authority::clone_shared_owner;
use crate::authority::emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::authority::tags::IdentityAllocation;
use crate::control_plane::ClientFlowTransitionBootstrapV1;
use crate::control_plane::ControlPlaneBootstrapV1;
use crate::control_plane::ControlPlanePreparationV1;
use crate::control_plane::ControlPlaneThreadV1;
use crate::control_plane::DeferredUpstreamControlBootstrapV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::MaintenanceDeadlineUpdateConsumerV1;
use crate::control_plane::PendingControlWakeConsumerV1;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::control_plane::RecoveryPayloadBootstrapV1;
use crate::control_plane::ReplyPayloadBootstrapV1;
use crate::control_plane::RxControlBootstrapV1;
use crate::control_plane::StaleAssociationTransitionBootstrapV1;
use crate::control_plane::SyncPayloadBootstrapV1;
use crate::control_plane::TopologyPreparationThreadV1;
use crate::control_plane::TxPoolControlBootstrapV1;
use crate::control_plane::TxRolloverBootstrapV1;
use crate::control_plane::WorkerSequenceOwnersV1;
use crate::control_plane::WorkerStartupPlanV1;
use crate::control_plane::{
    PendingIcmpDatagramV1, WorkerClientFlowTransitionReadyV1,
    WorkerDeferredUpstreamControlProducerV1, WorkerRecoveryPayloadV1, WorkerReplyPayloadV1,
    WorkerRxControlV1, WorkerStaleAssociationTransitionReadyV1, WorkerTxPoolControlProducerV1,
    WorkerTxRolloverReadyV1,
};
use crate::deferred_observability::DiagnosticCodeV1::RuntimeServing;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Info;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::DiagnosticRuntimeV1;
use crate::deferred_observability::StatsOutputProducerV1;
use crate::deferred_observability::SupervisorDiagnosticsV1;
use crate::deferred_observability::WorkerDiagnosticProducerV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::WorkerFlowCapabilityV1;
use crate::logging::StartupSinkTransactionV1;
use crate::net::icmp_sequence::IcmpSequenceObservationV1;
use crate::net::sock_mgr::SocketObservationConsumerV1;
use crate::net::sock_mgr::SocketObservationCoreOwnerV1;
use crate::net::sock_mgr::SocketObservationProducerV1;
use crate::net::sock_mgr::SocketStateSnapshot;
use crate::runtime_support::SupervisorWakeConsumerV1;
#[cfg(unix)]
use crate::runtime_support::signals::ShutdownSignalTaskV1;
use crate::runtime_support::{
    RuntimeConstructedV1, RuntimeFailure, RuntimeFatalPublisherV1, RuntimeServingV1,
    ShutdownControllerV1, ThreadSupervisorV1, fatal_invariant_or_shutdown_static,
    register_shutdown_controller,
};
use crate::stats::StatsAggregatorBootstrap;
use crate::stats::StatsPrinterInputs;
use crate::stats::StatsRecorder;
use crate::stats::StatsRecorderBootstrapV1;
use crate::worker_support::WorkerSendPublicationControlV1;
use pkthere_socket_policy::v1::ListenerWorkerSocketPolicy;
use std::io;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::Instant;

const MAX_AUTHORITY_LANE_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct AppRuntime {
    #[cfg(unix)]
    signal_task: Option<ShutdownSignalTaskV1>,
    cfg: Arc<RuntimeConfig>,
    workspace: RuntimeWorkspacePlanV1,
    // Bootstrap owns each manager uniquely and transfers the complete vector
    // to the control-plane thread after worker resources are published.  A
    // temporary Arc here previously made the manager appear shareable even
    // though no serving worker is permitted to retain it.
    sock_mgrs: Vec<SocketManager>,
    socket_observations: Vec<SocketStateSnapshot>,
    _socket_observation_owner: Option<SocketObservationCoreOwnerV1>,
    socket_observation_consumer: Option<SocketObservationConsumerV1>,
    stats: Arc<Stats>,
    stats_recorders: StatsRecorderBootstrapV1,
    stats_aggregator: Option<StatsAggregatorBootstrap>,
    observability: ObservabilityRuntimeV1,
    shutdown: Arc<ShutdownControllerV1>,
    fatal_publisher: RuntimeFatalPublisherV1,
    supervisor_wake: Option<SupervisorWakeConsumerV1>,
    flow_states: Vec<Arc<FlowRuntimeStateV1>>,
    sequence_bootstrap: Option<PreparedSequenceInventoryV1>,
    flow_claims: Option<FlowClaimTableV1>,
    global_sync_schedules: Option<IcmpRealtimeScheduleBootstrapV1>,
    startup: Option<RuntimeConstructedV1>,
    control: ControlRuntimeV1,
    #[cfg(all(test, not(loom), not(miri)))]
    client_startup_publication_fault: Option<ClientStartupPublicationFaultV1>,
    #[cfg(all(test, not(loom), not(miri)))]
    consumed_client_startup_publication_fault: Option<ConsumedClientStartupPublicationFaultV1>,
}

#[cfg(all(test, not(loom), not(miri)))]
#[must_use = "client startup fault must be consumed by the exact prepared worker"]
struct ClientStartupPublicationFaultV1;

#[cfg(all(test, not(loom), not(miri)))]
struct ConsumedClientStartupPublicationFaultV1;

struct ObservabilityRuntimeV1 {
    diagnostics: Option<DiagnosticRuntimeV1>,
    supervisor: Option<SupervisorDiagnosticsV1>,
    stats_output: Option<StatsOutputProducerV1>,
    startup_sink: Option<StartupSinkTransactionV1>,
}

struct ControlRuntimeV1 {
    socket_observation_producer: Option<SocketObservationProducerV1>,
    preparation: Option<ControlPlanePreparationV1>,
    topology_preparation: Option<TopologyPreparationThreadV1>,
    client_flow: ClientFlowTransitionBootstrapV1,
    stale_association: StaleAssociationTransitionBootstrapV1,
    deferred_upstream_control: DeferredUpstreamControlBootstrapV1,
    tx_pool_control: TxPoolControlBootstrapV1,
    tx_rollover: TxRolloverBootstrapV1,
    sync_payload: SyncPayloadBootstrapV1,
    recovery_payload: RecoveryPayloadBootstrapV1,
    reply_payload: ReplyPayloadBootstrapV1,
    rx_control: RxControlBootstrapV1,
    wake: Option<PendingControlWakeConsumerV1>,
    deadline_updates: Option<MaintenanceDeadlineUpdateConsumerV1>,
    wake_producer: PendingControlWakeProducerV1,
    worker_send_publications: Vec<Option<WorkerSendPublicationControlV1>>,
}

impl ControlRuntimeV1 {
    fn validate_control_plane_transfer(&self) -> io::Result<()> {
        self.client_flow
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.stale_association
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.deferred_upstream_control
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.tx_pool_control
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.tx_rollover
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.sync_payload
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.recovery_payload
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.reply_payload
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.rx_control
            .validate_control_plane_transfer()
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(())
    }
}

impl AppRuntime {
    fn terminal_release_after_supervision(mut self) {
        self.stats_recorders.terminal_release();
        if let Some(producer) = self.control.socket_observation_producer.take() {
            producer.terminal_release();
        }
        if let Some(consumer) = self.socket_observation_consumer.take() {
            consumer.terminal_release();
        }
        if let Some(owner) = self._socket_observation_owner.take() {
            owner.terminal_release();
        }
        match Arc::try_unwrap(self.stats) {
            Ok(stats) => stats.terminal_release(),
            Err(shared) => {
                std::mem::forget(shared);
                #[cfg(not(test))]
                latch_emergency_failure_code(stats_emergency_failure_code(4));
            }
        }
    }
}

struct WorkerSocketPolicies {
    listener: ListenerWorkerSocketPolicy,
    upstream: ResolvedUpstreamSocketPlanV1,
    shared_upstream_identity:
        Option<Arc<AuthorityOnceLock<IdentityAllocation, SharedUpstreamIdentity>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WorkerPairThreadIds {
    client: usize,
    upstream: usize,
}

impl WorkerPairThreadIds {
    fn checked(pair: usize) -> io::Result<Self> {
        let client = pair
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("client worker id exceeds usize"))?;
        let upstream = client
            .checked_add(1)
            .ok_or_else(|| io::Error::other("upstream worker id exceeds usize"))?;
        Ok(Self { client, upstream })
    }
}

/// Exact worker-side authorities extracted before a client thread exists.
/// Every normal preparation failure consumes this aggregate so an earlier
/// successful extraction cannot fall through an armed owner destructor.
#[must_use = "client worker preparation must spawn or cancel every extracted owner"]
struct ClientWorkerPrestartOwnersV1 {
    stats: Option<StatsRecorder>,
    diagnostics: Option<WorkerDiagnosticProducerV1>,
    client_flow: Option<WorkerClientFlowTransitionReadyV1>,
    stale_association: Option<WorkerStaleAssociationTransitionReadyV1>,
    deferred_upstream: Option<WorkerDeferredUpstreamControlProducerV1>,
    tx_pool: Option<WorkerTxPoolControlProducerV1>,
    tx_rollover: Option<WorkerTxRolloverReadyV1>,
    sync_payload: Option<PendingIcmpDatagramV1>,
    recovery_payload: Option<WorkerRecoveryPayloadV1>,
    rx_control: Option<WorkerRxControlV1>,
    reply_payload: Option<WorkerReplyPayloadV1>,
    readiness: Option<crate::runtime_support::WorkerBootstrapTokenV1>,
    sync_schedule: Option<crate::worker_support::IcmpUnstartedScheduleV1>,
}

impl ClientWorkerPrestartOwnersV1 {
    const fn empty() -> Self {
        Self {
            stats: None,
            diagnostics: None,
            client_flow: None,
            stale_association: None,
            deferred_upstream: None,
            tx_pool: None,
            tx_rollover: None,
            sync_payload: None,
            recovery_payload: None,
            rx_control: None,
            reply_payload: None,
            readiness: None,
            sync_schedule: None,
        }
    }

    fn extract(
        &mut self,
        runtime: &mut AppRuntime,
        worker_id: usize,
        pair: usize,
        audit_identity: WorkerAuditIdentity,
        flow_state: &Arc<FlowRuntimeStateV1>,
    ) -> io::Result<()> {
        self.stats = Some(
            runtime
                .stats
                .take_recorder(&mut runtime.stats_recorders, worker_id)
                .map_err(|error| io::Error::other(error.to_string()))?,
        );
        self.diagnostics = Some(
            runtime
                .observability
                .diagnostics
                .as_mut()
                .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
                .take_worker(worker_id)?,
        );
        self.client_flow = Some(
            runtime
                .control
                .client_flow
                .take_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.stale_association = Some(
            runtime
                .control
                .stale_association
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.deferred_upstream = Some(
            runtime
                .control
                .deferred_upstream_control
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.tx_pool = Some(
            runtime
                .control
                .tx_pool_control
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?
                .bind_flow_owner(clone_shared_owner(flow_state)),
        );
        self.tx_rollover = Some(
            runtime
                .control
                .tx_rollover
                .take_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.sync_payload = Some(
            runtime
                .control
                .sync_payload
                .take_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.recovery_payload = Some(
            runtime
                .control
                .recovery_payload
                .take_client_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.rx_control = Some(
            runtime
                .control
                .rx_control
                .take_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.reply_payload = Some(
            runtime
                .control
                .reply_payload
                .take_worker(pair)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.sync_schedule = runtime
            .global_sync_schedules
            .as_mut()
            .map(|schedules| schedules.take_worker(pair))
            .transpose()
            .map_err(|error| io::Error::other(format!("ICMP realtime schedule: {error:?}")))?;
        self.readiness = Some(
            runtime
                .startup
                .as_mut()
                .ok_or_else(|| io::Error::other("runtime startup authority is unavailable"))?
                .take_worker(audit_identity)
                .map_err(|error| io::Error::other(error.to_string()))?,
        );
        Ok(())
    }

    fn cancel(mut self, primary: io::Error) -> io::Result<()> {
        let mut cleanup_failure = None;
        if let Some(sync_payload) = self.sync_payload.take()
            && let Err(error) = sync_payload.cancel_before_worker_start()
        {
            cleanup_failure = Some(error);
        }
        if let Some(rx_control) = self.rx_control.take()
            && let Some(payload) = rx_control.terminal_release()
            && let Some(stats) = self.stats.as_mut()
        {
            payload.bind_retire_without_send(stats).terminalize();
        }
        if let Some(owner) = self.client_flow.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.stale_association.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.deferred_upstream.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.tx_pool.take()
            && let Err(error) = owner.terminal_release()
        {
            cleanup_failure.get_or_insert(error);
        }
        if let Some(owner) = self.tx_rollover.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.recovery_payload.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.reply_payload.take() {
            owner.terminal_release();
        }
        if let Some(readiness) = self.readiness.take() {
            readiness.cancel_before_start();
        }
        if let Some(diagnostics) = self.diagnostics.take() {
            diagnostics.seal();
        }
        drop(self.sync_schedule.take());
        if let Some(stats) = self.stats.take()
            && let Err(error) = stats.cancel_before_start()
        {
            cleanup_failure.get_or_insert(error);
        }
        match cleanup_failure {
            Some(cleanup) => Err(io::Error::other(format!(
                "{primary}; client worker pre-start cancellation failed: {cleanup}"
            ))),
            None => Err(primary),
        }
    }
}

#[must_use = "upstream worker preparation must spawn or cancel every extracted owner"]
struct UpstreamWorkerPrestartOwnersV1 {
    stats: Option<StatsRecorder>,
    diagnostics: Option<WorkerDiagnosticProducerV1>,
    stale_association: Option<WorkerStaleAssociationTransitionReadyV1>,
    deferred_upstream: Option<WorkerDeferredUpstreamControlProducerV1>,
    tx_pool: Option<WorkerTxPoolControlProducerV1>,
    readiness: Option<crate::runtime_support::WorkerBootstrapTokenV1>,
}

impl UpstreamWorkerPrestartOwnersV1 {
    const fn empty() -> Self {
        Self {
            stats: None,
            diagnostics: None,
            stale_association: None,
            deferred_upstream: None,
            tx_pool: None,
            readiness: None,
        }
    }

    fn extract(
        &mut self,
        runtime: &mut AppRuntime,
        worker_id: usize,
        audit_identity: WorkerAuditIdentity,
        flow_state: &Arc<FlowRuntimeStateV1>,
    ) -> io::Result<()> {
        self.stats = Some(
            runtime
                .stats
                .take_recorder(&mut runtime.stats_recorders, worker_id)
                .map_err(|error| io::Error::other(error.to_string()))?,
        );
        self.diagnostics = Some(
            runtime
                .observability
                .diagnostics
                .as_mut()
                .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
                .take_worker(worker_id)?,
        );
        self.stale_association = Some(
            runtime
                .control
                .stale_association
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.deferred_upstream = Some(
            runtime
                .control
                .deferred_upstream_control
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?,
        );
        self.tx_pool = Some(
            runtime
                .control
                .tx_pool_control
                .take_worker(worker_id)
                .map_err(|error| io::Error::other(format!("{error:?}")))?
                .bind_flow_owner(clone_shared_owner(flow_state)),
        );
        self.readiness = Some(
            runtime
                .startup
                .as_mut()
                .ok_or_else(|| io::Error::other("runtime startup authority is unavailable"))?
                .take_worker(audit_identity)
                .map_err(|error| io::Error::other(error.to_string()))?,
        );
        Ok(())
    }

    fn cancel(mut self, primary: io::Error) -> io::Result<()> {
        let mut cleanup_failure = None;
        if let Some(owner) = self.stale_association.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.deferred_upstream.take() {
            owner.terminal_release();
        }
        if let Some(owner) = self.tx_pool.take()
            && let Err(error) = owner.terminal_release()
        {
            cleanup_failure = Some(error);
        }
        if let Some(readiness) = self.readiness.take() {
            readiness.cancel_before_start();
        }
        if let Some(diagnostics) = self.diagnostics.take() {
            diagnostics.seal();
        }
        if let Some(stats) = self.stats.take()
            && let Err(error) = stats.cancel_before_start()
        {
            cleanup_failure.get_or_insert(error);
        }
        match cleanup_failure {
            Some(cleanup) => Err(io::Error::other(format!(
                "{primary}; upstream worker pre-start cancellation failed: {cleanup}"
            ))),
            None => Err(primary),
        }
    }
}

mod bootstrap;
use bootstrap::PreparedSequenceInventoryV1;
pub(super) use bootstrap::initialize;
#[cfg(test)]
use bootstrap::validate_authority_lane_capacity;
mod workspace;
use crate::worker_support::SyncCustodyBootstrapV1;
pub(crate) use workspace::ClientFlowWorkspaceDimensionV1;
pub(crate) use workspace::ControlDeadlineWorkspaceDimensionV1;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use workspace::ControlLaneWorkspaceDimensionsV1;
pub(crate) use workspace::ControlManagerWorkspaceDimensionV1;
pub(crate) use workspace::DiagnosticCorrelationDimensionV1;
pub(crate) use workspace::DiagnosticWorkspaceDimensionV1;
pub(crate) use workspace::FlowRuntimeAllocationDimensionV1;
pub(crate) use workspace::ReadinessWorkspaceDimensionV1;
pub(crate) use workspace::RelayReplyAllocationDimensionV1;
pub(crate) use workspace::RuntimeWorkspaceCapacityV1;
use workspace::RuntimeWorkspacePlanV1;
pub(crate) use workspace::SequenceArenaDimensionV1;
pub(crate) use workspace::SequenceControlWorkspaceDimensionV1;
pub(crate) use workspace::ShutdownWorkspaceDimensionV1;
pub(crate) use workspace::SupervisorInventoryDimensionV1;
pub(crate) use workspace::SyncCustodyWorkspaceDimensionV1;
pub(crate) use workspace::{
    ClientFlowLaneDimensionV1, DeferredUpstreamLaneDimensionV1, RxControlLaneDimensionV1,
    StaleAssociationLaneDimensionV1, TxPoolLaneDimensionV1,
};
pub(crate) use workspace::{ControlBitmapAllocationDimensionV1, ControlSendAllocationDimensionV1};
pub(crate) use workspace::{ReceiveBufferDimensionV1, ReceiveWorkspaceDimensionV1};
pub(crate) use workspace::{
    SessionPoolRxAllocationDimensionV1, SessionPoolTxAllocationDimensionV1,
};
pub(crate) use workspace::{StatsCollectorDimensionV1, StatsWorkspaceDimensionV1};

pub(super) struct RuntimeThreads {
    supervisor: ThreadSupervisorV1,
    _serving: RuntimeServingV1,
}

mod process_finality;
mod tasks;
#[cfg(test)]
pub(crate) use process_finality::RetiredRuntimeEvidenceV1;
use process_finality::RuntimeShutdownTransactionV1;
use tasks::PreparedClientWorkerTaskInputsV1;
pub(crate) use tasks::{
    ClientWorkerTaskV1, DiagnosticPrinterTaskV1, ReturnedWorkerResourcesV1, ReturnedWorkerTaskV1,
    StatsPrinterTaskV1, UpstreamWorkerTaskV1,
};

pub(super) fn spawn_threads(
    runtime: &mut AppRuntime,
    t_start: Instant,
) -> io::Result<RuntimeThreads> {
    let wake = runtime
        .supervisor_wake
        .take()
        .ok_or_else(|| io::Error::other("supervisor wake consumer was already consumed"))?;
    let mut supervisor = ThreadSupervisorV1::new(clone_shared_owner(&runtime.shutdown), wake);
    supervisor.reserve_runtime_capacity(runtime.workspace.issue_supervisor_inventory()?)?;
    supervisor.install_process_deadline()?;
    let mut managers = std::mem::take(&mut runtime.sock_mgrs);
    let sequence_inventory = runtime
        .sequence_bootstrap
        .take()
        .ok_or_else(|| io::Error::other("flow sequence bootstrap was already consumed"))?;
    let sequence_states = runtime
        .workspace
        .issue_sequence_observations()?
        .collect(sequence_inventory.owners(), sequence_inventory.pairs())?;
    let startup = (|| -> io::Result<RuntimeServingV1> {
        #[cfg(unix)]
        supervisor
            .bind_signal_handler(
                runtime
                    .signal_task
                    .take()
                    .ok_or_else(|| io::Error::other("signal task was already consumed"))?,
            )
            .spawn()?;
        spawn_diagnostic_printer(&mut supervisor, runtime)?;
        for (idx, manager) in managers.iter_mut().enumerate() {
            let [client_index, upstream_index] = *sequence_inventory
                .pairs()
                .get(idx)
                .ok_or_else(|| io::Error::other("worker sequence ownership is missing"))?;
            let client_state = sequence_inventory
                .owners()
                .get(client_index)
                .ok_or_else(|| io::Error::other("client sequence owner is missing"))?;
            let upstream_state = sequence_inventory
                .owners()
                .get(upstream_index)
                .ok_or_else(|| io::Error::other("upstream sequence owner is missing"))?;
            prepare_client_worker(
                runtime,
                &mut supervisor,
                t_start,
                idx,
                manager,
                client_state,
                upstream_state,
            )?;
            prepare_upstream_worker(
                runtime,
                &mut supervisor,
                t_start,
                idx,
                manager,
                client_state,
                upstream_state,
            )?;
        }
        let (sequence_owners, sequence_pairs) = sequence_inventory.into_parts();
        prepare_control_plane(
            runtime,
            &mut supervisor,
            managers,
            sequence_owners,
            sequence_pairs,
        )?;
        let workers_spawned = runtime
            .startup
            .take()
            .ok_or_else(|| io::Error::other("runtime startup authority was already consumed"))?
            .workers_spawned()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let all_workers_ready = workers_spawned
            .wait(&runtime.shutdown)
            .map_err(|error| io::Error::other(error.to_string()))?;
        // Watchdog and re-resolution work is meaningful only after every
        // forwarding worker owns its initialized polling resources. Starting
        // either background lifecycle earlier can publish shutdown while the
        // runtime is still establishing its readiness barrier.
        prepare_background_thread(runtime, &mut supervisor)?;
        let serving = all_workers_ready
            .serve(&runtime.shutdown)
            .map_err(|error| io::Error::other(error.to_string()))?;
        if let Some(stats_task) = prepare_stats_task(runtime, sequence_states, t_start)? {
            supervisor.bind_prepared_stats_printer(stats_task).spawn()?;
        }
        {
            let diagnostics = runtime
                .observability
                .supervisor
                .as_mut()
                .ok_or_else(|| io::Error::other("supervisor diagnostics are unavailable"))?;
            let mut serving_record = DiagnosticRecordV1::worker(
                Info,
                RuntimeServing,
                usize::MAX,
                DiagnosticDirectionV1::None,
            );
            serving_record.values[0] =
                u64::try_from(serving.expected_workers()).unwrap_or(u64::MAX);
            diagnostics
                .try_publish(serving_record)
                .discard_observational();
            let startup_snapshot = *runtime
                .socket_observations
                .first()
                .ok_or_else(|| io::Error::other("runtime has no socket observation"))?;
            print_startup(&runtime.cfg, startup_snapshot, diagnostics)?;
        }
        let diagnostics = runtime
            .observability
            .supervisor
            .take()
            .ok_or_else(|| io::Error::other("supervisor diagnostics are unavailable"))?;
        supervisor.install_diagnostics(diagnostics)?;
        runtime
            .observability
            .diagnostics
            .take()
            .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
            .seal_unclaimed()?;
        Ok(serving)
    })();
    let serving = match startup {
        Ok(startup) => startup,
        Err(error) => {
            #[cfg(all(test, not(loom), not(miri)))]
            if runtime
                .consumed_client_startup_publication_fault
                .take()
                .is_some()
            {
                assert!(
                    matches!(
                        runtime.shutdown.primary_fatal_outcome(),
                        Some(crate::runtime_support::ThreadOutcome::Failed(failure))
                            if failure.message.as_str() == "client worker initialization failed"
                    ),
                    "faulted populated client worker did not publish its exact causal failure"
                );
                eprintln!("pkthere-populated-client-startup-failure-observed");
                crate::runtime_support::process_deadline_fault_reached_for_test();
            }
            if let Some(diagnostics) = runtime.observability.supervisor.take()
                && supervisor.install_diagnostics(diagnostics).is_err()
            {
                runtime.fatal_publisher.publish_failure_static(
                    "startup cleanup could not transfer supervisor diagnostics",
                );
            }
            if let Some(diagnostics) = runtime.observability.diagnostics.take()
                && diagnostics.seal_unclaimed().is_err()
            {
                runtime
                    .fatal_publisher
                    .publish_failure_static("startup cleanup could not seal unclaimed diagnostics");
            }
            runtime
                .fatal_publisher
                .publish_failure_message(format_args!(
                    "thread startup failed after partial initialization: {error}"
                ));
            supervisor.finish_failed_startup();
        }
    };
    Ok(RuntimeThreads {
        supervisor,
        _serving: serving,
    })
}

fn prepare_client_worker(
    runtime: &mut AppRuntime,
    supervisor: &mut ThreadSupervisorV1,
    t_start: Instant,
    idx: usize,
    manager: &mut SocketManager,
    client_state: &IcmpSequenceArenaOwnerV1,
    upstream_state: &IcmpSequenceArenaOwnerV1,
) -> io::Result<()> {
    let worker_id = WorkerPairThreadIds::checked(idx)?.client;
    let task_dimension = runtime.workspace.issue_client_task()?;
    let sync_custody_storage =
        SyncCustodyBootstrapV1::from_workspace(runtime.workspace.issue_sync_custody_dimension()?)?;
    let cfg = clone_shared_owner(&runtime.cfg);
    let flow_state = runtime
        .flow_states
        .get(idx)
        .map(clone_shared_owner)
        .ok_or_else(|| io::Error::other("client worker has no matching flow state"))?;
    let stop = runtime.shutdown.stop_view();
    let flow_lane = FlowReaderLane::for_worker(worker_id, runtime.cfg.worker_flow_mode);
    let audit_identity = WorkerAuditIdentity {
        worker: idx,
        direction: ClientToUpstream,
    };
    let receive_dimension = runtime.workspace.issue_receive_dimension()?;
    if runtime
        .control
        .worker_send_publications
        .get(worker_id)
        .is_none()
    {
        return Err(io::Error::other(
            "client worker send-publication slot is missing",
        ));
    }
    let mut owners = ClientWorkerPrestartOwnersV1::empty();
    if let Err(error) = owners.extract(runtime, worker_id, idx, audit_identity, &flow_state) {
        sync_custody_storage.cancel_empty();
        return owners.cancel(error);
    }
    let startup_result =
        WorkerSequenceOwnersV1::bind(&flow_state, client_state, upstream_state, flow_lane)
            .map_err(|error| io::Error::other(error.to_string()))
            .and_then(|owners| {
                owners
                    .bind_client_startup(
                        manager,
                        WorkerStartupPlanV1::new(worker_id, runtime.cfg.workers, receive_dimension),
                        runtime.control.wake_producer.clone_for_transfer(),
                    )
                    .execute()
            });
    let (startup, send_publication) = match startup_result {
        Ok(startup) => startup,
        Err(error) => {
            sync_custody_storage.cancel_empty();
            return owners.cancel(error);
        }
    };
    #[cfg(all(test, not(loom), not(miri)))]
    let startup = if idx == 0 {
        match runtime.client_startup_publication_fault.take() {
            Some(_fault) => {
                runtime.consumed_client_startup_publication_fault =
                    Some(ConsumedClientStartupPublicationFaultV1);
                startup.with_closed_publication_for_fault_test()
            }
            None => startup,
        }
    } else {
        startup
    };
    *runtime
        .control
        .worker_send_publications
        .get_mut(worker_id)
        .unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "preflighted client worker send-publication slot disappeared",
            )
        }) = Some(send_publication);
    let task = task_dimension.allocate(ClientWorkerTaskV1::from_prepared(
        PreparedClientWorkerTaskInputsV1 {
            stats: Box::new(owners.stats.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost statistics",
                )
            })),
            t_start,
            cfg,
            worker_id,
            flow_lane,
            runtime: tasks::WorkerTaskRuntimeRetentionV1::new(
                WorkerFlowCapabilityV1::mint(&flow_state),
                stop,
            ),
            sync_schedule: owners.sync_schedule.take(),
            sync_custody_storage,
            sequence_anchor: upstream_state.worker_capability(),
            worker_pair_id: idx,
            startup,
            readiness: owners.readiness.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost readiness",
                )
            }),
            client_flow_transitions: owners.client_flow.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost flow transition",
                )
            }),
            stale_association_transitions: owners.stale_association.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost stale transition",
                )
            }),
            deferred_upstream_control: owners.deferred_upstream.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost deferred control",
                )
            }),
            tx_pool_control: owners.tx_pool.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost pool control",
                )
            }),
            tx_rollover: owners.tx_rollover.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost rollover",
                )
            }),
            sync_payload: owners.sync_payload.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost synchronized payload",
                )
            }),
            recovery_payload: owners.recovery_payload.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost recovery payload",
                )
            }),
            rx_control: owners.rx_control.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost receive control",
                )
            }),
            reply_payload: owners.reply_payload.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client pre-start owner lost reply payload",
                )
            }),
        },
    ));
    let diagnostic_producer = owners.diagnostics.take().unwrap_or_else(|| {
        crate::runtime_support::fatal_invariant_or_shutdown_static(
            "client pre-start owner lost diagnostics",
        )
    });
    supervisor
        .bind_prepared_client_worker(
            format!("client-worker-{idx}"),
            idx,
            Box::new(diagnostic_producer),
            task,
        )
        .spawn()
}

fn prepare_upstream_worker(
    runtime: &mut AppRuntime,
    supervisor: &mut ThreadSupervisorV1,
    t_start: Instant,
    idx: usize,
    manager: &mut SocketManager,
    client_state: &IcmpSequenceArenaOwnerV1,
    upstream_state: &IcmpSequenceArenaOwnerV1,
) -> io::Result<()> {
    let worker_id = WorkerPairThreadIds::checked(idx)?.upstream;
    let task_dimension = runtime.workspace.issue_upstream_task()?;
    let cfg = clone_shared_owner(&runtime.cfg);
    let flow_state = runtime
        .flow_states
        .get(idx)
        .map(clone_shared_owner)
        .ok_or_else(|| io::Error::other("upstream worker has no matching flow state"))?;
    let stop = runtime.shutdown.stop_view();
    let flow_lane = FlowReaderLane::for_worker(worker_id, runtime.cfg.worker_flow_mode);
    let audit_identity = WorkerAuditIdentity {
        worker: idx,
        direction: UpstreamToClient,
    };
    let receive_dimension = runtime.workspace.issue_receive_dimension()?;
    if runtime
        .control
        .worker_send_publications
        .get(worker_id)
        .is_none()
    {
        return Err(io::Error::other(
            "upstream worker send-publication slot is missing",
        ));
    }
    let mut owners = UpstreamWorkerPrestartOwnersV1::empty();
    if let Err(error) = owners.extract(runtime, worker_id, audit_identity, &flow_state) {
        return owners.cancel(error);
    }
    let startup_result =
        WorkerSequenceOwnersV1::bind(&flow_state, client_state, upstream_state, flow_lane)
            .map_err(|error| io::Error::other(error.to_string()))
            .and_then(|owners| {
                owners
                    .bind_upstream_startup(
                        manager,
                        WorkerStartupPlanV1::new(worker_id, runtime.cfg.workers, receive_dimension),
                        runtime.control.wake_producer.clone_for_transfer(),
                    )
                    .execute()
                    .map_err(|error| io::Error::other(error.to_string()))
            });
    let (startup, send_publication) = match startup_result {
        Ok(startup) => startup,
        Err(error) => return owners.cancel(error),
    };
    *runtime
        .control
        .worker_send_publications
        .get_mut(worker_id)
        .unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "preflighted upstream worker send-publication slot disappeared",
            )
        }) = Some(send_publication);
    let task = task_dimension.allocate(UpstreamWorkerTaskV1 {
        body: ManuallyDrop::new(tasks::UpstreamWorkerTaskBodyV1 {
            stats: ManuallyDrop::new(Box::new(owners.stats.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "upstream pre-start owner lost statistics",
                )
            }))),
            t_start,
            cfg: ManuallyDrop::new(cfg),
            worker_id,
            worker_pair_id: idx,
            flow_lane,
            runtime: tasks::WorkerTaskRuntimeRetentionV1::new(
                WorkerFlowCapabilityV1::mint(&flow_state),
                stop,
            ),
            startup,
            readiness: owners.readiness.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "upstream pre-start owner lost readiness",
                )
            }),
            stale_association_transitions: owners.stale_association.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "upstream pre-start owner lost stale transition",
                )
            }),
            deferred_upstream_control: owners.deferred_upstream.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "upstream pre-start owner lost deferred control",
                )
            }),
            tx_pool_control: owners.tx_pool.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "upstream pre-start owner lost pool control",
                )
            }),
        }),
    });
    let diagnostic_producer = owners.diagnostics.take().unwrap_or_else(|| {
        crate::runtime_support::fatal_invariant_or_shutdown_static(
            "upstream pre-start owner lost diagnostics",
        )
    });
    supervisor
        .bind_prepared_upstream_worker(
            format!("upstream-worker-{idx}"),
            idx,
            Box::new(diagnostic_producer),
            task,
        )
        .spawn()
}

fn spawn_diagnostic_printer(
    supervisor: &mut ThreadSupervisorV1,
    runtime: &mut AppRuntime,
) -> io::Result<()> {
    let task_dimension = runtime.workspace.issue_diagnostic_task()?;
    if runtime.observability.startup_sink.is_none() {
        return Err(io::Error::other("startup sink was already transferred"));
    }
    let consumer = runtime
        .observability
        .diagnostics
        .as_mut()
        .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
        .take_consumer()?;
    let Some(startup_sink) = runtime.observability.startup_sink.take() else {
        consumer.cancel_before_start();
        return Err(io::Error::other("startup sink was already transferred"));
    };
    let (printer, ready_wait) = startup_sink.prepare();
    if let Err(error) = supervisor
        .bind_diagnostic_printer(
            task_dimension.allocate(DiagnosticPrinterTaskV1 { printer, consumer }),
        )
        .spawn()
    {
        ready_wait.cancel_before_start();
        return Err(error);
    }
    ready_wait.wait()?;
    if let Some(diagnostics) = runtime.observability.supervisor.as_mut() {
        diagnostics.flush_startup_records();
    }
    Ok(())
}

fn prepare_control_plane(
    runtime: &mut AppRuntime,
    supervisor: &mut ThreadSupervisorV1,
    managers: Vec<SocketManager>,
    sequence_owners: Vec<IcmpSequenceArenaOwnerV1>,
    sequence_pairs: Vec<[usize; 2]>,
) -> io::Result<()> {
    let manager_dimension = runtime.workspace.issue_control_manager_dimension()?;
    let deadline_dimension = runtime.workspace.issue_control_deadline_dimension()?;
    let sequence_dimension = runtime.workspace.issue_sequence_control()?;
    runtime.control.validate_control_plane_transfer()?;
    if runtime.startup.is_none()
        || runtime.observability.diagnostics.is_none()
        || runtime.control.wake.is_none()
        || runtime.control.deadline_updates.is_none()
    {
        return Err(io::Error::other(
            "control-plane pre-start owner set is incomplete",
        ));
    }
    runtime
        .startup
        .as_ref()
        .unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "preflighted runtime startup authority disappeared",
            )
        })
        .validate_control_plane_transfer()
        .map_err(|error| io::Error::other(error.to_string()))?;
    runtime
        .observability
        .diagnostics
        .as_ref()
        .unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "preflighted diagnostic runtime disappeared",
            )
        })
        .validate_auxiliary_transfer(0)?;
    let cfg = clone_shared_owner(&runtime.cfg);
    let states = runtime.flow_states.clone();
    let sequences = IcmpSequenceControlOwnersV1::from_workspace(
        sequence_dimension,
        sequence_owners,
        sequence_pairs,
    )
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let socket_observation_producer = runtime.control.socket_observation_producer.take();
    let shutdown = clone_shared_owner(&runtime.shutdown);
    let flow_claims = runtime.flow_claims.take();
    let readiness = ManuallyDrop::new(
        runtime
            .startup
            .as_mut()
            .ok_or_else(|| io::Error::other("runtime startup authority is unavailable"))?
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted control-plane readiness disappeared",
                )
            }),
    );
    let control_diagnostics = ManuallyDrop::new(
        runtime
            .observability
            .diagnostics
            .as_mut()
            .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
            .take_auxiliary(0)
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted control-plane diagnostics disappeared",
                )
            }),
    );
    let client_flow_transitions = ManuallyDrop::new(
        runtime
            .control
            .client_flow
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted client-flow control owner disappeared",
                )
            }),
    );
    let stale_association_transitions = ManuallyDrop::new(
        runtime
            .control
            .stale_association
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted stale-association control owner disappeared",
                )
            }),
    );
    let deferred_upstream_controls = ManuallyDrop::new(
        runtime
            .control
            .deferred_upstream_control
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted deferred upstream control owner disappeared",
                )
            }),
    );
    let tx_pool_controls = ManuallyDrop::new(
        runtime
            .control
            .tx_pool_control
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted Tx-pool control owner disappeared",
                )
            }),
    );
    let tx_rollovers = ManuallyDrop::new(
        runtime
            .control
            .tx_rollover
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted Tx-rollover control owner disappeared",
                )
            }),
    );
    let sync_payloads = ManuallyDrop::new(
        runtime
            .control
            .sync_payload
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted sync-payload control owner disappeared",
                )
            }),
    );
    let recovery_payloads = ManuallyDrop::new(
        runtime
            .control
            .recovery_payload
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted recovery-payload control owner disappeared",
                )
            }),
    );
    let reply_payloads = ManuallyDrop::new(
        runtime
            .control
            .reply_payload
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted reply-payload control owner disappeared",
                )
            }),
    );
    let rx_controls = ManuallyDrop::new(
        runtime
            .control
            .rx_control
            .take_control_plane()
            .unwrap_or_else(|_| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "preflighted Rx-control owner disappeared",
                )
            }),
    );
    let wake = ManuallyDrop::new(runtime.control.wake.take().unwrap_or_else(|| {
        crate::runtime_support::fatal_invariant_or_shutdown_static(
            "preflighted control-plane wake disappeared",
        )
    }));
    let deadline_updates =
        ManuallyDrop::new(runtime.control.deadline_updates.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "preflighted control-plane deadline updates disappeared",
            )
        }));
    let control = ControlPlaneThreadV1::new(ControlPlaneBootstrapV1 {
        manager_dimension,
        deadline_dimension,
        cfg,
        managers,
        socket_observations: socket_observation_producer,
        flows: states,
        sequences,
        flow_claims,
        shutdown,
        readiness: ManuallyDrop::into_inner(readiness),
        preparation: runtime.control.preparation.take(),
        client_flow_transitions: ManuallyDrop::into_inner(client_flow_transitions),
        stale_association_transitions: ManuallyDrop::into_inner(stale_association_transitions),
        deferred_upstream_controls: ManuallyDrop::into_inner(deferred_upstream_controls),
        tx_pool_controls: ManuallyDrop::into_inner(tx_pool_controls),
        tx_rollovers: ManuallyDrop::into_inner(tx_rollovers),
        sync_payloads: ManuallyDrop::into_inner(sync_payloads),
        recovery_payloads: ManuallyDrop::into_inner(recovery_payloads),
        reply_payloads: ManuallyDrop::into_inner(reply_payloads),
        rx_controls: ManuallyDrop::into_inner(rx_controls),
        wake: ManuallyDrop::into_inner(wake),
        deadline_updates: ManuallyDrop::into_inner(deadline_updates),
        worker_send_publications: std::mem::take(&mut runtime.control.worker_send_publications),
    })
    .map_err(|error| io::Error::other(format!("{error:?}")))?;
    supervisor
        .bind_prepared_control_plane(
            Box::new(control),
            Box::new(ManuallyDrop::into_inner(control_diagnostics)),
        )
        .spawn()
}

fn prepare_background_thread(
    runtime: &mut AppRuntime,
    supervisor: &mut ThreadSupervisorV1,
) -> io::Result<()> {
    if let Some(preparation) = runtime.control.topology_preparation.take() {
        let preparation_diagnostics = runtime
            .observability
            .diagnostics
            .as_mut()
            .ok_or_else(|| io::Error::other("diagnostic runtime is unavailable"))?
            .take_auxiliary(1)?;
        return supervisor
            .bind_prepared_topology_preparation(
                Box::new(preparation),
                Box::new(preparation_diagnostics),
            )
            .spawn();
    }
    Ok(())
}

fn prepare_stats_task(
    runtime: &mut AppRuntime,
    sequence_states: Vec<IcmpSequenceObservationV1>,
    t_start: Instant,
) -> io::Result<Option<Box<StatsPrinterTaskV1>>> {
    let every_secs = if runtime.cfg.debug_behavior.fast_stats {
        1
    } else {
        u64::from(runtime.cfg.stats_interval_mins)
            .checked_mul(60)
            .ok_or_else(|| io::Error::other("stats render interval overflowed"))?
    };
    if every_secs == 0 {
        // No printer will consume this endpoint. Complete its normal terminal
        // now; dropping it during runtime retirement would publish abandonment
        // and replace an otherwise graceful exit with a fatal status.
        runtime
            .observability
            .stats_output
            .take()
            .ok_or_else(|| io::Error::other("disabled stats output owner is unavailable"))?
            .terminal_release();
        return Ok(None);
    }
    if runtime.stats_aggregator.is_none() {
        return Err(io::Error::other(
            "enabled stats runtime has no aggregator bootstrap",
        ));
    }
    if runtime.socket_observation_consumer.is_none() {
        return Err(io::Error::other(
            "stats socket observation consumer was already consumed",
        ));
    }
    if runtime.observability.stats_output.is_none() {
        return Err(io::Error::other("stats output lane was already consumed"));
    }

    // Complete every fallible allocation and allocating clone before moving a
    // live statistics endpoint out of the runtime aggregate. From the first
    // extraction onward, construction is a non-fallible transfer into an
    // abandonment-retaining task body.
    let task_dimension = runtime.workspace.issue_stats_task()?;
    let flow_states = runtime.flow_states.clone();
    let control_wake = runtime.control.wake_producer.clone_for_transfer();
    let stats = clone_shared_owner(&runtime.stats);
    let shutdown = clone_shared_owner(&runtime.shutdown);
    let aggregator = runtime.stats_aggregator.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("validated stats aggregator vanished")
    });
    let socket_observations = runtime
        .socket_observation_consumer
        .take()
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("validated stats observation consumer vanished")
        });
    let output = runtime
        .observability
        .stats_output
        .take()
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("validated stats output owner vanished")
        });
    Ok(Some(task_dimension.allocate(StatsPrinterTaskV1 {
        body: ManuallyDrop::new(tasks::StatsPrinterTaskBodyV1 {
            stats: ManuallyDrop::new(stats),
            aggregator: ManuallyDrop::new(aggregator),
            inputs: ManuallyDrop::new(StatsPrinterInputs {
                socket_observations,
                control_wake,
                flow_states,
                sequence_states,
                start: t_start,
                every_secs,
                shutdown,
                output,
            }),
        }),
    })))
}

pub(super) fn wait(runtime: AppRuntime, mut threads: RuntimeThreads, t_start: Instant) -> ! {
    loop {
        let emergency_code = emergency_failure_code();
        if emergency_code != 0 && !runtime.shutdown.is_requested() {
            runtime.fatal_publisher.publish_emergency(emergency_code);
        }
        if runtime.shutdown.is_requested() {
            let emergency_code = emergency_failure_code();
            let fatal_code =
                if emergency_code == 0 && runtime.shutdown.primary_fatal_outcome().is_some() {
                    1
                } else {
                    emergency_code
                };
            threads
                .supervisor
                .publish_runtime_shutdown(t_start.elapsed().as_secs(), fatal_code);
            for flow_state in &runtime.flow_states {
                flow_state.invalidate_maintenance_schedule();
            }
            // The diagnostic printer exclusively owns process output sinks
            // after startup. `std::process::exit` runs libc exit handlers and
            // may wait on a stdio lock held by that deliberately detachable
            // thread. All correctness-bearing runtime owners have completed
            // here, so process finality must not reacquire or flush a sink.
            RuntimeShutdownTransactionV1::new(runtime, threads).complete();
        }
        runtime.shutdown.wait_for_change();
    }
}

#[cfg(all(test, not(loom), not(miri)))]
pub(crate) fn run_populated_client_startup_failure_process_for_test() -> ! {
    let mut cfg = crate::net::packet_transaction::admission_test_support::test_config(
        crate::cli::IcmpReplyIdRequest::Default,
    );
    let listen = crate::endpoint::LogicalEndpoint::from_socket_addr(
        "127.0.0.1:0".parse().expect("dynamic test listener"),
    );
    let upstream = crate::endpoint::LogicalEndpoint::from_socket_addr(
        "127.0.0.1:9".parse().expect("test discard peer"),
    );
    cfg.listen_proto = crate::cli::SupportedProtocol::UDP;
    cfg.upstream_proto = crate::cli::SupportedProtocol::UDP;
    cfg.options.icmp_sync_pps = 0;
    let requested = crate::cli::RequestedConfig {
        listen_request: listen,
        listener_source_id_request: cfg.listener_source_id_request,
        listener_reply_id_request: cfg.listener_reply_id_request,
        listen_proto: cfg.listen_proto,
        listen_mode: crate::cli::ListenMode::Dynamic,
        listen_str: "127.0.0.1:0".to_owned(),
        upstream_request: upstream,
        upstream_source_id_request: cfg.upstream_source_id_request,
        upstream_reply_id_request: cfg.upstream_reply_id_request,
        upstream_proto: cfg.upstream_proto,
        upstream_str: "127.0.0.1:9".to_owned(),
        options: cfg.options,
    };
    let mut runtime =
        bootstrap::initialize_requested_with_client_publication_fault_for_test(requested)
            .expect("construct exact populated runtime");
    match spawn_threads(&mut runtime, Instant::now()) {
        Ok(_) => panic!("faulted populated client unexpectedly reached runtime serving"),
        Err(error) => panic!("faulted startup returned without fixed process finality: {error}"),
    }
}

#[cfg(test)]
mod authority_lane_capacity_tests {
    use super::{WorkerPairThreadIds, validate_authority_lane_capacity};
    use crate::cli::{MAX_WORKER_PAIRS, WorkerFlowMode};

    #[test]
    fn maximum_worker_pairs_fit_the_authority_lane_budget() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            validate_authority_lane_capacity(MAX_WORKER_PAIRS, mode)
                .expect("maximum supported workers fit the synchronization-lane budget");
        }
    }

    #[test]
    fn worker_count_above_the_fixed_lane_capacity_is_rejected() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            assert!(
                validate_authority_lane_capacity(MAX_WORKER_PAIRS + 1, mode).is_err(),
                "worker count above the fixed authority-lane capacity must fail"
            );
        }
    }

    #[test]
    fn every_worker_direction_has_a_unique_socket_lane() {
        let mut previous_upstream = None;
        for pair in 0..MAX_WORKER_PAIRS {
            let ids = WorkerPairThreadIds::checked(pair).expect("worker pair IDs");
            assert_eq!(ids.client, pair * 2);
            assert_eq!(ids.upstream, ids.client + 1);
            if let Some(previous) = previous_upstream {
                assert!(previous < ids.client);
            }
            previous_upstream = Some(ids.upstream);
        }
        assert_eq!(
            previous_upstream.map(|id| id + 1),
            Some(MAX_WORKER_PAIRS * 2)
        );
    }
}
