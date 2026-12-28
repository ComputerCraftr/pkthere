//! Process-wide control-plane thread ownership.
use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::authority::ThreadOwned;
use crate::authority::tags::ManagerState;
use crate::cli::WorkerFlowMode::SharedFlow;
use crate::control_plane::sequence_owners::TxPoolMaintenanceInstallationOutcomeV1::Installed;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::SocketTransition;
use crate::deferred_observability::flush_worker_diagnostics_v1;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_claim::FlowClaimTableV1;
use crate::flow_state::TxPoolMaintenanceAttemptV1::Completed;
use crate::net::sock_mgr::ClientFlowWorkspaceV1;
use crate::net::sock_mgr::ManagerError;
use crate::net::sock_mgr::PublishedUpdate;
use crate::net::sock_mgr::SocketObservationProducerV1;
use crate::runtime_support::publish_process_runtime_failure;
mod deadline_index;
use deadline_index::ControlDeadlineIndexV1;
pub(crate) use deadline_index::control_deadline_workspace_bytes_v1;
pub(crate) use thread_state::ControlPlaneBootstrapV1;
pub(crate) use thread_state::control_thread_body_bytes_v1;
mod deadline_updates;
mod lifecycle;
mod preparation;
mod reresolve_publication;
mod schedule;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod schedule_loom;
mod sequence_owners;
mod sequence_startup;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) mod sync_payload_loom;
mod topology_evidence;
mod transitions;
mod wake;
#[cfg(test)]
mod wake_tests;
use crate::RuntimeConfig;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::sock_mgr::SocketManager;
use crate::runtime_support::{ControlPlaneBootstrapTokenV1, RuntimeFailure, ShutdownControllerV1};
#[cfg(test)]
pub(crate) use deadline_updates::maintenance_deadline_invalidations_v1;
pub(crate) use deadline_updates::{
    MaintenanceDeadlineInvalidationProducerV1, MaintenanceDeadlineInvalidationRegistryV1,
    MaintenanceDeadlineUpdateConsumerV1, maintenance_deadline_invalidations_from_workspace_v1,
};
pub(crate) use lifecycle::{
    MaintenanceRepairPermitV1, StagedReresolvePublicationV1, WorkerControlWakePermitV1,
    publish_prepared_topology_v1,
};
use lifecycle::{finish_flow_packet_lifecycles_for_shutdown, service_watchdog_control_plane_v1};
#[cfg(test)]
pub(crate) use preparation::request_after_peer_terminal_for_test;
pub(crate) use preparation::{
    ControlPlanePreparationV1, PreparedTopologyBundleV1, TopologyPreparationThreadV1,
    topology_preparation_v1,
};
pub(crate) use sequence_owners::TxPoolMaintenanceInstallationOutcomeV1;
pub(crate) use sequence_owners::{
    BoundTxPoolMaintenanceExecutionV1, BoundTxPoolMaintenanceInstallationV1,
};
pub(crate) use sequence_owners::{ControlPlaneTxIdentityAuthorityV1, IcmpSequenceControlOwnersV1};
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::{Duration, Instant};
use topology_evidence::publish_prepared_topology_evidence;
#[cfg(test)]
pub(crate) use transitions::client_flow_worker_lane_for_normal_terminal_test;
pub(crate) use transitions::{
    ClientFlowTransitionBootstrapV1, ClientFlowTransitionCompletionV1,
    ClientFlowTransitionRequestV1, ControlClientFlowTransitionsV1,
    ControlStaleAssociationTransitionsV1, FailedWorkerStaleAssociationTransitionV1,
    StaleAssociationTransitionBootstrapV1, StaleAssociationTransitionCompletionV1,
    StaleAssociationTransitionRequestV1, UpstreamHandshakeCommitRequestV1,
    WorkerClientFlowTransitionBeginV1, WorkerClientFlowTransitionPendingV1,
    WorkerClientFlowTransitionProgressV1, WorkerClientFlowTransitionReadyV1,
    WorkerStaleAssociationTransitionBeginV1, WorkerStaleAssociationTransitionPendingV1,
    WorkerStaleAssociationTransitionProgressV1, WorkerStaleAssociationTransitionReadyV1,
    client_flow_transition_lanes_from_workspace_v1,
    stale_association_transition_lanes_from_workspace_v1,
};
#[cfg(test)]
pub(crate) use transitions::{
    client_flow_transition_lanes_v1, stale_association_transition_lanes_v1,
};
pub(crate) use wake::{
    PendingControlWakeConsumerV1, PendingControlWakeProducerV1, pending_control_wake_v1,
};
const TX_MAINTENANCE_CONTENTION_RETRY_V1: Duration = Duration::from_micros(250);
pub(crate) use sequence_owners::sequence_control_inventory_bytes_v1;
pub(crate) use sequence_owners::workspace_bytes_v1;
pub(crate) use sequence_startup::{WorkerSequenceOwnersV1, WorkerStartupPlanV1};
/// Unique runtime mutation capability required by every manager transaction.
#[must_use]
pub(crate) struct ManagerControlOwnerV1 {
    // The enclosing supervised role publishes panic abandonment. Its unwind
    // must retain this complete physical custody, not retire sockets or free
    // publication storage. Only the consuming normal terminal below releases it.
    managers: ThreadOwned<ManagerState, ManuallyDrop<Vec<SocketManager>>>,
    maintenance_retries: ManuallyDrop<Box<[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>]>>,
    client_flow_workspace: ManuallyDrop<ClientFlowWorkspaceV1>,
}

impl ManagerControlOwnerV1 {
    fn new_on_control_thread(
        managers: Vec<SocketManager>,
        maintenance_retries: Box<[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>]>,
        client_flow_workspace: ClientFlowWorkspaceV1,
    ) -> Self {
        Self {
            managers: ThreadOwned::new(ManuallyDrop::new(managers)),
            maintenance_retries: ManuallyDrop::new(maintenance_retries),
            client_flow_workspace: ManuallyDrop::new(client_flow_workspace),
        }
    }

    fn retire_control_plane(self) -> Result<(), RuntimeFailure> {
        ManuallyDrop::into_inner(self.client_flow_workspace).retire_control_plane();
        drop(ManuallyDrop::into_inner(self.maintenance_retries));
        let managers = ManuallyDrop::into_inner(self.managers.into_inner());
        let mut first_error = None;
        for manager in managers {
            if let Err(error) = manager.retire_control_plane()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(RuntimeFailure::fatal(format_args!(
                "control-plane socket retirement failed: {error}"
            ))),
            None => Ok(()),
        }
    }

    pub(crate) fn publish_observations(
        &mut self,
        observations: &mut SocketObservationProducerV1,
    ) -> Result<(), RuntimeFailure> {
        let managers = self.managers.get_mut();
        for (index, manager) in managers.iter().enumerate() {
            let snapshot = manager.try_snapshot_state().map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane manager observation failed: {error}"
                ))
            })?;
            observations.offer(index, snapshot).map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane socket observation publication failed: {error}"
                ))
            })?;
        }
        Ok(())
    }

    fn publish_upstream_peer_ids(
        &mut self,
        cfg: &RuntimeConfig,
        flow_index: usize,
        observed_topology_epoch: u64,
        peer_source_id: u16,
        peer_reply_id: u16,
    ) -> Result<Vec<PublishedUpdate>, RuntimeFailure> {
        let managers = self.managers.get_mut();
        let observed_socket_slot = managers
            .get(flow_index)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("handshake transition flow has no socket manager")
            })?
            .socket_slot();
        let manager_count = managers.len();
        let publication = if cfg.worker_flow_mode == SharedFlow {
            SocketManager::set_upstream_peer_ids_group_at_topology(
                &mut self.client_flow_workspace,
                managers,
                0..manager_count,
                observed_socket_slot,
                observed_topology_epoch,
                peer_source_id,
                peer_reply_id,
            )
        } else {
            SocketManager::set_upstream_peer_ids_group_at_topology(
                &mut self.client_flow_workspace,
                managers,
                std::iter::once(flow_index),
                observed_socket_slot,
                observed_topology_epoch,
                peer_source_id,
                peer_reply_id,
            )
        }
        .map_err(|error| {
            RuntimeFailure::fatal(format_args!(
                "control-plane peer publication failed: {error}"
            ))
        })?;
        publication.into_all_publications().map_err(|error| {
            RuntimeFailure::fatal(format_args!(
                "control-plane peer publication lost its physical bundle: {error}"
            ))
        })
    }

    fn reclaim_publication_workspace(
        &mut self,
        workspace: publication::DrainedWorkerPublicationWorkspaceV1,
    ) -> Result<(), RuntimeFailure> {
        let publications = workspace.into_reclaimed_capacity();
        if !self.client_flow_workspace.published_is_empty() || !publications.is_empty() {
            return Err(RuntimeFailure::fatal_static(
                "control-plane publication workspace was returned before complete staging",
            ));
        }
        self.client_flow_workspace
            .restore_published_capacity(publications)
            .map_err(|error| RuntimeFailure::fatal(format_args!("{error}")))
    }

    fn service_flow_maintenance(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        cfg: &RuntimeConfig,
        sequences: &mut IcmpSequenceControlOwnersV1,
        sync_payloads: &mut ControlSyncPayloadsV1,
        due: deadline_index::DueControlDeadlinesV1,
    ) -> Result<usize, RuntimeFailure> {
        let managers = self.managers.get_mut();
        if managers.len() != flows.len() {
            return Err(RuntimeFailure::fatal_static(
                "control-plane maintenance ownership sets disagree",
            ));
        }
        let mut serviced = 0;
        for index in due.maintenance_indices() {
            let attempt = sequences
                .reserve_tx_maintenance(index, &flows[index], &managers[index], cfg)?
                .execute()
                .map_err(tx_maintenance_failure)?;
            let Completed(installation) = attempt else {
                self.maintenance_retries[index] = Some(MonotonicDeadlineV1::after(
                    SystemMonotonicClockV1,
                    TX_MAINTENANCE_CONTENTION_RETRY_V1,
                ));
                continue;
            };
            let installation = installation.install()?;
            let Installed {
                candidate_added: _candidate_added,
                packet_retired,
            } = installation
            else {
                self.maintenance_retries[index] = Some(MonotonicDeadlineV1::after(
                    SystemMonotonicClockV1,
                    TX_MAINTENANCE_CONTENTION_RETRY_V1,
                ));
                continue;
            };
            self.maintenance_retries[index] = None;
            if packet_retired {
                sync_payloads.reset_flow(index)?;
            }
            flows[index]
                .repair_maintenance_schedule_control_plane(MaintenanceRepairPermitV1::new())
                .map_err(|_| {
                    RuntimeFailure::fatal_static("control-plane maintenance schedule repair failed")
                })?;
            // The repaired deadline is now durable. Only this flow's worker
            // lanes need their blocking receive interrupted so they can
            // observe the newly published maintenance/session state.
            flows[index].notify_worker_control_plane(WorkerControlWakePermitV1::new());
            serviced += 1;
        }
        Ok(serviced)
    }

    fn maintenance_retries(&self) -> &[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>] {
        &self.maintenance_retries
    }

    fn publish_prepared_topology(
        &mut self,
        cfg: &RuntimeConfig,
        flows: &[Arc<FlowRuntimeStateV1>],
        bundle: &PreparedTopologyBundleV1,
    ) -> Result<StagedReresolvePublicationV1, ManagerError> {
        publish_prepared_topology_v1(cfg, self.managers.get_mut(), flows, bundle)
    }

    pub(in crate::control_plane) fn service_watchdog(
        &mut self,
        schedule: WatchdogScheduleV1<'_>,
        flows: &[Arc<FlowRuntimeStateV1>],
        shutdown: &ShutdownControllerV1,
        sequences: &mut IcmpSequenceControlOwnersV1,
        worker_publications: &mut WorkerSendPublicationCoordinatorV1,
        sync_payloads: &mut ControlSyncPayloadsV1,
    ) -> Result<Option<PendingWorkerPublicationV1>, RuntimeFailure> {
        service_watchdog_control_plane_v1(
            schedule,
            self.managers.get_mut(),
            flows,
            shutdown,
            sequences,
            worker_publications,
            sync_payloads,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(managers: Vec<SocketManager>) -> Self {
        let capacity = managers.len();
        let maintenance_retries = std::iter::repeat_with(|| None)
            .take(capacity)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let workspace = ClientFlowWorkspaceV1::new(capacity)
            .expect("allocate test manager publication workspace");
        Self::new_on_control_thread(managers, maintenance_retries, workspace)
    }
}

/// Sole owner of the frozen serving-worker publication set and returned physical send resources.
mod publication;
use publication::PendingWorkerPublicationV1;
#[cfg(all(test, not(miri)))]
pub(crate) use publication::PublicationFixtureV1;
pub(crate) use publication::WorkerSendPublicationCoordinatorV1;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use publication::{
    ModeledPublicationBatchV1, modeled_begin_worker_publication_generation,
    modeled_bind_worker_publication_activation, modeled_complete_worker_publication_generation,
    weakened_into_activation_without_retirement,
};

mod thread_state;
use thread_state::{
    ControlPlanePendingStateV1, ControlPlaneShutdownServiceV1, ControlPlaneWaitDeadlinesV1,
    ControlPlaneWorkspacesV1, ControlSchedulingInputsV1, WatchdogScheduleV1, schedule_failure,
    tx_maintenance_failure,
};

#[must_use]
pub(crate) struct ControlPlaneThreadV1 {
    cfg: Arc<RuntimeConfig>,
    managers: Vec<SocketManager>,
    socket_observations: Option<SocketObservationProducerV1>,
    flows: Vec<Arc<FlowRuntimeStateV1>>,
    sequences: ManuallyDrop<IcmpSequenceControlOwnersV1>,
    tx_identity_authority: ControlPlaneTxIdentityAuthorityV1,
    flow_claims: Option<FlowClaimTableV1>,
    shutdown: Arc<ShutdownControllerV1>,
    readiness: Option<ControlPlaneBootstrapTokenV1>,
    preparation: Option<ControlPlanePreparationV1>,
    client_flow_transitions: ControlClientFlowTransitionsV1,
    stale_association_transitions: ControlStaleAssociationTransitionsV1,
    deferred_upstream_controls: ControlDeferredUpstreamControlsV1,
    tx_pool_controls: ControlTxPoolControlsV1,
    tx_rollovers: ControlTxRolloversV1,
    sync_payloads: ControlSyncPayloadsV1,
    recovery_payloads: ControlRecoveryPayloadsV1,
    reply_payloads: ControlReplyPayloadsV1,
    rx_controls: ControlRxControlsV1,
    scheduling: ControlSchedulingInputsV1,
    worker_send_publications: ManuallyDrop<WorkerSendPublicationCoordinatorV1>,
    pending: ControlPlanePendingStateV1,
    shutdown_service: ControlPlaneShutdownServiceV1,
    workspaces: Option<ManuallyDrop<ControlPlaneWorkspacesV1>>,
}

mod execution;
mod recovery_payload;
mod reply_payload;
mod rx_controls;
mod session_controls;
pub(crate) use crate::flow_state::send_transaction_core::sync_payload;
use execution::execute_client_flow_transition_control_plane;
use recovery_payload::ControlRecoveryPayloadsV1;
#[cfg(all(test, not(loom)))]
pub(crate) use recovery_payload::ControlRecoveryPayloadsV1 as PreparedOwnerControlRecoveryPayloadsV1;
#[cfg(test)]
pub(crate) use recovery_payload::recovery_payload_lanes_v1;
pub(crate) use recovery_payload::{
    BoundRecoveryRetryV1, PreparedOwnedRecoveryPayloadSendTaskV1, RecoveryBackendFailureProofV1,
    RecoveryBackendResourcesV1, RecoveryPayloadBootstrapV1, RecoveryRetentionPublicationV1,
    WorkerRecoveryPayloadV1, WorkerRecoveryRetentionV1, recovery_payload_lanes_from_workspace_v1,
};
use reply_payload::ControlReplyPayloadsV1;
#[cfg(all(test, not(loom)))]
pub(crate) use reply_payload::ControlReplyPayloadsV1 as PreparedOwnerControlReplyPayloadsV1;
#[cfg(test)]
pub(crate) use reply_payload::ControlReplyPayloadsV1 as ModeledControlReplyPayloadsV1;
#[cfg(test)]
pub(crate) use reply_payload::reply_payload_lanes_v1;
pub(crate) use reply_payload::{
    OwnedReplyPayloadTaskV1, ReplyPayloadBootstrapV1, WorkerReplyPayloadV1,
    reply_payload_lanes_from_workspace_v1,
};
use rx_controls::ControlRxControlsV1;
#[cfg(test)]
pub(crate) use rx_controls::rx_control_lanes_v1;
pub(crate) use rx_controls::{
    RxControlBootstrapV1, RxControlReplyTaskV1, RxControlResponseV1, WorkerRxControlV1,
    rx_control_lanes_from_workspace_v1,
};
#[cfg(not(test))]
use session_controls::ControlTxPoolControlsV1;
#[cfg(test)]
pub(crate) use session_controls::ControlTxPoolControlsV1;
pub(crate) use session_controls::DeferredCompletionRequestSinkV1;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use session_controls::duplicate_control_send_retention_process_failure;
use session_controls::{ControlDeferredUpstreamControlsV1, ControlTxRolloversV1};
pub(crate) use session_controls::{
    DeferredUpstreamControlBootstrapV1, DeferredUpstreamControlRequestV1,
    SessionActivationDispositionV1, TxPoolControlBootstrapV1, TxPoolControlPublicationV1,
    TxRolloverBootstrapV1, TxRolloverRequestV1, WorkerDeferredUpstreamControlProducerV1,
    WorkerTxPoolControlProducerV1, WorkerTxRolloverBeginV1, WorkerTxRolloverPendingV1,
    WorkerTxRolloverProgressV1, WorkerTxRolloverReadyV1,
    deferred_upstream_control_lanes_from_workspace_v1, tx_pool_control_lanes_from_workspace_v1,
    tx_rollover_lanes_from_workspace_v1,
};
#[cfg(test)]
pub(crate) use session_controls::{
    deferred_upstream_control_lanes_v1, tx_pool_control_lanes_v1, tx_rollover_lanes_v1,
};
use sync_payload::ControlSyncPayloadsV1;
#[cfg(all(test, not(loom)))]
pub(crate) use sync_payload::ControlSyncPayloadsV1 as PreparedOwnerControlSyncPayloadsV1;
#[cfg(test)]
pub(crate) use sync_payload::sync_payload_lanes_v1;
#[cfg(test)]
pub(crate) use sync_payload::test_support;
pub(crate) use sync_payload::{
    CompletedWorkerSyncSendV1, IcmpDatagramAdmissionV1, InitialCandidatePacketV1,
    PendingIcmpDatagramFinalityV1, PendingIcmpDatagramV1, SyncPayloadBootstrapV1,
    WorkerSyncPayloadClaimV1, WorkerSyncPayloadPermitV1, WorkerSyncSendTaskV1,
    sync_payload_lanes_from_workspace_v1,
};

impl ControlPlaneThreadV1 {
    pub(crate) fn new(bootstrap: ControlPlaneBootstrapV1) -> Result<Self, RuntimeFailure> {
        Self::new_inner(
            bootstrap,
            #[cfg(test)]
            ControlPlaneInitializationFaultV1::None,
        )
    }

    fn new_inner(
        bootstrap: ControlPlaneBootstrapV1,
        #[cfg(test)] fault: ControlPlaneInitializationFaultV1,
    ) -> Result<Self, RuntimeFailure> {
        let mut retained_bootstrap = ManuallyDrop::new(bootstrap);
        #[cfg(test)]
        if fault == ControlPlaneInitializationFaultV1::BeforeOwnerConstruction {
            panic!("injected panic before control-plane owner construction");
        }
        // SAFETY: this private constructor is the only extraction path. From
        // this point the complete control owner is constructed without a
        // fallible boundary and becomes the unwind-retained aggregate.
        let bootstrap = unsafe { ManuallyDrop::take(&mut retained_bootstrap) };
        let ControlPlaneBootstrapV1 {
            manager_dimension,
            deadline_dimension,
            cfg,
            managers,
            socket_observations,
            flows,
            sequences,
            flow_claims,
            shutdown,
            readiness,
            preparation,
            client_flow_transitions,
            stale_association_transitions,
            deferred_upstream_controls,
            tx_pool_controls,
            tx_rollovers,
            sync_payloads,
            recovery_payloads,
            reply_payloads,
            rx_controls,
            wake,
            deadline_updates,
            worker_send_publications,
        } = bootstrap;
        let mut control = ManuallyDrop::new(Self {
            cfg,
            managers,
            socket_observations,
            flows,
            sequences: ManuallyDrop::new(sequences),
            tx_identity_authority: ControlPlaneTxIdentityAuthorityV1::new(),
            flow_claims,
            shutdown,
            readiness: Some(readiness),
            preparation,
            client_flow_transitions,
            stale_association_transitions,
            deferred_upstream_controls,
            tx_pool_controls,
            tx_rollovers,
            sync_payloads,
            recovery_payloads,
            reply_payloads,
            rx_controls,
            scheduling: ControlSchedulingInputsV1 {
                wake,
                deadline_updates,
                wake_registered: false,
            },
            worker_send_publications: ManuallyDrop::new(WorkerSendPublicationCoordinatorV1::new(
                worker_send_publications,
            )),
            pending: ControlPlanePendingStateV1 {
                worker_publication: None,
                prepared_topology: None,
                handshake_transition: None,
            },
            shutdown_service: ControlPlaneShutdownServiceV1::new(),
            workspaces: None,
        });
        #[cfg(test)]
        if fault == ControlPlaneInitializationFaultV1::DuringOwnerInitialization {
            panic!("injected panic during control-plane owner initialization");
        }
        if control.managers.len() != control.flows.len()
            || control.managers.len() != control.sequences.flow_count()
            || control.managers.is_empty()
        {
            let primary = RuntimeFailure::fatal_static(
                "control-plane manager and flow ownership sets disagree",
            );
            if let Err(cleanup) = ManuallyDrop::into_inner(control).cancel_before_start() {
                publish_process_runtime_failure(cleanup);
            }
            return Err(primary);
        }
        let deadline_index =
            match ControlDeadlineIndexV1::from_workspace(deadline_dimension, control.flows.len()) {
                Ok(index) => index,
                Err(primary) => {
                    if let Err(cleanup) = ManuallyDrop::into_inner(control).cancel_before_start() {
                        publish_process_runtime_failure(cleanup);
                    }
                    return Err(primary);
                }
            };
        let (client_flow_dimension, maintenance_retries) =
            match manager_dimension.allocate_retries(control.managers.len()) {
                Ok(workspace) => workspace,
                Err(error) => {
                    let primary = RuntimeFailure::fatal(format_args!(
                        "could not allocate control-plane retry workspace: {error}"
                    ));
                    if let Err(cleanup) = ManuallyDrop::into_inner(control).cancel_before_start() {
                        publish_process_runtime_failure(cleanup);
                    }
                    return Err(primary);
                }
            };
        let client_flow_workspace =
            match ClientFlowWorkspaceV1::from_workspace(client_flow_dimension) {
                Ok(workspace) => workspace,
                Err(error) => {
                    let primary = RuntimeFailure::fatal(format_args!(
                        "could not preallocate control-plane publication workspace: {error}"
                    ));
                    if let Err(cleanup) = ManuallyDrop::into_inner(control).cancel_before_start() {
                        publish_process_runtime_failure(cleanup);
                    }
                    return Err(primary);
                }
            };
        control.workspaces = Some(ManuallyDrop::new(ControlPlaneWorkspacesV1 {
            deadline_index,
            maintenance_retries,
            client_flow: client_flow_workspace,
        }));
        #[cfg(test)]
        if fault == ControlPlaneInitializationFaultV1::AfterOwnerInitialization {
            panic!("injected panic after control-plane owner initialization");
        }
        Ok(ManuallyDrop::into_inner(control))
    }

    #[cfg(test)]
    pub(super) fn new_with_initialization_panic_for_test(
        bootstrap: ControlPlaneBootstrapV1,
        fault: ControlPlaneInitializationFaultV1,
    ) -> Result<Self, RuntimeFailure> {
        Self::new_inner(bootstrap, fault)
    }

    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        // Keep the complete populated control-plane owner out of implicit
        // unwind cleanup while its fallible serving body runs. The supervised
        // thread guard publishes the fixed panic terminal; normal and Result
        // failure paths continue through the explicit cleanup transaction.
        let mut retained = ManuallyDrop::new(self);
        let outcome = retained.execute_retained();
        ManuallyDrop::into_inner(retained).finish_execution(outcome)
    }

    pub(crate) fn cancel_before_start(mut self) -> Result<(), RuntimeFailure> {
        if let Some(readiness) = self.readiness.take() {
            readiness.cancel_before_start();
        }
        if let Some(workspaces) = self.workspaces.take() {
            drop(ManuallyDrop::into_inner(workspaces));
        }
        self.finish_execution(Ok(()))
    }

    fn execute_retained(&mut self) -> Result<(), RuntimeFailure> {
        self.scheduling.wake.register_current_thread()?;
        self.scheduling.wake_registered = true;
        let readiness = self.readiness.take().ok_or_else(|| {
            RuntimeFailure::fatal(format_args!(
                "control-plane readiness token was already consumed"
            ))
        })?;
        let ready = readiness.activate(&self.shutdown)?;
        let serving = ready
            .wait_until_serving(&self.shutdown)
            .and_then(|()| self.execute_serving());
        ready.finish();
        serving
    }

    fn finish_execution(
        mut self,
        outcome: Result<(), RuntimeFailure>,
    ) -> Result<(), RuntimeFailure> {
        let physical_retirement = self.finish_physical_owners();
        if physical_retirement.is_ok() {
            // Successful physical-owner collection is the normal consuming
            // boundary for both exact owner graphs. Failure leaves the graphs
            // retained as originally constructed, without allocating replacement
            // owners during shutdown or extracting them through raw pointers.
            drop(ManuallyDrop::into_inner(self.worker_send_publications));
            ManuallyDrop::into_inner(self.sequences).retire_control_plane();
        }
        self.sync_payloads.finish_for_shutdown();
        let mut first_cleanup_failure = physical_retirement.err();
        macro_rules! finish_lane_owner {
            ($result:expr) => {
                if let Err(error) = $result {
                    if first_cleanup_failure.is_none() {
                        first_cleanup_failure = Some(error);
                    } else {
                        crate::runtime_support::publish_process_runtime_failure(error);
                    }
                }
            };
        }
        finish_lane_owner!(self.client_flow_transitions.terminal_release());
        finish_lane_owner!(self.stale_association_transitions.terminal_release());
        self.deferred_upstream_controls.terminal_release();
        finish_lane_owner!(self.tx_pool_controls.terminal_release());
        finish_lane_owner!(self.tx_rollovers.terminal_release());
        finish_lane_owner!(self.recovery_payloads.terminal_release());
        finish_lane_owner!(self.reply_payloads.terminal_release());
        finish_lane_owner!(self.rx_controls.terminal_release());
        if let Some(preparation) = self.preparation.take() {
            preparation.terminal_release();
        }
        if let Some(socket_observations) = self.socket_observations.take() {
            socket_observations.terminal_release();
        }
        match outcome {
            Err(primary) => {
                if let Some(cleanup) = first_cleanup_failure {
                    publish_process_runtime_failure(cleanup);
                }
                Err(primary)
            }
            Ok(()) => first_cleanup_failure.map_or(Ok(()), Err),
        }
    }

    /// Completes physical socket and worker-publication finality for both a
    /// never-started control task and a failure before `execute_serving`
    /// transfers managers into its thread-owned aggregate. Readiness failure
    /// is published first so every admitted worker returns its installed
    /// publication owner; the exact control endpoints then collect and retire
    /// those owners under the ordinary shutdown deadline.
    #[doc = "pkthere-allocation-owner|allocation-control-plane-prestart-resource-return|hot"]
    fn finish_physical_owners(&mut self) -> Result<(), RuntimeFailure> {
        if self.managers.is_empty()
            && !self.worker_send_publications.any_owned()
            && self.pending.worker_publication.is_none()
            && self.pending.prepared_topology.is_none()
            && self.pending.handshake_transition.is_none()
        {
            return Ok(());
        }
        if let Some(readiness) = self.readiness.take() {
            readiness.cancel_before_start();
        }
        self.shutdown
            .runtime_fatal_publisher()
            .publish_failure_static("control plane failed before physical-owner finality");
        let mut first_failure = None;
        if let Some(pending) = self.pending.handshake_transition.take() {
            let cancellation = match pending.bind_cancellation(&self.flows) {
                Ok(cancellation) => cancellation.terminalize(),
                Err(error) => Err(error),
            };
            if let Err(error) = cancellation {
                first_failure = Some(error);
            }
        }
        if !self.scheduling.wake_registered {
            if let Err(error) = self.scheduling.wake.register_current_thread()
                && first_failure.is_none()
            {
                first_failure = Some(error);
            }
            self.scheduling.wake_registered = true;
        }
        self.shutdown_service.begin_after_publication();
        while self.worker_send_publications.any_owned() {
            if let Err(error) = self.scheduling.wake.begin_drain() {
                if first_failure.is_none() {
                    first_failure = Some(error);
                }
                break;
            }
            if let Err(error) = self.worker_send_publications.service()
                && first_failure.is_none()
            {
                first_failure = Some(error);
            }
            if let Err(error) = self.service_worker_publication_pass()
                && first_failure.is_none()
            {
                first_failure = Some(error);
            }
            if !self.worker_send_publications.any_owned() {
                break;
            }
            if self.shutdown_service.deadline_reached() {
                if first_failure.is_none() {
                    first_failure = Some(RuntimeFailure::fatal_static(
                        "control-plane pre-serving finality timed out collecting worker resources",
                    ));
                }
                break;
            }
            self.scheduling
                .wake
                .wait_for_retirement_until(self.shutdown_service.deadline_instant());
        }
        if let Some(pending) = self.pending.worker_publication.take() {
            // A pending lifecycle can be completed only by the exact worker
            // retirement permit. If that permit could not be collected before
            // the absolute deadline, retain the coupled lifecycle with the
            // retained coordinator field for fixed process-fatal teardown.
            let _retained_until_process_exit = ManuallyDrop::new(pending);
            if first_failure.is_none() {
                first_failure = Some(RuntimeFailure::fatal_static(
                    "control-plane shutdown retained an unresolved publication lifecycle",
                ));
            }
        }
        if let Some(prepared) = self.pending.prepared_topology.take() {
            prepared.cancel_before_publication();
        }
        let managers = std::mem::take(&mut self.managers);
        for manager in managers {
            if let Err(error) = manager.retire_control_plane() {
                let failure = RuntimeFailure::fatal(format_args!(
                    "control-plane pre-serving socket retirement failed: {error}"
                ));
                if first_failure.is_none() {
                    first_failure = Some(failure);
                } else {
                    publish_process_runtime_failure(failure);
                }
            }
        }
        first_failure.map_or(Ok(()), Err)
    }

    fn execute_serving(&mut self) -> Result<(), RuntimeFailure> {
        // Constructed after the control thread starts so the `!Send` owner is
        // never transported from the supervisor thread.
        let workspaces = self
            .workspaces
            .take()
            .map(ManuallyDrop::into_inner)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("control-plane workspaces were already transferred")
            })?;
        let mut manager_owner = ManagerControlOwnerV1::new_on_control_thread(
            std::mem::take(&mut self.managers),
            workspaces.maintenance_retries,
            workspaces.client_flow,
        );
        let mut deadline_index = workspaces.deadline_index;
        // Initialization errors are normal early-failure terminals too. Keep
        // every fallible initialization step inside this result boundary so
        // neither a rejected schedule nor deadline refresh bypasses retirement.
        let result = (|| {
            let mut schedule = schedule::ControlPlaneScheduleV1::new(
                self.preparation
                    .as_ref()
                    .map(|_| Duration::from_secs(self.cfg.reresolve_secs)),
            )
            .map_err(schedule_failure)?;
            deadline_index.refresh_all(
                &self.flows,
                manager_owner.maintenance_retries(),
                &self.cfg,
            )?;
            self.run_event_loop(&mut manager_owner, &mut schedule, &mut deadline_index)
        })();
        // A serving error can leave ACK-gated lifecycle ownership in `self`.
        // Drain or retain that exact ownership before retiring the manager
        // sockets on which the staged publication was based.
        let physical_finality = self.finish_physical_owners();
        let manager_retirement = manager_owner.retire_control_plane();
        let cleanup = physical_finality.and(manager_retirement);
        match result {
            Err(primary) => {
                if let Err(error) = cleanup {
                    publish_process_runtime_failure(error);
                }
                Err(primary)
            }
            Ok(()) => cleanup,
        }
    }

    fn expired_worker_publication(&self) -> RuntimeFailure {
        let participant = self
            .worker_send_publications
            .first_pending_participant()
            .map_or(u64::MAX, |index| u64::try_from(index).unwrap_or(u64::MAX));
        publish_worker_reason(Error, SocketTransition, [4, participant, 0, 0])
            .discard_observational();
        RuntimeFailure::fatal(format_args!(
            "worker resource publication acknowledgement timed out for participant {participant}"
        ))
    }

    fn service_worker_publication_pass(&mut self) -> Result<usize, RuntimeFailure> {
        if self.pending.worker_publication.is_some()
            && !self.worker_send_publications.generation_pending()
        {
            let pending = self.pending.worker_publication.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("worker publication completion lost its owner")
            })?;
            let published = self.worker_send_publications.complete_pending_generation(
                pending,
                &mut self.client_flow_transitions,
                self.preparation.as_mut(),
            )?;
            if let Some(published) = published {
                publish_prepared_topology_evidence(published.bundle(), published.summaries());
                published.retire_control_plane();
            }
            return Ok(1);
        }
        if self
            .pending
            .worker_publication
            .as_ref()
            .is_some_and(PendingWorkerPublicationV1::deadline_reached)
        {
            return Err(self.expired_worker_publication());
        }
        if self.pending.worker_publication.is_none() {
            self.worker_send_publications
                .retire_collected_control_plane()?;
        }
        Ok(0)
    }

    fn service_shutdown(&mut self) -> Result<bool, RuntimeFailure> {
        self.shutdown_service.begin_after_publication();
        if !self.shutdown_service.workers_woken() {
            for flow in &self.flows {
                flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
            }
            self.shutdown_service.mark_workers_woken();
        }
        if let Some(pending) = self.pending.handshake_transition.take() {
            pending.bind_cancellation(&self.flows)?.terminalize()?;
        }
        self.tx_pool_controls
            .finish_handshake_starts_for_shutdown()?;
        self.tx_rollovers.finish_for_shutdown()?;
        self.worker_send_publications
            .retire_collected_control_plane()?;
        let control_sends_finished = self.tx_pool_controls.finish_control_sends_for_shutdown(
            &self.flows,
            &mut self.sequences,
            &mut self.tx_identity_authority,
            &self.cfg,
        )?;
        if !self.worker_send_publications.any_owned() && control_sends_finished {
            self.tx_pool_controls
                .finish_handshake_starts_for_shutdown()?;
            self.tx_rollovers.finish_for_shutdown()?;
            let recovery_payloads_finished = self
                .recovery_payloads
                .bind_shutdown(&self.flows, &mut self.sync_payloads)
                .execute()?;
            let reply_payloads_finished = self
                .reply_payloads
                .finish_for_shutdown(&self.flows, &mut self.sync_payloads)?;
            let packet_lifecycles_finished = recovery_payloads_finished
                && reply_payloads_finished
                && finish_flow_packet_lifecycles_for_shutdown(&self.shutdown, &self.flows)?;
            if packet_lifecycles_finished {
                return Ok(true);
            }
        }
        if self.shutdown_service.deadline_reached() {
            return Err(RuntimeFailure::fatal_static(
                "control-plane timed out collecting worker send resources",
            ));
        }
        if self.scheduling.wake.publication_raced_with_drain() {
            return Ok(false);
        }
        self.scheduling
            .wake
            .wait_for_retirement_until(self.shutdown_service.deadline_instant());
        Ok(false)
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-control-plane-controlplanethread-run-event-loop|hot"]
    fn run_event_loop(
        &mut self,
        manager_owner: &mut ManagerControlOwnerV1,
        schedule: &mut schedule::ControlPlaneScheduleV1,
        deadline_index: &mut ControlDeadlineIndexV1,
    ) -> Result<(), RuntimeFailure> {
        loop {
            self.scheduling.wake.begin_drain()?;
            let due = schedule.next().map_err(schedule_failure)?;
            let deadline_updates = self.scheduling.deadline_updates.drain();
            if !deadline_updates.is_empty() {
                deadline_index.apply_updates(
                    deadline_updates,
                    &self.flows,
                    manager_owner.maintenance_retries(),
                    &self.cfg,
                )?;
            }
            let due_deadlines = deadline_index.take_due(Instant::now());
            let send_events = self.worker_send_publications.service()?;
            let publication_events = self.service_worker_publication_pass()?;

            if self.shutdown.is_requested() {
                if self.service_shutdown()? {
                    return Ok(());
                }
                continue;
            }

            let mut maintained = 0usize;
            let mut handshake_events = 0usize;
            let mut client_flow_events = 0usize;
            let mut stale_events = 0usize;
            let mut deferred_control_events = 0usize;
            let mut tx_pool_control_events = 0usize;
            let mut tx_rollover_events = 0usize;
            let mut recovery_payload_events = 0usize;
            let mut tx_control_send_events = 0usize;
            let mut tx_handshake_start_events = 0usize;
            let mut rx_control_events = 0usize;
            if self.pending.worker_publication.is_none() {
                maintained = manager_owner.service_flow_maintenance(
                    &self.flows,
                    &self.cfg,
                    &mut self.sequences,
                    &mut self.sync_payloads,
                    due_deadlines,
                )?;
                if let Some(request) = self.pending.handshake_transition.take() {
                    let completed = execution::HandshakeTransitionControlV1 {
                        cfg: &self.cfg,
                        manager_owner,
                        flows: &self.flows,
                        sequences: &mut self.sequences,
                        worker_send_publications: &mut self.worker_send_publications,
                        pending_transition: &mut self.pending.handshake_transition,
                        pending_publication: &mut self.pending.worker_publication,
                    }
                    .bind(request)
                    .execute()?;
                    handshake_events = usize::from(completed);
                } else if let Some(request) = self.client_flow_transitions.try_take_one()? {
                    client_flow_events = 1;
                    let flow_index = request.flow_index();
                    self.pending.worker_publication = execute_client_flow_transition_control_plane(
                        execution::ClientFlowTransitionControlV1 {
                            cfg: &self.cfg,
                            manager_owner,
                            flows: &self.flows,
                            sequences: &mut self.sequences,
                            flow_claims: self.flow_claims.as_mut(),
                            worker_send_publications: &mut self.worker_send_publications,
                            client_flow_transitions: &mut self.client_flow_transitions,
                        },
                        request,
                    )?;
                    if self.pending.worker_publication.is_some() {
                        self.sync_payloads.reset_flow(flow_index)?;
                    }
                } else if let Some(request) = self.stale_association_transitions.try_take_one()? {
                    stale_events = 1;
                    execution::StaleAssociationTransitionControlV1 {
                        manager_owner,
                        flows: &self.flows,
                        transitions: &mut self.stale_association_transitions,
                    }
                    .bind(request)
                    .execute()?;
                } else if let Some(request) = self.deferred_upstream_controls.try_take_one()? {
                    deferred_control_events = 1;
                    request
                        .bind_execution(
                            &self.flows,
                            &mut self.sequences,
                            &mut self.tx_identity_authority,
                            &self.cfg,
                            &mut self.sync_payloads,
                        )
                        .execute()?;
                } else if let Some(request) = self.tx_pool_controls.bind_next().execute()? {
                    tx_pool_control_events = 1;
                    let flow_index = request.worker_index() / 2;
                    let worker_index = request.worker_index();
                    let (handshake, send_completed, retained) = {
                        let session_controls::TxPoolControlExecutionV1 {
                            handshake,
                            send_completed,
                            retained,
                            flow_return,
                        } = request
                            .bind_execution(
                                &self.flows,
                                &mut self.sequences,
                                &mut self.tx_identity_authority,
                                &self.cfg,
                            )
                            .execute()?;
                        if let Some(flow) = flow_return {
                            flow.publish()?;
                        }
                        (handshake, send_completed, retained)
                    };
                    if send_completed {
                        self.tx_pool_controls.complete_send(worker_index)?;
                    }
                    if let Some(handshake) = handshake {
                        let completed = execution::HandshakeTransitionControlV1 {
                            cfg: &self.cfg,
                            manager_owner,
                            flows: &self.flows,
                            sequences: &mut self.sequences,
                            worker_send_publications: &mut self.worker_send_publications,
                            pending_transition: &mut self.pending.handshake_transition,
                            pending_publication: &mut self.pending.worker_publication,
                        }
                        .bind(transitions::owned_handshake_transition_v1(
                            flow_index, handshake,
                        ))
                        .execute()?;
                        handshake_events = usize::from(completed);
                    }
                    if retained {
                        tx_pool_control_events = 0;
                    }
                } else if let Some(request) = self
                    .tx_rollovers
                    .try_take_one(&mut self.tx_identity_authority)?
                {
                    let progress =
                        request.try_execute(&self.flows, &mut self.sequences, &self.cfg)?;
                    if progress.install(&mut self.tx_rollovers)?.is_some() {
                        tx_rollover_events = 1;
                    }
                } else if self
                    .recovery_payloads
                    .bind_service(
                        &self.flows,
                        &mut self.sequences,
                        &mut self.tx_identity_authority,
                        &mut self.sync_payloads,
                        &self.cfg,
                    )
                    .execute()?
                    || self
                        .reply_payloads
                        .service_one(&self.flows, &mut self.sync_payloads)?
                {
                    recovery_payload_events = 1;
                } else if self.pending.worker_publication.is_none()
                    && self
                        .rx_controls
                        .service_one(&self.flows, &mut self.sequences)?
                {
                    rx_control_events = 1;
                }
                if self.pending.worker_publication.is_none() {
                    tx_handshake_start_events =
                        usize::from(self.tx_pool_controls.service_handshake_start(
                            &self.flows,
                            &mut self.sequences,
                            &self.cfg,
                        )?);
                    tx_control_send_events = self
                        .tx_pool_controls
                        .service_due_sends(&self.flows, &self.sequences)?;
                }
            }
            let mut made_progress = maintained != 0
                || send_events != 0
                || publication_events != 0
                || handshake_events != 0
                || client_flow_events != 0
                || stale_events != 0
                || deferred_control_events != 0
                || tx_pool_control_events != 0
                || tx_rollover_events != 0
                || recovery_payload_events != 0
                || tx_control_send_events != 0
                || tx_handshake_start_events != 0
                || rx_control_events != 0;
            made_progress |=
                self.service_prepared_topology(due.preparation_due(), manager_owner)?;
            if due_deadlines.has_watchdog() && self.pending.worker_publication.is_none() {
                made_progress = true;
                self.pending.worker_publication = manager_owner.service_watchdog(
                    WatchdogScheduleV1 {
                        cfg: &self.cfg,
                        due: due_deadlines,
                    },
                    &self.flows,
                    &self.shutdown,
                    &mut self.sequences,
                    &mut self.worker_send_publications,
                    &mut self.sync_payloads,
                )?;
            }
            deadline_index.refresh_due(
                due_deadlines,
                &self.flows,
                manager_owner.maintenance_retries(),
                &self.cfg,
            )?;
            if let Some(observations) = self.socket_observations.as_mut() {
                made_progress |= observations.service().map_err(|error| {
                    RuntimeFailure::fatal(format_args!(
                        "control-plane socket observation service failed: {error}"
                    ))
                })?;
                if made_progress {
                    manager_owner.publish_observations(observations)?;
                }
            }
            // The control plane's diagnostic producer is buffered like a
            // forwarding producer, but its authority-free publication point
            // is the end of an event-loop pass. Terminal packet observations
            // must become visible even when this pass starts an asynchronous
            // worker publication and immediately continues.
            flush_worker_diagnostics_v1();
            if made_progress {
                continue;
            }
            // A producer that races after the bounded source scans leaves a
            // persistent capacity-one token. Consuming it here forces a full
            // clear/drain/recheck pass; a later producer wakes the blocking
            // receive directly. Deadline correctness never depends on a
            // periodic fallback scan.
            if self.scheduling.wake.publication_raced_with_drain() {
                continue;
            }
            // A lifecycle transition serviced above can request shutdown from
            // this control-plane thread. Do not park after publishing that
            // terminal state: no independent producer is required to wake the
            // thread that made the request.
            if self.shutdown.is_requested() {
                continue;
            }
            let wait_deadline = ControlPlaneWaitDeadlinesV1 {
                schedule: due.wait_deadline(),
                indexed: deadline_index.next_deadline(),
                preparation_retry: self
                    .pending
                    .prepared_topology
                    .as_ref()
                    .map(preparation::RetainedPreparedTopologyV1::retry_deadline),
                worker_publication: self
                    .pending
                    .worker_publication
                    .as_ref()
                    .map(PendingWorkerPublicationV1::deadline),
            }
            .earliest();
            match wait_deadline {
                Some(deadline) if deadline <= Instant::now() => continue,
                Some(deadline) => self.scheduling.wake.wait_until(deadline, &self.shutdown)?,
                None => self.scheduling.wake.wait()?,
            }
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ControlPlaneInitializationFaultV1 {
    None,
    BeforeOwnerConstruction,
    DuringOwnerInitialization,
    AfterOwnerInitialization,
}

#[cfg(all(test, not(miri)))]
mod tests;
