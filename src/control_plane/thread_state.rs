use super::{
    ControlClientFlowTransitionsV1, ControlDeferredUpstreamControlsV1,
    ControlPlaneBootstrapTokenV1, ControlPlanePreparationV1, ControlRecoveryPayloadsV1,
    ControlReplyPayloadsV1, ControlRxControlsV1, ControlStaleAssociationTransitionsV1,
    ControlSyncPayloadsV1, ControlTxPoolControlsV1, ControlTxRolloversV1, FlowClaimTableV1,
    FlowRuntimeStateV1, IcmpSequenceControlOwnersV1, MaintenanceDeadlineUpdateConsumerV1,
    PendingControlWakeConsumerV1, ShutdownControllerV1, SocketManager, SocketObservationProducerV1,
};
use crate::app_runtime::ControlDeadlineWorkspaceDimensionV1;
use crate::app_runtime::ControlManagerWorkspaceDimensionV1;
use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::cli::RuntimeConfig;
use crate::control_plane::deadline_index::ControlDeadlineIndexV1;
use crate::control_plane::deadline_index::DueControlDeadlinesV1;
use crate::control_plane::preparation::RetainedPreparedTopologyV1;
use crate::control_plane::schedule::ControlPlaneScheduleErrorV1;
use crate::control_plane::transitions::OwnedHandshakeTransitionV1;
use crate::flow_state::TxPoolMaintenanceErrorV1;
use crate::flow_state::TxPoolMaintenanceErrorV1::Authority;
use crate::flow_state::TxPoolMaintenanceErrorV1::ControlState;
use crate::flow_state::TxPoolMaintenanceErrorV1::DeadlineExhausted;
use crate::flow_state::TxPoolMaintenanceErrorV1::IdentityExhausted;
use crate::flow_state::TxPoolMaintenanceErrorV1::MissingGeneration;
use crate::flow_state::TxPoolMaintenanceErrorV1::RouteSnapshot;
use crate::net::sock_mgr::ClientFlowWorkspaceV1;
use crate::runtime_support::RUNTIME_SHUTDOWN_DEADLINE;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::WorkerSendPublicationControlV1;
use std::sync::Arc;
use std::time::Instant;

#[cfg(all(test, not(loom)))]
mod manager_finality_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::allocation_test_support::count_deallocations;
    use crate::control_plane::ManagerControlOwnerV1;
    use crate::net::sock_mgr::ClientFlowWorkspaceV1;

    fn manager_storage_fixture(capacity: usize) -> ManagerControlOwnerV1 {
        let managers = Vec::with_capacity(capacity);
        let retries = std::iter::repeat_with(|| None).take(capacity).collect();
        let workspace = ClientFlowWorkspaceV1::new(capacity).expect("bounded manager workspace");
        ManagerControlOwnerV1::new_on_control_thread(managers, retries, workspace)
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-supplement|manager-complete-custody-abandonment-retention-v1"]
    fn abandoned_manager_custody_does_not_allocate_or_release_storage() {
        for capacity in [1, 4] {
            let owner = manager_storage_fixture(capacity);
            let (((), deallocations), allocations) =
                count_allocations(|| count_deallocations(|| drop(owner)));
            assert_eq!(allocations, 0);
            assert_eq!(deallocations, 0);
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|manager-normal-terminal-storage-reclamation-v1"]
    #[doc = "pkthere-miri|Consuming manager finality releases every bounded publication and retry allocation exactly once|pkthere|--bin|pkthere|control_plane::thread_state::manager_finality_tests::normal_manager_terminal_releases_all_owned_storage"]
    fn normal_manager_terminal_releases_all_owned_storage() {
        for capacity in [1, 4] {
            let (owner, allocations) = count_allocations(|| manager_storage_fixture(capacity));
            assert!(allocations > 0);
            assert_eq!(owner.maintenance_retries().len(), capacity);
            let (terminal, deallocations) = count_deallocations(|| owner.retire_control_plane());
            terminal.expect("complete manager retirement");
            assert_eq!(deallocations, allocations);
        }
    }
}

/// The actual pre-thread Box payload, including retained workspace headers.
pub(crate) const fn control_thread_body_bytes_v1() -> usize {
    size_of::<super::ControlPlaneThreadV1>()
}

#[derive(Clone, Copy)]
pub(super) struct WatchdogScheduleV1<'a> {
    pub(super) cfg: &'a RuntimeConfig,
    pub(super) due: DueControlDeadlinesV1,
}

pub(super) fn tx_maintenance_failure(error: TxPoolMaintenanceErrorV1) -> RuntimeFailure {
    match error {
        Authority => {
            RuntimeFailure::fatal_static("transmit maintenance violated authority ordering")
        }
        ControlState => {
            RuntimeFailure::fatal_static("transmit maintenance control state is invalid")
        }
        DeadlineExhausted => {
            RuntimeFailure::fatal_static("transmit maintenance deadline exhausted")
        }
        IdentityExhausted => {
            RuntimeFailure::fatal_static("transmit maintenance identity exhausted")
        }
        MissingGeneration => {
            RuntimeFailure::fatal_static("transmit maintenance generation is missing")
        }
        RouteSnapshot => RuntimeFailure::fatal_static("transmit maintenance route snapshot failed"),
    }
}

pub(super) fn schedule_failure(error: ControlPlaneScheduleErrorV1) -> RuntimeFailure {
    RuntimeFailure::fatal(format_args!("control-plane schedule failed: {error:?}"))
}

#[must_use]
pub(super) struct ControlSchedulingInputsV1 {
    pub(super) wake: super::PendingControlWakeConsumerV1,
    pub(super) deadline_updates: super::MaintenanceDeadlineUpdateConsumerV1,
    pub(super) wake_registered: bool,
}

#[must_use]
pub(super) struct ControlPlaneWaitDeadlinesV1 {
    pub(super) schedule: Option<Instant>,
    pub(super) indexed: Option<Instant>,
    pub(super) preparation_retry: Option<Instant>,
    pub(super) worker_publication: Option<Instant>,
}

impl ControlPlaneWaitDeadlinesV1 {
    pub(super) fn earliest(self) -> Option<Instant> {
        [
            self.schedule,
            self.indexed,
            self.preparation_retry,
            self.worker_publication,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// Preinitialized control-thread shutdown state.  The owner exists before the
/// serving loop begins; shutdown publication only moves its fixed inline state
/// to the draining phase and samples the absolute deadline.  No `Option`
/// insertion, allocation, or caller-provided terminal result is involved.
pub(super) enum ControlPlaneShutdownServiceV1 {
    AwaitingRequest,
    Draining {
        deadline: MonotonicDeadlineV1<SystemMonotonicClockV1>,
        workers_woken: bool,
    },
}

impl ControlPlaneShutdownServiceV1 {
    pub(super) const fn new() -> Self {
        Self::AwaitingRequest
    }

    pub(super) fn begin_after_publication(&mut self) {
        if matches!(self, Self::AwaitingRequest) {
            *self = Self::Draining {
                deadline: MonotonicDeadlineV1::after(
                    SystemMonotonicClockV1,
                    RUNTIME_SHUTDOWN_DEADLINE,
                ),
                workers_woken: false,
            };
        }
    }

    pub(super) const fn workers_woken(&self) -> bool {
        match self {
            Self::AwaitingRequest => false,
            Self::Draining { workers_woken, .. } => *workers_woken,
        }
    }

    pub(super) fn mark_workers_woken(&mut self) {
        let Self::Draining { workers_woken, .. } = self else {
            fatal_invariant_or_shutdown_static(
                "control-plane shutdown wake preceded shutdown publication",
            )
        };
        *workers_woken = true;
    }

    pub(super) fn deadline_reached(&self) -> bool {
        match self {
            Self::AwaitingRequest => false,
            Self::Draining { deadline, .. } => deadline.reached(),
        }
    }

    pub(super) fn deadline_instant(&self) -> Instant {
        match self {
            Self::AwaitingRequest => fatal_invariant_or_shutdown_static(
                "control-plane shutdown wait preceded shutdown publication",
            ),
            Self::Draining { deadline, .. } => deadline.instant(),
        }
    }
}

/// Pre-serving allocation owner for control-plane scratch storage.
///
/// This bundle contains no lifecycle state and cannot escape into a worker.
/// Grouping the preallocated scratch resources keeps the control thread
/// below the source-policy field limit without combining unrelated managers or
/// directional protocol owners.
#[must_use = "control-plane workspaces must be transferred to the control owner"]
pub(super) struct ControlPlaneWorkspacesV1 {
    pub(super) deadline_index: ControlDeadlineIndexV1,
    pub(super) maintenance_retries: Box<[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>]>,
    pub(super) client_flow: ClientFlowWorkspaceV1,
}

/// One sealed startup transfer into the process-wide control owner.
#[must_use = "the control-plane bootstrap must start or explicitly cancel its complete owner set"]
pub(crate) struct ControlPlaneBootstrapV1 {
    pub(crate) manager_dimension: ControlManagerWorkspaceDimensionV1,
    pub(crate) deadline_dimension: ControlDeadlineWorkspaceDimensionV1,
    pub(crate) cfg: Arc<RuntimeConfig>,
    pub(crate) managers: Vec<SocketManager>,
    pub(crate) socket_observations: Option<SocketObservationProducerV1>,
    pub(crate) flows: Vec<Arc<FlowRuntimeStateV1>>,
    pub(crate) sequences: IcmpSequenceControlOwnersV1,
    pub(crate) flow_claims: Option<FlowClaimTableV1>,
    pub(crate) shutdown: Arc<ShutdownControllerV1>,
    pub(crate) readiness: ControlPlaneBootstrapTokenV1,
    pub(crate) preparation: Option<ControlPlanePreparationV1>,
    pub(crate) client_flow_transitions: ControlClientFlowTransitionsV1,
    pub(crate) stale_association_transitions: ControlStaleAssociationTransitionsV1,
    pub(crate) deferred_upstream_controls: ControlDeferredUpstreamControlsV1,
    pub(crate) tx_pool_controls: ControlTxPoolControlsV1,
    pub(crate) tx_rollovers: ControlTxRolloversV1,
    pub(crate) sync_payloads: ControlSyncPayloadsV1,
    pub(crate) recovery_payloads: ControlRecoveryPayloadsV1,
    pub(crate) reply_payloads: ControlReplyPayloadsV1,
    pub(crate) rx_controls: ControlRxControlsV1,
    pub(crate) wake: PendingControlWakeConsumerV1,
    pub(crate) deadline_updates: MaintenanceDeadlineUpdateConsumerV1,
    pub(crate) worker_send_publications: Vec<Option<WorkerSendPublicationControlV1>>,
}

#[must_use = "pending control-plane lifecycle owners must be terminally consumed"]
pub(super) struct ControlPlanePendingStateV1 {
    pub(super) worker_publication: Option<super::PendingWorkerPublicationV1>,
    pub(super) prepared_topology: Option<RetainedPreparedTopologyV1>,
    pub(super) handshake_transition: Option<OwnedHandshakeTransitionV1>,
}
