use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{DeferredSpscConsumerV1, DeferredSpscProducerV1, deferred_spsc_v1};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::control_plane::DeferredUpstreamControlRequestV1;
use crate::flow_state::CompletedRecoverySendV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::RecoveryPacketClaimV1;
use crate::flow_state::RecoveryPayloadSendTaskV1;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use crate::worker_support::RecoveryPayloadRetentionV1;
use std::sync::Arc;

const RECOVERY_LANE_CAPACITY: usize = 1;

mod owned_task;
pub(crate) use owned_task::PreparedOwnedRecoveryPayloadSendTaskV1;
mod retry_backend;
pub(crate) use retry_backend::{BoundRecoveryRetryV1, RecoveryBackendResourcesV1};

/// Created only by the private failed-backend transaction while it owns the
/// actual backend failure and the exact task bound before execution.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryBackendFailureProofV1 {
    private: (),
}

impl RecoveryBackendFailureProofV1 {
    pub(crate) fn consume(self) {
        match self {
            Self { private: () } => {}
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static RECOVERY_COMPLETION_PUBLICATION_ABANDONMENTS_V1: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
}

#[cfg(test)]
fn reset_recovery_completion_publication_abandonments_v1() {
    RECOVERY_COMPLETION_PUBLICATION_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
fn recovery_completion_publication_abandonments_v1() -> u64 {
    RECOVERY_COMPLETION_PUBLICATION_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

pub(crate) const fn workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<RecoveryRetentionRequestV1, RECOVERY_LANE_CAPACITY>(false)
        .saturating_add(deferred_spsc_workspace_bytes_v1::<
            RecoveryPayloadSendTaskV1,
            RECOVERY_LANE_CAPACITY,
        >(false))
        .saturating_add(deferred_spsc_workspace_bytes_v1::<
            RecoveryCompletionRequestV1,
            RECOVERY_LANE_CAPACITY,
        >(false))
        .saturating_add(std::mem::size_of::<WorkerRecoveryPayloadV1>())
        .saturating_add(std::mem::size_of::<ControlRecoveryPayloadLaneV1>())
}

#[must_use = "recovery payload ownership must reach its control owner or return to the worker"]
struct RecoveryRetentionRequestV1 {
    proxy: Option<ControlPacketProxyV1>,
    retention: Option<RecoveryPayloadRetentionV1>,
    #[cfg(all(test, not(loom)))]
    retention_probe: Option<Arc<()>>,
}

#[must_use = "recovery completion must reach the control owner"]
struct RecoveryCompletionRequestV1 {
    completion: Option<CompletedRecoverySendV1<RecoveryPacketClaimV1>>,
    expected_ack_destination: Option<ExpectedUpstreamAckDestinationV1>,
    #[cfg(test)]
    retention_probe: Option<Arc<()>>,
}

#[must_use = "bound recovery completion must publish its exact terminal evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRecoveryCompletionPublicationV1<'worker> {
    worker: &'worker mut WorkerRecoveryPayloadV1,
    request: Option<std::mem::ManuallyDrop<RecoveryCompletionRequestV1>>,
}

#[must_use = "bound recovery task must complete or cancel its exact worker lease"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRecoveryPayloadSendTaskV1<'worker> {
    worker: Option<&'worker mut WorkerRecoveryPayloadV1>,
    task: Option<std::mem::ManuallyDrop<RecoveryPayloadSendTaskV1>>,
    #[cfg(all(test, not(loom)))]
    retention_probe: Option<std::mem::ManuallyDrop<Arc<()>>>,
}

#[must_use = "bound recovery retention must publish its exact packet proxy and send evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRecoveryRetentionPublicationV1<'worker> {
    worker: &'worker mut WorkerRecoveryRetentionV1,
    request: Option<std::mem::ManuallyDrop<RecoveryRetentionRequestV1>>,
}

fn record_recovery_completion_publication_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(10));
    #[cfg(test)]
    RECOVERY_COMPLETION_PUBLICATION_ABANDONMENTS_V1
        .with(|count| count.set(count.get().saturating_add(1)));
}

#[must_use]
pub(crate) struct WorkerRecoveryPayloadV1 {
    retention: WorkerRecoveryRetentionV1,
    tasks: DeferredSpscConsumerV1<RecoveryPayloadSendTaskV1, RECOVERY_LANE_CAPACITY>,
    completions: DeferredSpscProducerV1<RecoveryCompletionRequestV1, RECOVERY_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

/// Unique worker-direction producer for transferring an owned recovery payload.
/// It is deliberately separate from retry-send ownership because both C2U and
/// U2C may create recovery payloads, while only C2U services retry sends.
#[must_use = "the recovery-retention producer must be published or terminally released"]
pub(crate) struct WorkerRecoveryRetentionV1 {
    retention: DeferredSpscProducerV1<RecoveryRetentionRequestV1, RECOVERY_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

#[must_use]
pub(crate) enum RecoveryRetentionPublicationV1 {
    Published,
    Rejected,
}

struct ControlRecoveryPayloadLaneV1 {
    retention: DeferredSpscConsumerV1<RecoveryRetentionRequestV1, RECOVERY_LANE_CAPACITY>,
    tasks: DeferredSpscProducerV1<RecoveryPayloadSendTaskV1, RECOVERY_LANE_CAPACITY>,
    completions: DeferredSpscConsumerV1<RecoveryCompletionRequestV1, RECOVERY_LANE_CAPACITY>,
    task_outstanding: bool,
}

#[must_use]
pub(crate) struct RecoveryPayloadBootstrapV1 {
    client_workers: Box<[Option<WorkerRecoveryPayloadV1>]>,
    control: Option<Box<[ControlRecoveryPayloadLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlRecoveryPayloadsV1 {
    lanes: Box<[ControlRecoveryPayloadLaneV1]>,
    next: usize,
}

impl ControlRecoveryPayloadsV1 {
    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let mut outstanding = false;
        for lane in self.lanes.into_vec() {
            lane.retention.close();
            lane.tasks.terminal_release();
            lane.completions.close();
            outstanding |= lane.task_outstanding;
        }
        if outstanding {
            Err(RuntimeFailure::fatal_static(
                "recovery payload lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

#[must_use = "bound recovery service must execute with its exact control authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundRecoveryServiceV1<'a> {
    owner: &'a mut ControlRecoveryPayloadsV1,
    flows: &'a [Arc<FlowRuntimeStateV1>],
    sequences: &'a mut super::IcmpSequenceControlOwnersV1,
    identity_authority: &'a mut super::ControlPlaneTxIdentityAuthorityV1,
    sync_payloads: &'a mut super::ControlSyncPayloadsV1,
    cfg: &'a RuntimeConfig,
}

#[must_use = "bound recovery shutdown must execute with its exact finality authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundRecoveryShutdownV1<'a> {
    owner: &'a mut ControlRecoveryPayloadsV1,
    flows: &'a [Arc<FlowRuntimeStateV1>],
    sync_payloads: &'a mut super::ControlSyncPayloadsV1,
}

#[must_use = "bound recovery lane service must execute with its exact lane authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundRecoveryLaneServiceV1<'a> {
    lane: &'a mut ControlRecoveryPayloadLaneV1,
    flow_index: usize,
    flows: &'a [Arc<FlowRuntimeStateV1>],
    sequences: &'a mut super::IcmpSequenceControlOwnersV1,
    identity_authority: &'a mut super::ControlPlaneTxIdentityAuthorityV1,
    sync_payloads: &'a mut super::ControlSyncPayloadsV1,
    cfg: &'a RuntimeConfig,
}

fn recovery_payload_lanes_inner_v1(
    flow_capacity: RuntimeWorkspaceCapacityV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RecoveryPayloadBootstrapV1, RuntimeFailure> {
    let flow_count = flow_capacity.get();
    let mut client_workers = Vec::with_capacity(flow_count);
    let mut control = Vec::with_capacity(flow_count);
    for _ in 0..flow_count {
        let (client_retention_tx, client_retention_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create recovery retention lane")
        })?;
        let (task_tx, task_rx) = deferred_spsc_v1()
            .map_err(|_| RuntimeFailure::fatal_static("could not create recovery task lane"))?;
        let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create recovery completion lane")
        })?;
        client_workers.push(Some(WorkerRecoveryPayloadV1 {
            retention: WorkerRecoveryRetentionV1 {
                retention: client_retention_tx,
                wake: wake.clone_for_transfer(),
            },
            tasks: task_rx,
            completions: completion_tx,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlRecoveryPayloadLaneV1 {
            retention: client_retention_rx,
            tasks: task_tx,
            completions: completion_rx,
            task_outstanding: false,
        });
    }
    Ok(RecoveryPayloadBootstrapV1 {
        client_workers: client_workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn recovery_payload_lanes_from_workspace_v1(
    flow_count: RuntimeWorkspaceCapacityV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RecoveryPayloadBootstrapV1, RuntimeFailure> {
    recovery_payload_lanes_inner_v1(flow_count, wake)
}

#[cfg(test)]
pub(crate) fn recovery_payload_lanes_v1(
    flow_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RecoveryPayloadBootstrapV1, RuntimeFailure> {
    recovery_payload_lanes_inner_v1(RuntimeWorkspaceCapacityV1::for_test(flow_count), wake)
}

impl RecoveryPayloadBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.client_workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "recovery payload control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_client_worker(
        &mut self,
        flow: usize,
    ) -> Result<WorkerRecoveryPayloadV1, RuntimeFailure> {
        self.client_workers
            .get_mut(flow)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("client recovery endpoint was reused"))
    }

    pub(crate) fn take_control_plane(
        &mut self,
    ) -> Result<ControlRecoveryPayloadsV1, RuntimeFailure> {
        self.control
            .take()
            .map(|lanes| ControlRecoveryPayloadsV1 { lanes, next: 0 })
            .ok_or_else(|| RuntimeFailure::fatal_static("recovery control owner was reused"))
    }
}

impl WorkerRecoveryPayloadV1 {
    pub(crate) fn terminal_release(self) {
        let Self {
            retention,
            tasks,
            completions,
            wake: payload_wake,
        } = self;
        let WorkerRecoveryRetentionV1 {
            retention: retention_requests,
            wake: retention_wake,
        } = retention;
        retention_requests.terminal_release();
        retention_wake.terminal_release();
        tasks.close();
        completions.terminal_release();
        payload_wake.terminal_release();
    }

    pub(crate) fn retention_mut(&mut self) -> &mut WorkerRecoveryRetentionV1 {
        &mut self.retention
    }

    pub(crate) fn try_bind_task(
        &mut self,
    ) -> Result<Option<BoundRecoveryPayloadSendTaskV1<'_>>, RuntimeFailure> {
        self.tasks
            .try_pop()
            .map(|task| {
                task.map(|task| BoundRecoveryPayloadSendTaskV1 {
                    worker: Some(self),
                    task: Some(std::mem::ManuallyDrop::new(task)),
                    #[cfg(all(test, not(loom)))]
                    retention_probe: None,
                })
            })
            .map_err(|_| RuntimeFailure::fatal_static("recovery task lane was corrupted"))
    }

    pub(crate) fn finish_for_worker_shutdown(&mut self) -> Result<(), RuntimeFailure> {
        while let Some(task) = self.try_bind_task()? {
            task.cancel_before_submission().terminalize()?;
        }
        Ok(())
    }

    fn notify(&self) {
        self.wake.notify();
    }
}

impl<'worker> BoundRecoveryPayloadSendTaskV1<'worker> {
    fn bind_actual_backend(
        mut self,
        terminal: &CompletedWorkerSyncSendV1,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    ) -> BoundRecoveryCompletionPublicationV1<'worker> {
        let task = std::mem::ManuallyDrop::into_inner(self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound recovery payload task lost its exact worker lease",
            )
        }));
        let completion = task.complete_actual_sync_backend(terminal);
        self.bind_completed(completion, expected_ack_destination)
    }

    fn bind_completed(
        mut self,
        completion: CompletedRecoverySendV1<RecoveryPacketClaimV1>,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    ) -> BoundRecoveryCompletionPublicationV1<'worker> {
        BoundRecoveryCompletionPublicationV1 {
            worker: self.worker.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound recovery payload task lost its publication authority",
                )
            }),
            request: Some(std::mem::ManuallyDrop::new(RecoveryCompletionRequestV1 {
                completion: Some(completion),
                expected_ack_destination: Some(expected_ack_destination),
                #[cfg(test)]
                retention_probe: None,
            })),
        }
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-control-plane-recovery-payload-boundrecoverypayloadsendtask-cancel-before-submission|hot"]
    pub(crate) fn cancel_before_submission(
        mut self,
    ) -> BoundRecoveryCompletionPublicationV1<'worker> {
        let task = std::mem::ManuallyDrop::into_inner(self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound recovery payload task lost its exact worker lease",
            )
        }));
        BoundRecoveryCompletionPublicationV1 {
            worker: self.worker.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound recovery payload task lost its publication authority",
                )
            }),
            request: Some(std::mem::ManuallyDrop::new(RecoveryCompletionRequestV1 {
                completion: Some(task.cancel_before_submission()),
                expected_ack_destination: None,
                #[cfg(test)]
                retention_probe: None,
            })),
        }
    }
}

impl Drop for BoundRecoveryPayloadSendTaskV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-recovery-payload-boundrecoverypayloadsendtask-drop|drop"]
    fn drop(&mut self) {
        #[cfg(any(not(test), loom))]
        let armed = self.task.is_some();
        #[cfg(all(test, not(loom)))]
        let armed = self.task.is_some() || self.retention_probe.is_some();
        if armed {
            record_recovery_completion_publication_abandonment_v1();
        }
    }
}

impl<'worker> BoundRecoveryCompletionPublicationV1<'worker> {
    pub(crate) fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let request =
            std::mem::ManuallyDrop::into_inner(self.request.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound recovery completion lost its exact publication owner",
                )
            }));
        match self.worker.completions.try_push(request) {
            Ok(()) => {
                self.worker.notify();
                Ok(())
            }
            Err(error) => {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(error.into_value());
                record_recovery_completion_publication_abandonment_v1();
                Err(RuntimeFailure::fatal_static(
                    "reserved recovery completion lane rejected ownership",
                ))
            }
        }
    }
}

impl Drop for BoundRecoveryCompletionPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-recovery-payload-boundrecoverycompletionpublication-drop|drop"]
    fn drop(&mut self) {
        if self.request.is_some() {
            record_recovery_completion_publication_abandonment_v1();
        }
    }
}

impl WorkerRecoveryRetentionV1 {
    pub(crate) fn bind_retention(
        &mut self,
        proxy: ControlPacketProxyV1,
        retention: RecoveryPayloadRetentionV1,
    ) -> BoundRecoveryRetentionPublicationV1<'_> {
        BoundRecoveryRetentionPublicationV1 {
            worker: self,
            request: Some(std::mem::ManuallyDrop::new(RecoveryRetentionRequestV1 {
                proxy: Some(proxy),
                retention: Some(retention),
                #[cfg(all(test, not(loom)))]
                retention_probe: None,
            })),
        }
    }

    fn notify(&self) {
        self.wake.notify();
    }
}

impl<'worker> BoundRecoveryRetentionPublicationV1<'worker> {
    pub(crate) fn terminalize(mut self) -> RecoveryRetentionPublicationV1 {
        let request =
            std::mem::ManuallyDrop::into_inner(self.request.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound recovery retention lost its exact request",
                )
            }));
        match self.worker.retention.try_push(request) {
            Ok(()) => {
                self.worker.notify();
                RecoveryRetentionPublicationV1::Published
            }
            Err(error) => {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(error.into_value());
                record_recovery_completion_publication_abandonment_v1();
                RecoveryRetentionPublicationV1::Rejected
            }
        }
    }
}

#[cfg(test)]
mod test_support;

impl Drop for BoundRecoveryRetentionPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-recovery-payload-boundrecoveryretentionpublication-drop|drop"]
    fn drop(&mut self) {
        if self.request.is_some() {
            record_recovery_completion_publication_abandonment_v1();
        }
    }
}

impl ControlRecoveryPayloadsV1 {
    pub(super) fn bind_shutdown<'a>(
        &'a mut self,
        flows: &'a [Arc<FlowRuntimeStateV1>],
        sync_payloads: &'a mut super::ControlSyncPayloadsV1,
    ) -> BoundRecoveryShutdownV1<'a> {
        BoundRecoveryShutdownV1 {
            owner: self,
            flows,
            sync_payloads,
        }
    }

    pub(super) fn bind_service<'a>(
        &'a mut self,
        flows: &'a [Arc<FlowRuntimeStateV1>],
        sequences: &'a mut super::IcmpSequenceControlOwnersV1,
        identity_authority: &'a mut super::ControlPlaneTxIdentityAuthorityV1,
        sync_payloads: &'a mut super::ControlSyncPayloadsV1,
        cfg: &'a RuntimeConfig,
    ) -> BoundRecoveryServiceV1<'a> {
        BoundRecoveryServiceV1 {
            owner: self,
            flows,
            sequences,
            identity_authority,
            sync_payloads,
            cfg,
        }
    }
}

impl BoundRecoveryShutdownV1<'_> {
    pub(super) fn execute(self) -> Result<bool, RuntimeFailure> {
        for (flow_index, lane) in self.owner.lanes.iter_mut().enumerate() {
            let flow = self.flows.get(flow_index).ok_or_else(|| {
                RuntimeFailure::fatal_static("recovery lane referenced an unknown flow")
            })?;
            while let Some(mut request) = lane.completions.try_pop().map_err(|_| {
                RuntimeFailure::fatal_static("recovery completion lane was corrupted at shutdown")
            })? {
                if !lane.task_outstanding {
                    return Err(RuntimeFailure::fatal_static(
                        "recovery shutdown completion had no outstanding task",
                    ));
                }
                let completion = request.completion.take().ok_or_else(|| {
                    RuntimeFailure::fatal_static(
                        "recovery shutdown completion lost its sealed evidence",
                    )
                })?;
                let result = completion.bind_control_plane(flow).execute().map_err(|_| {
                    RuntimeFailure::fatal_static("recovery shutdown completion became stale")
                })?;
                if result.into_shutdown_packet_retired() {
                    self.sync_payloads.reset_flow(flow_index)?;
                }
                lane.task_outstanding = false;
            }
            while pop_retention(lane)?.is_some() {}
        }
        Ok(self.owner.lanes.iter().all(|lane| !lane.task_outstanding))
    }
}

impl BoundRecoveryServiceV1<'_> {
    pub(super) fn execute(self) -> Result<bool, RuntimeFailure> {
        if self.owner.lanes.is_empty() {
            return Ok(false);
        }
        let start = self.owner.next % self.owner.lanes.len();
        for offset in 0..self.owner.lanes.len() {
            let flow = (start + offset) % self.owner.lanes.len();
            if (BoundRecoveryLaneServiceV1 {
                lane: &mut self.owner.lanes[flow],
                flow_index: flow,
                flows: self.flows,
                sequences: self.sequences,
                identity_authority: self.identity_authority,
                sync_payloads: self.sync_payloads,
                cfg: self.cfg,
            })
            .execute()?
            {
                self.owner.next = flow.wrapping_add(1);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl BoundRecoveryLaneServiceV1<'_> {
    fn execute(self) -> Result<bool, RuntimeFailure> {
        let flow = self.flows.get(self.flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("recovery lane referenced an unknown flow")
        })?;
        if let Some(mut request) =
            self.lane.completions.try_pop().map_err(|_| {
                RuntimeFailure::fatal_static("recovery completion lane was corrupted")
            })?
        {
            if !self.lane.task_outstanding {
                return Err(RuntimeFailure::fatal_static(
                    "recovery completion arrived without an outstanding task",
                ));
            }
            let completion = request.completion.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("recovery completion lost syscall evidence")
            })?;
            let completed_at = completion.completed_at();
            let result = completion
                .bind_control_plane(flow)
                .execute()
                .map_err(|_| RuntimeFailure::fatal_static("recovery completion became stale"))?;
            self.lane.task_outstanding = false;
            if result.packet_retired() {
                self.sync_payloads.reset_flow(self.flow_index)?;
            }
            if let Some(reset) = result.into_pending_reset() {
                let expected = request.expected_ack_destination.take().ok_or_else(|| {
                    RuntimeFailure::fatal_static("recovery reset lost installed-route evidence")
                })?;
                let control = DeferredUpstreamControlRequestV1::from_recovery_completion(
                    reset,
                    completed_at,
                    expected,
                );
                let sequence = self.sequences.upstream_worker_capability(self.flow_index)?;
                control
                    .bind_execution(
                        flow,
                        sequence,
                        self.identity_authority,
                        self.cfg,
                        self.sync_payloads,
                        self.flow_index,
                    )
                    .execute()?;
            }
            return Ok(true);
        }
        if let Some(mut request) = pop_retention(self.lane)? {
            let proxy = request.proxy.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("recovery retention lost its control proxy")
            })?;
            let retention = request.retention.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("recovery retention lost send evidence")
            })?;
            let retention = flow.retain_upstream_recovery_packet_claim(proxy, retention);
            if matches!(
                retention,
                crate::flow_state::RecoveryPayloadRetention::ActivationConfirmed
                    | crate::flow_state::RecoveryPayloadRetention::StaleSession
                    | crate::flow_state::RecoveryPayloadRetention::Occupied
            ) {
                self.sync_payloads.reset_flow(self.flow_index)?;
            }
            return Ok(true);
        }
        if self.lane.task_outstanding {
            return Ok(false);
        }
        let task = flow
            .take_due_upstream_recovery_payload_send_control_plane()
            .map_err(|_| {
                RuntimeFailure::fatal_static("recovery task ownership was inconsistent")
            })?;
        let Some(task) = task else {
            return Ok(false);
        };
        self.lane.tasks.try_push(task).map_err(|_| {
            RuntimeFailure::fatal_static("reserved recovery task lane rejected ownership")
        })?;
        self.lane.task_outstanding = true;
        Ok(true)
    }
}

fn pop_retention(
    lane: &mut ControlRecoveryPayloadLaneV1,
) -> Result<Option<RecoveryRetentionRequestV1>, RuntimeFailure> {
    lane.retention
        .try_pop()
        .map_err(|_| RuntimeFailure::fatal_static("client recovery retention lane was corrupted"))
}

#[cfg(all(test, not(loom)))]
mod allocation_tests;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests;
