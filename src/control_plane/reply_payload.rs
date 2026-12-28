use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{DeferredSpscConsumerV1, DeferredSpscProducerV1, deferred_spsc_v1};
use crate::control_plane::WorkerControlWakePermitV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::runtime_support::RuntimeFailure;
use crate::worker_support::BoundReplyPayloadTaskV1;
use crate::worker_support::CompletedReplyPayloadSendV1;
use std::sync::Arc;
use std::time::Instant;

const REPLY_PAYLOAD_LANE_CAPACITY: usize = 1;

mod owned_task;
pub(crate) use owned_task::OwnedReplyPayloadTaskV1;

pub(crate) const fn workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<ReplyPayloadSendTaskV1, REPLY_PAYLOAD_LANE_CAPACITY>(false)
        .saturating_add(deferred_spsc_workspace_bytes_v1::<
            ReplyPayloadCompletionRequestV1,
            REPLY_PAYLOAD_LANE_CAPACITY,
        >(false))
        .saturating_add(std::mem::size_of::<WorkerReplyPayloadV1>())
        .saturating_add(std::mem::size_of::<ControlReplyPayloadLaneV1>())
}

#[must_use = "reply-payload completion must return to its control owner"]
struct ReplyPayloadCompletionRequestV1 {
    completed: Option<CompletedReplyPayloadSendV1>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(crate) struct WorkerReplyPayloadV1 {
    tasks: DeferredSpscConsumerV1<ReplyPayloadSendTaskV1, REPLY_PAYLOAD_LANE_CAPACITY>,
    completions:
        DeferredSpscProducerV1<ReplyPayloadCompletionRequestV1, REPLY_PAYLOAD_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

struct ControlReplyPayloadLaneV1 {
    tasks: DeferredSpscProducerV1<ReplyPayloadSendTaskV1, REPLY_PAYLOAD_LANE_CAPACITY>,
    completions:
        DeferredSpscConsumerV1<ReplyPayloadCompletionRequestV1, REPLY_PAYLOAD_LANE_CAPACITY>,
    task_outstanding: bool,
}

#[must_use]
pub(crate) struct ReplyPayloadBootstrapV1 {
    workers: Box<[Option<WorkerReplyPayloadV1>]>,
    control: Option<Box<[ControlReplyPayloadLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlReplyPayloadsV1 {
    lanes: Box<[ControlReplyPayloadLaneV1]>,
    next: usize,
}

impl ControlReplyPayloadsV1 {
    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let mut outstanding = false;
        for lane in self.lanes.into_vec() {
            lane.tasks.terminal_release();
            lane.completions.close();
            outstanding |= lane.task_outstanding;
        }
        if outstanding {
            Err(RuntimeFailure::fatal_static(
                "reply payload lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

fn reply_payload_lanes_inner_v1(
    flow_capacity: RuntimeWorkspaceCapacityV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ReplyPayloadBootstrapV1, RuntimeFailure> {
    let flow_count = flow_capacity.get();
    let mut workers = Vec::with_capacity(flow_count);
    let mut control = Vec::with_capacity(flow_count);
    for _ in 0..flow_count {
        let (task_tx, task_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create reply-payload task lane")
        })?;
        let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create reply-payload completion lane")
        })?;
        workers.push(Some(WorkerReplyPayloadV1 {
            tasks: task_rx,
            completions: completion_tx,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlReplyPayloadLaneV1 {
            tasks: task_tx,
            completions: completion_rx,
            task_outstanding: false,
        });
    }
    Ok(ReplyPayloadBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn reply_payload_lanes_from_workspace_v1(
    flow_count: RuntimeWorkspaceCapacityV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ReplyPayloadBootstrapV1, RuntimeFailure> {
    reply_payload_lanes_inner_v1(flow_count, wake)
}

#[cfg(test)]
pub(crate) fn reply_payload_lanes_v1(
    flow_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ReplyPayloadBootstrapV1, RuntimeFailure> {
    reply_payload_lanes_inner_v1(RuntimeWorkspaceCapacityV1::for_test(flow_count), wake)
}

impl ReplyPayloadBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "reply-payload control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        flow: usize,
    ) -> Result<WorkerReplyPayloadV1, RuntimeFailure> {
        self.workers
            .get_mut(flow)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("reply-payload worker endpoint was reused"))
    }

    pub(crate) fn take_control_plane(&mut self) -> Result<ControlReplyPayloadsV1, RuntimeFailure> {
        self.control
            .take()
            .map(|lanes| ControlReplyPayloadsV1 { lanes, next: 0 })
            .ok_or_else(|| RuntimeFailure::fatal_static("reply-payload control owner was reused"))
    }
}

impl WorkerReplyPayloadV1 {
    pub(crate) fn terminal_release(self) {
        let Self {
            tasks,
            completions,
            wake,
        } = self;
        tasks.close();
        completions.terminal_release();
        wake.terminal_release();
    }

    pub(crate) fn try_bind_task(
        &mut self,
    ) -> Result<Option<BoundReplyPayloadTaskV1<'_>>, RuntimeFailure> {
        let task = self
            .tasks
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("reply-payload task lane was corrupted"))?;
        Ok(task.map(|task| BoundReplyPayloadTaskV1::bind_lane_task(self, task)))
    }

    pub(crate) fn complete(
        &mut self,
        completed: CompletedReplyPayloadSendV1,
    ) -> Result<(), RuntimeFailure> {
        self.completions
            .try_push(ReplyPayloadCompletionRequestV1 {
                completed: Some(completed),
            })
            .map_err(|error| {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(error.into_value());
                RuntimeFailure::fatal_static(
                    "reserved reply-payload completion lane rejected ownership",
                )
            })?;
        self.wake.notify();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn finish_for_model(self) {
        self.terminal_release();
    }
}

impl ControlReplyPayloadsV1 {
    #[cfg(test)]
    pub(crate) fn take_one_completion_and_finish_for_model(
        self,
    ) -> Option<CompletedReplyPayloadSendV1> {
        let mut completed = None;
        for mut lane in self.lanes.into_vec() {
            if completed.is_none()
                && let Ok(Some(mut request)) = lane.completions.try_pop()
            {
                completed = request.completed.take();
            }
            lane.tasks.terminal_release();
            lane.completions.close();
        }
        completed
    }

    pub(super) fn finish_for_shutdown(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sync_payloads: &mut super::ControlSyncPayloadsV1,
    ) -> Result<bool, RuntimeFailure> {
        for (flow_index, lane) in self.lanes.iter_mut().enumerate() {
            let flow = flows.get(flow_index).ok_or_else(|| {
                RuntimeFailure::fatal_static("reply-payload lane referenced an unknown flow")
            })?;
            while finish_one_completion(lane, flow, flow_index, sync_payloads)? {}
        }
        Ok(self.lanes.iter().all(|lane| !lane.task_outstanding))
    }

    pub(super) fn service_one(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sync_payloads: &mut super::ControlSyncPayloadsV1,
    ) -> Result<bool, RuntimeFailure> {
        if self.lanes.is_empty() {
            return Ok(false);
        }
        let start = self.next % self.lanes.len();
        for offset in 0..self.lanes.len() {
            let flow = (start + offset) % self.lanes.len();
            if service_lane(
                &mut self.lanes[flow],
                flow,
                flows.get(flow).ok_or_else(|| {
                    RuntimeFailure::fatal_static("reply-payload lane referenced an unknown flow")
                })?,
                sync_payloads,
            )? {
                self.next = flow.wrapping_add(1);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn service_lane(
    lane: &mut ControlReplyPayloadLaneV1,
    flow_index: usize,
    flow: &FlowRuntimeStateV1,
    sync_payloads: &mut super::ControlSyncPayloadsV1,
) -> Result<bool, RuntimeFailure> {
    if finish_one_completion(lane, flow, flow_index, sync_payloads)? {
        return Ok(true);
    }
    if lane.task_outstanding {
        return Ok(false);
    }
    let Some(task) = flow.take_due_upstream_reply_payload_send_control_plane(Instant::now()) else {
        return Ok(false);
    };
    lane.tasks.try_push(task).map_err(|_| {
        RuntimeFailure::fatal_static("reserved reply-payload task lane rejected ownership")
    })?;
    lane.task_outstanding = true;
    flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
    Ok(true)
}

fn finish_one_completion(
    lane: &mut ControlReplyPayloadLaneV1,
    flow: &FlowRuntimeStateV1,
    flow_index: usize,
    sync_payloads: &mut super::ControlSyncPayloadsV1,
) -> Result<bool, RuntimeFailure> {
    let Some(mut request) = lane
        .completions
        .try_pop()
        .map_err(|_| RuntimeFailure::fatal_static("reply-payload completion lane was corrupted"))?
    else {
        return Ok(false);
    };
    if !lane.task_outstanding {
        return Err(RuntimeFailure::fatal_static(
            "reply-payload completion arrived without an outstanding task",
        ));
    }
    let completed = request.completed.take().ok_or_else(|| {
        RuntimeFailure::fatal_static("reply-payload completion lost bound terminal evidence")
    })?;
    let (resolution, mut recovery) = completed
        .terminalize_control_plane()
        .map_err(|_| RuntimeFailure::fatal_static("reply-payload completion became stale"))?;
    lane.task_outstanding = false;
    let terminal_payload = resolution.into_terminal_payload();
    if let Some(recovery) = recovery.take() {
        let payload = terminal_payload.ok_or_else(|| {
            RuntimeFailure::fatal_static("reply-payload recovery lost terminal payload")
        })?;
        let retention = flow.retain_upstream_recovery_packet_claim(payload, recovery);
        if matches!(
            retention,
            crate::flow_state::RecoveryPayloadRetention::ActivationConfirmed
                | crate::flow_state::RecoveryPayloadRetention::StaleSession
                | crate::flow_state::RecoveryPayloadRetention::Occupied
        ) {
            sync_payloads.reset_flow(flow_index)?;
        }
    } else if let Some(payload) = terminal_payload {
        payload.finish();
        sync_payloads.reset_flow(flow_index)?;
    }
    Ok(true)
}
