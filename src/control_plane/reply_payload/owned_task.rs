//! Reply tasks carry their exact publication endpoint while framing is retained.
use super::WorkerReplyPayloadV1;
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use crate::worker_support::CompletedReplyPayloadSendV1;
use std::mem::ManuallyDrop;

#[must_use = "owned reply task must return its exact completion endpoint"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedReplyPayloadTaskV1 {
    worker: ManuallyDrop<Option<WorkerReplyPayloadV1>>,
    task: ManuallyDrop<Option<ReplyPayloadSendTaskV1>>,
}

#[must_use = "owned reply completion must publish before returning its endpoint"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedReplyCompletionPublicationV1 {
    worker: ManuallyDrop<Option<WorkerReplyPayloadV1>>,
    completed: ManuallyDrop<Option<CompletedReplyPayloadSendV1>>,
}

impl WorkerReplyPayloadV1 {
    pub(crate) fn claim_owned_task(
        slot: &mut Option<Self>,
    ) -> Result<Option<OwnedReplyPayloadTaskV1>, RuntimeFailure> {
        let worker = slot
            .as_mut()
            .ok_or_else(|| RuntimeFailure::fatal_static("reply endpoint is already retained"))?;
        let task = worker
            .tasks
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("reply-payload task lane was corrupted"))?;
        Ok(task.map(|task| OwnedReplyPayloadTaskV1 {
            worker: ManuallyDrop::new(slot.take()),
            task: ManuallyDrop::new(Some(task)),
        }))
    }
}

impl OwnedReplyPayloadTaskV1 {
    pub(crate) fn bind_actual_sync_backend(
        mut self,
        completed: &mut CompletedWorkerSyncSendV1,
    ) -> OwnedReplyCompletionPublicationV1 {
        let task = self
            .task
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("owned reply lost its task"));
        OwnedReplyCompletionPublicationV1 {
            worker: ManuallyDrop::new(self.worker.take()),
            completed: ManuallyDrop::new(Some(completed.complete_reply_task(task))),
        }
    }

    pub(crate) fn cancel_before_submission(mut self) -> OwnedReplyCompletionPublicationV1 {
        let task = self
            .task
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("owned reply lost its task"));
        OwnedReplyCompletionPublicationV1 {
            worker: ManuallyDrop::new(self.worker.take()),
            completed: ManuallyDrop::new(Some(CompletedReplyPayloadSendV1::cancel_task(task))),
        }
    }
}

impl OwnedReplyCompletionPublicationV1 {
    pub(crate) fn terminalize(mut self) -> Result<WorkerReplyPayloadV1, RuntimeFailure> {
        let completed = self.completed.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned reply completion lost its result")
        });
        self.worker
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("owned reply completion lost its endpoint")
            })
            .complete(completed)?;
        Ok(self.worker.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned reply completion lost returned endpoint")
        }))
    }
}

impl Drop for OwnedReplyPayloadTaskV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-owned-reply-task|drop"]
    fn drop(&mut self) {
        if self.worker.is_some() || self.task.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(26));
        }
    }
}

impl Drop for OwnedReplyCompletionPublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-owned-reply-publication|drop"]
    fn drop(&mut self) {
        if self.worker.is_some() || self.completed.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(27));
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::WorkerReplyPayloadV1;
    use crate::allocation_test_support::count_allocations;
    use crate::control_plane::{pending_control_wake_v1, reply_payload_lanes_v1};
    use crate::flow_state::{FlowRuntimeStateV1, reply_payload_task_for_test};

    #[test]
    #[doc = "pkthere-evidence|owned-reply-endpoint-cancellation|LIFECYCLE-API-SURFACE-001|production-core|native|control_plane::reply_payload::owned_task::tests::reply_task_retains_exact_endpoint_until_causal_cancellation_publishes"]
    #[doc = "pkthere-allocation-supplement|owned-reply-cancellation"]
    fn reply_task_retains_exact_endpoint_until_causal_cancellation_publishes() {
        let (wake, wake_consumer) = pending_control_wake_v1();
        let mut lanes = reply_payload_lanes_v1(1, &wake).expect("reply lanes");
        let mut worker = Some(lanes.take_worker(0).expect("worker endpoint"));
        let mut control = lanes.take_control_plane().expect("control endpoint");
        assert!(
            WorkerReplyPayloadV1::claim_owned_task(&mut worker)
                .expect("empty lane")
                .is_none()
        );
        assert!(worker.is_some());
        let flow = FlowRuntimeStateV1::new();
        let task = reply_payload_task_for_test(&flow, 9107);
        control.lanes[0]
            .tasks
            .try_push(task)
            .unwrap_or_else(|_| panic!("publish actual reply task"));
        let (returned, allocations) = count_allocations(|| {
            let task = WorkerReplyPayloadV1::claim_owned_task(&mut worker)
                .expect("claim actual task")
                .expect("task ready");
            assert!(worker.is_none(), "task retains its exact endpoint");
            assert!(
                WorkerReplyPayloadV1::claim_owned_task(&mut worker).is_err(),
                "duplicate claim fails"
            );
            task.cancel_before_submission().terminalize()
        });
        assert_eq!(allocations, 0);
        worker = Some(returned.expect("exact endpoint returned after publication"));
        let mut request = control.lanes[0]
            .completions
            .try_pop()
            .expect("completion lane")
            .expect("one completion");
        assert!(
            control.lanes[0]
                .completions
                .try_pop()
                .expect("completion drained")
                .is_none()
        );
        let (resolution, recovery) = request
            .completed
            .take()
            .expect("actual completion")
            .terminalize_control_plane()
            .expect("resolve exact task");
        assert!(
            recovery.is_none(),
            "cancellation cannot manufacture recovery"
        );
        if let Some(payload) = resolution.into_terminal_payload() {
            payload.finish();
        }
        assert!(
            WorkerReplyPayloadV1::claim_owned_task(&mut worker)
                .expect("returned endpoint")
                .is_none()
        );
        let _reset = flow.reset();
        worker.take().expect("returned endpoint").terminal_release();
        control.terminal_release().expect("control finality");
        wake.terminal_release();
        drop(wake_consumer);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-owned-reply-task|drop"]
    #[doc = "pkthere-allocation-evidence|allocation-drop-owned-reply-publication|drop"]
    fn reply_abandonment_retains_exact_endpoint_without_publication_or_allocation() {
        for abandon_publication in [false, true] {
            let (wake, _wake_consumer) = pending_control_wake_v1();
            let mut lanes = reply_payload_lanes_v1(1, &wake).expect("reply lanes");
            let mut worker = Some(lanes.take_worker(0).expect("worker endpoint"));
            let mut control = lanes.take_control_plane().expect("control endpoint");
            let flow = FlowRuntimeStateV1::new();
            control.lanes[0]
                .tasks
                .try_push(reply_payload_task_for_test(&flow, 9107))
                .unwrap_or_else(|_| panic!("publish actual task"));
            let task = WorkerReplyPayloadV1::claim_owned_task(&mut worker)
                .expect("exact claim")
                .expect("actual task");
            let ((), allocations) = if abandon_publication {
                let terminal = task.cancel_before_submission();
                count_allocations(|| drop(terminal))
            } else {
                count_allocations(|| drop(task))
            };
            assert_eq!(allocations, 0);
            assert!(
                worker.is_none(),
                "abandonment cannot release retained endpoint"
            );
            assert!(
                control.lanes[0]
                    .completions
                    .try_pop()
                    .expect("completion lane")
                    .is_none(),
                "abandonment cannot invent publication"
            );
            control.terminal_release().expect("control finality");
            wake.terminal_release();
        }
    }
}
