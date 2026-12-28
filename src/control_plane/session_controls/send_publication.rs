use super::{ControlTxPoolControlLaneV1, FlowRuntimeStateV1};
#[cfg(test)]
use super::{ControlTxPoolControlsV1, TxPoolControlRequestV1};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(test)]
use crate::cli::RuntimeConfig;
use crate::control_plane::WorkerControlWakePermitV1;
#[cfg(test)]
use crate::control_plane::{ControlPlaneTxIdentityAuthorityV1, IcmpSequenceControlOwnersV1};
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(test)]
use std::sync::Arc;

/// Binds one prepared control send to the exact worker lane and the worker
/// wake that makes the publication observable. Queue visibility without the
/// post-publication wake can strand an in-flight reserve forever.
#[must_use = "bound Tx control-send publication must enqueue and wake exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundTxControlSendTaskPublicationV1<'lane, 'flow> {
    lane: &'lane mut ControlTxPoolControlLaneV1,
    flow: &'flow FlowRuntimeStateV1,
    task: std::mem::ManuallyDrop<Option<PreparedReplyIdControlSendV1>>,
}

impl Drop for BoundTxControlSendTaskPublicationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-send-publication-boundtxcontrolsendtaskpublication-drop|drop"]
    fn drop(&mut self) {
        if self.task.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(41));
            // The field is already ManuallyDrop, so unwind retains the exact
            // prepared owner in place. Normal protocol cleanup, allocation,
            // locks, and socket work are forbidden here.
        }
    }
}

impl ControlTxPoolControlLaneV1 {
    pub(super) fn bind_send_task_publication<'lane, 'flow>(
        &'lane mut self,
        flow: &'flow FlowRuntimeStateV1,
        task: PreparedReplyIdControlSendV1,
    ) -> BoundTxControlSendTaskPublicationV1<'lane, 'flow> {
        BoundTxControlSendTaskPublicationV1 {
            lane: self,
            flow,
            task: std::mem::ManuallyDrop::new(Some(task)),
        }
    }
}

impl BoundTxControlSendTaskPublicationV1<'_, '_> {
    pub(super) fn publish(mut self) {
        let task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound Tx control-send publication lost its exact task",
            )
        });
        if let Err(error) = self.lane.send_task_producer.try_push(task) {
            let _retained_until_process_exit = std::mem::ManuallyDrop::new(error.into_value());
            fatal_invariant_or_shutdown_static(
                "reserved Tx control-send task could not reach its worker",
            );
        }
        self.lane.send_in_flight = true;
        self.flow
            .notify_worker_control_plane(WorkerControlWakePermitV1::new());
    }
}

#[cfg(test)]
impl ControlTxPoolControlsV1 {
    pub(crate) fn publish_prepared_task_for_test(
        &mut self,
        flow: &FlowRuntimeStateV1,
        task: PreparedReplyIdControlSendV1,
    ) {
        assert_eq!(self.lanes.len(), 1, "fixture owns exactly one control lane");
        assert!(
            !self.lanes[0].send_in_flight,
            "no prior task may be replaced"
        );
        self.lanes[0]
            .bind_send_task_publication(flow, task)
            .publish();
    }

    pub(crate) fn complete_one_send_for_test(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &mut IcmpSequenceControlOwnersV1,
        identity: &mut ControlPlaneTxIdentityAuthorityV1,
        cfg: &RuntimeConfig,
    ) {
        let request = self
            .bind_next()
            .execute()
            .expect("coherent control completion lane")
            .expect("exact worker completion must be published");
        let worker = request.worker_index();
        assert!(matches!(
            &request.request,
            TxPoolControlRequestV1::SendCompletion(_)
        ));
        {
            let completed = request
                .bind_execution(flows, sequences, identity, cfg)
                .execute()
                .expect("actual control completion transaction");
            assert!(completed.send_completed);
            assert!(completed.handshake.is_none());
            assert!(!completed.retained);
            assert!(completed.flow_return.is_none());
        }
        self.complete_send(worker)
            .expect("complete the exact published control lane");
        assert!(
            self.bind_next().execute().unwrap().is_none(),
            "completion duplicated"
        );
        assert!(!self.lanes[worker].send_in_flight);
    }
}
