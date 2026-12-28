use crate::atomic_core::DeferredSpscPushErrorV1::ConsumerClosed;
use crate::atomic_core::DeferredSpscPushErrorV1::Corrupted;
use crate::atomic_core::DeferredSpscPushErrorV1::CursorExhausted;
use crate::atomic_core::DeferredSpscPushErrorV1::Full;
use crate::control_plane::session_controls::ack_publication::{
    BoundHandshakeAckIngressV1, BusyDuplicateTxHandshakeAckConsumptionV1,
    PendingTxHandshakeAckPublicationV1, TxPoolControlRequestV1,
};
use crate::control_plane::session_controls::{
    BoundTxPoolFlowOwnerV1, UnboundTxPoolFlowOwnerV1, WorkerTxPoolControlProducerV1,
};
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedTxHandshakeObservationV1;
use crate::flow_state::ReplyIdControlSendCompletionV1;
use crate::runtime_support::RuntimeFailure;
use std::mem::ManuallyDrop;
use std::sync::Arc;

impl<State> WorkerTxPoolControlProducerV1<State> {
    /// Publish the syscall/cancellation evidence together with its exact flow
    /// owner. A rejected lane retains the whole transaction for fatal process
    /// teardown; neither the caller nor an abandonment drop runs cleanup.
    pub(crate) fn publish_send_completion(
        &mut self,
        completion: ReplyIdControlSendCompletionV1,
    ) -> Result<(), RuntimeFailure> {
        self.publish_bound_tx_pool_request(TxPoolControlRequestV1::send_completion(completion))
    }

    pub(in crate::control_plane::session_controls) fn publish_bound_tx_pool_request(
        &mut self,
        request: TxPoolControlRequestV1,
    ) -> Result<(), RuntimeFailure> {
        self.producer.try_push(request).map_err(|error| {
            let request = match error {
                Full(request)
                | ConsumerClosed(request)
                | CursorExhausted(request)
                | Corrupted(request) => request,
            };
            match request {
                TxPoolControlRequestV1::Handshake(pending) => {
                    // Fatal serving rejection retains the complete ACK request.
                    // Splitting off the flow would independently destroy its
                    // packet-bound observation before the process terminal.
                    let _retained_until_process_exit = ManuallyDrop::new(pending);
                }
                request => {
                    // A rejected serving-path publication cannot run the
                    // request's potentially rich resource destructor. The
                    // process is already entering the fixed fatal path, so
                    // retain the exact owner for process teardown instead.
                    let _retained_until_process_exit = ManuallyDrop::new(request);
                }
            }
            RuntimeFailure::fatal_static("lossless Tx-pool control lane rejected ownership")
        })?;
        self.wake.notify();
        Ok(())
    }

    pub(in crate::control_plane::session_controls) fn reclaim_flow_owner(
        &mut self,
    ) -> Result<(), RuntimeFailure> {
        let returned = self
            .flow_return_consumer
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("Tx flow-owner return lane was corrupted"))?;
        match (self.flow.is_some(), returned) {
            (false, Some(flow)) => self.flow = Some(flow),
            (true, Some(flow)) => {
                // Duplicate ownership is fatal, but releasing the returned
                // Arc here would make the serving failure branch perform rich
                // shared-owner cleanup. Retain it for process teardown.
                let _retained_until_process_exit = ManuallyDrop::new(flow);
                return Err(RuntimeFailure::fatal_static(
                    "Tx flow-owner return duplicated a live owner",
                ));
            }
            (_, None) => {}
        }
        Ok(())
    }

    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let Self {
            producer,
            send_task_consumer,
            retained_send,
            handshake_start_producer,
            flow,
            flow_return_consumer,
            wake,
            flow_state: _,
        } = self;
        let retained_failure = retained_send.is_some();
        let _retained_until_process_exit = retained_send.map(ManuallyDrop::new);
        producer.terminal_release();
        send_task_consumer.close();
        handshake_start_producer.terminal_release();
        flow_return_consumer.close();
        drop(flow);
        wake.terminal_release();
        if retained_failure {
            Err(RuntimeFailure::fatal_static(
                "Tx control-send owner reached terminal release with retained work",
            ))
        } else {
            Ok(())
        }
    }

    pub(in crate::control_plane::session_controls) fn bind_handshake_ack_publication(
        &mut self,
        observation: OwnedTxHandshakeObservationV1,
    ) -> Result<BoundHandshakeAckIngressV1, RuntimeFailure> {
        self.reclaim_flow_owner()?;
        let Some(flow) = self.flow.take() else {
            return Ok(BoundHandshakeAckIngressV1::BusyDuplicate(
                BusyDuplicateTxHandshakeAckConsumptionV1 {
                    observation,
                    _padding: [std::mem::MaybeUninit::uninit();
                        std::mem::size_of::<TxPoolControlRequestV1>()
                            - std::mem::size_of::<OwnedTxHandshakeObservationV1>()],
                },
            ));
        };
        Ok(BoundHandshakeAckIngressV1::Publish(
            TxPoolControlRequestV1::handshake(PendingTxHandshakeAckPublicationV1::bind(
                observation,
                flow,
            )),
        ))
    }
}

impl WorkerTxPoolControlProducerV1<UnboundTxPoolFlowOwnerV1> {
    pub(crate) fn bind_flow_owner(
        self,
        flow: Arc<FlowRuntimeStateV1>,
    ) -> WorkerTxPoolControlProducerV1<BoundTxPoolFlowOwnerV1> {
        let WorkerTxPoolControlProducerV1 {
            producer,
            send_task_consumer,
            retained_send,
            handshake_start_producer,
            flow: _,
            flow_return_consumer,
            wake,
            flow_state: _,
        } = self;
        WorkerTxPoolControlProducerV1 {
            producer,
            send_task_consumer,
            retained_send,
            handshake_start_producer,
            flow: Some(flow),
            flow_return_consumer,
            wake,
            flow_state: std::marker::PhantomData,
        }
    }
}
