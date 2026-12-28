use super::{
    ControlDeferredUpstreamControlsV1, OwnedDeferredUpstreamControlV1, OwnedTxPoolControlV1,
    TxHandshakeStartControlV1, TxHandshakeStartProgressV1, TxPoolControlExecutionV1,
    TxPoolControlRequestV1,
};
use crate::cli::RuntimeConfig;
use crate::control_plane::session_controls::ack_publication::BoundTxHandshakeAckPublicationProgressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxPoolHandshakeDispatchV1;
use crate::control_plane::{
    ControlPlaneTxIdentityAuthorityV1, IcmpSequenceControlOwnersV1,
    UpstreamHandshakeCommitRequestV1,
};
use crate::flow_state::FlowAuthorityError;
use crate::flow_state::FlowAuthorityError::Topology;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::FlowTopologyError::OwnershipLost;
use crate::flow_state::OwnedClientFlowReservationV1::Pending;
use crate::flow_state::OwnedClientFlowReservationV1::Ready;
use crate::flow_state::send_transaction_core::sync_payload::ControlSyncPayloadsV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::acknowledge_unavailable_target_input;
use std::sync::Arc;

#[must_use = "bound Tx-pool control must execute against its exact control-plane owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::control_plane) struct BoundTxPoolControlExecutionV1<'lane, 'control> {
    pub(super) request: OwnedTxPoolControlV1<'lane>,
    pub(super) flows: &'control [Arc<FlowRuntimeStateV1>],
    pub(super) sequences: &'control mut IcmpSequenceControlOwnersV1,
    pub(super) identity_authority: &'control mut ControlPlaneTxIdentityAuthorityV1,
    pub(super) cfg: &'control RuntimeConfig,
}

#[must_use = "bound deferred control must execute against its exact control-plane owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::control_plane) struct BoundDeferredUpstreamControlExecutionV1<'control> {
    request: OwnedDeferredUpstreamControlV1,
    flows: &'control [Arc<FlowRuntimeStateV1>],
    sequences: &'control mut IcmpSequenceControlOwnersV1,
    identity_authority: &'control mut ControlPlaneTxIdentityAuthorityV1,
    cfg: &'control RuntimeConfig,
    sync_payloads: &'control mut ControlSyncPayloadsV1,
}

impl<'lane> OwnedTxPoolControlV1<'lane> {
    pub(in crate::control_plane) const fn worker_index(&self) -> usize {
        self.lane.worker_index()
    }

    pub(in crate::control_plane) fn bind_execution<'control>(
        self,
        flows: &'control [Arc<FlowRuntimeStateV1>],
        sequences: &'control mut IcmpSequenceControlOwnersV1,
        identity_authority: &'control mut ControlPlaneTxIdentityAuthorityV1,
        cfg: &'control RuntimeConfig,
    ) -> BoundTxPoolControlExecutionV1<'lane, 'control> {
        BoundTxPoolControlExecutionV1 {
            request: self,
            flows,
            sequences,
            identity_authority,
            cfg,
        }
    }
}

impl<'lane> BoundTxPoolControlExecutionV1<'lane, '_> {
    pub(in crate::control_plane) fn execute(
        self,
    ) -> Result<TxPoolControlExecutionV1<'lane>, RuntimeFailure> {
        let mut send_completed = false;
        let mut retained = false;
        let flow_return = None;
        let result: Result<Option<UpstreamHandshakeCommitRequestV1>, RuntimeFailure> = match self
            .dispatch_handshake()
        {
            BoundTxPoolHandshakeDispatchV1::Handshake(progress) => match progress {
                BoundTxHandshakeAckPublicationProgressV1::Failed(failed) => {
                    return Err(failed.terminalize());
                }
                BoundTxHandshakeAckPublicationProgressV1::Pending(pending) => {
                    pending.retain()?;
                    retained = true;
                    return Ok(TxPoolControlExecutionV1 {
                        handshake: None,
                        send_completed: false,
                        retained,
                        flow_return: None,
                    });
                }
                BoundTxHandshakeAckPublicationProgressV1::Ready(ready) => {
                    return ready.terminalize().complete_control_execution();
                }
            },
            BoundTxPoolHandshakeDispatchV1::Other(bound) => {
                let flow_index = bound.request.worker_index() / 2;
                let flow = bound.flows.get(flow_index).ok_or_else(|| {
                    RuntimeFailure::fatal_static("Tx-pool control referenced an unknown flow")
                })?;
                let sequence = bound.sequences.upstream_worker_capability(flow_index)?;
                let super::OwnedTxPoolControlV1 { lane, request } = bound.request;
                let result = match request {
                    TxPoolControlRequestV1::Received(observation) => {
                        let observation = observation.into_inner();
                        match observation
                            .execute_control_plane(
                                flow,
                                &sequence,
                                bound.identity_authority,
                                bound.cfg,
                            )
                            .map_err(|error| {
                                acknowledge_unavailable_target_input(error);
                                RuntimeFailure::fatal_static(
                                    "control-plane Tx-pool observation failed",
                                )
                            }) {
                            Ok(Some(prepared)) => bound
                                .sequences
                                .install_control_session(flow_index, prepared)
                                .map(|()| None),
                            Ok(None) => Ok(None),
                            Err(error) => Err(error),
                        }
                    }
                    TxPoolControlRequestV1::SendCompletion(completion) => {
                        let _lane = lane;
                        let completion = completion.into_inner();
                        send_completed = true;
                        match completion
                                .bind_exact_owner()
                                .complete()
                                .into_result()
                                .map_err(|_| {
                                    RuntimeFailure::fatal_static(
                                        "Tx control-send completion violated its lifecycle",
                                    )
                                }) {
                                Ok(completed) => completed
                                    .execute_deferred_control_plane(bound.cfg)
                                    .map_err(|error| {
                                        acknowledge_unavailable_target_input(error);
                                        RuntimeFailure::fatal_static(
                                            "deferred control after send completion failed",
                                        )
                                    })
                                    .and_then(|disposition| {
                                        if matches!(
                                            disposition,
                                            crate::flow_state::ReplyIdControlSendCompletion::Stale
                                        ) {
                                            Err(RuntimeFailure::fatal_static(
                                                "Tx control-send completion became stale after worker syscall",
                                            ))
                                        } else {
                                            Ok(None)
                                        }
                                    }),
                                Err(error) => Err(error),
                            }
                    }
                    TxPoolControlRequestV1::Handshake(request) => {
                        let _retained_until_process_exit = std::mem::ManuallyDrop::new(request);
                        Err(RuntimeFailure::fatal_static(
                            "handshake dispatch returned a non-handshake branch",
                        ))
                    }
                };
                sequence.retire_control_plane();
                result
            }
        };
        result.map(|handshake| TxPoolControlExecutionV1 {
            handshake,
            send_completed,
            retained,
            flow_return,
        })
    }
}

impl ControlDeferredUpstreamControlsV1 {
    pub(crate) fn try_take_one(
        &mut self,
    ) -> Result<Option<OwnedDeferredUpstreamControlV1>, RuntimeFailure> {
        if self.lanes.is_empty() {
            return Ok(None);
        }
        let start = self.next % self.lanes.len();
        for offset in 0..self.lanes.len() {
            let worker_index = (start + offset) % self.lanes.len();
            match self.lanes[worker_index].consumer.try_pop() {
                Ok(Some(request)) => {
                    self.next = (worker_index + 1) % self.lanes.len();
                    return Ok(Some(OwnedDeferredUpstreamControlV1 {
                        worker_index,
                        request,
                    }));
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(RuntimeFailure::fatal_static(
                        "deferred upstream-control lane was corrupted",
                    ));
                }
            }
        }
        self.next = (start + 1) % self.lanes.len();
        Ok(None)
    }
}

impl OwnedDeferredUpstreamControlV1 {
    pub(in crate::control_plane) fn bind_execution<'control>(
        self,
        flows: &'control [Arc<FlowRuntimeStateV1>],
        sequences: &'control mut IcmpSequenceControlOwnersV1,
        identity_authority: &'control mut ControlPlaneTxIdentityAuthorityV1,
        cfg: &'control RuntimeConfig,
        sync_payloads: &'control mut ControlSyncPayloadsV1,
    ) -> BoundDeferredUpstreamControlExecutionV1<'control> {
        BoundDeferredUpstreamControlExecutionV1 {
            request: self,
            flows,
            sequences,
            identity_authority,
            cfg,
            sync_payloads,
        }
    }
}

impl BoundDeferredUpstreamControlExecutionV1<'_> {
    pub(in crate::control_plane) fn execute(self) -> Result<(), RuntimeFailure> {
        let flow_index = self.request.worker_index / 2;
        let flow = self.flows.get(flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("deferred control referenced an unknown flow")
        })?;
        let capability = self.sequences.upstream_worker_capability(flow_index)?;
        let prepared = self
            .request
            .request
            .bind_execution(
                flow,
                capability,
                self.identity_authority,
                self.cfg,
                self.sync_payloads,
                flow_index,
            )
            .execute()?;
        if let Some(prepared) = prepared {
            self.sequences
                .install_control_session(flow_index, prepared)?;
        }
        Ok(())
    }
}

impl TxHandshakeStartControlV1 {
    pub(super) fn try_execute(
        mut self,
        flow: &Arc<FlowRuntimeStateV1>,
        cfg: &RuntimeConfig,
    ) -> Result<TxHandshakeStartProgressV1, FlowAuthorityError> {
        let reservation = if let Some(pending) = self.reservation.take() {
            pending.try_complete()?
        } else {
            match flow.begin_reserve_client_flow_owned() {
                Ok(reservation) => reservation,
                Err(error) if !error.class().is_fatal() => {
                    return Ok(TxHandshakeStartProgressV1::Pending(self));
                }
                Err(error) => return Err(error),
            }
        };
        let transaction = match reservation {
            Pending(reservation) => {
                self.reservation = Some(reservation);
                return Ok(TxHandshakeStartProgressV1::Pending(self));
            }
            Ready(transaction) => transaction,
        };
        let payload = self.request.proxy.take().ok_or(Topology(OwnershipLost))?;
        flow.execute_handshake_start_control_plane(
            transaction,
            payload,
            self.request.negotiation,
            cfg,
        )
        .map(|outcome| TxHandshakeStartProgressV1::Complete {
            outcome,
            _pending_width: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<TxHandshakeStartControlV1>()],
        })
    }
}
