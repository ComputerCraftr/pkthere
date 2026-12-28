use super::{ControlTxPoolControlsV1, OwnedTxPoolControlV1, TxPoolControlRequestV1};
use crate::cli::RuntimeConfig;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::runtime_support::RuntimeFailure;
use std::sync::Arc;

impl ControlTxPoolControlsV1 {
    /// Applies every worker-returned send completion before the directional
    /// Tx owner may recycle control storage. Other late observations are
    /// irrelevant once shutdown owns terminal progress and are discarded as
    /// immutable evidence; they cannot create a new lifecycle transition.
    pub(in crate::control_plane) fn finish_control_sends_for_shutdown(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &mut IcmpSequenceControlOwnersV1,
        identity_authority: &mut ControlPlaneTxIdentityAuthorityV1,
        cfg: &RuntimeConfig,
    ) -> Result<bool, RuntimeFailure> {
        loop {
            let Some(request) = self.bind_next().execute()? else {
                break;
            };
            let worker_index = request.worker_index();
            match request.request {
                TxPoolControlRequestV1::Handshake(pending) => {
                    pending.into_inner().terminal_release()?;
                }
                TxPoolControlRequestV1::Received(_) => {}
                TxPoolControlRequestV1::SendCompletion(completion) => {
                    let (handshake, send_completed) = {
                        let super::TxPoolControlExecutionV1 {
                            handshake,
                            send_completed,
                            retained: _,
                            flow_return,
                        } = OwnedTxPoolControlV1 {
                            lane: request.lane,
                            request: TxPoolControlRequestV1::send_completion(
                                completion.into_inner(),
                            ),
                        }
                        .bind_execution(flows, sequences, identity_authority, cfg)
                        .execute()?;
                        if let Some(flow_return) = flow_return {
                            flow_return.publish()?;
                        }
                        (handshake, send_completed)
                    };
                    if !send_completed || handshake.is_some() {
                        return Err(RuntimeFailure::fatal_static(
                            "shutdown Tx completion produced an invalid disposition",
                        ));
                    }
                    self.complete_send(worker_index)?;
                }
            }
        }
        Ok(self.lanes.iter().all(|lane| !lane.send_in_flight))
    }

    pub(in crate::control_plane) fn finish_handshake_starts_for_shutdown(
        &mut self,
    ) -> Result<(), RuntimeFailure> {
        for lane in &mut self.lanes {
            if let Some(mut pending) = lane.pending_handshake_start.take() {
                if let Some(proxy) = pending.request.proxy.take() {
                    proxy.finish();
                }
                if let Some(reservation) = pending.reservation.take() {
                    reservation.cancel().map_err(|error| {
                        RuntimeFailure::fatal(format_args!(
                            "shutdown could not cancel pending Tx handshake reservation: {error}"
                        ))
                    })?;
                }
            }
            while let Some(mut request) = lane.handshake_start_consumer.try_pop().map_err(|_| {
                RuntimeFailure::fatal_static("Tx handshake-start lane was corrupted at shutdown")
            })? {
                request
                    .proxy
                    .take()
                    .ok_or_else(|| {
                        RuntimeFailure::fatal_static(
                            "queued Tx handshake start lost its payload at shutdown",
                        )
                    })?
                    .finish();
            }
        }
        Ok(())
    }
}
