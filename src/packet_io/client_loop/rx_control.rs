use super::{ClientLoopState, ClientWorkerContext, Instant, PacketContext};
use crate::control_plane::ClientFlowTransitionRequestV1;
use crate::control_plane::InitialCandidatePacketV1::Expired;
use crate::control_plane::InitialCandidatePacketV1::Missing;
use crate::control_plane::InitialCandidatePacketV1::Ready;
use crate::control_plane::RxControlResponseV1::Activation;
use crate::control_plane::RxControlResponseV1::CandidateReply;
use crate::control_plane::RxControlResponseV1::InitialCandidateActivation;
use crate::control_plane::RxControlResponseV1::PromotionRejected;
use crate::control_plane::RxControlResponseV1::Reply;
use crate::control_plane::RxControlResponseV1::ResetChallenge;
use crate::net::packet_transaction::WorkerSendServingPermitV1;
use crate::net::packet_transaction::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Published;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Rejected;
use crate::net::packet_transaction::client_loop::transitions::send_activated_client_flow_payload;
use crate::net::packet_transaction::sync_buffer::emit_local_reset_required;
use crate::net::packet_transaction::sync_buffer::emit_local_session_activated;
use crate::net::packet_transaction::sync_buffer::execute_rx_control_reply_v1;
use crate::runtime_support::RuntimeFailure;

pub(super) fn service_response(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<(), RuntimeFailure> {
    let Some(response) = state.rx_control.try_take_response()? else {
        return Ok(());
    };
    let send = send_permit.installed();
    let mut packet_context = PacketContext::new(
        context.worker_id,
        context.t_start,
        Instant::now(),
        context.cfg,
        context.stats,
        context.flow_state,
    );
    match response {
        ResetChallenge { task, .. } => {
            let (route, reset, sequence, trace) = task.into_parts();
            emit_local_reset_required(
                &mut packet_context,
                &mut send.bundle,
                &route,
                reset,
                sequence,
                Some(trace),
            )
            .complete_untracked_control();
        }
        Reply { task, .. } => {
            execute_rx_control_reply_v1(&mut packet_context, &mut send.bundle, task)
                .complete_untracked_control();
        }
        CandidateReply { task, .. } => {
            task.bind_execution(&mut state.rx_control, &mut packet_context, &mut send.bundle)
                .execute()?;
        }
        Activation(response) => {
            emit_local_session_activated(
                &mut packet_context,
                &mut send.bundle,
                &response.route,
                response.activated,
                Some(response.trace),
            )
            .complete_untracked_control();
            send_activated_client_flow_payload(context, state, send_permit, response.payload)?;
        }
        InitialCandidateActivation { activation, .. } => {
            let packet = super::sync_payload_mut(&mut state.sync_payload)
                .take_for_initial_candidate_activation(&activation, Instant::now())?;
            match packet {
                Ready { payload, candidate } => {
                    let source = candidate
                        .listener_flow
                        .inbound
                        .map(|flow| flow.src)
                        .ok_or_else(|| {
                            RuntimeFailure::fatal_static(
                                "initial candidate activation lost its admitted source",
                            )
                        })?;
                    let identity = payload
                        .admitted_identity()
                        .filter(|identity| identity.matches_initial_candidate(candidate))
                        .ok_or_else(|| {
                            RuntimeFailure::fatal_static(
                                "initial candidate activation did not match its retained packet",
                            )
                        })?;
                    let request = ClientFlowTransitionRequestV1::new(
                        source,
                        candidate,
                        context.worker_pair_id,
                        &payload,
                        identity,
                    );
                    let transition = state.client_flow_transitions.take().ok_or_else(|| {
                        RuntimeFailure::fatal_static(
                            "initial candidate activation lost its worker transition owner",
                        )
                    })?;
                    let rejected = match transition.begin(request, payload) {
                        Published { transition, .. } => {
                            state.client_flow_transitions = Some(transition);
                            None
                        }
                        Rejected {
                            transition,
                            payload,
                        } => {
                            state.client_flow_transitions = Some(transition);
                            Some(std::mem::ManuallyDrop::into_inner(payload))
                        }
                    };
                    if let Some(payload) = rejected {
                        send.receiver
                            .bind_terminal_payload_v1(payload, context.stats)
                            .terminalize()
                            .map_err(|_| {
                                RuntimeFailure::fatal_static(
                                    "rejected initial candidate duplicated receive ownership",
                                )
                            })?;
                        return Err(RuntimeFailure::fatal_static(
                            "reserved initial candidate transition lane rejected ownership",
                        ));
                    }
                }
                Expired(expired) => {
                    let finality = WorkerSyncPayloadFinalityV1::for_receiver(
                        &mut send.receiver,
                        context.stats,
                    );
                    expired
                        .bind_worker_finality(finality, context.cfg)
                        .terminalize()?;
                }
                Missing => {}
            }
        }
        PromotionRejected { payload, .. } => {
            send.receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static("rejected promotion duplicated receive ownership")
                })?;
        }
    }
    Ok(())
}
