use crate::net::packet_transaction::client_dispatch::BoundActivatedDispatchV1;
use super::{
    ClientFlowAdmissionPermitV1,
    ClientFlowAdmissionV1, ClientLoopState, ClientWorkerContext, WorkerSendServingPermitV1,
};
use super::activated_freshness::{ActivatedPayloadFreshnessV1, inspect_retained_freshness};
use crate::net::payload::BufferedPayload;
use crate::runtime_support::RuntimeFailure;
use crate::net::packet_transaction::client_dispatch::record_sync_buffer_update;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerCompletionV1::Activated as TxRolloverWorkerCompletionV1Activated;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerCompletionV1::AwaitingHandshake;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerCompletionV1::Consumed;
use crate::net::packet_transaction::client_loop::worker_transitions::ClientFlowWorkerCompletionV1::Activated as ClientFlowWorkerCompletionV1Activated;
use crate::net::packet_transaction::client_loop::worker_transitions::ClientFlowWorkerCompletionV1::Rejected as ClientFlowWorkerCompletionV1Rejected;
use crate::net::packet_transaction::client_loop::worker_transitions::ClientFlowWorkerProgressV1::Complete as ClientFlowWorkerProgressV1Complete;
use crate::net::packet_transaction::client_loop::worker_transitions::ClientFlowWorkerProgressV1::Pending as ClientFlowWorkerProgressV1Pending;
use crate::net::packet_transaction::client_loop::worker_transitions::ClientFlowWorkerProgressV1::Ready as ClientFlowWorkerProgressV1Ready;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerCompletionV1::Recovered;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerCompletionV1::Rejected as StaleAssociationWorkerCompletionV1Rejected;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerProgressV1::Complete as StaleAssociationWorkerProgressV1Complete;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerProgressV1::Failed as StaleAssociationWorkerProgressV1Failed;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerProgressV1::Pending as StaleAssociationWorkerProgressV1Pending;
use crate::net::packet_transaction::client_loop::worker_transitions::StaleAssociationWorkerProgressV1::Ready as StaleAssociationWorkerProgressV1Ready;
use crate::net::packet_transaction::client_loop::worker_transitions::TxRolloverWorkerProgressV1::Complete as TxRolloverWorkerProgressV1Complete;
use crate::net::packet_transaction::client_loop::worker_transitions::TxRolloverWorkerProgressV1::Pending as TxRolloverWorkerProgressV1Pending;
use crate::net::packet_transaction::sync_buffer::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::sync_buffer::store_owned_sync_payload;

pub(super) fn send_activated_client_flow_payload(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
    payload: BufferedPayload,
) -> Result<(), RuntimeFailure> {
    let send = send_permit.installed();
    let payload =
        match inspect_retained_freshness(payload, &mut send.receiver, context.stats, context.cfg) {
            ActivatedPayloadFreshnessV1::Fresh(payload) => payload,
            ActivatedPayloadFreshnessV1::Expired(terminal) => return terminal.terminalize(),
        };
    let trace = match payload.trace() {
        Some(trace) => trace,
        None => {
            send.receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "untraced activated payload return duplicated receive ownership",
                    )
                })?;
            return Err(RuntimeFailure::fatal_static(
                "activated client-flow payload lost its trace identity",
            ));
        }
    };
    // An activated client packet is still subject to the ICMP realtime
    // schedule. Admission may select a newer exact-flow packet above, but it
    // must only replace the worker-local pending payload; it cannot turn
    // client-flow completion into an out-of-slot send.
    if context.cfg.icmp_sync_pps != 0 {
        let (update, terminal) = store_owned_sync_payload(
            super::sync_payload_mut(&mut state.sync_payload),
            payload,
            trace,
        );
        record_sync_buffer_update(context.cfg, update);
        if let Some(terminal) = terminal {
            WorkerSyncPayloadFinalityV1::for_receiver(&mut send.receiver, context.stats)
                .bind(terminal)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "activated sync replacement duplicated receive-buffer ownership",
                    )
                })?;
        }
        return Ok(());
    }
    BoundActivatedDispatchV1::bind(context, state, send, payload).execute()
}

pub(in crate::net::packet_transaction) fn restore_activated_payload_after_publication_race(
    retained: &mut Option<super::ActivatedClientFlowPacketV1>,
    payload: BufferedPayload,
) -> Result<(), RuntimeFailure> {
    let identity = payload.admitted_identity().ok_or_else(|| {
        RuntimeFailure::fatal_static(
            "activated payload lost its admitted identity during publication retry",
        )
    })?;
    if retained
        .replace(super::ActivatedClientFlowPacketV1 { identity, payload })
        .is_some()
    {
        return Err(RuntimeFailure::fatal_static(
            "activated publication retry found another retained packet owner",
        ));
    }
    Ok(())
}

pub(super) fn retained_payload_is_fresh(
    received_at: std::time::Instant,
    observed_at: std::time::Instant,
    freshness: std::time::Duration,
) -> bool {
    observed_at
        .checked_duration_since(received_at)
        .is_some_and(|age| age <= freshness)
}

pub(super) fn service_tx_rollover_transition(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<(), RuntimeFailure> {
    let transition = state.tx_rollover.take().ok_or_else(|| {
        RuntimeFailure::fatal_static("Tx rollover worker transition state was missing")
    })?;
    let completion = match transition.poll()? {
        TxRolloverWorkerProgressV1Pending(transition) => {
            state.tx_rollover = Some(transition);
            return Ok(());
        }
        TxRolloverWorkerProgressV1Complete {
            transition,
            completion,
        } => {
            state.tx_rollover = Some(transition);
            completion
        }
    };
    match completion {
        TxRolloverWorkerCompletionV1Activated(permit) => {
            super::sync_slot::cancel_retained_for_transition(state)?;
            let payload =
                super::sync_payload_mut(&mut state.sync_payload).take_after_rollover(permit)?;
            match payload {
                Some(payload) => {
                    send_activated_client_flow_payload(context, state, send_permit, payload)
                }
                None => Ok(()),
            }
        }
        AwaitingHandshake => Ok(()),
        Consumed(permit) => {
            super::sync_slot::cancel_retained_for_transition(state)?;
            let payload =
                super::sync_payload_mut(&mut state.sync_payload).take_after_rollover(permit)?;
            match payload {
                Some(payload) => send_permit
                    .installed()
                    .receiver
                    .bind_terminal_payload_v1(payload, context.stats)
                    .terminalize()
                    .map_err(|_| {
                        RuntimeFailure::fatal_static(
                            "consumed Tx rollover duplicated worker receive-buffer ownership",
                        )
                    }),
                None => Ok(()),
            }
        }
    }
}

pub(super) fn service_client_flow_transition(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<ClientFlowAdmissionV1, RuntimeFailure> {
    let transition = state.client_flow_transitions.take().ok_or_else(|| {
        RuntimeFailure::fatal_static("client-flow worker transition state was missing")
    })?;
    if !transition.is_pending() {
        state.client_flow_transitions = Some(transition);
        return Ok(ClientFlowAdmissionV1::Ready(ClientFlowAdmissionPermitV1 {
            _private: (),
        }));
    }
    let completion = match transition.poll()? {
        ClientFlowWorkerProgressV1Ready { transition, .. } => {
            state.client_flow_transitions = Some(transition);
            return Ok(ClientFlowAdmissionV1::Ready(ClientFlowAdmissionPermitV1 {
                _private: (),
            }));
        }
        ClientFlowWorkerProgressV1Pending { transition, .. } => {
            state.client_flow_transitions = Some(transition);
            return Ok(ClientFlowAdmissionV1::Pending);
        }
        ClientFlowWorkerProgressV1Complete {
            transition,
            completion,
        } => {
            state.client_flow_transitions = Some(transition);
            completion
        }
    };
    match completion {
        ClientFlowWorkerCompletionV1Rejected(payload) => {
            send_permit
                .installed()
                .receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "rejected payload return duplicated receive-buffer ownership",
                    )
                })?;
            Ok(ClientFlowAdmissionV1::Ready(ClientFlowAdmissionPermitV1 {
                _private: (),
            }))
        }
        ClientFlowWorkerCompletionV1Activated(payload) => {
            super::sync_slot::cancel_retained_for_transition(state)?;
            if state.activated_client_packet.replace(payload).is_some() {
                return Err(RuntimeFailure::fatal_static(
                    "client-flow activation completed while a prior packet freshness owner remained armed",
                ));
            }
            Ok(ClientFlowAdmissionV1::Ready(ClientFlowAdmissionPermitV1 {
                _private: (),
            }))
        }
    }
}

pub(super) fn service_client_stale_association_transition(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<(), RuntimeFailure> {
    let transition = state.stale_association_transitions.take().ok_or_else(|| {
        RuntimeFailure::fatal_static("client stale-association transition state was missing")
    })?;
    let completion = match transition.poll() {
        StaleAssociationWorkerProgressV1Failed(failure) => {
            return Err(failure.terminalize(context.stats));
        }
        StaleAssociationWorkerProgressV1Ready { transition, .. }
        | StaleAssociationWorkerProgressV1Pending { transition, .. } => {
            state.stale_association_transitions = Some(transition);
            return Ok(());
        }
        StaleAssociationWorkerProgressV1Complete {
            transition,
            completion,
        } => {
            state.stale_association_transitions = Some(transition);
            completion
        }
    };
    match completion {
        StaleAssociationWorkerCompletionV1Rejected(payload) => {
            send_permit
                .installed()
                .receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "rejected stale payload duplicated receive-buffer ownership",
                    )
                })?;
            Ok(())
        }
        Recovered(payload) => {
            send_activated_client_flow_payload(context, state, send_permit, payload)
        }
    }
}
