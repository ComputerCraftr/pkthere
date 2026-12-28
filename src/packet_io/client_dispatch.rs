pub(super) use super::{
    BufferedSyncUpdate, CLIENT_TO_UPSTREAM, PacketContext, PacketDisposition, PacketTraceId,
    SequenceContext, SessionControlReplyContext, WorkerSendCapabilityV1, buffer_sync_event,
    handle_c2u_session_control, log_packet_disposition,
};
use crate::cli::RuntimeConfig;
use crate::cli::SupportedProtocol;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerRecoveryRetentionV1;
use crate::control_plane::WorkerRxControlV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::flow_state::PacketFlowSnapshot;
pub(super) use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::ReceiveMutationAuthority;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::UserPayloadRoute::BufferSyncPayload;
pub(super) use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerTransitionV1;
use crate::net::packet_transaction::client_process::BoundClientPacketExecutionV1;
use crate::net::packet_transaction::dispatch::StableSendPurposeV1::Forward;
use crate::net::packet_transaction::dispatch::{
    PacketBackendSendInputsV1, PreparedPacketBackendSendV1,
};
use crate::net::packet_transaction::pacing::IcmpPacketStageBudgetV1;
use crate::net::packet_transaction::receive::ReceivedAdmittedPacketV1;
use crate::net::packet_transaction::receive::ReceivedWirePacket;
use crate::net::packet_transaction::sync_buffer::TerminalSyncPayloadV1;
use crate::net::packet_transaction::sync_buffer::store_owned_initial_candidate_payload;
use crate::net::packet_transaction::sync_buffer::store_owned_sync_payload;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::PayloadEvent;
use crate::net::payload::classify_c2u_data_or_cadence_event;
pub(super) use crate::net::sock_mgr::{ManagerError, WorkerSocketBundleV1};
use crate::runtime_support::publish_process_fatal_static;
use pkthere_runtime_profile::IcmpTimingOverrunStageV1;
use pkthere_runtime_profile::IcmpTimingOverrunStageV1::Admission;
use pkthere_runtime_profile::IcmpTimingOverrunStageV1::Dispatch;
pub(super) use std::time::Instant;

pub(super) use crate::net::packet_transaction::dispatch::{
    BoundActivatedDispatchV1, BoundClientDispatchFinalityV1, C2uDispatchTerminalV1,
};

pub(super) struct C2uDispatchResourcesV1<'a, 'context> {
    pub(super) context: &'a mut ClientWorkerContext<'context>,
    pub(super) handles: &'a mut WorkerSocketBundleV1,
    pub(super) send_capability: &'a mut WorkerSendCapabilityV1,
    pub(super) sequences: SequenceContext<'a>,
}

pub(super) struct C2uDispatchPacketV1<Owner: PacketSendOwnerV1> {
    pub(super) packet: PacketSendTransactionV1<Owner>,
    pub(super) trace: PacketTraceId,
    pub(super) received_at: Instant,
    pub(super) sequence_already_admitted: bool,
}

pub(super) struct SyncPacketResourcesV1<'a> {
    pub(super) handles: &'a mut WorkerSocketBundleV1,
    pub(super) send_capability: &'a WorkerSendCapabilityV1,
    pub(super) client_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(super) rx_control: &'a mut WorkerRxControlV1,
    pub(super) sync_payload: &'a mut PendingIcmpDatagramV1,
}

pub(super) struct ClientPacketResourcesV1<'a> {
    pub(super) handles: &'a mut WorkerSocketBundleV1,
    pub(super) send_capability: &'a mut WorkerSendCapabilityV1,
    pub(super) client_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(super) upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(super) client_flow_transitions: &'a mut Option<ClientFlowWorkerTransitionV1>,
    pub(super) stale_association_transitions: &'a mut Option<StaleAssociationWorkerTransitionV1>,
    pub(super) deferred_upstream_control: &'a mut WorkerDeferredUpstreamControlProducerV1,
    pub(super) tx_pool_control: &'a mut WorkerTxPoolControlProducerV1,
    pub(super) tx_rollover: &'a mut Option<TxRolloverWorkerTransitionV1>,
    pub(super) recovery_retention: &'a mut WorkerRecoveryRetentionV1,
    pub(super) rx_control: &'a mut WorkerRxControlV1,
    pub(super) sync_payload: &'a mut PendingIcmpDatagramV1,
    pub(super) receive_returns: &'a mut ReceiveBufferLocalReturnsV1,
}

pub(in crate::net::packet_transaction) fn record_sync_buffer_update(
    cfg: &RuntimeConfig,
    update: BufferedSyncUpdate,
) {
    if let BufferedSyncUpdate::Buffered {
        buffered_trace,
        replaced_trace: Some(replaced_trace),
    } = update
        && buffered_trace != replaced_trace
    {
        log_packet_disposition(cfg, replaced_trace, PacketDisposition::DropSyncReplaced);
    }
}

pub(in crate::net::packet_transaction) fn dispatch_c2u_event<Owner: PacketSendOwnerV1>(
    resources: C2uDispatchResourcesV1<'_, '_>,
    packet: C2uDispatchPacketV1<Owner>,
    permit: StableForwardPermitV1<'_>,
) -> C2uDispatchTerminalV1<Owner> {
    let C2uDispatchResourcesV1 {
        context,
        handles,
        send_capability,
        sequences,
    } = resources;
    let C2uDispatchPacketV1 {
        packet,
        trace,
        received_at,
        sequence_already_admitted,
    } = packet;
    let event_kind = packet.event();
    match &event_kind {
        PayloadEvent::UserPayload { .. } => {
            if !sequence_already_admitted
                && let Err(error) = classify_c2u_data_or_cadence_event(
                    &event_kind,
                    sequences.client_sequence_capability,
                )
            {
                permit.release();
                log_packet_disposition(
                    context.cfg,
                    trace,
                    super::record_sequence_rejection(context.stats, CLIENT_TO_UPSTREAM, error),
                );
                let completed = packet
                    .bind_context(PacketContext::new(
                        context.worker_id,
                        context.t_start,
                        received_at,
                        context.cfg,
                        context.stats,
                        context.flow_state,
                    ))
                    .complete_without_send();
                return C2uDispatchTerminalV1::from_no_send(completed, trace);
            }
            if event_kind.icmp_meta().is_some() {
                let relay = match sequences
                    .client_sequence_capability
                    .bind_packet_relay_reply(packet)
                {
                    Ok(relay) => relay,
                    Err((packet, error)) => {
                        permit.release();
                        log_packet_disposition(
                            context.cfg,
                            trace,
                            super::record_sequence_rejection(
                                context.stats,
                                CLIENT_TO_UPSTREAM,
                                error,
                            ),
                        );
                        let completed = packet
                            .bind_context(PacketContext::new(
                                context.worker_id,
                                context.t_start,
                                received_at,
                                context.cfg,
                                context.stats,
                                context.flow_state,
                            ))
                            .complete_without_send();
                        return C2uDispatchTerminalV1::from_no_send(completed, trace);
                    }
                };
                let packet_context = PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    received_at,
                    context.cfg,
                    context.stats,
                    context.flow_state,
                )
                .with_flow_snapshot(permit.snapshot());
                return PreparedPacketBackendSendV1::bind_relay_reply(
                    relay,
                    packet_context,
                    PacketBackendSendInputsV1 {
                        handles,
                        send_capability,
                        upstream_sequence_capability: sequences.upstream_sequence_capability,
                        trace: Some(trace),
                        purpose: Forward,
                        stable_permit: permit,
                    },
                )
                .execute_user_payload();
            }
            let packet_context = PacketContext::new(
                context.worker_id,
                context.t_start,
                received_at,
                context.cfg,
                context.stats,
                context.flow_state,
            )
            .with_flow_snapshot(permit.snapshot());
            return PreparedPacketBackendSendV1::bind(
                packet,
                packet_context,
                PacketBackendSendInputsV1 {
                    handles,
                    send_capability,
                    upstream_sequence_capability: sequences.upstream_sequence_capability,
                    trace: Some(trace),
                    purpose: Forward,
                    stable_permit: permit,
                },
            )
            .execute_user_payload();
        }
        PayloadEvent::SessionControl { dst_proto, .. } => {
            let should_forward = *dst_proto == context.cfg.upstream_proto
                && *dst_proto == SupportedProtocol::ICMP
                && context.cfg.is_icmp_sync_enabled();
            if should_forward {
                let packet_context = PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    received_at,
                    context.cfg,
                    context.stats,
                    context.flow_state,
                )
                .with_flow_snapshot(permit.snapshot());
                return PreparedPacketBackendSendV1::bind(
                    packet,
                    packet_context,
                    PacketBackendSendInputsV1 {
                        handles,
                        send_capability,
                        upstream_sequence_capability: sequences.upstream_sequence_capability,
                        trace: Some(trace),
                        purpose: Forward,
                        stable_permit: permit,
                    },
                )
                .execute_stable_payload();
            } else {
                permit.release();
                let mut packet_context = PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    received_at,
                    context.cfg,
                    context.stats,
                    context.flow_state,
                );
                handle_c2u_session_control(
                    &mut packet_context,
                    handles,
                    send_capability.session_control_reply_route.as_ref(),
                    &event_kind,
                    Some(trace),
                );
                let completed = packet.bind_context(packet_context).complete_without_send();
                return C2uDispatchTerminalV1::from_no_send(completed, trace);
            }
        }
        PayloadEvent::CadencePacket { .. } => {
            if !sequence_already_admitted
                && let Err(error) = classify_c2u_data_or_cadence_event(
                    &event_kind,
                    sequences.client_sequence_capability,
                )
            {
                permit.release();
                log_packet_disposition(
                    context.cfg,
                    trace,
                    super::record_sequence_rejection(context.stats, CLIENT_TO_UPSTREAM, error),
                );
                let completed = packet
                    .bind_context(PacketContext::new(
                        context.worker_id,
                        context.t_start,
                        received_at,
                        context.cfg,
                        context.stats,
                        context.flow_state,
                    ))
                    .complete_without_send();
                return C2uDispatchTerminalV1::from_no_send(completed, trace);
            }
            permit.release();
            log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeCadence);
        }
    }
    let completed = packet
        .bind_context(PacketContext::new(
            context.worker_id,
            context.t_start,
            received_at,
            context.cfg,
            context.stats,
            context.flow_state,
        ))
        .complete_without_send();
    C2uDispatchTerminalV1::from_no_send(completed, trace)
}

#[must_use = "the bound sync packet and mutation authority must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundSyncPacketExecutionV1<'context, 'borrow, 'schedule, 'packet, 'lease> {
    context: &'borrow mut ClientWorkerContext<'context>,
    mutation_authority: ReceiveMutationAuthority<'context>,
    resources: SyncPacketResourcesV1<'borrow>,
    schedule: Option<IcmpPacketStageBudgetV1<'schedule>>,
    packet: ReceivedWirePacket<'packet, 'lease>,
}

pub(super) fn bind_sync_packet<'context, 'borrow, 'schedule, 'packet, 'lease>(
    context: &'borrow mut ClientWorkerContext<'context>,
    mutation_authority: ReceiveMutationAuthority<'context>,
    resources: SyncPacketResourcesV1<'borrow>,
    schedule: Option<IcmpPacketStageBudgetV1<'schedule>>,
    packet: ReceivedWirePacket<'packet, 'lease>,
) -> BoundSyncPacketExecutionV1<'context, 'borrow, 'schedule, 'packet, 'lease> {
    BoundSyncPacketExecutionV1 {
        context,
        mutation_authority,
        resources,
        schedule,
        packet,
    }
}

pub(super) fn process_sync_packet(
    bound: BoundSyncPacketExecutionV1<'_, '_, '_, '_, '_>,
) -> Option<TerminalSyncPayloadV1> {
    let BoundSyncPacketExecutionV1 {
        context,
        mutation_authority,
        resources,
        mut schedule,
        packet,
    } = bound;
    let SyncPacketResourcesV1 {
        handles,
        send_capability,
        client_sequence_capability,
        rx_control,
        sync_payload,
    } = resources;
    let received_at = packet.received_at;
    let mut packet = packet.into_admitted();
    let flow_read = mutation_authority.into_flow();
    if !sync_stage_admitted(&mut schedule, Admission) {
        flow_read.release();
        packet.bind_no_send(context.stats).terminalize();
        return None;
    }
    let candidate = packet.admitted().pending_negotiation();
    let is_user_payload = packet.admitted().event.is_user_payload();
    let Some(trace) = packet.trace() else {
        flow_read.release();
        context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        packet.bind_no_send(context.stats).terminalize();
        return None;
    };
    flow_read.release();
    if !sync_stage_admitted(&mut schedule, Dispatch) {
        packet.bind_no_send(context.stats).terminalize();
        return None;
    }
    if let Some(candidate) = candidate {
        if packet
            .publish_rx_candidate_observation(candidate, context, rx_control, trace)
            .is_ok()
        {
            if is_user_payload {
                match packet.into_buffered_payload(context.stats) {
                    Ok(payload) => {
                        let (update, terminal) = store_owned_initial_candidate_payload(
                            sync_payload,
                            payload,
                            candidate,
                            trace,
                        );
                        record_sync_buffer_update(context.cfg, update);
                        return terminal;
                    }
                    Err(_) => {
                        publish_process_fatal_static(
                            "sync client-lock packet ownership transfer failed",
                        );
                        context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                    }
                }
            } else {
                packet.bind_no_send(context.stats).terminalize();
            }
        } else {
            packet.bind_no_send(context.stats).terminalize();
        }
        return None;
    }
    let admitted = packet.admitted();
    let mut packet_context = PacketContext::new(
        context.worker_id,
        context.t_start,
        received_at,
        context.cfg,
        context.stats,
        context.flow_state,
    );
    let update = if admitted.event.is_user_payload() {
        if let Err(error) =
            classify_c2u_data_or_cadence_event(&admitted.event, client_sequence_capability)
        {
            log_packet_disposition(
                context.cfg,
                trace,
                super::record_sequence_rejection(context.stats, true, error),
            );
            packet.bind_no_send(context.stats).terminalize();
            BufferedSyncUpdate::Keep
        } else {
            super::record_user_payload_route(&mut packet_context, BufferSyncPayload);
            match packet.into_buffered_payload(context.stats) {
                Ok(payload) => {
                    let (update, terminal) = store_owned_sync_payload(sync_payload, payload, trace);
                    record_sync_buffer_update(context.cfg, update);
                    return terminal;
                }
                Err(_) => {
                    publish_process_fatal_static("sync receive-buffer ownership transfer failed");
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                    BufferedSyncUpdate::Keep
                }
            }
        }
    } else {
        let update = buffer_sync_event(
            &mut packet_context,
            handles,
            client_sequence_capability,
            SessionControlReplyContext {
                route: send_capability.session_control_reply_route.as_ref(),
            },
            admitted.event,
            trace,
        );
        packet.bind_no_send(context.stats).terminalize();
        update
    };
    record_sync_buffer_update(context.cfg, update);
    None
}

fn sync_stage_admitted(
    schedule: &mut Option<IcmpPacketStageBudgetV1<'_>>,
    stage: IcmpTimingOverrunStageV1,
) -> bool {
    let Some(schedule) = schedule.as_mut() else {
        return true;
    };
    match schedule.admit_received_packet_stage(stage) {
        Ok(true) => true,
        Ok(false) => false,
        Err(_) => {
            publish_process_fatal_static("ICMP realtime stage admission failed");
            false
        }
    }
}

pub(super) fn bind_client_packet<'context, 'borrow, 'packet, 'lease>(
    context: &'borrow mut ClientWorkerContext<'context>,
    mutation_authority: ReceiveMutationAuthority<'context>,
    resources: ClientPacketResourcesV1<'borrow>,
    received_at: Instant,
    flow_snapshot: PacketFlowSnapshot,
    admitted: ReceivedAdmittedPacketV1<'packet, 'lease>,
) -> BoundClientPacketExecutionV1<'borrow, 'context, 'packet, 'lease> {
    BoundClientPacketExecutionV1::bind(
        context,
        mutation_authority,
        resources,
        received_at,
        flow_snapshot,
        admitted,
    )
}

pub(super) fn process_client_packet(
    bound: BoundClientPacketExecutionV1,
) -> Result<(), ManagerError> {
    bound.execute()
}

#[cfg(all(test, not(loom)))]
pub(super) fn dispatch_relay_for_test<Owner: PacketSendOwnerV1>(
    resources: C2uDispatchResourcesV1<'_, '_>,
    packet: C2uDispatchPacketV1<Owner>,
    permit: StableForwardPermitV1<'_>,
) {
    dispatch_c2u_event(resources, packet, permit).assert_plain_backend_terminal_for_test(true);
}
