use super::{PacketDisposition, PacketTraceId, WorkerSendCapabilityV1, log_packet_disposition};
use crate::control_plane::SessionActivationDispositionV1::Deferred;
use crate::control_plane::SessionActivationDispositionV1::Published;
use crate::control_plane::SessionActivationDispositionV1::Rejected;
use crate::control_plane::TxPoolControlPublicationV1::NotControl;
use crate::control_plane::TxPoolControlPublicationV1::Published as TxPoolControlPublicationV1Published;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerReplyPayloadV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Handshake;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::TxHandshakeAckRouteV1;
use crate::flow_state::VerifiedTxControlObservationV1;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::icmp_sequence::BoundReceivedSessionActivationV1;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::packet_transaction::handshake_payload::ReplyPayloadSendResourcesV1;
use crate::net::packet_transaction::receive::ReceivedWirePacket;
use crate::net::packet_transaction::upstream::UpstreamPacketRunFailureV1;
use crate::net::packet_transaction::upstream::UpstreamWorkerContext;
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::{
    RuntimeFailure, fatal_invariant_or_shutdown_static, publish_process_fatal_static,
};
use crate::stats::StatsRecorder;
use std::time::Instant;

#[must_use = "reply-payload task failure must terminate the worker iteration"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct ReplyPayloadTaskFailureV1(RuntimeFailure);

impl ReplyPayloadTaskFailureV1 {
    pub(super) fn into_runtime_failure(self) -> RuntimeFailure {
        self.0
    }
}

pub(super) fn validate_tx_control_packet<'state>(
    flow_state: &'state WorkerFlowSharedV1,
    packet: &mut ReceivedWirePacket<'state, '_>,
) -> Result<Option<VerifiedTxControlObservationV1<'state>>, ReplyIdHandshakeInvariantError> {
    let event = packet.admitted().event;
    if !matches!(event, PayloadEvent::SessionControl { .. }) {
        return Ok(None);
    }
    let icmp = event
        .icmp_meta()
        .copied()
        .ok_or(ReplyIdHandshakeInvariantError)?;
    packet
        .validate_tx_control_observation(flow_state, icmp)
        .map(Some)
}

fn verified_observation_time(
    observation: &VerifiedTxControlObservationV1,
    event: &PayloadEvent<'_>,
) -> Result<Instant, ReplyIdHandshakeInvariantError> {
    (event.icmp_meta().copied() == Some(observation.icmp()))
        .then_some(observation.observed_at())
        .ok_or(ReplyIdHandshakeInvariantError)
}

fn release_failed_tx_observation(
    observation: VerifiedTxControlObservationV1<'_>,
    failure_message: &'static str,
) {
    if observation.release_unhandled().is_err() {
        publish_process_fatal_static(failure_message);
    }
}

pub(super) fn validate_observation_time_or_terminalize<'observation>(
    observation: VerifiedTxControlObservationV1<'observation>,
    event: &PayloadEvent<'_>,
    stats: &mut StatsRecorder,
) -> Result<VerifiedTxControlObservationV1<'observation>, UpstreamPacketRunFailureV1> {
    if verified_observation_time(&observation, event).is_err() {
        release_failed_tx_observation(
            observation,
            "invalid upstream control observation could not release its exact lane",
        );
        return Err(reject_invalid_tx_control_observation(stats));
    }
    Ok(observation)
}

pub(super) fn reject_invalid_tx_control_observation(
    stats: &mut StatsRecorder,
) -> UpstreamPacketRunFailureV1 {
    stats.invariant_failure(false);
    publish_process_fatal_static("upstream session control lost exact receive observation");
    UpstreamPacketRunFailureV1::fatal_static(
        "upstream session control lost exact receive observation",
    )
}

pub(super) fn service_reply_id_payload_task(
    resources: ReplyPayloadSendResourcesV1,
    publisher: &mut WorkerReplyPayloadV1,
) -> Result<(bool, Option<CompletedDeferredPeerControlV1>), ReplyPayloadTaskFailureV1> {
    let task = match publisher.try_bind_task() {
        Ok(Some(task)) => task,
        Ok(None) => return Ok((false, None)),
        Err(_) => {
            publish_process_fatal_static("reply-payload task lane lost control-plane ownership");
            return Err(ReplyPayloadTaskFailureV1(RuntimeFailure::fatal_static(
                "reply-payload task lane lost control-plane ownership",
            )));
        }
    };
    let deferred = resources.bind_task(task).execute().into_deferred();
    Ok((true, deferred))
}

pub(super) fn consume_session_activated(
    context: &mut UpstreamWorkerContext<'_>,
    deferred_upstream_control: &mut WorkerDeferredUpstreamControlProducerV1,
    observation: BoundReceivedSessionActivationV1<'_>,
    trace: PacketTraceId,
) -> Result<(), UpstreamPacketRunFailureV1> {
    match deferred_upstream_control.observe_session_activation(observation) {
        Ok(Deferred) | Ok(Published) => {}
        Ok(Rejected) => {
            context.stats.handshake_stale_ack();
        }
        Err(_) => {
            context.stats.invariant_failure(true);
            publish_process_fatal_static("upstream ACK lifecycle failed");
            log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeSessionControl);
            return Err(UpstreamPacketRunFailureV1::fatal_static(
                "upstream ACK lifecycle failed",
            ));
        }
    }
    log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeSessionControl);
    Ok(())
}

#[must_use]
enum SessionPoolControlOutcomeV1<'state> {
    NotPoolControl(VerifiedTxControlObservationV1<'state>),
    Consumed,
}

fn consume_session_pool_control<'state>(
    context: &mut UpstreamWorkerContext<'_>,
    event: &PayloadEvent<'_>,
    trace: PacketTraceId,
    observation: VerifiedTxControlObservationV1<'state>,
    handles: &mut WorkerSocketBundleV1,
    c2u_send_capability: &mut WorkerSendCapabilityV1,
    tx_pool_control: &mut WorkerTxPoolControlProducerV1,
) -> Result<SessionPoolControlOutcomeV1<'state>, UpstreamPacketRunFailureV1> {
    let expected_ack_destination = if event
        .icmp_meta()
        .is_some_and(|icmp| icmp.reset_required().is_some())
    {
        match c2u_send_capability.expected_upstream_ack_destination(handles) {
            Ok(expected) => Some(expected),
            Err(_) => {
                release_failed_tx_observation(
                    observation,
                    "failed upstream ACK destination also lost observation finality",
                );
                return Err(report_tx_control_failure(context, trace, 2));
            }
        }
    } else {
        None
    };
    match tx_pool_control.classify_and_publish(
        observation,
        expected_ack_destination,
        TxHandshakeAckRouteV1::from_installed_handles(context.cfg, handles),
        trace,
    ) {
        Ok(NotControl(observation)) => Ok(SessionPoolControlOutcomeV1::NotPoolControl(observation)),
        Ok(TxPoolControlPublicationV1Published) => {
            log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeSessionControl);
            Ok(SessionPoolControlOutcomeV1::Consumed)
        }
        Err(_) => Err(report_tx_control_failure(context, trace, 3)),
    }
}

fn report_tx_control_failure(
    context: &mut UpstreamWorkerContext<'_>,
    trace: PacketTraceId,
    stage: u64,
) -> UpstreamPacketRunFailureV1 {
    publish_worker_reason(Error, Handshake, [stage, 0, 0, 0]).discard_observational();
    context.stats.invariant_failure(true);
    publish_process_fatal_static("upstream ACK lifecycle failed");
    log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeSessionControl);
    UpstreamPacketRunFailureV1::fatal_static("upstream ACK lifecycle failed")
}

pub(super) struct UpstreamControlResourcesV1<'a, 'runtime> {
    pub(super) context: &'a mut UpstreamWorkerContext<'runtime>,
    pub(super) handles: &'a mut WorkerSocketBundleV1,
    pub(super) c2u_send_capability: &'a mut WorkerSendCapabilityV1,
    pub(super) tx_pool_control: &'a mut WorkerTxPoolControlProducerV1,
}

pub(super) struct ObservedUpstreamControlV1<'a, 'event, 'observation> {
    pub(super) event: &'a PayloadEvent<'event>,
    pub(super) trace: PacketTraceId,
    pub(super) observation: VerifiedTxControlObservationV1<'observation>,
}

pub(super) fn consume_reply_id_ack(
    resources: UpstreamControlResourcesV1<'_, '_>,
    observed: ObservedUpstreamControlV1<'_, '_, '_>,
) -> Result<bool, UpstreamPacketRunFailureV1> {
    let UpstreamControlResourcesV1 {
        context,
        handles,
        c2u_send_capability,
        tx_pool_control,
    } = resources;
    let ObservedUpstreamControlV1 {
        event,
        trace,
        observation,
    } = observed;
    let observation = validate_observation_time_or_terminalize(observation, event, context.stats)?;
    match consume_session_pool_control(
        context,
        event,
        trace,
        observation,
        handles,
        c2u_send_capability,
        tx_pool_control,
    )? {
        SessionPoolControlOutcomeV1::Consumed => Ok(true),
        SessionPoolControlOutcomeV1::NotPoolControl(observation) => {
            observation.release_unhandled().unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "non-pool control observation could not release its exact lane",
                )
            });
            Ok(false)
        }
    }
}
