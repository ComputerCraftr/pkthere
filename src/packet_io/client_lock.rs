use super::{
    CLIENT_TO_UPSTREAM, PacketDisposition, PacketTraceId, WorkerSendCapabilityV1, WorkerSendRouteV1,
};
use crate::control_plane::WorkerRxControlV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticReasonV1::Handshake;
use crate::deferred_observability::publish_worker_reason_if;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::RxCandidateObservationV1;
use crate::net::packet_transaction::client::ClientWorkerContext;

pub(super) fn pending_session_control_reply_route(
    candidate: PendingIcmpClientLock,
) -> Option<WorkerSendRouteV1> {
    let inbound = candidate.listener_flow.inbound?;
    let outbound = candidate.listener_flow.outbound?;
    let destination = candidate.listener_flow.outbound_destination()?;
    Some(
        WorkerSendCapabilityV1::build_pending_session_control_reply_route(
            destination,
            outbound.src.id(),
            outbound.src.ip(),
            inbound.dst.id(),
        ),
    )
}

pub(super) fn accept_pending_negotiation(
    context: &mut ClientWorkerContext<'_>,
    rx_control: &mut WorkerRxControlV1,
    candidate: PendingIcmpClientLock,
    trace: PacketTraceId,
    observation: RxCandidateObservationV1,
) -> Result<(), ()> {
    let Some(session_id) = candidate.session_id() else {
        context.stats.topology_error(CLIENT_TO_UPSTREAM);
        return Err(());
    };
    let Some(route) = pending_session_control_reply_route(candidate) else {
        context.stats.topology_error(CLIENT_TO_UPSTREAM);
        return Err(());
    };
    if rx_control
        .publish_candidate(observation, candidate, trace, route)
        .is_err()
    {
        publish_worker_reason_if(
            context.cfg.debug_logs.drops,
            Debug,
            Handshake,
            [session_id.get(), 1, 0, 0],
        )
        .discard_observational();
        context.stats.topology_error(CLIENT_TO_UPSTREAM);
        super::log_packet_disposition(context.cfg, trace, PacketDisposition::DropFlowConflict);
        return Err(());
    }
    Ok(())
}
