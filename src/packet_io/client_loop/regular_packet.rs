use super::{
    ClientPacketResourcesV1, ClientPacketTransitionRefsV1, ClientWorkerContext,
    WorkerSendCapabilityV1, WorkerSocketBundleV1, bind_client_packet, process_client_packet,
    request_fatal_exit_after_client_lock_failure, sync_custody_mut,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::{ObservabilityPublication, PacketProcessing};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::FlowTransition;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::publish_worker_reason;
use crate::deferred_observability::publish_worker_reason_if;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Authorized;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Rejected;
use crate::net::packet_transaction::receive::ReceivedWirePacket;
use crate::net::sock_mgr::ManagerError;
use crate::runtime_support::RuntimeFailure;

pub(super) fn process_regular_received_packet<'context>(
    context: &mut ClientWorkerContext<'context>,
    bundle: &mut WorkerSocketBundleV1,
    primary: &mut WorkerSendCapabilityV1,
    client_sequence: &mut WorkerIcmpSequenceCapabilityV1,
    upstream_sequence: &mut WorkerIcmpSequenceCapabilityV1,
    transitions: ClientPacketTransitionRefsV1<'_, '_>,
    packet: ReceivedWirePacket<'context, '_>,
) -> Result<(), RuntimeFailure> {
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(PacketProcessing);
    let packet_length = packet.length;
    let received_at = packet.received_at;
    let flow_snapshot = packet.flow_snapshot;
    let processing = match packet.into_client_authorized(context, bundle) {
        Authorized(authorized) => {
            let (packet, mutation_authority) = authorized.into_parts();
            let (pending, control, recovery) =
                sync_custody_mut(transitions.sync_payload).ordinary_packet_resources();
            process_client_packet(bind_client_packet(
                context,
                mutation_authority,
                ClientPacketResourcesV1 {
                    handles: bundle,
                    send_capability: primary,
                    client_sequence_capability: client_sequence,
                    upstream_sequence_capability: upstream_sequence,
                    client_flow_transitions: transitions.client_flow_transitions,
                    stale_association_transitions: transitions.stale_association_transitions,
                    deferred_upstream_control: transitions.deferred_upstream_control,
                    tx_pool_control: control,
                    tx_rollover: transitions.tx_rollover,
                    recovery_retention: recovery,
                    rx_control: transitions.rx_control,
                    sync_payload: pending,
                    receive_returns: transitions.receive_returns,
                },
                received_at,
                flow_snapshot,
                packet.into_admitted(),
            ))
        }
        Rejected(packet) => {
            packet.bind_no_send(context.stats).terminalize();
            Ok(())
        }
    };
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(ObservabilityPublication);
    publish_worker_reason_if(
        context.cfg.debug_logs.packets,
        Debug,
        ProtocolState,
        [u64::try_from(packet_length).unwrap_or(u64::MAX), 0, 0, 0],
    )
    .discard_observational();
    match processing {
        Ok(()) => Ok(()),
        Err(ManagerError::Runtime(error)) => Err(error),
        Err(_) => {
            publish_worker_reason(Error, FlowTransition, [0, 0, 0, 0]).discard_observational();
            request_fatal_exit_after_client_lock_failure();
            Err(RuntimeFailure::fatal_static(
                "client packet dispatch failed",
            ))
        }
    }
}
