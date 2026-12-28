use super::{
    PreparedUpstreamPacketStateV1, PreparedUpstreamPacketTransactionV1, U2cReplySequenceV1,
    UpstreamPacketStateV1, UpstreamPacketTransactionV1,
};
use crate::cli::SupportedProtocol::ICMP;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::PacketRejected;
use crate::deferred_observability::DiagnosticReasonV1::{ProtocolState, StaleAuthority};
use crate::deferred_observability::publish_worker_reason;
use crate::deferred_observability::publish_worker_reason_if;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::managed_socket::AssociationStale;
use crate::net::managed_socket::ManagedSendFailureV1;
use crate::net::packet_transaction::PacketDisposition::ConsumeCadence as PacketDispositionConsumeCadence;
use crate::net::packet_transaction::PacketDisposition::ConsumeSessionControl as PacketDispositionConsumeSessionControl;
use crate::net::packet_transaction::PacketDisposition::{DropStaleAuthority, SendFailed};
use crate::net::packet_transaction::PacketSendAccountingPermitV1;
use crate::net::packet_transaction::PipelineStage::DestinationSocketAcquired;
use crate::net::packet_transaction::PipelineStage::ReplayAdmitted;
use crate::net::packet_transaction::PipelineStage::SequenceReserved;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::StableSendV1;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::packet_transaction::record_sequence_rejection;
use crate::net::packet_transaction::send_capability::WorkerSendLeaseV1;
use crate::net::packet_transaction::upstream::U2cReplySequenceV1::LocallyAdmitted;
use crate::net::packet_transaction::upstream::U2cReplySequenceV1::RelayedClientOrigin;
use crate::net::packet_transaction::upstream_send::ListenerPreparedReplySend;
use crate::net::packet_transaction::{PacketContext, UPSTREAM_TO_CLIENT};
use crate::net::payload::BoundPacketStatsObligationV1;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::U2cDecision::ConsumeCadence;
use crate::net::payload::U2cDecision::ConsumeSessionControl;
use crate::net::payload::U2cDecision::ForwardPayload;
use crate::net::payload::U2cDecision::ForwardSessionControl;
use crate::net::payload::prepare_outbound_payload_event;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use pkthere_socket_policy::v1::SocketEvidenceKey;
use std::mem::ManuallyDrop;

macro_rules! finish_upstream_packet_without_send {
    ($packet:expr, $context:expr, $at:expr) => {{
        $packet
            .bind_context(PacketContext::new(
                $context.worker_id,
                $context.t_start,
                $at,
                $context.cfg,
                $context.stats,
                $context.flow_state,
            ))
            .complete_without_send()
            .into_owner()
    }};
}

use super::{
    UserPayloadRoute, classify_u2c_event, record_user_payload_route,
    reply_id_negotiation_for_u2c_listener_reply,
};

impl<Owner: PacketSendOwnerV1> UpstreamPacketTransactionV1<'_, '_, '_, Owner> {
    pub(super) fn execute(mut self) -> (Owner, UpstreamForwardOutcome) {
        let UpstreamPacketStateV1 {
            context,
            handles,
            send_capability,
            sequences,
            flow_read,
            flow_snapshot,
            packet,
            trace,
            received_at,
        } = self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream packet transaction already consumed")
        });
        let transport_publication = ObservedRelayTransportPublicationV1 {
            evidence: handles.route.upstream.evidence_key,
        };
        let event = packet.event();
        let admission =
            match classify_u2c_event(context.cfg, &event, sequences.upstream_sequence_capability) {
                Ok(decision) => decision,
                Err(crate::net::icmp_sequence::SequenceAdmissionError::SubmissionPending) => {
                    flow_read.release();
                    return (packet.defer(), UpstreamForwardOutcome::SubmissionPending);
                }
                Err(error) => {
                    flow_read.release();
                    publish_worker_reason_if(
                        context.cfg.debug_logs.drops,
                        Debug,
                        PacketRejected,
                        [1, 0, 0, 0],
                    )
                    .discard_observational();
                    let disposition =
                        record_sequence_rejection(context.stats, UPSTREAM_TO_CLIENT, error);
                    log_packet_disposition(context.cfg, trace, disposition);
                    let owner = finish_upstream_packet_without_send!(packet, context, received_at);
                    return (owner, UpstreamForwardOutcome::Continue);
                }
            };
        if !admission.should_send() {
            flow_read.release();
            let disposition = match admission.decision() {
                ConsumeCadence => PacketDispositionConsumeCadence,
                ConsumeSessionControl => PacketDispositionConsumeSessionControl,
                ForwardPayload | ForwardSessionControl => {
                    context.stats.invariant_failure(UPSTREAM_TO_CLIENT);
                    let owner = finish_upstream_packet_without_send!(packet, context, received_at);
                    return (owner, UpstreamForwardOutcome::Continue);
                }
            };
            log_packet_disposition(context.cfg, trace, disposition);
            let owner = finish_upstream_packet_without_send!(packet, context, received_at);
            return (owner, UpstreamForwardOutcome::Continue);
        }
        let mut reply_sequence = admission.into_reply_sequence().map(LocallyAdmitted);
        if event.is_user_payload() && context.cfg.listen_proto == ICMP {
            // A bridge reply must consume the exact request-bound origin captured
            // by the UPSTREAM_TO_CLIENT transaction. The locally admitted downstream sequence is
            // only the lookup key; forwarding it directly would substitute a
            // relay-local sequence at every hop.
            let mapped = context.flow_state.consume_relay_reply_for_event(
                &event,
                transport_publication,
                received_at,
            );
            let mapped = match mapped {
                Ok(mapped) => mapped,
                Err(error) => {
                    flow_read.release();
                    publish_process_fatal_static(error.fatal_message());
                    let owner = finish_upstream_packet_without_send!(packet, context, received_at);
                    return (owner, UpstreamForwardOutcome::Fatal);
                }
            };
            reply_sequence = Some(RelayedClientOrigin(mapped));
        }
        if event.is_user_payload() {
            record_user_payload_route(
                &mut PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    received_at,
                    context.cfg,
                    context.stats,
                    context.flow_state,
                ),
                UserPayloadRoute::ForwardNow,
            );
        }
        let source_id = send_capability.route.icmp_source_id();
        let reply_id = reply_id_negotiation_for_u2c_listener_reply(
            &event,
            context
                .cfg
                .listener_reply_id_request
                .resolved_reply_id(handles.route.listener.listen_local_filter.id()),
        )
        .filter(|_| context.cfg.listen_proto == ICMP);
        let permit = StableForwardPermitV1::for_listener_packet(flow_read, &flow_snapshot, handles);
        checkpoint(UPSTREAM_TO_CLIENT, ReplayAdmitted);
        PreparedUpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(PreparedUpstreamPacketStateV1 {
                context,
                handles,
                send_capability,
                reply_sequence_capability: sequences.upstream_sequence_capability,
                relay_reply_sequence_capability: sequences.client_sequence_capability,
                permit,
                packet,
                source_id,
                reply_id,
                trace,
                received_at,
                reply_sequence,
            })),
        }
        .send()
    }
}

pub(in crate::net::packet_transaction) enum UpstreamForwardOutcome {
    SubmissionPending,
    Continue,
    Fatal,
    AssociationStale(AssociationStale),
}

/// Exact upstream socket publication observed by the same worker transaction
/// that admitted the U2C packet. The identity cannot be constructed from a
/// caller-provided generation or paired independently with response finality.
#[must_use = "observed relay transport publication must enter response correlation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ObservedRelayTransportPublicationV1 {
    evidence: SocketEvidenceKey,
}

impl ObservedRelayTransportPublicationV1 {
    pub(crate) fn into_relay_evidence(self) -> SocketEvidenceKey {
        self.evidence
    }
}

impl<Owner: PacketSendOwnerV1> PreparedUpstreamPacketTransactionV1<'_, '_, '_, Owner> {
    fn send_transport_origin(mut self) -> (Owner, UpstreamForwardOutcome) {
        let PreparedUpstreamPacketStateV1 {
            context,
            handles,
            send_capability,
            relay_reply_sequence_capability: reply_sequence_capability,
            permit,
            packet,
            source_id,
            reply_id,
            trace,
            received_at,
            reply_sequence,
            ..
        } = self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("transport-origin packet already consumed")
        });
        let reply_sequence = match reply_sequence.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "transport-origin reply lacked exact relay sequence evidence",
            )
        }) {
            RelayedClientOrigin(sequence) => sequence,
            LocallyAdmitted(_) => fatal_invariant_or_shutdown_static(
                "transport-origin reply carried local upstream sequence evidence",
            ),
        };
        let event = packet.event();
        let prepared_send = match prepare_outbound_payload_event(
            &event,
            send_capability.route.icmp_header_id,
            UPSTREAM_TO_CLIENT,
            source_id,
            permit.snapshot().client_transmit_session_id,
            reply_id,
        ) {
            Ok(prepared) => prepared,
            Err(_) => {
                permit.release();
                publish_process_fatal_static(
                    "transport-origin listener payload preparation failed",
                );
                let completed = finish_upstream_packet_without_send!(packet, context, received_at);
                return (completed, UpstreamForwardOutcome::Fatal);
            }
        };
        let WorkerSendLeaseV1 {
            socket: send_lease,
            destination,
            source_ip,
            ..
        } = match send_capability.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(_) => {
                permit.release();
                let completed = finish_upstream_packet_without_send!(packet, context, received_at);
                return (completed, UpstreamForwardOutcome::Continue);
            }
        };
        checkpoint(UPSTREAM_TO_CLIENT, DestinationSocketAcquired);
        if permit.validate(context.flow_state, handles).is_err() {
            drop(send_lease);
            permit.release();
            let completed = finish_upstream_packet_without_send!(packet, context, received_at);
            return (completed, UpstreamForwardOutcome::Continue);
        }
        let reservation = prepared_send
            .bind_reply_protocol(reply_sequence_capability, Some(reply_sequence))
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "transport-origin reply lost its exact relay sequence evidence",
                )
            });
        let stable_send = match StableSendV1::new(permit)
            .acquire_socket(send_lease)
            .reserve_protocol(reservation)
        {
            Ok(send) => send,
            Err(_) => {
                publish_process_fatal_static(
                    "transport-origin listener sequence reservation failed",
                );
                let completed = finish_upstream_packet_without_send!(packet, context, received_at);
                return (completed, UpstreamForwardOutcome::Fatal);
            }
        };
        checkpoint(UPSTREAM_TO_CLIENT, SequenceReserved);
        let backend = stable_send.send_reply(ListenerPreparedReplySend::new(
            destination,
            handles.route.listener.policy.send_policy,
            source_ip,
        ));
        let association_stale = backend
            .result()
            .as_ref()
            .err()
            .and_then(ManagedSendFailureV1::association_stale);
        let mut packet_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            received_at,
            context.cfg,
            context.stats,
            context.flow_state,
        );
        let handled = PacketSendAccountingPermitV1::u2c_forward(&event, destination, Some(trace))
            .complete_backend(backend)
            .bind_context(&mut packet_context)
            .terminalize();
        let (_outcome, finality) = handled.into_parts();
        let mut bound = packet.bind_context(packet_context);
        let packet = bound.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "upstream packet terminal lost its exact packet owner",
            )
        });
        let _context = bound.context.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream packet terminal lost its stats context")
        });
        let completed_owner =
            BoundPacketStatsObligationV1::bind(packet.into_stats_obligation(), finality)
                .terminalize()
                .into_owner();
        let outcome = match association_stale {
            Some(stale) => UpstreamForwardOutcome::AssociationStale(stale),
            None => UpstreamForwardOutcome::Continue,
        };
        (completed_owner, outcome)
    }
}
impl<Owner: PacketSendOwnerV1> PreparedUpstreamPacketTransactionV1<'_, '_, '_, Owner> {
    fn send(mut self) -> (Owner, UpstreamForwardOutcome) {
        let state = self.owned.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared upstream packet already consumed")
        });
        if state
            .permit
            .validate(state.context.flow_state, state.handles)
            .is_err()
        {
            let PreparedUpstreamPacketStateV1 {
                context,
                permit,
                packet,
                trace,
                received_at,
                ..
            } = self.owned.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("rejected upstream packet already consumed")
            });
            permit.release();
            publish_worker_reason_if(
                context.cfg.debug_logs.drops,
                Debug,
                StaleAuthority,
                [1, 0, 0, 0],
            )
            .discard_observational();
            log_packet_disposition(context.cfg, trace, DropStaleAuthority);
            let owner = finish_upstream_packet_without_send!(packet, context, received_at);
            return (owner, UpstreamForwardOutcome::Continue);
        }
        if state.packet.event().is_user_payload()
            && state.packet.event().icmp_meta().is_none()
            && state.context.cfg.listen_proto == ICMP
        {
            return self.send_transport_origin();
        }
        let PreparedUpstreamPacketStateV1 {
            context,
            handles,
            send_capability,
            reply_sequence_capability,
            relay_reply_sequence_capability,
            permit,
            packet,
            source_id,
            reply_id,
            trace,
            received_at,
            reply_sequence,
        } = self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared upstream packet already consumed")
        });
        let event = packet.event();
        let outbound_session = reply_id
            .map(ReplyIdNegotiation::instance)
            .or(permit.snapshot().client_transmit_session_id);
        let prepared_outbound = match prepare_outbound_payload_event(
            &event,
            send_capability.route.icmp_header_id,
            UPSTREAM_TO_CLIENT,
            source_id,
            outbound_session,
            reply_id,
        ) {
            Ok(prepared) => prepared,
            Err(..) => {
                permit.release();
                publish_worker_reason(Error, ProtocolState, [1, 0, 0, 0]).discard_observational();
                context.stats.invariant_failure(UPSTREAM_TO_CLIENT);
                publish_process_fatal_static("outbound payload preparation failed fatally");
                log_packet_disposition(context.cfg, trace, SendFailed);
                let owner = finish_upstream_packet_without_send!(packet, context, received_at);
                return (owner, UpstreamForwardOutcome::Fatal);
            }
        };
        let prepared_send = match send_capability.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(..) => {
                permit.release();
                publish_worker_reason_if(
                    context.cfg.debug_logs.drops,
                    Debug,
                    StaleAuthority,
                    [2, 0, 0, 0],
                )
                .discard_observational();
                log_packet_disposition(context.cfg, trace, DropStaleAuthority);
                let owner = finish_upstream_packet_without_send!(packet, context, received_at);
                return (owner, UpstreamForwardOutcome::Continue);
            }
        };
        let WorkerSendLeaseV1 {
            socket: send_lease,
            destination,
            source_ip: send_source_ip,
            ..
        } = prepared_send;
        checkpoint(UPSTREAM_TO_CLIENT, DestinationSocketAcquired);
        if permit.validate(context.flow_state, handles).is_err() {
            drop(send_lease);
            permit.release();
            publish_worker_reason_if(
                context.cfg.debug_logs.drops,
                Debug,
                StaleAuthority,
                [3, 0, 0, 0],
            )
            .discard_observational();
            log_packet_disposition(context.cfg, trace, DropStaleAuthority);
            let owner = finish_upstream_packet_without_send!(packet, context, received_at);
            return (owner, UpstreamForwardOutcome::Continue);
        }
        let (reply_sequence_capability, reply_sequence) = match reply_sequence {
            Some(U2cReplySequenceV1::LocallyAdmitted(sequence)) => {
                (reply_sequence_capability, Some(sequence))
            }
            Some(U2cReplySequenceV1::RelayedClientOrigin(sequence)) => {
                (relay_reply_sequence_capability, Some(sequence))
            }
            None => (reply_sequence_capability, None),
        };
        let reply_reservation = prepared_outbound
            .bind_reply_protocol(reply_sequence_capability, reply_sequence)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "admitted ICMP reply lost its packet-bound sequence evidence",
                )
            });
        let stable_send = StableSendV1::new(permit)
            .acquire_socket(send_lease)
            .reserve_protocol(reply_reservation)
            .unwrap_or_else(|never| match never {});
        checkpoint(UPSTREAM_TO_CLIENT, SequenceReserved);
        let backend = stable_send.send_reply(ListenerPreparedReplySend::new(
            destination,
            handles.route.listener.policy.send_policy,
            send_source_ip,
        ));
        let association_stale = backend
            .result()
            .as_ref()
            .err()
            .and_then(ManagedSendFailureV1::association_stale);
        let mut packet_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            received_at,
            context.cfg,
            context.stats,
            context.flow_state,
        );
        let handled = PacketSendAccountingPermitV1::u2c_forward(&event, destination, Some(trace))
            .complete_backend(backend)
            .bind_context(&mut packet_context)
            .terminalize();
        let (_send_outcome, finality) = handled.into_parts();
        let mut bound = packet.bind_context(packet_context);
        let packet = bound.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("reply packet terminal lost its exact packet owner")
        });
        let _context = bound.context.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("reply packet terminal lost its stats context")
        });
        let owner = BoundPacketStatsObligationV1::bind(packet.into_stats_obligation(), finality)
            .terminalize()
            .into_owner();
        let outcome = match association_stale {
            Some(stale) => UpstreamForwardOutcome::AssociationStale(stale),
            None => UpstreamForwardOutcome::Continue,
        };
        (owner, outcome)
    }
}
