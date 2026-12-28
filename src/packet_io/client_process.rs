use crate::control_plane::ClientFlowTransitionRequestV1;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::RxControlReplyTaskV1;
use crate::control_plane::StaleAssociationTransitionRequestV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerRecoveryRetentionV1;
use crate::control_plane::WorkerRxControlV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Handshake;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::PacketSessionAdmission::Candidate;
use crate::flow_state::PacketSessionAdmission::Draining;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::RxPromotableCandidateV1;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance;
use crate::net::framing_shim::RejectedFrameEvidence::Data;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::packet_transaction::PipelineStage::ReplayAdmitted;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::ReceiveMutationAuthority;
use crate::net::packet_transaction::WorkerSendRouteV1;
use crate::net::packet_transaction::client_dispatch::BoundClientDispatchFinalityV1;
use crate::net::packet_transaction::client_dispatch::{
    CLIENT_TO_UPSTREAM, ClientPacketResourcesV1, ClientWorkerContext, Instant, ManagerError,
    PacketDisposition, PacketTraceId, WorkerIcmpSequenceCapabilityV1, WorkerSendCapabilityV1,
    WorkerSocketBundleV1, log_packet_disposition,
};
use crate::net::packet_transaction::client_lock::pending_session_control_reply_route;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerTransitionV1;
use crate::net::packet_transaction::dispatch::publish_deferred_upstream_control;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::packet_transaction::receive::ReceivedAdmittedPacketV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;

#[cfg(test)]
mod outbound_tests;
use crate::net::icmp_sequence::outbound_request_session_is_prepared;
use crate::net::managed_socket::AssociationStale;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Published as ClientFlowWorkerPublished;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Rejected as ClientFlowWorkerRejected;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Failed as StaleAssociationWorkerBeginV1Failed;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Published as StaleAssociationWorkerBeginV1Published;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerBeginV1::Rejected as StaleAssociationWorkerBeginV1Rejected;
use crate::net::payload::classify_c2u_data_or_cadence_event;

#[must_use = "client packet-processing authority must be consumed exactly once"]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(super) struct ClientPacketProcessor<'a, 'context> {
    pub(super) context: &'a mut ClientWorkerContext<'context>,
    pub(super) flow_read: Option<FlowTopologyReadPermitV1<'context>>,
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
    pub(super) received_at: Instant,
    pub(super) flow_snapshot: PacketFlowSnapshot,
}

#[must_use = "the bound client packet and processing authority must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundClientPacketExecutionV1<'a, 'context, 'packet, 'lease> {
    processor: ClientPacketProcessor<'a, 'context>,
    admitted: ReceivedAdmittedPacketV1<'packet, 'lease>,
}

struct LockedSessionPromotionV1 {
    candidate: RxPromotableCandidateV1,
    route: WorkerSendRouteV1,
    accepted_sequence: u16,
}

#[must_use]
struct LockedSessionAdmissionV1 {
    promotion: Option<LockedSessionPromotionV1>,
}

impl LockedSessionAdmissionV1 {
    const fn forward() -> Self {
        Self { promotion: None }
    }

    fn promote(promotion: LockedSessionPromotionV1) -> Self {
        Self {
            promotion: Some(promotion),
        }
    }
}

impl<'a, 'context, 'packet, 'lease> BoundClientPacketExecutionV1<'a, 'context, 'packet, 'lease> {
    pub(super) fn bind(
        context: &'a mut ClientWorkerContext<'context>,
        mutation_authority: ReceiveMutationAuthority<'context>,
        resources: ClientPacketResourcesV1<'a>,
        received_at: Instant,
        flow_snapshot: PacketFlowSnapshot,
        admitted: ReceivedAdmittedPacketV1<'packet, 'lease>,
    ) -> Self {
        let flow_read = mutation_authority.into_flow();
        let ClientPacketResourcesV1 {
            handles,
            send_capability,
            client_sequence_capability,
            upstream_sequence_capability,
            client_flow_transitions,
            stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
            tx_rollover,
            recovery_retention,
            rx_control,
            sync_payload,
            receive_returns,
        } = resources;
        Self {
            processor: ClientPacketProcessor {
                context,
                flow_read: Some(flow_read),
                handles,
                send_capability,
                client_sequence_capability,
                upstream_sequence_capability,
                client_flow_transitions,
                stale_association_transitions,
                deferred_upstream_control,
                tx_pool_control,
                tx_rollover,
                recovery_retention,
                rx_control,
                sync_payload,
                receive_returns,
                received_at,
                flow_snapshot,
            },
            admitted,
        }
    }

    pub(super) fn execute(self) -> Result<(), ManagerError> {
        let Self {
            mut processor,
            admitted,
        } = self;
        let self_ = &mut processor;
        let Some(trace) = admitted.trace() else {
            self_.release_stable_authority();
            self_.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            admitted.bind_no_send(self_.context.stats).terminalize();
            return Ok(());
        };
        if self_.conflicts_with_published_flow(&admitted) {
            self_.release_stable_authority();
            log_packet_disposition(
                self_.context.cfg,
                trace,
                PacketDisposition::DropFlowConflict,
            );
            admitted.bind_no_send(self_.context.stats).terminalize();
            return Ok(());
        }
        if admitted.unknown_session_for_reset() {
            self_.release_stable_authority();
            self_.handle_unknown_session(&admitted, trace);
            admitted.bind_no_send(self_.context.stats).terminalize();
            return Ok(());
        }
        if self_.flow_snapshot.locked && !self_.ensure_upstream_transmit_session() {
            self_.release_stable_authority();
            log_packet_disposition(
                self_.context.cfg,
                trace,
                PacketDisposition::DropFlowConflict,
            );
            admitted.bind_no_send(self_.context.stats).terminalize();
            return Ok(());
        }
        if self_.flow_snapshot.locked {
            self_.process_locked(admitted, trace)
        } else {
            self_.process_unlocked(admitted, trace)
        }
    }
}

impl<'a, 'context> ClientPacketProcessor<'a, 'context> {
    pub(super) fn release_stable_authority(&mut self) {
        if let Some(flow_read) = self.flow_read.take() {
            flow_read.release();
        }
    }

    fn ensure_upstream_transmit_session(&mut self) -> bool {
        let Some(session_id) = self.flow_snapshot.upstream_transmit_session_id else {
            return true;
        };
        if outbound_request_session_is_prepared(self.upstream_sequence_capability, session_id) {
            return true;
        }
        publish_process_fatal_static("worker sequence capability is stale after flow publication");
        self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        false
    }

    pub(super) fn conflicts_with_published_flow(
        &self,
        admitted: &ReceivedAdmittedPacketV1,
    ) -> bool {
        self.handles.route.listener.flow.is_some_and(|active_flow| {
            admitted
                .candidate_flow_key()
                .is_some_and(|candidate_flow| candidate_flow != active_flow)
        })
    }

    pub(super) fn handle_unknown_session(
        &mut self,
        admitted: &ReceivedAdmittedPacketV1,
        trace: PacketTraceId,
    ) {
        let event = admitted.event();
        let Some(icmp) = event.icmp_meta() else {
            self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            return;
        };
        let candidate = admitted.reset_candidate();
        let peer_flow = self
            .flow_snapshot
            .client_flow
            .or_else(|| candidate.map(|candidate| candidate.flow_key));
        let route = self
            .send_capability
            .session_control_reply_route
            .clone()
            .or_else(|| candidate.and_then(pending_session_control_reply_route));
        if let (Some(peer_flow), Some(route)) = (peer_flow, route) {
            if self
                .rx_control
                .publish_reset_challenge(
                    peer_flow,
                    Data {
                        session: icmp.session_id(),
                        sequence: icmp.seq(),
                    },
                    route,
                    trace,
                )
                .is_err()
            {
                self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                publish_process_fatal_static("client reset challenge lost control-plane ownership");
            }
        } else {
            self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        }
    }

    pub(super) fn process_locked(
        &mut self,
        mut admitted: ReceivedAdmittedPacketV1,
        trace: PacketTraceId,
    ) -> Result<(), ManagerError> {
        if self.handle_locked_control(&mut admitted, trace) {
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        }
        let admission = match self.admit_locked_session(&admitted, trace) {
            Some(admitted) => admitted,
            None => {
                self.release_stable_authority();
                admitted.bind_no_send(self.context.stats).terminalize();
                return Ok(());
            }
        };
        checkpoint(CLIENT_TO_UPSTREAM, ReplayAdmitted);
        if let Some(LockedSessionPromotionV1 {
            candidate,
            route,
            accepted_sequence,
        }) = admission.promotion
        {
            self.release_stable_authority();
            let payload = admitted
                .into_buffered_payload(self.context.stats)
                .map_err(|error| {
                    ManagerError::io("own receive-session promotion payload", error)
                })?;
            if self
                .rx_control
                .publish_promotion(
                    candidate,
                    route,
                    accepted_sequence,
                    trace,
                    payload,
                    self.context.stats,
                )
                .is_err()
            {
                self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                return Err(ManagerError::io(
                    "publish receive-session promotion",
                    std::io::Error::from(std::io::ErrorKind::BrokenPipe),
                ));
            }
            return Ok(());
        }
        BoundClientDispatchFinalityV1::bind(self, admitted).execute()
    }

    pub(super) fn handle_locked_control(
        &mut self,
        admitted: &mut ReceivedAdmittedPacketV1,
        trace: PacketTraceId,
    ) -> bool {
        if let Some(GenerationAdvance(advance)) =
            admitted.event().icmp_meta().and_then(|icmp| icmp.control())
        {
            self.release_stable_authority();
            let Some(route) = self.send_capability.session_control_reply_route.clone() else {
                self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                return true;
            };
            let Some(icmp) = admitted.event().icmp_meta().copied() else {
                self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                return true;
            };
            if admitted
                .publish_rx_generation_observation(
                    advance,
                    self.rx_control,
                    RxControlReplyTaskV1::new(route, icmp, trace),
                )
                .is_err()
            {
                self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            }
            return true;
        }
        let Some(candidate) = admitted.pending_negotiation() else {
            return false;
        };
        self.release_stable_authority();
        self.accept_and_ack_candidate(admitted, candidate, trace);
        true
    }

    pub(super) fn accept_and_ack_candidate(
        &mut self,
        admitted: &mut ReceivedAdmittedPacketV1,
        candidate: PendingIcmpClientLock,
        trace: PacketTraceId,
    ) {
        if admitted
            .publish_rx_candidate_observation(candidate, &mut *self.context, self.rx_control, trace)
            .is_err()
        {
            self.fail_candidate_ack(2);
        }
    }

    pub(super) fn fail_candidate_ack(&mut self, stage: u64) {
        publish_worker_reason(Error, Handshake, [stage, 0, 0, 0]).discard_observational();
        self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        publish_process_fatal_static("receive candidate ACK failed fatally");
    }

    fn admit_locked_session(
        &mut self,
        admitted: &ReceivedAdmittedPacketV1,
        trace: PacketTraceId,
    ) -> Option<LockedSessionAdmissionV1> {
        if admitted.event().is_cadence_packet()
            && admitted.event().icmp_meta().is_some_and(|icmp| {
                self.flow_snapshot.client_receive_session_id != Some(icmp.session_id())
            })
        {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropFlowConflict);
            return None;
        }
        let Some(session_id) = admitted
            .event()
            .is_user_payload()
            .then(|| admitted.event().icmp_meta().map(|icmp| icmp.session_id()))
            .flatten()
        else {
            return Some(LockedSessionAdmissionV1::forward());
        };
        if self.flow_snapshot.client_receive_session_id == Some(session_id) {
            return Some(LockedSessionAdmissionV1::forward());
        }
        if self.flow_snapshot.client_packet_session == Candidate {
            if let Err(error) = classify_c2u_data_or_cadence_event(
                &admitted.event(),
                self.client_sequence_capability,
            ) {
                self.release_stable_authority();
                log_packet_disposition(
                    self.context.cfg,
                    trace,
                    super::record_sequence_rejection(self.context.stats, CLIENT_TO_UPSTREAM, error),
                );
                return None;
            }
            self.promotable_session(admitted)
        } else if self.flow_snapshot.client_packet_session == Draining {
            Some(LockedSessionAdmissionV1::forward())
        } else {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropFlowConflict);
            None
        }
    }

    fn promotable_session(
        &self,
        admitted: &ReceivedAdmittedPacketV1,
    ) -> Option<LockedSessionAdmissionV1> {
        let candidate = self.flow_snapshot.into_rx_promotable_candidate()?;
        let route = self.send_capability.session_control_reply_route.clone()?;
        let accepted_sequence = admitted.event().icmp_meta()?.seq();
        Some(LockedSessionAdmissionV1::promote(
            LockedSessionPromotionV1 {
                candidate,
                route,
                accepted_sequence,
            },
        ))
    }

    pub(super) fn process_unlocked(
        &mut self,
        mut admitted: ReceivedAdmittedPacketV1,
        trace: PacketTraceId,
    ) -> Result<(), ManagerError> {
        if self.handles.listener_connected() {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropNoActiveFlow);
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        }
        let Some(source) = admitted.normalized_source() else {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropNoActiveFlow);
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        };
        if admitted.event().is_cadence_packet() {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::ConsumeCadence);
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        }
        if let Some(candidate) = admitted.pending_negotiation() {
            self.release_stable_authority();
            self.accept_unlocked_negotiation(&mut admitted, candidate, trace);
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        }
        let Some(lock_candidate) = admitted.lock_candidate() else {
            self.release_stable_authority();
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropFlowConflict);
            admitted.bind_no_send(self.context.stats).terminalize();
            return Ok(());
        };
        self.release_stable_authority();
        let packet_identity = admitted.admitted_identity();
        let payload = admitted
            .into_buffered_payload(self.context.stats)
            .map_err(|error| ManagerError::io("own client-flow transition payload", error))?;
        let transition = self.client_flow_transitions.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("client-flow transition state was missing")
        });
        let request = ClientFlowTransitionRequestV1::new(
            source,
            lock_candidate,
            self.context.worker_pair_id,
            &payload,
            packet_identity,
        );
        let rejected = match transition.begin(request, payload) {
            ClientFlowWorkerPublished { transition, .. } => {
                *self.client_flow_transitions = Some(transition);
                None
            }
            ClientFlowWorkerRejected {
                transition,
                payload,
            } => {
                *self.client_flow_transitions = Some(transition);
                Some(std::mem::ManuallyDrop::into_inner(payload))
            }
        };
        if let Some(payload) = rejected {
            payload
                .bind_return_without_send(self.context.stats, self.receive_returns)
                .terminalize()
                .map_err(|error| ManagerError::io("return rejected client-flow packet", error))?;
            log_packet_disposition(self.context.cfg, trace, PacketDisposition::DropFlowConflict);
        }
        Ok(())
    }

    pub(super) fn publish_stale_association(
        &mut self,
        admitted: ReceivedAdmittedPacketV1<'_, '_>,
        stale: AssociationStale,
    ) -> Result<(), ManagerError> {
        let payload = admitted
            .into_buffered_payload(self.context.stats)
            .map_err(|error| ManagerError::io("own stale-association retry payload", error))?;
        let transition = self
            .stale_association_transitions
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("stale-association transition state was missing")
            });
        let request = StaleAssociationTransitionRequestV1::new(
            self.context.worker_pair_id,
            true,
            stale.expected_epoch(),
            self.send_capability.publication_identity().evidence,
            self.flow_snapshot,
            &payload,
        );
        let rejected = match transition.begin(request, payload) {
            StaleAssociationWorkerBeginV1Published { transition, .. } => {
                *self.stale_association_transitions = Some(transition);
                None
            }
            StaleAssociationWorkerBeginV1Rejected {
                transition,
                payload,
            } => {
                *self.stale_association_transitions = Some(transition);
                Some(std::mem::ManuallyDrop::into_inner(payload))
            }
            StaleAssociationWorkerBeginV1Failed(failure) => {
                return Err(ManagerError::Runtime(
                    failure.terminalize(self.context.stats),
                ));
            }
        };
        if let Some(payload) = rejected {
            payload
                .bind_return_without_send(self.context.stats, self.receive_returns)
                .terminalize()
                .map_err(|error| {
                    ManagerError::io("return rejected stale-association packet", error)
                })?;
            self.context.stats.topology_error(CLIENT_TO_UPSTREAM);
        }
        Ok(())
    }

    pub(super) fn handle_deferred_peer_control(
        &mut self,
        control: CompletedDeferredPeerControlV1,
    ) -> Result<(), ManagerError> {
        publish_deferred_upstream_control(
            self.deferred_upstream_control,
            self.handles,
            self.send_capability,
            control,
        )
        .map_err(ManagerError::Runtime)
    }
}
