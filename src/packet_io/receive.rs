use super::{
    PacketDumpAdmissionContext, PacketTraceId, ReceivedPacketAdmission,
    admit_received_packet_with_dump, client_receive_context, upstream_receive_context,
};
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::ReceivePoolRetirement;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::cli::{RuntimeConfig, SupportedProtocol};
use crate::control_plane::RxControlReplyTaskV1;
use crate::control_plane::WorkerRxControlV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticReasonV1::PacketRejected;
use crate::deferred_observability::publish_worker_reason;
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::ControlObservationGuardV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::VerifiedTxControlObservationV1;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::packet_transaction::PacketDisposition::DropRateLimited;
use crate::net::packet_transaction::PacketDisposition::Filtered;
use crate::net::packet_transaction::PacketDisposition::ReceiveNoise;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_lock::accept_pending_negotiation;
use crate::net::packet_transaction::client_loop::ClientFlowAdmissionPermitV1;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::packet_admission::ReceiveNoiseReason;
use crate::net::packet_transaction::packet_admission::ReceiveNoiseReason::UnrelatedIpProtocol as NoiseUnrelatedIpProtocol;
use crate::net::packet_transaction::packet_admission::RejectedPacket;
use crate::net::packet_transaction::packet_admission::{
    AdmittedWirePacket, OwnedAdmittedWirePacketV1, RejectionLogContext, SocketLeg,
    log_rejected_packet, record_rejection_stats,
};
use crate::net::packet_transaction::receive_retirement::{
    PacketReceiverRetirementV1, RetiredReceiveTransportV1, latch_receive_transport_failure_v1,
};
use crate::net::packet_transaction::receive_return::{
    ReceiveBufferLocalReturnsV1, ReceiveBufferOwnerV1, ReceiveBufferPoolV1,
};
use crate::net::packet_transaction::work_budget::{
    AuthenticatedFrameBudget, PacketDumpDetailBudget, RejectionLogDecision, RejectionLogLimiter,
};
use crate::net::payload::BoundBufferedPayloadReclaimV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::PacketStatsFrontierV1;
use crate::net::payload::PacketStatsObligationV1;
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::PreparedReceiverPublicationV1;
use crate::net::sock_mgr::RetiredReceiverPublicationV1;
use crate::net::sock_mgr::{
    ActivatedReceiverClaimV1, PreparedReceiverClaimV1, ReceiverClaimV1, StateVersion,
    WorkerSocketBundleV1,
};
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::PacketRejectionCategory::UnrelatedIpProtocol as StatsUnrelatedIpProtocol;
use crate::stats::StatsRecorder;
use pkthere_socket_policy::v1::ResolvedSocketPolicy;
use std::io;
use std::net::UdpSocket;
use std::time::Instant;

mod authority;
mod readiness;
pub(in crate::net) use authority::AuthorizedActivationPacketV1;
pub(crate) use authority::{ClientAuthorityTransformV1, UpstreamAuthorityTransformV1};
use readiness::{observed_authority_is_current, wait_for_receive_readiness};
mod finality;
pub(crate) use finality::ReceiveCadenceFinalityV1;
use finality::ReceiveStatsFinalityV1;
mod lease;
use lease::{ReceiveBufferLeaseV1, ReceiveSyscallOutcomeV1, return_receive_buffer_v1};
#[cfg(test)]
mod lease_tests;
mod poll;
mod serving;

pub(super) use crate::net::packet_transaction::receive_return::RECEIVE_BUFFER_POOL_SIZE_V1;

#[must_use]
pub(crate) struct PacketReceiver {
    socket: std::mem::ManuallyDrop<Option<ActivatedReceiverClaimV1>>,
    buffers: std::mem::ManuallyDrop<ReceiveBufferPoolV1>,
    next_packet_id: u64,
    authenticated_frame_budget: AuthenticatedFrameBudget,
    packet_dump_detail_budget: PacketDumpDetailBudget,
    rejection_log_limiter: RejectionLogLimiter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PollReceiveStatus {
    Wake,
    Timeout,
    Received,
}

pub(crate) struct PollReceiveOutcome<'state, 'pool> {
    pub(crate) status: PollReceiveStatus,
    pub(crate) outcome: ReceiveOutcome<'state, 'pool>,
}

impl<'state, 'pool> PollReceiveOutcome<'state, 'pool> {
    fn idle(status: PollReceiveStatus) -> Self {
        Self {
            status,
            outcome: ReceiveOutcome::empty(),
        }
    }
}

pub(crate) struct ReceivedWirePacket<'state, 'pool> {
    pub(crate) length: usize,
    pub(crate) received_at: Instant,
    admitted: OwnedAdmittedWirePacketV1,
    admitted_identity: AdmittedPacketIdentityV1,
    receive: ReceiveStatsFinalityV1<'pool>,
    pub(crate) authority: ReceiveAuthority,
    pub(crate) flow_snapshot: PacketFlowSnapshot,
    flow_read: Option<FlowTopologyReadPermitV1<'state>>,
    control_observation: Option<ControlObservationGuardV1<'state>>,
}

#[must_use = "bound wire packet no-send finality must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundWirePacketNoSendV1<'state, 'pool, 'stats> {
    packet: std::mem::ManuallyDrop<Option<ReceivedWirePacket<'state, 'pool>>>,
    stats: &'stats mut StatsRecorder,
    armed: bool,
}

impl<'state, 'pool> ReceivedWirePacket<'state, 'pool> {
    pub(crate) fn bind_no_send<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> BoundWirePacketNoSendV1<'state, 'pool, 'stats> {
        BoundWirePacketNoSendV1 {
            packet: std::mem::ManuallyDrop::new(Some(self)),
            stats,
            armed: true,
        }
    }

    pub(crate) fn into_send_transaction(self) -> PacketSendTransactionV1<Self> {
        PacketSendTransactionV1::from_owner(self)
    }

    pub(crate) fn admitted(&self) -> AdmittedWirePacket<'_> {
        self.admitted.borrow(self.receive.bytes(self.length))
    }

    pub(crate) fn event(&self) -> PayloadEvent<'_> {
        self.admitted().event
    }

    pub(crate) const fn admitted_identity(&self) -> AdmittedPacketIdentityV1 {
        self.admitted_identity
    }

    pub(crate) const fn trace(&self) -> Option<PacketTraceId> {
        self.admitted.trace
    }

    pub(crate) fn validate_tx_control_observation(
        &mut self,
        flow_state: &'state WorkerFlowSharedV1,
        icmp: IcmpPayloadMeta,
    ) -> Result<VerifiedTxControlObservationV1<'state>, ReplyIdHandshakeInvariantError> {
        let observation = self
            .control_observation
            .take()
            .ok_or(ReplyIdHandshakeInvariantError)?
            .into_tx_control()?;
        flow_state.validate_tx_control_observation(self.authority.flow_epoch, observation, icmp)
    }

    pub(crate) fn into_admitted(self) -> ReceivedAdmittedPacketV1<'state, 'pool> {
        ReceivedAdmittedPacketV1 {
            admitted: self.admitted,
            admitted_identity: self.admitted_identity,
            receive: self.receive,
            received_at: self.received_at,
            packet_length: self.length,
            control_observation: self.control_observation,
        }
    }
}

#[must_use]
pub(crate) struct ReceivedAdmittedPacketV1<'state, 'pool> {
    admitted: OwnedAdmittedWirePacketV1,
    admitted_identity: AdmittedPacketIdentityV1,
    receive: ReceiveStatsFinalityV1<'pool>,
    received_at: Instant,
    packet_length: usize,
    control_observation: Option<ControlObservationGuardV1<'state>>,
}

#[must_use = "bound admitted packet no-send finality must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundAdmittedPacketNoSendV1<'state, 'pool, 'stats> {
    packet: std::mem::ManuallyDrop<Option<ReceivedAdmittedPacketV1<'state, 'pool>>>,
    stats: &'stats mut StatsRecorder,
    armed: bool,
}

impl<'state, 'pool> ReceivedAdmittedPacketV1<'state, 'pool> {
    pub(crate) const fn admitted_identity(&self) -> AdmittedPacketIdentityV1 {
        self.admitted_identity
    }
    pub(crate) fn bind_no_send<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> BoundAdmittedPacketNoSendV1<'state, 'pool, 'stats> {
        BoundAdmittedPacketNoSendV1 {
            packet: std::mem::ManuallyDrop::new(Some(self)),
            stats,
            armed: true,
        }
    }

    pub(crate) fn admitted(&self) -> AdmittedWirePacket<'_> {
        self.admitted.borrow(self.receive.bytes(self.packet_length))
    }

    pub(crate) const fn trace(&self) -> Option<PacketTraceId> {
        self.admitted.trace
    }

    pub(crate) const fn normalized_source(&self) -> Option<LogicalEndpoint> {
        self.admitted.normalized_source
    }

    pub(crate) fn event(&self) -> PayloadEvent<'_> {
        self.admitted().event
    }

    pub(crate) fn into_send_transaction(self) -> PacketSendTransactionV1<Self> {
        PacketSendTransactionV1::from_owner(self)
    }

    pub(crate) fn publish_rx_candidate_observation(
        &mut self,
        pending: PendingIcmpClientLock,
        context: &mut ClientWorkerContext,
        rx_control: &mut WorkerRxControlV1,
        trace: PacketTraceId,
    ) -> Result<(), ()> {
        let observation = self
            .control_observation
            .take()
            .ok_or(())?
            .into_rx_candidate(pending)
            .map_err(|_| ())?;
        accept_pending_negotiation(context, rx_control, pending, trace, observation)
    }

    pub(crate) fn publish_rx_generation_observation(
        &mut self,
        advance: GenerationAdvance,
        rx_control: &mut WorkerRxControlV1,
        reply: RxControlReplyTaskV1,
    ) -> Result<(), RuntimeFailure> {
        let observation = self
            .control_observation
            .take()
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("Rx generation packet lost its control observation")
            })?
            .into_rx_generation(advance)
            .map_err(|_| {
                RuntimeFailure::fatal_static(
                    "Rx generation packet observation mismatched its advance",
                )
            })?;
        rx_control.publish_generation(observation, reply)
    }
}

impl BoundWirePacketNoSendV1<'_, '_, '_> {
    pub(crate) fn terminalize(mut self) {
        let mut packet = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound wire packet finality lost packet ownership")
        });
        if let Some(flow_read) = packet.flow_read.take() {
            flow_read.release();
        }
        if let Some(observation) = packet.control_observation
            && observation.release_unhandled().is_err()
        {
            publish_process_fatal_static(
                "wire packet no-send finality could not release control observation",
            );
        }
        packet.receive.bind_no_send(self.stats).terminalize();
        self.armed = false;
    }
}

impl BoundAdmittedPacketNoSendV1<'_, '_, '_> {
    pub(crate) fn terminalize(mut self) {
        let packet = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound admitted packet finality lost packet ownership",
            )
        });
        if let Some(observation) = packet.control_observation
            && observation.release_unhandled().is_err()
        {
            publish_process_fatal_static(
                "admitted packet no-send finality could not release control observation",
            );
        }
        packet.receive.bind_no_send(self.stats).terminalize();
        self.armed = false;
    }
}

impl Drop for BoundWirePacketNoSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-boundwirepacketnosend-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_receive_packet_abandonment_v1();
        }
    }
}

impl Drop for BoundAdmittedPacketNoSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-boundadmittedpacketnosend-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_receive_packet_abandonment_v1();
        }
    }
}

fn record_bound_receive_packet_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(stats_emergency_failure_code(35));
}

impl PacketSendOwnerV1 for ReceivedWirePacket<'_, '_> {
    fn packet_event(&self) -> PayloadEvent<'_> {
        self.admitted().event
    }

    fn into_packet_stats_obligation(mut self) -> PacketStatsObligationV1<Self> {
        let frontier = self.receive.stats_frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("received wire packet lost its exact stats frontier")
        });
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: PacketStatsFrontierV1) -> Self {
        if self.receive.stats_frontier.replace(frontier).is_some() {
            fatal_invariant_or_shutdown_static(
                "received wire packet already retained a stats frontier",
            );
        }
        self
    }
}

impl PacketSendOwnerV1 for ReceivedAdmittedPacketV1<'_, '_> {
    fn packet_event(&self) -> PayloadEvent<'_> {
        self.event()
    }

    fn into_packet_stats_obligation(mut self) -> PacketStatsObligationV1<Self> {
        let frontier = self.receive.stats_frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("admitted packet lost its exact stats frontier")
        });
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: PacketStatsFrontierV1) -> Self {
        if self.receive.stats_frontier.replace(frontier).is_some() {
            fatal_invariant_or_shutdown_static("admitted packet already retained a stats frontier");
        }
        self
    }
}

impl std::ops::Deref for ReceivedAdmittedPacketV1<'_, '_> {
    type Target = OwnedAdmittedWirePacketV1;

    fn deref(&self) -> &Self::Target {
        &self.admitted
    }
}

pub(crate) struct ReceiveOutcome<'state, 'pool> {
    result: Result<ReceivedWirePacket<'state, 'pool>, ReceiveMiss>,
}

pub(crate) struct ReceiveMiss {
    diagnostic: Option<DeferredReceiveDiagnostic>,
}

impl<'state, 'pool> ReceiveOutcome<'state, 'pool> {
    fn into_received_poll(self) -> PollReceiveOutcome<'state, 'pool> {
        PollReceiveOutcome {
            status: PollReceiveStatus::Received,
            outcome: self,
        }
    }

    fn packet(packet: ReceivedWirePacket<'state, 'pool>) -> Self {
        Self { result: Ok(packet) }
    }

    fn diagnostic(diagnostic: DeferredReceiveDiagnostic) -> Self {
        Self {
            result: Err(ReceiveMiss {
                diagnostic: Some(diagnostic),
            }),
        }
    }

    fn empty() -> Self {
        Self {
            result: Err(ReceiveMiss { diagnostic: None }),
        }
    }

    pub(crate) fn into_packet_or_diagnostic(
        self,
    ) -> Result<ReceivedWirePacket<'state, 'pool>, Option<DeferredReceiveDiagnostic>> {
        self.result.map_err(|miss| miss.diagnostic)
    }
}

pub(crate) enum DeferredReceiveDiagnostic {
    Rejected {
        trace: PacketTraceId,
        c2u: bool,
        role: SocketLeg,
        rejected: RejectedPacket,
        log: DeferredRejectionLog,
    },
    ReceiveNoise {
        trace: PacketTraceId,
        reason: ReceiveNoiseReason,
    },
    RateLimited {
        trace: PacketTraceId,
    },
}

pub(crate) enum DeferredRejectionLog {
    None,
    Packet { context: RejectionLogContext },
    SuppressionSummary { suppressed: u64 },
}

impl DeferredReceiveDiagnostic {
    pub(crate) fn emit(self, cfg: &RuntimeConfig, stats: &mut StatsRecorder) {
        match self {
            Self::Rejected {
                trace,
                c2u,
                role,
                rejected,
                log,
            } => {
                record_rejection_stats(stats, c2u, rejected);
                match log {
                    DeferredRejectionLog::None => {}
                    DeferredRejectionLog::Packet { context } => {
                        log_rejected_packet(cfg, role, rejected, context);
                    }
                    DeferredRejectionLog::SuppressionSummary { suppressed } => {
                        if cfg.debug_logs.drops {
                            publish_worker_reason(
                                Debug,
                                PacketRejected,
                                [
                                    u64::try_from(rejected.reason.log_bucket_index())
                                        .unwrap_or(u64::MAX),
                                    suppressed,
                                    0,
                                    0,
                                ],
                            )
                            .discard_observational();
                        }
                    }
                }
                super::log_packet_disposition(cfg, trace, Filtered);
            }
            Self::ReceiveNoise { trace, reason } => {
                if reason == NoiseUnrelatedIpProtocol {
                    stats.packet_rejection(StatsUnrelatedIpProtocol);
                }
                super::log_packet_disposition(cfg, trace, ReceiveNoise);
            }
            Self::RateLimited { trace } => {
                super::log_packet_disposition(cfg, trace, DropRateLimited);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReceiveAuthority {
    pub(crate) topology_epoch: u64,
    pub(crate) publication_version: StateVersion,
    pub(crate) receiver_generation: u64,
    pub(crate) association_epoch: u64,
    pub(crate) evidence_generation: u64,
    pub(crate) flow_epoch: u64,
}

#[must_use = "receive mutation authority must enter one consuming packet transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReceiveMutationAuthority<'a> {
    flow: FlowTopologyReadPermitV1<'a>,
}

impl<'a> ReceiveMutationAuthority<'a> {
    pub(crate) fn new(flow: FlowTopologyReadPermitV1<'a>) -> Self {
        Self { flow }
    }

    pub(super) fn into_flow(self) -> FlowTopologyReadPermitV1<'a> {
        self.flow
    }
}

impl ReceiveAuthority {
    pub(crate) fn capture_observed(
        handles: &WorkerSocketBundleV1,
        socket_leg: SocketLeg,
        flow_epoch: u64,
        receiver_generation: u64,
        observed_topology_epoch: u64,
    ) -> Self {
        let evidence_generation = match socket_leg {
            SocketLeg::ClientFacing => handles.route.listener.evidence_key.generation,
            SocketLeg::UpstreamFacing => handles.route.upstream.evidence_key.generation,
        };
        Self {
            topology_epoch: observed_topology_epoch,
            publication_version: handles.route.version,
            receiver_generation,
            association_epoch: observed_topology_epoch,
            evidence_generation,
            flow_epoch,
        }
    }

    pub(crate) fn matches(
        &self,
        handles: &WorkerSocketBundleV1,
        socket_leg: SocketLeg,
        flow_epoch: u64,
        receiver_generation: u64,
    ) -> bool {
        let evidence_generation = match socket_leg {
            SocketLeg::ClientFacing => handles.route.listener.evidence_key.generation,
            SocketLeg::UpstreamFacing => handles.route.upstream.evidence_key.generation,
        };
        self.publication_version == handles.route.version
            && self.receiver_generation == receiver_generation
            && self.evidence_generation == evidence_generation
            && self.flow_epoch == flow_epoch
    }
}

pub(crate) struct ReceivePacketContext<'state, 'stats, 'poll> {
    pub(crate) cfg: &'state RuntimeConfig,
    pub(crate) worker_id: usize,
    pub(crate) flow_lane: FlowReaderLane,
    pub(crate) c2u: bool,
    pub(crate) socket_leg: SocketLeg,
    pub(crate) proto: SupportedProtocol,
    pub(crate) receive_policy: ResolvedSocketPolicy,
    pub(crate) stats: &'stats mut StatsRecorder,
    pub(crate) flow_state: &'state WorkerFlowSharedV1,
    pub(crate) wake: &'poll std::net::UdpSocket,
    pub(crate) wait: std::time::Duration,
    pub(in crate::net::packet_transaction) timing_wait:
        Option<&'poll mut crate::net::packet_transaction::pacing::IcmpTimingCaptureV1>,
    pub(in crate::net::packet_transaction) receive_start_gate:
        Option<crate::net::packet_transaction::IcmpReceiveStartGateV1>,
}

pub(crate) use serving::ServingReceiveErrorV1;

pub(crate) fn poll_receive_with_checkpoint<'state, 'pool>(
    context: ReceivePacketContext<'state, '_, '_>,
    receiver: &'pool mut PacketReceiver,
    prepared_receiver: PreparedReceiverClaimV1,
    handles: &WorkerSocketBundleV1,
) -> Result<PollReceiveOutcome<'state, 'pool>, ServingReceiveErrorV1> {
    receiver.poll_receive(context, prepared_receiver, handles)
}

impl PacketReceiver {
    pub(in crate::net::packet_transaction) fn wait_advisory(
        &mut self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<()> {
        let socket = self.socket.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        socket.wait_advisory_until(wake, deadline)
    }

    pub(crate) fn new(
        socket: ReceiverClaimV1,
        dimension: ReceiveWorkspaceDimensionV1,
    ) -> io::Result<Self> {
        let socket = socket.activate()?;
        let dimensions = dimension.into_buffers();
        let buffer_count = dimensions.len();
        if buffer_count != RECEIVE_BUFFER_POOL_SIZE_V1 {
            retire_failed_receiver_startup_v1(socket)?;
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut buffers = match ReceiveBufferPoolV1::new(buffer_count) {
            Ok(buffers) => buffers,
            Err(error) => {
                retire_failed_receiver_startup_v1(socket)?;
                return Err(error);
            }
        };
        for dimension in dimensions {
            if buffers
                .push_local(ReceiveBufferOwnerV1::from_workspace(dimension))
                .is_err()
            {
                buffers.retire_all();
                retire_failed_receiver_startup_v1(socket)?;
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(Self {
            socket: std::mem::ManuallyDrop::new(Some(socket)),
            buffers: std::mem::ManuallyDrop::new(buffers),
            next_packet_id: 1,
            authenticated_frame_budget: AuthenticatedFrameBudget::new(),
            packet_dump_detail_budget: PacketDumpDetailBudget::new(),
            rejection_log_limiter: RejectionLogLimiter::new(Instant::now()),
        })
    }

    pub(crate) fn retire(mut self) -> PacketReceiverRetirementV1 {
        let retirement = self
            .socket
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("receive socket owner was already retired")
            })
            .retire();
        self.buffers.retire_all();
        let (result, receiver_publication) = retirement.into_parts();
        let transport = RetiredReceiveTransportV1 {
            receiver_publication,
        };
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(ReceivePoolRetirement);
        PacketReceiverRetirementV1 { result, transport }
    }

    pub(crate) fn bind_terminal_payload_v1<'worker>(
        &'worker mut self,
        payload: BufferedPayload,
        stats: &'worker mut StatsRecorder,
    ) -> BoundBufferedPayloadReclaimV1<'worker> {
        payload.bind_reclaim_without_send(stats, self)
    }

    pub(crate) fn reclaim_terminal_receive_owner_v1(
        &mut self,
        owner: ReceiveBufferOwnerV1,
    ) -> io::Result<()> {
        let mut owner = owner;
        owner.return_local()?;
        self.buffers
            .push_local(owner)
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub(super) fn reclaim_worker_local_returns_v1(
        &mut self,
        returns: &mut ReceiveBufferLocalReturnsV1,
    ) -> io::Result<()> {
        returns.drain_into(&mut self.buffers, RECEIVE_BUFFER_POOL_SIZE_V1)
    }

    pub(crate) fn prepare_for_flow_admission(&mut self) -> io::Result<PreparedReceiverClaimV1> {
        self.socket
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive socket owner was retired before admission preparation",
                )
            })
            .prepare_for_flow_admission()
    }

    pub(super) fn prepare_for_client_flow_admission(
        &mut self,
        permit: &ClientFlowAdmissionPermitV1,
    ) -> io::Result<PreparedReceiverClaimV1> {
        permit.acknowledge_receiver_preparation();
        self.prepare_for_flow_admission()
    }

    pub(crate) fn install_receiver_publication(
        &mut self,
        publication: PreparedReceiverPublicationV1,
    ) -> RetiredReceiverPublicationV1 {
        self.socket
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive socket owner was retired before unified worker publication",
                )
            })
            .install_publication(publication)
    }
}

fn retire_failed_receiver_startup_v1(socket: ActivatedReceiverClaimV1) -> io::Result<()> {
    let (claim_result, retired_publication) = socket.retire().into_parts();
    let publication_result =
        retired_publication.map_or(Ok(()), |publication| publication.retire_control_plane());
    claim_result.and(publication_result)
}

impl Drop for PacketReceiver {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-packetreceiver-drop|drop"]
    fn drop(&mut self) {
        if self.socket.is_some() || !self.buffers.is_empty() {
            latch_receive_transport_failure_v1(3);
        }
    }
}

#[cfg(all(test, not(miri)))]
mod blocking_tests;
#[cfg(test)]
mod return_tests;
#[cfg(all(test, not(miri)))]
mod sync_buffer_tests;
