use super::PacketContext;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::SupportedProtocol;
use crate::control_plane::IcmpDatagramAdmissionV1::Admitted;
use crate::control_plane::IcmpDatagramAdmissionV1::Rejected;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::RxControlReplyTaskV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticReasonV1::Control;
use crate::deferred_observability::publish_worker_reason_if;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::PendingIcmpClientLock;
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::{ChallengeControl, IcmpTunnelControl, ReplyIdNegotiation};
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::PacketReceiver;
use crate::net::packet_transaction::PacketSendAccountingPermitV1;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::packet_dump::{PacketDisposition, log_packet_disposition};
use crate::net::packet_transaction::send_capability::{WorkerSendCapabilityV1, WorkerSendRouteV1};
use crate::net::payload::PreparedControlPayloadBackendV1;
use crate::net::payload::classify_c2u_data_or_cadence_event;
use crate::net::payload::{
    BufferedPayload, C2uSessionControlDecision, PayloadEvent, classify_c2u_session_control_event,
    prepare_outbound_payload_event,
};
use crate::net::session::HandledSendOutcome::Deferred;
use crate::net::session::HandledSendOutcome::Failed;
use crate::net::session::HandledSendOutcome::Sent;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;

#[cfg(test)]
std::thread_local! {
    static TERMINAL_SYNC_ABANDONMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_terminal_sync_abandonment_v1() {
    #[cfg(test)]
    TERMINAL_SYNC_ABANDONMENTS_V1.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(42));
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn reset_terminal_sync_abandonments_v1() {
    TERMINAL_SYNC_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn terminal_sync_abandonments_v1() -> u64 {
    TERMINAL_SYNC_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

pub(crate) enum BufferedSyncUpdate {
    Buffered {
        buffered_trace: PacketTraceId,
        replaced_trace: Option<PacketTraceId>,
    },
    Keep,
}

#[must_use = "terminal synchronized payload ownership must return to its receive worker"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct TerminalSyncPayloadV1 {
    payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
}

/// One worker-local packet finality context. Callers bind this once from the
/// worker's lexical resource owner; terminal payload APIs never accept a
/// receiver/return pool and statistics authority as independently pairable
/// arguments.
#[must_use = "worker sync-payload finality context must consume one terminal payload"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum WorkerSyncPayloadFinalityV1<'worker> {
    Receiver {
        receiver: &'worker mut PacketReceiver,
        stats: &'worker mut StatsRecorder,
    },
    LocalReturns {
        returns: &'worker mut ReceiveBufferLocalReturnsV1,
        stats: &'worker mut StatsRecorder,
    },
}

impl<'worker> WorkerSyncPayloadFinalityV1<'worker> {
    pub(crate) fn for_receiver(
        receiver: &'worker mut PacketReceiver,
        stats: &'worker mut StatsRecorder,
    ) -> Self {
        Self::Receiver { receiver, stats }
    }

    pub(crate) fn for_local_returns(
        returns: &'worker mut ReceiveBufferLocalReturnsV1,
        stats: &'worker mut StatsRecorder,
    ) -> Self {
        Self::LocalReturns { returns, stats }
    }

    pub(crate) fn bind(
        self,
        payload: TerminalSyncPayloadV1,
    ) -> BoundTerminalSyncPayloadV1<'worker> {
        BoundTerminalSyncPayloadV1 {
            payload,
            finality: self,
        }
    }
}

impl TerminalSyncPayloadV1 {
    pub(crate) fn new(payload: BufferedPayload) -> Self {
        Self {
            payload: std::mem::ManuallyDrop::new(Some(payload)),
        }
    }

    fn into_payload(mut self) -> BufferedPayload {
        self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "terminal sync payload lost physical packet ownership",
            )
        })
    }
}

#[must_use = "bound terminal sync payload must complete its exact worker finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundTerminalSyncPayloadV1<'worker> {
    payload: TerminalSyncPayloadV1,
    finality: WorkerSyncPayloadFinalityV1<'worker>,
}

impl BoundTerminalSyncPayloadV1<'_> {
    pub(crate) fn terminalize(self) -> std::io::Result<()> {
        let Self { payload, finality } = self;
        let payload = payload.into_payload();
        match finality {
            WorkerSyncPayloadFinalityV1::Receiver { receiver, stats } => receiver
                .bind_terminal_payload_v1(payload, stats)
                .terminalize(),
            WorkerSyncPayloadFinalityV1::LocalReturns { returns, stats } => payload
                .bind_return_without_send(stats, returns)
                .terminalize(),
        }
    }
}

impl Drop for TerminalSyncPayloadV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-sync-buffer-terminalsyncpayload-drop|drop"]
    fn drop(&mut self) {
        if self.payload.is_some() {
            record_terminal_sync_abandonment_v1();
        }
    }
}

pub(crate) struct SessionControlReplyContext<'route> {
    pub(crate) route: Option<&'route WorkerSendRouteV1>,
}

#[must_use]
pub(crate) struct SessionControlSendEvidenceV1 {
    disposition: SessionControlSendDispositionV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionControlSendDispositionV1 {
    Submitted,
    NotSubmitted,
}

impl SessionControlSendEvidenceV1 {
    const fn submitted() -> Self {
        Self {
            disposition: SessionControlSendDispositionV1::Submitted,
        }
    }

    const fn not_submitted() -> Self {
        Self {
            disposition: SessionControlSendDispositionV1::NotSubmitted,
        }
    }

    pub(crate) const fn requires_new_candidate_rollback(&self, newly_started: bool) -> bool {
        matches!(
            self.disposition,
            SessionControlSendDispositionV1::NotSubmitted
        ) && newly_started
    }

    pub(crate) const fn was_submitted(&self) -> bool {
        matches!(self.disposition, SessionControlSendDispositionV1::Submitted)
    }

    /// Consumes send evidence when no lifecycle owner awaits this response.
    /// The sealed send operation has already recorded its send disposition.
    pub(crate) const fn complete_untracked_control(self) {}
}

#[cfg(test)]
#[must_use]
pub(crate) struct ScriptedCandidateAckSendHarnessV1 {
    completed: bool,
}

#[cfg(test)]
impl ScriptedCandidateAckSendHarnessV1 {
    pub(crate) const fn pass() -> Self {
        Self { completed: true }
    }

    pub(crate) const fn drop_send() -> Self {
        Self { completed: false }
    }

    pub(crate) const fn execute(self) -> SessionControlSendEvidenceV1 {
        if self.completed {
            SessionControlSendEvidenceV1::submitted()
        } else {
            SessionControlSendEvidenceV1::not_submitted()
        }
    }
}

pub(crate) fn store_owned_sync_payload(
    sync_payload: &mut PendingIcmpDatagramV1,
    payload: BufferedPayload,
    trace: PacketTraceId,
) -> (BufferedSyncUpdate, Option<TerminalSyncPayloadV1>) {
    match sync_payload.admit_or_supersede(payload) {
        Admitted(replaced) => {
            let replaced_trace = replaced.as_ref().and_then(BufferedPayload::trace);
            (
                BufferedSyncUpdate::Buffered {
                    buffered_trace: trace,
                    replaced_trace,
                },
                replaced.map(TerminalSyncPayloadV1::new),
            )
        }
        Rejected(rejected) => (
            BufferedSyncUpdate::Keep,
            Some(TerminalSyncPayloadV1::new(rejected)),
        ),
    }
}

pub(crate) fn store_owned_initial_candidate_payload(
    sync_payload: &mut PendingIcmpDatagramV1,
    payload: BufferedPayload,
    candidate: PendingIcmpClientLock,
    trace: PacketTraceId,
) -> (BufferedSyncUpdate, Option<TerminalSyncPayloadV1>) {
    match sync_payload.admit_initial_candidate(payload, candidate) {
        Admitted(replaced) => {
            let replaced_trace = replaced.as_ref().and_then(BufferedPayload::trace);
            (
                BufferedSyncUpdate::Buffered {
                    buffered_trace: trace,
                    replaced_trace,
                },
                replaced.map(TerminalSyncPayloadV1::new),
            )
        }
        Rejected(rejected) => (
            BufferedSyncUpdate::Keep,
            Some(TerminalSyncPayloadV1::new(rejected)),
        ),
    }
}

#[inline]
pub(in crate::net::packet_transaction) fn empty_icmp_reply_event(
    seq: u16,
    source_id: u16,
    header_id: u16,
    control: IcmpTunnelControl,
) -> PayloadEvent<'static> {
    PayloadEvent::session_control_v3(source_id, header_id, seq, SupportedProtocol::ICMP, control)
}

#[inline]
pub(in crate::net::packet_transaction) fn session_control_reply_for_route(
    event: &PayloadEvent<'_>,
    route: &WorkerSendRouteV1,
) -> Option<IcmpTunnelControl> {
    let icmp = match event {
        PayloadEvent::SessionControl { icmp, .. } => icmp,
        _ => return None,
    };
    let reply_id = route.icmp_advertised_reply_id();
    match icmp.control()? {
        IcmpTunnelControl::Negotiate(negotiation) => {
            ReplyIdNegotiation::acknowledge_key_and_challenge(
                reply_id,
                negotiation.session_key(),
                negotiation.reset_challenge(),
            )
            .map(IcmpTunnelControl::NegotiateAck)
        }
        IcmpTunnelControl::ChallengeNegotiate(challenge) => ChallengeControl::new(
            reply_id,
            challenge.challenge(),
            challenge.receiver_generation(),
            challenge.rejected(),
            challenge.new_session(),
        )
        .map(IcmpTunnelControl::ChallengeAck),
        IcmpTunnelControl::GenerationAdvance(advance) => {
            Some(IcmpTunnelControl::GenerationAdvanceAck(advance))
        }
        IcmpTunnelControl::NegotiateAck(_)
        | IcmpTunnelControl::ResetRequired(_)
        | IcmpTunnelControl::ChallengeAck(_)
        | IcmpTunnelControl::GenerationAdvanceAck(_)
        | IcmpTunnelControl::SessionActivated(_) => None,
    }
}

#[inline]
pub(crate) fn handle_c2u_session_control(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    default_reply_route: Option<&WorkerSendRouteV1>,
    event: &PayloadEvent<'_>,
    trace: Option<PacketTraceId>,
) {
    let PacketContext { cfg, .. } = context;
    match classify_c2u_session_control_event(cfg, event) {
        Ok(C2uSessionControlDecision::Forward) | Ok(C2uSessionControlDecision::Consume) => {
            if let Some(trace) = trace {
                log_packet_disposition(cfg, trace, PacketDisposition::ConsumeSessionControl);
            }
        }
        Ok(C2uSessionControlDecision::ReplyLocally) => {
            let reply_route = default_reply_route.cloned().or_else(|| {
                let dest = handles
                    .route
                    .listener
                    .listener_flow
                    .outbound_destination()?;
                Some(WorkerSendCapabilityV1::build_local_session_control_reply_route(handles, dest))
            });
            if let Some(reply_route) = reply_route.as_ref() {
                emit_local_session_control_reply(context, handles, reply_route, event, trace)
                    .complete_untracked_control();
            } else {
                publish_worker_reason_if(cfg.debug_logs.drops, Debug, Control, [0, 0, 0, 0])
                    .discard_observational();
                if let Some(trace) = trace {
                    log_packet_disposition(cfg, trace, PacketDisposition::ReplyFailed);
                }
            }
        }
        Err(_) => {
            publish_worker_reason_if(cfg.debug_logs.drops, Debug, Control, [1, 0, 0, 0])
                .discard_observational();
            if let Some(trace) = trace {
                log_packet_disposition(cfg, trace, PacketDisposition::DropDuplicate);
            }
        }
    }
}

pub(crate) fn execute_rx_control_reply_v1(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    task: RxControlReplyTaskV1,
) -> SessionControlSendEvidenceV1 {
    let (route, icmp, trace) = task.into_parts();
    let Some(control) = icmp.control() else {
        return SessionControlSendEvidenceV1::not_submitted();
    };
    let event = PayloadEvent::session_control_v3(
        icmp.flow_identity().remote_source_id(),
        icmp.inbound_header_ident(),
        icmp.seq(),
        SupportedProtocol::ICMP,
        control,
    );
    emit_local_session_control_reply(context, handles, &route, &event, Some(trace))
}

#[inline]
fn emit_local_session_control_reply(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    route: &WorkerSendRouteV1,
    event: &PayloadEvent<'_>,
    trace: Option<PacketTraceId>,
) -> SessionControlSendEvidenceV1 {
    let seq = match event {
        PayloadEvent::SessionControl { icmp, .. } => icmp.seq(),
        _ => return SessionControlSendEvidenceV1::not_submitted(),
    };
    let source_id = route.icmp_source_id();
    let Some(control) = session_control_reply_for_route(event, route) else {
        return SessionControlSendEvidenceV1::not_submitted();
    };
    let reply_event = empty_icmp_reply_event(seq, source_id, route.icmp_header_id, control);
    emit_local_control_event(context, handles, route, &reply_event, None, trace)
}

pub(crate) fn emit_local_reset_required(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    route: &WorkerSendRouteV1,
    reset: ResetRequired,
    sequence: u16,
    trace: Option<PacketTraceId>,
) -> SessionControlSendEvidenceV1 {
    let event = PayloadEvent::session_reset_required(
        route.icmp_source_id(),
        route.icmp_header_id,
        sequence,
        SupportedProtocol::ICMP,
        reset,
    );
    emit_local_control_event(context, handles, route, &event, None, trace)
}

pub(crate) fn emit_local_session_activated(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    route: &WorkerSendRouteV1,
    activated: SessionActivated,
    trace: Option<PacketTraceId>,
) -> SessionControlSendEvidenceV1 {
    let sequence = activated.accepted_sequence();
    let event = PayloadEvent::session_control_v3(
        route.icmp_source_id(),
        route.icmp_header_id,
        sequence,
        SupportedProtocol::ICMP,
        IcmpTunnelControl::SessionActivated(activated),
    );
    emit_local_control_event(context, handles, route, &event, None, trace)
}

fn emit_local_control_event(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    route: &WorkerSendRouteV1,
    reply_event: &PayloadEvent<'_>,
    negotiation: Option<ReplyIdNegotiation>,
    trace: Option<PacketTraceId>,
) -> SessionControlSendEvidenceV1 {
    let PacketContext { cfg, .. } = context;
    let Some(meta) = reply_event.icmp_meta() else {
        publish_worker_reason_if(cfg.debug_logs.drops, Debug, Control, [2, 0, 0, 0])
            .discard_observational();
        return SessionControlSendEvidenceV1::not_submitted();
    };
    let source_id = route.icmp_source_id();
    let outbound = match prepare_outbound_payload_event(
        reply_event,
        route.icmp_header_id,
        false,
        source_id,
        Some(meta.session_id()),
        negotiation,
    )
    .and_then(|prepared| {
        prepared
            .finish_control_reply()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
    }) {
        Ok(outbound) => outbound,
        Err(..) => {
            publish_worker_reason_if(cfg.debug_logs.drops, Debug, Control, [3, 0, 0, 0])
                .discard_observational();
            if let Some(trace) = trace {
                log_packet_disposition(cfg, trace, PacketDisposition::ReplyFailed);
            }
            return SessionControlSendEvidenceV1::not_submitted();
        }
    };
    let backend = PreparedControlPayloadBackendV1::bind(
        &handles.io.client_sock,
        &route.dest_sa,
        handles.route.listener.policy.send_policy,
        route.source_ip,
        &outbound,
    )
    .execute();
    let handled = PacketSendAccountingPermitV1::reply_to_client(reply_event, &route.dest_sa, trace)
        .complete_backend(backend)
        .bind_context(context)
        .terminalize();
    let (outcome, finality) = handled.into_parts();
    let _non_forwarded = finality.into_stats_evidence();
    match outcome {
        Sent { .. } => SessionControlSendEvidenceV1::submitted(),
        Deferred | Failed => SessionControlSendEvidenceV1::not_submitted(),
    }
}

#[inline]
pub(crate) fn buffer_sync_event(
    context: &mut PacketContext<'_, '_>,
    handles: &mut WorkerSocketBundleV1,
    client_sequence_capability: &mut WorkerIcmpSequenceCapabilityV1,
    reply_context: SessionControlReplyContext<'_>,
    event: PayloadEvent<'_>,
    trace: PacketTraceId,
) -> BufferedSyncUpdate {
    match event {
        PayloadEvent::UserPayload { .. } => {
            publish_process_fatal_static(
                "borrowed user payload bypassed owned sync-buffer transaction",
            );
            context.stats.invariant_failure(true);
            BufferedSyncUpdate::Keep
        }
        PayloadEvent::SessionControl { .. } => {
            handle_c2u_session_control(context, handles, reply_context.route, &event, Some(trace));
            BufferedSyncUpdate::Keep
        }
        PayloadEvent::CadencePacket { .. } => {
            if let Err(error) =
                classify_c2u_data_or_cadence_event(&event, client_sequence_capability)
            {
                log_packet_disposition(
                    context.cfg,
                    trace,
                    super::record_sequence_rejection(context.stats, true, error),
                );
                return BufferedSyncUpdate::Keep;
            }
            log_packet_disposition(context.cfg, trace, PacketDisposition::ConsumeCadence);
            BufferedSyncUpdate::Keep
        }
    }
}
