use super::{
    CLIENT_TO_UPSTREAM, ClientFlowAdmissionPermitV1, ClientLoopState, ClientPacketTransitionRefsV1,
    ClientWorkerContext, LoopAction, ReceivePacketContext, SocketLeg, WorkerSendServingPermitV1,
    handle_receive_error, handle_worker_wake_error, packet_stage_fits_before_slot,
    process_regular_received_packet,
};
use crate::atomic_core::{MonotonicClockV1, SystemMonotonicClockV1};
use crate::cli::RuntimeConfig;
use crate::diagnostics::PacketTraceId;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::packet_transaction::IcmpPacketStageV1::Parse;
use crate::net::packet_transaction::IcmpPacketStageV1::Receive;
use crate::net::packet_transaction::IcmpPacketStageV1::ReceiverPreparation;
use crate::net::packet_transaction::PacketDisposition::DropShutdown;
use crate::net::packet_transaction::PacketDisposition::DropSyncReplaced;
use crate::net::packet_transaction::PacketDisposition::HandshakeTimeoutDrop;
use crate::net::packet_transaction::PacketReceiver;
use crate::net::packet_transaction::client_loop::transitions::send_activated_client_flow_payload;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Authorized;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Rejected;
use crate::net::packet_transaction::receive::PollReceiveOutcome;
use crate::net::packet_transaction::receive::PollReceiveStatus::Received;
use crate::net::packet_transaction::receive::PollReceiveStatus::Timeout;
use crate::net::packet_transaction::receive::PollReceiveStatus::Wake;
use crate::net::packet_transaction::receive::ReceivedWirePacket;
use crate::net::packet_transaction::receive::poll_receive_with_checkpoint;
use crate::net::payload::{BoundBufferedPayloadReclaimV1, BufferedPayload};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;
use std::time::Duration;

#[must_use]
pub(super) enum ActivatedPayloadFreshnessV1<'worker> {
    Fresh(BufferedPayload),
    Expired(BoundExpiredActivatedPayloadV1<'worker>),
}

/// The original receive clock and actual freshness check alone mint this
/// terminal. Its existing bound reclaim owns packet, buffer and stats together;
/// abandoning it retains that owner and publishes only fixed failure evidence.
#[must_use]
pub(super) struct BoundExpiredActivatedPayloadV1<'worker> {
    finality: BoundBufferedPayloadReclaimV1<'worker>,
    trace: Option<PacketTraceId>,
    cfg: &'worker RuntimeConfig,
}

pub(super) fn inspect_retained_freshness<'worker>(
    payload: BufferedPayload,
    receiver: &'worker mut PacketReceiver,
    stats: &'worker mut StatsRecorder,
    cfg: &'worker RuntimeConfig,
) -> ActivatedPayloadFreshnessV1<'worker> {
    if super::transitions::retained_payload_is_fresh(
        payload.received_at(),
        SystemMonotonicClockV1.sample(),
        Duration::from_millis(cfg.buffered_datagram_freshness_ms),
    ) {
        return ActivatedPayloadFreshnessV1::Fresh(payload);
    }
    let trace = payload.trace();
    ActivatedPayloadFreshnessV1::Expired(BoundExpiredActivatedPayloadV1 {
        finality: receiver.bind_terminal_payload_v1(payload, stats),
        trace,
        cfg,
    })
}

impl BoundExpiredActivatedPayloadV1<'_> {
    pub(super) fn terminalize(self) -> Result<(), RuntimeFailure> {
        self.finality.terminalize().map_err(|_| {
            RuntimeFailure::fatal_static(
                "expired transition payload duplicated receive-buffer ownership",
            )
        })?;
        let trace = self.trace.ok_or_else(|| {
            RuntimeFailure::fatal_static("expired transition payload lost trace identity")
        })?;
        log_packet_disposition(self.cfg, trace, HandshakeTimeoutDrop);
        Ok(())
    }
}

/// Resolves the exact receive queue before releasing an activation packet.
/// Readability is never freshness evidence: a packet must pass the ordinary
/// IP, endpoint, ICMP shim, session, and flow admission path first.
#[must_use]
pub(super) enum ActivatedFreshnessProgressV1 {
    Iteration(LoopAction),
    QueueDrained,
}

#[must_use = "a supersession decision must return or terminalize the candidate packet"]
enum PacketSupersessionStartV1<'retained, 'state, 'pool> {
    Unmatched(ReceivedWirePacket<'state, 'pool>),
    Claimed(PacketSupersessionTransactionV1<'retained, 'state, 'pool>),
}

#[must_use = "a claimed packet supersession must commit or return its candidate packet"]
struct PacketSupersessionTransactionV1<'retained, 'state, 'pool> {
    packet: ReceivedWirePacket<'state, 'pool>,
    retained: &'retained mut Option<super::ActivatedClientFlowPacketV1>,
}

#[must_use = "validated packet supersession must atomically replace and retire the old packet"]
struct PacketSupersessionCommitV1 {
    retained: super::ActivatedClientFlowPacketV1,
    replacement: BufferedPayload,
}

impl<'retained, 'state, 'pool> PacketSupersessionTransactionV1<'retained, 'state, 'pool> {
    fn begin(
        retained: &'retained mut Option<super::ActivatedClientFlowPacketV1>,
        packet: ReceivedWirePacket<'state, 'pool>,
    ) -> PacketSupersessionStartV1<'retained, 'state, 'pool> {
        let compatible = retained.as_ref().is_some_and(|retained| {
            packet.received_at > retained.payload.received_at()
                && packet.admitted_identity().can_supersede(retained.identity)
        });
        if compatible {
            PacketSupersessionStartV1::Claimed(Self { packet, retained })
        } else {
            PacketSupersessionStartV1::Unmatched(packet)
        }
    }

    fn execute(
        mut self,
        context: &mut ClientWorkerContext<'state>,
        bundle: &WorkerSocketBundleV1,
    ) -> Result<Option<PacketSupersessionCommitV1>, RuntimeFailure> {
        let authorized = match self.packet.into_client_authorized(context, bundle) {
            Authorized(authorized) => authorized,
            Rejected(packet) => {
                packet.bind_no_send(context.stats).terminalize();
                return Ok(None);
            }
        };
        let (packet, authority) = authorized.into_parts();
        self.packet = packet;
        authority.into_flow().release();
        let replacement = self
            .packet
            .into_admitted()
            .into_buffered_payload(context.stats)
            .map_err(|_| {
                RuntimeFailure::fatal_static("admitted freshness replacement lost receive storage")
            })?;
        let retained = self.retained.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "packet supersession commit lost its exclusively borrowed retained owner",
            )
        });
        Ok(Some(PacketSupersessionCommitV1 {
            retained,
            replacement,
        }))
    }
}

impl PacketSupersessionCommitV1 {
    fn commit(
        self,
        receiver: &mut PacketReceiver,
        retained_slot: &mut Option<super::ActivatedClientFlowPacketV1>,
        cfg: &RuntimeConfig,
        stats: &mut StatsRecorder,
    ) -> Result<(), RuntimeFailure> {
        let mut retained = self.retained;
        let old = std::mem::replace(&mut retained.payload, self.replacement);
        if let Some(trace) = old.trace() {
            log_packet_disposition(cfg, trace, DropSyncReplaced);
        }
        let reclaim_failed = receiver
            .bind_terminal_payload_v1(old, stats)
            .terminalize()
            .is_err();
        if retained_slot.replace(retained).is_some() {
            return Err(RuntimeFailure::fatal_static(
                "packet supersession committed into an occupied retained slot",
            ));
        }
        if reclaim_failed {
            return Err(RuntimeFailure::fatal_static(
                "freshness replacement duplicated worker receive-buffer ownership",
            ));
        }
        Ok(())
    }
}

pub(super) fn service<'context>(
    context: &mut ClientWorkerContext<'context>,
    state: &mut ClientLoopState<'context>,
    send_permit: &mut WorkerSendServingPermitV1,
    admission: &ClientFlowAdmissionPermitV1,
) -> ActivatedFreshnessProgressV1 {
    match packet_stage_fits_before_slot(state, ReceiverPreparation) {
        Ok(true) => {}
        Ok(false) => return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue),
        Err(error) => {
            publish_process_fatal_static("activated-packet receiver stage poll failed");
            state.retain_iteration_failure(error);
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
        }
    }
    let prepared = match send_permit
        .installed()
        .receiver
        .prepare_for_client_flow_admission(admission)
    {
        Ok(prepared) => prepared,
        Err(error) if descriptor_publication_is_transitioning(&error) => {
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
        Err(_) => {
            publish_process_fatal_static("activated-packet receiver preparation failed");
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "activated-packet receiver preparation failed",
            ));
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
        }
    };
    match packet_stage_fits_before_slot(state, Receive) {
        Ok(true) => {}
        Ok(false) => {
            drop(prepared);
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
        Err(error) => {
            drop(prepared);
            publish_process_fatal_static("activated-packet receive stage poll failed");
            state.retain_iteration_failure(error);
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
        }
    }
    let send = send_permit.installed();
    let outcome = match poll_receive_with_checkpoint(
        ReceivePacketContext {
            cfg: context.cfg,
            worker_id: context.worker_id,
            flow_lane: context.flow_lane,
            c2u: CLIENT_TO_UPSTREAM,
            socket_leg: SocketLeg::ClientFacing,
            proto: send.bundle.route.listener.parser.protocol(),
            receive_policy: send.bundle.route.listener.policy,
            stats: context.stats,
            flow_state: context.flow_state,
            wake: state.worker_command_wake.receiver(),
            wait: std::time::Duration::ZERO,
            timing_wait: None,
            receive_start_gate: None,
        },
        &mut send.receiver,
        prepared,
        &send.bundle,
    ) {
        Ok(PollReceiveOutcome {
            status: Received,
            outcome,
        }) => outcome,
        Ok(PollReceiveOutcome { status: Wake, .. }) => {
            if let Err(error) = state.worker_command_wake.drain() {
                state.retain_iteration_failure(handle_worker_wake_error(context, error));
                return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
            }
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
        Ok(PollReceiveOutcome {
            status: Timeout, ..
        }) => {
            return ActivatedFreshnessProgressV1::QueueDrained;
        }
        Err(error) => {
            return match handle_receive_error(context, error) {
                Ok(()) => ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue),
                Err(error) => {
                    state.retain_iteration_failure(error);
                    ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit)
                }
            };
        }
    };
    let packet = match outcome.into_packet_or_diagnostic() {
        Ok(packet) => packet,
        Err(diagnostic) => {
            if let Some(diagnostic) = diagnostic {
                diagnostic.emit(context.cfg, context.stats);
            }
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
    };
    if let Some(observed_stop) = context.exit_code_set.observe_requested() {
        if let Some(trace) = packet.trace() {
            log_packet_disposition(context.cfg, trace, DropShutdown);
        } else {
            context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        }
        packet.bind_no_send(context.stats).terminalize();
        return ActivatedFreshnessProgressV1::Iteration(LoopAction::Stop(observed_stop));
    }
    match packet_stage_fits_before_slot(state, Parse) {
        Ok(true) => {}
        Ok(false) => {
            packet.bind_no_send(context.stats).terminalize();
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
        Err(error) => {
            packet.bind_no_send(context.stats).terminalize();
            publish_process_fatal_static("activated-packet parse stage poll failed");
            state.retain_iteration_failure(error);
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
        }
    }
    let result =
        match PacketSupersessionTransactionV1::begin(&mut state.activated_client_packet, packet) {
            PacketSupersessionStartV1::Claimed(supersession) => {
                supersession.execute(context, &send.bundle)
            }
            PacketSupersessionStartV1::Unmatched(packet) => {
                let transitions = ClientPacketTransitionRefsV1 {
                    client_flow_transitions: &mut state.client_flow_transitions,
                    stale_association_transitions: &mut state.stale_association_transitions,
                    deferred_upstream_control: &mut state.deferred_upstream_control,
                    tx_rollover: &mut state.tx_rollover,
                    rx_control: &mut state.rx_control,
                    sync_payload: &mut state.sync_payload,
                    receive_returns: &mut state.receive_returns,
                };
                if let Err(error) = process_regular_received_packet(
                    context,
                    &mut send.bundle,
                    &mut send.primary,
                    &mut send.client_sequence,
                    &mut send.upstream_sequence,
                    transitions,
                    packet,
                ) {
                    state.retain_iteration_failure(error);
                    return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
                }
                return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
            }
        };
    let commit = match result {
        Ok(Some(commit)) => commit,
        Ok(None) => {
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue);
        }
        Err(error) => {
            publish_process_fatal_static("packet supersession transaction failed");
            state.retain_iteration_failure(error);
            return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
        }
    };
    if let Err(error) = commit.commit(
        &mut send.receiver,
        &mut state.activated_client_packet,
        context.cfg,
        context.stats,
    ) {
        publish_process_fatal_static("packet supersession transaction failed");
        state.retain_iteration_failure(error);
        return ActivatedFreshnessProgressV1::Iteration(LoopAction::Exit);
    }
    ActivatedFreshnessProgressV1::Iteration(LoopAction::Continue)
}

pub(super) fn send_retained(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> LoopAction {
    let payload = state
        .activated_client_packet
        .take()
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "activated packet freshness owner disappeared after queue drain",
            )
        })
        .into_payload();
    match send_activated_client_flow_payload(context, state, send_permit, payload) {
        Ok(()) => LoopAction::Continue,
        Err(error) => {
            publish_process_fatal_static("activated client payload send failed");
            state.retain_iteration_failure(error);
            LoopAction::Exit
        }
    }
}
