//! Bootstrap control is independent of synchronized user-service slots.
use super::{ClientLoopState, sync_payload_mut, sync_payload_ref};
use crate::cli::RuntimeConfig;
use crate::net::icmp_sequence::outbound_request_session_is_prepared;
use crate::net::packet_transaction::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::dispatch::PreparedNegotiationSendOutcomeV1;
use crate::net::packet_transaction::dispatch::bind_upstream_negotiation_task;
use crate::net::packet_transaction::pacing::IcmpRealtimeScheduleErrorV1::{
    CalibrationNoTimedProbe, CalibrationProbeState, CalibrationUnrepresentable, ClockBeforeEpoch,
    ClockRangeExhausted, DeadlineExhausted, InsufficientRuntimeParallelism, InvalidWorker,
    RateConfigurationImpossible, SlotAlreadyClaimed, SlotIdentityMismatch, StalePhaseGeneration,
    SubmissionBeforeDeadline,
};
use crate::net::packet_transaction::pacing::{
    IcmpCalibrationPollV1, IcmpCalibrationV1, IcmpRealtimeScheduleErrorV1,
};
use crate::net::packet_transaction::{
    IcmpUnstartedScheduleV1, PacketContext, WorkerSendServingPermitV1,
};
use crate::net::payload::reply_id_negotiation_for_c2u;
use crate::net::payload::{ControlPacketProxyV1, PayloadEvent, prepare_outbound_payload_event};
use crate::runtime_support::publish_process_fatal_static;
use pkthere_runtime_profile::IcmpReadyPublicationProtocolV1;
use std::io;
use std::time::{Duration, Instant};

/// Neither field exposes a serving schedule to the loop. Only completion of
/// the fixed calibration transaction installs that authority.
#[must_use]
struct StartupDeadlineV1(Instant);

#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(in crate::net::packet_transaction) struct ClientSyncStartupV1 {
    unstarted: Option<IcmpUnstartedScheduleV1>,
    calibration: Option<IcmpCalibrationV1>,
    deadline: Option<StartupDeadlineV1>,
    handshake_requested: bool,
}

impl ClientSyncStartupV1 {
    pub(super) const fn new(schedule: IcmpUnstartedScheduleV1) -> Self {
        Self {
            unstarted: Some(schedule),
            calibration: None,
            deadline: None,
            handshake_requested: false,
        }
    }

    fn arm_deadline(&mut self, cfg: &RuntimeConfig, now: Instant) -> io::Result<()> {
        if self.deadline.is_some() {
            return Ok(());
        }
        // One full failed candidate plus bounded successful publications to
        // fill this owner, then one calibration. Contention/retries cannot
        // restart or extend the absolute bound.
        let target = u32::try_from(cfg.icmp_ready_session_target)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let timeout = Duration::from_secs(cfg.icmp_handshake_timeout_secs)
            .checked_add(
                IcmpReadyPublicationProtocolV1::SUCCESSFUL_REPLACEMENT_MAX
                    .checked_mul(target)
                    .ok_or(io::ErrorKind::InvalidInput)?,
            )
            .and_then(|timeout| timeout.checked_add(IcmpCalibrationV1::DURATION))
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.deadline = Some(StartupDeadlineV1(
            now.checked_add(timeout)
                .ok_or(io::ErrorKind::InvalidInput)?,
        ));
        Ok(())
    }
}

pub(super) fn service(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> io::Result<()> {
    let Some(mut startup) = state.sync_startup.take() else {
        return Ok(());
    };
    let result = advance(context, state, send_permit, &mut startup);
    // On failure the outer worker path still owns all packet/control finality.
    // Keeping startup attached also prevents a failed calibration from looking
    // like an activated schedule during shutdown observations.
    if super::sync_schedule_mut(&mut state.sync_payload).is_none() {
        state.sync_startup = Some(startup);
    }
    result
}

fn advance(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
    startup: &mut ClientSyncStartupV1,
) -> io::Result<()> {
    let now = Instant::now();
    if sync_payload_ref(&state.sync_payload).has_pending_payload()
        || super::sync_custody_mut(&mut state.sync_payload)
            .control()
            .has_pending_control_send()
    {
        startup.arm_deadline(context.cfg, now)?;
    }
    check_deadline(startup, now)?;
    let read = match context.flow_state.try_topology_read(context.flow_lane) {
        Ok(read) => read,
        Err(error) if !error.class().is_fatal() => return check_deadline(startup, now),
        Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
    };
    let snapshot = context.flow_state.admission_snapshot_with_read(&read);
    let (ready, reply_acked, probe_session) = match snapshot {
        Ok(snapshot) => {
            let packet = snapshot.for_packet(None);
            (
                snapshot
                    .session_pool
                    .pool
                    .synchronized_transmit_runway_ready()
                    && packet.upstream_transmit_session_id.is_some_and(|session| {
                        outbound_request_session_is_prepared(
                            &send_permit.installed().upstream_sequence,
                            session,
                        )
                    }),
                packet.upstream_reply_id_acked,
                packet.upstream_transmit_session_id,
            )
        }
        Err(error) => {
            read.release();
            return if error.class().is_fatal() {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                check_deadline(startup, now)
            };
        }
    };
    read.release();
    if ready {
        startup.arm_deadline(context.cfg, now)?;
    }
    check_deadline(startup, now)?;
    if !ready {
        if startup.calibration.is_some() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if !reply_acked && !startup.handshake_requested {
            request_initial_handshake(context, state, send_permit, startup)?;
        }
    } else if let Some(schedule) = startup.unstarted.take() {
        startup.calibration = Some(schedule.begin_calibration().map_err(calibration_failure)?);
    }

    // Only a negotiated control task has access to this transport operation;
    // no payload/recovery/reply task or cadence can use the bootstrap path.
    if super::sync_custody_mut(&mut state.sync_payload)
        .control()
        .has_pending_control_send()
    {
        let send = send_permit.installed();
        let mut packet_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            now,
            context.cfg,
            context.stats,
            context.flow_state,
        );
        match bind_upstream_negotiation_task(
            &mut packet_context,
            &send.bundle,
            &mut send.primary,
            super::sync_custody_mut(&mut state.sync_payload).control(),
        )
        .execute()
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
        {
            PreparedNegotiationSendOutcomeV1::Completed { .. }
            | PreparedNegotiationSendOutcomeV1::Deferred => {}
        }
    }
    if let Some(calibration) = startup.calibration.take() {
        let send = send_permit.installed();
        let session = probe_session.ok_or(io::ErrorKind::NotConnected)?;
        let destination_id = send
            .bundle
            .route
            .listener
            .listener_flow
            .outbound_destination()
            .ok_or(io::ErrorKind::NotConnected)?
            .id();
        let lease = send.primary.acquire_prepared_send()?;
        let destination = lease.destination.clone();
        let source_ip = lease.source_ip;
        let header_id = lease.icmp_header_id;
        let source_id = lease.icmp_source_id;
        lease.socket.release();
        let event = PayloadEvent::cadence_packet(destination_id, 0, session);
        let prepared = prepare_outbound_payload_event(
            &event,
            header_id,
            true,
            source_id,
            Some(session),
            None,
        )?;
        match calibration
            .prepare_probe(
                context
                    .flow_state
                    .icmp_timing_publication()
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
                prepared,
                &destination,
                send.bundle.route.upstream.policy.send_policy,
                source_ip,
            )
            .map_err(calibration_failure)?
        {
            IcmpCalibrationPollV1::Waiting(calibration) => startup.calibration = Some(calibration),
            IcmpCalibrationPollV1::Activated(schedule) => {
                check_deadline(startup, Instant::now())?;
                *super::sync_schedule_mut(&mut state.sync_payload) = Some(schedule)
            }
        }
    }
    Ok(())
}

/// Preparation ran under the exact publication; its timed probe does not.
/// Activation remains in `advance`, after the next fresh readiness admission.
pub(super) fn finish_calibration_wait(state: &mut ClientLoopState<'_>) -> io::Result<bool> {
    let pending = state
        .sync_startup
        .as_ref()
        .and_then(|startup| startup.calibration.as_ref())
        .is_some_and(IcmpCalibrationV1::probe_pending);
    if !pending {
        return Ok(false);
    }
    if state.active_serving.is_some() || state.sync_terminal.is_some() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Replace only an advisory wait, never a packet or publication obligation.
    // The next iteration freshly admits and zero-polls receive after this wait.
    state.pending_wait.take();
    state.receive_readiness_observed = true;
    state.worker_command_wake.drain()?;
    let startup = state
        .sync_startup
        .as_mut()
        .ok_or(io::ErrorKind::InvalidData)?;
    check_deadline(startup, Instant::now())?;
    let calibration = startup
        .calibration
        .as_mut()
        .ok_or(io::ErrorKind::InvalidData)?;
    if calibration
        .finish_probe(state.worker_command_wake.receiver())
        .map_err(calibration_failure)?
    {
        state.worker_command_wake.drain()?;
    }
    check_deadline(startup, Instant::now())?;
    Ok(true)
}

/// Preserve the actual operation's closed error identity before the outer
/// startup boundary publishes its generic fatal context. No counters are used
/// to reconstruct a cause, and no formatting occurs on the worker.
fn calibration_failure(error: IcmpRealtimeScheduleErrorV1) -> io::Error {
    let message = match error {
        CalibrationNoTimedProbe => "ICMP startup calibration failed: no valid timed probe",
        CalibrationUnrepresentable => {
            "ICMP startup calibration failed: measured leads unrepresentable"
        }
        CalibrationProbeState => "ICMP startup calibration failed: probe phase invalid",
        ClockBeforeEpoch => "ICMP startup calibration failed: clock before epoch",
        ClockRangeExhausted => "ICMP startup calibration failed: clock range exhausted",
        DeadlineExhausted => "ICMP startup calibration failed: deadline exhausted",
        InvalidWorker => "ICMP startup calibration failed: invalid worker",
        InsufficientRuntimeParallelism => {
            "ICMP startup calibration failed: insufficient parallelism"
        }
        RateConfigurationImpossible => {
            "ICMP startup calibration failed: probe backend or rate invalid"
        }
        SlotAlreadyClaimed => "ICMP startup calibration failed: slot already claimed",
        SlotIdentityMismatch => "ICMP startup calibration failed: slot identity mismatch",
        StalePhaseGeneration => "ICMP startup calibration failed: stale phase generation",
        SubmissionBeforeDeadline => "ICMP startup calibration failed: submission before deadline",
    };
    publish_process_fatal_static(message);
    io::ErrorKind::InvalidData.into()
}

fn check_deadline(startup: &ClientSyncStartupV1, now: Instant) -> io::Result<()> {
    if startup
        .deadline
        .as_ref()
        .is_some_and(|deadline| now >= deadline.0)
    {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}

fn request_initial_handshake(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
    startup: &mut ClientSyncStartupV1,
) -> io::Result<()> {
    if !sync_payload_ref(&state.sync_payload).has_pending_payload() {
        return Ok(());
    }
    let task = sync_payload_mut(&mut state.sync_payload)
        .bind_due_attempt()
        .finalize_before_prepare(
            WorkerSyncPayloadFinalityV1::for_receiver(
                &mut send_permit.installed().receiver,
                context.stats,
            ),
            context.cfg,
        )
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
    let negotiation = task
        .payload()
        .map(|payload| {
            reply_id_negotiation_for_c2u(
                &payload.as_event(),
                false,
                send_permit
                    .installed()
                    .bundle
                    .route
                    .upstream
                    .upstream_local_filter
                    .id(),
            )
        })
        .transpose();
    let proxy = task.payload().map(|payload| {
        ControlPacketProxyV1::from_received_packet(payload.trace(), payload.received_at())
    });
    // Inspect metadata, then restore the *same* complete packet and freshness
    // owner before publishing control. Bootstrap never transfers packet bytes.
    sync_payload_mut(&mut state.sync_payload)
        .complete(task)
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
    if let (Some(Some(negotiation)), Some(proxy)) = (negotiation?, proxy) {
        let receipt = super::sync_custody_mut(&mut state.sync_payload)
            .control()
            .publish_handshake_start(proxy, negotiation);
        if let Some(rejected) = receipt.into_rejected() {
            rejected.finish();
        } else {
            startup.handshake_requested = true;
        }
    }
    Ok(())
}
