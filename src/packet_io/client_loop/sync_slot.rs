use super::scheduling_clock::ClientReadinessDeadlineV1;
use super::{ClientLoopState, LoopAction, SyncWorkerCustodyV1, sync_custody_mut, sync_payload_ref};
use crate::atomic_core::MonotonicClockV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::control_plane::WorkerSyncSendTaskV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::SyncBuffer;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::net::icmp_sequence::outbound_request_session_is_prepared;
use crate::net::packet_transaction::IcmpPacketStageV1;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::WorkerPublishedSendStateV1;
use crate::net::packet_transaction::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::dispatch::SyncSessionControlAuthoritiesV1;
use crate::net::packet_transaction::dispatch::SyncSessionPreparationV1;
use crate::net::packet_transaction::dispatch::SyncSessionProbeOutcomeV1;
use crate::net::packet_transaction::dispatch::SyncSessionProbeOutcomeV1::{
    Failed, PendingTask, TransitionRequired,
};
use crate::net::packet_transaction::dispatch::SyncSessionRuntimeAuthoritiesV1;
use crate::net::packet_transaction::dispatch::SyncSessionTransitionExecutionV1;
use crate::net::packet_transaction::dispatch::SyncSessionTransitionOutcomeV1::ControlRequested;
use crate::net::packet_transaction::dispatch::SyncSessionTransitionOutcomeV1::Retry;
use crate::net::packet_transaction::dispatch::is_retryable_outbound_session_race;
use crate::net::packet_transaction::dispatch::{
    PayloadSendFailureV1, PersistentControlSendV1, PersistentPreparationResourcesV1,
    PersistentSyncSendV1, PersistentSyncTerminalV1,
};
use crate::net::packet_transaction::{
    CLIENT_TO_UPSTREAM, IcmpSlotPollV1, PacketContext, WorkerSendServingPermitV1,
};
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::time::Instant;

pub(super) fn worker_ingress_wait(
    state: &mut ClientLoopState<'_>,
) -> Result<ClientReadinessDeadlineV1, RuntimeFailure> {
    let now = state.clock.sample();
    let wait = sync_payload_ref(&state.sync_payload)
        .wait_until_stale(now)?
        .map_or(super::REGISTERED_INGRESS_WAIT_MAX, |wait| {
            wait.min(super::REGISTERED_INGRESS_WAIT_MAX)
        });
    let slot_wait = match sync_custody_mut(&mut state.sync_payload) {
        SyncWorkerCustodyV1::Data(prepared) => Some(prepared.wait_before_guard(now)),
        SyncWorkerCustodyV1::Control(prepared) => Some(prepared.wait_before_guard(now)),
        SyncWorkerCustodyV1::Idle(idle) => idle
            .schedule_slot()
            .as_mut()
            .map(|schedule| schedule.wait_before_guard(now)),
    };
    let wait = slot_wait.map_or(Ok(wait), |slot_wait| {
        slot_wait
            .map(|slot_wait| wait.min(slot_wait))
            .map_err(|_| RuntimeFailure::fatal_static("worker ingress wait lost absolute slot"))
    })?;
    Ok(ClientReadinessDeadlineV1::after_sample(now, wait))
}

#[must_use = "bound synchronized send must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundDueSyncSendV1<'borrow, 'runtime, 'manager> {
    context: Option<&'borrow mut ClientWorkerContext<'runtime>>,
    state: Option<&'borrow mut ClientLoopState<'manager>>,
    send_permit: Option<&'borrow mut WorkerSendServingPermitV1>,
    task: std::mem::ManuallyDrop<Option<WorkerSyncSendTaskV1>>,
}

#[cfg(all(test, not(loom), not(miri)))]
pub(super) fn bind_due_sync_send_for_allocation_test(
    task: WorkerSyncSendTaskV1,
) -> BoundDueSyncSendV1<'static, 'static, 'static> {
    BoundDueSyncSendV1 {
        context: None,
        state: None,
        send_permit: None,
        task: std::mem::ManuallyDrop::new(Some(task)),
    }
}

impl Drop for BoundDueSyncSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-sync-slot-boundduesyncsend-drop|drop"]
    fn drop(&mut self) {
        if self.task.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

impl<'runtime: 'manager, 'manager> BoundDueSyncSendV1<'_, 'runtime, 'manager> {
    fn execute(mut self) -> LoopAction {
        let context = &mut **self.context.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound synchronized send lost worker context")
        });
        let state = &mut **self.state.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound synchronized send lost loop state")
        });
        let send_permit = &mut **self.send_permit.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound synchronized send lost serving permit")
        });
        let sync_task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound synchronized send lost its exact task owner")
        });
        let now = state.clock.sample();
        let flow_read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(error) if !error.class().is_fatal() => {
                let cleanup = super::sync_payload_mut(&mut state.sync_payload)
                    .complete(sync_task)
                    .map_err(|_| ());
                if cleanup.is_err() {
                    return fatal_sync(context, state, SyncFatalStageV1::SlotCompletion);
                }
                return LoopAction::Continue;
            }
            Err(_) => {
                let cleanup = super::sync_payload_mut(&mut state.sync_payload)
                    .complete(sync_task)
                    .map_err(|_| ());
                return fatal_after_cleanup(
                    context,
                    state,
                    cleanup,
                    SyncFatalStageV1::SlotCompletion,
                    SyncFatalStageV1::FlowReacquisition,
                );
            }
        };
        let (flow_snapshot, transmit_runway_ready) =
            match context.flow_state.admission_snapshot_with_read(&flow_read) {
                Ok(snapshot) => {
                    let ready = snapshot
                        .session_pool
                        .pool
                        .synchronized_transmit_runway_ready();
                    (snapshot.for_packet(None), ready)
                }
                Err(error) if !error.class().is_fatal() => {
                    flow_read.release();
                    let cleanup = super::sync_payload_mut(&mut state.sync_payload)
                        .complete(sync_task)
                        .map_err(|_| ());
                    if cleanup.is_err() {
                        return fatal_sync(context, state, SyncFatalStageV1::SlotCompletion);
                    }
                    return LoopAction::Continue;
                }
                Err(_) => {
                    flow_read.release();
                    let cleanup = super::sync_payload_mut(&mut state.sync_payload)
                        .complete(sync_task)
                        .map_err(|_| ());
                    return fatal_after_cleanup(
                        context,
                        state,
                        cleanup,
                        SyncFatalStageV1::SlotCompletion,
                        SyncFatalStageV1::SnapshotReacquisition,
                    );
                }
            };
        // A payload with no active transmit generation must reach the sealed
        // transition below so it can request the first handshake. Once one
        // generation exists, however, data/cadence remains closed until the exact
        // transmit owner has the complete configured runway.
        if flow_snapshot.upstream_transmit_session_id.is_some() && !transmit_runway_ready {
            flow_read.release();
            let completion = super::sync_payload_mut(&mut state.sync_payload)
                .complete(sync_task)
                .map_err(|_| ());
            return match completion {
                Ok(()) => LoopAction::Continue,
                Err(()) => fatal_sync(context, state, SyncFatalStageV1::SlotCompletion),
            };
        }
        let (flow_read, flow_snapshot) =
            match require_published_sync_transmit_session(send_permit, flow_read, flow_snapshot) {
                Ok(prepared) => prepared,
                Err(()) => {
                    let cleanup = super::sync_payload_mut(&mut state.sync_payload)
                        .complete(sync_task)
                        .map_err(|_| ());
                    return fatal_after_cleanup(
                        context,
                        state,
                        cleanup,
                        SyncFatalStageV1::Rollback,
                        SyncFatalStageV1::StaleSequencePublication,
                    );
                }
            };
        if flow_snapshot.upstream_reply_id_acked
            && flow_snapshot
                .upstream_transmit_session_id
                .is_some_and(|session| {
                    crate::net::icmp_sequence::outbound_session_rekey_requirement(
                        context.sequence_anchor,
                        session,
                    )
                    .is_none()
                })
        {
            // The first preparation probe can race a bounded topology
            // publication. Restore the packet task, then return to the outer
            // arbitration core. Any successor preparation must resample the
            // immutable clock and guard; this continuation may not re-enter
            // preparation using its earlier eligibility observation.
            flow_read.release();
            if super::sync_payload_mut(&mut state.sync_payload)
                .complete(sync_task)
                .is_err()
            {
                return fatal_sync(context, state, SyncFatalStageV1::SlotCompletion);
            }
            return LoopAction::Continue;
        }
        let send = send_permit.installed();
        let attempt = {
            let permit =
                StableForwardPermitV1::for_upstream_packet(flow_read, &flow_snapshot, &send.bundle);
            let permit_snapshot = permit.snapshot();
            SyncSessionPreparationV1 {
                context: &mut PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    now,
                    context.cfg,
                    context.stats,
                    context.flow_state,
                )
                .with_flow_snapshot(permit_snapshot),
                handles: &send.bundle,
                upstream_sequence_capability: context.sequence_anchor,
                sync_task,
                stable_permit: permit,
            }
            .execute()
        };
        BoundSyncAttemptFinalityV1 {
            context,
            state,
            send,
            attempt,
            now,
        }
        .execute()
    }
}

#[must_use = "the observed synchronized backend attempt must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundSyncAttemptFinalityV1<'borrow, 'runtime, 'manager> {
    context: &'borrow mut ClientWorkerContext<'runtime>,
    state: &'borrow mut ClientLoopState<'manager>,
    send: &'borrow mut WorkerPublishedSendStateV1,
    attempt: SyncSessionProbeOutcomeV1,
    now: Instant,
}

impl BoundSyncAttemptFinalityV1<'_, '_, '_> {
    fn execute(self) -> LoopAction {
        let Self {
            context,
            state,
            send,
            attempt,
            now,
        } = self;
        let (sync_task, error) = match attempt {
            PendingTask(task) => {
                return match super::sync_payload_mut(&mut state.sync_payload).complete(task) {
                    Ok(()) => LoopAction::Continue,
                    Err(_) => fatal_sync(context, state, SyncFatalStageV1::Rollback),
                };
            }
            TransitionRequired(required) => {
                let (pending, control) =
                    super::sync_custody_mut(&mut state.sync_payload).packet_control();
                match SyncSessionTransitionExecutionV1::bind(
                    SyncSessionRuntimeAuthoritiesV1 {
                        context: &mut PacketContext::new(
                            context.worker_id,
                            context.t_start,
                            now,
                            context.cfg,
                            context.stats,
                            context.flow_state,
                        ),
                        handles: &send.bundle,
                        send: &mut send.primary,
                        sequence: &mut send.upstream_sequence,
                    },
                    SyncSessionControlAuthoritiesV1 {
                        pool: control,
                        rollover: &mut state.tx_rollover,
                        payload: pending,
                    },
                    required,
                )
                .execute()
                {
                    Ok(ControlRequested) => {
                        // Control-plane work cannot retain an already-due realtime
                        // slot. This slot has no send-ready owner, so terminalize
                        // it exactly and let the sealed control evidence compete
                        // for the next mathematically assigned slot.
                        return LoopAction::Continue;
                    }
                    Ok(Retry) => {
                        return LoopAction::Continue;
                    }
                    Err(_) => {
                        return fatal_sync(context, state, SyncFatalStageV1::SessionTransition);
                    }
                }
            }
            Failed(evidence) => {
                let (sync_task, failure) = evidence.into_parts();
                (sync_task, failure)
            }
        };
        if super::sync_payload_mut(&mut state.sync_payload)
            .complete(sync_task)
            .is_err()
        {
            return fatal_sync(context, state, SyncFatalStageV1::Rollback);
        }
        if is_retryable_outbound_session_race(&error) {
            return LoopAction::Continue;
        }
        publish_worker_reason(Error, SyncBuffer, [1, 0, 0, 0]).discard_observational();
        match error {
            PayloadSendFailureV1::Runtime(failure) => {
                retain_sync_failure(context, state, failure, SyncFatalStageV1::StateBuild)
            }
            _ => fatal_sync(context, state, SyncFatalStageV1::StateBuild),
        }
    }
}

pub(super) fn service_due_sync_slot<'runtime: 'manager, 'manager>(
    context: &mut ClientWorkerContext<'runtime>,
    state: &mut ClientLoopState<'manager>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> LoopAction {
    if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.slot_service_entered();
    }
    if let Some(prepared) = super::take_prepared_custody(&mut state.sync_payload) {
        let send = send_permit.installed();
        let terminal = prepared.execute(context, &send.bundle, &mut send.primary);
        return finish_persistent(state, terminal);
    }
    let now = state.clock.sample();
    let poll = match super::sync_schedule_mut(&mut state.sync_payload).as_mut() {
        Some(schedule) => schedule.poll(now),
        None => return fatal_sync(context, state, SyncFatalStageV1::MissingDueSchedule),
    };
    match poll {
        Ok(IcmpSlotPollV1::Missed { slot }) => {
            super::sync_custody_mut(&mut state.sync_payload)
                .idle_mut()
                .cancel_data_purpose();
            if super::sync_schedule_mut(&mut state.sync_payload)
                .as_mut()
                .is_none_or(|schedule| schedule.acknowledge_missed_slot(slot, now).is_err())
            {
                return fatal_sync(context, state, SyncFatalStageV1::MissedDueSlotFinality);
            }
            return LoopAction::Continue;
        }
        Ok(IcmpSlotPollV1::BeforeGuard { .. }) => {}
        Ok(IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due) => {
            super::sync_custody_mut(&mut state.sync_payload)
                .idle_mut()
                .cancel_data_purpose();
            // No prepared send exists in this continuation. Reaching a guard
            // must never initiate recovery, parsing, framing or a new lease.
            // Consume the unserviced assignment once, without a send. The
            // terminal itself distinguishes an attempted preparation failure.
            let schedule = super::sync_schedule_mut(&mut state.sync_payload)
                .take()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("guard service lost its schedule")
                });
            let terminal = match schedule
                .claim_due_owned_or_restore(now, super::sync_schedule_mut(&mut state.sync_payload))
            {
                Ok(due) => due
                    .complete_guard_without_prepared_send()
                    .map(|_| LoopAction::Continue)
                    .map_err(|_| SyncFatalStageV1::MissedDueSlotFinality),
                Err(_) => Err(SyncFatalStageV1::DueSlotSchedule),
            };
            return match terminal {
                Ok(action) => action,
                Err(stage) => fatal_sync(context, state, stage),
            };
        }
        Err(_) => return fatal_sync(context, state, SyncFatalStageV1::DueSlotSchedule),
    }
    BoundPrestageSyncSlotV1 {
        context,
        state,
        send_permit,
    }
    .execute()
}

#[must_use = "bound synchronized pre-stage must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundPrestageSyncSlotV1<'borrow, 'runtime, 'manager> {
    context: &'borrow mut ClientWorkerContext<'runtime>,
    state: &'borrow mut ClientLoopState<'manager>,
    send_permit: &'borrow mut WorkerSendServingPermitV1,
}

impl<'runtime: 'manager, 'manager> BoundPrestageSyncSlotV1<'_, 'runtime, 'manager> {
    fn execute(self) -> LoopAction {
        let context = &mut *self.context;
        let state = &mut *self.state;
        let send_permit = &mut *self.send_permit;
        let recovery_claim = {
            let send = send_permit.installed();
            match send.primary.expected_upstream_ack_destination(&send.bundle) {
                Ok(destination) => super::sync_custody_mut(&mut state.sync_payload)
                    .idle_mut()
                    .claim_recovery(destination),
                Err(_) => Err(RuntimeFailure::fatal_static(
                    "recovery preparation lost destination",
                )),
            }
        };
        let recovery_ready = match recovery_claim {
            Ok(ready) => ready,
            Err(_) => return fatal_sync(context, state, SyncFatalStageV1::ControlSlot),
        };
        if !recovery_ready
            && super::sync_custody_mut(&mut state.sync_payload)
                .control()
                .has_pending_control_send()
        {
            let send = send_permit.installed();
            let idle = super::take_idle_custody(&mut state.sync_payload);
            return match PersistentControlSendV1::prepare(
                idle,
                context,
                &send.bundle,
                &mut send.primary,
            ) {
                Ok(prepared) => {
                    state.sync_payload = Some(super::SyncWorkerCustodyV1::Control(prepared));
                    LoopAction::Continue
                }
                Err(terminal) => finish_persistent(state, terminal),
            };
        }
        #[cfg(test)]
        let runway_lane = if std::mem::take(&mut state.force_sync_topology_read_failure) {
            FlowReaderLane::new(usize::MAX)
        } else {
            context.flow_lane
        };
        #[cfg(not(test))]
        let runway_lane = context.flow_lane;
        let transmit_runway_ready = match synchronized_transmit_runway_ready(context, runway_lane) {
            Ok(ready) => ready,
            Err(error) => {
                return retain_sync_failure(
                    context,
                    state,
                    error,
                    SyncFatalStageV1::FlowReacquisition,
                );
            }
        };
        // The payload retained by the primary-handshake commit is user data,
        // not handshake control. It must remain owned by the reply-payload
        // transaction until the complete compact reserve is worker-visible;
        // otherwise the first synchronized payload can escape with only the
        // active namespace ready.
        if transmit_runway_ready
            && super::sync_custody_mut(&mut state.sync_payload)
                .idle_mut()
                .claim_reply()
                .is_err()
        {
            return fatal_sync(context, state, SyncFatalStageV1::ControlSlot);
        }
        match try_prepare_primary(context, state, send_permit) {
            Ok(Some(action)) => return action,
            Ok(None) => {}
            Err(error) => {
                return retain_sync_failure(
                    context,
                    state,
                    error,
                    SyncFatalStageV1::SnapshotReacquisition,
                );
            }
        }
        let task = match super::sync_payload_mut(&mut state.sync_payload)
            .bind_due_attempt()
            .finalize_before_prepare(
                WorkerSyncPayloadFinalityV1::for_receiver(
                    &mut send_permit.installed().receiver,
                    context.stats,
                ),
                context.cfg,
            ) {
            Ok(task) => task,
            Err(_) => {
                return fatal_sync(context, state, SyncFatalStageV1::SlotAttempt);
            }
        };
        let action = BoundDueSyncSendV1 {
            context: Some(context),
            state: Some(state),
            send_permit: Some(send_permit),
            task: std::mem::ManuallyDrop::new(Some(task)),
        }
        .execute();
        // If both bounded preparation observations retained idle custody for
        // this assignment, the next safe iteration belongs to useful worker
        // progress. Successful preparation moved custody to a prepared
        // variant, while a terminal transition moved it out entirely, so
        // neither can accidentally arm this preference for another slot.
        if matches!(action, LoopAction::Continue)
            && let Some(SyncWorkerCustodyV1::Idle(idle)) = state.sync_payload.as_mut()
        {
            idle.require_failed_prestage_background();
        }
        action
    }
}

fn try_prepare_primary<'runtime: 'anchor, 'anchor>(
    context: &mut ClientWorkerContext<'runtime>,
    state: &mut ClientLoopState<'anchor>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<Option<LoopAction>, RuntimeFailure> {
    if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.preparation_probe_entered();
    }
    let read = match context.flow_state.try_topology_read(context.flow_lane) {
        Ok(read) => read,
        Err(error) if !error.class().is_fatal() => {
            if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
                capture.observed_topology_unavailable();
            }
            return Ok(None);
        }
        Err(_) => {
            return Err(RuntimeFailure::fatal_static(
                "primary preparation topology read failed",
            ));
        }
    };
    let snapshot = match context.flow_state.admission_snapshot_with_read(&read) {
        Ok(snapshot) => snapshot,
        Err(error) if !error.class().is_fatal() => {
            if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
                capture.observed_preparation_snapshot_unavailable();
            }
            read.release();
            return Ok(None);
        }
        Err(_) => {
            read.release();
            return Err(RuntimeFailure::fatal_static(
                "primary preparation topology snapshot failed",
            ));
        }
    };
    if !super::sync_custody_mut(&mut state.sync_payload)
        .idle_mut()
        .has_recovery_purpose()
        && !snapshot
            .session_pool
            .pool
            .synchronized_transmit_runway_ready()
    {
        if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
            capture.observed_synchronized_runway_unavailable();
        }
        read.release();
        return Ok(None);
    }
    let snapshot = snapshot.for_packet(None);
    let Some(session) = snapshot.upstream_transmit_session_id else {
        if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
            capture.observed_active_session_unavailable();
        }
        read.release();
        return Ok(None);
    };
    if !snapshot.upstream_reply_id_acked {
        if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
            capture.observed_reply_id_unacked();
        }
        read.release();
        return Ok(None);
    }
    if crate::net::icmp_sequence::outbound_session_rekey_requirement(
        context.sequence_anchor,
        session,
    )
    .is_some()
    {
        if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
            capture.observed_outbound_rekey_required();
        }
        read.release();
        return Ok(None);
    }
    let send = send_permit.installed();
    let permit = StableForwardPermitV1::for_upstream_packet(read, &snapshot, &send.bundle);
    if let Some(capture) = super::sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.preparation_preconditions_satisfied();
    }
    let idle = super::take_idle_custody(&mut state.sync_payload);
    Ok(Some(
        match PersistentSyncSendV1::prepare(
            idle,
            PersistentPreparationResourcesV1 {
                anchor: context.sequence_anchor,
                flow_state: context.flow_state,
                client_sequence: &send.client_sequence,
                snapshot,
                permit,
                handles: &send.bundle,
                send: &mut send.primary,
                cfg: context.cfg,
                finality: WorkerSyncPayloadFinalityV1::for_receiver(
                    &mut send.receiver,
                    context.stats,
                ),
            },
        ) {
            Ok(prepared) => {
                state.sync_payload = Some(prepared.into_custody());
                LoopAction::Continue
            }
            Err(terminal) => finish_persistent(state, terminal),
        },
    ))
}

/// Synchronized data/cadence service is fail-closed until the exact transmit
/// owner has its configured compact reserve. Handshake and recovery controls
/// are serviced above this gate so they can build that reserve using slots.
fn synchronized_transmit_runway_ready(
    context: &ClientWorkerContext<'_>,
    lane: FlowReaderLane,
) -> Result<bool, RuntimeFailure> {
    let read = match context.flow_state.try_topology_read(lane) {
        Ok(read) => read,
        Err(error) if !error.class().is_fatal() => return Ok(false),
        Err(_) => {
            return Err(RuntimeFailure::fatal_static(
                "synchronized runway topology read failed",
            ));
        }
    };
    let ready = match context.flow_state.admission_snapshot_with_read(&read) {
        Ok(snapshot) => snapshot
            .session_pool
            .pool
            .synchronized_transmit_runway_ready(),
        Err(error) if !error.class().is_fatal() => false,
        Err(_) => {
            read.release();
            return Err(RuntimeFailure::fatal_static(
                "synchronized runway topology snapshot failed",
            ));
        }
    };
    read.release();
    Ok(ready)
}

fn require_published_sync_transmit_session<'flow>(
    send_permit: &mut WorkerSendServingPermitV1,
    flow_read: FlowTopologyReadPermitV1<'flow>,
    flow_snapshot: PacketFlowSnapshot,
) -> Result<(FlowTopologyReadPermitV1<'flow>, PacketFlowSnapshot), ()> {
    let Some(session_id) = flow_snapshot.upstream_transmit_session_id else {
        return Ok((flow_read, flow_snapshot));
    };
    if outbound_request_session_is_prepared(&send_permit.installed().upstream_sequence, session_id)
    {
        return Ok((flow_read, flow_snapshot));
    }

    flow_read.release();
    Err(())
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum SyncFatalStageV1 {
    MissingSchedule = 22,
    SlotSchedule = 23,
    MissedSlotFinality = 24,
    ControlSlot = 26,
    FlowReacquisition = 27,
    SnapshotReacquisition = 28,
    StaleSequencePublication = 29,
    SessionTransition = 31,
    SlotCompletion = 32,
    Rollback = 35,
    StateBuild = 36,
    MissingDueSchedule = 37,
    MissedDueSlotFinality = 38,
    DueSlotSchedule = 39,
    SlotAttempt = 41,
    PayloadReclaim = 43,
}

pub(super) fn fatal_sync(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    stage: SyncFatalStageV1,
) -> LoopAction {
    record_sync_fatal(context, stage);
    state.retain_iteration_failure(RuntimeFailure::fatal_static(
        "client synchronized forwarding invariant failed",
    ));
    LoopAction::Exit
}

pub(super) fn record_sync_fatal(context: &mut ClientWorkerContext<'_>, stage: SyncFatalStageV1) {
    publish_worker_reason(Error, SyncBuffer, [2, stage as u64, 0, 0]).discard_observational();
    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(stage as u8));
    publish_process_fatal_static("client forwarding invariant failed");
}

fn retain_sync_failure(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    failure: RuntimeFailure,
    stage: SyncFatalStageV1,
) -> LoopAction {
    record_sync_fatal(context, stage);
    state.retain_iteration_failure(failure);
    LoopAction::Exit
}

fn fatal_after_cleanup(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    cleanup: Result<(), ()>,
    cleanup_stage: SyncFatalStageV1,
    original_stage: SyncFatalStageV1,
) -> LoopAction {
    if cleanup.is_err() {
        record_sync_fatal(context, cleanup_stage);
    }
    fatal_sync(context, state, original_stage)
}

pub(super) fn packet_stage_fits_before_slot(
    state: &mut ClientLoopState<'_>,
    stage: IcmpPacketStageV1,
) -> Result<bool, RuntimeFailure> {
    #[cfg(test)]
    if state.forced_packet_stage_failure == Some(stage) {
        state.forced_packet_stage_failure = None;
        return Err(RuntimeFailure::fatal_static(
            "forced packet-stage schedule poll failure",
        ));
    }
    let now = state.clock.sample();
    #[cfg(test)]
    if state.exclude_prepared_background_for_test
        && super::sync_custody_mut(&mut state.sync_payload)
            .prepared_mut()
            .is_some()
    {
        // Exact negative control: exclude useful work throughout retained
        // preparation, while leaving the actual loop and all cleanup intact.
        return Ok(false);
    }
    if let Some(prepared) = super::sync_custody_mut(&mut state.sync_payload).prepared_mut() {
        return prepared
            .permits_packet_stage(stage, now)
            .map_err(|_| RuntimeFailure::fatal_static("prepared slot stage poll failed"));
    }
    let Some(schedule) = super::sync_schedule_mut(&mut state.sync_payload).as_mut() else {
        return Ok(true);
    };
    schedule
        .permits_packet_stage(stage, now)
        .map_err(|_| RuntimeFailure::fatal_static("idle slot stage poll failed"))
}

fn finish_persistent(
    state: &mut ClientLoopState<'_>,
    terminal: PersistentSyncTerminalV1,
) -> LoopAction {
    let terminal = std::mem::ManuallyDrop::new(terminal);
    if state.sync_payload.is_some() || state.sync_terminal.is_some() {
        fatal_invariant_or_shutdown_static("persistent terminal would overwrite worker custody");
    }
    state.sync_terminal = Some(terminal);
    LoopAction::Continue
}

pub(super) fn cancel_retained_for_shutdown(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
) {
    if cancel_retained_for_transition(state).is_err() {
        let _failure = fatal_sync(context, state, SyncFatalStageV1::SlotCompletion);
    }
}

pub(super) fn cancel_retained_for_transition(
    state: &mut ClientLoopState<'_>,
) -> Result<(), RuntimeFailure> {
    if let Some(prepared) = super::take_prepared_custody(&mut state.sync_payload) {
        let idle = prepared.cancel().finish_cancelled();
        state.sync_payload = Some(super::SyncWorkerCustodyV1::Idle(idle));
    }
    super::sync_custody_mut(&mut state.sync_payload)
        .idle_mut()
        .cancel_data_purpose();
    Ok(())
}

pub(super) fn admit_received_packet_parse(
    state: &mut ClientLoopState<'_>,
) -> Result<bool, RuntimeFailure> {
    let (_, budget) =
        super::sync_custody_mut(&mut state.sync_payload).packet_resources(state.clock);
    budget.map_or(Ok(true), |mut budget| {
        budget.admit_received_packet_parse().map_err(|_| {
            publish_process_fatal_static("ICMP realtime busy-stage evidence overflowed");
            RuntimeFailure::fatal_static("ICMP realtime busy-stage evidence overflowed")
        })
    })
}
