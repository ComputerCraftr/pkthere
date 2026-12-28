use super::REGISTERED_INGRESS_WAIT_MAX;
use super::{
    CLIENT_TO_UPSTREAM, IcmpRealtimeScheduleV1, IcmpSlotPollV1, PacketContext, PacketReceiver,
    ReceivePacketContext, SocketLeg, WorkerPublishedSendStateV1, WorkerSendCapabilityV1,
    WorkerSendPublicationControlV1, WorkerSendPublicationParticipantV1, WorkerSendServingPermitV1,
};
use super::{ClientLoopState, ClientReadinessWaitV1, ClientWaitTargetV1, CompleteClientWorkerV1};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::ResourceRetirement;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerRxControlV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Retry;
use crate::deferred_observability::flush_worker_diagnostics_v1;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::FlowTopologyError::AlreadyCommitted;
use crate::flow_state::FlowTopologyError::Busy;
use crate::flow_state::FlowTopologyError::EpochExhausted;
use crate::flow_state::FlowTopologyError::ForeignReceipt;
use crate::flow_state::FlowTopologyError::OwnershipLost;
use crate::flow_state::FlowTopologyError::Poisoned;
use crate::flow_state::FlowTopologyError::QueueFull;
use crate::flow_state::FlowTopologyError::ReaderCountExhausted;
use crate::flow_state::FlowTopologyError::Shutdown;
use crate::flow_state::FlowTopologyError::TimedOut;
use crate::flow_state::FlowTopologyError::TokenExhausted;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::packet_transaction::IcmpPacketStageV1::ControlTransition;
use crate::net::packet_transaction::IcmpPacketStageV1::PublicationObservation;
use crate::net::packet_transaction::IcmpPacketStageV1::Receive;
use crate::net::packet_transaction::IcmpPacketStageV1::ReceiverPreparation;
use crate::net::packet_transaction::PacketDisposition::DropShutdown;
use crate::net::packet_transaction::PipelineStage::FlowLaneAcquired;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::client::{
    ClientWorkerContext, handle_receive_error, handle_worker_wake_error,
    request_fatal_exit_after_client_lock_failure,
};
use crate::net::packet_transaction::client_dispatch::{
    ClientPacketResourcesV1, SyncPacketResourcesV1, bind_client_packet, bind_sync_packet,
    process_client_packet, process_sync_packet,
};
use crate::net::packet_transaction::dispatch::PreparedNegotiationSendOutcomeV1::Completed;
use crate::net::packet_transaction::dispatch::PreparedNegotiationSendOutcomeV1::Deferred;
use crate::net::packet_transaction::dispatch::RecoverySendResourcesV1;
use crate::net::packet_transaction::dispatch::bind_upstream_negotiation_task;
use crate::net::packet_transaction::dispatch::publish_deferred_upstream_control;
use crate::net::packet_transaction::dispatch::service_upstream_recovery_payload_task;
use crate::net::packet_transaction::dispatch::{
    IdleSyncCustodyV1, SyncIterationServiceV1, SyncWorkerCustodyV1,
};
use crate::net::packet_transaction::finality::WorkerPacketFinalityOwnerV1;
use crate::net::packet_transaction::finality::WorkerPacketRunCausalEvidenceV1;
use crate::net::packet_transaction::finality::begin_worker_packet_finality;
use crate::net::packet_transaction::handshake_payload::ReplyPayloadSendResourcesV1;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Authorized;
use crate::net::packet_transaction::receive::ClientAuthorityTransformV1::Rejected;
use crate::net::packet_transaction::receive::PollReceiveOutcome;
use crate::net::packet_transaction::receive::PollReceiveStatus::Received;
use crate::net::packet_transaction::receive::PollReceiveStatus::Timeout;
use crate::net::packet_transaction::receive::PollReceiveStatus::Wake;
use crate::net::packet_transaction::receive::poll_receive_with_checkpoint;
use crate::net::packet_transaction::sync_buffer::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::upstream_ack::service_reply_id_payload_task;
use crate::net::packet_transaction::worker_state_publication::report_client_publication_failure;
use crate::net::sock_mgr::PreparedReceiverClaimV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ObservedRuntimeStopV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::WorkerBootstrapTokenV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::time::{Duration, Instant};
mod activated_freshness;
#[cfg(all(test, not(miri)))]
mod background_driver;
#[cfg(all(test, not(miri)))]
mod background_iteration_tests;
mod packet_finality;
#[cfg(all(test, not(loom), not(miri)))]
mod packet_finality_allocation_tests;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use packet_finality_allocation_tests::corrupted_publication_retention_process_failure;
mod regular_packet;
mod rx_control;
mod startup;
#[cfg(all(test, not(loom), not(miri)))]
mod startup_allocation_tests;
mod sync_slot;
#[cfg(all(test, not(loom), not(miri)))]
mod sync_slot_allocation_tests;
mod sync_startup;
pub(super) use sync_startup::ClientSyncStartupV1;
pub(super) enum LoopAction {
    Continue,
    /// Internal fatal marker. The exact causal failure must already be held
    /// by `ClientLoopState` and is consumed before this marker can escape the
    /// complete worker transaction.
    Exit,
    Stop(ObservedRuntimeStopV1),
}

pub(super) enum RetryAction {
    Proceed,
    Restart,
    Exit,
}

fn sync_payload_ref<'a>(owner: &'a Option<SyncWorkerCustodyV1<'_>>) -> &'a PendingIcmpDatagramV1 {
    owner
        .as_ref()
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload owner was consumed while serving")
        })
        .pending()
}

pub(in crate::net::packet_transaction) fn sync_custody_mut<'a, 'anchor>(
    owner: &'a mut Option<SyncWorkerCustodyV1<'anchor>>,
) -> &'a mut SyncWorkerCustodyV1<'anchor> {
    owner.as_mut().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("sync custody consumed while serving")
    })
}

fn sync_schedule_mut<'a>(
    owner: &'a mut Option<SyncWorkerCustodyV1<'_>>,
) -> &'a mut Option<IcmpRealtimeScheduleV1> {
    sync_custody_mut(owner).idle_mut().schedule_slot()
}

fn take_idle_custody(owner: &mut Option<SyncWorkerCustodyV1<'_>>) -> IdleSyncCustodyV1 {
    match owner.take() {
        Some(SyncWorkerCustodyV1::Idle(idle)) => idle,
        _ => fatal_invariant_or_shutdown_static("idle custody unavailable"),
    }
}

fn take_prepared_custody<'anchor>(
    owner: &mut Option<SyncWorkerCustodyV1<'anchor>>,
) -> Option<crate::net::packet_transaction::dispatch::PersistentSyncSendV1<'anchor>> {
    match owner.take() {
        Some(SyncWorkerCustodyV1::Data(prepared)) => {
            Some(crate::net::packet_transaction::dispatch::PersistentSyncSendV1::data(prepared))
        }
        Some(SyncWorkerCustodyV1::Control(prepared)) => {
            Some(crate::net::packet_transaction::dispatch::PersistentSyncSendV1::control(prepared))
        }
        Some(idle @ SyncWorkerCustodyV1::Idle(_)) => {
            *owner = Some(idle);
            None
        }
        None => fatal_invariant_or_shutdown_static("sync custody unavailable"),
    }
}

pub(in crate::net::packet_transaction) fn sync_payload_mut<'a>(
    owner: &'a mut Option<SyncWorkerCustodyV1<'_>>,
) -> &'a mut PendingIcmpDatagramV1 {
    sync_custody_mut(owner).pending_mut()
}
use regular_packet::process_regular_received_packet;
use sync_slot::{
    SyncFatalStageV1, admit_received_packet_parse, fatal_sync, packet_stage_fits_before_slot,
    record_sync_fatal, service_due_sync_slot, worker_ingress_wait,
};
mod scheduling_clock;
mod worker_transitions;
use crate::atomic_core::MonotonicClockV1;
use scheduling_clock::ClientReadinessDeadlineV1;
pub(super) use scheduling_clock::ClientSchedulingClockV1;
pub(crate) use startup::{ClientStartupResourcesV1, assemble_client_startup_resources_v1};
use worker_transitions::ClientFlowAdmissionV1;
#[cfg(all(test, not(loom), not(miri)))]
pub(super) use worker_transitions::StaleAssociationWorkerPublicationFailureV1;

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use]
pub(super) struct ClientPacketRunFailureV1(RuntimeFailure);

impl WorkerPacketRunCausalEvidenceV1 for ClientPacketRunFailureV1 {
    fn into_failure(self) -> RuntimeFailure {
        self.0
    }
}
pub(crate) use worker_transitions::TxRolloverPacketPermitV1;
pub(super) use worker_transitions::{
    ActivatedClientFlowPacketV1, ClientFlowAdmissionPermitV1, ClientFlowWorkerBeginV1,
    ClientFlowWorkerTransitionV1, StaleAssociationWorkerBeginV1,
    StaleAssociationWorkerCompletionV1, StaleAssociationWorkerProgressV1,
    StaleAssociationWorkerTransitionV1, TxRolloverWorkerBeginV1, TxRolloverWorkerCompletionV1,
    TxRolloverWorkerTransitionV1,
};
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
pub(super) use startup::run;

impl CompleteClientWorkerV1<'_> {
    fn observe_stop(&self) -> Option<ObservedRuntimeStopV1> {
        self.resources
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete client resources unavailable")
            })
            .context
            .exit_code_set
            .observe_requested()
    }

    fn run_iteration(&mut self) -> Result<LoopAction, RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete client resources unavailable")
        });
        let action = run_iteration(&mut resources.context, &mut resources.state);
        self.finish_pending_terminal();
        let receive_return_finality = self
            .resources
            .as_deref_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete client resources unavailable")
            })
            .state
            .drain_receive_returns()
            .map_err(|_| {
                RuntimeFailure::fatal_static("worker-local receive-buffer finality failed")
            });
        let iteration_failure = self
            .resources
            .as_deref_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete client resources unavailable")
            })
            .state
            .pending_iteration_failure
            .take();
        if let Some(failure) = iteration_failure {
            if receive_return_finality.is_err() {
                publish_process_fatal_static(
                    "fatal client iteration also lost receive-buffer finality",
                );
            }
            return Err(failure);
        }
        receive_return_finality?;
        if matches!(action, LoopAction::Exit) {
            return Err(RuntimeFailure::fatal_static(
                "client iteration returned a failure marker without causal evidence",
            ));
        }
        if matches!(&action, LoopAction::Continue) {
            // Offer staged observations only after serving and packet
            // finality have terminalized, but before the absolute wait. A
            // flush in the outer loop after this wait consumed the measured
            // post-wakeup slot-dispatch budget.
            flush_worker_diagnostics_v1();
            self.wait_without_serving_authority()?;
        }
        Ok(action)
    }

    fn wait_without_serving_authority(&mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete client resources unavailable")
        });
        if resources.state.active_serving.is_some() || resources.state.sync_terminal.is_some() {
            fatal_invariant_or_shutdown_static("client readiness wait retained serving authority");
        }
        match sync_startup::finish_calibration_wait(&mut resources.state) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(_) => {
                publish_process_fatal_static("synchronized guard-free calibration probe failed");
                return Err(RuntimeFailure::fatal_static(
                    "synchronized guard-free calibration probe failed",
                ));
            }
        }
        let Some(wait) = resources.state.pending_wait.take() else {
            return Ok(());
        };
        let remaining = wait
            .deadline
            .saturating_duration_since(resources.state.clock.sample());
        let result = match wait.target {
            ClientWaitTargetV1::Receive => {
                let mut capture = sync_custody_mut(&mut resources.state.sync_payload).timing_wait();
                if let Some(capture) = capture.as_mut() {
                    capture.wait_started_until(wait.deadline, remaining);
                }
                let result = resources.state.send.wait_for_receive(
                    resources.state.worker_command_wake.receiver(),
                    wait.deadline,
                );
                if let Some(capture) = capture.as_mut() {
                    capture.wait_resumed(remaining);
                }
                resources.state.receive_readiness_observed = true;
                result
            }
            ClientWaitTargetV1::Control => sync_custody_mut(&mut resources.state.sync_payload)
                .wait_for_wake_deadline(
                    resources.state.worker_command_wake.receiver(),
                    wait.deadline,
                )
                .and_then(|ready| {
                    if ready {
                        resources.state.worker_command_wake.drain()
                    } else {
                        Ok(())
                    }
                }),
        };
        if let Err(error) = result
            && !descriptor_publication_is_transitioning(&error)
        {
            return Err(handle_worker_wake_error(&mut resources.context, error));
        }
        Ok(())
    }
}

impl<'manager> ClientLoopState<'manager> {
    pub(in crate::net::packet_transaction) fn retain_iteration_failure(
        &mut self,
        failure: RuntimeFailure,
    ) {
        if self.pending_iteration_failure.is_some() {
            fatal_invariant_or_shutdown_static("client iteration failure would be overwritten");
        }
        self.pending_iteration_failure = Some(failure);
    }

    fn defer_readiness_wait(
        &mut self,
        target: ClientWaitTargetV1,
        wait: ClientReadinessDeadlineV1,
    ) {
        if self.pending_wait.is_some() {
            fatal_invariant_or_shutdown_static(
                "client readiness wait would overwrite its predecessor",
            );
        }
        self.pending_wait = Some(wait.into_wait(target));
    }

    fn drain_receive_returns(&mut self) -> std::io::Result<()> {
        if self.receive_returns.is_empty() {
            return Ok(());
        }
        let mut permit = self
            .send
            .begin_serving_iteration()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        let result = permit
            .installed()
            .receiver
            .reclaim_worker_local_returns_v1(&mut self.receive_returns);
        self.send = permit.finish();
        result
    }
}

pub(super) mod transitions;
use transitions::{
    service_client_flow_transition, service_client_stale_association_transition,
    service_tx_rollover_transition,
};
fn run_iteration<'manager>(
    context: &mut ClientWorkerContext<'manager>,
    state: &mut ClientLoopState<'manager>,
) -> LoopAction {
    if let Some(capture) = sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.post_wait_dispatch_entered();
    }
    sync_custody_mut(&mut state.sync_payload).bind_worker_scheduling_clock(state.clock);
    if let Some(SyncWorkerCustodyV1::Idle(idle)) = state.sync_payload.as_mut()
        && let Some(schedule) = idle.schedule_slot().as_mut()
    {
        match context.flow_state.icmp_timing_publication() {
            Ok(publication) => schedule.adopt_timing_at_idle_boundary(publication),
            Err(_) => {
                publish_process_fatal_static("invalid synchronized timing publication");
                state.retain_iteration_failure(RuntimeFailure::fatal_static(
                    "invalid synchronized timing publication",
                ));
                return LoopAction::Exit;
            }
        }
    }
    let now = state.clock.sample();
    let sync_slot_due = match sync_custody_mut(&mut state.sync_payload).begin_loop_iteration(now) {
        Ok(SyncIterationServiceV1::Slot) => true,
        Ok(SyncIterationServiceV1::Background) => false,
        Err(error) => {
            publish_process_fatal_static("client worker could not claim prepared negotiation send");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    };
    if !sync_slot_due {
        match packet_stage_fits_before_slot(state, PublicationObservation) {
            Ok(true) => {}
            Ok(false) => return LoopAction::Continue,
            Err(error) => {
                publish_process_fatal_static("synchronized publication stage poll failed");
                state.retain_iteration_failure(error);
                return LoopAction::Exit;
            }
        }
    }
    if let Some(capture) = sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.serving_acquisition_started();
    }
    let serving = state.send.begin_serving_iteration();
    if let Some(capture) = sync_custody_mut(&mut state.sync_payload).timing_wait() {
        capture.serving_acquisition_completed();
    }
    let mut send_permit = match serving {
        Ok(permit) => permit,
        Err(error) => {
            report_client_publication_failure(error);
            publish_process_fatal_static("client worker send publication failed");
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "client worker send publication failed",
            ));
            return LoopAction::Exit;
        }
    };
    let action = run_serving_iteration(context, state, &mut send_permit, sync_slot_due);
    state.active_serving = Some(std::mem::ManuallyDrop::new(send_permit));
    action
}

fn run_serving_iteration<'manager>(
    context: &mut ClientWorkerContext<'manager>,
    state: &mut ClientLoopState<'manager>,
    send_permit: &mut WorkerSendServingPermitV1,
    sync_slot_due: bool,
) -> LoopAction {
    if sync_slot_due {
        return service_due_sync_slot(context, state, send_permit);
    }
    if let Err(error) = state.service_worker_local_packet_finality(context, send_permit) {
        publish_process_fatal_static("worker-local packet finality failed");
        state.retain_iteration_failure(error);
        return LoopAction::Exit;
    }
    if sync_startup::service(context, state, send_permit).is_err() {
        publish_process_fatal_static("synchronized pre-service bootstrap or calibration failed");
        state.retain_iteration_failure(RuntimeFailure::fatal_static(
            "synchronized pre-service bootstrap or calibration failed",
        ));
        return LoopAction::Exit;
    }
    match packet_stage_fits_before_slot(state, ControlTransition) {
        Ok(true) => {}
        Ok(false) => return LoopAction::Continue,
        Err(error) => {
            publish_process_fatal_static("synchronized control stage poll failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    }
    if !context.cfg.is_icmp_sync_enabled() {
        match service_reply_payload_transition(context, state, send_permit) {
            Ok(true) => return LoopAction::Continue,
            Ok(false) => {}
            Err(error) => {
                state.retain_iteration_failure(error);
                return LoopAction::Exit;
            }
        }
    }
    if let Err(error) = service_tx_rollover_transition(context, state, send_permit) {
        publish_process_fatal_static("Tx rollover transition completion failed");
        state.retain_iteration_failure(error);
        return LoopAction::Exit;
    }
    let client_flow_admission = match service_client_flow_transition(context, state, send_permit) {
        Ok(admission) => admission,
        Err(error) => {
            publish_process_fatal_static("client-flow transition completion failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    };
    match packet_stage_fits_before_slot(state, ControlTransition) {
        Ok(true) => {}
        Ok(false) => return LoopAction::Continue,
        Err(error) => {
            publish_process_fatal_static("synchronized control stage poll failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    }
    if let Err(error) = service_client_stale_association_transition(context, state, send_permit) {
        publish_process_fatal_static("client stale-association completion failed");
        state.retain_iteration_failure(error);
        return LoopAction::Exit;
    }
    if let Err(error) = rx_control::service_response(context, state, send_permit) {
        publish_process_fatal_static("client Rx-control response failed");
        state.retain_iteration_failure(error);
        return LoopAction::Exit;
    }
    let client_flow_admission = match client_flow_admission {
        ClientFlowAdmissionV1::Ready(permit) => permit,
        ClientFlowAdmissionV1::Pending => {
            let wait = match worker_ingress_wait(state) {
                Ok(wait) => wait,
                Err(error) => {
                    publish_process_fatal_static("worker-local packet freshness deadline failed");
                    state.retain_iteration_failure(error);
                    return LoopAction::Exit;
                }
            };
            state.defer_readiness_wait(ClientWaitTargetV1::Control, wait);
            return LoopAction::Continue;
        }
    };
    if state.activated_client_packet.is_some() {
        match activated_freshness::service(context, state, send_permit, &client_flow_admission) {
            activated_freshness::ActivatedFreshnessProgressV1::Iteration(action) => return action,
            activated_freshness::ActivatedFreshnessProgressV1::QueueDrained => {
                return activated_freshness::send_retained(context, state, send_permit);
            }
        }
    }
    context.stats.maintenance();
    if context.cfg.icmp_sync_pps == 0 {
        match service_control_tasks(context, state, send_permit) {
            RetryAction::Proceed => {}
            RetryAction::Restart => return LoopAction::Continue,
            RetryAction::Exit => return LoopAction::Exit,
        }
    }
    match packet_stage_fits_before_slot(state, ReceiverPreparation) {
        Ok(true) => {}
        Ok(false) => return LoopAction::Continue,
        Err(error) => {
            publish_process_fatal_static("synchronized receiver stage poll failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    }
    let prepared_receiver = match send_permit
        .installed()
        .receiver
        .prepare_for_client_flow_admission(&client_flow_admission)
    {
        Ok(prepared) => prepared,
        Err(error) if descriptor_publication_is_transitioning(&error) => {
            return LoopAction::Continue;
        }
        Err(..) => {
            publish_process_fatal_static("client worker receiver preparation failed");
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "client worker receiver preparation failed",
            ));
            return LoopAction::Exit;
        }
    };
    match packet_stage_fits_before_slot(state, PublicationObservation) {
        Ok(true) => {}
        Ok(false) => {
            drop(prepared_receiver);
            return LoopAction::Continue;
        }
        Err(error) => {
            drop(prepared_receiver);
            publish_process_fatal_static("synchronized publication stage poll failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    }
    let topology_read = match context.flow_state.try_topology_read(context.flow_lane) {
        Ok(read) => read,
        Err(
            ReaderCountExhausted | EpochExhausted | TokenExhausted | OwnershipLost | ForeignReceipt
            | AlreadyCommitted | Poisoned,
        ) => {
            publish_process_fatal_static("client worker flow admission failed");
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "client worker flow admission failed",
            ));
            return LoopAction::Exit;
        }
        Err(Busy | TimedOut | QueueFull | Shutdown) => return LoopAction::Continue,
    };
    checkpoint(CLIENT_TO_UPSTREAM, FlowLaneAcquired);
    let flow_snapshot = match context
        .flow_state
        .admission_snapshot_with_read(&topology_read)
    {
        Ok(snapshot) => snapshot,
        Err(error) => {
            topology_read.release();
            if error.class().is_fatal() {
                publish_process_fatal_static("client worker flow publication validation failed");
                state.retain_iteration_failure(RuntimeFailure::fatal_static(
                    "client worker flow publication validation failed",
                ));
                return LoopAction::Exit;
            }
            return LoopAction::Continue;
        }
    };
    let locked = flow_snapshot.locked;
    state.was_locked = locked;
    if !topology_read.is_current() {
        topology_read.release();
        return LoopAction::Continue;
    }
    if context.cfg.is_icmp_sync_enabled() && locked {
        return run_sync_iteration(
            context,
            state,
            send_permit,
            prepared_receiver,
            topology_read,
        );
    }
    if context.cfg.is_icmp_sync_enabled() && send_permit.installed().bundle.listener_connected() {
        drop(prepared_receiver);
        topology_read.release();
        let wait = match worker_ingress_wait(state) {
            Ok(wait) => wait,
            Err(error) => {
                publish_process_fatal_static("worker-local packet freshness deadline failed");
                state.retain_iteration_failure(error);
                return LoopAction::Exit;
            }
        };
        state.defer_readiness_wait(ClientWaitTargetV1::Control, wait);
        return LoopAction::Continue;
    }
    receive_regular_packet(
        context,
        state,
        send_permit,
        prepared_receiver,
        topology_read,
    )
}

fn service_reply_payload_transition(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> Result<bool, RuntimeFailure> {
    let send = send_permit.installed();
    let (pending, recovery, reply) = sync_custody_mut(&mut state.sync_payload)
        .idle_mut()
        .ordinary_reply_resources();
    let (executed, deferred) = service_reply_id_payload_task(
        ReplyPayloadSendResourcesV1 {
            context,
            handles: &send.bundle,
            c2u_send_capability: &mut send.primary,
            client_sequence_capability: &mut send.client_sequence,
            upstream_sequence_capability: &mut send.upstream_sequence,
            pending_payload: pending,
            receive_returns: &mut state.receive_returns,
            receiver: &mut send.receiver,
            recovery_retention: recovery,
        },
        reply,
    )
    .map_err(|failure| failure.into_runtime_failure())?;
    if let Some(control) = deferred {
        publish_deferred_upstream_control(
            &mut state.deferred_upstream_control,
            &send.bundle,
            &send.primary,
            control,
        )?;
    }
    Ok(executed)
}

fn service_control_tasks(
    context: &mut ClientWorkerContext<'_>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
) -> RetryAction {
    let send = send_permit.installed();
    let recovery = {
        let (pending, recovery) = sync_custody_mut(&mut state.sync_payload)
            .idle_mut()
            .ordinary_retry_resources();
        let mut packet_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            Instant::now(),
            context.cfg,
            context.stats,
            context.flow_state,
        );
        service_upstream_recovery_payload_task(RecoverySendResourcesV1 {
            context: &mut packet_context,
            handles: &send.bundle,
            send_capability: &mut send.primary,
            upstream_sequence_capability: &mut send.upstream_sequence,
            deferred_upstream_control: &mut state.deferred_upstream_control,
            recovery_payload: recovery,
            pending_payload: pending,
            receiver: &mut send.receiver,
        })
    };
    match recovery {
        Ok(Some(_)) => return RetryAction::Restart,
        Ok(None) => {}
        Err(..) => {
            publish_worker_reason(Error, Retry, [0, 0, 0, 0]).discard_observational();
            context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            publish_process_fatal_static("client forwarding invariant failed");
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "client recovery control service failed",
            ));
            return RetryAction::Exit;
        }
    }
    if !sync_custody_mut(&mut state.sync_payload)
        .control()
        .has_pending_control_send()
    {
        return RetryAction::Proceed;
    }
    let negotiation = {
        let mut packet_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            Instant::now(),
            context.cfg,
            context.stats,
            context.flow_state,
        );
        bind_upstream_negotiation_task(
            &mut packet_context,
            &send.bundle,
            &mut send.primary,
            sync_custody_mut(&mut state.sync_payload).control(),
        )
        .execute()
    };
    match negotiation {
        Ok(Completed { .. }) => RetryAction::Restart,
        Ok(Deferred) => RetryAction::Proceed,
        Err(..) => {
            publish_worker_reason(Error, Retry, [1, 0, 0, 0]).discard_observational();
            request_fatal_exit_after_client_lock_failure();
            state.retain_iteration_failure(RuntimeFailure::fatal_static(
                "client control lock transaction failed",
            ));
            RetryAction::Exit
        }
    }
}

fn run_sync_iteration<'context>(
    context: &mut ClientWorkerContext<'context>,
    state: &mut ClientLoopState<'context>,
    send_permit: &mut WorkerSendServingPermitV1,
    prepared_receiver: PreparedReceiverClaimV1,
    flow_read: FlowTopologyReadPermitV1<'context>,
) -> LoopAction {
    if state.sync_startup.is_some() {
        let wait = ClientReadinessDeadlineV1::after_sample(
            state.clock.sample(),
            Duration::from_nanos(1_000_000_000 / u64::from(context.cfg.icmp_sync_pps)),
        );
        return receive_sync_packet(
            context,
            state,
            send_permit,
            wait,
            prepared_receiver,
            flow_read,
        );
    }
    let now = state.clock.sample();
    if let Some(prepared) = sync_custody_mut(&mut state.sync_payload).prepared_mut() {
        let wait = prepared.wait_before_guard(now).unwrap_or(Duration::ZERO);
        let wait = ClientReadinessDeadlineV1::after_sample(now, wait);
        return receive_sync_packet(
            context,
            state,
            send_permit,
            wait,
            prepared_receiver,
            flow_read,
        );
    }
    if sync_schedule_mut(&mut state.sync_payload).is_none() {
        flow_read.release();
        return fatal_sync(context, state, SyncFatalStageV1::MissingSchedule);
    }
    let now = state.clock.sample();
    let Some(schedule) = sync_schedule_mut(&mut state.sync_payload).as_mut() else {
        flow_read.release();
        return fatal_sync(context, state, SyncFatalStageV1::MissingSchedule);
    };
    let (slot_state, wait) = match schedule.poll(now) {
        Ok(slot_state) => (
            slot_state,
            schedule.wait_before_guard(now).unwrap_or(Duration::ZERO),
        ),
        Err(_) => {
            flow_read.release();
            return fatal_sync(context, state, SyncFatalStageV1::SlotSchedule);
        }
    };
    let wait = ClientReadinessDeadlineV1::after_sample(now, wait);
    if let IcmpSlotPollV1::Missed { slot } = slot_state {
        if schedule.acknowledge_missed_slot(slot, now).is_err() {
            flow_read.release();
            return fatal_sync(context, state, SyncFatalStageV1::MissedSlotFinality);
        }
        drop(prepared_receiver);
        flow_read.release();
        return LoopAction::Continue;
    }
    if matches!(slot_state, IcmpSlotPollV1::Due) {
        flow_read.release();
        return service_due_sync_slot(context, state, send_permit);
    }
    receive_sync_packet(
        context,
        state,
        send_permit,
        wait,
        prepared_receiver,
        flow_read,
    )
}

fn receive_sync_packet<'context>(
    context: &mut ClientWorkerContext<'context>,
    state: &mut ClientLoopState<'_>,
    send_permit: &mut WorkerSendServingPermitV1,
    wait: ClientReadinessDeadlineV1,
    prepared_receiver: PreparedReceiverClaimV1,
    flow_read: FlowTopologyReadPermitV1<'context>,
) -> LoopAction {
    flow_read.release();
    if !std::mem::take(&mut state.receive_readiness_observed)
        && wait.is_future(state.clock.sample())
    {
        drop(prepared_receiver);
        state.defer_readiness_wait(ClientWaitTargetV1::Receive, wait);
        return LoopAction::Continue;
    }
    let send = send_permit.installed();
    match packet_stage_fits_before_slot(state, Receive) {
        Ok(true) => {}
        Ok(false) => {
            drop(prepared_receiver);
            return LoopAction::Continue;
        }
        Err(error) => {
            drop(prepared_receiver);
            record_sync_fatal(context, SyncFatalStageV1::SlotSchedule);
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    }
    let receive_start_gate = sync_custody_mut(&mut state.sync_payload)
        .packet_resources(state.clock)
        .1
        .map(|mut budget| budget.receive_start_gate())
        .transpose()
        .unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("receive start gate lost exact slot")
        });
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
            wait: Duration::ZERO,
            timing_wait: sync_custody_mut(&mut state.sync_payload).timing_wait(),
            receive_start_gate,
        },
        &mut send.receiver,
        prepared_receiver,
        &send.bundle,
    ) {
        Ok(PollReceiveOutcome {
            status: Received,
            outcome,
        }) => outcome,
        Ok(PollReceiveOutcome { status: Wake, .. }) => {
            if let Err(error) = state.worker_command_wake.drain() {
                state.retain_iteration_failure(handle_worker_wake_error(context, error));
                return LoopAction::Exit;
            }
            return LoopAction::Continue;
        }
        Ok(PollReceiveOutcome {
            status: Timeout, ..
        }) => return LoopAction::Continue,
        Err(error) => {
            return match handle_receive_error(context, error) {
                Ok(()) => LoopAction::Continue,
                Err(error) => {
                    state.retain_iteration_failure(error);
                    LoopAction::Exit
                }
            };
        }
    };
    let terminal = match outcome.into_packet_or_diagnostic() {
        Ok(packet) => {
            if let Some(observed_stop) = context.exit_code_set.observe_requested() {
                if let Some(trace) = packet.trace() {
                    log_packet_disposition(context.cfg, trace, DropShutdown);
                } else {
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                }
                packet.bind_no_send(context.stats).terminalize();
                return LoopAction::Stop(observed_stop);
            }
            match admit_received_packet_parse(state) {
                Ok(true) => {}
                Ok(false) => {
                    packet.bind_no_send(context.stats).terminalize();
                    return LoopAction::Continue;
                }
                Err(error) => {
                    packet.bind_no_send(context.stats).terminalize();
                    state.retain_iteration_failure(error);
                    return LoopAction::Exit;
                }
            }
            match packet.into_client_authorized(context, &send.bundle) {
                Authorized(authorized) => {
                    let (packet, mutation_authority) = authorized.into_parts();
                    let (pending, stage_budget) =
                        sync_custody_mut(&mut state.sync_payload).packet_resources(state.clock);
                    process_sync_packet(bind_sync_packet(
                        context,
                        mutation_authority,
                        SyncPacketResourcesV1 {
                            handles: &mut send.bundle,
                            send_capability: &send.primary,
                            client_sequence_capability: &mut send.client_sequence,
                            rx_control: &mut state.rx_control,
                            sync_payload: pending,
                        },
                        stage_budget,
                        packet,
                    ))
                }
                Rejected(packet) => {
                    packet.bind_no_send(context.stats).terminalize();
                    None
                }
            }
        }
        Err(diagnostic) => {
            if let Some(diagnostic) = diagnostic {
                diagnostic.emit(context.cfg, context.stats);
            }
            None
        }
    };
    if let Some(terminal) = terminal
        && WorkerSyncPayloadFinalityV1::for_receiver(&mut send.receiver, context.stats)
            .bind(terminal)
            .terminalize()
            .is_err()
    {
        return fatal_sync(context, state, SyncFatalStageV1::PayloadReclaim);
    }
    LoopAction::Continue
}

fn receive_regular_packet<'context>(
    context: &mut ClientWorkerContext<'context>,
    state: &mut ClientLoopState<'context>,
    send_permit: &mut WorkerSendServingPermitV1,
    prepared_receiver: PreparedReceiverClaimV1,
    flow_read: FlowTopologyReadPermitV1<'context>,
) -> LoopAction {
    let wait = match worker_ingress_wait(state) {
        Ok(wait) => wait,
        Err(error) => {
            flow_read.release();
            publish_process_fatal_static("worker-local packet freshness deadline failed");
            state.retain_iteration_failure(error);
            return LoopAction::Exit;
        }
    };
    flow_read.release();
    if !std::mem::take(&mut state.receive_readiness_observed)
        && wait.is_future(state.clock.sample())
    {
        drop(prepared_receiver);
        state.defer_readiness_wait(ClientWaitTargetV1::Receive, wait);
        return LoopAction::Continue;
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
            wait: Duration::ZERO,
            timing_wait: None,
            receive_start_gate: None,
        },
        &mut send.receiver,
        prepared_receiver,
        &send.bundle,
    ) {
        Ok(PollReceiveOutcome {
            status: Received,
            outcome,
        }) => outcome,
        Ok(PollReceiveOutcome { status: Wake, .. }) => {
            if let Err(error) = state.worker_command_wake.drain() {
                state.retain_iteration_failure(handle_worker_wake_error(context, error));
                return LoopAction::Exit;
            }
            return LoopAction::Continue;
        }
        Ok(PollReceiveOutcome {
            status: Timeout, ..
        }) => return LoopAction::Continue,
        Err(error) => {
            return match handle_receive_error(context, error) {
                Ok(()) => LoopAction::Continue,
                Err(error) => {
                    state.retain_iteration_failure(error);
                    LoopAction::Exit
                }
            };
        }
    };
    match outcome.into_packet_or_diagnostic() {
        Ok(packet) => {
            if let Some(observed_stop) = context.exit_code_set.observe_requested() {
                if let Some(trace) = packet.trace() {
                    log_packet_disposition(context.cfg, trace, DropShutdown);
                } else {
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                }
                packet.bind_no_send(context.stats).terminalize();
                return LoopAction::Stop(observed_stop);
            }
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
                return LoopAction::Exit;
            }
        }
        Err(diagnostic) => {
            if let Some(diagnostic) = diagnostic {
                diagnostic.emit(context.cfg, context.stats);
            }
        }
    }
    LoopAction::Continue
}

struct ClientPacketTransitionRefsV1<'state, 'anchor> {
    client_flow_transitions: &'state mut Option<ClientFlowWorkerTransitionV1>,
    stale_association_transitions: &'state mut Option<StaleAssociationWorkerTransitionV1>,
    deferred_upstream_control: &'state mut WorkerDeferredUpstreamControlProducerV1,
    tx_rollover: &'state mut Option<TxRolloverWorkerTransitionV1>,
    rx_control: &'state mut WorkerRxControlV1,
    sync_payload: &'state mut Option<SyncWorkerCustodyV1<'anchor>>,
    receive_returns: &'state mut ReceiveBufferLocalReturnsV1,
}
