use super::{
    PacketReceiver, ReceivePacketContext, SocketLeg, UPSTREAM_TO_CLIENT, UserPayloadRoute,
    WorkerSendCapabilityV1, WorkerSendPublicationParticipantV1, record_user_payload_route,
};
use crate::authority::AuditDirection::UpstreamToClient;
use crate::authority::WorkerAuditIdentity;
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, receiver_claim_emergency_failure_code};
use crate::cli::RuntimeConfig;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerStaleAssociationTransitionReadyV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::deferred_observability::flush_worker_diagnostics_v1;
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
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::WorkerCommandWakeRegistrationV1;
use crate::flow_state::{FlowReaderLane, WorkerFlowSharedV1};
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::packet_transaction::PacketDisposition::DropNoActiveFlow;
use crate::net::packet_transaction::PacketDisposition::DropShutdown;
use crate::net::packet_transaction::PacketTraceId;
use crate::net::packet_transaction::PipelineStage::FlowLaneAcquired;
use crate::net::packet_transaction::SequenceContext;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::finality::WorkerPacketFinalityOwnerV1;
use crate::net::packet_transaction::finality::WorkerPacketRunCausalEvidenceV1;
use crate::net::packet_transaction::finality::begin_worker_packet_finality;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::packet_transaction::receive::PollReceiveOutcome;
use crate::net::packet_transaction::receive::PollReceiveStatus::Received;
use crate::net::packet_transaction::receive::PollReceiveStatus::Timeout;
use crate::net::packet_transaction::receive::PollReceiveStatus::Wake;
use crate::net::packet_transaction::receive::UpstreamAuthorityTransformV1::Authorized;
use crate::net::packet_transaction::receive::UpstreamAuthorityTransformV1::Rejected as AuthorityTransformRejected;
use crate::net::packet_transaction::receive::poll_receive_with_checkpoint;
use crate::net::packet_transaction::upstream_ack::ObservedUpstreamControlV1;
use crate::net::packet_transaction::upstream_ack::UpstreamControlResourcesV1;
use crate::net::packet_transaction::upstream_ack::consume_reply_id_ack;
use crate::net::packet_transaction::upstream_ack::consume_session_activated;
use crate::net::packet_transaction::upstream_ack::reject_invalid_tx_control_observation;
use crate::net::packet_transaction::upstream_ack::validate_tx_control_packet;
use crate::net::packet_transaction::worker_state_publication::report_upstream_publication_failure;
use crate::net::packet_transaction::worker_state_publication::retire_worker_send_participant_v1;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::{
    PayloadEvent, classify_u2c_event, reply_id_negotiation_for_u2c_listener_reply,
};
use crate::net::sock_mgr::PreparedReceiverClaimV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ObservedRuntimeStopV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::RuntimeStopSourceV1;
use crate::runtime_support::WorkerBootstrapTokenV1;
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;
use std::mem::ManuallyDrop;
use std::time::{Duration, Instant};

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use]
pub(super) struct UpstreamPacketRunFailureV1(RuntimeFailure);

impl UpstreamPacketRunFailureV1 {
    fn from_runtime_failure(failure: RuntimeFailure) -> Self {
        Self(failure)
    }

    pub(super) fn fatal_static(message: &'static str) -> Self {
        Self(RuntimeFailure::fatal_static(message))
    }
}

impl WorkerPacketRunCausalEvidenceV1 for UpstreamPacketRunFailureV1 {
    fn into_failure(self) -> RuntimeFailure {
        self.0
    }
}

mod finality;
mod forward;
mod pending_reply;
#[cfg(all(test, not(loom), not(miri)))]
mod pending_reply_tests;
mod startup;
mod support;
#[cfg(all(test, not(loom)))]
mod support_allocation_tests {
    use crate::net::packet_transaction::upstream::support::BoundUpstreamStaleAssociationPublicationV1;
    use crate::net::packet_transaction::upstream::support::release_retained_stale_publication_for_allocation_test;
    use crate::net::packet_transaction::upstream::support::retained_stale_publication_for_allocation_test;

    use crate::allocation_test_support::count_allocations;
    use std::sync::Arc;

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-upstream-support-boundupstreamstaleassociationpublication-drop|drop"]
    fn armed_stale_association_publication_allocates_nothing_and_retains_bound_owners() {
        let probe = Arc::new(());
        let owner: BoundUpstreamStaleAssociationPublicationV1 =
            retained_stale_publication_for_allocation_test(Arc::clone(&probe));
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&probe), 2);
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-supplement|upstream-stale-association-normal-terminal-v1"]
    fn normal_stale_association_publication_terminal_is_allocation_free() {
        let probe = Arc::new(());
        let owner = retained_stale_publication_for_allocation_test(Arc::clone(&probe));
        let ((), allocations) = count_allocations(|| {
            release_retained_stale_publication_for_allocation_test(owner);
        });
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&probe), 1);
    }

    #[test]
    #[doc = "pkthere-miri|Upstream stale-association publication ManuallyDrop custody releases its exact retained owner once"]
    fn normal_stale_association_publication_releases_exact_owner_once() {
        let probe = Arc::new(());
        let owner = retained_stale_publication_for_allocation_test(Arc::clone(&probe));
        release_retained_stale_publication_for_allocation_test(owner);
        assert_eq!(Arc::strong_count(&probe), 1);
    }
}
pub(crate) use forward::ObservedRelayTransportPublicationV1;
pub(super) use forward::UpstreamForwardOutcome;
pub(crate) use startup::{
    UpstreamStartupAssemblyV1, UpstreamStartupResourcesV1, assemble_upstream_startup_resources_v1,
};
use support::{
    BoundUpstreamStaleAssociationPublicationV1, drop_stale_upstream_packet,
    handle_upstream_receive_error, handle_upstream_wake_error,
};
pub(crate) struct UpstreamWorkerContext<'a> {
    pub(crate) t_start: Instant,
    pub(crate) cfg: &'a RuntimeConfig,
    pub(crate) worker_id: usize,
    pub(crate) worker_pair_id: usize,
    pub(crate) flow_lane: FlowReaderLane,
    pub(crate) flow_state: &'a WorkerFlowSharedV1,
    pub(crate) stats: &'a mut StatsRecorder,
    pub(crate) exit_code_set: &'a dyn RuntimeStopSourceV1,
}
enum UpstreamIteration {
    Ready(PreparedReceiverClaimV1),
    Continue,
    Stop(ObservedRuntimeStopV1),
}
struct UpstreamLoopState<'manager> {
    active_serving: Option<ManuallyDrop<super::WorkerSendServingPermitV1>>,
    identity: WorkerAuditIdentity,
    send: WorkerSendPublicationParticipantV1,
    worker_command_wake: WorkerCommandWakeRegistrationV1<'manager>,
    stale_association_transitions: Option<StaleAssociationWorkerTransitionV1>,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
    was_locked: bool,
    pending_reply: Option<crate::net::payload::BufferedPayload>,
    receive_readiness_observed: bool,
}

struct UpstreamWorkerResourcesV1<'worker, 'runtime> {
    context: &'worker mut UpstreamWorkerContext<'runtime>,
    state: UpstreamLoopState<'runtime>,
}

#[must_use = "the complete upstream worker must drain its own packet finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct CompleteUpstreamWorkerV1<'worker, 'runtime> {
    resources: Option<ManuallyDrop<UpstreamWorkerResourcesV1<'worker, 'runtime>>>,
}

#[must_use = "the admitted packet must finish through its own worker resources"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct UpstreamPacketTransactionV1<'a, 'context, 'flow, Owner: PacketSendOwnerV1> {
    owned: ManuallyDrop<Option<UpstreamPacketStateV1<'a, 'context, 'flow, Owner>>>,
}

struct UpstreamPacketStateV1<'a, 'context, 'flow, Owner: PacketSendOwnerV1> {
    context: &'a mut UpstreamWorkerContext<'context>,
    handles: &'a WorkerSocketBundleV1,
    send_capability: &'a mut WorkerSendCapabilityV1,
    sequences: SequenceContext<'a>,
    flow_read: FlowTopologyReadPermitV1<'flow>,
    flow_snapshot: PacketFlowSnapshot,
    packet: PacketSendTransactionV1<Owner>,
    trace: PacketTraceId,
    received_at: Instant,
}

impl<Owner: PacketSendOwnerV1> Drop for UpstreamPacketTransactionV1<'_, '_, '_, Owner> {
    #[doc = "pkthere-allocation-owner|upstream-packet-transaction-abandonment|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(16));
        }
    }
}

impl Drop for CompleteUpstreamWorkerV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|complete-upstream-worker-abandonment|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(16));
        }
    }
}
#[cfg(all(test, not(loom), not(miri)))]
mod startup_allocation_tests;

fn initialize_upstream_loop<'manager>(
    context: &mut UpstreamWorkerContext<'manager>,
    startup: UpstreamStartupResourcesV1,
    stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
) -> Result<UpstreamLoopState<'manager>, RuntimeFailure> {
    let worker_command_wake = match context
        .flow_state
        .register_worker_command_wake(context.flow_lane)
    {
        Ok(registration) => registration,
        Err(error) => {
            acknowledge_unavailable_target_input(error);
            let send = startup.into_send();
            if retire_worker_send_participant_v1(send).is_err() {
                publish_process_fatal_static(
                    "failed upstream wake registration could not retire worker send resources",
                );
            }
            retire_rejected_upstream_loop_inputs_v1(
                stale_association_transitions,
                deferred_upstream_control,
                tx_pool_control,
            );
            return Err(RuntimeFailure::fatal_static(
                "could not create ICMP maintenance wake pair",
            ));
        }
    };
    let mut send = startup.into_send();
    if let Err(error) = send.service_initial_publication() {
        acknowledge_unavailable_target_input(error);
        if retire_worker_send_participant_v1(send).is_err() {
            publish_process_fatal_static(
                "failed upstream startup could not retire worker send resources",
            );
        }
        retire_rejected_upstream_loop_inputs_v1(
            stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
        );
        return Err(RuntimeFailure::fatal_static(
            "could not install initial upstream send publication",
        ));
    }
    Ok(UpstreamLoopState {
        active_serving: None,
        identity: WorkerAuditIdentity {
            worker: context.worker_pair_id,
            direction: UpstreamToClient,
        },
        send,
        worker_command_wake,
        stale_association_transitions: Some(StaleAssociationWorkerTransitionV1::new(
            stale_association_transitions,
        )),
        deferred_upstream_control,
        tx_pool_control,
        was_locked: false,
        pending_reply: None,
        receive_readiness_observed: false,
    })
}

fn retire_rejected_upstream_loop_inputs_v1(
    stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
) {
    stale_association_transitions.terminal_release();
    deferred_upstream_control.terminal_release();
    if tx_pool_control.terminal_release().is_err() {
        publish_process_fatal_static(
            "rejected upstream initialization could not retire Tx control ownership",
        );
    }
}

impl CompleteUpstreamWorkerV1<'_, '_> {
    fn prepare_receive(&mut self) -> Result<UpstreamIteration, UpstreamPacketRunFailureV1> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let context = &mut *resources.context;
        let state = &mut resources.state;
        let receiver = &mut state
            .active_serving
            .as_deref_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("upstream preparation lost its serving owner")
            })
            .installed()
            .receiver;
        if let Some(stop) = context.exit_code_set.observe_requested() {
            return Ok(UpstreamIteration::Stop(stop));
        }
        context.stats.maintenance();
        let prepared_receiver = match receiver.prepare_for_flow_admission() {
            Ok(prepared) => prepared,
            Err(error) if descriptor_publication_is_transitioning(&error) => {
                return Ok(UpstreamIteration::Continue);
            }
            Err(..) => {
                publish_process_fatal_static("upstream worker receiver preparation failed");
                return Err(UpstreamPacketRunFailureV1::fatal_static(
                    "upstream worker receiver preparation failed",
                ));
            }
        };
        let topology_read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(
                ReaderCountExhausted | EpochExhausted | TokenExhausted | OwnershipLost
                | ForeignReceipt | AlreadyCommitted | Poisoned,
            ) => {
                publish_process_fatal_static("upstream worker flow admission failed");
                return Err(UpstreamPacketRunFailureV1::fatal_static(
                    "upstream worker flow admission failed",
                ));
            }
            Err(Busy | TimedOut | QueueFull | Shutdown) => {
                return Ok(UpstreamIteration::Continue);
            }
        };
        checkpoint(UPSTREAM_TO_CLIENT, FlowLaneAcquired);
        let flow_snapshot = match context
            .flow_state
            .admission_snapshot_with_read(&topology_read)
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                topology_read.release();
                if error.class().is_fatal() {
                    publish_process_fatal_static(
                        "upstream worker flow publication validation failed",
                    );
                    return Err(UpstreamPacketRunFailureV1::fatal_static(
                        "upstream worker flow publication validation failed",
                    ));
                }
                return Ok(UpstreamIteration::Continue);
            }
        };
        state.was_locked = flow_snapshot.locked;
        if !topology_read.is_current() {
            topology_read.release();
            return Ok(UpstreamIteration::Continue);
        }
        topology_read.release();
        Ok(UpstreamIteration::Ready(prepared_receiver))
    }
}

#[doc = "pkthere-allocation-owner|allocation-hot-worker-support-upstream-free-run-upstream-to-client-thread|hot"]
pub(crate) fn run_upstream_to_client_thread(
    mut context: UpstreamWorkerContext<'_>,
    startup: UpstreamStartupResourcesV1,
    readiness: WorkerBootstrapTokenV1,
    stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
) -> super::WorkerPacketFinalityDrainedV1 {
    let packet_finality_owner = begin_worker_packet_finality();
    let result = run_upstream_to_client_thread_inner(
        &mut context,
        startup,
        readiness,
        stale_association_transitions,
        deferred_upstream_control,
        tx_pool_control,
    );
    terminalize_upstream_run_v1(packet_finality_owner, result)
}

#[cfg(all(test, not(loom), not(miri)))]
fn run_upstream_to_client_thread_weakened_for_test_v1(
    mut context: UpstreamWorkerContext<'_>,
    startup: UpstreamStartupResourcesV1,
    readiness: WorkerBootstrapTokenV1,
    stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
) -> super::WorkerPacketFinalityDrainedV1 {
    let packet_finality_owner = begin_worker_packet_finality();
    let result = run_upstream_to_client_thread_inner(
        &mut context,
        startup,
        readiness,
        stale_association_transitions,
        deferred_upstream_control,
        tx_pool_control,
    );
    terminalize_upstream_run_weakened_for_test_v1(packet_finality_owner, result)
}

#[must_use]
pub(super) enum UpstreamRunTerminalV1 {
    Stopped(ObservedRuntimeStopV1),
    Startup(UpstreamPacketRunFailureV1, WorkerBootstrapTokenV1),
    Serving(UpstreamPacketRunFailureV1),
}

pub(super) fn terminalize_upstream_run_v1(
    packet_finality_owner: WorkerPacketFinalityOwnerV1,
    result: UpstreamRunTerminalV1,
) -> super::WorkerPacketFinalityDrainedV1 {
    match result {
        UpstreamRunTerminalV1::Stopped(_stop) => {
            packet_finality_owner.bind_completed().terminalize()
        }
        UpstreamRunTerminalV1::Serving(failure) => {
            packet_finality_owner.bind_failure(failure).terminalize()
        }
        UpstreamRunTerminalV1::Startup(failure, token) => packet_finality_owner
            .bind_failure(failure)
            .terminalize_startup_failure(token),
    }
}

#[cfg(all(test, not(loom), not(miri)))]
fn terminalize_upstream_run_weakened_for_test_v1(
    packet_finality_owner: WorkerPacketFinalityOwnerV1,
    result: UpstreamRunTerminalV1,
) -> super::WorkerPacketFinalityDrainedV1 {
    if let UpstreamRunTerminalV1::Startup(_, token) = result {
        token.cancel_before_start();
    }
    packet_finality_owner.bind_completed().terminalize()
}

pub(super) use startup::run_upstream_to_client_thread_inner;

#[must_use]
enum UpstreamServingActionV1 {
    Continue,
    WaitForReply,
    WaitForReceive(Instant),
    Stop(ObservedRuntimeStopV1),
}

impl CompleteUpstreamWorkerV1<'_, '_> {
    fn receive_iteration(&mut self) -> Result<UpstreamServingActionV1, UpstreamPacketRunFailureV1> {
        let prepared_receiver = match self.prepare_receive() {
            Ok(UpstreamIteration::Ready(prepared_receiver)) => prepared_receiver,
            Ok(UpstreamIteration::Continue) => return Ok(UpstreamServingActionV1::Continue),
            Ok(UpstreamIteration::Stop(stop)) => return Ok(UpstreamServingActionV1::Stop(stop)),
            Err(failure) => return Err(failure),
        };
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let context = &mut *resources.context;
        let state = &mut resources.state;
        let send_permit = state.active_serving.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream receive lost its own serving permit")
        });
        let cfg = context.cfg;
        let flow_state = context.flow_state;
        let send = send_permit.installed();
        let handles = &mut send.bundle;
        let send_capability = &mut send.primary;
        let c2u_send_capability = send.auxiliary.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream worker lost auxiliary send capability")
        });
        if !std::mem::take(&mut state.receive_readiness_observed) {
            drop(prepared_receiver);
            let deadline = Instant::now()
                .checked_add(super::REGISTERED_INGRESS_WAIT_MAX)
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("upstream readiness wait deadline overflow")
                });
            return Ok(UpstreamServingActionV1::WaitForReceive(deadline));
        }
        let outcome = match poll_receive_with_checkpoint(
            ReceivePacketContext {
                cfg: context.cfg,
                worker_id: context.worker_id,
                flow_lane: context.flow_lane,
                c2u: false,
                socket_leg: SocketLeg::UpstreamFacing,
                proto: handles.route.upstream.parser.protocol(),
                receive_policy: handles.route.upstream.policy,
                stats: context.stats,
                flow_state: context.flow_state,
                wake: state.worker_command_wake.receiver(),
                wait: Duration::ZERO,
                timing_wait: None,
                receive_start_gate: None,
            },
            &mut send.receiver,
            prepared_receiver,
            handles,
        ) {
            Ok(PollReceiveOutcome {
                status: Received,
                outcome,
            }) => outcome,
            Ok(PollReceiveOutcome { status: Wake, .. }) => {
                if let Err(error) = state.worker_command_wake.drain() {
                    return Err(handle_upstream_wake_error(context.stats, error));
                }
                return Ok(UpstreamServingActionV1::Continue);
            }
            Ok(PollReceiveOutcome {
                status: Timeout, ..
            }) => {
                return Ok(UpstreamServingActionV1::Continue);
            }
            Err(error) => {
                handle_upstream_receive_error(context.stats, error)?;
                return Ok(UpstreamServingActionV1::Continue);
            }
        };
        match outcome.into_packet_or_diagnostic() {
            Ok(packet) => {
                let Some(trace) = packet.trace() else {
                    context.stats.invariant_failure(UPSTREAM_TO_CLIENT);
                    packet.bind_no_send(context.stats).terminalize();
                    return Ok(UpstreamServingActionV1::Continue);
                };
                // A stop can become visible after the pre-poll check while the
                // receive syscall is making this packet observable.  Finish the
                // exact receive-buffer/stats owner before leaving the worker;
                // otherwise the receive diagnostic can outlive its terminal
                // disposition at process shutdown.
                if let Some(stop) = context.exit_code_set.observe_requested() {
                    log_packet_disposition(cfg, trace, DropShutdown);
                    packet.bind_no_send(context.stats).terminalize();
                    return Ok(UpstreamServingActionV1::Stop(stop));
                }
                let mut flow_snapshot = packet.flow_snapshot;
                let current_flow_epoch = flow_state.flow_epoch();
                let mut authorized = match packet.into_upstream_authorized(
                    flow_state,
                    handles,
                    current_flow_epoch,
                ) {
                    Authorized(authorized) => authorized,
                    AuthorityTransformRejected(packet) => {
                        drop_stale_upstream_packet(cfg, context.stats, trace);
                        packet.bind_no_send(context.stats).terminalize();
                        return Ok(UpstreamServingActionV1::Continue);
                    }
                };
                state.was_locked = flow_snapshot.locked;
                let (mut packet, flow_read) = {
                    let activation = if flow_snapshot.locked {
                        authorized.bind_session_activation(&send.upstream_sequence)
                    } else {
                        None
                    };
                    let (packet, flow_read) = authorized.into_parts();
                    match activation {
                        Some(activation) => {
                            flow_read.release();
                            let activation_result = match activation {
                                Ok(observation) => consume_session_activated(
                                    context,
                                    &mut state.deferred_upstream_control,
                                    observation,
                                    trace,
                                ),
                                Err(_) => Err(reject_invalid_tx_control_observation(context.stats)),
                            };
                            packet.bind_no_send(context.stats).terminalize();
                            return activation_result.map(|()| UpstreamServingActionV1::Continue);
                        }
                        None => (packet, flow_read),
                    }
                };
                let mut flow_read = Some(flow_read);
                let locked_now = flow_snapshot.locked;
                state.was_locked = locked_now;
                if locked_now {
                    let control_observed_at = validate_tx_control_packet(flow_state, &mut packet);
                    let received_at = packet.received_at;
                    let event = packet.event();
                    if matches!(event, PayloadEvent::SessionControl { .. }) {
                        let control_observation = match control_observed_at {
                            Ok(Some(observation)) => observation,
                            Err(_) => {
                                let failure = reject_invalid_tx_control_observation(context.stats);
                                let read = flow_read.take().unwrap_or_else(|| {
                                    fatal_invariant_or_shutdown_static(
                                        "invalid upstream control lost its flow-read authority",
                                    )
                                });
                                read.release();
                                packet.bind_no_send(context.stats).terminalize();
                                return Err(failure);
                            }
                            Ok(None) => fatal_invariant_or_shutdown_static(
                                "session-control classification lost its receive observation",
                            ),
                        };
                        if let Some(read) = flow_read.take() {
                            read.release();
                        }
                        let consumed = consume_reply_id_ack(
                            UpstreamControlResourcesV1 {
                                context,
                                handles,
                                c2u_send_capability,
                                tx_pool_control: &mut state.tx_pool_control,
                            },
                            ObservedUpstreamControlV1 {
                                event: &event,
                                trace,
                                observation: control_observation,
                            },
                        );
                        match consumed {
                            Ok(true) => {
                                packet.bind_no_send(context.stats).terminalize();
                                return Ok(UpstreamServingActionV1::Continue);
                            }
                            Err(failure) => {
                                packet.bind_no_send(context.stats).terminalize();
                                return Err(failure);
                            }
                            Ok(false) => {}
                        }
                        flow_read = match flow_state.try_topology_read(context.flow_lane) {
                            Ok(read) => Some(read),
                            Err(error) => {
                                let fatal = error.class().is_fatal();
                                if fatal {
                                    publish_process_fatal_static(
                                        "upstream control could not resume stable flow authority",
                                    );
                                }
                                packet.bind_no_send(context.stats).terminalize();
                                if fatal {
                                    return Err(UpstreamPacketRunFailureV1::fatal_static(
                                        "upstream control could not resume stable flow authority",
                                    ));
                                }
                                return Ok(UpstreamServingActionV1::Continue);
                            }
                        };
                        let resumed_read = flow_read.as_ref().unwrap_or_else(|| {
                            fatal_invariant_or_shutdown_static(
                                "upstream control lost its resumed flow authority",
                            )
                        });
                        flow_snapshot = match flow_state.admission_snapshot_with_read(resumed_read)
                        {
                            Ok(snapshot) => {
                                snapshot.for_packet(event.icmp_meta().map(|meta| meta.session_id()))
                            }
                            Err(error) => {
                                let fatal = error.class().is_fatal();
                                if fatal {
                                    publish_process_fatal_static(
                                        "upstream control could not validate flow publication",
                                    );
                                }
                                let read = flow_read.take().unwrap_or_else(|| {
                                fatal_invariant_or_shutdown_static(
                                    "upstream control snapshot failure lost its resumed flow authority",
                                )
                                });
                                read.release();
                                packet.bind_no_send(context.stats).terminalize();
                                if fatal {
                                    return Err(UpstreamPacketRunFailureV1::fatal_static(
                                        "upstream control could not validate flow publication",
                                    ));
                                }
                                return Ok(UpstreamServingActionV1::Continue);
                            }
                        };
                    }
                    if !flow_read.as_ref().is_some_and(|read| read.is_current()) {
                        if let Some(read) = flow_read.take() {
                            read.release();
                        }
                        drop_stale_upstream_packet(cfg, context.stats, trace);
                        packet.bind_no_send(context.stats).terminalize();
                        return Ok(UpstreamServingActionV1::Continue);
                    }
                    let flow_read_owned = flow_read.take().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "upstream forwarding lost its flow-read authority",
                        )
                    });
                    let (packet, outcome) = UpstreamPacketTransactionV1 {
                        owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                            context,
                            handles,
                            send_capability,
                            sequences: SequenceContext::new(
                                &mut send.client_sequence,
                                &mut send.upstream_sequence,
                            ),

                            flow_read: flow_read_owned,
                            flow_snapshot,
                            packet: packet.into_send_transaction(),
                            trace,
                            received_at,
                        })),
                    }
                    .execute();
                    if matches!(outcome, UpstreamForwardOutcome::SubmissionPending) {
                        state.pending_reply =
                            match packet.into_admitted().into_buffered_payload(context.stats) {
                                Ok(payload) => Some(payload),
                                Err(..) => {
                                    return Err(UpstreamPacketRunFailureV1::fatal_static(
                                        "early reply could not retain its complete receive owner",
                                    ));
                                }
                            };
                    } else if let UpstreamForwardOutcome::AssociationStale(stale) = outcome {
                        let payload =
                            match packet.into_admitted().into_buffered_payload(context.stats) {
                                Ok(payload) => payload,
                                Err(..) => {
                                    return Err(UpstreamPacketRunFailureV1::fatal_static(
                                        "upstream stale-association payload transfer failed",
                                    ));
                                }
                            };
                        if let Err(error) = BoundUpstreamStaleAssociationPublicationV1::bind(
                            context,
                            &mut state.stale_association_transitions,
                            send_capability.publication_identity().evidence,
                            flow_snapshot,
                            stale,
                            payload,
                        )
                        .execute()
                        {
                            return Err(UpstreamPacketRunFailureV1::from_runtime_failure(error));
                        }
                    } else {
                        packet.bind_no_send(context.stats).terminalize();
                        if matches!(outcome, UpstreamForwardOutcome::Fatal) {
                            return Err(UpstreamPacketRunFailureV1::fatal_static(
                                "upstream forwarding failed fatally",
                            ));
                        }
                    }
                } else {
                    if let Some(read) = flow_read.take() {
                        read.release();
                    }
                    log_packet_disposition(cfg, trace, DropNoActiveFlow);
                    packet.bind_no_send(context.stats).terminalize();
                }
            }
            Err(diagnostic) => {
                if let Some(diagnostic) = diagnostic {
                    diagnostic.emit(cfg, context.stats);
                }
            }
        }
        Ok(UpstreamServingActionV1::Continue)
    }
}

#[must_use = "the packet-bound reply sequence must be consumed by its exact directional owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum U2cReplySequenceV1 {
    LocallyAdmitted(AdmittedReplySequenceV1),
    RelayedClientOrigin(AdmittedReplySequenceV1),
}

#[must_use = "the prepared upstream packet must finish its exact backend"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct PreparedUpstreamPacketTransactionV1<'a, 'context, 'flow, Owner: PacketSendOwnerV1> {
    owned: ManuallyDrop<Option<PreparedUpstreamPacketStateV1<'a, 'context, 'flow, Owner>>>,
}
struct PreparedUpstreamPacketStateV1<'a, 'context, 'flow, Owner: PacketSendOwnerV1> {
    context: &'a mut UpstreamWorkerContext<'context>,
    handles: &'a WorkerSocketBundleV1,
    send_capability: &'a mut WorkerSendCapabilityV1,
    reply_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    relay_reply_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    permit: StableForwardPermitV1<'flow>,
    packet: PacketSendTransactionV1<Owner>,
    source_id: u16,
    reply_id: Option<ReplyIdNegotiation>,
    trace: PacketTraceId,
    received_at: Instant,
    reply_sequence: Option<U2cReplySequenceV1>,
}
impl<Owner: PacketSendOwnerV1> Drop for PreparedUpstreamPacketTransactionV1<'_, '_, '_, Owner> {
    #[doc = "pkthere-allocation-owner|prepared-upstream-packet-transaction-abandonment|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(16));
        }
    }
}

#[cfg(test)]
mod ack_tests;
#[cfg(all(test, not(miri), not(loom)))]
mod overlap_context;
// These cases execute real sockets and allocation counters. Their native
// capability results are distinct from controlled Loom ownership schedules.
#[cfg(all(test, not(miri), not(loom)))]
mod tests;

#[cfg(all(test, not(miri), not(loom)))]
pub(in crate::net::packet_transaction) use overlap_context::OverlapContext;
