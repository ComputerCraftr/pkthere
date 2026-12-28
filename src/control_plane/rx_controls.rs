use crate::app_runtime::RxControlLaneDimensionV1;
use crate::atomic_core::deferred_spsc_heap_bytes_v1;
use crate::atomic_core::{DeferredSpscConsumerV1, DeferredSpscProducerV1, deferred_spsc_v1};
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Lifecycle;
use crate::deferred_observability::flush_worker_diagnostics_v1;
use crate::deferred_observability::publish_worker_reason;
use crate::diagnostics::PacketTraceId;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::FlowMutationError::Authority;
use crate::flow_state::FlowMutationError::Operation;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedRxCandidateObservationV1;
use crate::flow_state::OwnedRxGenerationObservationV1;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::ResetChallengeIssue::Created;
use crate::flow_state::ResetChallengeIssue::DifferentConflictPending;
use crate::flow_state::ResetChallengeIssue::Reused;
use crate::flow_state::RxCandidateCompletionV1::Complete;
use crate::flow_state::RxCandidateCompletionV1::InitialActivation;
use crate::flow_state::RxCandidateObservationV1;
use crate::flow_state::RxCandidateReplyOwnerV1;
use crate::flow_state::RxGenerationObservationV1;
use crate::flow_state::RxInitialCandidateActivationV1;
use crate::flow_state::RxPromotableCandidateV1;
use crate::net::framing_shim::ICMP_TUNNEL_EXPLICIT_RESET_REQUIRED_LEN;
use crate::net::framing_shim::RejectedFrameEvidence;
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionActivated;
use crate::net::icmp_sequence::WorkerIcmpSequenceSharedV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use crate::stats::StatsRecorder;
use crate::worker_support::PacketContext;
use crate::worker_support::SessionControlSendEvidenceV1;
use crate::worker_support::WorkerSendRouteV1;
use crate::worker_support::execute_rx_control_reply_v1;
use std::sync::Arc;

const RX_CONTROL_CAPACITY: usize = 8;

pub(crate) fn workspace_bytes_v1() -> usize {
    deferred_spsc_heap_bytes_v1::<ResetChallengeRequestV1, RX_CONTROL_CAPACITY>()
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            CandidateRequestV1,
            RX_CONTROL_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            CandidateCompletionRequestV1,
            RX_CONTROL_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            GenerationRequestV1,
            RX_CONTROL_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            PromotionRequestV1,
            RX_CONTROL_CAPACITY,
        >())
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            ControlRxControlResponseV1,
            RX_CONTROL_CAPACITY,
        >())
        .saturating_add(std::mem::size_of::<Option<WorkerRxControlV1>>())
        .saturating_add(std::mem::size_of::<ControlRxControlLaneV1>())
}

#[must_use]
pub(crate) struct WorkerRxControlV1 {
    reset_requests: DeferredSpscProducerV1<ResetChallengeRequestV1, RX_CONTROL_CAPACITY>,
    candidate_requests: DeferredSpscProducerV1<CandidateRequestV1, RX_CONTROL_CAPACITY>,
    candidate_completions:
        DeferredSpscProducerV1<CandidateCompletionRequestV1, RX_CONTROL_CAPACITY>,
    generation_requests: DeferredSpscProducerV1<GenerationRequestV1, RX_CONTROL_CAPACITY>,
    promotion_requests: DeferredSpscProducerV1<PromotionRequestV1, RX_CONTROL_CAPACITY>,
    responses: DeferredSpscConsumerV1<ControlRxControlResponseV1, RX_CONTROL_CAPACITY>,
    promotion_payload: Option<BufferedPayload>,
    wake: super::PendingControlWakeProducerV1,
}

struct ControlRxControlLaneV1 {
    reset_requests: DeferredSpscConsumerV1<ResetChallengeRequestV1, RX_CONTROL_CAPACITY>,
    candidate_requests: DeferredSpscConsumerV1<CandidateRequestV1, RX_CONTROL_CAPACITY>,
    candidate_completions:
        DeferredSpscConsumerV1<CandidateCompletionRequestV1, RX_CONTROL_CAPACITY>,
    generation_requests: DeferredSpscConsumerV1<GenerationRequestV1, RX_CONTROL_CAPACITY>,
    promotion_requests: DeferredSpscConsumerV1<PromotionRequestV1, RX_CONTROL_CAPACITY>,
    responses: DeferredSpscProducerV1<ControlRxControlResponseV1, RX_CONTROL_CAPACITY>,
    pending_candidate: Option<CandidateRequestV1>,
}

#[must_use]
pub(crate) struct RxControlBootstrapV1 {
    workers: Box<[Option<WorkerRxControlV1>]>,
    control: Option<Box<[ControlRxControlLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlRxControlsV1 {
    lanes: Box<[ControlRxControlLaneV1]>,
    next_worker: usize,
    next_kind: usize,
}

impl ControlRxControlsV1 {
    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let mut outstanding = false;
        for mut lane in self.lanes.into_vec() {
            lane.reset_requests.close();
            lane.candidate_requests.close();
            lane.candidate_completions.close();
            lane.generation_requests.close();
            lane.promotion_requests.close();
            lane.responses.terminal_release();
            if let Some(candidate) = lane.pending_candidate.take() {
                let _retained_until_process_exit = std::mem::ManuallyDrop::new(candidate);
                outstanding = true;
            }
        }
        if outstanding {
            Err(RuntimeFailure::fatal_static(
                "Rx-control lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

struct ResetChallengeRequestV1 {
    peer_flow: ClientFlowKey,
    rejected: RejectedFrameEvidence,
    route: WorkerSendRouteV1,
    trace: PacketTraceId,
}

struct CandidateRequestV1 {
    observation: OwnedRxCandidateObservationV1,
    reply: RxControlReplyTaskV1,
}

#[must_use]
struct CandidateCompletionRequestV1 {
    completion: RxCandidateSendCompletionV1,
}

struct GenerationRequestV1 {
    observation: OwnedRxGenerationObservationV1,
    reply: RxControlReplyTaskV1,
}

struct PromotionRequestV1 {
    candidate: RxPromotableCandidateV1,
    route: WorkerSendRouteV1,
    accepted_sequence: u16,
    trace: PacketTraceId,
}

#[must_use]
enum ControlRxControlResponseV1 {
    ResetChallenge(ResetChallengeReplyTaskV1),
    Reply {
        task: RxControlReplyTaskV1,
        candidate_owner: Option<RxCandidateReplyOwnerV1>,
    },
    Activation {
        route: WorkerSendRouteV1,
        activated: SessionActivated,
        trace: PacketTraceId,
    },
    InitialCandidateActivation(RxInitialCandidateActivationV1),
    PromotionRejected,
}

type CandidateExecutionV1 = Result<Option<ControlRxControlResponseV1>, CandidateRequestV1>;

#[must_use]
pub(crate) enum RxControlResponseV1 {
    ResetChallenge {
        task: ResetChallengeReplyTaskV1,
        _reserved: [std::mem::MaybeUninit<u8>;
            std::mem::size_of::<RxActivationResponseV1>()
                - std::mem::size_of::<ResetChallengeReplyTaskV1>()],
    },
    Reply {
        task: RxControlReplyTaskV1,
        _reserved: [std::mem::MaybeUninit<u8>;
            std::mem::size_of::<RxActivationResponseV1>()
                - std::mem::size_of::<RxControlReplyTaskV1>()],
    },
    CandidateReply {
        task: RxCandidateReplySendTaskV1,
        _reserved: [std::mem::MaybeUninit<u8>;
            std::mem::size_of::<RxActivationResponseV1>()
                - std::mem::size_of::<RxCandidateReplySendTaskV1>()],
    },
    Activation(RxActivationResponseV1),
    InitialCandidateActivation {
        activation: RxInitialCandidateActivationV1,
        _reserved: [std::mem::MaybeUninit<u8>;
            std::mem::size_of::<RxActivationResponseV1>()
                - std::mem::size_of::<RxInitialCandidateActivationV1>()],
    },
    PromotionRejected {
        payload: BufferedPayload,
        _reserved: [std::mem::MaybeUninit<u8>;
            std::mem::size_of::<RxActivationResponseV1>() - std::mem::size_of::<BufferedPayload>()],
    },
}

#[must_use]
pub(crate) struct RxActivationResponseV1 {
    pub(crate) route: WorkerSendRouteV1,
    pub(crate) activated: SessionActivated,
    pub(crate) trace: PacketTraceId,
    pub(crate) payload: BufferedPayload,
}

impl RxControlResponseV1 {
    fn reset_challenge(task: ResetChallengeReplyTaskV1) -> Self {
        Self::ResetChallenge {
            task,
            _reserved: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<RxActivationResponseV1>()
                    - std::mem::size_of::<ResetChallengeReplyTaskV1>()],
        }
    }

    fn reply(task: RxControlReplyTaskV1) -> Self {
        Self::Reply {
            task,
            _reserved: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<RxActivationResponseV1>()
                    - std::mem::size_of::<RxControlReplyTaskV1>()],
        }
    }

    fn candidate_reply(task: RxCandidateReplySendTaskV1) -> Self {
        Self::CandidateReply {
            task,
            _reserved: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<RxActivationResponseV1>()
                    - std::mem::size_of::<RxCandidateReplySendTaskV1>()],
        }
    }

    fn initial_candidate_activation(activation: RxInitialCandidateActivationV1) -> Self {
        Self::InitialCandidateActivation {
            activation,
            _reserved: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<RxActivationResponseV1>()
                    - std::mem::size_of::<RxInitialCandidateActivationV1>()],
        }
    }

    fn promotion_rejected(payload: BufferedPayload) -> Self {
        Self::PromotionRejected {
            payload,
            _reserved: [std::mem::MaybeUninit::uninit();
                std::mem::size_of::<RxActivationResponseV1>()
                    - std::mem::size_of::<BufferedPayload>()],
        }
    }
}

#[must_use]
pub(crate) struct ResetChallengeReplyTaskV1 {
    route: WorkerSendRouteV1,
    reset: ResetRequired,
    sequence: u16,
    trace: PacketTraceId,
}

#[must_use]
pub(crate) struct RxControlReplyTaskV1 {
    route: WorkerSendRouteV1,
    icmp: IcmpPayloadMeta,
    trace: PacketTraceId,
}

/// Exact worker-send transaction carrying the candidate owner selected by the
/// control-plane admission that created this reply.  The worker cannot detach
/// the owner or attach a completion from another control send.
#[must_use = "candidate reply send must return its bound completion"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RxCandidateReplySendTaskV1 {
    task: RxControlReplyTaskV1,
    owner: RxCandidateReplyOwnerV1,
}

#[must_use = "bound candidate reply execution must consume its exact worker authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRxCandidateReplyExecutionV1<'execution, 'state, 'stats> {
    task: RxCandidateReplySendTaskV1,
    worker: &'execution mut WorkerRxControlV1,
    context: &'execution mut PacketContext<'state, 'stats>,
    handles: &'execution mut WorkerSocketBundleV1,
}

/// One completed candidate reply transaction.  Its fields remain private so
/// the lane cannot accept a caller-paired owner and disposition.
#[must_use = "candidate reply completion must return to the control plane"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RxCandidateSendCompletionV1 {
    owner: RxCandidateReplyOwnerV1,
    send: SessionControlSendEvidenceV1,
}

impl RxCandidateReplySendTaskV1 {
    pub(crate) fn bind_execution<'execution, 'state, 'stats>(
        self,
        worker: &'execution mut WorkerRxControlV1,
        context: &'execution mut PacketContext<'state, 'stats>,
        handles: &'execution mut WorkerSocketBundleV1,
    ) -> BoundRxCandidateReplyExecutionV1<'execution, 'state, 'stats> {
        BoundRxCandidateReplyExecutionV1 {
            task: self,
            worker,
            context,
            handles,
        }
    }
}

impl BoundRxCandidateReplyExecutionV1<'_, '_, '_> {
    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        let send = execute_rx_control_reply_v1(self.context, self.handles, self.task.task);
        WorkerRxControlV1::publish(
            &mut self.worker.candidate_completions,
            &self.worker.wake,
            CandidateCompletionRequestV1 {
                completion: RxCandidateSendCompletionV1 {
                    owner: self.task.owner,
                    send,
                },
            },
        )
    }
}

fn rx_control_lanes_inner_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RxControlBootstrapV1, RuntimeFailure> {
    let mut workers = Vec::with_capacity(worker_count);
    let mut control = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (reset_producer, reset_consumer) = rx_request_lane_v1()?;
        let (candidate_producer, candidate_consumer) = rx_request_lane_v1()?;
        let (completion_producer, completion_consumer) = rx_request_lane_v1()?;
        let (generation_producer, generation_consumer) = rx_request_lane_v1()?;
        let (promotion_producer, promotion_consumer) = rx_request_lane_v1()?;
        let (response_producer, response_consumer) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create Rx-control response lane")
        })?;
        workers.push(Some(WorkerRxControlV1 {
            reset_requests: reset_producer,
            candidate_requests: candidate_producer,
            candidate_completions: completion_producer,
            generation_requests: generation_producer,
            promotion_requests: promotion_producer,
            responses: response_consumer,
            promotion_payload: None,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlRxControlLaneV1 {
            reset_requests: reset_consumer,
            candidate_requests: candidate_consumer,
            candidate_completions: completion_consumer,
            generation_requests: generation_consumer,
            promotion_requests: promotion_consumer,
            responses: response_producer,
            pending_candidate: None,
        });
    }
    Ok(RxControlBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn rx_control_lanes_from_workspace_v1(
    dimension: RxControlLaneDimensionV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RxControlBootstrapV1, RuntimeFailure> {
    rx_control_lanes_inner_v1(dimension.into_slots()?, wake)
}

#[cfg(test)]
pub(crate) fn rx_control_lanes_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<RxControlBootstrapV1, RuntimeFailure> {
    rx_control_lanes_inner_v1(worker_count, wake)
}

fn rx_request_lane_v1<Request: Send>() -> Result<
    (
        DeferredSpscProducerV1<Request, RX_CONTROL_CAPACITY>,
        DeferredSpscConsumerV1<Request, RX_CONTROL_CAPACITY>,
    ),
    RuntimeFailure,
> {
    deferred_spsc_v1()
        .map_err(|_| RuntimeFailure::fatal_static("could not create typed Rx-control request lane"))
}

impl RxControlReplyTaskV1 {
    pub(crate) const fn new(
        route: WorkerSendRouteV1,
        icmp: IcmpPayloadMeta,
        trace: PacketTraceId,
    ) -> Self {
        Self { route, icmp, trace }
    }

    pub(crate) fn into_parts(self) -> (WorkerSendRouteV1, IcmpPayloadMeta, PacketTraceId) {
        (self.route, self.icmp, self.trace)
    }
}

impl WorkerRxControlV1 {
    pub(crate) fn terminal_release(self) -> Option<BufferedPayload> {
        let Self {
            reset_requests,
            candidate_requests,
            candidate_completions,
            generation_requests,
            promotion_requests,
            responses,
            promotion_payload,
            wake,
        } = self;
        reset_requests.terminal_release();
        candidate_requests.terminal_release();
        candidate_completions.terminal_release();
        generation_requests.terminal_release();
        promotion_requests.terminal_release();
        responses.close();
        wake.terminal_release();
        promotion_payload
    }

    fn publish<Request>(
        producer: &mut DeferredSpscProducerV1<Request, RX_CONTROL_CAPACITY>,
        wake: &super::PendingControlWakeProducerV1,
        request: Request,
    ) -> Result<(), RuntimeFailure> {
        producer.try_push(request).map_err(|error| {
            error.into_value();
            RuntimeFailure::fatal_static("lossless Rx-control lane rejected ownership")
        })?;
        wake.notify();
        Ok(())
    }

    pub(crate) fn publish_candidate(
        &mut self,
        observation: RxCandidateObservationV1<'_>,
        pending: PendingIcmpClientLock,
        trace: PacketTraceId,
        route: WorkerSendRouteV1,
    ) -> Result<(), RuntimeFailure> {
        let observation = observation
            .into_owned(pending, trace)
            .map_err(|_| RuntimeFailure::fatal_static("Rx candidate evidence was incomplete"))?;
        let reply = RxControlReplyTaskV1::new(route, observation.icmp(), trace);
        Self::publish(
            &mut self.candidate_requests,
            &self.wake,
            CandidateRequestV1 { observation, reply },
        )
    }

    pub(crate) fn publish_reset_challenge(
        &mut self,
        peer_flow: ClientFlowKey,
        rejected: RejectedFrameEvidence,
        route: WorkerSendRouteV1,
        trace: PacketTraceId,
    ) -> Result<(), RuntimeFailure> {
        Self::publish(
            &mut self.reset_requests,
            &self.wake,
            ResetChallengeRequestV1 {
                peer_flow,
                rejected,
                route,
                trace,
            },
        )
    }

    pub(crate) fn publish_generation(
        &mut self,
        observation: RxGenerationObservationV1<'_>,
        reply: RxControlReplyTaskV1,
    ) -> Result<(), RuntimeFailure> {
        let request = GenerationRequestV1 {
            observation: observation.into_owned().map_err(|_| {
                RuntimeFailure::fatal_static("Rx generation evidence was incomplete")
            })?,
            reply,
        };
        Self::publish(&mut self.generation_requests, &self.wake, request)
    }

    pub(crate) fn publish_promotion(
        &mut self,
        candidate: RxPromotableCandidateV1,
        route: WorkerSendRouteV1,
        accepted_sequence: u16,
        trace: PacketTraceId,
        payload: BufferedPayload,
        stats: &mut StatsRecorder,
    ) -> Result<(), RuntimeFailure> {
        if self.promotion_payload.is_some() {
            payload.bind_retire_without_send(stats).terminalize();
            return Err(RuntimeFailure::fatal_static(
                "Rx promotion attempted to replace a worker-local packet owner",
            ));
        }
        let request = PromotionRequestV1 {
            candidate,
            route,
            accepted_sequence,
            trace,
        };
        if let Err(error) = self.promotion_requests.try_push(request) {
            error.into_value();
            payload.bind_retire_without_send(stats).terminalize();
            return Err(RuntimeFailure::fatal_static(
                "lossless Rx-promotion lane rejected metadata",
            ));
        }
        self.promotion_payload = Some(payload);
        self.wake.notify();
        Ok(())
    }

    pub(crate) fn try_take_response(
        &mut self,
    ) -> Result<Option<RxControlResponseV1>, RuntimeFailure> {
        let response = self
            .responses
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("Rx-control response lane was corrupted"))?;
        response
            .map(|response| match response {
                ControlRxControlResponseV1::ResetChallenge(task) => {
                    Ok(RxControlResponseV1::reset_challenge(task))
                }
                ControlRxControlResponseV1::Reply {
                    task,
                    candidate_owner: Some(owner),
                } => Ok(RxControlResponseV1::candidate_reply(
                    RxCandidateReplySendTaskV1 { task, owner },
                )),
                ControlRxControlResponseV1::Reply {
                    task,
                    candidate_owner: None,
                } => Ok(RxControlResponseV1::reply(task)),
                ControlRxControlResponseV1::Activation {
                    route,
                    activated,
                    trace,
                } => Ok(RxControlResponseV1::Activation(RxActivationResponseV1 {
                    route,
                    activated,
                    trace,
                    payload: self.take_promotion_payload()?,
                })),
                ControlRxControlResponseV1::InitialCandidateActivation(activation) => Ok(
                    RxControlResponseV1::initial_candidate_activation(activation),
                ),
                ControlRxControlResponseV1::PromotionRejected => Ok(
                    RxControlResponseV1::promotion_rejected(self.take_promotion_payload()?),
                ),
            })
            .transpose()
    }

    fn take_promotion_payload(&mut self) -> Result<BufferedPayload, RuntimeFailure> {
        self.promotion_payload.take().ok_or_else(|| {
            RuntimeFailure::fatal_static("Rx-promotion completion lost its worker-local packet")
        })
    }

    pub(crate) fn finish_for_worker_shutdown(&mut self) -> Option<BufferedPayload> {
        self.promotion_payload.take()
    }
}

impl RxControlBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "Rx-control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        worker: usize,
    ) -> Result<WorkerRxControlV1, RuntimeFailure> {
        self.workers
            .get_mut(worker)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("Rx-control worker endpoint was reused"))
    }

    pub(crate) fn take_control_plane(&mut self) -> Result<ControlRxControlsV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "Rx-control lanes started before worker transfer",
            ));
        }
        Ok(ControlRxControlsV1 {
            lanes: self
                .control
                .take()
                .ok_or_else(|| RuntimeFailure::fatal_static("Rx-control lanes were reused"))?,
            next_worker: 0,
            next_kind: 0,
        })
    }
}

impl ControlRxControlsV1 {
    pub(crate) fn service_one(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &mut super::IcmpSequenceControlOwnersV1,
    ) -> Result<bool, RuntimeFailure> {
        if self.lanes.is_empty() {
            return Ok(false);
        }
        const REQUEST_KIND_COUNT: usize = 5;
        let start_worker = self.next_worker % self.lanes.len();
        let start_kind = self.next_kind % REQUEST_KIND_COUNT;
        for worker_offset in 0..self.lanes.len() {
            let worker = (start_worker + worker_offset) % self.lanes.len();
            let flow = flows
                .get(worker)
                .ok_or_else(|| RuntimeFailure::fatal_static("Rx-control flow is missing"))?;
            let shared = sequences.client_receive_shared(worker)?;
            for kind_offset in 0..REQUEST_KIND_COUNT {
                let kind = (start_kind + kind_offset) % REQUEST_KIND_COUNT;
                let lane = &mut self.lanes[worker];
                let response = match kind {
                    0 => pop_rx_request(&mut lane.reset_requests)?
                        .map(|request| execute_reset_challenge(request, flow)),
                    1 => {
                        let request = lane
                            .pending_candidate
                            .take()
                            .or(pop_rx_request(&mut lane.candidate_requests)?);
                        match request.map(|request| execute_candidate(request, flow, shared)) {
                            Some(Ok(Ok(response))) => Some(Ok(response)),
                            Some(Ok(Err(request))) => {
                                lane.pending_candidate = Some(request);
                                None
                            }
                            Some(Err(error)) => Some(Err(error)),
                            None => None,
                        }
                    }
                    2 => pop_rx_request(&mut lane.candidate_completions)?
                        .map(|request| request.execute(flow, shared)),
                    3 => pop_rx_request(&mut lane.generation_requests)?
                        .map(|request| execute_generation(request, flow)),
                    4 => pop_rx_request(&mut lane.promotion_requests)?
                        .map(|request| execute_promotion(request, flow, shared)),
                    _ => {
                        return Err(RuntimeFailure::fatal_static(
                            "Rx-control request scheduler selected an invalid lane",
                        ));
                    }
                };
                let Some(response) = response else {
                    continue;
                };
                if let Some(response) = response?
                    && let Err(error) = lane.responses.try_push(response)
                {
                    let rejected_response = error.into_value();
                    drop(rejected_response);
                    return Err(RuntimeFailure::fatal_static(
                        "reserved Rx-control response lane rejected ownership",
                    ));
                }
                self.next_worker = (worker + 1) % self.lanes.len();
                self.next_kind = (kind + 1) % REQUEST_KIND_COUNT;
                return Ok(true);
            }
        }
        self.next_worker = (start_worker + 1) % self.lanes.len();
        self.next_kind = (start_kind + 1) % REQUEST_KIND_COUNT;
        Ok(false)
    }
}

fn pop_rx_request<Request>(
    consumer: &mut DeferredSpscConsumerV1<Request, RX_CONTROL_CAPACITY>,
) -> Result<Option<Request>, RuntimeFailure> {
    consumer
        .try_pop()
        .map_err(|_| RuntimeFailure::fatal_static("typed Rx-control request lane was corrupted"))
}

fn execute_reset_challenge(
    request: ResetChallengeRequestV1,
    flow: &Arc<FlowRuntimeStateV1>,
) -> Result<Option<ControlRxControlResponseV1>, RuntimeFailure> {
    let ResetChallengeRequestV1 {
        peer_flow,
        rejected,
        route,
        trace,
    } = request;
    let response_bytes = u32::try_from(ICMP_TUNNEL_EXPLICIT_RESET_REQUIRED_LEN)
        .map_err(|_| RuntimeFailure::fatal_static("reset challenge length overflow"))?;
    let Some(issued) = flow
        .issue_client_reset_challenge_control_plane(peer_flow, rejected, response_bytes)
        .map_err(|_| RuntimeFailure::fatal_static("client reset challenge failed"))?
    else {
        return Ok(None);
    };
    let challenge = match issued {
        Created(challenge) | Reused(challenge) => challenge,
        DifferentConflictPending => return Ok(None),
    };
    Ok(Some(ControlRxControlResponseV1::ResetChallenge(
        ResetChallengeReplyTaskV1 {
            route,
            reset: ResetRequired::for_evidence(
                rejected,
                challenge.receiver_generation,
                challenge.challenge,
            ),
            sequence: rejected.sequence(),
            trace,
        },
    )))
}

fn execute_candidate(
    request: CandidateRequestV1,
    flow: &Arc<FlowRuntimeStateV1>,
    shared: &WorkerIcmpSequenceSharedV1,
) -> Result<CandidateExecutionV1, RuntimeFailure> {
    match request.observation.try_execute_control_plane(flow, shared) {
        Ok(Ok(outcome)) => Ok(Ok(Some(ControlRxControlResponseV1::Reply {
            task: request.reply,
            candidate_owner: Some(outcome.reply_owner),
        }))),
        Ok(Err(observation)) => Ok(Err(CandidateRequestV1 {
            observation,
            reply: request.reply,
        })),
        Err(Operation(_)) => Ok(Ok(None)),
        Err(Authority(error)) => {
            publish_worker_reason(Error, Lifecycle, [101, error.diagnostic_code(), 0, 0])
                .discard_observational();
            flush_worker_diagnostics_v1();
            Err(RuntimeFailure::fatal_static(
                "Rx candidate admission violated flow ownership",
            ))
        }
    }
}

impl CandidateCompletionRequestV1 {
    fn execute(
        self,
        flow: &Arc<FlowRuntimeStateV1>,
        shared: &WorkerIcmpSequenceSharedV1,
    ) -> Result<Option<ControlRxControlResponseV1>, RuntimeFailure> {
        let completion = self
            .completion
            .owner
            .complete_control_plane(flow, shared, self.completion.send)
            .map_err(|_| RuntimeFailure::fatal_static("Rx candidate completion failed"))?;
        Ok(match completion {
            Complete => None,
            InitialActivation(activation) => Some(
                ControlRxControlResponseV1::InitialCandidateActivation(activation),
            ),
        })
    }
}

fn execute_generation(
    request: GenerationRequestV1,
    flow: &Arc<FlowRuntimeStateV1>,
) -> Result<Option<ControlRxControlResponseV1>, RuntimeFailure> {
    let authorized = request
        .observation
        .execute_control_plane(flow)
        .map_err(|_| RuntimeFailure::fatal_static("Rx generation authorization failed"))?;
    Ok(authorized.then_some(ControlRxControlResponseV1::Reply {
        task: request.reply,
        candidate_owner: None,
    }))
}

fn execute_promotion(
    request: PromotionRequestV1,
    flow: &Arc<FlowRuntimeStateV1>,
    shared: &WorkerIcmpSequenceSharedV1,
) -> Result<Option<ControlRxControlResponseV1>, RuntimeFailure> {
    let activated = request
        .candidate
        .execute_control_plane(flow, shared)
        .map_err(|_| RuntimeFailure::fatal_static("Rx session promotion failed"))?;
    Ok(Some(match activated {
        Some(key) => ControlRxControlResponseV1::Activation {
            route: request.route,
            activated: SessionActivated::new(key, request.accepted_sequence),
            trace: request.trace,
        },
        None => ControlRxControlResponseV1::PromotionRejected,
    }))
}

impl ResetChallengeReplyTaskV1 {
    pub(crate) fn into_parts(self) -> (WorkerSendRouteV1, ResetRequired, u16, PacketTraceId) {
        (self.route, self.reset, self.sequence, self.trace)
    }
}

#[cfg(test)]
mod tests;
