use crate::app_runtime::{ClientFlowLaneDimensionV1, StaleAssociationLaneDimensionV1};
use crate::atomic_core::deferred_spsc_heap_bytes_v1;
use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1, deferred_spsc_v1,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::PendingIcmpClientLock;
use crate::net::framing_shim::SessionId;
use crate::net::payload::BufferedPayload;
use crate::net::payload::IcmpPayloadMeta;
use crate::runtime_support::RuntimeFailure;
use crate::worker_support::AdmittedPacketIdentityV1;
use std::sync::Arc;

const TRANSITION_LANE_CAPACITY: usize = 1;

// A rejected publication always consumes the returned request before handing
// the exact ready lane back to its worker. Keep that finality core singular
// across the two metadata-only transition protocols.
macro_rules! impl_rejected_worker_transition_terminal_v1 {
    ($rejected:ty, $ready:ty) => {
        impl $rejected {
            pub(crate) fn terminalize(self) -> $ready {
                drop(self.request);
                self.ready
            }
        }
    };
}

pub(crate) fn client_flow_workspace_bytes_v1() -> usize {
    deferred_spsc_heap_bytes_v1::<ClientFlowTransitionRequestV1, TRANSITION_LANE_CAPACITY>()
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            ClientFlowTransitionCompletionV1,
            TRANSITION_LANE_CAPACITY,
        >())
        .saturating_add(std::mem::size_of::<Option<WorkerClientFlowTransitionReadyV1>>())
        .saturating_add(std::mem::size_of::<ControlClientFlowTransitionLaneV1>())
}

pub(crate) fn stale_association_workspace_bytes_v1() -> usize {
    deferred_spsc_heap_bytes_v1::<StaleAssociationTransitionRequestV1, TRANSITION_LANE_CAPACITY>()
        .saturating_add(deferred_spsc_heap_bytes_v1::<
            StaleAssociationTransitionCompletionV1,
            TRANSITION_LANE_CAPACITY,
        >())
        .saturating_add(std::mem::size_of::<
            Option<WorkerStaleAssociationTransitionReadyV1>,
        >())
        .saturating_add(std::mem::size_of::<ControlStaleAssociationTransitionLaneV1>())
}

/// Metadata-only first-packet request. The worker retains packet storage and
/// its stats-finality owner until the completion arrives.
#[must_use = "a client-flow request must be published or explicitly rejected"]
pub(crate) struct ClientFlowTransitionRequestV1 {
    pub(crate) source: LogicalEndpoint,
    pub(crate) candidate: PendingIcmpClientLock,
    pub(crate) worker_pair: usize,
    pub(crate) initial: Option<IcmpPayloadMeta>,
    pub(super) packet_identity: AdmittedPacketIdentityV1,
}

pub(crate) enum ClientFlowTransitionCompletionV1 {
    Activated(AdmittedPacketIdentityV1),
    Rejected,
}

#[must_use]
pub(crate) struct WorkerClientFlowTransitionReadyV1 {
    requests: DeferredSpscProducerV1<ClientFlowTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions: DeferredSpscConsumerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

#[must_use = "a published client-flow transition must be polled to completion"]
pub(crate) struct WorkerClientFlowTransitionPendingV1 {
    requests: DeferredSpscProducerV1<ClientFlowTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions: DeferredSpscConsumerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

#[must_use = "the exact client-flow publication result must be consumed"]
pub(crate) enum WorkerClientFlowTransitionBeginV1 {
    Published {
        pending: WorkerClientFlowTransitionPendingV1,
        _request_width:
            [std::mem::MaybeUninit<u8>; std::mem::size_of::<ClientFlowTransitionRequestV1>()],
    },
    Rejected(RejectedWorkerClientFlowTransitionV1),
}

#[must_use = "the rejected client-flow request must terminalize with its exact lane owner"]
pub(crate) struct RejectedWorkerClientFlowTransitionV1 {
    ready: WorkerClientFlowTransitionReadyV1,
    request: ClientFlowTransitionRequestV1,
}

#[must_use = "client-flow transition progress must be retained or terminally processed"]
pub(crate) enum WorkerClientFlowTransitionProgressV1 {
    Pending(WorkerClientFlowTransitionPendingV1),
    Complete {
        ready: WorkerClientFlowTransitionReadyV1,
        result: ClientFlowTransitionCompletionV1,
    },
}

struct ControlClientFlowTransitionLaneV1 {
    requests: DeferredSpscConsumerV1<ClientFlowTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions:
        Option<DeferredSpscProducerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>>,
}

#[must_use]
pub(crate) struct ClientFlowTransitionBootstrapV1 {
    workers: Box<[Option<WorkerClientFlowTransitionReadyV1>]>,
    control: Option<Box<[ControlClientFlowTransitionLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlClientFlowTransitionsV1 {
    lanes: Box<[ControlClientFlowTransitionLaneV1]>,
    next: usize,
    retry: Option<OwnedClientFlowTransitionV1>,
}

#[must_use]
pub(crate) struct OwnedClientFlowTransitionV1 {
    pub(super) flow_index: usize,
    pub(super) request: ClientFlowTransitionRequestV1,
    pub(super) authority: OwnedClientFlowAuthorityV1,
    pub(super) completion: ClientFlowCompletionPermitV1,
}

pub(super) enum OwnedClientFlowAuthorityV1 {
    Fresh {
        _reserved:
            [std::mem::MaybeUninit<u8>; std::mem::size_of::<ClientFlowTransactionV1<'static>>()],
    },
    Reserved(ClientFlowTransactionV1<'static>),
}

#[must_use = "the exact client-flow completion lane must terminalize once"]
pub(super) struct ClientFlowCompletionPermitV1 {
    pub(super) flow_index: usize,
    pub(super) completion:
        DeferredSpscProducerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
}

#[must_use = "the completed client-flow lane must return to its control owner"]
pub(super) struct CompletedClientFlowLaneV1 {
    pub(super) flow_index: usize,
    pub(super) completion:
        DeferredSpscProducerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
}

/// Metadata-only retry request created after a managed send reports
/// `AssociationStale`. The worker retains the unique packet owner.
#[must_use = "a stale-association request must be published or returned"]
pub(crate) struct StaleAssociationTransitionRequestV1 {
    pub(crate) worker_pair: usize,
    pub(crate) c2u: bool,
    pub(crate) expected_association_epoch: u64,
    pub(crate) expected_evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
    pub(crate) expected_flow: PacketFlowSnapshot,
    pub(crate) session: Option<SessionId>,
}

#[must_use]
pub(crate) enum StaleAssociationTransitionCompletionV1 {
    Recovered,
    Rejected,
}

#[must_use]
pub(crate) struct WorkerStaleAssociationTransitionReadyV1 {
    requests: DeferredSpscProducerV1<StaleAssociationTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions:
        DeferredSpscConsumerV1<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

#[must_use = "a stale-association transition must be polled to completion"]
pub(crate) struct WorkerStaleAssociationTransitionPendingV1 {
    requests: DeferredSpscProducerV1<StaleAssociationTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions:
        DeferredSpscConsumerV1<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    wake: super::PendingControlWakeProducerV1,
}

macro_rules! impl_worker_transition_terminal_release_v1 {
    ($owner:ty) => {
        impl $owner {
            /// Consumes the worker-local lane at orderly worker shutdown.
            /// Armed `Drop` remains the panic-abandonment path and deliberately
            /// does not enter these endpoint close protocols.
            pub(crate) fn terminal_release(self) {
                let Self {
                    requests,
                    completions,
                    wake,
                } = self;
                requests.terminal_release();
                completions.close();
                wake.terminal_release();
            }
        }
    };
}

impl_worker_transition_terminal_release_v1!(WorkerClientFlowTransitionReadyV1);
impl_worker_transition_terminal_release_v1!(WorkerClientFlowTransitionPendingV1);
impl_worker_transition_terminal_release_v1!(WorkerStaleAssociationTransitionReadyV1);
impl_worker_transition_terminal_release_v1!(WorkerStaleAssociationTransitionPendingV1);

#[must_use = "the exact stale-association publication result must be consumed"]
pub(crate) enum WorkerStaleAssociationTransitionBeginV1 {
    Published {
        pending: WorkerStaleAssociationTransitionPendingV1,
        _request_width:
            [std::mem::MaybeUninit<u8>; std::mem::size_of::<StaleAssociationTransitionRequestV1>()],
    },
    Busy(RejectedWorkerStaleAssociationTransitionV1),
    Failed(FailedWorkerStaleAssociationTransitionV1),
}

#[must_use = "the rejected stale-association request must terminalize with its exact lane owner"]
pub(crate) struct RejectedWorkerStaleAssociationTransitionV1 {
    ready: WorkerStaleAssociationTransitionReadyV1,
    request: StaleAssociationTransitionRequestV1,
}

#[must_use = "the failed stale-association publication must terminalize its exact lane owner"]
pub(crate) struct FailedWorkerStaleAssociationTransitionV1 {
    ready: WorkerStaleAssociationTransitionReadyV1,
    request: StaleAssociationTransitionRequestV1,
    failure: RuntimeFailure,
}

#[must_use = "stale-association progress must be retained or terminally processed"]
pub(crate) enum WorkerStaleAssociationTransitionProgressV1 {
    Pending(WorkerStaleAssociationTransitionPendingV1),
    Complete {
        ready: WorkerStaleAssociationTransitionReadyV1,
        result: StaleAssociationTransitionCompletionV1,
    },
}

struct ControlStaleAssociationTransitionLaneV1 {
    requests: DeferredSpscConsumerV1<StaleAssociationTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    completions: Option<
        DeferredSpscProducerV1<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    >,
}

#[must_use]
pub(crate) struct StaleAssociationTransitionBootstrapV1 {
    workers: Box<[Option<WorkerStaleAssociationTransitionReadyV1>]>,
    control: Option<Box<[ControlStaleAssociationTransitionLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlStaleAssociationTransitionsV1 {
    lanes: Box<[ControlStaleAssociationTransitionLaneV1]>,
    next: usize,
}

impl ControlClientFlowTransitionsV1 {
    #[cfg(all(test, not(miri)))]
    pub(super) fn empty_for_publication_test() -> Self {
        Self {
            lanes: Box::new([]),
            next: 0,
            retry: None,
        }
    }

    pub(crate) fn terminal_release(mut self) -> Result<(), RuntimeFailure> {
        let retry = self.retry.take();
        let retry_missing = retry.is_some();
        let _retry_retained_until_process_exit = retry.map(std::mem::ManuallyDrop::new);
        let mut completion_missing = false;
        for mut lane in self.lanes.into_vec() {
            lane.requests.close();
            if let Some(completion) = lane.completions.take() {
                completion.terminal_release();
            } else {
                completion_missing = true;
            }
        }
        if retry_missing || completion_missing {
            Err(RuntimeFailure::fatal_static(
                "client-flow transition lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

impl ControlStaleAssociationTransitionsV1 {
    pub(crate) fn terminal_release(self) -> Result<(), RuntimeFailure> {
        let mut completion_missing = false;
        for mut lane in self.lanes.into_vec() {
            lane.requests.close();
            if let Some(completion) = lane.completions.take() {
                completion.terminal_release();
            } else {
                completion_missing = true;
            }
        }
        if completion_missing {
            Err(RuntimeFailure::fatal_static(
                "stale-association lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

#[must_use]
pub(crate) struct OwnedStaleAssociationTransitionV1 {
    pub(super) request: StaleAssociationTransitionRequestV1,
    pub(super) completion: StaleAssociationCompletionPermitV1,
}

#[must_use = "the exact stale-association completion lane must terminalize once"]
pub(super) struct StaleAssociationCompletionPermitV1 {
    pub(super) worker_index: usize,
    pub(super) completion:
        DeferredSpscProducerV1<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
}

#[must_use = "the completed stale-association lane must return to its control owner"]
pub(super) struct CompletedStaleAssociationLaneV1 {
    pub(super) worker_index: usize,
    pub(super) completion:
        DeferredSpscProducerV1<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
}

pub(crate) use crate::net::icmp_sequence::UpstreamHandshakeCommitRequestV1;

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedHandshakeTransitionV1 {
    pub(crate) flow_index: usize,
    pub(crate) request: UpstreamHandshakeCommitRequestV1,
}

pub(super) const fn owned_handshake_transition_v1(
    flow_index: usize,
    request: UpstreamHandshakeCommitRequestV1,
) -> OwnedHandshakeTransitionV1 {
    OwnedHandshakeTransitionV1 {
        flow_index,
        request,
    }
}

fn client_flow_transition_lanes_inner_v1(
    capacity: usize,
    flows: &[Arc<FlowRuntimeStateV1>],
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ClientFlowTransitionBootstrapV1, RuntimeFailure> {
    let mut workers = Vec::with_capacity(capacity);
    let mut control = Vec::with_capacity(capacity);
    for _ in flows {
        let (request_tx, request_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create client-flow request lane")
        })?;
        let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create client-flow completion lane")
        })?;
        workers.push(Some(WorkerClientFlowTransitionReadyV1 {
            requests: request_tx,
            completions: completion_rx,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlClientFlowTransitionLaneV1 {
            requests: request_rx,
            completions: Some(completion_tx),
        });
    }
    Ok(ClientFlowTransitionBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn client_flow_transition_lanes_from_workspace_v1(
    dimension: ClientFlowLaneDimensionV1,
    flows: &[Arc<FlowRuntimeStateV1>],
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ClientFlowTransitionBootstrapV1, RuntimeFailure> {
    let capacity = dimension.into_slots()?;
    if flows.len() != capacity {
        return Err(RuntimeFailure::fatal_static(
            "client-flow lane count differs from checked workspace capacity",
        ));
    }
    client_flow_transition_lanes_inner_v1(capacity, flows, wake)
}

#[cfg(test)]
pub(crate) fn client_flow_transition_lanes_v1(
    flows: &[Arc<FlowRuntimeStateV1>],
    wake: &super::PendingControlWakeProducerV1,
) -> Result<ClientFlowTransitionBootstrapV1, RuntimeFailure> {
    client_flow_transition_lanes_inner_v1(flows.len(), flows, wake)
}

#[cfg(test)]
#[must_use = "the complete client-flow test lane must be terminally consumed"]
pub(crate) struct ClientFlowWorkerLaneTestOutcomeV1 {
    pub(crate) ready: WorkerClientFlowTransitionReadyV1,
    pub(crate) request_consumer:
        DeferredSpscConsumerV1<ClientFlowTransitionRequestV1, TRANSITION_LANE_CAPACITY>,
    pub(crate) completion_producer:
        DeferredSpscProducerV1<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>,
    pub(crate) wake_consumer: super::PendingControlWakeConsumerV1,
}

#[cfg(test)]
pub(crate) fn client_flow_worker_lane_for_normal_terminal_test()
-> Result<ClientFlowWorkerLaneTestOutcomeV1, RuntimeFailure> {
    let (request_tx, request_rx) = deferred_spsc_v1().map_err(|_| {
        RuntimeFailure::fatal_static("could not create client-flow test request lane")
    })?;
    let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
        RuntimeFailure::fatal_static("could not create client-flow test completion lane")
    })?;
    let (wake, wake_consumer) = super::pending_control_wake_v1();
    Ok(ClientFlowWorkerLaneTestOutcomeV1 {
        ready: WorkerClientFlowTransitionReadyV1 {
            requests: request_tx,
            completions: completion_rx,
            wake,
        },
        request_consumer: request_rx,
        completion_producer: completion_tx,
        wake_consumer,
    })
}

fn stale_association_transition_lanes_inner_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<StaleAssociationTransitionBootstrapV1, RuntimeFailure> {
    let mut workers = Vec::with_capacity(worker_count);
    let mut control = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (request_tx, request_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create stale-association request lane")
        })?;
        let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create stale-association completion lane")
        })?;
        workers.push(Some(WorkerStaleAssociationTransitionReadyV1 {
            requests: request_tx,
            completions: completion_rx,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlStaleAssociationTransitionLaneV1 {
            requests: request_rx,
            completions: Some(completion_tx),
        });
    }
    Ok(StaleAssociationTransitionBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn stale_association_transition_lanes_from_workspace_v1(
    dimension: StaleAssociationLaneDimensionV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<StaleAssociationTransitionBootstrapV1, RuntimeFailure> {
    stale_association_transition_lanes_inner_v1(dimension.into_slots()?, wake)
}

#[cfg(test)]
pub(crate) fn stale_association_transition_lanes_v1(
    worker_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<StaleAssociationTransitionBootstrapV1, RuntimeFailure> {
    stale_association_transition_lanes_inner_v1(worker_count, wake)
}

impl StaleAssociationTransitionRequestV1 {
    pub(crate) fn new(
        worker_pair: usize,
        c2u: bool,
        expected_association_epoch: u64,
        expected_evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
        expected_flow: PacketFlowSnapshot,
        payload: &BufferedPayload,
    ) -> Self {
        Self {
            worker_pair,
            c2u,
            expected_association_epoch,
            expected_evidence,
            expected_flow,
            session: payload
                .as_event()
                .icmp_meta()
                .map(|metadata| metadata.session_id()),
        }
    }
}

impl WorkerStaleAssociationTransitionReadyV1 {
    pub(crate) fn begin(
        self,
        request: StaleAssociationTransitionRequestV1,
    ) -> WorkerStaleAssociationTransitionBeginV1 {
        let Self {
            mut requests,
            completions,
            wake,
        } = self;
        match requests.try_push(request) {
            Ok(()) => {
                wake.notify();
                WorkerStaleAssociationTransitionBeginV1::Published {
                    pending: WorkerStaleAssociationTransitionPendingV1 {
                        requests,
                        completions,
                        wake,
                    },
                    _request_width: [std::mem::MaybeUninit::uninit();
                        std::mem::size_of::<StaleAssociationTransitionRequestV1>()],
                }
            }
            Err(error) => {
                let (request, failure) = match error {
                    DeferredSpscPushErrorV1::Full(request) => (request, None),
                    DeferredSpscPushErrorV1::ConsumerClosed(request) => (
                        request,
                        Some(RuntimeFailure::fatal_static(
                            "stale-association request consumer was closed",
                        )),
                    ),
                    DeferredSpscPushErrorV1::CursorExhausted(request) => (
                        request,
                        Some(RuntimeFailure::fatal_static(
                            "stale-association request cursor was exhausted",
                        )),
                    ),
                    DeferredSpscPushErrorV1::Corrupted(request) => (
                        request,
                        Some(RuntimeFailure::fatal_static(
                            "stale-association request lane was corrupted",
                        )),
                    ),
                };
                let ready = Self {
                    requests,
                    completions,
                    wake,
                };
                if let Some(failure) = failure {
                    WorkerStaleAssociationTransitionBeginV1::Failed(
                        FailedWorkerStaleAssociationTransitionV1 {
                            ready,
                            request,
                            failure,
                        },
                    )
                } else {
                    WorkerStaleAssociationTransitionBeginV1::Busy(
                        RejectedWorkerStaleAssociationTransitionV1 { ready, request },
                    )
                }
            }
        }
    }
}

impl_rejected_worker_transition_terminal_v1!(
    RejectedWorkerStaleAssociationTransitionV1,
    WorkerStaleAssociationTransitionReadyV1
);

impl FailedWorkerStaleAssociationTransitionV1 {
    pub(crate) fn terminalize(self) -> RuntimeFailure {
        drop(self.request);
        self.ready.terminal_release();
        self.failure
    }
}

impl WorkerStaleAssociationTransitionPendingV1 {
    pub(crate) fn try_complete(
        self,
    ) -> Result<WorkerStaleAssociationTransitionProgressV1, RuntimeFailure> {
        let Self {
            requests,
            mut completions,
            wake,
        } = self;
        let completion = match completions.try_pop() {
            Ok(completion) => completion,
            Err(_) => {
                Self {
                    requests,
                    completions,
                    wake,
                }
                .terminal_release();
                return Err(RuntimeFailure::fatal_static(
                    "stale-association completion lane was corrupted",
                ));
            }
        };
        let Some(completion) = completion else {
            return Ok(WorkerStaleAssociationTransitionProgressV1::Pending(Self {
                requests,
                completions,
                wake,
            }));
        };
        Ok(WorkerStaleAssociationTransitionProgressV1::Complete {
            ready: WorkerStaleAssociationTransitionReadyV1 {
                requests,
                completions,
                wake,
            },
            result: completion,
        })
    }
}

impl StaleAssociationTransitionBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "stale-association control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        worker: usize,
    ) -> Result<WorkerStaleAssociationTransitionReadyV1, RuntimeFailure> {
        self.workers
            .get_mut(worker)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("stale-association worker lane was reused"))
    }

    pub(crate) fn take_control_plane(
        &mut self,
    ) -> Result<ControlStaleAssociationTransitionsV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "stale-association control lanes started before worker transfer",
            ));
        }
        Ok(ControlStaleAssociationTransitionsV1 {
            lanes: self.control.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("stale-association control lanes were reused")
            })?,
            next: 0,
        })
    }
}

impl ControlStaleAssociationTransitionsV1 {
    pub(crate) fn try_take_one(
        &mut self,
    ) -> Result<Option<OwnedStaleAssociationTransitionV1>, RuntimeFailure> {
        if self.lanes.is_empty() {
            return Ok(None);
        }
        let start = self.next % self.lanes.len();
        for offset in 0..self.lanes.len() {
            let worker_index = (start + offset) % self.lanes.len();
            match self.lanes[worker_index].requests.try_pop() {
                Ok(Some(request)) => {
                    let completion =
                        self.lanes[worker_index].completions.take().ok_or_else(|| {
                            RuntimeFailure::fatal_static(
                                "stale-association lane overlapped an owned transition",
                            )
                        })?;
                    self.next = (worker_index + 1) % self.lanes.len();
                    return Ok(Some(OwnedStaleAssociationTransitionV1 {
                        request,
                        completion: StaleAssociationCompletionPermitV1 {
                            worker_index,
                            completion,
                        },
                    }));
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(RuntimeFailure::fatal_static(
                        "stale-association request lane was corrupted",
                    ));
                }
            }
        }
        self.next = (start + 1) % self.lanes.len();
        Ok(None)
    }

    pub(super) fn restore_completed(
        &mut self,
        completed: CompletedStaleAssociationLaneV1,
    ) -> Result<(), RuntimeFailure> {
        let lane = self.lanes.get_mut(completed.worker_index).ok_or_else(|| {
            RuntimeFailure::fatal_static(
                "stale-association completion referenced an unknown worker",
            )
        })?;
        if lane.completions.replace(completed.completion).is_some() {
            return Err(RuntimeFailure::fatal_static(
                "stale-association completion returned to an occupied lane",
            ));
        }
        Ok(())
    }
}

impl ClientFlowTransitionRequestV1 {
    pub(crate) fn new(
        source: LogicalEndpoint,
        candidate: PendingIcmpClientLock,
        worker_pair: usize,
        payload: &BufferedPayload,
        packet_identity: AdmittedPacketIdentityV1,
    ) -> Self {
        Self {
            source,
            candidate,
            worker_pair,
            initial: payload.as_event().icmp_meta().copied(),
            packet_identity,
        }
    }
}

impl WorkerClientFlowTransitionReadyV1 {
    pub(crate) fn begin(
        self,
        request: ClientFlowTransitionRequestV1,
    ) -> WorkerClientFlowTransitionBeginV1 {
        let Self {
            mut requests,
            completions,
            wake,
        } = self;
        match requests.try_push(request) {
            Ok(()) => {
                wake.notify();
                WorkerClientFlowTransitionBeginV1::Published {
                    pending: WorkerClientFlowTransitionPendingV1 {
                        requests,
                        completions,
                        wake,
                    },
                    _request_width: [std::mem::MaybeUninit::uninit();
                        std::mem::size_of::<ClientFlowTransitionRequestV1>()],
                }
            }
            Err(error) => {
                let request = match error {
                    DeferredSpscPushErrorV1::Full(request)
                    | DeferredSpscPushErrorV1::ConsumerClosed(request)
                    | DeferredSpscPushErrorV1::CursorExhausted(request)
                    | DeferredSpscPushErrorV1::Corrupted(request) => request,
                };
                WorkerClientFlowTransitionBeginV1::Rejected(RejectedWorkerClientFlowTransitionV1 {
                    ready: WorkerClientFlowTransitionReadyV1 {
                        requests,
                        completions,
                        wake,
                    },
                    request,
                })
            }
        }
    }
}

impl_rejected_worker_transition_terminal_v1!(
    RejectedWorkerClientFlowTransitionV1,
    WorkerClientFlowTransitionReadyV1
);

impl WorkerClientFlowTransitionPendingV1 {
    pub(crate) fn try_complete(
        self,
    ) -> Result<WorkerClientFlowTransitionProgressV1, RuntimeFailure> {
        let Self {
            requests,
            mut completions,
            wake,
        } = self;
        let Some(result) = completions.try_pop().map_err(|_| {
            RuntimeFailure::fatal_static("client-flow completion lane was corrupted")
        })?
        else {
            return Ok(WorkerClientFlowTransitionProgressV1::Pending(Self {
                requests,
                completions,
                wake,
            }));
        };
        Ok(WorkerClientFlowTransitionProgressV1::Complete {
            ready: WorkerClientFlowTransitionReadyV1 {
                requests,
                completions,
                wake,
            },
            result,
        })
    }
}

impl ClientFlowTransitionBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "client-flow control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        flow: usize,
    ) -> Result<WorkerClientFlowTransitionReadyV1, RuntimeFailure> {
        self.workers
            .get_mut(flow)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("client-flow transition worker was reused"))
    }

    pub(crate) fn take_control_plane(
        &mut self,
    ) -> Result<ControlClientFlowTransitionsV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "client-flow control lanes started before worker ownership transfer",
            ));
        }
        Ok(ControlClientFlowTransitionsV1 {
            lanes: self.control.take().ok_or_else(|| {
                RuntimeFailure::fatal_static("client-flow control lanes were reused")
            })?,
            next: 0,
            retry: None,
        })
    }
}

impl ControlClientFlowTransitionsV1 {
    pub(crate) fn try_take_one(
        &mut self,
    ) -> Result<Option<OwnedClientFlowTransitionV1>, RuntimeFailure> {
        if self.retry.is_some() {
            return Ok(self.retry.take());
        }
        if self.lanes.is_empty() {
            return Ok(None);
        }
        let start = self.next % self.lanes.len();
        for offset in 0..self.lanes.len() {
            let flow_index = (start + offset) % self.lanes.len();
            match self.lanes[flow_index].requests.try_pop() {
                Ok(Some(request)) => {
                    let completion =
                        self.lanes[flow_index].completions.take().ok_or_else(|| {
                            RuntimeFailure::fatal_static(
                                "client-flow lane overlapped an owned transition",
                            )
                        })?;
                    self.next = (flow_index + 1) % self.lanes.len();
                    return Ok(Some(OwnedClientFlowTransitionV1 {
                        flow_index,
                        request,
                        authority: OwnedClientFlowAuthorityV1::Fresh {
                            _reserved: [std::mem::MaybeUninit::uninit();
                                std::mem::size_of::<ClientFlowTransactionV1<'static>>()],
                        },
                        completion: ClientFlowCompletionPermitV1 {
                            flow_index,
                            completion,
                        },
                    }));
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(RuntimeFailure::fatal_static(
                        "client-flow transition request lane was corrupted",
                    ));
                }
            }
        }
        self.next = (start + 1) % self.lanes.len();
        Ok(None)
    }

    /// Retains one ownership-bearing transition after the control plane lost
    /// a race with an active topology reader. The next fair event-loop pass
    /// consumes this exact owner after the failed attempt released all of its
    /// flow, socket, and manager authorities.
    pub(super) fn retain_retry(
        &mut self,
        transition: OwnedClientFlowTransitionV1,
    ) -> Result<(), RuntimeFailure> {
        if self.retry.replace(transition).is_some() {
            return Err(RuntimeFailure::fatal_static(
                "client-flow control plane retained more than one transition owner",
            ));
        }
        Ok(())
    }

    pub(super) fn restore_completed(
        &mut self,
        completed: CompletedClientFlowLaneV1,
    ) -> Result<(), RuntimeFailure> {
        let lane = self.lanes.get_mut(completed.flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("client-flow completion referenced an unknown flow")
        })?;
        if lane.completions.replace(completed.completion).is_some() {
            return Err(RuntimeFailure::fatal_static(
                "client-flow completion returned to an occupied lane",
            ));
        }
        Ok(())
    }
}

impl OwnedClientFlowTransitionV1 {
    pub(super) const fn flow_index(&self) -> usize {
        self.flow_index
    }
}

#[cfg(test)]
impl ClientFlowCompletionPermitV1 {
    pub(super) fn terminalize_rejected_for_test(
        mut self,
    ) -> Result<CompletedClientFlowLaneV1, RuntimeFailure> {
        self.completion
            .try_push(ClientFlowTransitionCompletionV1::Rejected)
            .map_err(|_| RuntimeFailure::fatal_static("client-flow test completion failed"))?;
        Ok(CompletedClientFlowLaneV1 {
            flow_index: self.flow_index,
            completion: self.completion,
        })
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl StaleAssociationCompletionPermitV1 {
    fn terminalize_recovered_for_test(
        mut self,
    ) -> Result<CompletedStaleAssociationLaneV1, RuntimeFailure> {
        self.completion
            .try_push(StaleAssociationTransitionCompletionV1::Recovered)
            .map_err(|_| RuntimeFailure::fatal_static("stale test completion failed"))?;
        Ok(CompletedStaleAssociationLaneV1 {
            worker_index: self.worker_index,
            completion: self.completion,
        })
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests;
