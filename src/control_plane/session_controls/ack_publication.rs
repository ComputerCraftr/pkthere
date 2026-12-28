use crate::atomic_core::DeferredSpscProducerV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::UpstreamHandshakeCommitRequestV1;
use crate::control_plane::session_controls::service::BoundTxPoolControlExecutionV1;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::FlowAuthorityError;
#[cfg(test)]
use crate::flow_state::FlowAuthorityError::Topology;
use crate::flow_state::FlowRuntimeStateV1;
#[cfg(test)]
use crate::flow_state::FlowTopologyError::Poisoned;
use crate::flow_state::OwnedClientFlowReservationV1::Pending;
use crate::flow_state::OwnedClientFlowReservationV1::Ready;
use crate::flow_state::OwnedTxHandshakeObservationV1;
use crate::flow_state::OwnedTxPoolControlObservationV1;
use crate::flow_state::PendingClientFlowReservationV1;
use crate::flow_state::ReplyIdControlSendCompletionV1;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::VerifiedTxControlObservationV1;
use crate::net::icmp_sequence::TxHandshakeAckPublicationV1;
use crate::net::icmp_sequence::TxHandshakeAckPublicationV1::{Ignored, Matched, ReserveReady};
use crate::runtime_support::FailureClass::RetryableContention;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::sync::Arc;

const TX_POOL_CONTROL_REQUEST_WIDTH_V1: usize =
    std::mem::size_of::<PendingTxHandshakeAckPublicationV1>();

#[must_use = "bound Tx-pool lane service must consume or retain its exact control owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundTxPoolControlTakeV1<'control> {
    pub(super) control: &'control mut super::ControlTxPoolControlsV1,
}

#[must_use = "owned Tx-pool control must execute through its bound control-plane authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedTxPoolControlV1<'lane> {
    pub(super) lane: TxPoolControlLanePermitV1<'lane>,
    pub(super) request: TxPoolControlRequestV1,
}

#[must_use = "dequeued Tx-pool ownership must remain in its exact dispatch branch"]
enum TxPoolHandshakeDispatchV1<'lane> {
    Other(OwnedTxPoolControlV1<'lane>),
    Handshake(TxHandshakeAckPublicationProgressV1<'lane>),
}

impl<'lane> OwnedTxPoolControlV1<'lane> {
    fn dispatch_handshake(self) -> TxPoolHandshakeDispatchV1<'lane> {
        let Self { lane, request } = self;
        let TxPoolControlRequestV1::Handshake(publication) = request else {
            return TxPoolHandshakeDispatchV1::Other(Self { lane, request });
        };
        TxPoolHandshakeDispatchV1::Handshake(
            BoundPendingTxHandshakeAckPublicationV1::bind(lane, publication.into_inner())
                .try_acquire(),
        )
    }
}

#[must_use = "bound Tx-pool ownership must remain with its exact execution authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum BoundTxPoolHandshakeDispatchV1<'lane, 'control> {
    Other(BoundTxPoolControlExecutionV1<'lane, 'control>),
    Handshake(BoundTxHandshakeAckPublicationProgressV1<'lane, 'control>),
}

#[must_use = "bound ACK progress must retain or terminalize its exact sequence authority"]
pub(super) enum BoundTxHandshakeAckPublicationProgressV1<'lane, 'control> {
    Pending(BoundPendingTxHandshakeAckPublicationV1<'lane>),
    Ready(BoundReadyTxHandshakeAckExecutionV1<'lane, 'control>),
    Failed(FailedTxHandshakeAckPublicationV1<'lane>),
}

impl<'lane, 'control> BoundTxPoolControlExecutionV1<'lane, 'control> {
    /// Splits the already-bound execution transaction without accepting another
    /// lifecycle owner. A ready ACK receives the exact sequence arena retained
    /// by this transaction; no later Ready/terminal API can select an arena.
    pub(super) fn dispatch_handshake(self) -> BoundTxPoolHandshakeDispatchV1<'lane, 'control> {
        let Self {
            request,
            flows,
            sequences,
            identity_authority,
            cfg,
        } = self;
        match request.dispatch_handshake() {
            TxPoolHandshakeDispatchV1::Other(request) => {
                BoundTxPoolHandshakeDispatchV1::Other(Self {
                    request,
                    flows,
                    sequences,
                    identity_authority,
                    cfg,
                })
            }
            TxPoolHandshakeDispatchV1::Handshake(TxHandshakeAckPublicationProgressV1::Pending(
                pending,
            )) => BoundTxPoolHandshakeDispatchV1::Handshake(
                BoundTxHandshakeAckPublicationProgressV1::Pending(pending),
            ),
            TxPoolHandshakeDispatchV1::Handshake(TxHandshakeAckPublicationProgressV1::Ready(
                ready,
            )) => BoundTxPoolHandshakeDispatchV1::Handshake(
                BoundTxHandshakeAckPublicationProgressV1::Ready(
                    BoundReadyTxHandshakeAckExecutionV1 {
                        ready: ManuallyDrop::new(Some(ready)),
                        sequences,
                    },
                ),
            ),
            TxPoolHandshakeDispatchV1::Handshake(TxHandshakeAckPublicationProgressV1::Failed(
                failed,
            )) => BoundTxPoolHandshakeDispatchV1::Handshake(
                BoundTxHandshakeAckPublicationProgressV1::Failed(failed),
            ),
        }
    }
}

/// Identity minted only while removing a request from its exact control lane.
/// It is moved into any resulting flow-owner return, so the return API cannot
/// pair an owner with a caller-selected worker index.
#[must_use = "a Tx-pool lane permit must remain with its exact request or owner return"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct TxPoolControlLanePermitV1<'lane> {
    worker_index: usize,
    pending_request: &'lane mut Option<TxPoolControlRequestV1>,
    flow_return_producer: &'lane mut DeferredSpscProducerV1<
        Arc<FlowRuntimeStateV1>,
        { super::CONTROL_OWNERSHIP_CAPACITY },
    >,
}

impl<'lane> TxPoolControlLanePermitV1<'lane> {
    pub(super) fn bind(lane: &'lane mut super::ControlTxPoolControlLaneV1) -> Self {
        Self {
            worker_index: lane.worker_index,
            pending_request: &mut lane.pending_request,
            flow_return_producer: &mut lane.flow_return_producer,
        }
    }

    pub(super) const fn worker_index(&self) -> usize {
        self.worker_index
    }

    fn retain(self, request: TxPoolControlRequestV1) -> Result<(), RuntimeFailure> {
        if self.pending_request.is_some() {
            let _retained_until_process_exit = ManuallyDrop::new(request);
            return Err(RuntimeFailure::fatal_static(
                "Tx-pool control lane already retained an exact request",
            ));
        }
        *self.pending_request = Some(request);
        Ok(())
    }
}

/// Consuming return transaction carrying both the exact lane identity and the
/// prebound flow owner. No return operation accepts either component again.
#[must_use = "the exact flow owner must be returned through its bound worker lane"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::control_plane) struct TxPoolFlowOwnerReturnV1<'lane> {
    lane: ManuallyDrop<Option<TxPoolControlLanePermitV1<'lane>>>,
    flow: ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
    armed: bool,
}

impl<'lane> TxPoolFlowOwnerReturnV1<'lane> {
    fn bind(lane: TxPoolControlLanePermitV1<'lane>, flow: Arc<FlowRuntimeStateV1>) -> Self {
        Self {
            lane: ManuallyDrop::new(Some(lane)),
            flow: ManuallyDrop::new(Some(flow)),
            armed: true,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn flow(&self) -> &Arc<FlowRuntimeStateV1> {
        self.flow.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("Tx flow-owner return lost its exact flow")
        })
    }

    pub(in crate::control_plane) fn publish(mut self) -> Result<(), RuntimeFailure> {
        let lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("Tx flow-owner return lost its exact lane permit")
        });
        let flow = self.flow.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("Tx flow-owner return lost its exact flow")
        });
        self.armed = false;
        lane.flow_return_producer.try_push(flow).map_err(|error| {
            let _retained_until_process_exit = ManuallyDrop::new(error.into_value());
            RuntimeFailure::fatal_static("Tx flow-owner return lane rejected exact ownership")
        })
    }
}

#[cfg(test)]
impl super::ControlTxPoolControlsV1 {
    pub(super) fn bind_flow_owner_return_for_test(
        &mut self,
        worker_index: usize,
        flow: Arc<FlowRuntimeStateV1>,
    ) -> Result<TxPoolFlowOwnerReturnV1<'_>, RuntimeFailure> {
        let lane = self.lanes.get_mut(worker_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("test flow-owner return named an unknown worker")
        })?;
        Ok(TxPoolFlowOwnerReturnV1::bind(
            TxPoolControlLanePermitV1::bind(lane),
            flow,
        ))
    }

    pub(super) fn bind_failed_ack_for_allocation_test(
        &mut self,
        worker_index: usize,
        publication: Option<PendingTxHandshakeAckPublicationV1>,
    ) -> Result<FailedTxHandshakeAckPublicationV1<'_>, RuntimeFailure> {
        let lane = self.lanes.get_mut(worker_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("test failed ACK named an unknown worker")
        })?;
        Ok(FailedTxHandshakeAckPublicationV1 {
            lane: ManuallyDrop::new(Some(TxPoolControlLanePermitV1::bind(lane))),
            publication: ManuallyDrop::new(publication),
            error: Some(TxHandshakeAckAcquisitionErrorV1::Flow(Topology(Poisoned))),
        })
    }
}

#[must_use = "a handshake ACK must retain its observation until snapshot publication"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PendingTxHandshakeAckPublicationV1 {
    evidence: ManuallyDrop<Option<TxHandshakeAckPublicationEvidenceV1>>,
    reservation: ManuallyDrop<Option<PendingClientFlowReservationV1>>,
    flow: ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
    armed: bool,
}

#[must_use = "ACK evidence must remain sealed until its causal terminal is selected"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum TxHandshakeAckPublicationEvidenceV1 {
    Unobserved(OwnedTxHandshakeObservationV1),
    Observed(TxHandshakeAckPublicationV1),
}

#[must_use = "ACK acquisition failure must retain its exact causal evidence"]
enum TxHandshakeAckAcquisitionErrorV1 {
    Flow(FlowAuthorityError),
    NotAck,
}

#[must_use = "ACK publication progress must be retained or terminalized"]
pub(super) enum TxHandshakeAckPublicationProgressV1<'lane> {
    Pending(BoundPendingTxHandshakeAckPublicationV1<'lane>),
    Ready(ReadyTxHandshakeAckPublicationV1<'lane>),
    Failed(FailedTxHandshakeAckPublicationV1<'lane>),
}

#[must_use = "failed ACK acquisition must terminalize its exact lane evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct FailedTxHandshakeAckPublicationV1<'lane> {
    lane: ManuallyDrop<Option<TxPoolControlLanePermitV1<'lane>>>,
    publication: ManuallyDrop<Option<PendingTxHandshakeAckPublicationV1>>,
    error: Option<TxHandshakeAckAcquisitionErrorV1>,
}

#[must_use = "pending ACK publication must retain its exact lane or retry"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundPendingTxHandshakeAckPublicationV1<'lane> {
    lane: ManuallyDrop<Option<TxPoolControlLanePermitV1<'lane>>>,
    publication: ManuallyDrop<Option<PendingTxHandshakeAckPublicationV1>>,
}

#[must_use = "ready ACK publication must execute or retain every exact owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReadyTxHandshakeAckPublicationV1<'lane> {
    lane: ManuallyDrop<Option<TxPoolControlLanePermitV1<'lane>>>,
    evidence: ManuallyDrop<Option<TxHandshakeAckPublicationV1>>,
    transaction: ManuallyDrop<Option<ClientFlowTransactionV1<'static>>>,
    flow: ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
}

#[must_use = "bound ready ACK execution must retire sequence authority before publication"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReadyTxHandshakeAckExecutionV1<'lane, 'sequences> {
    ready: ManuallyDrop<Option<ReadyTxHandshakeAckPublicationV1<'lane>>>,
    sequences: &'sequences mut IcmpSequenceControlOwnersV1,
}

#[must_use = "ready ACK terminal evidence must retain its exact flow-return owner"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct ReadyTxHandshakeAckTerminalV1<'lane> {
    disposition: ReadyTxHandshakeAckDispositionV1<'lane>,
}

#[must_use = "handshake acknowledgement disposition must terminalize its exact lane"]
enum ReadyTxHandshakeAckDispositionV1<'lane> {
    Matched {
        handshake: UpstreamHandshakeCommitRequestV1,
        flow_return: TxPoolFlowOwnerReturnV1<'lane>,
    },
    ReserveReady {
        flow_return: TxPoolFlowOwnerReturnV1<'lane>,
    },
    Ignored {
        flow_return: TxPoolFlowOwnerReturnV1<'lane>,
    },
    Failed(ReadyTxHandshakeAckFailureV1),
}

impl<'lane> ReadyTxHandshakeAckTerminalV1<'lane> {
    pub(super) fn complete_control_execution(
        self,
    ) -> Result<TxPoolControlExecutionV1<'lane>, RuntimeFailure> {
        let (handshake, flow_return) = match self.disposition {
            ReadyTxHandshakeAckDispositionV1::Matched {
                handshake,
                flow_return,
            } => (Some(handshake), flow_return),
            ReadyTxHandshakeAckDispositionV1::ReserveReady { flow_return }
            | ReadyTxHandshakeAckDispositionV1::Ignored { flow_return } => (None, flow_return),
            ReadyTxHandshakeAckDispositionV1::Failed(failed) => return Err(failed.terminalize()),
        };
        Ok(TxPoolControlExecutionV1 {
            handshake,
            flow_return: Some(flow_return),
            send_completed: false,
            retained: false,
        })
    }

    #[cfg(test)]
    pub(super) fn expect_matched_for_test(
        self,
    ) -> (
        UpstreamHandshakeCommitRequestV1,
        TxPoolFlowOwnerReturnV1<'lane>,
    ) {
        match self.disposition {
            ReadyTxHandshakeAckDispositionV1::Matched {
                handshake,
                flow_return,
            } => (handshake, flow_return),
            ReadyTxHandshakeAckDispositionV1::Failed(failed) => {
                panic!("matched ACK failed: {}", failed.terminalize())
            }
            _ => panic!("ACK did not carry matched publication evidence"),
        }
    }

    #[cfg(test)]
    pub(super) fn expect_reserve_for_test(self) -> TxPoolFlowOwnerReturnV1<'lane> {
        match self.disposition {
            ReadyTxHandshakeAckDispositionV1::ReserveReady { flow_return } => flow_return,
            ReadyTxHandshakeAckDispositionV1::Failed(failed) => {
                panic!("reserve ACK failed: {}", failed.terminalize())
            }
            _ => panic!("ACK did not carry reserve publication evidence"),
        }
    }
}

#[must_use = "fatal ready ACK evidence must be consumed into runtime failure"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReadyTxHandshakeAckFailureV1 {
    failure: RuntimeFailure,
}

#[must_use = "a fixed-width Tx-pool request must be published or terminalized"]
pub(crate) struct FixedWidthTxPoolControlRequestV1<T, const PADDING: usize> {
    inner: T,
    _padding: [std::mem::MaybeUninit<u8>; PADDING],
}

impl<T, const PADDING: usize> FixedWidthTxPoolControlRequestV1<T, PADDING> {
    const fn new(inner: T) -> Self {
        Self {
            inner,
            _padding: [std::mem::MaybeUninit::uninit(); PADDING],
        }
    }

    pub(in crate::control_plane) fn into_inner(self) -> T {
        self.inner
    }
}

type FixedReceivedTxPoolControlRequestV1 = FixedWidthTxPoolControlRequestV1<
    OwnedTxPoolControlObservationV1,
    { TX_POOL_CONTROL_REQUEST_WIDTH_V1 - std::mem::size_of::<OwnedTxPoolControlObservationV1>() },
>;
type FixedHandshakeTxPoolControlRequestV1 =
    FixedWidthTxPoolControlRequestV1<PendingTxHandshakeAckPublicationV1, 0>;
type FixedSendCompletionTxPoolControlRequestV1 = FixedWidthTxPoolControlRequestV1<
    ReplyIdControlSendCompletionV1,
    { TX_POOL_CONTROL_REQUEST_WIDTH_V1 - std::mem::size_of::<ReplyIdControlSendCompletionV1>() },
>;

#[must_use = "a Tx-pool control request must be published or terminalized"]
pub(crate) enum TxPoolControlRequestV1 {
    Received(FixedReceivedTxPoolControlRequestV1),
    Handshake(FixedHandshakeTxPoolControlRequestV1),
    SendCompletion(FixedSendCompletionTxPoolControlRequestV1),
}

impl TxPoolControlRequestV1 {
    pub(crate) fn received(observation: OwnedTxPoolControlObservationV1) -> Self {
        Self::Received(FixedWidthTxPoolControlRequestV1::new(observation))
    }

    pub(crate) fn handshake(publication: PendingTxHandshakeAckPublicationV1) -> Self {
        Self::Handshake(FixedWidthTxPoolControlRequestV1::new(publication))
    }

    pub(crate) fn send_completion(completion: ReplyIdControlSendCompletionV1) -> Self {
        Self::SendCompletion(FixedWidthTxPoolControlRequestV1::new(completion))
    }
}

#[must_use]
pub(in crate::control_plane) struct TxPoolControlExecutionV1<'lane> {
    pub(in crate::control_plane) handshake: Option<UpstreamHandshakeCommitRequestV1>,
    pub(in crate::control_plane) send_completed: bool,
    pub(in crate::control_plane) retained: bool,
    pub(in crate::control_plane) flow_return: Option<TxPoolFlowOwnerReturnV1<'lane>>,
}

#[must_use]
pub(crate) enum TxPoolControlPublicationV1<'observation> {
    NotControl(VerifiedTxControlObservationV1<'observation>),
    Published,
}

#[must_use = "handshake ACK binding must publish or consume its sealed busy disposition"]
pub(super) enum BoundHandshakeAckIngressV1 {
    Publish(TxPoolControlRequestV1),
    BusyDuplicate(BusyDuplicateTxHandshakeAckConsumptionV1),
}

#[must_use = "a busy duplicate ACK must consume its exact owned observation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BusyDuplicateTxHandshakeAckConsumptionV1 {
    pub(super) observation: OwnedTxHandshakeObservationV1,
    pub(super) _padding: [std::mem::MaybeUninit<u8>;
        std::mem::size_of::<TxPoolControlRequestV1>()
            - std::mem::size_of::<OwnedTxHandshakeObservationV1>()],
}

impl BusyDuplicateTxHandshakeAckConsumptionV1 {
    pub(super) fn terminalize(self) {
        let Self { observation, .. } = self;
        let _observation = observation;
    }
}

impl PendingTxHandshakeAckPublicationV1 {
    pub(super) fn bind(
        observation: OwnedTxHandshakeObservationV1,
        flow: Arc<FlowRuntimeStateV1>,
    ) -> Self {
        Self {
            evidence: ManuallyDrop::new(Some(TxHandshakeAckPublicationEvidenceV1::Unobserved(
                observation,
            ))),
            reservation: ManuallyDrop::new(None),
            flow: ManuallyDrop::new(Some(flow)),
            armed: true,
        }
    }

    #[cfg(test)]
    pub(super) fn bind_for_test(
        observation: OwnedTxHandshakeObservationV1,
        flow: Arc<FlowRuntimeStateV1>,
    ) -> Self {
        Self::bind(observation, flow)
    }

    fn try_acquire_core(mut self) -> PendingTxHandshakeAckProgressCoreV1 {
        let evidence = self.evidence.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "pending handshake ACK lost its exact causal evidence",
            )
        });
        let observed = match evidence {
            TxHandshakeAckPublicationEvidenceV1::Unobserved(observation) => {
                let flow = self.flow.as_ref().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "pending handshake ACK lost its bound flow owner",
                    )
                });
                let Observed(observed) = observation.execute_handshake_ack(flow) else {
                    return PendingTxHandshakeAckProgressCoreV1::Failed {
                        publication: self,
                        error: TxHandshakeAckAcquisitionErrorV1::NotAck,
                    };
                };
                observed.into_publication()
            }
            TxHandshakeAckPublicationEvidenceV1::Observed(observed) => observed,
        };
        if !matches!(observed, ReserveReady(_)) {
            let flow = self.flow.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("ready handshake ACK lost its bound flow owner")
            });
            self.armed = false;
            return PendingTxHandshakeAckProgressCoreV1::Ready {
                evidence: observed,
                transaction: None,
                flow,
            };
        }
        *self.evidence = Some(TxHandshakeAckPublicationEvidenceV1::Observed(observed));
        let reservation = if let Some(pending) = self.reservation.take() {
            match pending.try_complete() {
                Ok(reservation) => reservation,
                Err(error) => {
                    return PendingTxHandshakeAckProgressCoreV1::Failed {
                        publication: self,
                        error: TxHandshakeAckAcquisitionErrorV1::Flow(error),
                    };
                }
            }
        } else {
            let flow = self.flow.as_ref().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "pending handshake ACK lost its bound flow owner",
                )
            });
            match flow.begin_reserve_client_flow_owned() {
                Ok(reservation) => reservation,
                Err(error) if error.class() == RetryableContention => {
                    return PendingTxHandshakeAckProgressCoreV1::Pending(self);
                }
                Err(error) => {
                    return PendingTxHandshakeAckProgressCoreV1::Failed {
                        publication: self,
                        error: TxHandshakeAckAcquisitionErrorV1::Flow(error),
                    };
                }
            }
        };
        match reservation {
            Pending(pending) => {
                *self.reservation = Some(pending);
                PendingTxHandshakeAckProgressCoreV1::Pending(self)
            }
            Ready(transaction) => {
                let evidence = self.evidence.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "pending handshake ACK lost its observed causal evidence",
                    )
                });
                let TxHandshakeAckPublicationEvidenceV1::Observed(evidence) = evidence else {
                    fatal_invariant_or_shutdown_static(
                        "ready handshake ACK retained unobserved causal evidence",
                    )
                };
                let flow_return = self.flow.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "ready handshake ACK lost its bound flow owner",
                    )
                });
                self.armed = false;
                PendingTxHandshakeAckProgressCoreV1::Ready {
                    evidence,
                    transaction: Some(transaction),
                    flow: flow_return,
                }
            }
        }
    }

    pub(super) fn terminal_release(mut self) -> Result<(), RuntimeFailure> {
        if let Some(pending) = self.reservation.take() {
            pending.cancel().map_err(|_| {
                RuntimeFailure::fatal_static(
                    "pending handshake ACK could not cancel topology ownership",
                )
            })?;
        }
        let _evidence = self.evidence.take();
        let _flow = self.flow.take();
        self.armed = false;
        Ok(())
    }
}

#[must_use = "pending ACK progress must remain bound to its exact publication owner"]
enum PendingTxHandshakeAckProgressCoreV1 {
    Pending(PendingTxHandshakeAckPublicationV1),
    Ready {
        evidence: TxHandshakeAckPublicationV1,
        transaction: Option<ClientFlowTransactionV1<'static>>,
        flow: Arc<FlowRuntimeStateV1>,
    },
    Failed {
        publication: PendingTxHandshakeAckPublicationV1,
        error: TxHandshakeAckAcquisitionErrorV1,
    },
}

impl<'lane> BoundPendingTxHandshakeAckPublicationV1<'lane> {
    fn bind(
        lane: TxPoolControlLanePermitV1<'lane>,
        publication: PendingTxHandshakeAckPublicationV1,
    ) -> Self {
        Self {
            lane: ManuallyDrop::new(Some(lane)),
            publication: ManuallyDrop::new(Some(publication)),
        }
    }

    pub(super) fn try_acquire(mut self) -> TxHandshakeAckPublicationProgressV1<'lane> {
        let lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound pending ACK lost its exact lane permit")
        });
        let publication = self.publication.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound pending ACK lost its exact publication")
        });
        match publication.try_acquire_core() {
            PendingTxHandshakeAckProgressCoreV1::Failed { publication, error } => {
                TxHandshakeAckPublicationProgressV1::Failed(FailedTxHandshakeAckPublicationV1 {
                    lane: ManuallyDrop::new(Some(lane)),
                    publication: ManuallyDrop::new(Some(publication)),
                    error: Some(error),
                })
            }
            PendingTxHandshakeAckProgressCoreV1::Pending(publication) => {
                TxHandshakeAckPublicationProgressV1::Pending(Self {
                    lane: ManuallyDrop::new(Some(lane)),
                    publication: ManuallyDrop::new(Some(publication)),
                })
            }
            PendingTxHandshakeAckProgressCoreV1::Ready {
                evidence,
                transaction,
                flow,
            } => TxHandshakeAckPublicationProgressV1::Ready(ReadyTxHandshakeAckPublicationV1 {
                lane: ManuallyDrop::new(Some(lane)),
                evidence: ManuallyDrop::new(Some(evidence)),
                transaction: ManuallyDrop::new(transaction),
                flow: ManuallyDrop::new(Some(flow)),
            }),
        }
    }

    pub(super) fn retain(mut self) -> Result<(), RuntimeFailure> {
        let lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pending ACK retry lost its exact lane permit")
        });
        let publication = self.publication.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pending ACK retry lost its exact publication")
        });
        lane.retain(TxPoolControlRequestV1::handshake(publication))
    }
}

#[cfg(all(test, loom, not(miri)))]
pub(super) fn terminal_release_pending_for_allocation_test(
    mut pending: BoundPendingTxHandshakeAckPublicationV1<'_>,
) -> Result<(), RuntimeFailure> {
    let _lane = pending.lane.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static(
            "pending ACK cancellation fixture lost its exact lane permit",
        )
    });
    let publication = pending.publication.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static(
            "pending ACK cancellation fixture lost its exact publication",
        )
    });
    publication.terminal_release()
}

impl FailedTxHandshakeAckPublicationV1<'_> {
    pub(super) fn terminalize(mut self) -> RuntimeFailure {
        let _lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed ACK acquisition lost its exact lane permit")
        });
        let error = self.error.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed ACK acquisition lost its causal error")
        });
        if let TxHandshakeAckAcquisitionErrorV1::Flow(error) = error {
            let _failure_class = error.class();
        }
        let publication = self.publication.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "failed ACK acquisition lost its retained publication",
            )
        });
        let _retained_until_process_exit = ManuallyDrop::new(publication);
        RuntimeFailure::fatal_static(
            "handshake ACK snapshot publication could not reserve its topology owner",
        )
    }
}

impl Drop for FailedTxHandshakeAckPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-failedtxhandshakeackpublication-drop|drop"]
    fn drop(&mut self) {
        if self.lane.is_some() || self.publication.is_some() || self.error.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(47));
        }
    }
}

impl ReadyTxHandshakeAckFailureV1 {
    fn not_ack() -> Self {
        Self {
            failure: RuntimeFailure::fatal_static("Tx-pool packet was not a handshake ACK"),
        }
    }

    pub(super) fn terminalize(self) -> RuntimeFailure {
        self.failure
    }
}

impl<'lane> ReadyTxHandshakeAckPublicationV1<'lane> {
    fn into_flow_return(mut self) -> TxPoolFlowOwnerReturnV1<'lane> {
        let lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("terminal ACK lost its exact lane permit")
        });
        let flow = self.flow.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("terminal ACK lost its exact flow owner")
        });
        TxPoolFlowOwnerReturnV1::bind(lane, flow)
    }
}

impl<'lane> BoundReadyTxHandshakeAckExecutionV1<'lane, '_> {
    pub(super) fn terminalize(self) -> ReadyTxHandshakeAckTerminalV1<'lane> {
        ReadyTxHandshakeAckTerminalV1 {
            disposition: self.complete_publication(),
        }
    }

    fn complete_publication(mut self) -> ReadyTxHandshakeAckDispositionV1<'lane> {
        let ready = self.ready.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound ready ACK lost its exact transaction")
        });
        let observed = ready.evidence.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready ACK lost its exact causal evidence")
        });
        let flow = ready.flow.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready ACK lost its exact flow owner")
        });
        let worker_index = ready
            .lane
            .as_ref()
            .map(TxPoolControlLanePermitV1::worker_index)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("ready ACK lost its exact lane identity")
            });
        let flow_index = worker_index / 2;
        match observed {
            Matched(handshake) => {
                if ready.transaction.is_some() {
                    return ReadyTxHandshakeAckDispositionV1::Failed(
                        ReadyTxHandshakeAckFailureV1::not_ack(),
                    );
                }
                let ready = self.ready.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "matched ACK lost its exact ready transaction",
                    )
                });
                let flow_return = ready.into_flow_return();
                ReadyTxHandshakeAckDispositionV1::Matched {
                    handshake,
                    flow_return,
                }
            }
            ReserveReady(receipt) => {
                // The exact physical sequence owner must retire before immutable
                // admission can expose the ready generation. Until retirement
                // succeeds, `self` remains armed and retains lane, topology
                // transaction, and flow owner on every error/unwind path.
                let transaction = ready.transaction.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "reserve-ready ACK lost its exact flow transaction",
                    )
                });
                if let Err(failure) = self
                    .sequences
                    .bind_pending_ready_ack(flow_index, receipt, transaction)
                    .execute()
                {
                    let ready = self.ready.take().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "rejected ready ACK lost its return owner",
                        )
                    });
                    if let Err(return_failure) = ready.into_flow_return().publish() {
                        return ReadyTxHandshakeAckDispositionV1::Failed(
                            ReadyTxHandshakeAckFailureV1 {
                                failure: return_failure,
                            },
                        );
                    }
                    return ReadyTxHandshakeAckDispositionV1::Failed(
                        ReadyTxHandshakeAckFailureV1 { failure },
                    );
                }
                flow.invalidate_maintenance_schedule();
                let ready = self.ready.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "reserve-ready ACK lost its exact ready transaction",
                    )
                });
                let flow_return = ready.into_flow_return();
                ReadyTxHandshakeAckDispositionV1::ReserveReady { flow_return }
            }
            Ignored => {
                if ready.transaction.is_some() {
                    return ReadyTxHandshakeAckDispositionV1::Failed(
                        ReadyTxHandshakeAckFailureV1::not_ack(),
                    );
                }
                let ready = self.ready.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "ignored ACK lost its exact ready transaction",
                    )
                });
                let flow_return = ready.into_flow_return();
                ReadyTxHandshakeAckDispositionV1::Ignored { flow_return }
            }
        }
    }
}

#[cfg(test)]
pub(super) fn ready_ack_abandonment_fixture<'lane>(
    mut bound: BoundReadyTxHandshakeAckExecutionV1<'lane, '_>,
) -> ReadyTxHandshakeAckPublicationV1<'lane> {
    bound.ready.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static(
            "bound ready ACK abandonment fixture lost its transaction",
        )
    })
}

impl Drop for BoundReadyTxHandshakeAckExecutionV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-boundreadytxhandshakeackexecution-drop|drop"]
    fn drop(&mut self) {
        if self.ready.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(46));
        }
    }
}

impl Drop for BoundPendingTxHandshakeAckPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-boundpendingtxhandshakeackpublication-drop|drop"]
    fn drop(&mut self) {
        if self.publication.is_some() || self.lane.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(44));
        }
    }
}

impl Drop for ReadyTxHandshakeAckPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-readytxhandshakeackpublication-drop|drop"]
    fn drop(&mut self) {
        let armed = self.evidence.is_some()
            || self.transaction.is_some()
            || self.flow.is_some()
            || self.lane.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(45));
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn weakened_ready_ack_without_snapshot_for_loom<'lane>(
    mut bound: BoundReadyTxHandshakeAckExecutionV1<'lane, '_>,
) -> TxPoolFlowOwnerReturnV1<'lane> {
    let mut ready = bound.ready.take().expect("weakened bound ACK transaction");
    let lane = ready.lane.take().expect("weakened ACK lane");
    let evidence = ready.evidence.take().expect("weakened ACK evidence");
    let ReserveReady(receipt) = evidence else {
        panic!("weakened ACK must retain actual reserve evidence");
    };
    let transaction = ready.transaction.take().expect("weakened ACK transaction");
    let flow = ready.flow.take().expect("weakened ACK flow");
    let flow_return = TxPoolFlowOwnerReturnV1::bind(lane, flow);
    bound
        .sequences
        .bind_pending_ready_ack(0, receipt, transaction)
        .execute_without_snapshot_for_loom()
        .expect("weakened retirement still precedes omitted snapshot");
    flow_return
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn weakened_bound_ready_ack_without_sequence_retirement_for_loom<'lane>(
    mut bound: BoundReadyTxHandshakeAckExecutionV1<'lane, '_>,
) -> TxPoolFlowOwnerReturnV1<'lane> {
    let ready = bound.ready.as_mut().expect("weakened bound ready ACK");
    let evidence = ready.evidence.take().expect("weakened bound ACK evidence");
    let flow = ready.flow.as_ref().expect("weakened bound ACK flow");
    let ReserveReady(receipt) = evidence else {
        panic!("weakened bound ACK must retain actual reserve evidence");
    };
    let transaction = ready
        .transaction
        .take()
        .expect("weakened bound ACK transaction");
    bound
        .sequences
        .bind_pending_ready_ack(0, receipt, transaction)
        .execute_without_retirement_for_loom()
        .expect("weakened publication deliberately omits sequence retirement");
    flow.invalidate_maintenance_schedule();
    bound
        .ready
        .take()
        .expect("weakened bound ready ACK owner")
        .into_flow_return()
}

impl Drop for TxPoolFlowOwnerReturnV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-txpoolflowownerreturn-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(43));
        }
    }
}

impl Drop for PendingTxHandshakeAckPublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-session-controls-pendingtxhandshakeackpublication-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(48));
        }
    }
}
