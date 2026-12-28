use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1, deferred_spsc_v1,
};
use crate::cli::RuntimeConfig;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedClientFlowReservationV1;
use crate::flow_state::OwnedClientFlowReservationV1::Pending;
use crate::flow_state::OwnedClientFlowReservationV1::Ready;
use crate::flow_state::PreparedBufferedTxRolloverRequestV1;
use crate::flow_state::PreparedTxSessionIdentityV1;
use crate::flow_state::TxBufferedRolloverCompletionV1;
use crate::flow_state::TxBufferedRolloverCompletionV1::Activated;
use crate::flow_state::TxBufferedRolloverCompletionV1::AwaitingHandshake;
use crate::flow_state::TxBufferedRolloverCompletionV1::Discarded;
use crate::net::icmp_sequence::OwnedTxSequenceExhaustionV1;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::FailureClass::RetryableContention;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use std::sync::Arc;

pub(super) const TX_ROLLOVER_LANE_CAPACITY: usize = 1;

pub(in crate::control_plane) const fn workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<TxRolloverRequestV1, TX_ROLLOVER_LANE_CAPACITY>(false)
        .saturating_add(deferred_spsc_workspace_bytes_v1::<
            TxRolloverCompletionV1,
            TX_ROLLOVER_LANE_CAPACITY,
        >(false))
        .saturating_add(std::mem::size_of::<WorkerTxRolloverReadyV1>())
        .saturating_add(std::mem::size_of::<ControlTxRolloverLaneV1>())
}

#[must_use]
pub(crate) struct TxRolloverRequestV1 {
    exhaustion: OwnedTxSequenceExhaustionV1,
    expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    control_proxy: Option<ControlPacketProxyV1>,
}

#[must_use]
pub(crate) struct TxRolloverCompletionV1 {
    disposition: TxRolloverDispositionV1,
}

enum TxRolloverDispositionV1 {
    Activated,
    AwaitingHandshake,
    Consumed,
}

#[must_use]
pub(crate) struct WorkerTxRolloverReadyV1 {
    requests: DeferredSpscProducerV1<TxRolloverRequestV1, TX_ROLLOVER_LANE_CAPACITY>,
    completions: DeferredSpscConsumerV1<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>,
    wake: PendingControlWakeProducerV1,
}

#[must_use = "a published transmit rollover must be polled to completion"]
pub(crate) struct WorkerTxRolloverPendingV1 {
    requests: DeferredSpscProducerV1<TxRolloverRequestV1, TX_ROLLOVER_LANE_CAPACITY>,
    completions: DeferredSpscConsumerV1<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>,
    wake: PendingControlWakeProducerV1,
}

macro_rules! impl_worker_tx_rollover_terminal_release_v1 {
    ($owner:ty) => {
        impl $owner {
            /// Consumes the exact worker lane during orderly shutdown. Panic
            /// abandonment remains fixed and retains the armed endpoints.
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

impl_worker_tx_rollover_terminal_release_v1!(WorkerTxRolloverReadyV1);
impl_worker_tx_rollover_terminal_release_v1!(WorkerTxRolloverPendingV1);

#[must_use = "the exact Tx-rollover begin state must be retained"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum WorkerTxRolloverBeginV1 {
    Published(std::mem::ManuallyDrop<WorkerTxRolloverPendingV1>),
    Rejected(std::mem::ManuallyDrop<WorkerTxRolloverReadyV1>),
}

#[must_use = "transmit-rollover progress must be retained or terminally processed"]
pub(crate) enum WorkerTxRolloverProgressV1 {
    Pending(WorkerTxRolloverPendingV1),
    Complete {
        ready: WorkerTxRolloverReadyV1,
        result: TxRolloverCompletionV1,
    },
}

struct ControlTxRolloverLaneV1 {
    requests: DeferredSpscConsumerV1<TxRolloverRequestV1, TX_ROLLOVER_LANE_CAPACITY>,
    completions: Option<DeferredSpscProducerV1<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>>,
}

#[must_use]
pub(crate) struct TxRolloverBootstrapV1 {
    workers: Box<[Option<WorkerTxRolloverReadyV1>]>,
    control: Option<Box<[ControlTxRolloverLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlTxRolloversV1 {
    lanes: Box<[ControlTxRolloverLaneV1]>,
    next: usize,
    pending: Option<OwnedTxRolloverV1>,
}

impl ControlTxRolloversV1 {
    pub(crate) fn terminal_release(mut self) -> Result<(), RuntimeFailure> {
        let pending = self.pending.take();
        let outstanding = pending.is_some();
        let _retained_until_process_exit = pending.map(std::mem::ManuallyDrop::new);
        let mut completion_missing = false;
        for mut lane in self.lanes.into_vec() {
            lane.requests.close();
            if let Some(completion) = lane.completions.take() {
                completion.terminal_release();
            } else {
                completion_missing = true;
            }
        }
        if outstanding || completion_missing {
            Err(RuntimeFailure::fatal_static(
                "Tx-rollover lanes reached shutdown with outstanding ownership",
            ))
        } else {
            Ok(())
        }
    }
}

#[must_use]
pub(crate) struct OwnedTxRolloverV1 {
    flow_index: usize,
    request: PreparedBufferedTxRolloverRequestV1,
    reservation: Option<OwnedClientFlowReservationV1>,
    completion: TxRolloverCompletionPermitV1,
}

#[must_use]
pub(super) struct TxRolloverCompletionPermitV1 {
    pub(super) flow_index: usize,
    pub(super) lane: DeferredSpscProducerV1<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>,
}

#[must_use]
pub(super) struct CompletedTxRolloverLaneV1 {
    pub(super) flow_index: usize,
    pub(super) lane: DeferredSpscProducerV1<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>,
}

#[must_use]
pub(crate) struct TxRolloverControlProgressV1 {
    pending: Option<OwnedTxRolloverV1>,
    complete: Option<CompletedTxRolloverLaneV1>,
}

impl TxRolloverControlProgressV1 {
    const fn complete(completion: CompletedTxRolloverLaneV1) -> Self {
        Self {
            pending: None,
            complete: Some(completion),
        }
    }

    pub(in crate::control_plane) fn install(
        self,
        owner: &mut ControlTxRolloversV1,
    ) -> Result<Option<usize>, RuntimeFailure> {
        match (self.pending, self.complete) {
            (Some(pending), None) if owner.pending.is_none() => {
                owner.pending = Some(pending);
                Ok(None)
            }
            (None, Some(complete)) if owner.pending.is_none() => {
                let flow_index = complete.flow_index;
                let lane = owner.lanes.get_mut(flow_index).ok_or_else(|| {
                    RuntimeFailure::fatal_static("Tx rollover completed a foreign flow")
                })?;
                if lane.completions.replace(complete.lane).is_some() {
                    return Err(RuntimeFailure::fatal_static(
                        "Tx rollover completion returned to an occupied lane",
                    ));
                }
                Ok(Some(flow_index))
            }
            _ => Err(RuntimeFailure::fatal_static(
                "Tx rollover progress had an invalid ownership disposition",
            )),
        }
    }
}

#[must_use = "a handshake-start request must reach the Tx owner or return its payload"]
fn tx_rollover_lanes_inner_v1(
    flow_capacity: RuntimeWorkspaceCapacityV1,
    wake: &PendingControlWakeProducerV1,
) -> Result<TxRolloverBootstrapV1, RuntimeFailure> {
    let flow_count = flow_capacity.get();
    let mut workers = Vec::with_capacity(flow_count);
    let mut control = Vec::with_capacity(flow_count);
    for _ in 0..flow_count {
        let (request_tx, request_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create Tx rollover request lane")
        })?;
        let (completion_tx, completion_rx) = deferred_spsc_v1().map_err(|_| {
            RuntimeFailure::fatal_static("could not create Tx rollover completion lane")
        })?;
        workers.push(Some(WorkerTxRolloverReadyV1 {
            requests: request_tx,
            completions: completion_rx,
            wake: wake.clone_for_transfer(),
        }));
        control.push(ControlTxRolloverLaneV1 {
            requests: request_rx,
            completions: Some(completion_tx),
        });
    }
    Ok(TxRolloverBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn tx_rollover_lanes_from_workspace_v1(
    flow_count: RuntimeWorkspaceCapacityV1,
    wake: &PendingControlWakeProducerV1,
) -> Result<TxRolloverBootstrapV1, RuntimeFailure> {
    tx_rollover_lanes_inner_v1(flow_count, wake)
}

#[cfg(test)]
pub(crate) fn tx_rollover_lanes_v1(
    flow_count: usize,
    wake: &PendingControlWakeProducerV1,
) -> Result<TxRolloverBootstrapV1, RuntimeFailure> {
    tx_rollover_lanes_inner_v1(RuntimeWorkspaceCapacityV1::for_test(flow_count), wake)
}

impl TxRolloverRequestV1 {
    pub(crate) fn new(
        exhaustion: OwnedTxSequenceExhaustionV1,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
        control_proxy: ControlPacketProxyV1,
    ) -> Self {
        Self {
            exhaustion,
            expected_ack_destination,
            control_proxy: Some(control_proxy),
        }
    }

    fn take_control_proxy(&mut self) -> ControlPacketProxyV1 {
        self.control_proxy.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "Tx rollover transaction lost its exact buffered control proxy",
            )
        })
    }

    fn bind_identity(
        mut self,
        identity: PreparedTxSessionIdentityV1,
    ) -> Result<PreparedBufferedTxRolloverRequestV1, RuntimeFailure> {
        let payload = self.take_control_proxy();
        PreparedBufferedTxRolloverRequestV1::new(
            self.exhaustion,
            identity,
            self.expected_ack_destination,
            payload,
        )
        .map_err(|_| RuntimeFailure::fatal_static("Tx rollover identity owner did not match"))
    }

    /// Consumes duplicate exhaustion evidence while the exact worker already
    /// has a rollover request in flight. The worker-local datagram owner is
    /// independent and may retain the fresher packet without creating a second
    /// control-plane lifecycle owner.
    pub(crate) fn finish_redundant(mut self) {
        if let Some(proxy) = self.control_proxy.take() {
            proxy.finish();
        }
        drop(self.exhaustion);
    }
}

impl TxRolloverCompletionV1 {
    pub(crate) const fn is_activated(&self) -> bool {
        matches!(self.disposition, TxRolloverDispositionV1::Activated)
    }

    pub(crate) const fn is_awaiting_handshake(&self) -> bool {
        matches!(self.disposition, TxRolloverDispositionV1::AwaitingHandshake)
    }
}

impl TxRolloverCompletionPermitV1 {
    pub(super) fn resolve(
        self,
        evidence: TxBufferedRolloverCompletionV1,
    ) -> Result<CompletedTxRolloverLaneV1, RuntimeFailure> {
        let Self {
            flow_index,
            mut lane,
        } = self;
        let completion = match evidence {
            Activated(_) => TxRolloverCompletionV1 {
                disposition: TxRolloverDispositionV1::Activated,
            },
            AwaitingHandshake(_) => TxRolloverCompletionV1 {
                disposition: TxRolloverDispositionV1::AwaitingHandshake,
            },
            Discarded(_) => TxRolloverCompletionV1 {
                disposition: TxRolloverDispositionV1::Consumed,
            },
        };
        match lane.try_push(completion) {
            Ok(()) | Err(DeferredSpscPushErrorV1::ConsumerClosed(_)) => {
                Ok(CompletedTxRolloverLaneV1 { flow_index, lane })
            }
            Err(error) => {
                drop(error.into_value());
                lane.terminal_release();
                Err(RuntimeFailure::fatal_static(
                    "reserved Tx rollover completion could not return",
                ))
            }
        }
    }

    pub(super) fn resolve_shutdown(self) -> Result<CompletedTxRolloverLaneV1, RuntimeFailure> {
        let Self {
            flow_index,
            mut lane,
        } = self;
        let completion = TxRolloverCompletionV1 {
            disposition: TxRolloverDispositionV1::Consumed,
        };
        match lane.try_push(completion) {
            Ok(()) | Err(DeferredSpscPushErrorV1::ConsumerClosed(_)) => {
                Ok(CompletedTxRolloverLaneV1 { flow_index, lane })
            }
            Err(error) => {
                drop(error.into_value());
                lane.terminal_release();
                Err(RuntimeFailure::fatal_static(
                    "Tx rollover shutdown completion failed",
                ))
            }
        }
    }
}

impl WorkerTxRolloverReadyV1 {
    pub(crate) fn begin(self, request: TxRolloverRequestV1) -> WorkerTxRolloverBeginV1 {
        let Self {
            mut requests,
            completions,
            wake,
        } = self;
        match requests.try_push(request) {
            Ok(()) => {
                wake.notify();
                WorkerTxRolloverBeginV1::Published(std::mem::ManuallyDrop::new(
                    WorkerTxRolloverPendingV1 {
                        requests,
                        completions,
                        wake,
                    },
                ))
            }
            Err(error) => {
                let request = match error {
                    DeferredSpscPushErrorV1::Full(request)
                    | DeferredSpscPushErrorV1::ConsumerClosed(request)
                    | DeferredSpscPushErrorV1::CursorExhausted(request)
                    | DeferredSpscPushErrorV1::Corrupted(request) => request,
                };
                request.finish_redundant();
                WorkerTxRolloverBeginV1::Rejected(std::mem::ManuallyDrop::new(Self {
                    requests,
                    completions,
                    wake,
                }))
            }
        }
    }
}

impl WorkerTxRolloverPendingV1 {
    pub(crate) fn try_complete(self) -> Result<WorkerTxRolloverProgressV1, RuntimeFailure> {
        let Self {
            requests,
            mut completions,
            wake,
        } = self;
        let Some(completion) = completions.try_pop().map_err(|_| {
            RuntimeFailure::fatal_static("Tx rollover completion lane was corrupted")
        })?
        else {
            return Ok(WorkerTxRolloverProgressV1::Pending(Self {
                requests,
                completions,
                wake,
            }));
        };
        Ok(WorkerTxRolloverProgressV1::Complete {
            ready: WorkerTxRolloverReadyV1 {
                requests,
                completions,
                wake,
            },
            result: completion,
        })
    }
}

impl TxRolloverBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "Tx rollover control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        flow_index: usize,
    ) -> Result<WorkerTxRolloverReadyV1, RuntimeFailure> {
        self.workers
            .get_mut(flow_index)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("Tx rollover worker lane was reused"))
    }

    pub(crate) fn take_control_plane(&mut self) -> Result<ControlTxRolloversV1, RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) {
            return Err(RuntimeFailure::fatal_static(
                "Tx rollover lanes started before worker transfer",
            ));
        }
        Ok(ControlTxRolloversV1 {
            lanes: self
                .control
                .take()
                .ok_or_else(|| RuntimeFailure::fatal_static("Tx rollover lanes were reused"))?,
            next: 0,
            pending: None,
        })
    }
}

impl ControlTxRolloversV1 {
    pub(in crate::control_plane) fn finish_for_shutdown(&mut self) -> Result<(), RuntimeFailure> {
        if let Some(mut pending) = self.pending.take() {
            if let Some(reservation) = pending.reservation.take() {
                match reservation {
                    Pending(reservation) => {
                        reservation.cancel().map_err(|error| {
                            RuntimeFailure::fatal(format_args!(
                                "shutdown could not cancel pending Tx rollover reservation: {error}"
                            ))
                        })?;
                    }
                    Ready(transaction) => {
                        transaction.cancel_unpublished().map_err(|error| {
                            RuntimeFailure::fatal(format_args!(
                                "shutdown could not cancel ready Tx rollover reservation: {error}"
                            ))
                        })?;
                    }
                }
            }
            pending.request.finish_for_shutdown();
            let completed = pending.completion.resolve_shutdown()?;
            let lane = self.lanes.get_mut(completed.flow_index).ok_or_else(|| {
                RuntimeFailure::fatal_static("Tx shutdown completed foreign flow")
            })?;
            if lane.completions.replace(completed.lane).is_some() {
                return Err(RuntimeFailure::fatal_static(
                    "Tx shutdown completion lane occupied",
                ));
            }
        }
        for lane in &mut self.lanes {
            while let Some(mut request) = lane.requests.try_pop().map_err(|_| {
                RuntimeFailure::fatal_static("Tx rollover request lane was corrupted at shutdown")
            })? {
                if let Some(proxy) = request.control_proxy.take() {
                    proxy.finish();
                }
            }
        }
        Ok(())
    }

    pub(in crate::control_plane) fn try_take_one(
        &mut self,
        identity_authority: &mut ControlPlaneTxIdentityAuthorityV1,
    ) -> Result<Option<OwnedTxRolloverV1>, RuntimeFailure> {
        if self.pending.is_some() {
            return Ok(self.pending.take());
        }
        if self.lanes.is_empty() {
            return Ok(None);
        }
        let start = self.next % self.lanes.len();
        for offset in 0..self.lanes.len() {
            let flow_index = (start + offset) % self.lanes.len();
            match self.lanes[flow_index].requests.try_pop() {
                Ok(Some(request)) => {
                    let identity = identity_authority
                        .mint_bound_replacement(request.exhaustion.session_id())
                        .map_err(|_| {
                            RuntimeFailure::fatal_static(
                                "control-plane Tx rollover identity preparation failed",
                            )
                        })?;
                    let completion =
                        self.lanes[flow_index].completions.take().ok_or_else(|| {
                            RuntimeFailure::fatal_static("Tx rollover lane overlapped")
                        })?;
                    self.next = (flow_index + 1) % self.lanes.len();
                    return Ok(Some(OwnedTxRolloverV1 {
                        flow_index,
                        request: request.bind_identity(identity)?,
                        reservation: None,
                        completion: TxRolloverCompletionPermitV1 {
                            flow_index,
                            lane: completion,
                        },
                    }));
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(RuntimeFailure::fatal_static(
                        "Tx rollover request lane was corrupted",
                    ));
                }
            }
        }
        self.next = (start + 1) % self.lanes.len();
        Ok(None)
    }
}

impl OwnedTxRolloverV1 {
    pub(in crate::control_plane) fn try_execute(
        mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        sequences: &mut IcmpSequenceControlOwnersV1,
        cfg: &RuntimeConfig,
    ) -> Result<TxRolloverControlProgressV1, RuntimeFailure> {
        let flow = flows.get(self.flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("Tx rollover referenced an unknown flow")
        })?;
        if !flow.primary_payload_allows_tx_handoff() {
            return Ok(TxRolloverControlProgressV1 {
                pending: Some(self),
                complete: None,
            });
        }
        let reservation = match self.reservation.take() {
            Some(Pending(reservation)) => reservation.try_complete().map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane Tx rollover reservation failed: {error}"
                ))
            })?,
            Some(ready @ Ready(_)) => ready,
            None => match flow.begin_reserve_client_flow_owned() {
                Ok(reservation) => reservation,
                Err(error) if error.class() == RetryableContention => {
                    // Another control-plane lifecycle may retain this flow's
                    // unique writer while its reader drain completes. Keep
                    // every rollover resource in this request and let that
                    // lifecycle advance later in the same fair service pass.
                    return Ok(TxRolloverControlProgressV1 {
                        pending: Some(self),
                        complete: None,
                    });
                }
                Err(error) => {
                    publish_worker_reason(
                        Error,
                        ProtocolState,
                        [
                            110,
                            error.diagnostic_code(),
                            u64::try_from(self.flow_index).unwrap_or(u64::MAX),
                            0,
                        ],
                    )
                    .discard_observational();
                    return Err(RuntimeFailure::fatal(format_args!(
                        "control-plane Tx rollover reservation failed: {error}"
                    )));
                }
            },
        };
        let transition = match reservation {
            Pending(reservation) => {
                self.reservation = Some(Pending(reservation));
                return Ok(TxRolloverControlProgressV1 {
                    pending: Some(self),
                    complete: None,
                });
            }
            Ready(transaction) => transaction,
        };
        // The first observation avoids issuing a writer ticket while a
        // packet-bearing primary payload is still live. Revalidate only after
        // owning the exact flow writer: otherwise another writer could move
        // the primary handshake between admission and reservation, allowing
        // this rollover to overwrite its retryable packet owner.
        if !flow.primary_payload_allows_tx_handoff() {
            transition.cancel_unpublished().map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane Tx rollover could not release its deferred flow writer: {error}"
                ))
            })?;
            return Ok(TxRolloverControlProgressV1 {
                pending: Some(self),
                complete: None,
            });
        }
        let result = sequences
            .bind_ready_sequence_installation(self.flow_index, self.request, flow, transition, cfg)?
            .execute()?;
        let completed = self.completion.resolve(result)?;
        Ok(TxRolloverControlProgressV1::complete(completed))
    }
}
