//! Atomic transition kernels shared by production and Loom.

#[cfg(not(test))]
use crate::authority::epoch_lane_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
mod absolute_deadline;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod absolute_deadline_loom;
#[cfg(all(test, not(loom)))]
mod allocation_tests;

mod deferred_publication;
mod deferred_spsc;
#[cfg(test)]
mod deferred_spsc_tests;
mod icmp_timing;
mod idle_transition;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) mod loom_backend;
mod maintenance_repair;
mod monotonic_clock;
mod ordered_receive_frontier;
#[cfg(test)]
pub(crate) use ordered_receive_frontier::test_support::complete_modeled;
mod pending_wake;
mod prepared_session;
mod publication_control;
mod stats_frontier;
mod worker_socket_ownership;

pub(crate) use absolute_deadline::{AbsoluteDeadlineCoreV1, AbsoluteDeadlineErrorV1};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use deferred_publication::DeferredFinalityErrorV1;
pub(crate) use deferred_publication::{
    ActiveSinkTransactionCoreV1, CancellableDiagnosticEnvelopeV1, ConsumerDiagnosticDetailV1,
    DIAGNOSTIC_PACKET_DETAIL_BYTES_V1, DIAGNOSTIC_PACKET_DETAIL_STORAGE_BYTES_V1,
    DeferredProducerFinalityCoreV1, DeferredSinkResourceV1, FreeDiagnosticDetailV1,
    PrinterSinkBootstrapCoreV1, QueuedDiagnosticDetailV1, ReturnedDiagnosticDetailV1,
    SinkDegradationCapabilityV1, SinkHandoffResultV1, StartupSinkTransactionCoreV1,
};
pub(crate) use deferred_spsc::{
    DeferredSpscCancelValuesV1, DeferredSpscCancellationEvidenceV1,
    DeferredSpscCancellationValueV1, DeferredSpscConsumerV1, DeferredSpscCoreOwnerV1,
    DeferredSpscCreateErrorV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1,
    OwnershipTransferOutcomeV1, deferred_spsc_cancellable_v1, deferred_spsc_heap_bytes_v1,
    deferred_spsc_owned_v1, deferred_spsc_v1, deferred_spsc_workspace_bytes_v1,
};
pub(crate) use icmp_timing::{
    IcmpTimingFeedbackV1, IcmpTimingSettingsErrorV1, IcmpTimingSettingsV1, IcmpTimingWriterCoreV1,
    PublishedIcmpTimingV1,
};
pub(crate) use idle_transition::{
    IdleTransitionAttempt, IdleTransitionBackend, RevalidatedDeadlineV1, attempt_idle_transition,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use loom_backend::{LoomAtomicBool, LoomAtomicU8, LoomAtomicU64, LoomMonotonicClockV1};
pub(crate) use maintenance_repair::MaintenanceRepairCore;
pub(crate) use monotonic_clock::{MonotonicClockV1, MonotonicDeadlineV1, SystemMonotonicClockV1};
pub(crate) use ordered_receive_frontier::{
    IdleFrontierCertificateV1, OrderedFrontierErrorV1, OrderedFrontierV1, OrderedLatencyConsumerV1,
    OrderedLatencyCoreOwnerV1, OrderedLatencyProducerV1, OrderedLatencySampleV1,
    ReceiveFrontierReservationV1, ReceivedFrontierPacketV1, StatsLatencyCompletionEvidenceV1,
    ordered_latency_frontier_v1, ordered_latency_workspace_bytes_v1,
};
#[cfg(all(loom, test))]
pub(crate) use ordered_receive_frontier::{
    frontier_with_post_rmw_certificate_for_negative_control,
    frontier_without_certification_for_negative_control,
};
pub(crate) use pending_wake::{PendingWakeCoreV1, SpscWakeCoreV1};
pub(crate) use prepared_session::PreparedSessionGeneration;
pub(crate) use publication_control::{
    StatsPublicationOrderError, WakePublicationV1, accept_stats_delta, accept_stats_flush_marker,
    clear_wake_pending, publish_wake_generation, wake_drain_is_stable,
};
pub(crate) use stats_frontier::{StatsFrontierAtomicV1, stats_frontier_atomic_v1};
pub(crate) use worker_socket_ownership::WorkerSocketOwnershipClaimV1;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod deferred_publication_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod deferred_spsc_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod pending_wake_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod worker_socket_ownership_loom;

const EPOCH_GATE_CLOSING_BIT: u64 = 1_u64 << (u64::BITS - 1);
const EPOCH_GATE_CLOSED_BIT: u64 = 1_u64 << (u64::BITS - 2);
const EPOCH_GATE_STATE_MASK: u64 = EPOCH_GATE_CLOSING_BIT | EPOCH_GATE_CLOSED_BIT;
const EPOCH_LANE_ACTIVE_BIT: u64 = 1_u64 << (u64::BITS - 1);
const EPOCH_GENERATION_MASK: u64 = !EPOCH_GATE_STATE_MASK;

pub(crate) trait AtomicU64Authority {
    fn load_acquire(&self) -> u64;
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64>;
}

pub(crate) trait AtomicBoolAuthority {
    fn load_acquire(&self) -> bool;
    fn claim_acqrel(&self) -> bool;
    fn store_release(&self, value: bool);
}

pub(crate) trait AtomicU64Value {
    fn load_acquire(&self) -> u64;
    fn store_release(&self, value: u64);
}

pub(crate) trait AtomicU8Authority {
    fn load_acquire(&self) -> u8;
    fn store_release(&self, value: u8);
    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8>;
    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8>;
}

pub(crate) trait AtomicObservationWord {
    fn load_acquire(&self) -> u64;
    fn load_relaxed(&self) -> u64;
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn store_relaxed(&self, value: u64);
    fn store_release(&self, value: u64);
}

impl AtomicU64Authority for std::sync::atomic::AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        std::sync::atomic::AtomicU64::compare_exchange(
            self,
            current,
            next,
            std::sync::atomic::Ordering::Release,
            std::sync::atomic::Ordering::Acquire,
        )
    }
}

impl AtomicBoolAuthority for std::sync::atomic::AtomicBool {
    fn load_acquire(&self) -> bool {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn claim_acqrel(&self) -> bool {
        self.compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    }

    fn store_release(&self, value: bool) {
        self.store(value, std::sync::atomic::Ordering::Release);
    }
}

impl AtomicU64Value for std::sync::atomic::AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.store(value, std::sync::atomic::Ordering::Release);
    }
}

impl AtomicU8Authority for std::sync::atomic::AtomicU8 {
    fn load_acquire(&self) -> u8 {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn store_release(&self, value: u8) {
        self.store(value, std::sync::atomic::Ordering::Release);
    }

    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        std::sync::atomic::AtomicU8::compare_exchange(
            self,
            current,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
    }

    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        std::sync::atomic::AtomicU8::compare_exchange(
            self,
            current,
            next,
            std::sync::atomic::Ordering::Release,
            std::sync::atomic::Ordering::Acquire,
        )
    }
}

impl AtomicObservationWord for std::sync::atomic::AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn load_relaxed(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            std::sync::atomic::Ordering::Release,
            std::sync::atomic::Ordering::Acquire,
        )
    }

    fn store_relaxed(&self, value: u64) {
        self.store(value, std::sync::atomic::Ordering::Relaxed);
    }

    fn store_release(&self, value: u64) {
        self.store(value, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllocationStepError {
    QueueFull,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FifoTicketError {
    Exhausted,
    OwnershipLost,
    CancellationCorrupted,
}

pub(crate) fn allocate_bounded_u64<A: AtomicU64Authority>(
    authority: &A,
    lower_bound: &A,
    maximum_outstanding: u64,
) -> Result<u64, AllocationStepError> {
    loop {
        // Observe the lower bound first. A serving-ticket publication is
        // ordered after allocation of that ticket, so its Acquire load makes
        // the corresponding `next` publication visible. Loading `next` first
        // can combine a stale allocation frontier with a newer serving value
        // and falsely report exhaustion during ordinary FIFO progress.
        let lower_bound = lower_bound.load_acquire();
        let current = authority.load_acquire();
        let outstanding = current
            .checked_sub(lower_bound)
            .ok_or(AllocationStepError::Exhausted)?;
        if outstanding >= maximum_outstanding {
            return Err(AllocationStepError::QueueFull);
        }
        let next = current
            .checked_add(1)
            .ok_or(AllocationStepError::Exhausted)?;
        if authority.compare_acqrel(current, next).is_ok() {
            return Ok(current);
        }
    }
}

pub(crate) fn mark_fifo_ticket_cancelled<A: AtomicU64Authority>(
    cancelled_slot: &A,
    ticket: u64,
) -> Result<(), FifoTicketError> {
    cancelled_slot
        .compare_release(0, ticket)
        .map(|_| ())
        .map_err(|_| FifoTicketError::CancellationCorrupted)
}

pub(crate) fn release_fifo_ticket<A: AtomicU64Authority>(
    serving_ticket: &A,
    ticket: u64,
) -> Result<u64, FifoTicketError> {
    let next = ticket.checked_add(1).ok_or(FifoTicketError::Exhausted)?;
    serving_ticket
        .compare_acqrel(ticket, next)
        .map(|_| next)
        .map_err(|_| FifoTicketError::OwnershipLost)
}

pub(crate) fn stabilize_fifo_cancellation<
    Serving: AtomicU64Authority,
    Cancelled: AtomicU64Authority,
>(
    serving_ticket: &Serving,
    cancelled_slot: &Cancelled,
    ticket: u64,
) -> Result<(), FifoTicketError> {
    loop {
        let serving = serving_ticket.load_acquire();
        if serving > ticket {
            return match cancelled_slot.compare_acqrel(ticket, 0) {
                Ok(_) | Err(0) => Ok(()),
                Err(_) => Err(FifoTicketError::CancellationCorrupted),
            };
        }
        if serving == ticket {
            if skip_cancelled_fifo_ticket(serving_ticket, cancelled_slot)? {
                return Ok(());
            }
            // Another owner may have cleared this slot and still be advancing
            // `serving`. Recheck that publication instead of misclassifying
            // the transient handoff as corruption.
            continue;
        }
        // Publish the cancellation into the serving ticket's release sequence.
        // A later AcqRel owner release must observe this RMW before scanning
        // the cancellation slot, closing the mark-versus-release race.
        if serving_ticket.compare_acqrel(serving, serving).is_ok() {
            return Ok(());
        }
    }
}

pub(crate) fn skip_cancelled_fifo_ticket<
    Serving: AtomicU64Authority,
    Cancelled: AtomicU64Authority,
>(
    serving_ticket: &Serving,
    cancelled_slot: &Cancelled,
) -> Result<bool, FifoTicketError> {
    let serving = serving_ticket.load_acquire();
    if cancelled_slot.load_acquire() != serving {
        return Ok(false);
    }
    let next = serving.checked_add(1).ok_or(FifoTicketError::Exhausted)?;
    match cancelled_slot.compare_acqrel(serving, 0) {
        Ok(_) => {}
        Err(0) => return Ok(false),
        Err(_) => return Err(FifoTicketError::CancellationCorrupted),
    }
    match serving_ticket.compare_acqrel(serving, next) {
        Ok(_) => {}
        Err(observed) if observed >= next => {}
        Err(_) => return Err(FifoTicketError::CancellationCorrupted),
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpectedPublicationError {
    Exhausted,
    Changed(u64),
}

pub(crate) fn publish_expected_u64<A: AtomicU64Authority>(
    authority: &A,
    expected: u64,
) -> Result<u64, ExpectedPublicationError> {
    let next = expected
        .checked_add(1)
        .ok_or(ExpectedPublicationError::Exhausted)?;
    authority
        .compare_release(expected, next)
        .map(|_| next)
        .map_err(ExpectedPublicationError::Changed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaneAdmissionError {
    Closed,
    Occupied,
    EpochExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochRefreshError {
    Admission(LaneAdmissionError),
    Changed { expected: u64, observed: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriterCountError {
    Exhausted,
    Empty,
}

pub(crate) fn announce_writer<A: AtomicU64Authority>(count: &A) -> Result<u64, WriterCountError> {
    loop {
        let current = count.load_acquire();
        let next = current.checked_add(1).ok_or(WriterCountError::Exhausted)?;
        if count.compare_acqrel(current, next).is_ok() {
            return Ok(next);
        }
    }
}

pub(crate) fn withdraw_writer<A: AtomicU64Authority>(count: &A) -> Result<bool, WriterCountError> {
    loop {
        let current = count.load_acquire();
        let next = current.checked_sub(1).ok_or(WriterCountError::Empty)?;
        if count.compare_acqrel(current, next).is_ok() {
            return Ok(next == 0);
        }
    }
}

/// Stable owner of one epoch-gate atomic.
///
/// The owner is moved into the closing permit.  Consequently a terminal
/// transition cannot be paired with a different gate by a caller.
pub(crate) trait EpochGateOwnerV1 {
    type Gate: AtomicU64Authority;

    fn epoch_gate(&self) -> &Self::Gate;

    /// Explicit normal finalization for the bound owner. Armed permit `Drop`
    /// never invokes this operation.
    fn terminal_release(self);
}

impl<A: AtomicU64Authority> EpochGateOwnerV1 for &A {
    type Gate = A;

    fn epoch_gate(&self) -> &Self::Gate {
        self
    }

    fn terminal_release(self) {}
}

impl<A: AtomicU64Authority> EpochGateOwnerV1 for std::sync::Arc<A> {
    type Gate = A;

    fn epoch_gate(&self) -> &Self::Gate {
        self
    }

    fn terminal_release(self) {
        drop(self);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<A: AtomicU64Authority> EpochGateOwnerV1 for loom::sync::Arc<A> {
    type Gate = A;

    fn epoch_gate(&self) -> &Self::Gate {
        self
    }

    fn terminal_release(self) {
        drop(self);
    }
}

#[must_use = "a closing epoch gate must be finished or cancelled"]
pub(crate) struct ClosingEpochGateV1<Owner: EpochGateOwnerV1> {
    owner: Option<std::mem::ManuallyDrop<Owner>>,
    previous_epoch: u64,
    next_epoch: u64,
}

#[must_use = "a closed epoch gate must be reopened or explicitly retained"]
pub(crate) struct ClosedEpochGateV1<Owner: EpochGateOwnerV1> {
    owner: Option<std::mem::ManuallyDrop<Owner>>,
    next_epoch: u64,
}

impl<Owner: EpochGateOwnerV1> std::fmt::Debug for ClosingEpochGateV1<Owner> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClosingEpochGateV1")
            .field("previous_epoch", &self.previous_epoch)
            .field("next_epoch", &self.next_epoch)
            .finish_non_exhaustive()
    }
}

impl<Owner: EpochGateOwnerV1> std::fmt::Debug for ClosedEpochGateV1<Owner> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClosedEpochGateV1")
            .field("next_epoch", &self.next_epoch)
            .finish_non_exhaustive()
    }
}

impl<Owner: EpochGateOwnerV1> ClosingEpochGateV1<Owner> {
    pub(crate) const fn previous_epoch(&self) -> u64 {
        self.previous_epoch
    }

    pub(crate) const fn next_epoch(&self) -> u64 {
        self.next_epoch
    }

    pub(crate) fn finish(mut self) -> Result<ClosedEpochGateV1<Owner>, EpochGateTransitionError> {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("closing epoch permit lost its gate owner")
        });
        let closing = encode_gate(EpochGatePhase::Closing, self.next_epoch)?;
        let closed = encode_gate(EpochGatePhase::Closed, self.next_epoch)?;
        owner
            .epoch_gate()
            .compare_acqrel(closing, closed)
            .map_err(|_| EpochGateTransitionError::Changed)?;
        Ok(ClosedEpochGateV1 {
            owner: Some(owner),
            next_epoch: self.next_epoch,
        })
    }

    pub(crate) fn cancel(mut self) -> Result<(), EpochGateTransitionError> {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("closing epoch permit lost its gate owner")
        });
        let closing = encode_gate(EpochGatePhase::Closing, self.next_epoch)?;
        let open = encode_gate(EpochGatePhase::Open, self.next_epoch)?;
        owner
            .epoch_gate()
            .compare_release(closing, open)
            .map_err(|_| EpochGateTransitionError::Changed)?;
        std::mem::ManuallyDrop::into_inner(owner).terminal_release();
        Ok(())
    }
}

impl<Owner: EpochGateOwnerV1> Drop for ClosingEpochGateV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-closingepochgate-drop|drop"]
    fn drop(&mut self) {}
}

impl<Owner: EpochGateOwnerV1> ClosedEpochGateV1<Owner> {
    pub(crate) const fn next_epoch(&self) -> u64 {
        self.next_epoch
    }

    pub(crate) fn owner(&self) -> &Owner {
        self.owner.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("closed epoch permit lost its gate owner")
        })
    }

    pub(crate) fn confirm(&self) -> Result<(), EpochGateTransitionError> {
        let expected = encode_gate(EpochGatePhase::Closed, self.next_epoch)?;
        (self.owner().epoch_gate().load_acquire() == expected)
            .then_some(())
            .ok_or(EpochGateTransitionError::Changed)
    }

    pub(crate) fn reopen(mut self) -> Result<(), EpochGateTransitionError> {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("closed epoch permit lost its gate owner")
        });
        let closed = encode_gate(EpochGatePhase::Closed, self.next_epoch)?;
        let open = encode_gate(EpochGatePhase::Open, self.next_epoch)?;
        owner
            .epoch_gate()
            .compare_release(closed, open)
            .map_err(|_| EpochGateTransitionError::Changed)?;
        std::mem::ManuallyDrop::into_inner(owner).terminal_release();
        Ok(())
    }

    pub(crate) fn retain_closed(mut self) -> Result<(), EpochGateTransitionError> {
        self.confirm()?;
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("closed epoch permit lost its gate owner")
        });
        std::mem::ManuallyDrop::into_inner(owner).terminal_release();
        Ok(())
    }
}

impl<Owner: EpochGateOwnerV1> Drop for ClosedEpochGateV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-closedepochgate-drop|drop"]
    fn drop(&mut self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochGatePhase {
    Open,
    Closing,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochGateTransitionError {
    Closed,
    Changed,
    EpochExhausted,
}

fn encode_gate(phase: EpochGatePhase, generation: u64) -> Result<u64, EpochGateTransitionError> {
    if generation > EPOCH_GENERATION_MASK {
        return Err(EpochGateTransitionError::EpochExhausted);
    }
    let state = match phase {
        EpochGatePhase::Open => 0,
        EpochGatePhase::Closing => EPOCH_GATE_CLOSING_BIT,
        EpochGatePhase::Closed => EPOCH_GATE_CLOSED_BIT,
    };
    Ok(state | generation)
}

pub(crate) fn decode_epoch_gate(
    value: u64,
) -> Result<(EpochGatePhase, u64), EpochGateTransitionError> {
    let phase = match value & EPOCH_GATE_STATE_MASK {
        0 => EpochGatePhase::Open,
        EPOCH_GATE_CLOSING_BIT => EpochGatePhase::Closing,
        EPOCH_GATE_CLOSED_BIT => EpochGatePhase::Closed,
        _ => return Err(EpochGateTransitionError::Changed),
    };
    Ok((phase, value & EPOCH_GENERATION_MASK))
}

pub(crate) fn epoch_gate_is_closed(value: u64) -> bool {
    matches!(
        decode_epoch_gate(value),
        Ok((EpochGatePhase::Closing | EpochGatePhase::Closed, _))
    )
}

pub(crate) fn close_epoch_gate<Owner: EpochGateOwnerV1>(
    owner: Owner,
) -> Result<ClosingEpochGateV1<Owner>, EpochGateTransitionError> {
    let gate = owner.epoch_gate();
    let observed = gate.load_acquire();
    let (phase, previous_epoch) = decode_epoch_gate(observed)?;
    if phase != EpochGatePhase::Open {
        return Err(EpochGateTransitionError::Closed);
    }
    let next_epoch = previous_epoch
        .checked_add(1)
        .filter(|epoch| *epoch <= EPOCH_GENERATION_MASK)
        .ok_or(EpochGateTransitionError::EpochExhausted)?;
    let closing = encode_gate(EpochGatePhase::Closing, next_epoch)?;
    gate.compare_acqrel(observed, closing)
        .map_err(|_| EpochGateTransitionError::Changed)?;
    Ok(ClosingEpochGateV1 {
        owner: Some(std::mem::ManuallyDrop::new(owner)),
        previous_epoch,
        next_epoch,
    })
}

pub(crate) fn close_expected_epoch_gate<Owner: EpochGateOwnerV1>(
    owner: Owner,
    expected_epoch: u64,
) -> Result<ClosingEpochGateV1<Owner>, EpochGateTransitionError> {
    let gate = owner.epoch_gate();
    let expected = encode_gate(EpochGatePhase::Open, expected_epoch)?;
    let next_epoch = expected_epoch
        .checked_add(1)
        .filter(|epoch| *epoch <= EPOCH_GENERATION_MASK)
        .ok_or(EpochGateTransitionError::EpochExhausted)?;
    let closing = encode_gate(EpochGatePhase::Closing, next_epoch)?;
    gate.compare_acqrel(expected, closing)
        .map_err(|_| EpochGateTransitionError::Changed)?;
    Ok(ClosingEpochGateV1 {
        owner: Some(std::mem::ManuallyDrop::new(owner)),
        previous_epoch: expected_epoch,
        next_epoch,
    })
}

fn encode_idle_lane(generation: u64) -> Result<u64, LaneAdmissionError> {
    (generation <= EPOCH_GENERATION_MASK)
        .then_some(generation)
        .ok_or(LaneAdmissionError::EpochExhausted)
}

fn encode_active_lane(generation: u64) -> Result<u64, LaneAdmissionError> {
    encode_idle_lane(generation).map(|idle| idle | EPOCH_LANE_ACTIVE_BIT)
}

#[must_use]
pub(crate) struct EpochLanePermit<Gate, Lane>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    gate: Option<std::mem::ManuallyDrop<Gate>>,
    lane: Option<std::mem::ManuallyDrop<Lane>>,
    epoch: u64,
}

impl<Gate, Lane> EpochLanePermit<Gate, Lane>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Consumes the exact admitted lane and publishes its terminal release.
    ///
    /// This is the only normal release path. An armed value reaching `Drop`
    /// is abandonment and deliberately leaves the lane occupied so that a
    /// successor can never treat unresolved reader authority as free.
    pub(crate) fn release(mut self) -> Result<(), LaneAdmissionError> {
        let gate = self.gate.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("epoch lane permit lost its gate")
        });
        let lane = self.lane.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("epoch lane permit lost its lane")
        });
        let result = release_epoch_lane(&**gate, &**lane, self.epoch);
        drop(std::mem::ManuallyDrop::into_inner(lane));
        drop(std::mem::ManuallyDrop::into_inner(gate));
        result
    }
}

impl<Gate, Lane> Drop for EpochLanePermit<Gate, Lane>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-epochlanepermit-drop|drop"]
    fn drop(&mut self) {
        if self.gate.is_some() || self.lane.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(2));
        }
    }
}

#[doc = "pkthere-authority-operation|single-writer-lane-acquisition"]
pub(crate) fn acquire_epoch_lane<Gate, Lane>(
    gate: Gate,
    lane: Lane,
) -> Result<EpochLanePermit<Gate, Lane>, LaneAdmissionError>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    let observed = gate.load_acquire();
    let (phase, epoch) =
        decode_epoch_gate(observed).map_err(|_| LaneAdmissionError::EpochExhausted)?;
    if phase != EpochGatePhase::Open {
        return Err(LaneAdmissionError::Closed);
    }
    let idle = encode_idle_lane(epoch)?;
    let active = encode_active_lane(epoch)?;
    match lane.compare_acqrel(idle, active) {
        Ok(_) => {}
        Err(current) if current & !EPOCH_LANE_ACTIVE_BIT > epoch => {
            return Err(LaneAdmissionError::Closed);
        }
        Err(_) => return Err(LaneAdmissionError::Occupied),
    }
    if gate.load_acquire() != observed {
        release_epoch_lane(&*gate, &*lane, epoch)?;
        return Err(LaneAdmissionError::Closed);
    }
    Ok(EpochLanePermit {
        gate: Some(std::mem::ManuallyDrop::new(gate)),
        lane: Some(std::mem::ManuallyDrop::new(lane)),
        epoch,
    })
}

/// Reacquires a lane only when the publication epoch is identical to the one
/// released before an external snapshot was captured.
///
/// A successful ordinary admission at a different epoch is immediately
/// released. Callers therefore never receive authority for stale snapshot
/// data collected across a topology publication.
pub(crate) fn reacquire_expected_epoch_lane<Gate, Lane>(
    gate: Gate,
    lane: Lane,
    expected_epoch: u64,
) -> Result<EpochLanePermit<Gate, Lane>, EpochRefreshError>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    let permit = acquire_epoch_lane(gate, lane).map_err(EpochRefreshError::Admission)?;
    let observed = permit.epoch();
    if observed == expected_epoch {
        return Ok(permit);
    }
    permit.release().map_err(EpochRefreshError::Admission)?;
    Err(EpochRefreshError::Changed {
        expected: expected_epoch,
        observed,
    })
}

#[doc = "pkthere-authority-operation|contended-lane-acquisition"]
pub(crate) fn acquire_contended_epoch_lane<Gate, Lane>(
    gate: Gate,
    lane: Lane,
) -> Result<EpochLanePermit<Gate, Lane>, LaneAdmissionError>
where
    Gate: std::ops::Deref,
    Lane: std::ops::Deref,
    Gate::Target: AtomicU64Authority,
    Lane::Target: AtomicU64Authority,
{
    acquire_epoch_lane(gate, lane)
}

#[doc = "pkthere-authority-operation|generational-lane-release"]
fn release_epoch_lane<G: AtomicU64Authority + ?Sized, L: AtomicU64Authority + ?Sized>(
    gate: &G,
    lane: &L,
    epoch: u64,
) -> Result<(), LaneAdmissionError> {
    let active = encode_active_lane(epoch)?;
    let gate_value = gate.load_acquire();
    let (_, gate_generation) =
        decode_epoch_gate(gate_value).map_err(|_| LaneAdmissionError::EpochExhausted)?;
    let release_generation = if gate_generation == epoch {
        epoch
    } else {
        let next_epoch = epoch
            .checked_add(1)
            .filter(|generation| *generation <= EPOCH_GENERATION_MASK)
            .ok_or(LaneAdmissionError::EpochExhausted)?;
        if gate_generation != next_epoch {
            return Err(LaneAdmissionError::Occupied);
        }
        next_epoch
    };
    let idle = encode_idle_lane(release_generation)?;
    lane.compare_release(active, idle)
        .map(|_| ())
        .map_err(|_| LaneAdmissionError::Occupied)
}

/// Advances one lane to the closing generation. A successful transition is
/// the lane's acknowledgement that no reader from the previous generation can
/// subsequently become active.
pub(crate) fn acknowledge_epoch_lane_for_writer<A, Owner>(
    lane: &A,
    transition: &ClosingEpochGateV1<Owner>,
) -> Result<bool, LaneAdmissionError>
where
    A: AtomicU64Authority,
    Owner: EpochGateOwnerV1,
{
    let previous_idle = encode_idle_lane(transition.previous_epoch())?;
    let previous_active = encode_active_lane(transition.previous_epoch())?;
    let next_idle = encode_idle_lane(transition.next_epoch())?;
    loop {
        let current = lane.load_acquire();
        if current == next_idle {
            return Ok(true);
        }
        if current == previous_active {
            return Ok(false);
        }
        if current != previous_idle {
            return Err(LaneAdmissionError::Occupied);
        }
        match lane.compare_acqrel(previous_idle, next_idle) {
            Ok(_) => return Ok(true),
            Err(observed) if observed == previous_active => return Ok(false),
            Err(observed) if observed == next_idle => return Ok(true),
            Err(_) => continue,
        }
    }
}

#[inline]
pub(crate) fn epoch_lane_is_active(value: u64) -> bool {
    value & EPOCH_LANE_ACTIVE_BIT != 0
}

/// Reports whether a lane can participate in a closure from `epoch`.
///
/// A prior-generation active value is the acknowledgement still owed by a
/// reader that survived a cancelled close. Starting another generational
/// close before that reader releases would move the gate two generations
/// ahead and make its consuming permit impossible to discharge.
pub(crate) fn epoch_lane_ready_for_close(
    value: u64,
    epoch: u64,
) -> Result<bool, LaneAdmissionError> {
    let idle = encode_idle_lane(epoch)?;
    let active = encode_active_lane(epoch)?;
    if value == idle || value == active {
        return Ok(true);
    }
    if let Some(previous) = epoch.checked_sub(1)
        && value == encode_active_lane(previous)?
    {
        return Ok(false);
    }
    Err(LaneAdmissionError::Occupied)
}

/// Reports whether a nonblocking writer can close without creating an
/// asynchronous drain obligation. Unlike `epoch_lane_ready_for_close`, an
/// active reader in the current generation is ordinary contention: the
/// caller must return without advancing the gate generation.
pub(crate) fn epoch_lane_idle_for_immediate_close(
    value: u64,
    epoch: u64,
) -> Result<bool, LaneAdmissionError> {
    let idle = encode_idle_lane(epoch)?;
    let active = encode_active_lane(epoch)?;
    if value == idle {
        return Ok(true);
    }
    if value == active {
        return Ok(false);
    }
    if let Some(previous) = epoch.checked_sub(1)
        && value == encode_active_lane(previous)?
    {
        return Ok(false);
    }
    Err(LaneAdmissionError::Occupied)
}

#[cfg(all(test, loom))]
#[inline]
pub(crate) const fn lane_drain_wait_required(
    lanes_active: bool,
    observed_wake_generation: u64,
    current_wake_generation: u64,
    shutdown_requested: bool,
) -> bool {
    lanes_active && observed_wake_generation == current_wake_generation && !shutdown_requested
}

mod activity_observation;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use activity_observation::ActivityPublicationError;
pub(crate) use activity_observation::{
    ObservationPublicationError, publish_activity_lane, publish_observation_words,
    read_activity_lane, read_observation_binding,
};

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod epoch_lane_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod wake_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod writer_count_loom;
