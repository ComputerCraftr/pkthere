//! Fixed-capacity single-producer/single-consumer deferred transport.

use crate::authority::AuditedOperationScope;
use crate::authority::OperationId::RefcountClone;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::authority::shared_owner_allocation_bytes_v1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::marker::PhantomData;
use std::mem::{ManuallyDrop, MaybeUninit};

#[cfg(test)]
std::thread_local! {
    static TEST_SPSC_ABANDONMENTS: std::cell::Cell<[u64; 4]> = const { std::cell::Cell::new([0; 4]) };
}

fn record_spsc_abandonment(kind: usize) {
    #[cfg(test)]
    TEST_SPSC_ABANDONMENTS.with(|counts| {
        let mut next = counts.get();
        next[kind] = next[kind].saturating_add(1);
        counts.set(next);
    });
    #[cfg(not(test))]
    latch_emergency_failure_code(runtime_fatal_emergency_failure_code(
        20 + kind.to_le_bytes()[0],
    ));
}

#[cfg(test)]
pub(super) fn reset_spsc_abandonments_for_test() {
    TEST_SPSC_ABANDONMENTS.with(|counts| counts.set([0; 4]));
}

#[cfg(test)]
pub(super) fn spsc_abandonments_for_test() -> [u64; 4] {
    TEST_SPSC_ABANDONMENTS.with(std::cell::Cell::get)
}

/// Allocation-free ownership-transfer result for large physical owners.
/// Exactly one field is populated, so rejection returns ownership without a
/// heap allocation or a caller-selected terminal disposition.
#[must_use = "an ownership transfer must consume its accepted or rejected value"]
pub(crate) struct OwnershipTransferOutcomeV1<Accepted, Rejected> {
    accepted: Option<Accepted>,
    rejected: Option<Rejected>,
}

impl<Accepted, Rejected> OwnershipTransferOutcomeV1<Accepted, Rejected> {
    pub(crate) const fn accepted(value: Accepted) -> Self {
        Self {
            accepted: Some(value),
            rejected: None,
        }
    }

    pub(crate) const fn rejected(value: Rejected) -> Self {
        Self {
            accepted: None,
            rejected: Some(value),
        }
    }

    pub(crate) fn into_result(self) -> Result<Accepted, Rejected> {
        match (self.accepted, self.rejected) {
            (Some(accepted), None) => Ok(accepted),
            (None, Some(rejected)) => Err(rejected),
            _ => fatal_invariant_or_shutdown_static(
                "ownership-transfer outcome did not contain exactly one disposition",
            ),
        }
    }
}

#[cfg(all(loom, test))]
use loom::cell::UnsafeCell;
#[cfg(all(loom, test))]
use loom::sync::Arc;
#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
#[cfg(not(all(loom, test)))]
use std::cell::UnsafeCell;
#[cfg(not(all(loom, test)))]
use std::sync::Arc;

#[cfg(not(all(loom, test)))]
fn clone_spsc_owner<T>(owner: &Arc<T>) -> Arc<T> {
    let operation = AuditedOperationScope::enter(RefcountClone).unwrap_or_else(|error| {
        fatal_invariant_or_shutdown(format_args!(
            "deferred SPSC owner clone violated authority policy: {error}"
        ))
    });
    let clone = Arc::clone(owner);
    operation.terminal_release();
    clone
}

#[cfg(all(loom, test))]
fn clone_spsc_owner<T>(owner: &Arc<T>) -> Arc<T> {
    Arc::clone(owner)
}
#[cfg(not(all(loom, test)))]
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeferredSpscCreateErrorV1 {
    ZeroCapacity,
    CapacityTooLarge,
}

#[derive(Debug)]
#[must_use]
pub(crate) enum DeferredSpscPushErrorV1<T> {
    Full(T),
    ConsumerClosed(T),
    CursorExhausted(T),
    Corrupted(T),
}

impl<T> DeferredSpscPushErrorV1<T> {
    /// Returns the unique value that publication did not transfer.
    pub(crate) fn into_value(self) -> T {
        match self {
            Self::Full(value)
            | Self::ConsumerClosed(value)
            | Self::CursorExhausted(value)
            | Self::Corrupted(value) => value,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeferredSpscPopErrorV1 {
    Corrupted,
}

/// Causal proof minted only by the last normal endpoint terminal, after every
/// producer publication and consumer read has reached its linearization point.
pub(crate) struct DeferredSpscCancellationEvidenceV1 {
    _private: (),
}

mod retirement_seal {
    pub(crate) trait CancellationValue {}
    pub(crate) trait Policy {}
}

/// An item whose ownership has an explicit terminal when its SPSC lane is
/// cancelled before normal consumption.
pub(crate) trait DeferredSpscCancellationValueV1:
    retirement_seal::CancellationValue
{
    fn cancel_from_closed_lane(self, evidence: DeferredSpscCancellationEvidenceV1);
}

pub(crate) struct DeferredSpscDropValuesV1;
pub(crate) struct DeferredSpscCancelValuesV1;

impl retirement_seal::CancellationValue for super::QueuedDiagnosticDetailV1 {}
impl retirement_seal::CancellationValue for super::ReturnedDiagnosticDetailV1 {}
impl retirement_seal::CancellationValue for super::CancellableDiagnosticEnvelopeV1 {}
impl retirement_seal::Policy for DeferredSpscDropValuesV1 {}
impl retirement_seal::Policy for DeferredSpscCancelValuesV1 {}

pub(crate) trait DeferredSpscRetirementPolicyV1<T>: retirement_seal::Policy {
    fn retire(value: T);
}

impl<T> DeferredSpscRetirementPolicyV1<T> for DeferredSpscDropValuesV1 {
    fn retire(value: T) {
        drop(value);
    }
}

impl<T: DeferredSpscCancellationValueV1> DeferredSpscRetirementPolicyV1<T>
    for DeferredSpscCancelValuesV1
{
    fn retire(value: T) {
        value.cancel_from_closed_lane(DeferredSpscCancellationEvidenceV1 { _private: () });
    }
}

// SAFETY: the unique producer and consumer cursors grant exclusive slot
// access; Release head and tail publication transfer initialization ownership.
struct DeferredSpscSlotV1<T> {
    value: UnsafeCell<MaybeUninit<T>>,
}

impl<T> ReviewedSynchronizationOwnerV1 for DeferredSpscSlotV1<T> {}

impl<T> DeferredSpscSlotV1<T> {
    fn new() -> Self {
        Self {
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn write(&self, value: T) {
        #[cfg(not(all(loom, test)))]
        // SAFETY: only the unique producer writes a slot, and it does so only
        // after observing that the consumer has released the preceding value.
        unsafe {
            (*self.value.get()).write(value);
        }
        #[cfg(all(loom, test))]
        self.value.with_mut(|slot| {
            // SAFETY: the same SPSC cursor invariant as production grants the
            // producer exclusive access to this slot until head publication.
            unsafe { (*slot).write(value) };
        });
    }

    fn read(&self) -> T {
        #[cfg(not(all(loom, test)))]
        // SAFETY: an Acquire head observation proves the producer initialized
        // this slot, and only the unique consumer reads it before tail release.
        unsafe {
            (*self.value.get()).assume_init_read()
        }
        #[cfg(all(loom, test))]
        self.value.with(|slot| {
            // SAFETY: the same published-head invariant as production grants
            // the consumer exclusive read ownership of this initialized slot.
            unsafe { (*slot).assume_init_read() }
        })
    }
}

// SAFETY: access to each slot is exclusively assigned by the SPSC cursor
// protocol. T only crosses between the unique producer and consumer threads.
unsafe impl<T: Send> Send for DeferredSpscSlotV1<T> {}
// SAFETY: shared references never permit unsynchronized access; all slot
// reads/writes are guarded by the published head and released tail cursors.
unsafe impl<T: Send> Sync for DeferredSpscSlotV1<T> {}

#[must_use = "SPSC storage ownership must remain bound to its endpoints until teardown"]
struct DeferredSpscCoreV1<T, const N: usize, Policy = DeferredSpscDropValuesV1> {
    slots: [DeferredSpscSlotV1<T>; N],
    capacity: u64,
    head: AtomicU64,
    tail: AtomicU64,
    producer_open: AtomicBool,
    consumer_open: AtomicBool,
    remaining_owners: AtomicU8,
    storage_retired: AtomicBool,
    policy: PhantomData<Policy>,
}

/// Complete fixed storage charged to the pre-serving workspace for one SPSC
/// lane.  This includes the heap-resident core and both unique endpoint
/// values.  `deferred_spsc_owned_v1` additionally retains one core-owner
/// anchor, which callers request explicitly.
pub(crate) const fn deferred_spsc_workspace_bytes_v1<T, const N: usize>(
    retained_core_owner: bool,
) -> usize {
    let base = size_of::<DeferredSpscCoreV1<T, N>>()
        .saturating_add(size_of::<DeferredSpscProducerV1<T, N>>())
        .saturating_add(size_of::<DeferredSpscConsumerV1<T, N>>());
    if retained_core_owner {
        base.saturating_add(size_of::<DeferredSpscCoreOwnerV1<T, N>>())
    } else {
        base
    }
}

/// Actual heap request for one queue. Endpoint-containing workspace arrays
/// account for their own inline pointers; charging those here would count
/// them twice. Overflow saturates so the whole-runtime budget rejects it.
pub(crate) fn deferred_spsc_heap_bytes_v1<T, const N: usize>() -> usize {
    shared_owner_allocation_bytes_v1::<DeferredSpscCoreV1<T, N>>().unwrap_or(usize::MAX)
}

impl<T, const N: usize, Policy> ReviewedSynchronizationOwnerV1
    for DeferredSpscCoreV1<T, N, Policy>
{
}

impl<T, const N: usize, Policy> DeferredSpscCoreV1<T, N, Policy>
where
    Policy: DeferredSpscRetirementPolicyV1<T>,
{
    fn new(capacity: u64, retained_core_owner: bool) -> Self {
        Self {
            slots: std::array::from_fn(|_| DeferredSpscSlotV1::new()),
            capacity,
            head: AtomicU64::new(0),
            tail: AtomicU64::new(0),
            producer_open: AtomicBool::new(true),
            consumer_open: AtomicBool::new(true),
            remaining_owners: AtomicU8::new(if retained_core_owner { 3 } else { 2 }),
            storage_retired: AtomicBool::new(false),
            policy: PhantomData,
        }
    }

    fn retire_storage_once(&self) {
        if self
            .storage_retired
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let head = self.head.load(Ordering::Acquire);
        let mut tail = self.tail.load(Ordering::Acquire);
        while tail < head {
            if let Ok(index) = usize::try_from(tail % self.capacity)
                && let Some(slot) = self.slots.get(index)
            {
                Policy::retire(slot.read());
            }
            tail = tail.saturating_add(1);
        }
    }

    fn release_one_owner(&self) {
        let previous = self.remaining_owners.fetch_sub(1, Ordering::AcqRel);
        if previous == 0 {
            fatal_invariant_or_shutdown_static("deferred SPSC released too many owners");
        }
        if previous == 1 {
            self.retire_storage_once();
        }
    }

    #[cfg(all(loom, test))]
    fn release_one_owner_weakened_for_test(&self) {
        let previous = self.remaining_owners.load(Ordering::Acquire);
        if previous == 0 {
            fatal_invariant_or_shutdown_static("deferred SPSC released too many owners");
        }
        self.remaining_owners
            .store(previous.saturating_sub(1), Ordering::Release);
        if previous == 1 {
            self.retire_storage_once();
        }
    }
}

impl<T, const N: usize, Policy> Drop for DeferredSpscCoreV1<T, N, Policy> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-spsc-deferredspsccore-drop|drop"]
    fn drop(&mut self) {
        if !self.storage_retired.load(Ordering::Acquire) {
            record_spsc_abandonment(0);
        }
    }
}

#[must_use = "the unique SPSC producer must be sealed or transferred"]
#[doc = "pkthere-semantic-classification|bounded-diagnostic-producer"]
pub(crate) struct DeferredSpscProducerV1<T, const N: usize, Policy = DeferredSpscDropValuesV1> {
    core: ManuallyDrop<Arc<DeferredSpscCoreV1<T, N, Policy>>>,
    head: u64,
    cached_tail: u64,
    open: bool,
    armed: bool,
}

#[must_use = "the unique SPSC consumer must be drained or terminally closed"]
#[doc = "pkthere-semantic-classification|bounded-diagnostic-consumer"]
pub(crate) struct DeferredSpscConsumerV1<T, const N: usize, Policy = DeferredSpscDropValuesV1> {
    core: ManuallyDrop<Arc<DeferredSpscCoreV1<T, N, Policy>>>,
    tail: u64,
    cached_head: u64,
    open: bool,
    armed: bool,
}

/// Retained control-side ownership of an SPSC core. Keeping this token outside
/// both endpoints guarantees that dropping a serving producer can never run
/// queued-value destruction or deallocate the queue storage.
#[must_use]
pub(crate) struct DeferredSpscCoreOwnerV1<T, const N: usize> {
    core: ManuallyDrop<Arc<DeferredSpscCoreV1<T, N>>>,
    armed: bool,
}

// SAFETY: the SPSC cursor protocol permits each unique endpoint to move to one
// thread. Each endpoint owns one strong lifetime anchor but never clones it
// while serving; the retained control-side owner prevents endpoint teardown
// from performing final destruction.

#[must_use]
pub(crate) struct DeferredSpscOwnedV1<T, const N: usize> {
    owner: DeferredSpscCoreOwnerV1<T, N>,
    producer: DeferredSpscProducerV1<T, N>,
    consumer: DeferredSpscConsumerV1<T, N>,
}

impl<T, const N: usize> DeferredSpscOwnedV1<T, N> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        DeferredSpscCoreOwnerV1<T, N>,
        DeferredSpscProducerV1<T, N>,
        DeferredSpscConsumerV1<T, N>,
    ) {
        (self.owner, self.producer, self.consumer)
    }
}

impl<T, const N: usize> DeferredSpscCoreOwnerV1<T, N> {
    pub(crate) fn terminal_release(mut self) {
        self.core.release_one_owner();
        self.armed = false;
        // SAFETY: the consuming terminal disarms this owner and releases its
        // one exact strong anchor exactly once.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }
}

impl<T, const N: usize> Drop for DeferredSpscCoreOwnerV1<T, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-spsc-deferredspsccoreowner-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_spsc_abandonment(1);
        }
    }
}

pub(crate) fn deferred_spsc_owned_v1<T: Send, const N: usize>()
-> Result<DeferredSpscOwnedV1<T, N>, DeferredSpscCreateErrorV1> {
    let capacity = checked_capacity::<N>()?;
    let core = Arc::new(DeferredSpscCoreV1::new(capacity, true));
    Ok(DeferredSpscOwnedV1 {
        owner: DeferredSpscCoreOwnerV1 {
            core: ManuallyDrop::new(clone_spsc_owner(&core)),
            armed: true,
        },
        producer: DeferredSpscProducerV1 {
            core: ManuallyDrop::new(clone_spsc_owner(&core)),
            head: 0,
            cached_tail: 0,
            open: true,
            armed: true,
        },
        consumer: DeferredSpscConsumerV1 {
            core: ManuallyDrop::new(core),
            tail: 0,
            cached_head: 0,
            open: true,
            armed: true,
        },
    })
}

pub(crate) fn deferred_spsc_v1<T: Send, const N: usize>()
-> Result<(DeferredSpscProducerV1<T, N>, DeferredSpscConsumerV1<T, N>), DeferredSpscCreateErrorV1> {
    let core = new_core::<T, N>()?;
    Ok((
        DeferredSpscProducerV1 {
            core: ManuallyDrop::new(clone_spsc_owner(&core)),
            head: 0,
            cached_tail: 0,
            open: true,
            armed: true,
        },
        DeferredSpscConsumerV1 {
            core: ManuallyDrop::new(core),
            tail: 0,
            cached_head: 0,
            open: true,
            armed: true,
        },
    ))
}

type DeferredSpscCancellableEndpointsV1<T, const N: usize> = (
    DeferredSpscProducerV1<T, N, DeferredSpscCancelValuesV1>,
    DeferredSpscConsumerV1<T, N, DeferredSpscCancelValuesV1>,
);

pub(crate) fn deferred_spsc_cancellable_v1<
    T: Send + DeferredSpscCancellationValueV1,
    const N: usize,
>() -> Result<DeferredSpscCancellableEndpointsV1<T, N>, DeferredSpscCreateErrorV1> {
    let capacity = checked_capacity::<N>()?;
    let core = Arc::new(DeferredSpscCoreV1::<T, N, DeferredSpscCancelValuesV1>::new(
        capacity, false,
    ));
    Ok((
        DeferredSpscProducerV1 {
            core: ManuallyDrop::new(clone_spsc_owner(&core)),
            head: 0,
            cached_tail: 0,
            open: true,
            armed: true,
        },
        DeferredSpscConsumerV1 {
            core: ManuallyDrop::new(core),
            tail: 0,
            cached_head: 0,
            open: true,
            armed: true,
        },
    ))
}

fn new_core<T, const N: usize>() -> Result<Arc<DeferredSpscCoreV1<T, N>>, DeferredSpscCreateErrorV1>
{
    let capacity = checked_capacity::<N>()?;
    Ok(Arc::new(DeferredSpscCoreV1::new(capacity, false)))
}

fn checked_capacity<const N: usize>() -> Result<u64, DeferredSpscCreateErrorV1> {
    if N == 0 {
        return Err(DeferredSpscCreateErrorV1::ZeroCapacity);
    }
    u64::try_from(N).map_err(|_| DeferredSpscCreateErrorV1::CapacityTooLarge)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn deferred_spsc_at_cursor_for_test<T: Send, const N: usize>(
    cursor: u64,
) -> Result<(DeferredSpscProducerV1<T, N>, DeferredSpscConsumerV1<T, N>), DeferredSpscCreateErrorV1>
{
    if N == 0 {
        return Err(DeferredSpscCreateErrorV1::ZeroCapacity);
    }
    let capacity = u64::try_from(N).map_err(|_| DeferredSpscCreateErrorV1::CapacityTooLarge)?;
    let core = Arc::new(DeferredSpscCoreV1 {
        slots: std::array::from_fn(|_| DeferredSpscSlotV1::new()),
        capacity,
        head: AtomicU64::new(cursor),
        tail: AtomicU64::new(cursor),
        producer_open: AtomicBool::new(true),
        consumer_open: AtomicBool::new(true),
        remaining_owners: AtomicU8::new(2),
        storage_retired: AtomicBool::new(false),
        policy: PhantomData,
    });
    Ok((
        DeferredSpscProducerV1 {
            core: ManuallyDrop::new(clone_spsc_owner(&core)),
            head: cursor,
            cached_tail: cursor,
            open: true,
            armed: true,
        },
        DeferredSpscConsumerV1 {
            core: ManuallyDrop::new(core),
            tail: cursor,
            cached_head: cursor,
            open: true,
            armed: true,
        },
    ))
}

impl<T, const N: usize, Policy> DeferredSpscProducerV1<T, N, Policy>
where
    Policy: DeferredSpscRetirementPolicyV1<T>,
{
    pub(crate) fn channel_identity(&self) -> usize {
        Arc::as_ptr(&*self.core).addr()
    }

    pub(crate) fn try_push(&mut self, value: T) -> Result<(), DeferredSpscPushErrorV1<T>> {
        let core = self.core.as_ref();
        if !self.open || !core.consumer_open.load(Ordering::Acquire) {
            return Err(DeferredSpscPushErrorV1::ConsumerClosed(value));
        }
        let capacity = core.capacity;
        let mut used = match self.head.checked_sub(self.cached_tail) {
            Some(used) => used,
            None => return Err(DeferredSpscPushErrorV1::Corrupted(value)),
        };
        if used >= capacity {
            self.cached_tail = core.tail.load(Ordering::Acquire);
            used = match self.head.checked_sub(self.cached_tail) {
                Some(used) => used,
                None => return Err(DeferredSpscPushErrorV1::Corrupted(value)),
            };
            if used >= capacity {
                return Err(DeferredSpscPushErrorV1::Full(value));
            }
        }
        let Some(next) = self.head.checked_add(1) else {
            self.mark_closed();
            return Err(DeferredSpscPushErrorV1::CursorExhausted(value));
        };
        let index = match usize::try_from(self.head % capacity) {
            Ok(index) => index,
            Err(_) => return Err(DeferredSpscPushErrorV1::Corrupted(value)),
        };
        let Some(slot) = core.slots.get(index) else {
            return Err(DeferredSpscPushErrorV1::Corrupted(value));
        };
        slot.write(value);
        self.head = next;
        core.head.store(next, Ordering::Release);
        Ok(())
    }

    fn mark_closed(&mut self) {
        if self.open {
            self.core.producer_open.store(false, Ordering::Release);
            self.open = false;
        }
    }

    pub(crate) fn terminal_release(mut self) {
        self.mark_closed();
        self.core.release_one_owner();
        self.armed = false;
        // SAFETY: consuming this endpoint releases its exact strong anchor;
        // armed Drop retains it instead.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }

    #[cfg(all(loom, test))]
    pub(crate) fn terminal_release_weakened_for_test(mut self) {
        self.mark_closed();
        self.core.release_one_owner_weakened_for_test();
        self.armed = false;
        // SAFETY: exact negative control consumes the producer anchor once.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }
}

impl<T, const N: usize, Policy> Drop for DeferredSpscProducerV1<T, N, Policy> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-spsc-deferredspscproducer-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_spsc_abandonment(2);
        }
    }
}

impl<T, const N: usize, Policy> DeferredSpscConsumerV1<T, N, Policy>
where
    Policy: DeferredSpscRetirementPolicyV1<T>,
{
    pub(crate) fn try_pop(&mut self) -> Result<Option<T>, DeferredSpscPopErrorV1> {
        if !self.open {
            return Ok(None);
        }
        let core = self.core.as_ref();
        if self.tail == self.cached_head {
            self.cached_head = core.head.load(Ordering::Acquire);
            if self.tail == self.cached_head {
                return Ok(None);
            }
        }
        if self.tail > self.cached_head {
            return Err(DeferredSpscPopErrorV1::Corrupted);
        }
        let index = usize::try_from(self.tail % core.capacity)
            .map_err(|_| DeferredSpscPopErrorV1::Corrupted)?;
        let Some(slot) = core.slots.get(index) else {
            return Err(DeferredSpscPopErrorV1::Corrupted);
        };
        let value = slot.read();
        self.tail = self
            .tail
            .checked_add(1)
            .ok_or(DeferredSpscPopErrorV1::Corrupted)?;
        core.tail.store(self.tail, Ordering::Release);
        Ok(Some(value))
    }

    #[cfg(all(loom, test))]
    pub(crate) fn producer_is_closed(&self) -> bool {
        !self.core.producer_open.load(Ordering::Acquire)
    }

    fn mark_closed(&mut self) {
        if self.open {
            self.core.consumer_open.store(false, Ordering::Release);
            self.open = false;
        }
    }

    /// Consumes the unique consumer capability and publishes its terminal
    /// state. No callable closed consumer remains after this transition.
    pub(crate) fn close(mut self) {
        self.mark_closed();
        self.core.release_one_owner();
        self.armed = false;
        // SAFETY: consuming this endpoint releases its exact strong anchor;
        // armed Drop retains it instead.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }

    #[cfg(all(loom, test))]
    pub(crate) fn close_weakened_for_test(mut self) {
        self.mark_closed();
        self.core.release_one_owner_weakened_for_test();
        self.armed = false;
        // SAFETY: exact negative control consumes the consumer anchor once.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }
}

impl<T, const N: usize, Policy> Drop for DeferredSpscConsumerV1<T, N, Policy> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-spsc-deferredspscconsumer-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_spsc_abandonment(3);
        }
    }
}

#[cfg(all(test, not(loom)))]
mod allocation_tests {
    use super::DeferredSpscCoreV1;
    use crate::allocation_test_support::count_allocations;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-spsc-deferredspsccore-drop|drop"]
    fn terminal_physical_core_drop_is_allocation_free() {
        let core = DeferredSpscCoreV1::<u8, 1>::new(1, false);
        core.retire_storage_once();
        let ((), allocations) = count_allocations(|| drop(core));
        assert_eq!(allocations, 0);
    }
}
