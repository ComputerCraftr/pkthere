#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::net::icmp_sequence::send_completion::ArmSendDisposition::Armed;
use crate::net::icmp_sequence::send_completion::ArmSendDisposition::Retired;
use crate::net::icmp_sequence::send_completion::CompletionDisposition;
use crate::net::icmp_sequence::send_completion::CompletionDisposition::Apply as CompletionDispositionApply;
use crate::net::icmp_sequence::send_completion::CompletionDisposition::None;
use crate::net::icmp_sequence::send_completion::CompletionDisposition::Reject as CompletionDispositionReject;
use crate::net::icmp_sequence::send_completion::ControlObservation;
use crate::net::icmp_sequence::send_completion::ControlObservation::Apply as ControlObservationApply;
use crate::net::icmp_sequence::send_completion::ControlObservation::Conflict as ControlObservationConflict;
use crate::net::icmp_sequence::send_completion::ControlObservation::Deferred;
use crate::net::icmp_sequence::send_completion::ControlObservation::Reject as ControlObservationReject;
use crate::net::icmp_sequence::send_completion::ControlObservation::Stale;
use crate::net::icmp_sequence::send_completion::DeferredUpdate;
use crate::net::icmp_sequence::send_completion::DeferredUpdate::Conflict as DeferredUpdateConflict;
use crate::net::icmp_sequence::send_completion::DeferredUpdate::Retained;
use crate::net::icmp_sequence::send_completion::{
    DeferredControl, DeferredSlotId, SendCompletionControl, SendCompletionError,
    SendCompletionState, SendCompletionStore, SendCompletionStoreFactory, SendCompletionV1,
};
use crate::net::icmp_sequence::send_completion_states::{
    SendAllocationAtomic, SendCompletionAtomic, SendCompletionStateStore,
};
use crate::net::icmp_sequence::send_completion_store::{
    DeferredControlCell, DeferredOwnerAtomic, SequenceOwnedDeferredStore,
};
use loom::cell::UnsafeCell;
use loom::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TestControl {
    pub(super) identity: u8,
    pub(super) observed: u8,
}

impl SendCompletionControl for TestControl {
    fn same_control(self, other: Self) -> bool {
        self.identity == other.identity
    }

    fn retain_earliest(&mut self, other: Self) {
        self.observed = self.observed.min(other.observed);
    }
}

impl SendCompletionAtomic for AtomicU32 {
    fn new(value: u32) -> Self {
        AtomicU32::new(value)
    }

    fn load(&self) -> u32 {
        self.load(Ordering::Acquire)
    }

    fn compare_exchange(&self, current: u32, next: u32) -> Result<u32, u32> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn store(&self, value: u32) {
        self.store(value, Ordering::Release);
    }
}

impl SendAllocationAtomic for AtomicU64 {
    fn new(value: u64) -> Self {
        AtomicU64::new(value)
    }

    fn load(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn compare_exchange(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn store(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

pub(super) struct LoomOwnerAtomic(AtomicU32);

impl DeferredOwnerAtomic for LoomOwnerAtomic {
    fn new(value: u32) -> Self {
        Self(AtomicU32::new(value))
    }

    fn load_acquire(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    fn claim(&self, current: u32, next: u32) -> Result<u32, u32> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn release(&self, current: u32, next: u32) -> Result<u32, u32> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }
}

/// SAFETY: the production completion CAS state is the exclusive ownership
/// authority for this tracked cell. Every access below occurs only from a
/// transition holding that state, and Loom rejects overlapping accesses.
pub(super) struct LoomControlCell(UnsafeCell<Option<DeferredControl<TestControl>>>);

impl ReviewedSynchronizationOwnerV1 for LoomControlCell {}

impl Default for LoomControlCell {
    fn default() -> Self {
        Self(UnsafeCell::new(Option::None))
    }
}

impl DeferredControlCell<TestControl> for LoomControlCell {
    fn is_occupied(&self) -> bool {
        // SAFETY: the production CAS owner admits only one accessor; Loom's
        // tracked cell verifies that no conflicting access overlaps it.
        self.0.with(|control| unsafe { (&*control).is_some() })
    }

    fn install(&self, deferred: DeferredControl<TestControl>) {
        self.0.with_mut(|control| {
            // SAFETY: installation is reachable only while the CAS state
            // grants this actor exclusive write ownership of the empty slot.
            unsafe { *control = Some(deferred) };
        });
    }

    fn update(
        &self,
        deferred: DeferredControl<TestControl>,
    ) -> Result<DeferredUpdate, SendCompletionError> {
        self.0.with_mut(|control| {
            // SAFETY: the update transition owns the slot's unique CAS state;
            // Loom tracks this mutable access against every competing actor.
            let existing = unsafe { &mut *control }
                .as_mut()
                .filter(|existing| existing.sequence == deferred.sequence)
                .ok_or(SendCompletionError::DeferredSlotMissing)?;
            if !SendCompletionControl::same_control(existing.control, deferred.control) {
                return Ok(DeferredUpdateConflict);
            }
            SendCompletionControl::retain_earliest(&mut existing.control, deferred.control);
            Ok(Retained)
        })
    }

    fn take(&self, sequence: u16) -> Result<TestControl, SendCompletionError> {
        self.0.with_mut(|control| {
            // SAFETY: the consuming transition owns the slot's unique CAS
            // state and cannot overlap install, update, or another take.
            unsafe { &mut *control }
                .take()
                .filter(|deferred| deferred.sequence == sequence)
                .map(|deferred| deferred.control)
                .ok_or(SendCompletionError::DeferredSlotMissing)
        })
    }
}

pub(super) type LoomStore =
    SequenceOwnedDeferredStore<LoomOwnerAtomic, LoomControlCell, TestControl>;

pub(super) type LoomCompletionCore = SendCompletionV1<AtomicU32, AtomicU64, LoomStore, TestControl>;

pub(super) fn reserve_send(
    core: &LoomCompletionCore,
    expected: u16,
) -> Result<(), SendCompletionError> {
    let sequence = core.reserve_next()?;
    assert_eq!(sequence, expected);
    match core.arm_send(sequence)? {
        Armed => Ok(()),
        Retired(disposition) => {
            assert!(matches!(
                disposition,
                super::send_completion::CompletionDisposition::None
                    | super::send_completion::CompletionDisposition::Reject(_)
            ));
            Err(SendCompletionError::Retired)
        }
    }
}

pub(super) fn count_completion<Control>(
    disposition: CompletionDisposition<Control>,
    applied: &AtomicUsize,
    rejected: &AtomicUsize,
) {
    match disposition {
        None => {}
        CompletionDispositionApply(_) => {
            applied.fetch_add(1, Ordering::Relaxed);
        }
        CompletionDispositionReject(_) => {
            rejected.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn count_observation<Control>(
    observation: ControlObservation<Control>,
    applied: &AtomicUsize,
    rejected: &AtomicUsize,
) {
    match observation {
        ControlObservationApply(_) => {
            applied.fetch_add(1, Ordering::Relaxed);
        }
        ControlObservationReject(_) => {
            rejected.fetch_add(1, Ordering::Relaxed);
        }
        Deferred | Stale | ControlObservationConflict => {}
    }
}

impl<Atomic, AllocationAtomic, Store, Control, States>
    SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(in crate::net::flow_state::icmp_sequence) fn deferred_slot_for_test(
        &self,
        sequence: u16,
    ) -> Result<Option<usize>, SendCompletionError> {
        let state = self.state(sequence)?.load();
        matches!(
            SendCompletionState::decode(state)?,
            SendCompletionState::InFlightDeferred
                | SendCompletionState::RetirementPendingDeferred
                | SendCompletionState::ApplyingSuccessByCompletion
                | SendCompletionState::RejectingFailureByCompletion
        )
        .then(|| SendCompletionState::deferred_slot(state).map(DeferredSlotId::index))
        .transpose()
    }

    pub(in crate::net::flow_state::icmp_sequence) fn physical_slots_for_test(
        &self,
    ) -> Vec<(u16, SendCompletionState)> {
        (0..self.states.len())
            .filter_map(|index| {
                let sequence = self.states.owned_sequence(index)?;
                let state = self
                    .states
                    .load(index, sequence)
                    .and_then(|value| SendCompletionState::decode(value).ok())?;
                Some((sequence, state))
            })
            .collect()
    }

    /// Exact one-fact weakening for the negative no-overwrite control: it
    /// removes the occupied-slot retention rule while leaving allocation,
    /// arming, completion, and terminal publication on the production core.
    pub(in crate::net::flow_state::icmp_sequence) fn weaken_forget_occupied_slot_for_loom(
        &self,
        sequence: u16,
    ) -> Result<(), SendCompletionError> {
        let state = self.state(sequence)?;
        state.store(SendCompletionState::Vacant.encode());
        self.states.release_slot(state.index, sequence)
    }
}
