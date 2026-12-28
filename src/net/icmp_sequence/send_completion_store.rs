use crate::authority::AtomicProtocolId::TransmitCompletion;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::authority::tags::ProtocolTransmit;
use crate::flow_state::DeferredPeerControl;
use crate::net::icmp_sequence::send_completion::{
    ClaimedCompletionSlotV1, CompletionSlotClaimV1, DeferredControl, DeferredSlotId,
    DeferredUpdate, SendCompletionControl, SendCompletionError, SendCompletionStore,
    SendCompletionStoreFactory,
};
use crate::net::icmp_sequence::send_completion_states::encoded_sequence_owner;
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(test)]
use super::ProductionCompletionCore;

const VACANT_OWNER: u32 = 0;
pub(crate) const COMPLETION_DEFERRED_SLOT_BYTES_V1: usize =
    std::mem::size_of::<SequenceOwnedDeferredSlot<ProductionOwnerAtomic, ProductionControlCell>>();

impl SendCompletionError {
    pub(super) fn is_internal_invariant(self) -> bool {
        matches!(
            self,
            Self::InvalidState(_)
                | Self::InvalidAllocationState(_)
                | Self::DeferredSlotMissing
                | Self::DeferredStoreFull
        )
    }
}

pub(super) trait DeferredOwnerAtomic {
    fn new(value: u32) -> Self;
    fn load_acquire(&self) -> u32;
    fn claim(&self, current: u32, next: u32) -> Result<u32, u32>;
    fn release(&self, current: u32, next: u32) -> Result<u32, u32>;
}

pub(super) trait DeferredControlCell<Control> {
    fn is_occupied(&self) -> bool;
    fn install(&self, deferred: DeferredControl<Control>);
    fn update(
        &self,
        deferred: DeferredControl<Control>,
    ) -> Result<DeferredUpdate, SendCompletionError>
    where
        Control: SendCompletionControl;
    fn take(&self, sequence: u16) -> Result<Control, SendCompletionError>;
}

struct SequenceOwnedDeferredSlot<Owner, Cell> {
    owner: Owner,
    control: Cell,
}

pub(super) struct SequenceOwnedDeferredStore<Owner, Cell, Control> {
    slots: Box<[SequenceOwnedDeferredSlot<Owner, Cell>]>,
    _control: PhantomData<fn(Control)>,
}

#[must_use = "claimed completion-cell ownership must reach one terminal state transition"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ClaimedSequenceCompletionSlotV1<'store, Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: DeferredControlCell<Control>,
    Control: SendCompletionControl,
{
    store: &'store SequenceOwnedDeferredStore<Owner, Cell, Control>,
    slot: DeferredSlotId,
    sequence: u16,
    armed: bool,
}

impl<Owner, Cell, Control> ClaimedCompletionSlotV1
    for ClaimedSequenceCompletionSlotV1<'_, Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: DeferredControlCell<Control>,
    Control: SendCompletionControl,
{
    fn slot(&self) -> DeferredSlotId {
        self.slot
    }

    fn publish(mut self) {
        self.armed = false;
    }

    fn cancel(mut self) -> Result<(), SendCompletionError> {
        let slot = self.store.slot(self.slot, self.sequence)?;
        slot.control.take(self.sequence)?;
        SequenceOwnedDeferredStore::<Owner, Cell, Control>::release(slot, self.sequence)?;
        self.armed = false;
        Ok(())
    }
}

impl<Owner, Cell, Control> Drop for ClaimedSequenceCompletionSlotV1<'_, Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: DeferredControlCell<Control>,
    Control: SendCompletionControl,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-send-completion-store-claimedsequencecompletionslot-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            // Abandonment is deliberately not a rollback path. The occupied
            // generation-tagged cell remains owned until process teardown so
            // no successor can observe or overwrite partially published
            // control. Ordinary CAS loss consumes `cancel` explicitly.
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(7));
        }
    }
}

impl<Owner, Cell, Control> SequenceOwnedDeferredStore<Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: Default,
{
    fn new(capacity: usize) -> Self {
        let slots = (0..capacity)
            .map(|_| SequenceOwnedDeferredSlot {
                owner: Owner::new(VACANT_OWNER),
                control: Cell::default(),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            _control: PhantomData,
        }
    }
}

impl<Owner, Cell, Control> SendCompletionStoreFactory
    for SequenceOwnedDeferredStore<Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: Default,
{
    fn new_store(capacity: usize) -> Self {
        Self::new(capacity)
    }
}

impl<Owner, Cell, Control> SequenceOwnedDeferredStore<Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
{
    fn slot(
        &self,
        slot: DeferredSlotId,
        sequence: u16,
    ) -> Result<&SequenceOwnedDeferredSlot<Owner, Cell>, SendCompletionError> {
        let slot = self
            .slots
            .get(slot.index())
            .ok_or(SendCompletionError::DeferredSlotMissing)?;
        if slot.owner.load_acquire() != encoded_sequence_owner(sequence) {
            return Err(SendCompletionError::DeferredSlotMissing);
        }
        Ok(slot)
    }

    fn release(
        slot: &SequenceOwnedDeferredSlot<Owner, Cell>,
        sequence: u16,
    ) -> Result<(), SendCompletionError> {
        slot.owner
            .release(encoded_sequence_owner(sequence), VACANT_OWNER)
            .map(|_| ())
            .map_err(|_| SendCompletionError::OwnershipLost)
    }
}

impl<Owner, Cell, Control> SendCompletionStore<Control>
    for SequenceOwnedDeferredStore<Owner, Cell, Control>
where
    Owner: DeferredOwnerAtomic,
    Cell: DeferredControlCell<Control>,
    Control: SendCompletionControl,
{
    type Claimed<'store>
        = ClaimedSequenceCompletionSlotV1<'store, Owner, Cell, Control>
    where
        Self: 'store;

    fn is_empty(&self) -> bool {
        self.slots
            .iter()
            .all(|slot| slot.owner.load_acquire() == VACANT_OWNER)
    }

    fn claim(
        &self,
        deferred: DeferredControl<Control>,
    ) -> Result<CompletionSlotClaimV1<Self::Claimed<'_>>, SendCompletionError> {
        let owner = encoded_sequence_owner(deferred.sequence);
        for (index, slot) in self.slots.iter().enumerate() {
            let slot_id = DeferredSlotId::from_index(index)?;
            let observed = slot.owner.load_acquire();
            if observed == owner {
                return Ok(CompletionSlotClaimV1::ExistingOwner);
            }
            if observed != VACANT_OWNER {
                continue;
            }
            match slot.owner.claim(VACANT_OWNER, owner) {
                Ok(_) => {}
                Err(observed) if observed == owner => {
                    return Ok(CompletionSlotClaimV1::ExistingOwner);
                }
                Err(_) => continue,
            }
            if slot.control.is_occupied() {
                Self::release(slot, deferred.sequence)?;
                return Err(SendCompletionError::OwnershipLost);
            }
            slot.control.install(deferred);
            return Ok(CompletionSlotClaimV1::Claimed(
                ClaimedSequenceCompletionSlotV1 {
                    store: self,
                    slot: slot_id,
                    sequence: deferred.sequence,
                    armed: true,
                },
            ));
        }
        Err(SendCompletionError::DeferredStoreFull)
    }

    fn update(
        &self,
        slot: DeferredSlotId,
        deferred: DeferredControl<Control>,
    ) -> Result<DeferredUpdate, SendCompletionError> {
        let slot = self.slot(slot, deferred.sequence)?;
        slot.control.update(deferred)
    }

    fn take(&self, slot: DeferredSlotId, sequence: u16) -> Result<Control, SendCompletionError> {
        let slot = self.slot(slot, sequence)?;
        let control = slot.control.take(sequence)?;
        Self::release(slot, sequence)?;
        Ok(control)
    }
}

pub(super) struct ProductionOwnerAtomic(AuthorityAtomic<ProtocolTransmit, AtomicU32>);

impl ReviewedSynchronizationOwnerV1 for ProductionOwnerAtomic {}

impl DeferredOwnerAtomic for ProductionOwnerAtomic {
    fn new(value: u32) -> Self {
        Self(AuthorityAtomic::new_u32(value, TransmitCompletion))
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

// SAFETY: the enclosing completion-state CAS grants exclusive access and the
// physical session binding prevents sequence reuse from aliasing another cell.
pub(super) struct ProductionControlCell(UnsafeCell<Option<DeferredControl<DeferredPeerControl>>>);

impl ReviewedSynchronizationOwnerV1 for ProductionControlCell {}

impl Default for ProductionControlCell {
    fn default() -> Self {
        Self(UnsafeCell::new(None))
    }
}

// SAFETY: the enclosing completion-state CAS grants one transition owner
// before this cell is read or written. The deferred-slot owner CAS prevents
// physical slot reuse until the prior transition releases it.
unsafe impl Sync for ProductionControlCell {}

impl DeferredControlCell<DeferredPeerControl> for ProductionControlCell {
    fn is_occupied(&self) -> bool {
        // SAFETY: the slot-owner CAS grants the installing transition unique
        // access before the slot is published through the completion state.
        unsafe { (&*self.0.get()).is_some() }
    }

    fn install(&self, deferred: DeferredControl<DeferredPeerControl>) {
        // SAFETY: the slot-owner CAS grants the installing transition unique
        // access and the completion state is not published until this write.
        unsafe { *self.0.get() = Some(deferred) }
    }

    fn update(
        &self,
        deferred: DeferredControl<DeferredPeerControl>,
    ) -> Result<DeferredUpdate, SendCompletionError> {
        // SAFETY: `SendCompletionState::UpdatingDeferred` is acquired by CAS
        // before this finite operation and excludes completion/retirement.
        let existing = unsafe { &mut *self.0.get() }
            .as_mut()
            .filter(|existing| existing.sequence == deferred.sequence)
            .ok_or(SendCompletionError::DeferredSlotMissing)?;
        if !SendCompletionControl::same_control(existing.control, deferred.control) {
            return Ok(DeferredUpdate::Conflict);
        }
        SendCompletionControl::retain_earliest(&mut existing.control, deferred.control);
        Ok(DeferredUpdate::Retained)
    }

    fn take(&self, sequence: u16) -> Result<DeferredPeerControl, SendCompletionError> {
        // SAFETY: a CAS-owned completion/retirement transition is the sole
        // caller once the deferred slot has been published.
        unsafe { &mut *self.0.get() }
            .take()
            .filter(|deferred| deferred.sequence == sequence)
            .map(|deferred| deferred.control)
            .ok_or(SendCompletionError::DeferredSlotMissing)
    }
}

pub(super) type ProductionDeferredStore =
    SequenceOwnedDeferredStore<ProductionOwnerAtomic, ProductionControlCell, DeferredPeerControl>;
#[cfg(test)]
mod send_completion_store_tests {
    use super::{
        ClaimedSequenceCompletionSlotV1, ProductionCompletionCore, ProductionDeferredStore,
    };
    use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
    use crate::flow_state::DeferredPeerControl;
    use crate::flow_state::DeferredPeerControl::SessionActivated as DeferredSessionActivated;
    use crate::net::framing_shim::{SessionActivated, SessionId, SessionKey};
    use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
    use crate::net::icmp_sequence::send_completion::{
        ArmSendDisposition, CompletionDisposition, CompletionSlotClaimV1, ControlObservation,
        DeferredControl, SendCompletionError, SendCompletionEvidence, SendCompletionStore,
        SendCompletionStoreFactory, SendCompletionV1,
    };
    use crate::net::icmp_sequence::{
        COMPLETION_HISTORY_SLOT_BYTES_V1, PHYSICAL_COMPLETION_SLOT_BYTES_V1,
        ProductionCompletionStates,
    };

    #[test]
    #[doc = "pkthere-allocation-supplement|completion-physical-history-exact-planned-bytes"]
    fn physical_and_history_storage_match_actual_tagged_atomic_bytes() {
        for (history, physical) in [(1, 1), (3, 2), (9, 3)] {
            let ((storage, bytes), allocations) = count_allocations(|| {
                count_allocation_bytes(|| ProductionCompletionStates::new(history, physical))
            });
            assert_eq!(allocations, 2);
            assert_eq!(
                bytes,
                physical * PHYSICAL_COMPLETION_SLOT_BYTES_V1
                    + history * COMPLETION_HISTORY_SLOT_BYTES_V1,
            );
            drop(storage);
        }
    }

    #[test]
    #[doc = "pkthere-miri|Send-completion deferred-cell ownership and teardown|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::production_deferred_completion_cell_has_unique_observe_complete_and_teardown"]
    fn production_deferred_completion_cell_has_unique_observe_complete_and_teardown() {
        let session_id = SessionId::for_tests();
        let key = SessionKey::new(1, 0, session_id).expect("session key");
        let first_observed_at = std::time::Instant::now();
        let first = deferred(key, 7, first_observed_at);
        let core: ProductionCompletionCore = SendCompletionV1::new(9, 1);
        for expected in 0..=7 {
            assert_eq!(core.reserve_next().expect("reserve sequence"), expected);
            if expected == 7 {
                assert!(matches!(
                    core.arm_send(expected).expect("arm sequence"),
                    ArmSendDisposition::Armed
                ));
            } else {
                core.cancel_unexposed_reservation(expected)
                    .expect("cancel unused reservation");
            }
        }
        assert_eq!(
            core.observe_peer_control(7, first)
                .expect("defer production control"),
            ControlObservation::Deferred
        );
        let earlier = deferred(
            key,
            7,
            first_observed_at
                .checked_sub(std::time::Duration::from_millis(1))
                .expect("earlier observation"),
        );
        assert_eq!(
            core.observe_peer_control(7, earlier)
                .expect("update CAS-owned production cell"),
            ControlObservation::Deferred
        );
        assert_eq!(
            core.complete_send_success(7)
                .expect("take production cell exactly once"),
            CompletionDisposition::Apply(earlier)
        );
    }

    #[test]
    #[doc = "pkthere-evidence|send-completion-bounded-ring-native|SEND-COMPLETION-NO-OVERWRITE-001|production-core|native|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::occupied_physical_slot_never_advances_or_overwrites_the_next_sequence"]
    fn occupied_physical_slot_never_advances_or_overwrites_the_next_sequence() {
        let core: ProductionCompletionCore = SendCompletionV1::new(4, 1);
        assert_eq!(core.reserve_next().expect("reserve first sequence"), 0);
        assert!(matches!(
            core.arm_send(0).expect("arm first sequence"),
            ArmSendDisposition::Armed
        ));
        assert_eq!(
            core.reserve_next(),
            Err(SendCompletionError::PhysicalCapacityExhausted),
            "an occupied modulo slot must reject without overwriting"
        );
        assert_eq!(core.allocated().expect("allocator remains coherent"), 1);
        assert_eq!(
            core.complete_send_success(0)
                .expect("compact first terminal evidence"),
            CompletionDisposition::None
        );
        assert_eq!(
            core.reserve_next()
                .expect("reuse released physical slot for next sequence"),
            1
        );
        core.cancel_unexposed_reservation(1)
            .expect("terminalize successor reservation");
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|completion-read-generation-normal-terminal-v1"]
    #[doc = "pkthere-miri|Completion read holds exact history through physical and numerical reuse then releases once|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::completion_read_retains_history_until_exact_generation_release_without_allocation"]
    #[doc = "pkthere-evidence|completion-read-retirement-generation-native|SEND-COMPLETION-NO-OVERWRITE-001|production-core|native|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::completion_read_retains_history_until_exact_generation_release_without_allocation"]
    fn completion_read_retains_history_until_exact_generation_release_without_allocation() {
        for succeeded in [false, true] {
            let core: ProductionCompletionCore = SendCompletionV1::new(4, 1);
            let ((), allocations) = count_allocations(|| {
                let sequence = core.reserve_next().expect("original sequence");
                core.arm_send(sequence).expect("arm original");
                let read = core.begin_evidence_read(sequence).expect("retained read");
                if succeeded {
                    core.complete_send_success(sequence)
                        .expect("actual success");
                } else {
                    core.complete_send(sequence, OutboundDataSendCompletionV1::modeled_failed())
                        .expect("actual failure");
                }
                let successor = core.reserve_next().expect("physical reuse is not pinned");
                core.cancel_unexposed_reservation(successor)
                    .expect("cancel successor");
                core.request_retired().expect("retire old incarnation");
                core.complete_retirement().expect("complete retirement");
                assert_eq!(
                    core.reset_retired(),
                    Err(SendCompletionError::OwnershipLost)
                );
                assert_eq!(read.observe(), Ok(SendCompletionEvidence::Unknown));
                core.reset_retired()
                    .expect("read released exact generation");
                assert_eq!(
                    core.reserve_next().expect("new numeric incarnation"),
                    sequence
                );
                assert_eq!(core.evidence(sequence), Ok(SendCompletionEvidence::Unknown));
                core.cancel_unexposed_reservation(sequence)
                    .expect("cancel replacement");
            });
            assert_eq!(allocations, 0);
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|completion-read-generation-abandonment-v1"]
    #[doc = "pkthere-miri|Abandoned completion read excludes successor history reuse without cleanup|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::abandoned_completion_read_retains_generation_instead_of_recycling_history"]
    #[doc = "pkthere-evidence|completion-read-abandonment-generation-native|SEND-COMPLETION-NO-OVERWRITE-001|production-core|native|net::flow_state::icmp_sequence::send_completion_store::send_completion_store_tests::abandoned_completion_read_retains_generation_instead_of_recycling_history"]
    fn abandoned_completion_read_retains_generation_instead_of_recycling_history() {
        let core: ProductionCompletionCore = SendCompletionV1::new(2, 1);
        let sequence = core.reserve_next().expect("original sequence");
        let read = core.begin_evidence_read(sequence).expect("retained read");
        core.cancel_unexposed_reservation(sequence)
            .expect("cancel original");
        core.request_retired().expect("retire old incarnation");
        let ((), allocations) = count_allocations(|| drop(read));
        assert_eq!(allocations, 0);
        assert_eq!(
            core.reset_retired(),
            Err(SendCompletionError::OwnershipLost)
        );
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-send-completion-store-claimedsequencecompletionslot-drop|drop"]
    fn abandoned_claimed_completion_slot_allocates_nothing_and_cannot_be_overwritten() {
        let store = ProductionDeferredStore::new_store(1);
        let session_id = SessionId::for_tests();
        let key = SessionKey::new(1, 0, session_id).expect("session key");
        let first = store
            .claim(DeferredControl {
                sequence: 7,
                control: deferred(key, 7, std::time::Instant::now()),
            })
            .expect("claim first physical completion slot");
        let CompletionSlotClaimV1::Claimed(claimed) = first else {
            panic!("fresh physical completion slot was not uniquely claimed");
        };
        let claimed: ClaimedSequenceCompletionSlotV1<'_, _, _, _> = claimed;
        let ((), allocations) = count_allocations(|| drop(claimed));
        assert_eq!(allocations, 0);
        assert!(
            !store.is_empty(),
            "armed Drop must retain physical ownership"
        );

        assert!(matches!(
            store.claim(DeferredControl {
                sequence: 8,
                control: deferred(key, 8, std::time::Instant::now()),
            }),
            Err(SendCompletionError::DeferredStoreFull)
        ));
        assert!(matches!(
            store
                .claim(DeferredControl {
                    sequence: 7,
                    control: deferred(key, 7, std::time::Instant::now()),
                })
                .expect("same logical owner remains recognizable"),
            CompletionSlotClaimV1::ExistingOwner
        ));
    }

    fn deferred(
        key: SessionKey,
        sequence: u16,
        observed_at: std::time::Instant,
    ) -> DeferredPeerControl {
        DeferredSessionActivated {
            control: SessionActivated::new(key, sequence),
            observed_at,
        }
    }
}
