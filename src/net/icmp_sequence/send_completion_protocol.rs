use crate::net::icmp_sequence::send_completion_states::BoxedSendCompletionStates;
use crate::net::icmp_sequence::send_completion_states::CompletionReadEpochAtomicV1;
use crate::net::icmp_sequence::send_completion_states::SendAllocationAtomic;
use crate::net::icmp_sequence::send_completion_states::SendCompletionAtomic;
use crate::net::icmp_sequence::send_completion_states::SendCompletionStateStore;
use crate::net::icmp_sequence::session_binding::{
    SessionBindingAcquireRequestV1, SessionBindingCoreV1, SessionBindingLeaseV1,
};
const COMPLETION_PHASE_MASK: u32 = u8::MAX as u32;
const DEFERRED_SLOT_SHIFT: u32 = u8::BITS;
pub(super) const RETIREMENT_OPEN: u8 = 0;
pub(super) const RETIREMENT_REQUESTED: u8 = 1;
pub(super) const RETIREMENT_COMPLETE: u8 = 2;
pub(super) const TRANSMIT_NEXT_BITS: u32 = 17;
pub(super) const TRANSMIT_NEXT_MASK: u64 = (1_u64 << TRANSMIT_NEXT_BITS) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
#[repr(u32)]
pub(super) enum CompactTerminalStateV1 {
    Unknown = 0,
    Sent = 1,
    Failed = 2,
    ConsumedSent = 3,
    ConsumedFailed = 4,
    Retired = 5,
}

impl CompactTerminalStateV1 {
    pub(super) fn decode(value: u32) -> Result<Self, SendCompletionError> {
        match value {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Sent),
            2 => Ok(Self::Failed),
            3 => Ok(Self::ConsumedSent),
            4 => Ok(Self::ConsumedFailed),
            5 => Ok(Self::Retired),
            _ => Err(SendCompletionError::InvalidState(value)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SendCompletionState {
    Vacant = 0,
    Reserved = 1,
    InFlight = 2,
    InFlightDeferred = 3,
    Sent = 4,
    Failed = 5,
    ApplyingSuccessByCompletion = 6,
    RejectingFailureByCompletion = 7,
    ApplyingByControl = 8,
    RejectingByControl = 9,
    RetirementPending = 10,
    RetirementPendingDeferred = 11,
    Retired = 12,
    ConsumedSent = 13,
    ConsumedFailed = 14,
    UpdatingDeferred = 15,
    UpdatePendingSuccess = 16,
    UpdatePendingFailure = 17,
    UpdatePendingRetirement = 18,
    Claiming = 19,
    PublishingTerminalSuccess = 20,
    PublishingTerminalFailure = 21,
}

impl SendCompletionState {
    pub(super) fn decode(value: u32) -> Result<Self, SendCompletionError> {
        match value & COMPLETION_PHASE_MASK {
            0 => Ok(Self::Vacant),
            1 => Ok(Self::Reserved),
            2 => Ok(Self::InFlight),
            3 => Ok(Self::InFlightDeferred),
            4 => Ok(Self::Sent),
            5 => Ok(Self::Failed),
            6 => Ok(Self::ApplyingSuccessByCompletion),
            7 => Ok(Self::RejectingFailureByCompletion),
            8 => Ok(Self::ApplyingByControl),
            9 => Ok(Self::RejectingByControl),
            10 => Ok(Self::RetirementPending),
            11 => Ok(Self::RetirementPendingDeferred),
            12 => Ok(Self::Retired),
            13 => Ok(Self::ConsumedSent),
            14 => Ok(Self::ConsumedFailed),
            15 => Ok(Self::UpdatingDeferred),
            16 => Ok(Self::UpdatePendingSuccess),
            17 => Ok(Self::UpdatePendingFailure),
            18 => Ok(Self::UpdatePendingRetirement),
            19 => Ok(Self::Claiming),
            20 => Ok(Self::PublishingTerminalSuccess),
            21 => Ok(Self::PublishingTerminalFailure),
            _ => Err(SendCompletionError::InvalidState(value)),
        }
    }

    pub(super) const fn encode(self) -> u32 {
        self as u32
    }

    pub(super) fn encode_deferred(self, slot: DeferredSlotId) -> Result<u32, SendCompletionError> {
        let encoded_slot = u32::try_from(slot.index())
            .ok()
            .and_then(|index| index.checked_add(1))
            .and_then(|index| index.checked_shl(DEFERRED_SLOT_SHIFT))
            .ok_or(SendCompletionError::DeferredStoreFull)?;
        Ok(encoded_slot | self.encode())
    }

    pub(super) fn deferred_slot(value: u32) -> Result<DeferredSlotId, SendCompletionError> {
        let encoded = value >> DEFERRED_SLOT_SHIFT;
        let index = encoded
            .checked_sub(1)
            .ok_or(SendCompletionError::DeferredSlotMissing)?;
        let index = usize::try_from(index).map_err(|_| SendCompletionError::DeferredSlotMissing)?;
        DeferredSlotId::from_index(index)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(super) enum TransmitSessionStatus {
    Active = 0,
    Exhausted = 1,
    Superseded = 2,
    Retired = 3,
}

impl TransmitSessionStatus {
    pub(super) fn decode(value: u64) -> Result<Self, SendCompletionError> {
        match value {
            0 => Ok(Self::Active),
            1 => Ok(Self::Exhausted),
            2 => Ok(Self::Superseded),
            3 => Ok(Self::Retired),
            _ => Err(SendCompletionError::InvalidAllocationState(value)),
        }
    }
}

pub(super) trait SendCompletionStore<Control> {
    type Claimed<'store>: ClaimedCompletionSlotV1
    where
        Self: 'store;

    fn is_empty(&self) -> bool;

    fn claim(
        &self,
        deferred: DeferredControl<Control>,
    ) -> Result<CompletionSlotClaimV1<Self::Claimed<'_>>, SendCompletionError>;

    fn update(
        &self,
        slot: DeferredSlotId,
        deferred: DeferredControl<Control>,
    ) -> Result<DeferredUpdate, SendCompletionError>;

    fn take(&self, slot: DeferredSlotId, sequence: u16) -> Result<Control, SendCompletionError>;
}

/// Sealed-by-module construction for the two reviewed completion stores.
/// Production callers cannot inject a callback or substitute lifecycle state.
pub(super) trait SendCompletionStoreFactory: Sized {
    fn new_store(capacity: usize) -> Self;
}

pub(super) trait ClaimedCompletionSlotV1 {
    fn slot(&self) -> DeferredSlotId;
    fn publish(self);
    fn cancel(self) -> Result<(), SendCompletionError>;
}

pub(super) trait SendCompletionControl: Copy {
    fn same_control(self, other: Self) -> bool;
    fn retain_earliest(&mut self, other: Self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DeferredControl<Control> {
    pub(super) sequence: u16,
    pub(super) control: Control,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DeferredSlotId(u16);

impl DeferredSlotId {
    pub(super) fn from_index(index: usize) -> Result<Self, SendCompletionError> {
        u16::try_from(index)
            .map(Self)
            .map_err(|_| SendCompletionError::DeferredStoreFull)
    }

    pub(super) const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeferredUpdate {
    Retained,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum CompletionSlotClaimV1<Claim> {
    Claimed(Claim),
    ExistingOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ControlObservation<Control> {
    Deferred,
    Apply(Control),
    Reject(Control),
    Stale,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CompletionDisposition<Control> {
    None,
    Apply(Control),
    Reject(Control),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ArmSendDisposition<Control> {
    Armed,
    Retired(CompletionDisposition<Control>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RetirementProgress {
    Draining,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendCompletionEvidence {
    Unknown,
    InFlight,
    Sent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendCompletionError {
    InvalidSequence,
    InvalidState(u32),
    InvalidAllocationState(u64),
    SequenceExhausted,
    PhysicalCapacityExhausted,
    OwnershipLost,
    DeferredSlotMissing,
    DeferredStoreFull,
    Retired,
}

pub(super) struct SendCompletionV1<
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States = BoxedSendCompletionStates<Atomic, AllocationAtomic>,
> {
    pub(super) states: States,
    pub(super) allocation: AllocationAtomic,
    pub(super) retirement: Atomic,
    pub(super) read_epoch: SessionBindingCoreV1<CompletionReadEpochAtomicV1<AllocationAtomic>>,
    pub(super) deferred: Store,
    pub(super) _control: PhantomData<fn(Control)>,
}

impl<Atomic, AllocationAtomic, Store, Control>
    SendCompletionV1<
        Atomic,
        AllocationAtomic,
        Store,
        Control,
        BoxedSendCompletionStates<Atomic, AllocationAtomic>,
    >
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
{
    #[cfg(test)]
    pub(super) fn new(sequence_count: usize, deferred_capacity: usize) -> Self {
        Self::with_states(
            BoxedSendCompletionStates::new(sequence_count, deferred_capacity),
            deferred_capacity,
        )
    }
}

pub(super) struct SendCompletionStateHandle<'states, States> {
    pub(super) states: &'states States,
    pub(super) index: usize,
    pub(super) sequence: u16,
}

impl<States> Copy for SendCompletionStateHandle<'_, States> {}

impl<States> Clone for SendCompletionStateHandle<'_, States> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<States> SendCompletionStateHandle<'_, States>
where
    States: SendCompletionStateStore,
{
    pub(super) fn is_owned(self) -> bool {
        self.states.owns_slot(self.index, self.sequence)
    }

    pub(super) fn load(self) -> u32 {
        self.states
            .load(self.index, self.sequence)
            .unwrap_or(u32::MAX)
    }

    /// Owner and phase come from one atomic snapshot. Completion may recycle
    /// the physical slot immediately afterwards; this read still describes
    /// the exact nonwrapping sequence incarnation held by the read generation.
    pub(super) fn load_if_owned(self) -> Option<u32> {
        self.states.load(self.index, self.sequence)
    }

    pub(super) fn compare_exchange(self, current: u32, next: u32) -> Result<u32, u32> {
        self.states
            .compare_exchange(self.index, self.sequence, current, next)
    }

    pub(super) fn store(self, value: u32) {
        self.states.store(self.index, self.sequence, value);
    }
}
use std::marker::PhantomData;

/// A lookup retains its exact arena generation through both the physical read
/// and compact fallback. Physical slots remain reusable; numeric reset cannot
/// clear or replace terminal history until observation explicitly finishes.
#[must_use = "the exact completion lookup must finish or retain its arena generation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SendCompletionEvidenceReadV1<'core, Core, States, AllocationAtomic>
where
    AllocationAtomic: SendAllocationAtomic,
{
    core: &'core Core,
    sequence: u16,
    physical: Option<SendCompletionStateHandle<'core, States>>,
    generation: SessionBindingLeaseV1<'core, CompletionReadEpochAtomicV1<AllocationAtomic>>,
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
    pub(super) fn evidence(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionEvidence, SendCompletionError> {
        self.begin_read(sequence)?.observe()
    }

    fn begin_read(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionEvidenceReadV1<'_, Self, States, AllocationAtomic>, SendCompletionError>
    {
        let generation = (SessionBindingAcquireRequestV1 {
            core: &self.read_epoch,
        })
        .acquire()
        .map_err(|_| SendCompletionError::OwnershipLost)?;
        let physical = match self.state(sequence) {
            Ok(state) => Some(state),
            Err(SendCompletionError::InvalidSequence) => None,
            Err(error) => {
                generation.terminal_release();
                return Err(error);
            }
        };
        Ok(SendCompletionEvidenceReadV1 {
            core: self,
            sequence,
            physical,
            generation,
        })
    }

    #[cfg(test)]
    pub(super) fn begin_evidence_read(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionEvidenceReadV1<'_, Self, States, AllocationAtomic>, SendCompletionError>
    {
        self.begin_read(sequence)
    }
}

impl<Atomic, AllocationAtomic, Store, Control, States>
    SendCompletionEvidenceReadV1<
        '_,
        SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        States,
        AllocationAtomic,
    >
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(super) fn observe(self) -> Result<SendCompletionEvidence, SendCompletionError> {
        let observed = self.observe_retained();
        self.generation.terminal_release();
        observed
    }

    fn observe_retained(&self) -> Result<SendCompletionEvidence, SendCompletionError> {
        let physical = self
            .physical
            .and_then(SendCompletionStateHandle::load_if_owned);
        let state = match physical {
            Some(state) => SendCompletionState::decode(state)?,
            None => return self.compact_observation(),
        };
        Ok(match state {
            SendCompletionState::InFlight
            | SendCompletionState::InFlightDeferred
            | SendCompletionState::ApplyingSuccessByCompletion
            | SendCompletionState::RejectingFailureByCompletion
            | SendCompletionState::ApplyingByControl
            | SendCompletionState::RejectingByControl
            | SendCompletionState::UpdatingDeferred
            | SendCompletionState::RetirementPending
            | SendCompletionState::RetirementPendingDeferred
            | SendCompletionState::PublishingTerminalSuccess
            | SendCompletionState::PublishingTerminalFailure
            | SendCompletionState::UpdatePendingSuccess
            | SendCompletionState::UpdatePendingFailure
            | SendCompletionState::UpdatePendingRetirement => SendCompletionEvidence::InFlight,
            SendCompletionState::Sent | SendCompletionState::ConsumedSent => {
                SendCompletionEvidence::Sent
            }
            SendCompletionState::Vacant => return self.compact_observation(),
            _ => SendCompletionEvidence::Unknown,
        })
    }

    fn compact_observation(&self) -> Result<SendCompletionEvidence, SendCompletionError> {
        Ok(match self.core.compact_terminal(self.sequence)? {
            CompactTerminalStateV1::Sent | CompactTerminalStateV1::ConsumedSent => {
                SendCompletionEvidence::Sent
            }
            CompactTerminalStateV1::Unknown
            | CompactTerminalStateV1::Failed
            | CompactTerminalStateV1::ConsumedFailed
            | CompactTerminalStateV1::Retired => SendCompletionEvidence::Unknown,
        })
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_observe_without_ownership_validation(
        self,
    ) -> Result<SendCompletionEvidence, SendCompletionError> {
        let observed = match self.physical {
            Some(state) => {
                SendCompletionState::decode(state.load()).map(|_| SendCompletionEvidence::InFlight)
            }
            None => self.compact_observation(),
        };
        self.generation.terminal_release();
        observed
    }
}
