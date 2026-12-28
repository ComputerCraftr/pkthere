use super::session_binding::{SessionBindingCoreV1, SessionBindingRebindRequestV1};
pub(super) use crate::net::icmp_sequence::send_completion_permits::{
    ArmedSendCompletionV1, OwnedArmSendDispositionV1, ReservedSendCompletionV1,
};
pub(super) use crate::net::icmp_sequence::send_completion_protocol::{
    ArmSendDisposition, ClaimedCompletionSlotV1, CompactTerminalStateV1, CompletionDisposition,
    CompletionSlotClaimV1, ControlObservation, DeferredControl, DeferredSlotId, DeferredUpdate,
    RETIREMENT_COMPLETE, RETIREMENT_OPEN, RETIREMENT_REQUESTED, RetirementProgress,
    SendCompletionControl, SendCompletionError, SendCompletionEvidence, SendCompletionState,
    SendCompletionStateHandle, SendCompletionStore, SendCompletionStoreFactory, SendCompletionV1,
    TRANSMIT_NEXT_BITS, TRANSMIT_NEXT_MASK, TransmitSessionStatus,
};
use crate::net::icmp_sequence::send_completion_states::{
    SendAllocationAtomic, SendCompletionAtomic, SendCompletionStateStore,
};
use std::marker::PhantomData;

use crate::net::icmp_sequence::send_completion_terminal::{
    WonCompactTerminalTransitionV1, WonPhysicalTerminalTransitionV1,
};

impl<Atomic, AllocationAtomic, Store, Control, States>
    SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(super) fn with_states(states: States, deferred_capacity: usize) -> Self {
        Self {
            states,
            allocation: AllocationAtomic::new(
                (TransmitSessionStatus::Active as u64) << TRANSMIT_NEXT_BITS,
            ),
            retirement: Atomic::new(u32::from(RETIREMENT_OPEN)),
            read_epoch: SessionBindingCoreV1::new_initially_bound(),
            deferred: Store::new_store(deferred_capacity),
            _control: PhantomData,
        }
    }

    pub(super) fn reserve_slot(
        &self,
    ) -> Result<
        ReservedSendCompletionV1<'_, Atomic, AllocationAtomic, Store, Control, States>,
        SendCompletionError,
    > {
        self.reserve_next_sequence()
            .map(|sequence| ReservedSendCompletionV1 {
                core: self,
                sequence,
            })
    }

    #[cfg(test)]
    pub(super) fn reserve_next(&self) -> Result<u16, SendCompletionError> {
        self.reserve_next_sequence()
    }

    fn reserve_next_sequence(&self) -> Result<u16, SendCompletionError> {
        let observed = self.allocation.load();
        let status = TransmitSessionStatus::decode(observed >> TRANSMIT_NEXT_BITS)?;
        match status {
            TransmitSessionStatus::Active => {}
            TransmitSessionStatus::Exhausted => {
                return Err(SendCompletionError::SequenceExhausted);
            }
            TransmitSessionStatus::Superseded | TransmitSessionStatus::Retired => {
                return Err(SendCompletionError::Retired);
            }
        }
        let next = observed & TRANSMIT_NEXT_MASK;
        if next > u64::from(u16::MAX) {
            return Err(SendCompletionError::SequenceExhausted);
        }
        let sequence = u16::try_from(next)
            .map_err(|_| SendCompletionError::InvalidAllocationState(observed))?;
        if CompactTerminalStateV1::decode(
            self.states
                .terminal_load(sequence)
                .ok_or(SendCompletionError::InvalidSequence)?,
        )? != CompactTerminalStateV1::Unknown
        {
            return Err(SendCompletionError::OwnershipLost);
        }
        let following = next
            .checked_add(1)
            .ok_or(SendCompletionError::InvalidAllocationState(observed))?;
        let next_status = if sequence == u16::MAX {
            TransmitSessionStatus::Exhausted
        } else {
            TransmitSessionStatus::Active
        };
        let updated = (next_status as u64) << TRANSMIT_NEXT_BITS | following;
        let slot = self
            .states
            .claim_slot(sequence)
            .map_err(|_| self.capacity_or_retired())?;
        if self.allocation.compare_exchange(observed, updated).is_err() {
            let release_claim = self.states.compare_exchange(
                slot,
                sequence,
                SendCompletionState::Claiming.encode(),
                SendCompletionState::Vacant.encode(),
            );
            if let Err(observed_state) = release_claim {
                if SendCompletionState::decode(observed_state)? == SendCompletionState::Retired {
                    // Retirement may win after this actor claims the physical
                    // slot but before allocation publication. No reservation
                    // token exists yet, so the claiming actor remains the
                    // unique owner responsible for returning that slot.
                    let state = self.state(sequence)?;
                    WonPhysicalTerminalTransitionV1::Retired { core: self, state }.terminalize()?;
                } else {
                    return Err(self.ownership_or_retired());
                }
            } else {
                self.states
                    .release_slot(slot, sequence)
                    .map_err(|_| self.ownership_or_retired())?;
            }
            return Err(self.ownership_or_retired());
        }
        let state = self.state(sequence)?;
        if state
            .compare_exchange(
                SendCompletionState::Claiming.encode(),
                SendCompletionState::Reserved.encode(),
            )
            .is_err()
        {
            let observed_state = state.load();
            if SendCompletionState::decode(observed_state)? == SendCompletionState::Retired {
                // The allocation word was published, but retirement won the
                // slot transition before an external reservation token was
                // minted. This actor still owns pre-publication finality.
                WonPhysicalTerminalTransitionV1::Retired { core: self, state }.terminalize()?;
                return Err(SendCompletionError::Retired);
            }
            return Err(SendCompletionError::OwnershipLost);
        }
        let current_status = self.status()?;
        if matches!(
            current_status,
            TransmitSessionStatus::Active | TransmitSessionStatus::Exhausted
        ) {
            return Ok(sequence);
        }
        self.cancel_reservation(sequence)?;
        Err(SendCompletionError::Retired)
    }

    #[cfg(test)]
    pub(super) fn arm_send(
        &self,
        sequence: u16,
    ) -> Result<ArmSendDisposition<Control>, SendCompletionError> {
        self.arm_sequence(sequence)
    }

    pub(in crate::net::flow_state::icmp_sequence) fn arm_sequence(
        &self,
        sequence: u16,
    ) -> Result<ArmSendDisposition<Control>, SendCompletionError> {
        if self.retirement.load() != u32::from(RETIREMENT_OPEN) {
            return Ok(ArmSendDisposition::Retired(
                self.cancel_reservation(sequence)?,
            ));
        }
        let state = self.state(sequence)?;
        if state
            .compare_exchange(
                SendCompletionState::Reserved.encode(),
                SendCompletionState::InFlight.encode(),
            )
            .is_err()
        {
            return match SendCompletionState::decode(state.load())? {
                SendCompletionState::Retired => Ok(ArmSendDisposition::Retired(
                    self.cancel_reservation(sequence)?,
                )),
                _ => Err(SendCompletionError::OwnershipLost),
            };
        }
        if self.retirement.load() == u32::from(RETIREMENT_OPEN) {
            Ok(ArmSendDisposition::Armed)
        } else {
            Ok(ArmSendDisposition::Retired(
                self.cancel_reservation(sequence)?,
            ))
        }
    }

    fn ownership_or_retired(&self) -> SendCompletionError {
        if self.retirement.load() != u32::from(RETIREMENT_OPEN)
            || matches!(
                self.status(),
                Ok(TransmitSessionStatus::Superseded | TransmitSessionStatus::Retired)
            )
        {
            SendCompletionError::Retired
        } else {
            SendCompletionError::OwnershipLost
        }
    }

    fn capacity_or_retired(&self) -> SendCompletionError {
        if self.retirement.load() != u32::from(RETIREMENT_OPEN)
            || matches!(
                self.status(),
                Ok(TransmitSessionStatus::Superseded | TransmitSessionStatus::Retired)
            )
        {
            SendCompletionError::Retired
        } else {
            SendCompletionError::PhysicalCapacityExhausted
        }
    }

    pub(super) fn allocated(&self) -> Result<u32, SendCompletionError> {
        u32::try_from(self.allocation.load() & TRANSMIT_NEXT_MASK)
            .map_err(|_| SendCompletionError::InvalidAllocationState(self.allocation.load()))
    }

    pub(super) fn status(&self) -> Result<TransmitSessionStatus, SendCompletionError> {
        TransmitSessionStatus::decode(self.allocation.load() >> TRANSMIT_NEXT_BITS)
    }

    pub(super) fn reset_retired(&self) -> Result<(), SendCompletionError> {
        if self.retirement.load() != u32::from(RETIREMENT_COMPLETE) || !self.deferred.is_empty() {
            return Err(SendCompletionError::OwnershipLost);
        }
        // Own the exact read generation before clearing either the physical
        // states or sequence-tagged terminal history. A retained lookup cannot
        // survive into the next incarnation of the same numeric sequence.
        let rebind = (SessionBindingRebindRequestV1 {
            core: &self.read_epoch,
        })
        .begin()
        .map_err(|_| SendCompletionError::OwnershipLost)?;
        self.reset_retired_contents()?;
        rebind
            .commit()
            .map_err(|_| SendCompletionError::OwnershipLost)
    }

    fn reset_retired_contents(&self) -> Result<(), SendCompletionError> {
        for index in 0..self.states.len() {
            let Some(sequence) = self.states.owned_sequence(index) else {
                continue;
            };
            let state = self
                .states
                .load(index, sequence)
                .ok_or(SendCompletionError::InvalidSequence)?;
            if !matches!(
                SendCompletionState::decode(state)?,
                SendCompletionState::Retired
                    | SendCompletionState::Sent
                    | SendCompletionState::Failed
                    | SendCompletionState::ConsumedSent
                    | SendCompletionState::ConsumedFailed
                    | SendCompletionState::Vacant
            ) {
                return Err(SendCompletionError::OwnershipLost);
            }
            self.states
                .store(index, sequence, SendCompletionState::Vacant.encode());
            self.states.release_slot(index, sequence)?;
        }
        for sequence in 0..self.states.terminal_len() {
            let sequence =
                u16::try_from(sequence).map_err(|_| SendCompletionError::InvalidSequence)?;
            self.states
                .terminal_store(sequence, CompactTerminalStateV1::Unknown as u32);
        }
        self.allocation
            .store((TransmitSessionStatus::Active as u64) << TRANSMIT_NEXT_BITS);
        self.retirement.store(u32::from(RETIREMENT_OPEN));
        Ok(())
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_reset_without_completion_reader_exclusion(
        &self,
    ) -> Result<(), SendCompletionError> {
        if self.retirement.load() != u32::from(RETIREMENT_COMPLETE) || !self.deferred.is_empty() {
            return Err(SendCompletionError::OwnershipLost);
        }
        // Deliberately remove only the reset/read generation exclusion. The
        // same production reset, terminal clearing, and allocator reopening run.
        self.reset_retired_contents()
    }

    pub(super) fn request_superseded(&self) -> Result<RetirementProgress, SendCompletionError> {
        self.request_retirement_status(TransmitSessionStatus::Superseded)
    }

    pub(super) fn request_retired(&self) -> Result<RetirementProgress, SendCompletionError> {
        self.request_retirement_status(TransmitSessionStatus::Retired)
    }

    fn request_retirement_status(
        &self,
        status: TransmitSessionStatus,
    ) -> Result<RetirementProgress, SendCompletionError> {
        if !matches!(
            status,
            TransmitSessionStatus::Superseded | TransmitSessionStatus::Retired
        ) {
            return Err(SendCompletionError::InvalidAllocationState(status as u64));
        }
        loop {
            let observed = self.allocation.load();
            let current = TransmitSessionStatus::decode(observed >> TRANSMIT_NEXT_BITS)?;
            if matches!(
                current,
                TransmitSessionStatus::Superseded | TransmitSessionStatus::Retired
            ) {
                break;
            }
            let updated = (status as u64) << TRANSMIT_NEXT_BITS | (observed & TRANSMIT_NEXT_MASK);
            if self.allocation.compare_exchange(observed, updated).is_ok() {
                break;
            }
        }
        self.retire_allocated()?;
        self.retire_compact_allocated()?;
        self.complete_retirement()
    }

    fn retire_compact_allocated(&self) -> Result<(), SendCompletionError> {
        let allocated =
            usize::try_from(self.allocated()?).map_err(|_| SendCompletionError::InvalidSequence)?;
        for index in 0..allocated {
            let sequence =
                u16::try_from(index).map_err(|_| SendCompletionError::InvalidSequence)?;
            if self.state(sequence).is_ok() {
                continue;
            }
            loop {
                let observed = self.compact_terminal(sequence)?;
                if matches!(
                    observed,
                    CompactTerminalStateV1::Unknown | CompactTerminalStateV1::Retired
                ) {
                    break;
                }
                if self
                    .states
                    .terminal_compare_exchange(
                        sequence,
                        observed as u32,
                        CompactTerminalStateV1::Retired as u32,
                    )
                    .is_ok()
                {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) fn complete_retirement(&self) -> Result<RetirementProgress, SendCompletionError> {
        if self.retirement.load() == u32::from(RETIREMENT_COMPLETE) {
            return Ok(RetirementProgress::Complete);
        }
        self.retire_compact_allocated()?;
        if (0..self.states.len()).any(|index| self.states.owned_sequence(index).is_some()) {
            return Ok(RetirementProgress::Draining);
        }
        // A terminal publisher clears its physical state before releasing the
        // owner tag. Retirement may have observed that short release window
        // during the first pass, so certify compact finality again only after
        // every physical owner is absent.
        self.retire_compact_allocated()?;
        self.retirement
            .compare_exchange(
                u32::from(RETIREMENT_REQUESTED),
                u32::from(RETIREMENT_COMPLETE),
            )
            .or_else(|observed| {
                (observed == u32::from(RETIREMENT_COMPLETE))
                    .then_some(observed)
                    .ok_or(observed)
            })
            .map_err(SendCompletionError::InvalidState)?;
        Ok(RetirementProgress::Complete)
    }

    #[cfg(test)]
    pub(super) fn complete_send_success(
        &self,
        sequence: u16,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        self.complete_send(sequence, OutboundDataSendCompletionV1::modeled_sent())
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn complete_send_failure(
        &self,
        sequence: u16,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        self.complete_send(sequence, OutboundDataSendCompletionV1::modeled_failed())
    }

    pub(in crate::net::flow_state::icmp_sequence) fn complete_send(
        &self,
        sequence: u16,
        completion: super::OutboundDataSendCompletionV1,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        let sent = matches!(completion.disposition, super::DataSendDispositionV1::Sent);
        let state = match self.state(sequence) {
            Ok(state) => state,
            Err(SendCompletionError::InvalidSequence) => {
                return self.completion_after_physical_release(sequence);
            }
            Err(error) => return Err(error),
        };
        loop {
            let observed = state.load();
            if observed == u32::MAX && !state.is_owned() {
                return self.completion_after_physical_release(sequence);
            }
            match SendCompletionState::decode(observed)? {
                SendCompletionState::InFlight => {
                    let publishing = if sent {
                        SendCompletionState::PublishingTerminalSuccess
                    } else {
                        SendCompletionState::PublishingTerminalFailure
                    };
                    if state
                        .compare_exchange(observed, publishing.encode())
                        .is_ok()
                    {
                        if sent {
                            WonCompactTerminalTransitionV1::Sent {
                                core: self,
                                sequence,
                            }
                            .terminalize()?;
                        } else {
                            WonCompactTerminalTransitionV1::Failed {
                                core: self,
                                sequence,
                            }
                            .terminalize()?;
                        }
                        self.release_physical_slot(state)?;
                        return Ok(CompletionDisposition::None);
                    }
                }
                SendCompletionState::InFlightDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    let owned = if sent {
                        SendCompletionState::ApplyingSuccessByCompletion
                    } else {
                        SendCompletionState::RejectingFailureByCompletion
                    };
                    let owned = owned.encode_deferred(slot)?;
                    if state.compare_exchange(observed, owned).is_ok() {
                        let control = self.deferred.take(slot, sequence)?;
                        if sent {
                            WonPhysicalTerminalTransitionV1::ConsumedSent { core: self, state }
                                .terminalize()?;
                        } else {
                            WonPhysicalTerminalTransitionV1::ConsumedFailed { core: self, state }
                                .terminalize()?;
                        }
                        return Ok(if sent {
                            CompletionDisposition::Apply(control)
                        } else {
                            CompletionDisposition::Reject(control)
                        });
                    }
                }
                SendCompletionState::RetirementPending => {
                    if state
                        .compare_exchange(observed, SendCompletionState::Retired.encode())
                        .is_ok()
                    {
                        WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                            .terminalize()?;
                        return Ok(CompletionDisposition::None);
                    }
                }
                SendCompletionState::RetirementPendingDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    let rejecting =
                        SendCompletionState::RejectingFailureByCompletion.encode_deferred(slot)?;
                    if state.compare_exchange(observed, rejecting).is_ok() {
                        let control = self.deferred.take(slot, sequence)?;
                        WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                            .terminalize()?;
                        return Ok(CompletionDisposition::Reject(control));
                    }
                }
                SendCompletionState::UpdatingDeferred => {
                    let pending = if sent {
                        SendCompletionState::UpdatePendingSuccess
                    } else {
                        SendCompletionState::UpdatePendingFailure
                    };
                    if state
                        .compare_exchange(
                            observed,
                            pending
                                .encode_deferred(SendCompletionState::deferred_slot(observed)?)?,
                        )
                        .is_ok()
                    {
                        return Ok(CompletionDisposition::None);
                    }
                }
                SendCompletionState::UpdatePendingSuccess
                | SendCompletionState::UpdatePendingFailure
                | SendCompletionState::UpdatePendingRetirement => {
                    return Ok(CompletionDisposition::None);
                }
                // A deferred updater may complete a previously published retirement obligation
                // before the syscall-completion actor observes its pending state. The unique
                // completion token then has nothing left to dispose.
                SendCompletionState::Retired => return Ok(CompletionDisposition::None),
                SendCompletionState::Vacant => {
                    return self.completion_after_physical_release(sequence);
                }
                SendCompletionState::PublishingTerminalSuccess
                | SendCompletionState::PublishingTerminalFailure => {
                    return Err(SendCompletionError::OwnershipLost);
                }
                _ => return Err(SendCompletionError::OwnershipLost),
            }
        }
    }

    fn completion_after_physical_release(
        &self,
        sequence: u16,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        match self.compact_terminal(sequence)? {
            CompactTerminalStateV1::ConsumedSent
            | CompactTerminalStateV1::ConsumedFailed
            | CompactTerminalStateV1::Retired => Ok(CompletionDisposition::None),
            CompactTerminalStateV1::Unknown
            | CompactTerminalStateV1::Sent
            | CompactTerminalStateV1::Failed => Err(SendCompletionError::OwnershipLost),
        }
    }

    fn retire_allocated(&self) -> Result<(), SendCompletionError> {
        match self
            .retirement
            .compare_exchange(u32::from(RETIREMENT_OPEN), u32::from(RETIREMENT_REQUESTED))
        {
            Ok(_) => {}
            Err(value)
                if value == u32::from(RETIREMENT_REQUESTED)
                    || value == u32::from(RETIREMENT_COMPLETE) => {}
            Err(state) => return Err(SendCompletionError::InvalidState(state)),
        }
        for index in 0..self.states.len() {
            if let Some(sequence) = self.states.owned_sequence(index) {
                match self.request_sequence_retirement(sequence) {
                    Ok(()) | Err(SendCompletionError::InvalidSequence) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn request_sequence_retirement(&self, sequence: u16) -> Result<(), SendCompletionError> {
        let state = self.state(sequence)?;
        loop {
            let observed = state.load();
            if observed == u32::MAX && !state.is_owned() {
                return Ok(());
            }
            let next = match SendCompletionState::decode(observed)? {
                SendCompletionState::InFlight => SendCompletionState::RetirementPending,
                SendCompletionState::InFlightDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    if state
                        .compare_exchange(
                            observed,
                            SendCompletionState::RetirementPendingDeferred.encode_deferred(slot)?,
                        )
                        .is_ok()
                    {
                        return Ok(());
                    }
                    continue;
                }
                SendCompletionState::Vacant => return Ok(()),
                SendCompletionState::Reserved
                | SendCompletionState::Claiming
                | SendCompletionState::Sent
                | SendCompletionState::Failed
                | SendCompletionState::ConsumedSent
                | SendCompletionState::ConsumedFailed => SendCompletionState::Retired,
                SendCompletionState::RetirementPending
                | SendCompletionState::RetirementPendingDeferred
                | SendCompletionState::Retired => return Ok(()),
                SendCompletionState::ApplyingSuccessByCompletion
                | SendCompletionState::RejectingFailureByCompletion
                | SendCompletionState::ApplyingByControl
                | SendCompletionState::RejectingByControl => return Ok(()),
                SendCompletionState::UpdatingDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    if state
                        .compare_exchange(
                            observed,
                            SendCompletionState::UpdatePendingRetirement.encode_deferred(slot)?,
                        )
                        .is_ok()
                    {
                        return Ok(());
                    }
                    continue;
                }
                SendCompletionState::UpdatePendingSuccess
                | SendCompletionState::UpdatePendingFailure
                | SendCompletionState::UpdatePendingRetirement
                | SendCompletionState::PublishingTerminalSuccess
                | SendCompletionState::PublishingTerminalFailure => return Ok(()),
            };
            if state.compare_exchange(observed, next.encode()).is_ok() {
                return Ok(());
            }
        }
    }

    #[cfg(test)]
    pub(super) fn state_for_test(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionState, SendCompletionError> {
        match self.state(sequence) {
            Ok(state) => SendCompletionState::decode(state.load()),
            Err(SendCompletionError::InvalidSequence) => {
                Ok(match self.compact_terminal(sequence)? {
                    CompactTerminalStateV1::Unknown => SendCompletionState::Vacant,
                    CompactTerminalStateV1::Sent => SendCompletionState::Sent,
                    CompactTerminalStateV1::Failed => SendCompletionState::Failed,
                    CompactTerminalStateV1::ConsumedSent => SendCompletionState::ConsumedSent,
                    CompactTerminalStateV1::ConsumedFailed => SendCompletionState::ConsumedFailed,
                    CompactTerminalStateV1::Retired => SendCompletionState::Retired,
                })
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub(super) fn cancel_unexposed_reservation(
        &self,
        sequence: u16,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        self.cancel_reservation(sequence)
    }

    pub(in crate::net::flow_state::icmp_sequence) fn cancel_reservation(
        &self,
        sequence: u16,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        let state = self.state(sequence)?;
        loop {
            let observed = state.load();
            match SendCompletionState::decode(observed)? {
                SendCompletionState::Reserved
                | SendCompletionState::InFlight
                | SendCompletionState::RetirementPending => {
                    if state
                        .compare_exchange(observed, SendCompletionState::Retired.encode())
                        .is_ok()
                    {
                        WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                            .terminalize()?;
                        return Ok(CompletionDisposition::None);
                    }
                }
                SendCompletionState::InFlightDeferred
                | SendCompletionState::RetirementPendingDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    let rejecting =
                        SendCompletionState::RejectingFailureByCompletion.encode_deferred(slot)?;
                    if state.compare_exchange(observed, rejecting).is_ok() {
                        let rejected = self.deferred.take(slot, sequence)?;
                        WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                            .terminalize()?;
                        return Ok(CompletionDisposition::Reject(rejected));
                    }
                }
                SendCompletionState::UpdatingDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    if state
                        .compare_exchange(
                            observed,
                            SendCompletionState::UpdatePendingFailure.encode_deferred(slot)?,
                        )
                        .is_ok()
                    {
                        return Ok(CompletionDisposition::None);
                    }
                }
                SendCompletionState::UpdatePendingSuccess
                | SendCompletionState::UpdatePendingFailure
                | SendCompletionState::UpdatePendingRetirement => {
                    return Ok(CompletionDisposition::None);
                }
                SendCompletionState::Retired => {
                    if state.is_owned() {
                        WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                            .terminalize()?;
                    }
                    return Ok(CompletionDisposition::None);
                }
                _ => return Err(SendCompletionError::OwnershipLost),
            }
        }
    }

    pub(super) fn compact_terminal(
        &self,
        sequence: u16,
    ) -> Result<CompactTerminalStateV1, SendCompletionError> {
        self.states
            .terminal_load(sequence)
            .ok_or(SendCompletionError::InvalidSequence)
            .and_then(CompactTerminalStateV1::decode)
    }

    pub(super) fn release_physical_slot(
        &self,
        state: SendCompletionStateHandle<'_, States>,
    ) -> Result<(), SendCompletionError> {
        state.store(SendCompletionState::Vacant.encode());
        self.states.release_slot(state.index, state.sequence)
    }

    pub(super) fn retire_compact_after_publication(
        &self,
        sequence: u16,
    ) -> Result<(), SendCompletionError> {
        if self.retirement.load() == u32::from(RETIREMENT_OPEN) {
            return Ok(());
        }
        loop {
            let observed = self.compact_terminal(sequence)?;
            match observed {
                CompactTerminalStateV1::Retired => return Ok(()),
                CompactTerminalStateV1::Unknown => {
                    return Err(SendCompletionError::OwnershipLost);
                }
                CompactTerminalStateV1::Sent
                | CompactTerminalStateV1::Failed
                | CompactTerminalStateV1::ConsumedSent
                | CompactTerminalStateV1::ConsumedFailed => {}
            }
            if self
                .states
                .terminal_compare_exchange(
                    sequence,
                    observed as u32,
                    CompactTerminalStateV1::Retired as u32,
                )
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    pub(in crate::net::flow_state::icmp_sequence) fn state(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionStateHandle<'_, States>, SendCompletionError> {
        let index = usize::from(sequence) % self.states.len();
        self.states
            .owns_slot(index, sequence)
            .then_some(SendCompletionStateHandle {
                states: &self.states,
                index,
                sequence,
            })
            .ok_or(SendCompletionError::InvalidSequence)
    }
}

#[cfg(test)]
use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
