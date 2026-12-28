use crate::net::icmp_sequence::send_completion_protocol::{
    ClaimedCompletionSlotV1, CompactTerminalStateV1, CompletionSlotClaimV1, ControlObservation,
    DeferredControl, DeferredUpdate, RETIREMENT_REQUESTED, SendCompletionControl,
    SendCompletionError, SendCompletionState, SendCompletionStore, SendCompletionStoreFactory,
    SendCompletionV1,
};
use crate::net::icmp_sequence::send_completion_states::{
    SendAllocationAtomic, SendCompletionAtomic, SendCompletionStateStore,
};

use crate::net::icmp_sequence::send_completion_terminal::WonPhysicalTerminalTransitionV1;

impl<Atomic, AllocationAtomic, Store, Control, States>
    SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(super) fn observe_control_sealed(
        &self,
        sequence: u16,
        control: Control,
    ) -> Result<ControlObservation<Control>, SendCompletionError> {
        let state = match self.state(sequence) {
            Ok(state) => state,
            Err(SendCompletionError::InvalidSequence) => {
                return self.observe_compact_terminal(sequence, control);
            }
            Err(error) => return Err(error),
        };
        loop {
            let observed = state.load();
            if observed == u32::MAX && !state.is_owned() {
                return self.observe_compact_terminal(sequence, control);
            }
            match SendCompletionState::decode(observed)? {
                SendCompletionState::InFlight => {
                    let claim = self.deferred.claim(DeferredControl { sequence, control })?;
                    let CompletionSlotClaimV1::Claimed(claim) = claim else {
                        continue;
                    };
                    let deferred =
                        match SendCompletionState::InFlightDeferred.encode_deferred(claim.slot()) {
                            Ok(deferred) => deferred,
                            Err(error) => {
                                claim.cancel()?;
                                return Err(error);
                            }
                        };
                    if state.compare_exchange(observed, deferred).is_ok() {
                        claim.publish();
                        return Ok(ControlObservation::Deferred);
                    }
                    claim.cancel()?;
                }
                SendCompletionState::InFlightDeferred
                | SendCompletionState::RetirementPendingDeferred => {
                    let slot = SendCompletionState::deferred_slot(observed)?;
                    let updating = SendCompletionState::UpdatingDeferred.encode_deferred(slot)?;
                    if state.compare_exchange(observed, updating).is_err() {
                        continue;
                    }
                    let result = self
                        .deferred
                        .update(slot, DeferredControl { sequence, control });
                    let restore = if self.retirement.load() == u32::from(RETIREMENT_REQUESTED) {
                        SendCompletionState::RetirementPendingDeferred
                    } else {
                        SendCompletionState::InFlightDeferred
                    };
                    let update = result?;
                    match state.compare_exchange(updating, restore.encode_deferred(slot)?) {
                        Ok(_) => {
                            return Ok(match update {
                                DeferredUpdate::Retained => ControlObservation::Deferred,
                                DeferredUpdate::Conflict => ControlObservation::Conflict,
                            });
                        }
                        Err(pending) => {
                            let pending = SendCompletionState::decode(pending)?;
                            let control = self.deferred.take(slot, sequence)?;
                            return match pending {
                                SendCompletionState::UpdatePendingSuccess => {
                                    WonPhysicalTerminalTransitionV1::ConsumedSent {
                                        core: self,
                                        state,
                                    }
                                    .terminalize()?;
                                    Ok(ControlObservation::Apply(control))
                                }
                                SendCompletionState::UpdatePendingFailure => {
                                    WonPhysicalTerminalTransitionV1::ConsumedFailed {
                                        core: self,
                                        state,
                                    }
                                    .terminalize()?;
                                    Ok(ControlObservation::Reject(control))
                                }
                                SendCompletionState::UpdatePendingRetirement => {
                                    // The completion/retirement owner transferred its terminal
                                    // obligation by publishing `UpdatePendingRetirement`. This
                                    // updater now owns both deferred-control rejection and the
                                    // final retired publication.
                                    WonPhysicalTerminalTransitionV1::Retired { core: self, state }
                                        .terminalize()?;
                                    Ok(ControlObservation::Reject(control))
                                }
                                _ => Err(SendCompletionError::OwnershipLost),
                            };
                        }
                    }
                }
                SendCompletionState::Sent => {
                    if state
                        .compare_exchange(observed, SendCompletionState::ApplyingByControl.encode())
                        .is_ok()
                    {
                        WonPhysicalTerminalTransitionV1::ConsumedSent { core: self, state }
                            .terminalize()?;
                        return Ok(ControlObservation::Apply(control));
                    }
                }
                SendCompletionState::Failed => {
                    if state
                        .compare_exchange(
                            observed,
                            SendCompletionState::RejectingByControl.encode(),
                        )
                        .is_ok()
                    {
                        WonPhysicalTerminalTransitionV1::ConsumedFailed { core: self, state }
                            .terminalize()?;
                        return Ok(ControlObservation::Reject(control));
                    }
                }
                SendCompletionState::RetirementPending | SendCompletionState::Retired => {
                    // No deferred slot accepted this late control. Classifying it as rejected
                    // would manufacture a second terminal disposition after retirement already
                    // disposed the accepted control.
                    return Ok(ControlObservation::Stale);
                }
                SendCompletionState::Vacant => {
                    return self.observe_compact_terminal(sequence, control);
                }
                SendCompletionState::Reserved
                | SendCompletionState::ConsumedSent
                | SendCompletionState::ConsumedFailed
                | SendCompletionState::ApplyingSuccessByCompletion
                | SendCompletionState::RejectingFailureByCompletion
                | SendCompletionState::ApplyingByControl
                | SendCompletionState::RejectingByControl => {
                    return Ok(ControlObservation::Stale);
                }
                SendCompletionState::UpdatingDeferred
                | SendCompletionState::UpdatePendingSuccess
                | SendCompletionState::UpdatePendingFailure
                | SendCompletionState::UpdatePendingRetirement
                | SendCompletionState::Claiming => {
                    return Ok(ControlObservation::Conflict);
                }
                SendCompletionState::PublishingTerminalSuccess
                | SendCompletionState::PublishingTerminalFailure => {
                    return Ok(ControlObservation::Conflict);
                }
            }
        }
    }

    fn observe_compact_terminal(
        &self,
        sequence: u16,
        control: Control,
    ) -> Result<ControlObservation<Control>, SendCompletionError> {
        loop {
            let observed = self.compact_terminal(sequence)?;
            let (next, disposition) = match observed {
                CompactTerminalStateV1::Sent => (
                    CompactTerminalStateV1::ConsumedSent,
                    ControlObservation::Apply(control),
                ),
                CompactTerminalStateV1::Failed => (
                    CompactTerminalStateV1::ConsumedFailed,
                    ControlObservation::Reject(control),
                ),
                CompactTerminalStateV1::Unknown
                | CompactTerminalStateV1::ConsumedSent
                | CompactTerminalStateV1::ConsumedFailed
                | CompactTerminalStateV1::Retired => {
                    return Ok(ControlObservation::Stale);
                }
            };
            if self
                .states
                .terminal_compare_exchange(sequence, observed as u32, next as u32)
                .is_ok()
            {
                return Ok(disposition);
            }
        }
    }

    #[cfg(test)]
    pub(in crate::net::flow_state::icmp_sequence) fn observe_peer_control(
        &self,
        sequence: u16,
        control: Control,
    ) -> Result<ControlObservation<Control>, SendCompletionError> {
        self.observe_control_sealed(sequence, control)
    }
}
