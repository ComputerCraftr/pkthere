use crate::net::icmp_sequence::send_completion::{
    ArmSendDisposition, CompletionDisposition, SendCompletionControl, SendCompletionError,
    SendCompletionStore, SendCompletionStoreFactory, SendCompletionV1,
};
use crate::net::icmp_sequence::send_completion_states::{
    SendAllocationAtomic, SendCompletionAtomic, SendCompletionStateStore,
};

/// Exact-core reservation permit. The sequence cannot be armed or cancelled
/// against another completion store because the permit carries its owner.
#[must_use = "a reserved completion slot must be armed or cancelled"]
pub(in crate::net::flow_state::icmp_sequence) struct ReservedSendCompletionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    pub(super) core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
    pub(super) sequence: u16,
}

/// Exact-core armed permit. Backend completion consumes this owner, making a
/// second or wrong-store terminal transition unrepresentable.
#[must_use = "an armed completion slot must consume backend terminal evidence"]
pub(in crate::net::flow_state::icmp_sequence) struct ArmedSendCompletionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
    sequence: u16,
}

/// Exact armed completion permit bound to backend-minted causal evidence.
/// Once bound, terminalization accepts no caller-selected outcome or owner.
#[must_use = "a bound armed completion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state::icmp_sequence) struct BoundArmedSendCompletionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    pub(super) armed:
        ArmedSendCompletionV1<'core, Atomic, AllocationAtomic, Store, Control, States>,
    pub(super) completion: super::OutboundDataSendCompletionV1,
}

#[must_use]
pub(in crate::net::flow_state::icmp_sequence) enum OwnedArmSendDispositionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    Armed(ArmedSendCompletionV1<'core, Atomic, AllocationAtomic, Store, Control, States>),
    Retired(CompletionDisposition<Control>),
}

impl<'core, Atomic, AllocationAtomic, Store, Control, States>
    ReservedSendCompletionV1<'core, Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(in crate::net::flow_state::icmp_sequence) const fn sequence(&self) -> u16 {
        self.sequence
    }

    pub(in crate::net::flow_state::icmp_sequence) fn arm(
        self,
    ) -> Result<
        OwnedArmSendDispositionV1<'core, Atomic, AllocationAtomic, Store, Control, States>,
        SendCompletionError,
    > {
        match self.core.arm_sequence(self.sequence)? {
            ArmSendDisposition::Armed => {
                Ok(OwnedArmSendDispositionV1::Armed(ArmedSendCompletionV1 {
                    core: self.core,
                    sequence: self.sequence,
                }))
            }
            ArmSendDisposition::Retired(disposition) => {
                Ok(OwnedArmSendDispositionV1::Retired(disposition))
            }
        }
    }

    pub(in crate::net::flow_state::icmp_sequence) fn cancel(
        self,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        self.core.cancel_reservation(self.sequence)
    }
}

impl<'core, Atomic, AllocationAtomic, Store, Control, States>
    ArmedSendCompletionV1<'core, Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    #[cfg(test)]
    pub(in crate::net::flow_state::icmp_sequence) fn complete_success_for_test(
        self,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        BoundArmedSendCompletionV1 {
            armed: self,
            completion: OutboundDataSendCompletionV1::modeled_sent(),
        }
        .terminalize()
    }
}

impl<'core, Atomic, AllocationAtomic, Store, Control, States>
    BoundArmedSendCompletionV1<'core, Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    pub(in crate::net::flow_state::icmp_sequence) fn terminalize(
        self,
    ) -> Result<CompletionDisposition<Control>, SendCompletionError> {
        self.armed
            .core
            .complete_send(self.armed.sequence, self.completion)
    }
}
#[cfg(test)]
use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
