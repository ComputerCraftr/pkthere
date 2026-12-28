use crate::net::icmp_sequence::send_completion::{
    CompactTerminalStateV1, RETIREMENT_OPEN, SendCompletionControl, SendCompletionError,
    SendCompletionStateHandle, SendCompletionStore, SendCompletionStoreFactory, SendCompletionV1,
};
use crate::net::icmp_sequence::send_completion_states::{
    SendAllocationAtomic, SendCompletionAtomic, SendCompletionStateStore,
};

/// Winning physical-slot transition. Each variant carries the exact core and
/// physical owner that won its CAS, so terminal publication cannot be paired
/// with a caller-selected cause, sequence, or authority.
#[must_use = "the won physical completion transition must terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum WonPhysicalTerminalTransitionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    ConsumedSent {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        state: SendCompletionStateHandle<'core, States>,
    },
    ConsumedFailed {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        state: SendCompletionStateHandle<'core, States>,
    },
    Retired {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        state: SendCompletionStateHandle<'core, States>,
    },
}

/// Winning compact publication transition. The selected causal branch and its
/// exact sequence authority are inseparable and consumed together.
#[must_use = "the won compact completion transition must terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum WonCompactTerminalTransitionV1<
    'core,
    Atomic,
    AllocationAtomic,
    Store,
    Control,
    States,
> {
    Sent {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        sequence: u16,
    },
    Failed {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        sequence: u16,
    },
    ConsumedSent {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        sequence: u16,
    },
    ConsumedFailed {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        sequence: u16,
    },
    Retired {
        core: &'core SendCompletionV1<Atomic, AllocationAtomic, Store, Control, States>,
        sequence: u16,
    },
}

impl<Atomic, AllocationAtomic, Store, Control, States>
    WonCompactTerminalTransitionV1<'_, Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    /// Consume the exact sequence/cause pair minted by the winning core
    /// transition.  There is deliberately no terminal argument here.
    pub(super) fn terminalize(self) -> Result<(), SendCompletionError> {
        let (core, sequence, requested) = match self {
            Self::Sent { core, sequence } => (core, sequence, CompactTerminalStateV1::Sent),
            Self::Failed { core, sequence } => (core, sequence, CompactTerminalStateV1::Failed),
            Self::ConsumedSent { core, sequence } => {
                (core, sequence, CompactTerminalStateV1::ConsumedSent)
            }
            Self::ConsumedFailed { core, sequence } => {
                (core, sequence, CompactTerminalStateV1::ConsumedFailed)
            }
            Self::Retired { core, sequence } => (core, sequence, CompactTerminalStateV1::Retired),
        };
        let terminal = if core.retirement.load() != u32::from(RETIREMENT_OPEN) {
            CompactTerminalStateV1::Retired
        } else {
            requested
        };
        loop {
            let observed = core.compact_terminal(sequence)?;
            if observed == terminal
                || (observed == CompactTerminalStateV1::Retired
                    && core.retirement.load() != u32::from(RETIREMENT_OPEN))
            {
                break;
            }
            if observed != CompactTerminalStateV1::Unknown {
                return Err(SendCompletionError::OwnershipLost);
            }
            if core
                .states
                .terminal_compare_exchange(sequence, observed as u32, terminal as u32)
                .is_ok()
            {
                break;
            }
        }
        core.retire_compact_after_publication(sequence)
    }
}

impl<Atomic, AllocationAtomic, Store, Control, States>
    WonPhysicalTerminalTransitionV1<'_, Atomic, AllocationAtomic, Store, Control, States>
where
    Atomic: SendCompletionAtomic,
    AllocationAtomic: SendAllocationAtomic,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
    States: SendCompletionStateStore,
{
    /// Publish terminal evidence and release the same physical owner as one
    /// consuming transaction.  No modulo slot can be reused between those
    /// operations because the owner tag is released last.
    pub(super) fn terminalize(self) -> Result<(), SendCompletionError> {
        let (core, state, compact) = match self {
            Self::ConsumedSent { core, state } => (
                core,
                state,
                WonCompactTerminalTransitionV1::ConsumedSent {
                    core,
                    sequence: state.sequence,
                },
            ),
            Self::ConsumedFailed { core, state } => (
                core,
                state,
                WonCompactTerminalTransitionV1::ConsumedFailed {
                    core,
                    sequence: state.sequence,
                },
            ),
            Self::Retired { core, state } => (
                core,
                state,
                WonCompactTerminalTransitionV1::Retired {
                    core,
                    sequence: state.sequence,
                },
            ),
        };
        compact.terminalize()?;
        core.release_physical_slot(state)
    }
}
