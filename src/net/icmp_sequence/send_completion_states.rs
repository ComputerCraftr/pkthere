use super::completion_reply_wait::{CompletionReplyWaitV1, ReplyWaitRegistrationV1};
use super::session_binding::SessionBindingAtomicV1;
use crate::authority::AuthorityAtomic;
use crate::authority::tags::ProtocolTransmit;
use crate::flow_state::{WorkerCommandWakeRegistrationV1, WorkerFlowCapabilityV1};
use crate::net::icmp_sequence::send_completion::{SendCompletionError, SendCompletionState};
use std::sync::atomic::{AtomicU32, AtomicU64};

const TERMINAL_STATE_BITS: u32 = 3;
const TERMINAL_STATE_MASK: u32 = (1 << TERMINAL_STATE_BITS) - 1;
pub(crate) const PHYSICAL_COMPLETION_SLOT_BYTES_V1: usize = std::mem::size_of::<
    TaggedSendCompletionSlotV1<
        AuthorityAtomic<ProtocolTransmit, AtomicU32>,
        AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    >,
>();
pub(crate) const COMPLETION_HISTORY_SLOT_BYTES_V1: usize =
    std::mem::size_of::<AuthorityAtomic<ProtocolTransmit, AtomicU32>>();

pub(super) fn encoded_sequence_owner(sequence: u16) -> u32 {
    u32::from(sequence) + 1
}

fn encoded_terminal(sequence: u16, state: u32) -> u32 {
    encoded_sequence_owner(sequence) << TERMINAL_STATE_BITS | state
}

fn terminal_state_for(sequence: u16, encoded: u32) -> u32 {
    if encoded >> TERMINAL_STATE_BITS == encoded_sequence_owner(sequence) {
        encoded & TERMINAL_STATE_MASK
    } else {
        0
    }
}

pub(super) trait SendCompletionAtomic: Sized {
    fn new(value: u32) -> Self;
    fn load(&self) -> u32;
    fn compare_exchange(&self, current: u32, next: u32) -> Result<u32, u32>;
    fn store(&self, value: u32);
}

pub(super) trait SendCompletionStateStore {
    fn len(&self) -> usize;
    fn terminal_len(&self) -> usize;
    fn claim_slot(&self, sequence: u16) -> Result<usize, SendCompletionError>;
    fn owns_slot(&self, index: usize, sequence: u16) -> bool;
    fn release_slot(&self, index: usize, sequence: u16) -> Result<(), SendCompletionError>;
    fn owned_sequence(&self, index: usize) -> Option<u16>;
    fn load(&self, index: usize, sequence: u16) -> Option<u32>;
    fn compare_exchange(
        &self,
        index: usize,
        sequence: u16,
        current: u32,
        next: u32,
    ) -> Result<u32, u32>;
    fn store(&self, index: usize, sequence: u16, value: u32);
    fn terminal_load(&self, sequence: u16) -> Option<u32>;
    fn terminal_compare_exchange(&self, sequence: u16, current: u32, next: u32)
    -> Result<u32, u32>;
    fn terminal_store(&self, sequence: u16, value: u32);
}

pub(super) trait SendAllocationAtomic: Sized {
    fn new(value: u64) -> Self;
    fn load(&self) -> u64;
    fn compare_exchange(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn store(&self, value: u64);
}

/// The completion arena's read generation uses its own synchronization word,
/// under the same completion protocol as allocation and terminal publication.
pub(super) struct CompletionReadEpochAtomicV1<Atomic>(Atomic);

impl<Atomic: SendAllocationAtomic> SessionBindingAtomicV1 for CompletionReadEpochAtomicV1<Atomic> {
    fn new(value: u64) -> Self {
        Self(Atomic::new(value))
    }

    fn load_acquire(&self) -> u64 {
        self.0.load()
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0.compare_exchange(current, next)
    }

    fn store_release(&self, value: u64) {
        self.0.store(value);
    }
}

fn physical_word(sequence: u16, state: u32) -> u64 {
    u64::from(encoded_sequence_owner(sequence)) << u32::BITS | u64::from(state)
}

fn low_state_word(word: u64) -> u32 {
    let bytes = word.to_le_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn physical_state(sequence: u16, word: u64) -> Option<u32> {
    (word >> u32::BITS == u64::from(encoded_sequence_owner(sequence)))
        .then_some(low_state_word(word))
}

struct TaggedSendCompletionSlotV1<Atomic, Wide> {
    // The owner and phase are one CAS authority. A separate owner load before
    // changing a phase permits a delayed actor to mutate a reused modulo slot.
    owner_state: Wide,
    reply_wait: CompletionReplyWaitV1<Atomic>,
}

pub(super) struct BoxedSendCompletionStates<Atomic, Wide> {
    slots: Box<[TaggedSendCompletionSlotV1<Atomic, Wide>]>,
    terminal: Box<[Atomic]>,
    wake_transport: Option<WorkerFlowCapabilityV1>,
    #[cfg(loom)]
    weakened_owner_phase_cas: bool,
}

impl<Atomic, Wide> BoxedSendCompletionStates<Atomic, Wide>
where
    Atomic: SendCompletionAtomic,
    Wide: SendAllocationAtomic,
{
    pub(super) fn new(sequence_count: usize, slot_count: usize) -> Self {
        Self {
            slots: (0..slot_count)
                .map(|_| TaggedSendCompletionSlotV1 {
                    owner_state: Wide::new(0),
                    reply_wait: CompletionReplyWaitV1::new(),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            terminal: (0..sequence_count.max(1))
                .map(|_| Atomic::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            wake_transport: None,
            #[cfg(loom)]
            weakened_owner_phase_cas: false,
        }
    }

    #[cfg(loom)]
    pub(super) fn weaken_owner_phase_comparison(&mut self) {
        self.weakened_owner_phase_cas = true;
    }

    pub(super) fn with_wake_transport(mut self, transport: WorkerFlowCapabilityV1) -> Self {
        self.wake_transport = Some(transport);
        self
    }

    pub(super) fn register_reply_wait(
        &self,
        sequence: u16,
        target: &WorkerCommandWakeRegistrationV1<'_>,
    ) -> ReplyWaitRegistrationV1 {
        let Some(transport) = self.wake_transport.as_ref() else {
            return ReplyWaitRegistrationV1::RecheckTerminal;
        };
        let Some(index) = target.completion_lane_for_transport(transport) else {
            return ReplyWaitRegistrationV1::RecheckTerminal;
        };
        self.slots[usize::from(sequence) % self.slots.len()]
            .reply_wait
            .register(sequence, index)
    }
}

impl<Atomic, Wide> SendCompletionStateStore for BoxedSendCompletionStates<Atomic, Wide>
where
    Atomic: SendCompletionAtomic,
    Wide: SendAllocationAtomic,
{
    fn len(&self) -> usize {
        self.slots.len()
    }

    fn terminal_len(&self) -> usize {
        self.terminal.len()
    }

    fn claim_slot(&self, sequence: u16) -> Result<usize, SendCompletionError> {
        let index = usize::from(sequence) % self.slots.len();
        let slot = &self.slots[index];
        slot.owner_state
            .compare_exchange(
                0,
                physical_word(sequence, SendCompletionState::Vacant.encode()),
            )
            .map_err(|_| SendCompletionError::OwnershipLost)?;
        slot.reply_wait.initialize_claimed(sequence);
        if slot
            .owner_state
            .compare_exchange(
                physical_word(sequence, SendCompletionState::Vacant.encode()),
                physical_word(sequence, SendCompletionState::Claiming.encode()),
            )
            .is_err()
        {
            slot.owner_state
                .compare_exchange(
                    physical_word(sequence, SendCompletionState::Vacant.encode()),
                    0,
                )
                .map_err(|_| SendCompletionError::OwnershipLost)?;
            return Err(SendCompletionError::OwnershipLost);
        }
        Ok(index)
    }

    fn owns_slot(&self, index: usize, sequence: u16) -> bool {
        self.slots
            .get(index)
            .is_some_and(|slot| physical_state(sequence, slot.owner_state.load()).is_some())
    }

    fn release_slot(&self, index: usize, sequence: u16) -> Result<(), SendCompletionError> {
        let slot = self
            .slots
            .get(index)
            .ok_or(SendCompletionError::InvalidSequence)?;
        let vacant = physical_word(sequence, SendCompletionState::Vacant.encode());
        if slot.owner_state.load() != vacant {
            return Err(SendCompletionError::OwnershipLost);
        }
        if let Some(target) = slot.reply_wait.close_after_terminal(sequence)
            && let Some(transport) = self.wake_transport.as_ref()
        {
            transport.notify_reply_completion_target(target);
        }
        slot.owner_state
            .compare_exchange(vacant, 0)
            .map(|_| ())
            .map_err(|_| SendCompletionError::OwnershipLost)
    }

    fn owned_sequence(&self, index: usize) -> Option<u16> {
        let owner = self.slots.get(index)?.owner_state.load() >> u32::BITS;
        owner
            .checked_sub(1)
            .and_then(|value| u16::try_from(value).ok())
    }

    fn load(&self, index: usize, sequence: u16) -> Option<u32> {
        physical_state(sequence, self.slots.get(index)?.owner_state.load())
    }

    fn compare_exchange(
        &self,
        index: usize,
        sequence: u16,
        current: u32,
        next: u32,
    ) -> Result<u32, u32> {
        let slot = self.slots.get(index).ok_or(u32::MAX)?;
        #[cfg(loom)]
        if self.weakened_owner_phase_cas {
            // Exact former defect: check the requested owner, then compare
            // only phase and preserve whatever successor owner is now present.
            if physical_state(sequence, slot.owner_state.load()).is_none() {
                return Err(u32::MAX);
            }
            loop {
                let observed = slot.owner_state.load();
                if observed as u32 != current {
                    return Err(observed as u32);
                }
                let replacement = (observed & !(u64::from(u32::MAX))) | u64::from(next);
                if slot
                    .owner_state
                    .compare_exchange(observed, replacement)
                    .is_ok()
                {
                    return Ok(current);
                }
            }
        }
        slot.owner_state
            .compare_exchange(
                physical_word(sequence, current),
                physical_word(sequence, next),
            )
            .map(|word| low_state_word(word))
            .map_err(|word| physical_state(sequence, word).unwrap_or(u32::MAX))
    }

    fn store(&self, index: usize, sequence: u16, value: u32) {
        if let Some(slot) = self.slots.get(index) {
            loop {
                let observed = slot.owner_state.load();
                if physical_state(sequence, observed).is_none() {
                    return;
                }
                if slot
                    .owner_state
                    .compare_exchange(observed, physical_word(sequence, value))
                    .is_ok()
                {
                    return;
                }
            }
        }
    }

    fn terminal_load(&self, sequence: u16) -> Option<u32> {
        let slot = self
            .terminal
            .get(usize::from(sequence) % self.terminal.len())?;
        Some(terminal_state_for(sequence, slot.load()))
    }

    fn terminal_compare_exchange(
        &self,
        sequence: u16,
        current: u32,
        next: u32,
    ) -> Result<u32, u32> {
        let Some(slot) = self
            .terminal
            .get(usize::from(sequence) % self.terminal.len())
        else {
            return Err(u32::MAX);
        };
        loop {
            let encoded = slot.load();
            let logical = terminal_state_for(sequence, encoded);
            if logical != current {
                return Err(logical);
            }
            let replacement = if next == 0 {
                0
            } else {
                encoded_terminal(sequence, next)
            };
            if slot.compare_exchange(encoded, replacement).is_ok() {
                return Ok(logical);
            }
        }
    }

    fn terminal_store(&self, sequence: u16, value: u32) {
        if let Some(state) = self
            .terminal
            .get(usize::from(sequence) % self.terminal.len())
        {
            state.store(if value == 0 {
                0
            } else {
                encoded_terminal(sequence, value)
            });
        }
    }
}
