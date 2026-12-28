//! Sequence-tagged waiter handoff inside the existing physical completion slot.
//! Session binding leases exclude rebinding while a registration is attempted.
use super::send_completion_states::SendCompletionAtomic;

const TARGET_BITS: u32 = 10;
const TARGET_MASK: u32 = (1 << TARGET_BITS) - 1;
const CLOSED: u32 = 1 << 31;

#[must_use = "reply-wait registration must be terminally handled"]
pub(crate) enum ReplyWaitRegistrationV1 {
    Registered,
    RecheckTerminal,
    Duplicate,
}

pub(super) struct CompletionReplyWaitV1<Atomic> {
    word: Atomic,
}

impl<Atomic: SendCompletionAtomic> CompletionReplyWaitV1<Atomic> {
    pub(super) fn new() -> Self {
        Self {
            word: Atomic::new(CLOSED),
        }
    }

    /// Called only by the winning physical claim before Reserved is exposed.
    pub(super) fn initialize_claimed(&self, sequence: u16) {
        self.word.store((u32::from(sequence) + 1) << TARGET_BITS);
    }

    pub(super) fn register(&self, sequence: u16, target: usize) -> ReplyWaitRegistrationV1 {
        let Ok(target) = u32::try_from(target).map(|value| value + 1) else {
            return ReplyWaitRegistrationV1::RecheckTerminal;
        };
        if target > TARGET_MASK {
            return ReplyWaitRegistrationV1::RecheckTerminal;
        }
        let identity = (u32::from(sequence) + 1) << TARGET_BITS;
        loop {
            let observed = self.word.load();
            if observed & !TARGET_MASK != identity {
                return ReplyWaitRegistrationV1::RecheckTerminal;
            }
            if observed & TARGET_MASK != 0 {
                return if observed & TARGET_MASK == target {
                    ReplyWaitRegistrationV1::Registered
                } else {
                    ReplyWaitRegistrationV1::Duplicate
                };
            }
            if self
                .word
                .compare_exchange(observed, identity | target)
                .is_ok()
            {
                return ReplyWaitRegistrationV1::Registered;
            }
        }
    }

    /// Durable completion must precede this consuming close; no reset or
    /// physical reuse is allowed until its exact target has been dispatched.
    pub(super) fn close_after_terminal(&self, sequence: u16) -> Option<usize> {
        let identity = (u32::from(sequence) + 1) << TARGET_BITS;
        loop {
            let observed = self.word.load();
            if observed & !TARGET_MASK != identity {
                return None;
            }
            if self
                .word
                .compare_exchange(observed, observed | CLOSED)
                .is_ok()
            {
                return (observed & TARGET_MASK)
                    .checked_sub(1)
                    .map(|target| target as usize);
            }
        }
    }
}
