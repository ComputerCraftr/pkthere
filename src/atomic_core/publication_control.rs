use super::{AtomicU64Authority, ExpectedPublicationError};
use crate::authority::OperationId::WakeSocketSend;
use crate::authority::audited_operation;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::wake_publication_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

const MAX_WAKE_GENERATION: u64 = u64::MAX >> 2;
const WAKE_QUEUED_BIT: u64 = 1;
const WAKE_PUBLISHING_BIT: u64 = 2;
const WAKE_STATE_MASK: u64 = WAKE_QUEUED_BIT | WAKE_PUBLISHING_BIT;

#[derive(Debug)]
#[must_use]
pub(crate) enum WakePublicationV1<'state, A: AtomicU64Authority> {
    Coalesced,
    Owner(WakePublicationOwnerV1<'state, A>),
}

#[derive(Debug)]
#[must_use = "wake publication ownership must complete clear, drain, and recheck"]
pub(crate) struct WakePublicationOwnerV1<'state, A: AtomicU64Authority> {
    state: &'state A,
    terminal: bool,
}

#[must_use = "a bound wake socket publication must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundWakeSocketSendV1<'state, 'socket, A: AtomicU64Authority> {
    publication: ManuallyDrop<Option<WakePublicationOwnerV1<'state, A>>>,
    sender: &'socket std::net::UdpSocket,
    armed: bool,
}

#[must_use = "the exact wake publication owner must be terminalized"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum BoundWakeSocketSendTerminalV1<'state, A: AtomicU64Authority> {
    Queued(WakePublicationOwnerV1<'state, A>),
    Unavailable(WakePublicationOwnerV1<'state, A>),
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use]
pub(crate) struct ModeledBoundWakeSendV1<'state, A: AtomicU64Authority> {
    publication: WakePublicationOwnerV1<'state, A>,
    queued: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WakeDrainSnapshot {
    pub(crate) generation: u64,
    publishing: bool,
}

impl<'state, A: AtomicU64Authority> WakePublicationOwnerV1<'state, A> {
    pub(crate) fn bind_socket<'socket>(
        self,
        sender: &'socket std::net::UdpSocket,
    ) -> BoundWakeSocketSendV1<'state, 'socket, A> {
        BoundWakeSocketSendV1 {
            publication: ManuallyDrop::new(Some(self)),
            sender,
            armed: true,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn bind_modeled_send(self, queued: bool) -> ModeledBoundWakeSendV1<'state, A> {
        ModeledBoundWakeSendV1 {
            publication: self,
            queued,
        }
    }
}

impl<A: AtomicU64Authority> BoundWakeSocketSendV1<'_, '_, A> {
    pub(crate) fn execute(mut self) -> std::io::Result<()> {
        let publication = self.publication.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound wake send lost publication authority")
        });
        let operation = audited_operation(WakeSocketSend);
        let sent = self.sender.send(&[1]);
        operation.terminal_release();
        let terminal = if sent.is_ok() {
            BoundWakeSocketSendTerminalV1::Queued(publication)
        } else {
            BoundWakeSocketSendTerminalV1::Unavailable(publication)
        };
        terminal.terminalize();
        self.armed = false;
        sent.map(|_| ())
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<A: AtomicU64Authority> ModeledBoundWakeSendV1<'_, A> {
    pub(crate) fn terminalize(self) {
        let terminal = if self.queued {
            BoundWakeSocketSendTerminalV1::Queued(self.publication)
        } else {
            BoundWakeSocketSendTerminalV1::Unavailable(self.publication)
        };
        terminal.terminalize();
    }
}

impl<A: AtomicU64Authority> BoundWakeSocketSendTerminalV1<'_, A> {
    fn terminalize(self) {
        let (mut publication, phase) = match self {
            Self::Queued(publication) => (publication, WAKE_QUEUED_BIT),
            Self::Unavailable(publication) => (publication, 0),
        };
        loop {
            let current = publication.state.load_acquire();
            if current & WAKE_PUBLISHING_BIT == 0 {
                break;
            }
            let completed = (current & !WAKE_STATE_MASK) | phase;
            if publication.state.compare_acqrel(current, completed).is_ok() {
                break;
            }
        }
        publication.terminal = true;
    }
}

impl<A: AtomicU64Authority> Drop for BoundWakeSocketSendV1<'_, '_, A> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-publication-control-boundwakesocketsend-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(wake_publication_emergency_failure_code(2));
        }
    }
}

impl<A: AtomicU64Authority> Drop for WakePublicationOwnerV1<'_, A> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-publication-control-wakepublicationowner-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(wake_publication_emergency_failure_code(1));
        }
    }
}

pub(crate) fn publish_wake_generation<A: AtomicU64Authority>(
    state: &A,
) -> Result<WakePublicationV1<'_, A>, ExpectedPublicationError> {
    loop {
        let current = state.load_acquire();
        let generation = current >> 2;
        let next_generation = generation
            .checked_add(1)
            .filter(|next| *next <= MAX_WAKE_GENERATION)
            .ok_or(ExpectedPublicationError::Exhausted)?;
        let current_phase = current & WAKE_STATE_MASK;
        let owner = current_phase == 0;
        let next_phase = if owner {
            WAKE_PUBLISHING_BIT
        } else {
            current_phase
        };
        let next = (next_generation << 2) | next_phase;
        if state.compare_acqrel(current, next).is_ok() {
            return Ok(if owner {
                WakePublicationV1::Owner(WakePublicationOwnerV1 {
                    state,
                    terminal: false,
                })
            } else {
                WakePublicationV1::Coalesced
            });
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn weakened_finish_detached_wake_for_loom<A: AtomicU64Authority>(
    state: &A,
    queued: bool,
) {
    let phase = if queued { WAKE_QUEUED_BIT } else { 0 };
    loop {
        let current = state.load_acquire();
        if current & WAKE_PUBLISHING_BIT == 0 {
            return;
        }
        let completed = (current & !WAKE_STATE_MASK) | phase;
        if state.compare_acqrel(current, completed).is_ok() {
            return;
        }
    }
}

pub(crate) fn clear_wake_pending<A: AtomicU64Authority>(state: &A) -> WakeDrainSnapshot {
    loop {
        let current = state.load_acquire();
        let generation = current >> 2;
        if current & WAKE_PUBLISHING_BIT != 0 {
            return WakeDrainSnapshot {
                generation,
                publishing: true,
            };
        }
        let cleared = current & !WAKE_QUEUED_BIT;
        if state.compare_acqrel(current, cleared).is_ok() {
            return WakeDrainSnapshot {
                generation,
                publishing: false,
            };
        }
    }
}

pub(crate) fn wake_drain_is_stable<A: AtomicU64Authority>(
    state: &A,
    snapshot: WakeDrainSnapshot,
) -> bool {
    !snapshot.publishing && state.load_acquire() == snapshot.generation << 2
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatsPublicationOrderError {
    SequenceExhausted,
    UnexpectedSequence,
    MarkerBeforeDelta,
}

pub(crate) fn accept_stats_delta(
    last_sequence: &mut u64,
    sequence: u64,
) -> Result<(), StatsPublicationOrderError> {
    let expected = last_sequence
        .checked_add(1)
        .ok_or(StatsPublicationOrderError::SequenceExhausted)?;
    if sequence != expected {
        return Err(StatsPublicationOrderError::UnexpectedSequence);
    }
    *last_sequence = sequence;
    Ok(())
}

pub(crate) fn accept_stats_flush_marker(
    last_sequence: u64,
    through_sequence: u64,
) -> Result<(), StatsPublicationOrderError> {
    if last_sequence != through_sequence {
        return Err(StatsPublicationOrderError::MarkerBeforeDelta);
    }
    Ok(())
}
