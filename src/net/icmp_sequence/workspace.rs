use super::{DEFAULT_RECEIVE_REPLAY_WINDOW_CAPACITY_V1, replay_core};
use crate::authority::AuthorityAtomic;
use crate::authority::tags::ProtocolReceive;
use std::io;
use std::sync::atomic::AtomicU64;

/// Transmit-completion retention is sized from in-flight sends and the
/// certified reply horizon. It is deliberately independent of receive replay
/// and compact ready-session pool dimensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct IcmpCompletionRetentionPlanV1 {
    pub(super) maximum_outstanding_sends: usize,
    pub(super) retained_completions_per_owner: usize,
}

impl IcmpCompletionRetentionPlanV1 {
    pub(crate) fn for_reply_horizon(
        maximum_outstanding_sends: usize,
        replay: IcmpReplayWindowPlanV1,
    ) -> io::Result<Self> {
        if maximum_outstanding_sends == 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let retained_completions_per_owner = replay
            .represented_sequences()
            .checked_add(maximum_outstanding_sends)
            .ok_or_else(|| io::Error::other("completion reply horizon overflowed"))?
            .min(usize::from(u16::MAX) + 1);
        Ok(Self {
            maximum_outstanding_sends,
            retained_completions_per_owner,
        })
    }

    pub(crate) const fn maximum_outstanding_sends(self) -> usize {
        self.maximum_outstanding_sends
    }

    pub(crate) const fn retained_completions_per_owner(self) -> usize {
        self.retained_completions_per_owner
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct IcmpReplayWindowPlanV1 {
    pub(super) words: usize,
    pub(super) sequences: usize,
}

impl IcmpReplayWindowPlanV1 {
    /// Retain every sequence that can still carry a response within the
    /// configured datagram horizon. The extra position includes the current
    /// sequence; a lag of N needs N + 1 physical replay positions.
    pub(crate) fn for_synchronized_reply_horizon(
        sequence_pps: u32,
        response_horizon: std::time::Duration,
    ) -> io::Result<Self> {
        if sequence_pps == 0 || response_horizon.is_zero() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let sequences = u128::from(sequence_pps)
            .checked_mul(response_horizon.as_nanos())
            .and_then(|value| value.checked_add(999_999_999))
            .map(|value| value / 1_000_000_000)
            .and_then(|value| value.checked_add(1))
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Self::for_receive_capacity(sequences)
    }

    pub(crate) const fn maximum_reply_lag(self) -> usize {
        self.sequences - 1
    }

    pub(crate) fn for_receive_capacity(sequences: usize) -> io::Result<Self> {
        if sequences == 0 || sequences > usize::from(u16::MAX) + 1 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let words = sequences
            .checked_add(replay_core::REPLAY_BITS_PER_WORD - 1)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
            / replay_core::REPLAY_BITS_PER_WORD;
        let represented = words
            .checked_mul(replay_core::REPLAY_BITS_PER_WORD)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if represented > usize::from(u16::MAX) + 1 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(Self { words, sequences })
    }

    pub(crate) fn default_receive_capacity() -> io::Result<Self> {
        Self::for_receive_capacity(DEFAULT_RECEIVE_REPLAY_WINDOW_CAPACITY_V1)
    }

    pub(crate) const fn represented_sequences(self) -> usize {
        self.words * replay_core::REPLAY_BITS_PER_WORD
    }

    /// The tagged replay word stores fewer sequence bits than a plain u64,
    /// and its reviewed atomic wrapper carries protocol metadata. Budget the
    /// exact production element, not an independently inferred bitmap width.
    pub(crate) const fn storage_bytes(self) -> Option<usize> {
        self.words
            .checked_mul(size_of::<AuthorityAtomic<ProtocolReceive, AtomicU64>>())
    }
    #[cfg(test)]
    pub(crate) const fn required_sequences(self) -> usize {
        self.sequences
    }

    #[cfg(all(test, any(loom, miri)))]
    pub(crate) fn for_storage_words_for_test(words: usize) -> io::Result<Self> {
        let sequences = words
            .checked_mul(replay_core::REPLAY_BITS_PER_WORD)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if words == 0 || sequences > usize::from(u16::MAX) + 1 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(Self { words, sequences })
    }
}
