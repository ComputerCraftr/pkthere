use super::{AtomicObservationWord, AtomicU64Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivityPublicationError {
    SequenceExhausted,
}

pub(crate) fn publish_activity_lane<A: AtomicU64Value>(
    publication_sequence: &A,
    published_epoch: &A,
    latest_tick: &A,
    flow_epoch: u64,
    observed_tick: u64,
) -> Result<(), ActivityPublicationError> {
    let current = publication_sequence.load_acquire();
    let odd = current
        .checked_add(1)
        .ok_or(ActivityPublicationError::SequenceExhausted)?;
    let even = odd
        .checked_add(1)
        .ok_or(ActivityPublicationError::SequenceExhausted)?;
    publication_sequence.store_release(odd);
    let previous_tick = if published_epoch.load_acquire() == flow_epoch {
        latest_tick.load_acquire()
    } else {
        0
    };
    latest_tick.store_release(previous_tick.max(observed_tick));
    published_epoch.store_release(flow_epoch);
    publication_sequence.store_release(even);
    Ok(())
}

pub(crate) fn read_activity_lane<A: AtomicU64Value>(
    publication_sequence: &A,
    published_epoch: &A,
    latest_tick: &A,
    expected_epoch: u64,
) -> Option<u64> {
    let before = publication_sequence.load_acquire();
    if before & 1 != 0 {
        return None;
    }
    let flow_epoch = published_epoch.load_acquire();
    let tick = latest_tick.load_acquire();
    let after = publication_sequence.load_acquire();
    (before == after && flow_epoch == expected_epoch).then_some(tick)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObservationPublicationError {
    OwnershipLost,
    WidthMismatch,
}

pub(crate) fn publish_observation_words<A: AtomicObservationWord>(
    state: &A,
    slots: &[A],
    observed_tick: &A,
    polling_state: u64,
    observed_state: u64,
    words: &[u64],
    observed_tick_value: u64,
) -> Result<(), ObservationPublicationError> {
    if slots.len() != words.len() {
        return Err(ObservationPublicationError::WidthMismatch);
    }
    if state.load_acquire() != polling_state {
        return Err(ObservationPublicationError::OwnershipLost);
    }
    for (slot, value) in slots.iter().zip(words.iter().copied()) {
        slot.store_relaxed(value);
    }
    observed_tick.store_relaxed(observed_tick_value);
    state
        .compare_release(polling_state, observed_state)
        .map(|_| ())
        .map_err(|_| ObservationPublicationError::OwnershipLost)
}

pub(crate) fn read_observation_binding<A: AtomicObservationWord, const WORDS: usize>(
    state: &A,
    slots: &[A; WORDS],
    observed_tick: &A,
    phase_mask: u64,
    observed_phase: u64,
) -> Option<([u64; WORDS], u64)> {
    let before = state.load_acquire();
    if before & phase_mask != observed_phase {
        return None;
    }
    let binding = std::array::from_fn(|index| slots[index].load_relaxed());
    let tick = observed_tick.load_relaxed();
    let after = state.load_acquire();
    (before == after).then_some((binding, tick))
}
