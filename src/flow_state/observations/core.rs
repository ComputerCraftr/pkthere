use crate::atomic_core::{
    AtomicObservationWord, ObservationPublicationError, publish_observation_words,
    read_observation_binding,
};
#[cfg(not(test))]
use crate::authority::control_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::observations::ControlObservationBindingEvidenceV1;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::net::flow_state) enum ObservationLifecycleError {
    Occupied,
    GenerationExhausted,
    StateOverflow,
    OwnershipLost,
    WidthMismatch,
}

#[must_use]
pub(in crate::net::flow_state) struct ControlObservationV1<Atomic, const WORDS: usize> {
    next_generation: Atomic,
    state: Atomic,
    observed_tick: Atomic,
    binding: [Atomic; WORDS],
    maximum_generation: u64,
    generation_shift: u32,
    phase_mask: u64,
    polling_state_tag: u64,
    observed_state_tag: u64,
}

pub(in crate::net::flow_state) struct ControlObservationConstructionV1<Atomic, const WORDS: usize> {
    pub(in crate::net::flow_state) next_generation: Atomic,
    pub(in crate::net::flow_state) state: Atomic,
    pub(in crate::net::flow_state) observed_tick: Atomic,
    pub(in crate::net::flow_state) binding: [Atomic; WORDS],
    pub(in crate::net::flow_state) maximum_generation: u64,
    pub(in crate::net::flow_state) generation_shift: u32,
    pub(in crate::net::flow_state) phase_mask: u64,
    pub(in crate::net::flow_state) polling_state_tag: u64,
    pub(in crate::net::flow_state) observed_state_tag: u64,
}

#[must_use = "polling observation ownership must clear or advance after receive"]
pub(in crate::net::flow_state) struct PollingObservationCoreV1<
    'a,
    Atomic: AtomicObservationWord,
    const WORDS: usize,
> {
    core: &'a ControlObservationV1<Atomic, WORDS>,
    generation: u64,
    generation_shift: u32,
    polling_state_tag: u64,
    active: bool,
}

#[must_use = "received observation ownership must be classified or cleared"]
pub(in crate::net::flow_state) struct ReceivedObservationCoreV1<
    'a,
    Atomic: AtomicObservationWord,
    const WORDS: usize,
> {
    polling: Option<std::mem::ManuallyDrop<PollingObservationCoreV1<'a, Atomic, WORDS>>>,
    observed_tick: u64,
    armed: bool,
}

#[must_use = "observed control ownership must reach exact-key completion"]
pub(in crate::net::flow_state) struct ObservedObservationCoreV1<
    'a,
    Atomic: AtomicObservationWord,
    const WORDS: usize,
> {
    core: &'a ControlObservationV1<Atomic, WORDS>,
    generation: u64,
    generation_shift: u32,
    active: bool,
}

#[must_use]
pub(in crate::net::flow_state) struct ClearedObservationCoreV1;

impl ClearedObservationCoreV1 {
    pub(in crate::net::flow_state) const fn complete(self) {}
}

impl<Atomic: AtomicObservationWord, const WORDS: usize> ControlObservationV1<Atomic, WORDS> {
    pub(in crate::net::flow_state) fn new(
        construction: ControlObservationConstructionV1<Atomic, WORDS>,
    ) -> Self {
        let ControlObservationConstructionV1 {
            next_generation,
            state,
            observed_tick,
            binding,
            maximum_generation,
            generation_shift,
            phase_mask,
            polling_state_tag,
            observed_state_tag,
        } = construction;
        Self {
            next_generation,
            state,
            observed_tick,
            binding,
            maximum_generation,
            generation_shift,
            phase_mask,
            polling_state_tag,
            observed_state_tag,
        }
    }

    pub(in crate::net::flow_state) fn begin(
        &self,
    ) -> Result<PollingObservationCoreV1<'_, Atomic, WORDS>, ObservationLifecycleError> {
        let generation = self
            .next_generation
            .load_relaxed()
            .checked_add(1)
            .filter(|generation| *generation <= self.maximum_generation)
            .ok_or(ObservationLifecycleError::GenerationExhausted)?;
        let encoded = encode_state(generation, self.generation_shift, self.polling_state_tag)?;
        // The generation counter is lane-local. The state CAS is the actual
        // ownership boundary and prevents an accidental second writer from
        // overwriting a live observation.
        self.next_generation.store_relaxed(generation);
        self.state
            .compare_acqrel(0, encoded)
            .map(|_| PollingObservationCoreV1 {
                core: self,
                generation,
                generation_shift: self.generation_shift,
                polling_state_tag: self.polling_state_tag,
                active: true,
            })
            .map_err(|_| ObservationLifecycleError::Occupied)
    }

    fn publish_observed(
        &self,
        generation: u64,
        generation_shift: u32,
        polling_state_tag: u64,
        binding: &[u64; WORDS],
        observed_tick: u64,
    ) -> Result<(), ObservationLifecycleError> {
        let polling = encode_state(generation, generation_shift, polling_state_tag)?;
        let observed = encode_state(generation, generation_shift, self.observed_state_tag)?;
        publish_observation_words(
            &self.state,
            &self.binding,
            &self.observed_tick,
            polling,
            observed,
            binding,
            observed_tick,
        )
        .map_err(|error| match error {
            ObservationPublicationError::OwnershipLost => ObservationLifecycleError::OwnershipLost,
            ObservationPublicationError::WidthMismatch => ObservationLifecycleError::WidthMismatch,
        })
    }

    pub(in crate::net::flow_state) fn observed(&self) -> Option<([u64; WORDS], u64)> {
        read_observation_binding(
            &self.state,
            &self.binding,
            &self.observed_tick,
            self.phase_mask,
            self.observed_state_tag,
        )
    }

    pub(in crate::net::flow_state) fn blocks_exact(
        &self,
        expected_binding: &[u64; WORDS],
        deadline_tick: u64,
    ) -> bool {
        self.observed().is_some_and(|(binding, observed_tick)| {
            binding == *expected_binding && observed_tick < deadline_tick
        })
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(in crate::net::flow_state) fn weakened_blocks_without_last_word_for_model(
        &self,
        expected_binding: &[u64; WORDS],
        deadline_tick: u64,
    ) -> bool {
        self.observed().is_some_and(|(binding, observed_tick)| {
            binding
                .iter()
                .zip(expected_binding)
                .take(WORDS.saturating_sub(1))
                .all(|(actual, expected)| actual == expected)
                && observed_tick < deadline_tick
        })
    }

    fn clear(
        &self,
        generation: u64,
        generation_shift: u32,
    ) -> Result<(), ObservationLifecycleError> {
        let observed = self.state.load_acquire();
        if observed >> generation_shift != generation {
            return Err(ObservationLifecycleError::OwnershipLost);
        }
        self.state
            .compare_release(observed, 0)
            .map(|_| ())
            .map_err(|_| ObservationLifecycleError::OwnershipLost)
    }

    #[cfg(test)]
    pub(in crate::net::flow_state) fn is_active(&self) -> bool {
        self.state.load_acquire() != 0
    }
}

impl<'a, Atomic: AtomicObservationWord, const WORDS: usize>
    PollingObservationCoreV1<'a, Atomic, WORDS>
{
    pub(in crate::net::flow_state) fn receive_succeeded(
        mut self,
        observed_tick: u64,
    ) -> ReceivedObservationCoreV1<'a, Atomic, WORDS> {
        self.active = false;
        ReceivedObservationCoreV1 {
            polling: Some(std::mem::ManuallyDrop::new(PollingObservationCoreV1 {
                core: self.core,
                generation: self.generation,
                generation_shift: self.generation_shift,
                polling_state_tag: self.polling_state_tag,
                active: true,
            })),
            observed_tick,
            armed: true,
        }
    }
}

impl<Atomic: AtomicObservationWord, const WORDS: usize> Drop
    for PollingObservationCoreV1<'_, Atomic, WORDS>
{
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observation-core-pollingobservationcore-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_observation_emergency_failure_code(1));
        }
    }
}

impl<'a, Atomic: AtomicObservationWord, const WORDS: usize>
    ReceivedObservationCoreV1<'a, Atomic, WORDS>
{
    fn publish_words(
        mut self,
        binding: &[u64; WORDS],
    ) -> Result<ObservedObservationCoreV1<'a, Atomic, WORDS>, ObservationLifecycleError> {
        let polling = self
            .polling
            .take()
            .ok_or(ObservationLifecycleError::OwnershipLost)?;
        let polling = std::mem::ManuallyDrop::into_inner(polling);
        polling.core.publish_observed(
            polling.generation,
            polling.generation_shift,
            polling.polling_state_tag,
            binding,
            self.observed_tick,
        )?;
        let mut polling = polling;
        polling.active = false;
        Ok(ObservedObservationCoreV1 {
            core: polling.core,
            generation: polling.generation,
            generation_shift: polling.generation_shift,
            active: true,
        })
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(in crate::net::flow_state) fn publish_modeled(
        self,
        binding: &[u64; WORDS],
    ) -> Result<ObservedObservationCoreV1<'a, Atomic, WORDS>, ObservationLifecycleError> {
        self.publish_words(binding)
    }

    pub(in crate::net::flow_state) fn clear(
        mut self,
    ) -> Result<ClearedObservationCoreV1, ObservationLifecycleError> {
        let polling = self
            .polling
            .take()
            .ok_or(ObservationLifecycleError::OwnershipLost)?;
        let mut polling = std::mem::ManuallyDrop::into_inner(polling);
        polling
            .core
            .clear(polling.generation, polling.generation_shift)?;
        polling.active = false;
        Ok(ClearedObservationCoreV1)
    }
}

impl<'a, Atomic: AtomicObservationWord>
    ReceivedObservationCoreV1<'a, Atomic, { super::CONTROL_OBSERVATION_WORDS }>
{
    pub(in crate::net::flow_state) fn publish_control_binding(
        self,
        evidence: ControlObservationBindingEvidenceV1,
    ) -> Result<
        ObservedObservationCoreV1<'a, Atomic, { super::CONTROL_OBSERVATION_WORDS }>,
        ObservationLifecycleError,
    > {
        self.publish_words(&evidence.0.words)
    }
}

impl<Atomic: AtomicObservationWord, const WORDS: usize> Drop
    for ReceivedObservationCoreV1<'_, Atomic, WORDS>
{
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observation-core-receivedobservationcore-drop|drop"]
    fn drop(&mut self) {
        if self.armed
            && let Some(_) = &self.polling
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_observation_emergency_failure_code(3));
        }
    }
}

impl<Atomic: AtomicObservationWord, const WORDS: usize> Drop
    for ObservedObservationCoreV1<'_, Atomic, WORDS>
{
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observation-core-observedobservationcore-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_observation_emergency_failure_code(2));
        }
    }
}

impl<Atomic: AtomicObservationWord, const WORDS: usize>
    ObservedObservationCoreV1<'_, Atomic, WORDS>
{
    /// Explicitly consumes exact-observation ownership and reopens its lane.
    pub(in crate::net::flow_state) fn release(
        mut self,
    ) -> Result<ClearedObservationCoreV1, ObservationLifecycleError> {
        self.core.clear(self.generation, self.generation_shift)?;
        self.active = false;
        Ok(ClearedObservationCoreV1)
    }
}

#[cfg(all(test, miri))]
mod miri_tests {
    use crate::flow_state::observation_core::test_support::native_observation_core_v1;

    #[test]
    #[doc = "pkthere-miri|Observation ManuallyDrop custody transfers from polling through received and observed exact normal terminals once|pkthere|--bin|pkthere|net::flow_state::observations::core::miri_tests::observation_normal_terminals_transfer_exact_generation_custody_once"]
    fn observation_normal_terminals_transfer_exact_generation_custody_once() {
        let core = native_observation_core_v1();
        let polling = core.begin().expect("first polling owner");
        let observed = polling
            .receive_succeeded(7)
            .publish_words(&[11])
            .expect("exact observed owner");
        assert_eq!(core.observed(), Some(([11], 7)));
        observed
            .release()
            .expect("release exact observed owner")
            .complete();

        core.begin()
            .expect("successor polling owner")
            .receive_succeeded(9)
            .clear()
            .expect("clear exact received owner")
            .complete();
        assert!(!core.is_active());
    }
}

fn encode_state(
    generation: u64,
    generation_shift: u32,
    phase: u64,
) -> Result<u64, ObservationLifecycleError> {
    generation
        .checked_shl(generation_shift)
        .and_then(|value| value.checked_add(phase))
        .ok_or(ObservationLifecycleError::StateOverflow)
}

#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests {
    use super::{ObservedObservationCoreV1, PollingObservationCoreV1, ReceivedObservationCoreV1};
    use crate::allocation_test_support::count_allocations;
    use crate::flow_state::observation_core::test_support::{
        NativeObservationAtomicV1, native_observation_core_v1,
    };

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observation-core-pollingobservationcore-drop|drop"]
    fn polling_core_armed_drop_allocates_nothing_and_retains_its_lane() {
        let core = native_observation_core_v1();
        let owner: PollingObservationCoreV1<'_, NativeObservationAtomicV1, 1> =
            core.begin().expect("polling core owner");
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert!(core.is_active(), "armed Drop must retain the polling lane");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observation-core-receivedobservationcore-drop|drop"]
    fn received_core_armed_drop_allocates_nothing_and_retains_its_lane() {
        let core = native_observation_core_v1();
        let owner: ReceivedObservationCoreV1<'_, NativeObservationAtomicV1, 1> = core
            .begin()
            .expect("polling core owner")
            .receive_succeeded(7);
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert!(core.is_active(), "armed Drop must retain the received lane");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observation-core-observedobservationcore-drop|drop"]
    fn observed_core_armed_drop_allocates_nothing_and_retains_its_lane() {
        let core = native_observation_core_v1();
        let owner: ObservedObservationCoreV1<'_, NativeObservationAtomicV1, 1> = core
            .begin()
            .expect("polling core owner")
            .receive_succeeded(7)
            .publish_words(&[11])
            .expect("observed core owner");
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert!(core.is_active(), "armed Drop must retain the observed lane");
    }
}
#[cfg(test)]
mod test_support {
    use super::{ControlObservationConstructionV1, ControlObservationV1};
    use crate::authority::AtomicProtocolId::ControlObservation as ControlObservationProtocol;
    use crate::authority::AuthorityAtomic;
    use crate::authority::tags::ControlObservation;

    pub(in crate::net::flow_state) type NativeObservationAtomicV1 =
        AuthorityAtomic<ControlObservation, std::sync::atomic::AtomicU64>;

    pub(in crate::net::flow_state) fn native_observation_core_v1()
    -> ControlObservationV1<NativeObservationAtomicV1, 1> {
        ControlObservationV1::new(ControlObservationConstructionV1 {
            next_generation: NativeObservationAtomicV1::new_u64(0, ControlObservationProtocol),
            state: NativeObservationAtomicV1::new_u64(0, ControlObservationProtocol),
            observed_tick: NativeObservationAtomicV1::new_u64(0, ControlObservationProtocol),
            binding: [NativeObservationAtomicV1::new_u64(
                0,
                ControlObservationProtocol,
            )],
            maximum_generation: u64::MAX >> 2,
            generation_shift: 2,
            phase_mask: 0b11,
            polling_state_tag: 1,
            observed_state_tag: 2,
        })
    }
}
