//! One coherent publication word; no worker acknowledgement or RMW.
use super::AtomicU64Value;
use pkthere_runtime_profile::IcmpTimingTuningProfileV1;

const GENERATION_SHIFT: u32 = 11;
const PREPARATION_MASK: u64 = 63;
const WAKE_MASK: u64 = 31;
const MAX_GENERATION: u64 = u64::MAX >> GENERATION_SHIFT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "timing settings must be published, adopted, or retained"]
pub(crate) struct IcmpTimingSettingsV1 {
    preparation: u8,
    wake: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IcmpTimingSettingsErrorV1 {
    Unrepresentable,
    GenerationExhausted,
    CorruptPublication,
}

impl IcmpTimingSettingsV1 {
    pub(crate) const INITIAL: Self = Self {
        preparation: IcmpTimingTuningProfileV1::PREPARATION_INITIAL,
        wake: IcmpTimingTuningProfileV1::WAKE_INITIAL,
    };

    pub(crate) fn new(preparation: u8, wake: u8) -> Result<Self, IcmpTimingSettingsErrorV1> {
        if !(IcmpTimingTuningProfileV1::PREPARATION_MIN
            ..=IcmpTimingTuningProfileV1::PREPARATION_MAX)
            .contains(&preparation)
            || !(IcmpTimingTuningProfileV1::WAKE_MIN..=IcmpTimingTuningProfileV1::WAKE_MAX)
                .contains(&wake)
        {
            return Err(IcmpTimingSettingsErrorV1::Unrepresentable);
        }
        Ok(Self { preparation, wake })
    }

    pub(crate) const fn preparation_ns(self) -> u64 {
        self.preparation as u64 * IcmpTimingTuningProfileV1::QUANTUM_NS
    }

    pub(crate) const fn wake_ns(self) -> u64 {
        self.wake as u64 * IcmpTimingTuningProfileV1::QUANTUM_NS
    }
}

/// Mutable access comes only from the exact flow's serialized control owner.
pub(crate) struct IcmpTimingWriterCoreV1 {
    generation: u64,
}

#[derive(Clone, Copy)]
#[must_use = "published timing settings must be adopted or explicitly rejected"]
pub(crate) struct PublishedIcmpTimingV1 {
    generation: u64,
    settings: IcmpTimingSettingsV1,
}

/// Worker-local feedback cannot modify the absolute slot schedule.
pub(crate) struct IcmpTimingFeedbackV1 {
    settings: IcmpTimingSettingsV1,
    preparation_history: u16,
    wake_history: u16,
    clean_slots: u16,
}

impl IcmpTimingFeedbackV1 {
    pub(crate) const fn new(settings: IcmpTimingSettingsV1) -> Self {
        Self {
            settings,
            preparation_history: 0,
            wake_history: 0,
            clean_slots: 0,
        }
    }

    pub(crate) fn reset(&mut self, settings: IcmpTimingSettingsV1) {
        *self = Self::new(settings);
    }

    fn advance(&mut self) {
        self.preparation_history <<= 1;
        self.wake_history <<= 1;
    }

    pub(crate) fn preparation_unavailable(&mut self) -> Option<IcmpTimingSettingsV1> {
        self.advance();
        self.clean_slots = 0;
        self.preparation_history |= 1;
        if self.preparation_history.count_ones() < 2 {
            return None;
        }
        self.preparation_history = 0;
        let next = self
            .settings
            .preparation
            .saturating_add(IcmpTimingTuningProfileV1::PREPARATION_INCREASE)
            .min(IcmpTimingTuningProfileV1::PREPARATION_MAX);
        if next == self.settings.preparation {
            return None;
        }
        self.settings.preparation = next;
        Some(self.settings)
    }

    pub(crate) fn wake_late(&mut self) -> Option<IcmpTimingSettingsV1> {
        self.advance();
        self.clean_slots = 0;
        self.wake_history |= 1;
        if self.wake_history.count_ones() < 2 {
            return None;
        }
        self.wake_history = 0;
        let next = self
            .settings
            .wake
            .saturating_add(IcmpTimingTuningProfileV1::WAKE_INCREASE)
            .min(IcmpTimingTuningProfileV1::WAKE_MAX);
        if next == self.settings.wake {
            return None;
        }
        self.settings.wake = next;
        Some(self.settings)
    }

    pub(crate) fn untunable_failure(&mut self) {
        self.advance();
        self.clean_slots = 0;
    }

    pub(crate) fn skipped_slots(&mut self, count: u64) {
        let shift = count.min(u64::from(u16::BITS)) as u32;
        self.preparation_history = self.preparation_history.checked_shl(shift).unwrap_or(0);
        self.wake_history = self.wake_history.checked_shl(shift).unwrap_or(0);
        self.clean_slots = 0;
    }

    pub(crate) fn submitted_on_time(
        &mut self,
        preparation_slack: Option<u64>,
        wake_slack: Option<u64>,
    ) -> Option<IcmpTimingSettingsV1> {
        self.advance();
        let preparation_excess = preparation_slack.is_some_and(|slack| {
            slack > self.settings.preparation_ns() + IcmpTimingTuningProfileV1::QUANTUM_NS
        });
        let wake_excess = wake_slack.is_some_and(|slack| {
            slack > self.settings.wake_ns() + IcmpTimingTuningProfileV1::QUANTUM_NS
        });
        if !preparation_excess && !wake_excess {
            self.clean_slots = 0;
            return None;
        }
        self.clean_slots += 1;
        if self.clean_slots < IcmpTimingTuningProfileV1::CLEAN_DECREASE_INTERVAL {
            return None;
        }
        self.clean_slots = 0;
        if preparation_excess
            && self.settings.preparation > IcmpTimingTuningProfileV1::PREPARATION_MIN
        {
            self.settings.preparation -= 1;
        } else if wake_excess && self.settings.wake > IcmpTimingTuningProfileV1::WAKE_MIN {
            self.settings.wake -= 1;
        } else {
            return None;
        }
        Some(self.settings)
    }
}

impl IcmpTimingWriterCoreV1 {
    pub(crate) const INITIAL_WORD: u64 = (1 << GENERATION_SHIFT)
        | IcmpTimingTuningProfileV1::PREPARATION_INITIAL as u64
        | ((IcmpTimingTuningProfileV1::WAKE_INITIAL as u64) << 6);

    pub(crate) const fn new() -> Self {
        Self { generation: 1 }
    }

    pub(crate) fn publish<A: AtomicU64Value>(
        &mut self,
        word: &A,
        settings: IcmpTimingSettingsV1,
    ) -> Result<(), IcmpTimingSettingsErrorV1> {
        let generation = self
            .generation
            .checked_add(1)
            .filter(|generation| *generation <= MAX_GENERATION)
            .ok_or(IcmpTimingSettingsErrorV1::GenerationExhausted)?;
        let next = (generation << GENERATION_SHIFT)
            | u64::from(settings.preparation)
            | (u64::from(settings.wake) << 6);
        // This one release-store is the publication linearization point.
        // The control owner's cursor advances only with this exact word.
        word.store_release(next);
        self.generation = generation;
        Ok(())
    }
}

impl PublishedIcmpTimingV1 {
    pub(crate) fn acquire<A: AtomicU64Value>(word: &A) -> Result<Self, IcmpTimingSettingsErrorV1> {
        let packed = word.load_acquire();
        let generation = packed >> GENERATION_SHIFT;
        let settings = IcmpTimingSettingsV1::new(
            (packed & PREPARATION_MASK) as u8,
            ((packed >> 6) & WAKE_MASK) as u8,
        )
        .map_err(|_| IcmpTimingSettingsErrorV1::CorruptPublication)?;
        if generation == 0 {
            return Err(IcmpTimingSettingsErrorV1::CorruptPublication);
        }
        Ok(Self {
            generation,
            settings,
        })
    }

    pub(crate) fn adopt(self, generation: &mut u64, settings: &mut IcmpTimingSettingsV1) -> bool {
        if self.generation <= *generation {
            return false;
        }
        *generation = self.generation;
        *settings = self.settings;
        true
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{
        IcmpTimingFeedbackV1, IcmpTimingSettingsErrorV1, IcmpTimingSettingsV1,
        IcmpTimingWriterCoreV1, MAX_GENERATION, PublishedIcmpTimingV1,
    };
    use std::sync::atomic::AtomicU64;

    #[test]
    fn tuning_word_rejects_bounds_and_wrap_without_changing_publication() {
        for (preparation, wake) in [(7, 4), (33, 4), (16, 0), (16, 17)] {
            assert_eq!(
                IcmpTimingSettingsV1::new(preparation, wake),
                Err(IcmpTimingSettingsErrorV1::Unrepresentable)
            );
        }
        let word = AtomicU64::new(IcmpTimingWriterCoreV1::INITIAL_WORD);
        let mut writer = IcmpTimingWriterCoreV1 {
            generation: MAX_GENERATION,
        };
        assert_eq!(
            writer.publish(&word, IcmpTimingSettingsV1::INITIAL),
            Err(IcmpTimingSettingsErrorV1::GenerationExhausted)
        );
        let mut generation = 0;
        let mut settings = IcmpTimingSettingsV1::INITIAL;
        assert!(
            PublishedIcmpTimingV1::acquire(&word)
                .expect("valid initial word")
                .adopt(&mut generation, &mut settings)
        );
        assert_eq!(generation, 1);
        assert_eq!(settings.preparation_ns(), 250_000);
        assert_eq!(settings.wake_ns(), 62_500);
    }

    #[test]
    fn feedback_matches_causes_has_hysteresis_and_resets_for_central_adoption() {
        let initial = IcmpTimingSettingsV1::INITIAL;
        let mut feedback = IcmpTimingFeedbackV1::new(initial);
        assert!(feedback.preparation_unavailable().is_none());
        for _ in 0..14 {
            feedback.untunable_failure();
        }
        let increased = feedback.preparation_unavailable().expect("two in sixteen");
        assert_eq!(increased.preparation, 20);
        assert_eq!(increased.wake, initial.wake);
        feedback.reset(initial);
        assert!(feedback.preparation_unavailable().is_none());
        for _ in 0..15 {
            feedback.untunable_failure();
        }
        assert!(
            feedback.preparation_unavailable().is_none(),
            "first failure fell outside window"
        );
        feedback.reset(initial);
        assert!(feedback.wake_late().is_none());
        let woke_earlier = feedback.wake_late().expect("two wake misses");
        assert_eq!(woke_earlier.preparation, initial.preparation);
        assert_eq!(woke_earlier.wake, 6);
        for _ in 0..4095 {
            assert!(feedback.submitted_on_time(Some(u64::MAX), None).is_none());
        }
        let lowered = feedback
            .submitted_on_time(Some(u64::MAX), None)
            .expect("slow decrease");
        assert_eq!(lowered.preparation, 15);
        assert_eq!(
            lowered.wake, 6,
            "missing wake measurement cannot lower wake lead"
        );
        feedback.reset(initial);
        for _ in 0..64 {
            let _adjustment = feedback.preparation_unavailable();
            let _adjustment = feedback.wake_late();
        }
        assert_eq!(
            feedback.settings,
            IcmpTimingSettingsV1::new(32, 16).expect("bounds")
        );
        feedback.skipped_slots(16);
        assert_eq!(feedback.preparation_history, 0);
        assert_eq!(feedback.wake_history, 0);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests {
    use super::{
        AtomicU64Value, GENERATION_SHIFT, IcmpTimingSettingsV1, IcmpTimingWriterCoreV1,
        PublishedIcmpTimingV1,
    };
    use crate::atomic_core::LoomAtomicU64;
    use loom::sync::Arc;
    use loom::thread;

    struct SplitWord {
        generation: LoomAtomicU64,
        settings: LoomAtomicU64,
    }

    impl AtomicU64Value for SplitWord {
        fn load_acquire(&self) -> u64 {
            (self.generation.load_acquire() << GENERATION_SHIFT) | self.settings.load_acquire()
        }
        fn store_release(&self, value: u64) {
            // Exact weakened storage: generation and settings publish separately.
            self.generation.store_release(value >> GENERATION_SHIFT);
            self.settings
                .store_release(value & ((1 << GENERATION_SHIFT) - 1));
        }
    }

    fn exercise<A: AtomicU64Value + Send + Sync + 'static>(word: Arc<A>) {
        let writer_word = Arc::clone(&word);
        let writer = thread::spawn(move || {
            IcmpTimingWriterCoreV1::new()
                .publish(
                    &*writer_word,
                    IcmpTimingSettingsV1::new(24, 8).expect("settings"),
                )
                .expect("publication");
        });
        let observed = PublishedIcmpTimingV1::acquire(&*word).expect("valid settings");
        let coherent = (observed.generation == 1
            && observed.settings == IcmpTimingSettingsV1::INITIAL)
            || (observed.generation == 2
                && observed.settings == IcmpTimingSettingsV1::new(24, 8).expect("new settings"));
        writer.join().expect("writer terminal");
        drop(word);
        assert!(
            coherent,
            "timing generation and settings tore across publication"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-tuning-coherent-publication|ICMP-TIMING-CERTIFICATION-001|production-core|loom|atomic_core::icmp_timing::loom_tests::packed_timing_publication_is_coherent"]
    fn packed_timing_publication_is_coherent() {
        loom::model(|| {
            exercise(Arc::new(LoomAtomicU64::new(
                IcmpTimingWriterCoreV1::INITIAL_WORD,
            )))
        });
    }

    #[test]
    #[should_panic(expected = "timing generation and settings tore across publication")]
    #[doc = "pkthere-evidence|icmp-tuning-split-publication-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom|atomic_core::icmp_timing::loom_tests::split_timing_publication_tears_exactly"]
    fn split_timing_publication_tears_exactly() {
        loom::model(|| {
            exercise(Arc::new(SplitWord {
                generation: LoomAtomicU64::new(1),
                settings: LoomAtomicU64::new(
                    IcmpTimingWriterCoreV1::INITIAL_WORD & ((1 << GENERATION_SHIFT) - 1),
                ),
            }))
        });
    }
}
