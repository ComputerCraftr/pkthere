//! A first-publication deadline which supervisor joins cannot postpone.
use crate::atomic_core::{AtomicU64Authority, AtomicU64Value};

#[must_use = "process deadline core must remain owned through shutdown completion"]
pub(super) struct ProcessShutdownDeadlineCoreV1<Arm, Completion> {
    arm: Arm,
    completion: Completion,
    budget: u64,
}

#[must_use = "deadline observations must drive the exact wait or exit action"]
pub(super) enum ProcessDeadlineObservationV1 {
    Dormant,
    Waiting(u64),
    Exit(i32),
    Expired,
}

impl<Arm: AtomicU64Authority, Completion: AtomicU64Value>
    ProcessShutdownDeadlineCoreV1<Arm, Completion>
{
    pub(super) const fn new(arm: Arm, completion: Completion, budget: u64) -> Self {
        Self {
            arm,
            completion,
            budget,
        }
    }

    /// Called before attempting shutdown publication, never at observation.
    /// A competing publisher can only retain the first conservative origin.
    #[doc = "pkthere-core-transition|PROCESS-SHUTDOWN-FINALITY-001|first-deadline-origin|arm|compare_acqrel"]
    pub(super) fn arm(&self, now: u64) -> bool {
        let encoded = now.saturating_add(1);
        self.arm.compare_acqrel(0, encoded).is_ok()
    }

    #[cfg(all(test, loom))]
    #[doc = "pkthere-core-weakening|PROCESS-SHUTDOWN-FINALITY-001|first-deadline-origin|arm|compare_acqrel|later publication reset the absolute process deadline"]
    fn rearm_after_first_publication_for_model(&self) -> bool {
        self.arm.compare_acqrel(11, 101).is_ok()
    }

    pub(super) fn observe(&self, now: u64) -> ProcessDeadlineObservationV1 {
        let arm = self.arm.load_acquire();
        if arm == 0 {
            return ProcessDeadlineObservationV1::Dormant;
        }
        let Some(deadline) = (arm - 1).checked_add(self.budget) else {
            return ProcessDeadlineObservationV1::Expired;
        };
        if now >= deadline {
            return ProcessDeadlineObservationV1::Expired;
        }
        let completion = self.completion.load_acquire();
        if completion == 0 {
            ProcessDeadlineObservationV1::Waiting(deadline - now)
        } else {
            i32::try_from(completion - 1).map_or(
                ProcessDeadlineObservationV1::Expired,
                ProcessDeadlineObservationV1::Exit,
            )
        }
    }

    pub(super) fn absolute_deadline(&self) -> Option<u64> {
        let arm = self.arm.load_acquire();
        (arm != 0).then(|| (arm - 1).checked_add(self.budget).unwrap_or(0))
    }

    /// The runtime adapter exposes this only behind its exact consuming
    /// supervision-and-retirement transaction, never as a caller phase flag.
    pub(super) fn complete_after_retirement(&self, status: i32) {
        let encoded = u64::try_from(status)
            .ok()
            .and_then(|value| value.checked_add(1))
            .unwrap_or(2);
        self.completion.store_release(encoded);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests {
    use super::{ProcessDeadlineObservationV1, ProcessShutdownDeadlineCoreV1};
    use crate::atomic_core::LoomAtomicU64;
    use loom::sync::Arc;
    use loom::thread;

    fn core() -> ProcessShutdownDeadlineCoreV1<LoomAtomicU64, LoomAtomicU64> {
        ProcessShutdownDeadlineCoreV1::new(LoomAtomicU64::new(0), LoomAtomicU64::new(0), 20)
    }

    #[test]
    #[doc = "pkthere-evidence|process-deadline-first-arm-core|PROCESS-SHUTDOWN-FINALITY-001|production-core|loom|runtime_support::process_deadline::core::loom_tests::late_publisher_and_observer_cannot_rearm_the_first_deadline"]
    #[doc = "pkthere-exercises-transition|PROCESS-SHUTDOWN-FINALITY-001|first-deadline-origin"]
    fn late_publisher_and_observer_cannot_rearm_the_first_deadline() {
        loom::model(|| {
            let core = Arc::new(core());
            let first = ProcessShutdownDeadlineCoreV1::arm(&core, 10);
            assert!(first);
            assert_eq!(core.absolute_deadline(), Some(30));
            let late = Arc::clone(&core);
            let publisher = thread::spawn(move || {
                let later = ProcessShutdownDeadlineCoreV1::arm(&late, 100);
                assert!(!later);
            });
            assert!(matches!(
                core.observe(30),
                ProcessDeadlineObservationV1::Expired
            ));
            publisher.join().expect("join later publisher");
            assert_eq!(core.absolute_deadline(), Some(30));
            core.complete_after_retirement(0);
            assert!(
                matches!(core.observe(1000), ProcessDeadlineObservationV1::Expired),
                "late observation cannot inherit an old positive completion"
            );
        });
    }

    #[test]
    #[should_panic(expected = "later publication reset the absolute process deadline")]
    #[doc = "pkthere-evidence|process-deadline-rearm-weakened|PROCESS-SHUTDOWN-FINALITY-001|negative-control|loom|runtime_support::process_deadline::core::loom_tests::weakened_later_publication_rearms_the_deadline"]
    fn weakened_later_publication_rearms_the_deadline() {
        loom::model(|| {
            let core = core();
            assert!(core.arm(10));
            // Exact weakened transition on the real core's authority word:
            // accepting a successor origin instead of preserving first arm.
            let rearmed =
                ProcessShutdownDeadlineCoreV1::rearm_after_first_publication_for_model(&core);
            assert!(rearmed);
            assert!(
                matches!(core.observe(30), ProcessDeadlineObservationV1::Expired),
                "later publication reset the absolute process deadline"
            );
        });
    }
}
