//! Model-only handles to the same deadline core used by the watchdog.
use super::core::{ProcessDeadlineObservationV1, ProcessShutdownDeadlineCoreV1};
use crate::atomic_core::LoomAtomicU64;
use loom::sync::Arc;

type Core = ProcessShutdownDeadlineCoreV1<LoomAtomicU64, LoomAtomicU64>;

#[must_use = "modeled retirement completion must publish exact completion"]
pub(crate) struct ModeledRetirementCompletionV1(Arc<Core>);
#[must_use = "modeled retirement observer must validate ordering"]
pub(crate) struct ModeledRetirementObserverV1(Arc<Core>);

pub(crate) fn modeled_retirement_deadline_v1()
-> (ModeledRetirementCompletionV1, ModeledRetirementObserverV1) {
    let core = Arc::new(Core::new(LoomAtomicU64::new(0), LoomAtomicU64::new(0), 20));
    assert!(core.arm(10));
    (
        ModeledRetirementCompletionV1(Arc::clone(&core)),
        ModeledRetirementObserverV1(core),
    )
}

impl ModeledRetirementCompletionV1 {
    pub(crate) fn complete(self) {
        self.0.complete_after_retirement(0);
    }
}

impl ModeledRetirementObserverV1 {
    pub(crate) fn completed(&self) -> bool {
        matches!(self.0.observe(20), ProcessDeadlineObservationV1::Exit(0))
    }
}
