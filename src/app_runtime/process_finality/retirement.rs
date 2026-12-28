//! Closed retirement ordering shared by the runtime and its resource model.
use std::mem::ManuallyDrop;

// Private to process_finality: callers cannot implement a new retirement
// adapter or pair an unrelated completion with a production resource bundle.
pub(super) trait ClosedRuntimeRetirementV1 {
    type Completion;
    type Output;
    fn retire(self);
    fn complete(completion: Self::Completion) -> Self::Output;
}

#[must_use = "runtime retirement must precede the exact process completion"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct RuntimeRetirementTransactionV1<Resources: ClosedRuntimeRetirementV1> {
    resources: ManuallyDrop<Resources>,
    completion: ManuallyDrop<Resources::Completion>,
}

impl<Resources: ClosedRuntimeRetirementV1> RuntimeRetirementTransactionV1<Resources> {
    pub(super) fn new(resources: Resources, completion: Resources::Completion) -> Self {
        Self {
            resources: ManuallyDrop::new(resources),
            completion: ManuallyDrop::new(completion),
        }
    }

    pub(super) fn complete(self) -> Resources::Output {
        self.complete_ordered::<false>()
    }

    fn complete_ordered<const WEAK: bool>(self) -> Resources::Output {
        let Self {
            resources,
            completion,
        } = self;
        if WEAK {
            let output = Resources::complete(ManuallyDrop::into_inner(completion));
            ManuallyDrop::into_inner(resources).retire();
            return output;
        }
        ManuallyDrop::into_inner(resources).retire();
        Resources::complete(ManuallyDrop::into_inner(completion))
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod tests {
    use super::{ClosedRuntimeRetirementV1, RuntimeRetirementTransactionV1};
    use crate::runtime_support::{ModeledRetirementCompletionV1, modeled_retirement_deadline_v1};
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};

    #[must_use = "modeled retirement resource must be consumed by the transaction"]
    struct Resource(Arc<AtomicUsize>);

    impl Drop for Resource {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct ModeledRuntimeResources([Resource; 3]);

    impl ClosedRuntimeRetirementV1 for ModeledRuntimeResources {
        type Completion = ModeledRetirementCompletionV1;
        type Output = ();

        fn retire(self) {
            let Self(resources) = self;
            drop(resources);
        }

        fn complete(completion: Self::Completion) {
            completion.complete();
        }
    }

    fn runtime_retirement<const WEAK: bool>() {
        loom::model(|| {
            let (completion, observer) = modeled_retirement_deadline_v1();
            let retired = Arc::new(AtomicUsize::new(0));
            let resources =
                ModeledRuntimeResources(std::array::from_fn(|_| Resource(Arc::clone(&retired))));
            let transaction = RuntimeRetirementTransactionV1::new(resources, completion);
            let worker = loom::thread::spawn(move || {
                if WEAK {
                    transaction.complete_ordered::<true>();
                } else {
                    transaction.complete();
                }
            });
            let observed_early = observer.completed() && retired.load(Ordering::Relaxed) != 3;
            worker.join().expect("join actual retirement transaction");
            assert!(observer.completed());
            assert_eq!(retired.load(Ordering::Relaxed), 3);
            // All actual model owners retire before a weakened assertion can
            // fail, so leak/unwind failures cannot masquerade as this proof.
            assert!(
                !observed_early,
                "process completion preceded exact resource retirement"
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|process-consumed-runtime-retirement|PROCESS-SHUTDOWN-FINALITY-001|production-core|loom|app_runtime::process_finality::retirement::tests::actual_consuming_retirement_precedes_process_completion"]
    fn actual_consuming_retirement_precedes_process_completion() {
        runtime_retirement::<false>();
    }

    #[test]
    #[should_panic(expected = "process completion preceded exact resource retirement")]
    #[doc = "pkthere-evidence|process-consumed-runtime-retirement-weakened|PROCESS-SHUTDOWN-FINALITY-001|negative-control|loom|app_runtime::process_finality::retirement::tests::weakened_process_completion_precedes_consuming_retirement"]
    fn weakened_process_completion_precedes_consuming_retirement() {
        runtime_retirement::<true>();
    }
}
