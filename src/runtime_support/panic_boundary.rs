use super::{PendingThreadReturnV1, ShutdownControllerV1, ThreadRole, ThreadTerminalEvidenceV1};
use crate::app_runtime::ReturnedWorkerResourcesV1;
use crate::authority::SealedConsumingTransactionV1;
use crate::shutdown_publication::WorkerStartedGenerationSourceV1;

// The ordering transaction is private: implementations are the concrete
// supervised terminal and returned resources, plus the Loom model below.
trait DeferredReadinessResolutionV1: Sized {
    type Resolved;
    fn resolve_readiness(self) -> Self::Resolved;
}

trait SupervisedTerminalPublicationV1 {
    type Returned: DeferredReadinessResolutionV1;

    fn publish(self) -> Self::Returned;
}

fn publish_terminal_then_resolve_readiness_v1<Publication>(
    publication: Publication,
) -> <Publication::Returned as DeferredReadinessResolutionV1>::Resolved
where
    Publication: SupervisedTerminalPublicationV1,
{
    publication.publish().resolve_readiness()
}

impl DeferredReadinessResolutionV1 for PendingThreadReturnV1 {
    type Resolved = ReturnedWorkerResourcesV1;
    fn resolve_readiness(self) -> Self::Resolved {
        match self {
            Self::Empty => ReturnedWorkerResourcesV1::none(),
            Self::Cancelled(resources) => resources,
            Self::Worker(worker) => {
                worker.stats.complete_after_publication();
                worker.resources
            }
        }
    }
}

impl SupervisedTerminalPublicationV1 for ThreadTerminalEvidenceV1<'_> {
    type Returned = PendingThreadReturnV1;

    fn publish(mut self) -> Self::Returned {
        let returned =
            std::mem::replace(&mut self.returned_resources, PendingThreadReturnV1::Empty);
        self.complete();
        returned
    }
}

/// Outermost lexical terminal owner for every successfully started supervised
/// thread. Unwind publishes the exact slot's fixed panic-abandonment outcome;
/// it never runs the role's normal resource cleanup.
#[must_use = "every started supervised thread must publish one terminal outcome"]
pub(crate) struct PanicTerminalGuardV1<'shutdown> {
    source: Option<super::StartedWorkerTerminationSourceV1<'shutdown>>,
    armed: bool,
}

impl<'shutdown> PanicTerminalGuardV1<'shutdown> {
    pub(super) const fn new(
        shutdown: &'shutdown ShutdownControllerV1,
        slot: usize,
        role: ThreadRole,
    ) -> Self {
        Self {
            source: Some(super::StartedWorkerTerminationSourceV1 {
                shutdown,
                slot,
                role,
            }),
            armed: true,
        }
    }

    #[cfg(test)]
    pub(crate) const fn begin_for_test(
        shutdown: &'shutdown ShutdownControllerV1,
        slot: usize,
        role: ThreadRole,
    ) -> TestPanicTerminalGuardV1<'shutdown> {
        TestPanicTerminalGuardV1 {
            _execution: Self::new(shutdown, slot, role).begin(),
        }
    }

    pub(super) const fn begin(self) -> super::ThreadExecutionPermitV1<'shutdown> {
        super::ThreadExecutionPermitV1 { guard: self }
    }
}

#[cfg(test)]
#[must_use]
pub(crate) struct TestPanicTerminalGuardV1<'shutdown> {
    _execution: super::ThreadExecutionPermitV1<'shutdown>,
}

impl ThreadTerminalEvidenceV1<'_> {
    pub(crate) fn complete(self) {
        if self.publish_terminal().is_err() {
            super::fatal_invariant_or_shutdown_static(
                "thread terminal publication lost its exact owner",
            );
        }
    }

    /// A process-finality watchdog must never park on a failure in its own
    /// terminal publication; there is no later supervisor which can save it.
    pub(super) fn publish_for_process_exit(self) {
        if self.publish_terminal().is_err() {
            super::immediate_exit(super::INVARIANT_EXIT_STATUS);
        }
    }

    fn publish_terminal(self) -> Result<(), TerminalPublicationFailureV1> {
        let Self {
            outcome,
            cleanup,
            execution,
            returned_resources: _,
        } = self;
        let mut guard = execution.guard;
        guard.armed = false;
        let source = guard.source.take().ok_or(TerminalPublicationFailureV1)?;
        let shutdown = source.shutdown;
        if !matches!(outcome, super::ThreadOutcome::Completed) || !shutdown.is_requested() {
            shutdown.process_deadline.arm_before_publication();
        }
        let transaction = WorkerStartedGenerationSourceV1::bind_worker_termination(
            source,
            super::BoundThreadTerminalCauseV1 { outcome, cleanup },
        )
        .publish()
        .map_err(|_| TerminalPublicationFailureV1)?;
        if transaction.fatal().is_some() {
            shutdown.notify_shutdown_changed();
        }
        if transaction.complete() {
            shutdown.notify_thread_terminal();
            Ok(())
        } else {
            Err(TerminalPublicationFailureV1)
        }
    }

    /// Preserve physical owners across terminal publication and the thread
    /// join. No forwarding-thread refcount decrement occurs on this path.
    pub(super) fn complete_for_supervisor(self) -> crate::app_runtime::ReturnedWorkerResourcesV1 {
        publish_terminal_then_resolve_readiness_v1(self)
    }
}

struct TerminalPublicationFailureV1;

impl SealedConsumingTransactionV1 for super::ThreadExecutionPermitV1<'_> {}

impl SealedConsumingTransactionV1 for ThreadTerminalEvidenceV1<'_> {}

impl PanicTerminalGuardV1<'_> {
    fn publish_thread_panic_abandonment(&self) {
        if let Some(source) = self.source.as_ref() {
            ShutdownControllerV1::publish_thread_panic_abandonment(
                super::PanicAbandonmentTerminationSourceV1 { source },
            );
        }
    }

    #[cfg(test)]
    pub(super) const fn identity(&self) -> (usize, ThreadRole) {
        match &self.source {
            Some(source) => (source.slot, source.role),
            None => (usize::MAX, ThreadRole::Watchdog),
        }
    }
}

impl super::ThreadExecutionPermitV1<'_> {
    pub(super) const fn role(&self) -> ThreadRole {
        match &self.guard.source {
            Some(source) => source.role,
            None => ThreadRole::Watchdog,
        }
    }

    #[cfg(test)]
    pub(super) const fn identity(&self) -> (usize, ThreadRole) {
        self.guard.identity()
    }
}

impl ThreadTerminalEvidenceV1<'_> {
    #[cfg(test)]
    pub(super) const fn identity(&self) -> (usize, ThreadRole) {
        self.execution.identity()
    }
}

impl SealedConsumingTransactionV1 for PanicTerminalGuardV1<'_> {}

impl Drop for PanicTerminalGuardV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-panic-boundary-panicterminalguard-drop|drop"]
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.publish_thread_panic_abandonment();
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod ordering_loom {
    use super::{
        DeferredReadinessResolutionV1, SupervisedTerminalPublicationV1,
        publish_terminal_then_resolve_readiness_v1,
    };
    use crate::runtime_domains::shutdown_publication::loom_tests::LoomStartupShutdownV1;
    use crate::runtime_support::readiness::loom_tests::LoomReadinessOwnerV1;
    use loom::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAX_PERMUTATIONS: usize = 10_000;
    const MAX_BRANCHES: usize = 1_000;
    const MAX_PREEMPTIONS: usize = 2;
    const ACTOR_STACK_BYTES: usize = 64 * 1024;

    struct PublicationStateV1 {
        shutdown: LoomStartupShutdownV1,
        readiness: LoomReadinessOwnerV1,
    }

    struct ModeledTerminalV1(Arc<PublicationStateV1>);
    struct ModeledReturnedV1(Arc<PublicationStateV1>);

    impl SupervisedTerminalPublicationV1 for ModeledTerminalV1 {
        type Returned = ModeledReturnedV1;

        fn publish(self) -> Self::Returned {
            self.0.shutdown.publish_worker_failure();
            ModeledReturnedV1(self.0)
        }
    }

    impl DeferredReadinessResolutionV1 for ModeledReturnedV1 {
        type Resolved = ();
        fn resolve_readiness(self) {
            self.0.readiness.fail_worker();
        }
    }

    fn state() -> Arc<PublicationStateV1> {
        Arc::new(PublicationStateV1 {
            shutdown: LoomStartupShutdownV1::new(),
            readiness: LoomReadinessOwnerV1::spawned(),
        })
    }

    fn run_ordering_model(weakened: bool) {
        let explored = std::sync::Arc::new(AtomicUsize::new(0));
        let model_count = std::sync::Arc::clone(&explored);
        let mut builder = loom::model::Builder::new();
        builder.max_branches = MAX_BRANCHES;
        builder.max_permutations = Some(MAX_PERMUTATIONS);
        builder.preemption_bound = Some(MAX_PREEMPTIONS);
        builder.check(move || {
            model_count.fetch_add(1, Ordering::Relaxed);
            let state = state();
            if weakened {
                // Deterministically force the actual readiness failure before
                // the competing startup cause and the worker terminal.
                ModeledReturnedV1(Arc::clone(&state)).resolve_readiness();
                assert!(state.readiness.worker_failed());
                state.shutdown.publish_startup_failure();
                ModeledTerminalV1(Arc::clone(&state)).publish();
            } else {
                let producer_state = Arc::clone(&state);
                let producer = loom::thread::Builder::new()
                    .stack_size(ACTOR_STACK_BYTES)
                    .spawn(move || {
                        publish_terminal_then_resolve_readiness_v1(ModeledTerminalV1(
                            producer_state,
                        ));
                    })
                    .expect("spawn terminal publisher");
                let observer_state = Arc::clone(&state);
                let observer = loom::thread::Builder::new()
                    .stack_size(ACTOR_STACK_BYTES)
                    .spawn(move || {
                        if observer_state.readiness.worker_failed() {
                            observer_state.shutdown.publish_startup_failure();
                        }
                    })
                    .expect("spawn readiness observer");
                producer.join().expect("join terminal publisher");
                observer.join().expect("join readiness observer");
            }
            assert_eq!(state.shutdown.worker_outcome(), Some(1));
            assert_eq!(
                state.shutdown.first_cause(),
                Some(1),
                "worker cause must publish before failed readiness"
            );
        });
        let count = explored.load(Ordering::Relaxed);
        assert!(
            count > 0 && count < MAX_PERMUTATIONS,
            "Loom exploration was empty or truncated: {count}"
        );
        eprintln!(
            "startup ordering Loom: {count} executions; preemptions <= {MAX_PREEMPTIONS}, branches <= {MAX_BRANCHES}"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|startup-terminal-before-readiness-release|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom"]
    fn startup_terminal_publication_precedes_failed_readiness() {
        run_ordering_model(false);
    }

    #[test]
    #[should_panic(expected = "worker cause must publish before failed readiness")]
    #[doc = "pkthere-evidence|startup-readiness-before-terminal-control|SUPERVISED-THREAD-UNWIND-FINALITY-001|negative-control|loom"]
    fn weakened_startup_readiness_before_terminal_loses_exact_cause() {
        run_ordering_model(true);
    }
}
