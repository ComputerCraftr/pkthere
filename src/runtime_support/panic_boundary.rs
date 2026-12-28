use super::{ShutdownControllerV1, ThreadRole, ThreadTerminalEvidenceV1};
use crate::authority::SealedConsumingTransactionV1;
use crate::shutdown_publication::WorkerStartedGenerationSourceV1;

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
    pub(super) fn complete_for_supervisor(
        mut self,
    ) -> crate::app_runtime::ReturnedWorkerResourcesV1 {
        let mut returned = std::mem::replace(
            &mut self.returned_resources,
            crate::app_runtime::ReturnedWorkerResourcesV1::none(),
        );
        self.complete();
        returned.resolve_failed_startup();
        returned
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
