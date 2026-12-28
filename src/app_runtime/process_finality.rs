//! One consuming owner covers joins, physical retirement and process exit.
use super::{AppRuntime, RuntimeThreads};
use crate::authority::clone_shared_owner;
use crate::runtime_support::{JoinedRuntimeEvidenceV1, immediate_exit};
use std::mem::ManuallyDrop;

mod retirement;
use retirement::{ClosedRuntimeRetirementV1, RuntimeRetirementTransactionV1};

#[must_use = "the exact runtime must retire before process finality can complete"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct RuntimeShutdownTransactionV1 {
    runtime: ManuallyDrop<AppRuntime>,
    threads: ManuallyDrop<RuntimeThreads>,
}

impl RuntimeShutdownTransactionV1 {
    pub(super) fn new(runtime: AppRuntime, threads: RuntimeThreads) -> Self {
        Self {
            runtime: ManuallyDrop::new(runtime),
            threads: ManuallyDrop::new(threads),
        }
    }

    pub(super) fn complete(self) -> ! {
        let Self { runtime, threads } = self;
        let shutdown = clone_shared_owner(&runtime.shutdown);
        let Some(supervision) = shutdown.begin_supervision() else {
            immediate_exit(1);
        };
        // Destructuring the unique transaction preserves retention until each
        // exact owner moves into its explicit terminal; no raw extraction is
        // needed, and an earlier unwind cannot drop the retained runtime.
        let threads = ManuallyDrop::into_inner(threads);
        let RuntimeThreads {
            supervisor,
            _serving: serving,
        } = threads;
        let serving = ManuallyDrop::new(serving);
        let joined = supervision.finish_or_force_exit(supervisor);
        let retirement = RuntimeRetirementResourcesV1 { runtime, serving };
        match RuntimeRetirementTransactionV1::new(retirement, joined).complete() {}
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "runtime retirement resources must enter the retirement transaction"]
struct RuntimeRetirementResourcesV1 {
    runtime: ManuallyDrop<AppRuntime>,
    serving: ManuallyDrop<crate::runtime_support::RuntimeServingV1>,
}

impl ClosedRuntimeRetirementV1 for RuntimeRetirementResourcesV1 {
    type Completion = JoinedRuntimeEvidenceV1;
    type Output = std::convert::Infallible;

    fn retire(self) {
        let Self { runtime, serving } = self;
        ManuallyDrop::into_inner(runtime).terminal_release_after_supervision();
        drop(ManuallyDrop::into_inner(serving));
    }

    fn complete(joined: JoinedRuntimeEvidenceV1) -> Self::Output {
        // Sole production mint, reached by the shared consuming algorithm
        // only after every exact runtime resource has completed retirement.
        RetiredRuntimeEvidenceV1 { joined }.exit_process()
    }
}

#[must_use = "retired runtime evidence must reach its exact process-exit sink"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RetiredRuntimeEvidenceV1 {
    joined: JoinedRuntimeEvidenceV1,
}

impl RetiredRuntimeEvidenceV1 {
    pub(crate) fn exit_process(self) -> ! {
        self.joined.exit_after_runtime_retirement()
    }

    #[cfg(test)]
    pub(crate) fn no_runtime_fixture(joined: JoinedRuntimeEvidenceV1) -> Self {
        Self { joined }
    }
}
