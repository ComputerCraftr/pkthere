//! Process finality remains armed while the supervisor joins or retires owners.
use super::{
    INVARIANT_EXIT_STATUS, PanicTerminalGuardV1, RUNTIME_SHUTDOWN_DEADLINE, RuntimeFailure,
    ShutdownControllerV1, ThreadOutcome, ThreadRole, ThreadSupervisorV1, ThreadTerminalEvidenceV1,
    WorkerCleanup, immediate_exit,
};
#[cfg(test)]
use crate::app_runtime::RetiredRuntimeEvidenceV1;
use crate::app_runtime::ReturnedWorkerResourcesV1;
use crate::authority::AtomicProtocolId::ProcessShutdownDeadlineV1;
use crate::authority::OperationId::AllowedShutdownWait;
use crate::authority::tags::RuntimeSupervisorV1;
use crate::authority::{
    AuthorityAtomic, AuthorityOnceLock, audited_operation, clone_shared_owner,
    emergency_failure_code,
};
use std::io;
#[cfg(all(test, not(loom)))]
use std::io::Write;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

mod core;
use core::{ProcessDeadlineObservationV1, ProcessShutdownDeadlineCoreV1};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod retirement_model;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use retirement_model::{ModeledRetirementCompletionV1, modeled_retirement_deadline_v1};

#[cfg(all(test, not(loom)))]
pub(super) const PROCESS_DEADLINE_FAULT_REACHED: &[u8] =
    b"pkthere-process-deadline-fault-reached\n";

type DeadlineWordV1 = AuthorityAtomic<RuntimeSupervisorV1, AtomicU64>;

pub(super) struct ProcessDeadlineRuntimeV1 {
    origin: Instant,
    core: ProcessShutdownDeadlineCoreV1<DeadlineWordV1, DeadlineWordV1>,
    thread: AuthorityOnceLock<RuntimeSupervisorV1, Thread>,
}

impl ProcessDeadlineRuntimeV1 {
    pub(super) fn new() -> Self {
        Self {
            origin: Instant::now(),
            core: ProcessShutdownDeadlineCoreV1::new(
                AuthorityAtomic::new_u64(0, ProcessShutdownDeadlineV1),
                AuthorityAtomic::new_u64(0, ProcessShutdownDeadlineV1),
                u64::try_from(RUNTIME_SHUTDOWN_DEADLINE.as_nanos()).unwrap_or(u64::MAX),
            ),
            thread: AuthorityOnceLock::new(),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    pub(super) fn arm_before_publication(&self) {
        self.core.arm(self.now());
        self.wake();
    }

    pub(super) fn absolute_deadline(&self) -> Option<Instant> {
        self.core.absolute_deadline().map(|deadline| {
            self.origin
                .checked_add(Duration::from_nanos(deadline))
                .unwrap_or(self.origin)
        })
    }

    fn wake(&self) {
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }
}

/// No destructor can detach a still-serving role through this handle. The OS
/// reclaims it only at the process-finality terminal; unwinding retains it.
#[must_use]
pub(super) struct ProcessDeadlineGuardV1 {
    handle: ManuallyDrop<JoinHandle<()>>,
}

/// The final watchdog cannot itself abandon process finality during unwind.
#[must_use = "deadline unwind terminal must remain armed until process exit"]
struct DeadlineUnwindExitV1;

impl Drop for DeadlineUnwindExitV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-deadline-unwind-exit|drop"]
    fn drop(&mut self) {
        immediate_exit(INVARIANT_EXIT_STATUS);
    }
}

#[cfg(all(test, not(loom), not(miri)))]
#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-deadline-unwind-exit|drop"]
fn deadline_unwind_exit_is_allocation_free_and_exits_at_the_fixed_boundary() {
    let ((), allocations) =
        crate::allocation_test_support::count_allocations_until_process_exit(|| {
            drop(DeadlineUnwindExitV1);
        });
    assert_eq!(allocations, 0);
}

#[cfg(all(test, not(loom), not(miri)))]
#[test]
#[doc = "pkthere-allocation-supplement|deadline-exit-allocation-counter-positive-control"]
fn deadline_unwind_exit_allocation_probe_detects_allocation() {
    let ((), allocations) =
        crate::allocation_test_support::count_allocations_until_process_exit(|| {
            drop(std::hint::black_box(Box::new(17_u64)));
            drop(DeadlineUnwindExitV1);
        });
    assert_eq!(allocations, 1);
}

#[cfg(all(test, not(loom), not(miri)))]
#[test]
fn deadline_unwind_exit_preserves_fixed_failure_status() {
    const CHILD_MODE: &str = "PKTHERE_DEADLINE_UNWIND_EXIT_CHILD";
    if std::env::var_os(CHILD_MODE).is_some() {
        drop(DeadlineUnwindExitV1);
        panic!("fixed exit returned");
    }
    let executable = std::env::current_exe().expect("current test executable");
    let thread = std::thread::current();
    let selector = thread.name().expect("libtest supplies the exact selector");
    let status = std::process::Command::new(&executable)
        .args(["--exact", selector, "--nocapture"])
        .env(CHILD_MODE, "1")
        .status()
        .expect("start exact fixed-exit child");
    assert_eq!(status.code(), Some(INVARIANT_EXIT_STATUS));
}

impl ThreadSupervisorV1 {
    pub(crate) fn install_process_deadline(&mut self) -> io::Result<()> {
        if self.process_deadline.is_some() || self.next_slot != 1 || !self.threads.is_empty() {
            return Err(io::Error::other(
                "process deadline must install once before runtime roles",
            ));
        }
        let slot = self.next_slot;
        if !self.shutdown.has_worker_slot(slot) {
            return Err(io::Error::other(
                "workspace did not reserve the process deadline role",
            ));
        }
        let shutdown = clone_shared_owner(&self.shutdown);
        let handle = thread::Builder::new()
            .name("process-deadline".to_owned())
            .stack_size(ThreadRole::Watchdog.stack_budget().bytes())
            .spawn(move || run_deadline(ManuallyDrop::new(shutdown), slot))?;
        self.next_slot += 1;
        *self.process_deadline = Some(ProcessDeadlineGuardV1 {
            handle: ManuallyDrop::new(handle),
        });
        #[cfg(not(test))]
        super::EMERGENCY_PROCESS_DEADLINE
            .set(clone_shared_owner(&self.shutdown))
            .map_err(|_| {
                io::Error::other("process deadline emergency publication installed twice")
            })?;
        Ok(())
    }
}

fn run_deadline(shutdown: ManuallyDrop<Arc<ShutdownControllerV1>>, slot: usize) {
    let _fixed_exit = DeadlineUnwindExitV1;
    let execution = PanicTerminalGuardV1::new(&shutdown, slot, ThreadRole::Watchdog).begin();
    if shutdown
        .process_deadline
        .thread
        .set(thread::current())
        .is_err()
    {
        immediate_exit(INVARIANT_EXIT_STATUS);
    }
    loop {
        let observation = shutdown
            .process_deadline
            .core
            .observe(shutdown.process_deadline.now());
        let (status, outcome) = match observation {
            ProcessDeadlineObservationV1::Dormant => {
                let wait = audited_operation(AllowedShutdownWait);
                thread::park();
                wait.terminal_release();
                continue;
            }
            ProcessDeadlineObservationV1::Waiting(remaining) => {
                let wait = audited_operation(AllowedShutdownWait);
                thread::park_timeout(Duration::from_nanos(remaining));
                wait.terminal_release();
                continue;
            }
            ProcessDeadlineObservationV1::Exit(status) => {
                // Completion's acquire follows all runtime retirement. A
                // failure discovered by that cleanup cannot inherit the
                // earlier graceful status captured at supervisor join.
                if emergency_failure_code() != 0 || shutdown.primary_fatal_outcome().is_some() {
                    (
                        INVARIANT_EXIT_STATUS,
                        ThreadOutcome::Failed(RuntimeFailure::fatal_static(
                            "runtime retirement failed before process exit",
                        )),
                    )
                } else {
                    (status, ThreadOutcome::Completed)
                }
            }
            ProcessDeadlineObservationV1::Expired => (
                INVARIANT_EXIT_STATUS,
                ThreadOutcome::Failed(RuntimeFailure::fatal_static(
                    "absolute process shutdown deadline expired",
                )),
            ),
        };
        ThreadTerminalEvidenceV1 {
            outcome,
            cleanup: WorkerCleanup::none(),
            execution,
            returned_resources: ReturnedWorkerResourcesV1::none(),
        }
        .publish_for_process_exit();
        let status = if emergency_failure_code() != 0 {
            INVARIANT_EXIT_STATUS
        } else {
            status
        };
        immediate_exit(status);
    }
}

/// Only the consuming runtime finalization path receives this owner. Its
/// destructor retains the watchdog, so forgotten cleanup cannot disable it.
#[must_use]
pub(crate) struct JoinedRuntimeEvidenceV1 {
    shutdown: ManuallyDrop<Arc<ShutdownControllerV1>>,
    guard: ProcessDeadlineGuardV1,
    status: i32,
}

impl JoinedRuntimeEvidenceV1 {
    pub(super) fn new(
        shutdown: Arc<ShutdownControllerV1>,
        guard: ProcessDeadlineGuardV1,
        status: i32,
    ) -> Self {
        Self {
            shutdown: ManuallyDrop::new(shutdown),
            guard,
            status,
        }
    }

    pub(crate) fn exit_after_runtime_retirement(self) -> ! {
        let this = ManuallyDrop::new(self);
        // Retaining the exact handle keeps this transaction bound to the
        // installed watchdog, even if the supervisor's inventory is gone.
        let _watchdog = &this.guard.handle;
        this.shutdown
            .process_deadline
            .core
            .complete_after_retirement(this.status);
        this.shutdown.process_deadline.wake();
        loop {
            thread::park();
        }
    }
}

#[cfg(test)]
pub(crate) fn exit_retired_runtime(retired: RetiredRuntimeEvidenceV1) -> ! {
    retired.exit_process()
}

#[cfg(all(test, not(loom)))]
pub(crate) fn process_deadline_fault_reached_for_test() {
    std::io::stderr()
        .write_all(PROCESS_DEADLINE_FAULT_REACHED)
        .expect("write exact fault boundary evidence");
}
