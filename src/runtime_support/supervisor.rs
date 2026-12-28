use super::{
    PendingThreadReturnV1, RuntimeFailure, ShutdownControllerV1, SupervisedThread, ThreadRole,
    ThreadSupervisorV1,
};
#[cfg(test)]
use crate::app_runtime::SupervisorInventoryDimensionV1;
use crate::app_runtime::{
    ClientWorkerTaskV1, DiagnosticPrinterTaskV1, ReturnedWorkerResourcesV1, ReturnedWorkerTaskV1,
    StatsPrinterTaskV1, UpstreamWorkerTaskV1,
};
use crate::atomic_core::AtomicU8Authority;
use crate::authority::{
    RunningAuditWorker, SealedConsumingTransactionV1, WorkerAuditIdentity, clone_shared_owner,
};
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, runtime_fatal_emergency_failure_code};
use crate::control_plane::{ControlPlaneThreadV1, TopologyPreparationThreadV1};
use crate::deferred_observability::{
    InstalledWorkerDiagnosticsV1, SupervisorDiagnosticsV1, WorkerDiagnosticProducerV1,
    flush_worker_diagnostics_v1, install_worker_diagnostics_v1,
};
#[cfg(unix)]
use crate::runtime_support::signals::ShutdownSignalTaskV1;
use crate::runtime_support::{
    PanicTerminalGuardV1, ThreadOutcome, WorkerCleanup, static_failure_fingerprint,
};
#[cfg(test)]
use crate::worker_support::WorkerStatsSealedV1;
use crate::{authority, deferred_observability};
#[cfg(loom)]
use loom::cell::UnsafeCell as TransferUnsafeCell;
#[cfg(not(loom))]
use std::cell::UnsafeCell as TransferUnsafeCell;
use std::io;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::option::Option;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::thread::{self};
#[cfg(test)]
use std::time::Instant;

mod join;

const STARTUP_TRANSFER_EMPTY: u8 = 0;
const STARTUP_TRANSFER_RESERVED: u8 = 1;
const STARTUP_TRANSFER_PUBLISHED: u8 = 2;
const STARTUP_TRANSFER_CLAIMED: u8 = 3;
const STARTUP_TRANSFER_ABORTED: u8 = 4;

#[must_use = "a supervised task must be published to its admitted child or explicitly cancelled"]
pub(super) enum SupervisedTaskV1 {
    #[cfg(unix)]
    SignalHandler(ShutdownSignalTaskV1),
    Forwarder(BoundForwarderTaskV1),
    DiagnosticPrinter(Box<DiagnosticPrinterTaskV1>),
    Auxiliary(BoundAuxiliaryTaskV1),
    StatsPrinter(Box<StatsPrinterTaskV1>),
    #[cfg(test)]
    RetentionProbe(Box<RetentionProbeV1>),
    #[cfg(all(test, not(loom)))]
    DeadlineProbe,
    #[cfg(all(test, not(loom)))]
    PostTerminalTlsProbe,
    #[cfg(all(test, not(loom)))]
    ReturnedCleanupProbe,
    #[cfg(all(test, not(loom)))]
    PanicPayloadCleanupProbe,
    #[cfg(all(test, not(loom), not(miri)))]
    CorruptedPublicationRetentionProbe,
    #[cfg(all(test, not(loom), not(miri)))]
    DuplicateControlSendRetentionProbe,
    #[cfg(all(test, not(loom), unix))]
    BlockedDiagnosticWriteProbe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "started-transfer abort evidence must be matched to one fixed terminal"]
enum StartedTransferAbortEvidenceV1 {
    Aborted,
    PublicationCompleted,
    InvariantViolation,
}

/// Planned one-shot handoff from the spawning thread to an OS-started thread.
/// The rich task stays on the spawning side until `Builder::spawn` succeeds,
/// so an OS rejection can consume normal never-started cancellation.
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct StartupTaskTransferV1<Task = SupervisedTaskV1, State = AtomicU8> {
    core: StartupTaskTransferCoreV1<State>,
    task: TransferUnsafeCell<MaybeUninit<ManuallyDrop<Task>>>,
}

pub(super) struct StartupTaskTransferCoreV1<State> {
    state: State,
}

impl<State: AtomicU8Authority> StartupTaskTransferCoreV1<State> {
    fn reserve_publisher(&self) -> Result<(), &'static str> {
        self.state
            .compare_acqrel(STARTUP_TRANSFER_EMPTY, STARTUP_TRANSFER_RESERVED)
            .map(|_| ())
            .map_err(|_| "supervised startup transfer already has a publisher")
    }

    fn publish_initialized(&self) {
        if self
            .state
            .compare_release(STARTUP_TRANSFER_RESERVED, STARTUP_TRANSFER_PUBLISHED)
            .is_err()
        {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "supervised startup transfer was published twice",
            );
        }
    }

    fn cancel_reservation(&self) {
        if self
            .state
            .compare_acqrel(STARTUP_TRANSFER_RESERVED, STARTUP_TRANSFER_EMPTY)
            .is_err()
        {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "unstarted supervised transfer lost its reservation",
            );
        }
    }

    fn abort_started(&self) -> StartedTransferAbortEvidenceV1 {
        match self
            .state
            .compare_release(STARTUP_TRANSFER_RESERVED, STARTUP_TRANSFER_ABORTED)
        {
            Ok(_) | Err(STARTUP_TRANSFER_ABORTED) => StartedTransferAbortEvidenceV1::Aborted,
            Err(STARTUP_TRANSFER_PUBLISHED | STARTUP_TRANSFER_CLAIMED) => {
                StartedTransferAbortEvidenceV1::PublicationCompleted
            }
            Err(_) => {
                // The started publisher uniquely owns the reserved state, so
                // any other residual value is an invariant failure. Publish
                // the fixed abort state as well as the process-fatal latch so
                // the admitted child cannot consume its one wake and park
                // forever on an impossible EMPTY/corrupt state.
                self.state.store_release(STARTUP_TRANSFER_ABORTED);
                StartedTransferAbortEvidenceV1::InvariantViolation
            }
        }
    }

    fn try_claim(&self) -> Result<(), &'static str> {
        self.state
            .compare_acqrel(STARTUP_TRANSFER_PUBLISHED, STARTUP_TRANSFER_CLAIMED)
            .map(|_| ())
            .map_err(|_| "supervised startup task was not published exactly once")
    }

    fn state(&self) -> u8 {
        self.state.load_acquire()
    }
}

#[must_use = "reserved startup publication must start, cancel, or be retained on abandonment"]
struct ReservedStartupTaskPublisherV1 {
    transfer: Option<ManuallyDrop<Arc<StartupTaskTransferV1>>>,
    active: bool,
}

#[must_use = "started startup publication must publish or wake its aborted thread"]
struct StartedStartupTaskPublisherV1 {
    transfer: Option<ManuallyDrop<Arc<StartupTaskTransferV1>>>,
    thread: Option<ManuallyDrop<thread::Thread>>,
    active: bool,
}

#[must_use]
enum StartupTaskClaimV1<Task = SupervisedTaskV1> {
    Task(Task),
    Aborted,
}

#[derive(Clone, Copy)]
#[must_use = "the admitted child borrow must remain bound through startup task claim"]
struct StartedThreadBorrowV1 {
    shutdown: *const ShutdownControllerV1,
    transfer: *const StartupTaskTransferV1,
}

// SAFETY: both pointers address Arc allocations owned by ThreadSupervisorV1.
// Only a physical join permits release. Detached printers retain both
// allocations through process exit, including post-publication notification.
unsafe impl Send for StartedThreadBorrowV1 {}

impl StartedThreadBorrowV1 {
    unsafe fn shutdown<'owner>(self) -> &'owner ShutdownControllerV1 {
        // SAFETY: upheld by the constructor site and supervisor join lifetime.
        unsafe { &*self.shutdown }
    }

    unsafe fn transfer<'owner>(self) -> &'owner StartupTaskTransferV1 {
        // SAFETY: upheld by the constructor site and supervisor join lifetime.
        unsafe { &*self.transfer }
    }
}

// SAFETY: only the spawning thread writes before the release publication and
// only the successfully started thread reads after its acquiring claim. The
// task itself is `Send`; no shared reference to it is ever exposed.
unsafe impl<Task: Send, State: AtomicU8Authority + Send> Send
    for StartupTaskTransferV1<Task, State>
{
}
// SAFETY: the state transition above provides the sole cross-thread access;
// the `UnsafeCell` payload cannot be borrowed through this type's API.
unsafe impl<Task: Send, State: AtomicU8Authority + Sync> Sync
    for StartupTaskTransferV1<Task, State>
{
}

impl StartupTaskTransferV1 {
    pub(super) fn new() -> Self {
        Self {
            core: StartupTaskTransferCoreV1 {
                state: AtomicU8::new(STARTUP_TRANSFER_EMPTY),
            },
            task: TransferUnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn reserve_publisher(transfer: Arc<Self>) -> Result<ReservedStartupTaskPublisherV1, Arc<Self>> {
        if transfer.core.reserve_publisher().is_err() {
            return Err(transfer);
        }
        Ok(ReservedStartupTaskPublisherV1 {
            transfer: Some(ManuallyDrop::new(transfer)),
            active: true,
        })
    }
}

impl<Task, State: AtomicU8Authority> StartupTaskTransferV1<Task, State> {
    #[cfg(all(test, loom))]
    fn with_state(state: State) -> Self {
        Self {
            core: StartupTaskTransferCoreV1 { state },
            task: TransferUnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn write_reserved(&self, task: Task) {
        // SAFETY: this is the sole writer while the state is reserved. The
        // consuming publisher reservation excludes every other writer. The
        // release transition below publishes the initialized payload.
        #[cfg(not(loom))]
        // SAFETY: the consuming reservation is the sole writer.
        unsafe {
            (*self.task.get()).write(ManuallyDrop::new(task));
        }
        #[cfg(loom)]
        self.task.with_mut(|payload| {
            // SAFETY: Loom checks the same exclusive cell access while the
            // production state core supplies the publication ordering.
            unsafe { (*payload).write(ManuallyDrop::new(task)) };
        });
        self.core.publish_initialized();
    }

    fn claim_published(&self) -> Result<Task, &'static str> {
        self.core.try_claim()?;
        #[cfg(not(loom))]
        // SAFETY: the acquiring claim is unique and observes initialization.
        let task = unsafe { self.task.get().read().assume_init() };
        #[cfg(loom)]
        let task = self.task.with(|payload| {
            // SAFETY: the acquiring claim is unique and Loom verifies the
            // publication happens-before this modeled payload access.
            unsafe { payload.read().assume_init() }
        });
        Ok(ManuallyDrop::into_inner(task))
    }

    fn take_after_thread_start(&self) -> Result<StartupTaskClaimV1<Task>, &'static str> {
        loop {
            match self.core.state() {
                STARTUP_TRANSFER_EMPTY | STARTUP_TRANSFER_RESERVED => std::thread::park(),
                STARTUP_TRANSFER_ABORTED => return Ok(StartupTaskClaimV1::Aborted),
                STARTUP_TRANSFER_PUBLISHED => break,
                _ => return Err("supervised startup transfer entered an invalid state"),
            }
        }
        self.claim_published().map(StartupTaskClaimV1::Task)
    }
}

impl ReservedStartupTaskPublisherV1 {
    fn bind_started(mut self, thread: thread::Thread) -> StartedStartupTaskPublisherV1 {
        self.active = false;
        StartedStartupTaskPublisherV1 {
            transfer: self.transfer.take(),
            thread: Some(ManuallyDrop::new(thread)),
            active: true,
        }
    }

    fn cancel_before_start(mut self) {
        let transfer = self.transfer.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "startup publisher cancellation lost its transfer",
            )
        });
        transfer.core.cancel_reservation();
        self.active = false;
        drop(ManuallyDrop::into_inner(transfer));
    }
}

impl Drop for ReservedStartupTaskPublisherV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-reserved-startup-publisher|drop"]
    fn drop(&mut self) {
        if self.active {
            // Parent-side abandonment has no started child to wake. Retain the
            // transfer owner and its reservation for process-fatal teardown.
        }
    }
}

impl StartedStartupTaskPublisherV1 {
    fn publish(mut self, task: SupervisedTaskV1) {
        let transfer = self.transfer.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "started startup publisher lost its transfer",
            )
        });
        let thread = self.thread.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "started startup publisher lost its thread wake",
            )
        });
        transfer.write_reserved(task);
        // Once release publication succeeds, abandonment must never try to
        // replace it with the abort state. Everything below is a bounded,
        // non-fallible wake/release tail.
        self.active = false;
        thread.unpark();
        drop(ManuallyDrop::into_inner(thread));
        drop(ManuallyDrop::into_inner(transfer));
    }
}

impl Drop for StartedStartupTaskPublisherV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-started-startup-publisher|drop"]
    fn drop(&mut self) {
        if self.active {
            if let Some(transfer) = self.transfer.as_deref() {
                match transfer.core.abort_started() {
                    StartedTransferAbortEvidenceV1::Aborted
                    | StartedTransferAbortEvidenceV1::PublicationCompleted => {}
                    StartedTransferAbortEvidenceV1::InvariantViolation => {
                        #[cfg(not(test))]
                        latch_emergency_failure_code(runtime_fatal_emergency_failure_code(32));
                    }
                }
            }
            if let Some(thread) = self.thread.as_deref() {
                thread.unpark();
            }
            // Abandonment retains both refcounted owners; it only publishes
            // the fixed abort state and bounded wake needed by the child.
        }
    }
}

#[cfg(test)]
#[must_use]
pub(super) struct RetentionProbeV1(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl Drop for RetentionProbeV1 {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum ForwarderTaskV1 {
    Client(std::mem::ManuallyDrop<Box<ClientWorkerTaskV1>>),
    Upstream(std::mem::ManuallyDrop<Box<UpstreamWorkerTaskV1>>),
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundForwarderTaskV1 {
    task: std::mem::ManuallyDrop<ForwarderTaskV1>,
    deferred_observability:
        std::mem::ManuallyDrop<Box<deferred_observability::WorkerDiagnosticProducerV1>>,
}

impl ForwarderTaskV1 {
    fn cancel_before_start(self) -> Result<ReturnedWorkerResourcesV1, RuntimeFailure> {
        match self {
            Self::Client(task) => (*std::mem::ManuallyDrop::into_inner(task)).cancel_before_start(),
            Self::Upstream(task) => {
                (*std::mem::ManuallyDrop::into_inner(task)).cancel_before_start()
            }
        }
    }

    fn execute(self) -> ReturnedWorkerTaskV1 {
        match self {
            Self::Client(task) => (*std::mem::ManuallyDrop::into_inner(task)).execute(),
            Self::Upstream(task) => (*std::mem::ManuallyDrop::into_inner(task)).execute(),
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum AuxiliaryTaskV1 {
    ControlPlane(std::mem::ManuallyDrop<Box<ControlPlaneThreadV1>>),
    TopologyPreparation(std::mem::ManuallyDrop<Box<TopologyPreparationThreadV1>>),
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundAuxiliaryTaskV1 {
    task: std::mem::ManuallyDrop<AuxiliaryTaskV1>,
    deferred_observability:
        std::mem::ManuallyDrop<Box<deferred_observability::WorkerDiagnosticProducerV1>>,
}

#[must_use = "never-started cancellation must consume its exact admission identity"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct NeverStartedTaskCancellationV1 {
    slot: usize,
    role: ThreadRole,
    audit_identity: Option<WorkerAuditIdentity>,
}

#[must_use = "never-started cancellation receipt must remain supervisor-owned"]
pub(super) struct NeverStartedTaskCancellationReceiptV1 {
    slot: usize,
    role: ThreadRole,
    audit_identity: Option<WorkerAuditIdentity>,
}

impl NeverStartedTaskCancellationReceiptV1 {
    fn binds(
        &self,
        slot: usize,
        role: ThreadRole,
        audit_identity: Option<WorkerAuditIdentity>,
    ) -> bool {
        self.slot == slot && self.role == role && self.audit_identity == audit_identity
    }
}

impl NeverStartedTaskCancellationV1 {
    fn complete(self) -> NeverStartedTaskCancellationReceiptV1 {
        let Self {
            slot,
            role,
            audit_identity,
        } = self;
        NeverStartedTaskCancellationReceiptV1 {
            slot,
            role,
            audit_identity,
        }
    }
}

#[must_use = "a bound supervised task must start or publish fixed abandonment evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundSupervisedSpawnV1<'supervisor> {
    supervisor: &'supervisor mut ThreadSupervisorV1,
    role: ThreadRole,
    name: std::mem::ManuallyDrop<String>,
    audit_identity: Option<WorkerAuditIdentity>,
    task: std::mem::ManuallyDrop<SupervisedTaskV1>,
    active: bool,
}

#[must_use = "bound started-thread execution must publish one exact terminal outcome"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundThreadExecutionV1<'shutdown> {
    execution: super::ThreadExecutionPermitV1<'shutdown>,
    begin_error: Option<&'static str>,
    task: std::mem::ManuallyDrop<SupervisedTaskV1>,
}

fn terminalize_started_transfer_abort_v1(
    execution: super::ThreadExecutionPermitV1<'_>,
) -> super::ThreadTerminalEvidenceV1<'_> {
    super::ThreadTerminalEvidenceV1 {
        outcome: ThreadOutcome::Failed(RuntimeFailure::fatal_static(
            "supervised startup publisher abandoned after OS start",
        )),
        cleanup: WorkerCleanup::none(),
        execution,
        returned_resources: PendingThreadReturnV1::Empty,
    }
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use]
enum ThreadBodyTerminalV1 {
    Completed,
    Failed(RuntimeFailure),
    Worker(ReturnedWorkerTaskV1),
    MissingDiagnostics(ReturnedWorkerTaskV1),
    ForwarderReturned {
        result: Result<(), RuntimeFailure>,
        resources: ReturnedWorkerResourcesV1,
    },
}

fn bind_thread_body_terminal_v1<'shutdown>(
    execution: super::ThreadExecutionPermitV1<'shutdown>,
    terminal: ThreadBodyTerminalV1,
) -> super::ThreadTerminalEvidenceV1<'shutdown> {
    let mut returned_resources = PendingThreadReturnV1::Empty;
    let outcome = match terminal {
        ThreadBodyTerminalV1::Completed => ThreadOutcome::Completed,
        ThreadBodyTerminalV1::Failed(error) => ThreadOutcome::Failed(error),
        ThreadBodyTerminalV1::Worker(worker) => {
            let outcome = worker.stats.supervision_outcome();
            returned_resources = PendingThreadReturnV1::Worker(worker);
            outcome
        }
        ThreadBodyTerminalV1::MissingDiagnostics(worker) => {
            let outcome = worker.stats.supervision_outcome();
            returned_resources = PendingThreadReturnV1::Worker(worker);
            match outcome {
                ThreadOutcome::Completed => ThreadOutcome::Failed(RuntimeFailure::fatal_static(
                    "worker diagnostic ownership was missing at finality",
                )),
                failure => failure,
            }
        }
        ThreadBodyTerminalV1::ForwarderReturned { result, resources } => {
            returned_resources = PendingThreadReturnV1::Cancelled(resources);
            match result {
                Ok(()) => ThreadOutcome::Completed,
                Err(error) => ThreadOutcome::Failed(error),
            }
        }
    };
    super::ThreadTerminalEvidenceV1 {
        outcome,
        cleanup: WorkerCleanup::none(),
        execution,
        returned_resources,
    }
}

#[cfg(all(test, not(loom), not(miri)))]
pub(crate) fn publish_upstream_startup_failure_for_test(
    shutdown: &ShutdownControllerV1,
    stats: WorkerStatsSealedV1,
) {
    let execution = PanicTerminalGuardV1::new(shutdown, 1, ThreadRole::UpstreamWorker).begin();
    let terminal = bind_thread_body_terminal_v1(
        execution,
        ThreadBodyTerminalV1::Worker(ReturnedWorkerTaskV1 {
            stats,
            resources: ReturnedWorkerResourcesV1::none(),
        }),
    );
    terminal.complete_for_supervisor().retire_on_supervisor();
}

#[cfg(test)]
pub(crate) fn terminalize_client_worker_stats_for_test(
    shutdown: &ShutdownControllerV1,
    worker: RunningAuditWorker,
    stats: WorkerStatsSealedV1,
) {
    let execution = PanicTerminalGuardV1::new(shutdown, 1, ThreadRole::ClientWorker).begin();
    let terminal = bind_thread_body_terminal_v1(
        execution,
        ThreadBodyTerminalV1::Worker(ReturnedWorkerTaskV1 {
            stats,
            resources: ReturnedWorkerResourcesV1::none(),
        }),
    );
    let seal = BoundWorkerAuditSealV1 {
        worker,
        terminal: &terminal,
        role: ThreadRole::ClientWorker,
    }
    .execute();
    let returned = match seal {
        WorkerAuditSealOutcomeV1::Sealed => terminal.complete_for_supervisor(),
        WorkerAuditSealOutcomeV1::Failed(failure) => terminal
            .bind_audit_seal_failure(failure)
            .complete_for_supervisor(),
    };
    returned.retire_on_supervisor();
}

#[must_use = "audit-seal failure must publish through the exact started generation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct AuditFailedThreadTerminalEvidenceV1<'shutdown> {
    terminal: super::ThreadTerminalEvidenceV1<'shutdown>,
    failure: WorkerAuditSealFailureEvidenceV1,
}

#[must_use = "bound audit seal must publish one exact seal outcome"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundWorkerAuditSealV1<'terminal, 'shutdown> {
    worker: RunningAuditWorker,
    terminal: &'terminal super::ThreadTerminalEvidenceV1<'shutdown>,
    role: ThreadRole,
}

#[must_use = "audit seal outcome must complete the exact thread terminal"]
enum WorkerAuditSealOutcomeV1 {
    Sealed,
    Failed(WorkerAuditSealFailureEvidenceV1),
}

impl BoundWorkerAuditSealV1<'_, '_> {
    fn execute(self) -> WorkerAuditSealOutcomeV1 {
        match self.worker.bind_thread_evidence(self.terminal).execute() {
            Ok(()) => WorkerAuditSealOutcomeV1::Sealed,
            Err(error) => WorkerAuditSealOutcomeV1::Failed(WorkerAuditSealFailureEvidenceV1 {
                error: RuntimeFailure::fatal(format_args!(
                    "{:?} worker audit publication failed: {error}",
                    self.role
                )),
            }),
        }
    }
}

impl AuxiliaryTaskV1 {
    fn cancel_before_start(self) -> Result<(), RuntimeFailure> {
        match self {
            Self::ControlPlane(task) => {
                (*std::mem::ManuallyDrop::into_inner(task)).cancel_before_start()
            }
            Self::TopologyPreparation(task) => {
                (*std::mem::ManuallyDrop::into_inner(task)).cancel_before_start()
            }
        }
    }

    fn execute(self) -> Result<(), RuntimeFailure> {
        match self {
            Self::ControlPlane(task) => (*std::mem::ManuallyDrop::into_inner(task)).execute(),
            Self::TopologyPreparation(task) => {
                (*std::mem::ManuallyDrop::into_inner(task)).execute()
            }
        }
    }
}

impl SupervisedTaskV1 {
    fn cancel_never_started(self) -> Result<(), RuntimeFailure> {
        match self {
            #[cfg(unix)]
            Self::SignalHandler(task) => {
                task.cancel_before_start();
                Ok(())
            }
            Self::Forwarder(task) => task.cancel_never_started(),
            Self::DiagnosticPrinter(task) => {
                (*task).cancel_before_start();
                Ok(())
            }
            Self::Auxiliary(task) => task.cancel_before_start(),
            Self::StatsPrinter(task) => {
                (*task).cancel_before_start();
                Ok(())
            }
            #[cfg(test)]
            Self::RetentionProbe(probe) => {
                drop(probe);
                Ok(())
            }
            #[cfg(all(test, not(loom)))]
            Self::DeadlineProbe
            | Self::PostTerminalTlsProbe
            | Self::ReturnedCleanupProbe
            | Self::PanicPayloadCleanupProbe => Ok(()),
            #[cfg(all(test, not(loom), not(miri)))]
            Self::CorruptedPublicationRetentionProbe | Self::DuplicateControlSendRetentionProbe => {
                Ok(())
            }
            #[cfg(all(test, not(loom), unix))]
            Self::BlockedDiagnosticWriteProbe => Ok(()),
        }
    }
}

impl ThreadSupervisorV1 {
    #[cfg(unix)]
    pub(crate) fn bind_signal_handler(
        &mut self,
        task: ShutdownSignalTaskV1,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::SignalHandler,
            "shutdown-signals".to_owned(),
            None,
            SupervisedTaskV1::SignalHandler(task),
        )
    }
    pub(crate) fn new(
        shutdown: Arc<ShutdownControllerV1>,
        wake: super::SupervisorWakeConsumerV1,
    ) -> Self {
        let fatal_publisher = shutdown.supervisor_fatal_publisher();
        let wake = wake.0.transfer();
        wake.register_current_thread().unwrap_or_else(|error| {
            super::fatal_invariant_or_shutdown(format_args!(
                "could not register supervisor wake consumer: {error}"
            ))
        });
        Self {
            process_deadline: ManuallyDrop::new(None),
            shutdown: ManuallyDrop::new(shutdown),
            fatal_publisher: ManuallyDrop::new(fatal_publisher),
            wake: ManuallyDrop::new(wake),
            threads: ManuallyDrop::new(Vec::new()),
            startup_transfers: ManuallyDrop::new(Box::new([])),
            never_started_cancellations: ManuallyDrop::new(Vec::new()),
            // Slot zero belongs to the main/supervisor control path.
            next_slot: 1,
            expected_audit_workers: ManuallyDrop::new(Vec::new()),
            #[cfg(any(test, feature = "authority-audit"))]
            audit_records: ManuallyDrop::new(Vec::new()),
            deferred_observability: ManuallyDrop::new(None),
            #[cfg(test)]
            reject_next_os_spawn: false,
            #[cfg(test)]
            panic_after_os_spawn_before_publish: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn planned_for_test(
        shutdown: Arc<ShutdownControllerV1>,
        wake: super::SupervisorWakeConsumerV1,
    ) -> Self {
        let slots = shutdown.worker_outcomes.len() + 1;
        let mut supervisor = Self::new(shutdown, wake);
        supervisor
            .reserve_runtime_capacity(SupervisorInventoryDimensionV1::for_test(slots, slots))
            .expect("planned fixture supervisor storage");
        supervisor
    }

    pub(crate) fn install_diagnostics(
        &mut self,
        deferred_observability: SupervisorDiagnosticsV1,
    ) -> io::Result<()> {
        if self
            .deferred_observability
            .replace(deferred_observability)
            .is_some()
        {
            return Err(io::Error::other(
                "supervisor deferred_observability were installed twice",
            ));
        }
        Ok(())
    }

    fn publish_diagnostic(&mut self, record: deferred_observability::DiagnosticRecordV1) {
        if let Some(deferred_observability) = self.deferred_observability.as_mut() {
            deferred_observability
                .try_publish(record)
                .discard_observational();
        }
    }

    pub(crate) fn publish_runtime_shutdown(&mut self, uptime_seconds: u64, fatal_code: u64) {
        if fatal_code != 0 {
            let mut fatal = deferred_observability::DiagnosticRecordV1::worker(
                deferred_observability::DiagnosticLevelV1::Error,
                deferred_observability::DiagnosticCodeV1::RuntimeFatal,
                usize::MAX,
                deferred_observability::DiagnosticDirectionV1::None,
            );
            fatal.values[0] = fatal_code;
            self.publish_diagnostic(fatal);
        }
        let mut exiting = deferred_observability::DiagnosticRecordV1::worker(
            deferred_observability::DiagnosticLevelV1::Info,
            deferred_observability::DiagnosticCodeV1::RuntimeExiting,
            usize::MAX,
            deferred_observability::DiagnosticDirectionV1::None,
        );
        exiting.values[0] = uptime_seconds;
        self.publish_diagnostic(exiting);
    }

    pub(crate) fn bind_diagnostic_printer(
        &mut self,
        task: Box<DiagnosticPrinterTaskV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::DiagnosticPrinter,
            "diagnostic-printer".to_string(),
            None,
            SupervisedTaskV1::DiagnosticPrinter(task),
        )
    }

    pub(crate) fn bind_prepared_client_worker(
        &mut self,
        name: String,
        worker_pair: usize,
        diagnostic_producer: Box<WorkerDiagnosticProducerV1>,
        task: Box<ClientWorkerTaskV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::ClientWorker,
            name,
            Some(WorkerAuditIdentity {
                worker: worker_pair,
                direction: authority::AuditDirection::ClientToUpstream,
            }),
            SupervisedTaskV1::Forwarder(BoundForwarderTaskV1 {
                task: std::mem::ManuallyDrop::new(ForwarderTaskV1::Client(
                    std::mem::ManuallyDrop::new(task),
                )),
                deferred_observability: std::mem::ManuallyDrop::new(diagnostic_producer),
            }),
        )
    }

    pub(crate) fn bind_prepared_upstream_worker(
        &mut self,
        name: String,
        worker_pair: usize,
        diagnostic_producer: Box<WorkerDiagnosticProducerV1>,
        task: Box<UpstreamWorkerTaskV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::UpstreamWorker,
            name,
            Some(WorkerAuditIdentity {
                worker: worker_pair,
                direction: authority::AuditDirection::UpstreamToClient,
            }),
            SupervisedTaskV1::Forwarder(BoundForwarderTaskV1 {
                task: std::mem::ManuallyDrop::new(ForwarderTaskV1::Upstream(
                    std::mem::ManuallyDrop::new(task),
                )),
                deferred_observability: std::mem::ManuallyDrop::new(diagnostic_producer),
            }),
        )
    }

    pub(crate) fn bind_prepared_control_plane(
        &mut self,
        task: Box<ControlPlaneThreadV1>,
        diagnostic_producer: Box<WorkerDiagnosticProducerV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::ControlPlane,
            "control-plane-v1".to_string(),
            None,
            SupervisedTaskV1::Auxiliary(BoundAuxiliaryTaskV1 {
                task: std::mem::ManuallyDrop::new(AuxiliaryTaskV1::ControlPlane(
                    std::mem::ManuallyDrop::new(task),
                )),
                deferred_observability: std::mem::ManuallyDrop::new(diagnostic_producer),
            }),
        )
    }

    pub(crate) fn bind_prepared_topology_preparation(
        &mut self,
        task: Box<TopologyPreparationThreadV1>,
        diagnostic_producer: Box<WorkerDiagnosticProducerV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::TopologyPreparation,
            "topology-preparation-v1".to_string(),
            None,
            SupervisedTaskV1::Auxiliary(BoundAuxiliaryTaskV1 {
                task: std::mem::ManuallyDrop::new(AuxiliaryTaskV1::TopologyPreparation(
                    std::mem::ManuallyDrop::new(task),
                )),
                deferred_observability: std::mem::ManuallyDrop::new(diagnostic_producer),
            }),
        )
    }

    pub(crate) fn bind_prepared_stats_printer(
        &mut self,
        task: Box<StatsPrinterTaskV1>,
    ) -> BoundSupervisedSpawnV1<'_> {
        self.bind_task(
            ThreadRole::StatsPrinter,
            "stats-printer".to_string(),
            None,
            SupervisedTaskV1::StatsPrinter(task),
        )
    }

    fn bind_task(
        &mut self,
        role: ThreadRole,
        name: String,
        audit_identity: Option<WorkerAuditIdentity>,
        task: SupervisedTaskV1,
    ) -> BoundSupervisedSpawnV1<'_> {
        BoundSupervisedSpawnV1 {
            supervisor: self,
            role,
            name: std::mem::ManuallyDrop::new(name),
            audit_identity,
            task: std::mem::ManuallyDrop::new(task),
            active: true,
        }
    }

    fn spawn_bound(
        &mut self,
        role: ThreadRole,
        name: String,
        audit_identity: Option<WorkerAuditIdentity>,
        task: SupervisedTaskV1,
    ) -> io::Result<()> {
        if self.threads.len() == self.threads.capacity()
            || self.startup_transfers.get(self.threads.len()).is_none()
            || (audit_identity.is_some()
                && self.expected_audit_workers.len() == self.expected_audit_workers.capacity())
        {
            self.cancel_rejected_task(self.next_slot, role, audit_identity, task);
            return Err(io::Error::other(
                "planned supervisor inventory is exhausted",
            ));
        }
        let expected_audit_identity = audit_identity;
        let slot = self.next_slot;
        let Some(next_slot) = self.next_slot.checked_add(1) else {
            let error = io::Error::other("supervised thread slot exhausted");
            if role != ThreadRole::DiagnosticPrinter {
                self.fatal_publisher.publish_failure_message(format_args!(
                    "could not allocate {role:?} supervision slot: {error}"
                ));
            }
            self.cancel_rejected_task(slot, role, audit_identity, task);
            return Err(error);
        };
        if !self.shutdown.has_worker_slot(slot) {
            let error = io::Error::other("supervised thread capacity exhausted");
            if role != ThreadRole::DiagnosticPrinter {
                self.fatal_publisher.publish_failure_message(format_args!(
                    "could not allocate {role:?} supervision outcome: {error}"
                ));
            }
            self.cancel_rejected_task(slot, role, audit_identity, task);
            return Err(error);
        }
        let transfer = clone_shared_owner(
            self.startup_transfers
                .get(self.threads.len())
                .unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "planned startup transfer slot disappeared",
                    )
                }),
        );
        let publisher = match StartupTaskTransferV1::reserve_publisher(transfer) {
            Ok(publisher) => publisher,
            Err(transfer) => {
                drop(transfer);
                self.cancel_rejected_task(slot, role, audit_identity, task);
                return Err(io::Error::other(
                    "planned startup transfer already has a publisher",
                ));
            }
        };
        let task = ManuallyDrop::new(task);
        let thread_borrow = StartedThreadBorrowV1 {
            shutdown: Arc::as_ptr(&self.shutdown),
            transfer: self.startup_transfers[self.threads.len()].as_ref() as *const _,
        };
        let builder = thread::Builder::new()
            .name(name)
            .stack_size(role.stack_budget().bytes());
        let launch = move || {
            // SAFETY: admission stores this handle before publishing or
            // aborting the child. A detached printer keeps both anchors
            // through process exit. All other roles require a physical join.
            let thread_shutdown = unsafe { thread_borrow.shutdown() };
            let execution = PanicTerminalGuardV1::new(thread_shutdown, slot, role).begin();
            let (audit_worker, begin_error) = match audit_identity {
                Some(identity) => match thread_shutdown.audit_workers.register(slot, identity) {
                    Ok(registration) => match registration.begin() {
                        Ok(worker) => (Some(worker), None),
                        Err(error) => (None, Some(error)),
                    },
                    Err(error) => (None, Some(error)),
                },
                None => (None, None),
            };
            // SAFETY: the supervisor's ManuallyDrop transfer slice remains
            // armed until this admitted child terminalizes and is joined.
            let claim = unsafe { thread_borrow.transfer() }
                .take_after_thread_start()
                .unwrap_or_else(|_| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "started thread could not claim its exact startup task",
                    )
                });
            let terminal = match claim {
                StartupTaskClaimV1::Task(task) => BoundThreadExecutionV1 {
                    execution,
                    begin_error,
                    task: std::mem::ManuallyDrop::new(task),
                }
                .execute(),
                StartupTaskClaimV1::Aborted => terminalize_started_transfer_abort_v1(execution),
            };
            let seal = audit_worker.map_or(WorkerAuditSealOutcomeV1::Sealed, |worker| {
                BoundWorkerAuditSealV1 {
                    worker,
                    terminal: &terminal,
                    role,
                }
                .execute()
            });
            match seal {
                WorkerAuditSealOutcomeV1::Sealed => terminal.complete_for_supervisor(),
                WorkerAuditSealOutcomeV1::Failed(failure) => terminal
                    .bind_audit_seal_failure(failure)
                    .complete_for_supervisor(),
            }
        };
        #[cfg(test)]
        let handle = if std::mem::take(&mut self.reject_next_os_spawn) {
            // The unstarted closure carries only thread-borrow coordinates;
            // the task remains in the parent's exact retirement owner below.
            Err(io::Error::other("injected OS thread-spawn rejection"))
        } else {
            builder.spawn(launch)
        };
        #[cfg(not(test))]
        let handle = builder.spawn(launch);
        match handle {
            Ok(handle) => {
                let publisher = publisher.bind_started(handle.thread().clone());
                self.next_slot = next_slot;
                if let Some(identity) = expected_audit_identity {
                    self.expected_audit_workers.push(identity);
                }
                self.threads.push(SupervisedThread {
                    slot,
                    role,
                    handle: Some(handle),
                });
                #[cfg(test)]
                if std::mem::take(&mut self.panic_after_os_spawn_before_publish) {
                    panic!("injected parent panic after OS start before task publication");
                }
                publisher.publish(ManuallyDrop::into_inner(task));
                Ok(())
            }
            Err(error) => {
                publisher.cancel_before_start();
                self.cancel_rejected_task(
                    slot,
                    role,
                    audit_identity,
                    ManuallyDrop::into_inner(task),
                );
                if role != ThreadRole::DiagnosticPrinter {
                    self.fatal_publisher
                        .publish_failure_message(format_args!("could not spawn {role:?}: {error}"));
                }
                Err(error)
            }
        }
    }

    fn cancel_rejected_task(
        &mut self,
        slot: usize,
        role: ThreadRole,
        audit_identity: Option<WorkerAuditIdentity>,
        task: SupervisedTaskV1,
    ) {
        match task.cancel_never_started() {
            Ok(()) => {
                let receipt = NeverStartedTaskCancellationV1 {
                    slot,
                    role,
                    audit_identity,
                }
                .complete();
                if !receipt.binds(slot, role, audit_identity) {
                    self.fatal_publisher.publish_failure_static(
                        "never-started cancellation receipt lost its exact identity",
                    );
                    return;
                }
                if self.never_started_cancellations.len()
                    == self.never_started_cancellations.capacity()
                {
                    self.fatal_publisher.publish_failure_static(
                        "never-started cancellation receipt inventory is exhausted",
                    );
                } else {
                    self.never_started_cancellations.push(receipt);
                }
            }
            Err(error) => self.fatal_publisher.publish_failure_message(format_args!(
                "supervised task pre-start cancellation failed: {error:?}"
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn finish(self) -> bool {
        self.finish_until(Instant::now() + super::RUNTIME_SHUTDOWN_DEADLINE)
    }

    #[cfg(feature = "authority-audit")]
    fn publish_runtime_wait_graph(&mut self) {
        for wait in authority::runtime_wait_snapshots() {
            let mut record = deferred_observability::DiagnosticRecordV1::worker(
                deferred_observability::DiagnosticLevelV1::Error,
                deferred_observability::DiagnosticCodeV1::RuntimeWaitSnapshot,
                usize::MAX,
                deferred_observability::DiagnosticDirectionV1::None,
            );
            record.values[0] = wait.thread;
            record.values[1] = wait.owner_or_producer;
            record.values[2] = wait.held_mask;
            record.values[3] = wait.operation_mask;
            record.values[4] = u64::from(wait.source_line);
            record.values[5] = wait.wait_sequence;
            record.values[6] = wait.notification_sequence;
            self.publish_diagnostic(record);
        }
        for cycle in authority::runtime_wait_cycles() {
            let mut record = deferred_observability::DiagnosticRecordV1::worker(
                deferred_observability::DiagnosticLevelV1::Error,
                deferred_observability::DiagnosticCodeV1::RuntimeWaitCycle,
                usize::MAX,
                deferred_observability::DiagnosticDirectionV1::None,
            );
            record.values[0] = u64::try_from(cycle.len()).unwrap_or(u64::MAX);
            self.publish_diagnostic(record);
        }
    }

    #[cfg(any(test, feature = "authority-audit"))]
    fn publish_worker_audit_records(&mut self, records: &[authority::AuditThreadRecord]) {
        for record in records {
            let direction = match record.identity.direction {
                authority::AuditDirection::ClientToUpstream => {
                    deferred_observability::DiagnosticDirectionV1::ClientToUpstream
                }
                authority::AuditDirection::UpstreamToClient => {
                    deferred_observability::DiagnosticDirectionV1::UpstreamToClient
                }
            };
            let mut output = deferred_observability::DiagnosticRecordV1::worker(
                deferred_observability::DiagnosticLevelV1::Info,
                deferred_observability::DiagnosticCodeV1::WorkerAuditEvidence,
                record.identity.worker,
                direction,
            );
            output.values[0] = record.ready_count;
            output.values[1] = record.receive_stage_count();
            output.values[2] = record.admission_stage_count();
            output.values[3] = record.send_stage_count();
            output.values[4] = record.completed_packet_count();
            output.values[5] = record.packet_count;
            output.values[6] = record.allocations;
            output.values[7] = record.allocation_authority_mask();
            output.values[8] = record.payload_copies;
            output.values[9] = record.endpoint_normalizations;
            output.values[10] = record.authority_acquisition_count();
            output.values[11] = record.shared_rmw_count();
            output.values[12] = record.forbidden_authority_acquisition_count();
            output.values[13] = record.forbidden_shared_rmw_count();
            output.values[14] = record.refcount_operation_count();
            output.values[15] = record.wait_cycle_count();
            output.values[16] = record
                .violation_invariant
                .map_or(0, |invariant| invariant as u64 + 1);
            output.values[17] = record
                .violation_operation
                .map_or(0, |operation| operation as u64 + 1);
            output.values[18] = record.terminal_reason as u64;
            output.values[19] = record.violation_code;
            output.values[20] = record.observability.diagnostic_capture_copies;
            output.values[21] = record.observability.diagnostic_capture_bytes;
            output.values[22] = record.observability.diagnostic_losses;
            output.values[23] = record
                .first_allocation_phase()
                .map_or(0, |phase| phase as u64);
            self.publish_diagnostic(output);
        }
    }
}

impl Drop for ThreadSupervisorV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-thread-supervisor|drop"]
    fn drop(&mut self) {
        // An unexpected parent-side unwind after OS admission must not free
        // allocations still addressed by a child launch borrow. Their
        // ManuallyDrop custody is deliberately retained until process death.
        // Normal joined finality explicitly releases them above.
    }
}

impl BoundSupervisedSpawnV1<'_> {
    pub(crate) fn spawn(mut self) -> io::Result<()> {
        // SAFETY: this is the unique normal extraction path from the bound
        // transaction. Armed abandonment retains both resource owners.
        let name = unsafe { std::mem::ManuallyDrop::take(&mut self.name) };
        // SAFETY: paired with the exact name and supervisor above, once.
        let task = unsafe { std::mem::ManuallyDrop::take(&mut self.task) };
        self.active = false;
        self.supervisor
            .spawn_bound(self.role, name, self.audit_identity, task)
    }
}

impl SealedConsumingTransactionV1 for BoundSupervisedSpawnV1<'_> {}

impl Drop for BoundSupervisedSpawnV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-supervisor-boundsupervisedspawn-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(31));
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
fn audit_aggregation_failure_record(
    error: &authority::WorkerAuditAggregationError,
) -> deferred_observability::DiagnosticRecordV1 {
    let mut worker = usize::MAX;
    let mut direction = deferred_observability::DiagnosticDirectionV1::None;
    let mut values = [0_u64; 12];
    match error {
        authority::WorkerAuditAggregationError::Registry(_) => values[0] = 1,
        authority::WorkerAuditAggregationError::Count { expected, actual } => {
            values[0] = 2;
            values[1] = u64::try_from(*expected).unwrap_or(u64::MAX);
            values[2] = u64::try_from(*actual).unwrap_or(u64::MAX);
        }
        authority::WorkerAuditAggregationError::DuplicateExpectedIdentity(identity) => {
            values[0] = 3;
            (worker, direction) = diagnostic_identity(*identity);
        }
        authority::WorkerAuditAggregationError::MissingExpectedIdentity(identity) => {
            values[0] = 4;
            (worker, direction) = diagnostic_identity(*identity);
        }
        authority::WorkerAuditAggregationError::UnexpectedIdentity(identity) => {
            values[0] = 5;
            (worker, direction) = diagnostic_identity(*identity);
        }
        authority::WorkerAuditAggregationError::Worker { identity, error } => {
            values[0] = 6;
            values[1] = error.invariant as u64 + 1;
            values[2] = error.operation.map_or(0, |operation| operation as u64 + 1);
            values[3] = error.allocation_phase.map_or(0, |phase| phase as u64);
            values[4] = error.violation_code;
            values[5] = error.reason as u64;
            values[6..12].copy_from_slice(&error.participation_counts);
            (worker, direction) = diagnostic_identity(*identity);
        }
    }
    let mut record = deferred_observability::DiagnosticRecordV1::worker(
        deferred_observability::DiagnosticLevelV1::Error,
        deferred_observability::DiagnosticCodeV1::AuditAggregationFailure,
        worker,
        direction,
    );
    record.values[..12].copy_from_slice(&values);
    record
}

#[cfg(any(test, feature = "authority-audit"))]
const fn diagnostic_identity(
    identity: authority::WorkerAuditIdentity,
) -> (usize, deferred_observability::DiagnosticDirectionV1) {
    let direction = match identity.direction {
        authority::AuditDirection::ClientToUpstream => {
            deferred_observability::DiagnosticDirectionV1::ClientToUpstream
        }
        authority::AuditDirection::UpstreamToClient => {
            deferred_observability::DiagnosticDirectionV1::UpstreamToClient
        }
    };
    (identity.worker, direction)
}

impl<'shutdown> BoundThreadExecutionV1<'shutdown> {
    fn execute(mut self) -> super::ThreadTerminalEvidenceV1<'shutdown> {
        let role = self.execution.role();
        // Construct the fallible diagnostic before extracting the exact task.
        // If failure construction unwinds, the still-armed owner retains the
        // task and the nested started-generation guard publishes abandonment.
        let begin_failure = self.begin_error.map(|error| {
            RuntimeFailure::fatal(format_args!(
                "{role:?} worker audit startup failed: {error}"
            ))
        });
        // SAFETY: the bound execution is the unique normal task owner. If
        // execution unwinds before this point the ManuallyDrop task is retained
        // and the nested started-generation permit publishes abandonment.
        let task = unsafe { std::mem::ManuallyDrop::take(&mut self.task) };
        let terminal = if let Some(error) = begin_failure {
            // This is the explicit normal early-failure terminal. Rich task
            // cleanup is permitted here, after every fallible preflight.
            match task {
                SupervisedTaskV1::Forwarder(task) => task.cancel_before_start(error),
                #[cfg(unix)]
                SupervisedTaskV1::SignalHandler(task) => {
                    task.cancel_before_start();
                    ThreadBodyTerminalV1::Failed(error)
                }
                SupervisedTaskV1::Auxiliary(task) => {
                    let cancellation = task.cancel_before_start();
                    match cancellation {
                        Ok(()) => ThreadBodyTerminalV1::Failed(error),
                        Err(error) => ThreadBodyTerminalV1::Failed(error),
                    }
                }
                SupervisedTaskV1::DiagnosticPrinter(task) => {
                    (*task).cancel_before_start();
                    ThreadBodyTerminalV1::Failed(error)
                }
                SupervisedTaskV1::StatsPrinter(task) => {
                    (*task).cancel_before_start();
                    ThreadBodyTerminalV1::Failed(error)
                }
                #[cfg(test)]
                task => {
                    drop(task);
                    ThreadBodyTerminalV1::Failed(error)
                }
            }
        } else {
            match task {
                #[cfg(unix)]
                SupervisedTaskV1::SignalHandler(task) => {
                    task.execute();
                    ThreadBodyTerminalV1::Completed
                }
                SupervisedTaskV1::Forwarder(task) => task.execute(),
                SupervisedTaskV1::DiagnosticPrinter(task) => match (*task).execute() {
                    Ok(()) => ThreadBodyTerminalV1::Completed,
                    Err(error) => ThreadBodyTerminalV1::Failed(error),
                },
                SupervisedTaskV1::Auxiliary(task) => task.execute(),
                SupervisedTaskV1::StatsPrinter(task) => match (*task).execute() {
                    Ok(()) => ThreadBodyTerminalV1::Completed,
                    Err(error) => ThreadBodyTerminalV1::Failed(error),
                },
                #[cfg(test)]
                SupervisedTaskV1::RetentionProbe(probe) => {
                    drop(probe);
                    ThreadBodyTerminalV1::Completed
                }
                #[cfg(all(test, not(loom)))]
                SupervisedTaskV1::DeadlineProbe => {
                    super::process_deadline_fault_reached_for_test();
                    loop {
                        std::thread::park();
                    }
                }
                #[cfg(all(test, not(loom)))]
                SupervisedTaskV1::PostTerminalTlsProbe => {
                    allocation_tests::install_post_terminal_tls_probe();
                    ThreadBodyTerminalV1::Completed
                }
                #[cfg(all(test, not(loom)))]
                SupervisedTaskV1::ReturnedCleanupProbe => ThreadBodyTerminalV1::ForwarderReturned {
                    result: Ok(()),
                    resources: ReturnedWorkerResourcesV1::blocking_retirement_for_test(),
                },
                #[cfg(all(test, not(loom)))]
                SupervisedTaskV1::PanicPayloadCleanupProbe => {
                    std::panic::panic_any(allocation_tests::BlockingDropProbeV1);
                }
                #[cfg(all(test, not(loom), not(miri)))]
                SupervisedTaskV1::CorruptedPublicationRetentionProbe => {
                    let failure = crate::net::packet_transaction::
                        corrupted_publication_retention_process_failure();
                    super::process_deadline_fault_reached_for_test();
                    ThreadBodyTerminalV1::Failed(failure)
                }
                #[cfg(all(test, not(loom), not(miri)))]
                SupervisedTaskV1::DuplicateControlSendRetentionProbe => {
                    let failure =
                        crate::control_plane::duplicate_control_send_retention_process_failure();
                    super::process_deadline_fault_reached_for_test();
                    ThreadBodyTerminalV1::Failed(failure)
                }
                #[cfg(all(test, not(loom), unix))]
                SupervisedTaskV1::BlockedDiagnosticWriteProbe => {
                    allocation_tests::block_diagnostic_write_for_test()
                }
            }
        };
        bind_thread_body_terminal_v1(self.execution, terminal)
    }
}

fn begin_forwarder_diagnostics(
    role: ThreadRole,
    diagnostic_producer: WorkerDiagnosticProducerV1,
) -> Result<InstalledWorkerDiagnosticsV1, RuntimeFailure> {
    match install_worker_diagnostics_v1(diagnostic_producer) {
        Ok(installed) => Ok(installed),
        Err(_) => Err(RuntimeFailure::fatal(format_args!(
            "{role:?} diagnostic producer was already installed"
        ))),
    }
}

impl BoundForwarderTaskV1 {
    fn cancel_never_started(self) -> Result<(), RuntimeFailure> {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let deferred_observability =
            std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        deferred_observability.seal();
        let resources = task.cancel_before_start()?;
        resources.retire_on_supervisor();
        Ok(())
    }

    fn cancel_before_start(self, error: RuntimeFailure) -> ThreadBodyTerminalV1 {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let deferred_observability =
            std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        deferred_observability.seal();
        match task.cancel_before_start() {
            Ok(resources) => ThreadBodyTerminalV1::ForwarderReturned {
                result: Err(error),
                resources,
            },
            Err(cancellation_error) => ThreadBodyTerminalV1::Failed(cancellation_error),
        }
    }

    fn execute(self) -> ThreadBodyTerminalV1 {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let diagnostic_producer = std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        let role = match &task {
            ForwarderTaskV1::Client(_) => ThreadRole::ClientWorker,
            ForwarderTaskV1::Upstream(_) => ThreadRole::UpstreamWorker,
        };
        let deferred_observability = match begin_forwarder_diagnostics(role, *diagnostic_producer) {
            Ok(deferred_observability) => deferred_observability,
            Err(error) => {
                return match task.cancel_before_start() {
                    Ok(resources) => ThreadBodyTerminalV1::ForwarderReturned {
                        result: Err(error),
                        resources,
                    },
                    Err(cancellation_error) => ThreadBodyTerminalV1::Failed(cancellation_error),
                };
            }
        };
        let returned = task.execute();
        let deferred_observability = deferred_observability.finish();
        #[cfg(any(test, feature = "authority-audit"))]
        authority::record_worker_phase(authority::WorkerAuditPhase::WorkerEvidenceSealing);
        if let Ok(producer) = deferred_observability.as_ref() {
            let (losses, copies, bytes) = producer.evidence_snapshot();
            authority::record_diagnostic_evidence(losses, copies, bytes);
        }
        match deferred_observability {
            Ok(deferred_observability) => {
                deferred_observability.seal();
                ThreadBodyTerminalV1::Worker(returned)
            }
            Err(_) => ThreadBodyTerminalV1::MissingDiagnostics(returned),
        }
    }
}

impl BoundAuxiliaryTaskV1 {
    #[cfg(all(test, not(loom)))]
    fn panic_after_diagnostic_install_for_test(self) -> ! {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let producer = std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        let role = match &task {
            AuxiliaryTaskV1::ControlPlane(_) => ThreadRole::ControlPlane,
            AuxiliaryTaskV1::TopologyPreparation(_) => ThreadRole::TopologyPreparation,
        };
        let installed = begin_forwarder_diagnostics(role, *producer)
            .expect("populated diagnostic producer installs");
        let _retained_task = ManuallyDrop::new(task);
        let _armed_diagnostics = ManuallyDrop::new(installed);
        panic!("injected panic after populated auxiliary initialization");
    }

    fn cancel_before_start(self) -> Result<(), RuntimeFailure> {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let deferred_observability =
            std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        deferred_observability.seal();
        task.cancel_before_start()
    }

    fn execute(self) -> ThreadBodyTerminalV1 {
        let task = std::mem::ManuallyDrop::into_inner(self.task);
        let producer = std::mem::ManuallyDrop::into_inner(self.deferred_observability);
        let role = match &task {
            AuxiliaryTaskV1::ControlPlane(_) => ThreadRole::ControlPlane,
            AuxiliaryTaskV1::TopologyPreparation(_) => ThreadRole::TopologyPreparation,
        };
        let deferred_observability = match begin_forwarder_diagnostics(role, *producer) {
            Ok(deferred_observability) => deferred_observability,
            Err(error) => {
                return match task.cancel_before_start() {
                    Ok(()) => ThreadBodyTerminalV1::Failed(error),
                    Err(error) => ThreadBodyTerminalV1::Failed(error),
                };
            }
        };
        let result = match task.execute() {
            Ok(()) => AuxiliaryExecutionEvidenceV1::Completed,
            Err(error) => AuxiliaryExecutionEvidenceV1::Failed(error),
        };
        finish_auxiliary_diagnostics(result, deferred_observability)
    }
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use = "auxiliary execution evidence must reach the supervised terminal"]
enum AuxiliaryExecutionEvidenceV1 {
    Completed,
    Failed(RuntimeFailure),
}

fn finish_auxiliary_diagnostics(
    result: AuxiliaryExecutionEvidenceV1,
    deferred_observability: deferred_observability::InstalledWorkerDiagnosticsV1,
) -> ThreadBodyTerminalV1 {
    if let AuxiliaryExecutionEvidenceV1::Failed(error) = &result {
        deferred_observability::publish_worker_reason(
            deferred_observability::DiagnosticLevelV1::Error,
            deferred_observability::DiagnosticReasonV1::Lifecycle,
            [
                100,
                static_failure_fingerprint(error.source_file()),
                u64::from(error.source_line()),
                0,
            ],
        )
        .discard_observational();
        flush_worker_diagnostics_v1();
    }
    let diagnostic_result = match deferred_observability.finish() {
        Ok(producer) => {
            producer.seal();
            Ok(())
        }
        Err(_) => Err(RuntimeFailure::fatal_static(
            "auxiliary diagnostic ownership was missing at finality",
        )),
    };
    match (result, diagnostic_result) {
        (AuxiliaryExecutionEvidenceV1::Completed, Ok(())) => ThreadBodyTerminalV1::Completed,
        (AuxiliaryExecutionEvidenceV1::Failed(error), _) | (_, Err(error)) => {
            ThreadBodyTerminalV1::Failed(error)
        }
    }
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use = "audit sealing failure must be bound to thread terminal evidence"]
struct WorkerAuditSealFailureEvidenceV1 {
    error: RuntimeFailure,
}

impl<'shutdown> super::ThreadTerminalEvidenceV1<'shutdown> {
    fn bind_audit_seal_failure(
        self,
        failure: WorkerAuditSealFailureEvidenceV1,
    ) -> AuditFailedThreadTerminalEvidenceV1<'shutdown> {
        AuditFailedThreadTerminalEvidenceV1 {
            terminal: self,
            failure,
        }
    }
}

impl AuditFailedThreadTerminalEvidenceV1<'_> {
    fn complete_for_supervisor(self) -> ReturnedWorkerResourcesV1 {
        let super::ThreadTerminalEvidenceV1 {
            outcome,
            cleanup,
            execution,
            returned_resources,
        } = self.terminal;
        // Audit sealing happens after the role has terminalized. Its failure
        // cannot replace an earlier causal role failure. The abandoned audit
        // slot remains observable to supervisor aggregation, which publishes
        // the audit defect separately after joining this exact generation.
        let outcome = match outcome {
            ThreadOutcome::Completed => ThreadOutcome::Failed(self.failure.error),
            failure @ (ThreadOutcome::Failed(_) | ThreadOutcome::Panicked(_)) => failure,
        };
        super::ThreadTerminalEvidenceV1 {
            outcome,
            cleanup,
            execution,
            returned_resources,
        }
        .complete_for_supervisor()
    }
}

#[cfg(test)]
mod allocation_tests;
