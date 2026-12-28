use crate::app_runtime::ShutdownWorkspaceDimensionV1;
pub(crate) mod signals;
use crate::atomic_core::PendingWakeCoreV1;
use crate::authority::AtomicProtocolId::{
    DiagnosticCounter, RuntimeStopPublicationV1, ShutdownPublication,
    ThreadOutcome as ThreadOutcomeProtocol, WakeCoalescing,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::AuditThreadRecord;
use crate::authority::OperationId::AllowedShutdownWait;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::SingleConsumerTransferV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditAggregationError;
use crate::authority::WorkerAuditIdentity;
use crate::authority::WorkerAuditRegistry;
use crate::authority::audited_operation;
use crate::authority::clone_shared_owner;
use crate::authority::emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::authority::tags::{RuntimeSupervisorV1, WakeGeneration};
use crate::authority::{AuthorityAtomic, AuthorityOnceLock};
use crate::authority::{ExactAtomicProtocolOwnerV1, TypeIdentity};
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::SupervisorDiagnosticsV1;
use crate::shutdown_publication::EmergencyFailureSource;
use crate::shutdown_publication::FatalOwnerIdentityV1;
use crate::shutdown_publication::FatalPublisherV1;
use crate::shutdown_publication::WorkerRunTerminalEvidenceV1;
use crate::shutdown_publication::WorkerStartedGenerationSourceV1;
use crate::shutdown_publication::WorkerTerminationCleanupV1;
use crate::shutdown_publication::WorkerTerminationCleanupV1::Runtime;
use crate::shutdown_publication::worker_started_generation_seal::Sealed as StartedGenerationSealed;
use crate::shutdown_publication::worker_terminal_evidence_seal::Sealed as TerminalEvidenceSealed;
use crate::worker_support::RejectionReason;
use signals::ObservedShutdownSignalV1;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::shutdown_publication::{
    FatalPublicationV1, RuntimeOwnerV1, SHUTDOWN_FATAL_PUBLISHED, SHUTDOWN_FATAL_PUBLISHING,
    SHUTDOWN_GRACEFUL, SHUTDOWN_KIND_MASK, SHUTDOWN_RUNNING, SHUTDOWN_VALUE_SHIFT,
    ShutdownPublicationV1, ShutdownSupervisionTransactionV1, SupervisorOwnerV1,
    ThreadOutcomePublicationV1, WorkerOutcomeRole, WorkerTerminalOutcomeV1,
};

mod failure;
pub(crate) use failure::{BoundedFailureMessage, RuntimeFailure};
mod fatal_publication;
pub(crate) use fatal_publication::{
    publish_process_fatal, publish_process_fatal_static, publish_process_runtime_failure,
    static_failure_fingerprint,
};
mod shutdown_finality;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use shutdown_finality::modeled_recovery_shutdown_evidence_after_publication_for_test;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use shutdown_finality::weakened_flow_shutdown_evidence_without_publication_for_test;
pub(crate) use shutdown_finality::{
    FlowShutdownFinalityEvidenceV1, HandshakeShutdownEvidenceV1, RecoveryShutdownEvidenceV1,
};
mod authority_failure;
pub(crate) use authority_failure::{InvariantError, lock_authority_or_shutdown};
pub(crate) const RUNTIME_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);
pub(crate) const RUNTIME_STARTUP_DEADLINE: Duration = Duration::from_secs(10);
const THREAD_STACK_ALIGNMENT_BYTES: usize = 64 * 1024;
const FORWARDING_STACK_BYTES: usize = 32 * THREAD_STACK_ALIGNMENT_BYTES;
const CONTROL_STACK_BYTES: usize = 64 * THREAD_STACK_ALIGNMENT_BYTES;
#[cfg(target_env = "musl")]
const AUXILIARY_STACK_BYTES: usize = 48 * THREAD_STACK_ALIGNMENT_BYTES;
#[cfg(not(target_env = "musl"))]
const AUXILIARY_STACK_BYTES: usize = 32 * THREAD_STACK_ALIGNMENT_BYTES;
const INVARIANT_EXIT_STATUS: i32 = 1;

static ACTIVE_SHUTDOWN: AuthorityOnceLock<RuntimeSupervisorV1, Weak<ShutdownControllerV1>> =
    AuthorityOnceLock::new();

#[cfg(not(test))]
static EMERGENCY_SUPERVISOR_THREAD: AuthorityOnceLock<RuntimeSupervisorV1, std::thread::Thread> =
    AuthorityOnceLock::new();

#[cfg(not(test))]
static EMERGENCY_PROCESS_DEADLINE: AuthorityOnceLock<
    RuntimeSupervisorV1,
    Arc<ShutdownControllerV1>,
> = AuthorityOnceLock::new();

#[cfg(not(test))]
static PROCESS_SHUTDOWN_REQUESTED: RuntimeStopCoreV1 = RuntimeStopCoreV1::new();

const fn decode_shutdown_value(state: u64) -> u64 {
    state >> SHUTDOWN_VALUE_SHIFT
}

#[cfg(not(test))]
pub(crate) fn notify_emergency_failure() {
    if let Some(shutdown) = EMERGENCY_PROCESS_DEADLINE.get() {
        shutdown.process_deadline.arm_before_publication();
    }
    if let Some(thread) = EMERGENCY_SUPERVISOR_THREAD.get() {
        thread.unpark();
    }
}
pub(crate) fn acknowledge_unavailable_target_input<T>(input: T) {
    drop(input);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureClass {
    RetryableContention,
    Shutdown,
    PacketRejected,
    OperationFailed,
    FatalInvariant,
}

pub(crate) fn format_debug<T: std::fmt::Debug>(
    value: &T,
    formatter: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(formatter, "{value:?}")
}

impl FailureClass {
    #[inline]
    pub(crate) const fn is_fatal(self) -> bool {
        matches!(self, Self::FatalInvariant)
    }
}

impl From<RejectionReason> for FailureClass {
    fn from(_: RejectionReason) -> Self {
        Self::PacketRejected
    }
}

type SupervisorWakeAtomicV1 = AuthorityAtomic<RuntimeSupervisorV1, AtomicBool>;

struct SupervisorWakeSharedV1 {
    core: PendingWakeCoreV1<SupervisorWakeAtomicV1>,
    thread: AuthorityOnceLock<RuntimeSupervisorV1, std::thread::Thread>,
}

impl SupervisorWakeSharedV1 {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            core: PendingWakeCoreV1::new(AuthorityAtomic::new_bool(false, WakeCoalescing)),
            thread: AuthorityOnceLock::new(),
        })
    }

    fn register_current_thread(&self) -> io::Result<()> {
        #[cfg(not(test))]
        EMERGENCY_SUPERVISOR_THREAD
            .set(std::thread::current())
            .map_err(|_| io::Error::other("emergency supervisor wake registered twice"))?;
        self.thread
            .set(std::thread::current())
            .map_err(|_| io::Error::other("supervisor wake consumer registered twice"))?;
        if self.core.publication_raced_with_drain()
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
        Ok(())
    }

    fn notify(&self) {
        self.core.publish();
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    fn begin_drain(&self) {
        self.core.begin_drain();
    }

    fn publication_raced_with_drain(&self) -> bool {
        self.core.publication_raced_with_drain()
    }

    fn wait(&self) {
        if !self.publication_raced_with_drain() {
            let wait = audited_operation(AllowedShutdownWait);
            std::thread::park();
            wait.terminal_release();
        }
    }

    fn wait_until(&self, deadline: Instant) {
        if !self.publication_raced_with_drain() {
            let wait = audited_operation(AllowedShutdownWait);
            std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
            wait.terminal_release();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ThreadRole {
    ClientWorker,
    UpstreamWorker,
    DiagnosticPrinter,
    Watchdog,
    StatsPrinter,
    ControlPlane,
    TopologyPreparation,
    #[cfg(unix)]
    SignalHandler,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ThreadStackBudgetV1 {
    bytes: usize,
}

impl ThreadStackBudgetV1 {
    pub(crate) const fn bytes(self) -> usize {
        self.bytes
    }
}

impl ThreadRole {
    pub(crate) const fn stack_budget(self) -> ThreadStackBudgetV1 {
        let bytes = match self {
            #[cfg(unix)]
            Self::SignalHandler => AUXILIARY_STACK_BYTES,
            Self::ClientWorker | Self::UpstreamWorker => FORWARDING_STACK_BYTES,
            Self::ControlPlane => CONTROL_STACK_BYTES,
            Self::DiagnosticPrinter
            | Self::Watchdog
            | Self::StatsPrinter
            | Self::TopologyPreparation => AUXILIARY_STACK_BYTES,
        };
        ThreadStackBudgetV1 { bytes }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThreadOutcome {
    Completed,
    Failed(RuntimeFailure),
    Panicked(BoundedFailureMessage),
}

/// The packet/stats seal and any failed bootstrap stay together until
/// the started generation has published its causal outcome.
#[must_use]
enum PendingThreadReturnV1 {
    Empty,
    Cancelled(crate::app_runtime::ReturnedWorkerResourcesV1),
    Worker(crate::app_runtime::ReturnedWorkerTaskV1),
}

#[must_use = "supervised-role terminal evidence must be consumed by its lexical guard"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ThreadTerminalEvidenceV1<'shutdown> {
    outcome: ThreadOutcome,
    cleanup: WorkerCleanup,
    execution: ThreadExecutionPermitV1<'shutdown>,
    returned_resources: PendingThreadReturnV1,
}

/// Unique capability minted with the exact lexical panic guard. Terminal
/// evidence cannot be manufactured without consuming the permit belonging to
/// one successfully started supervised role.
#[must_use = "a started supervised role must consume its execution permit"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct ThreadExecutionPermitV1<'shutdown> {
    guard: panic_boundary::PanicTerminalGuardV1<'shutdown>,
}

impl<'shutdown> ThreadTerminalEvidenceV1<'shutdown> {
    #[cfg(test)]
    const fn completed(execution: ThreadExecutionPermitV1<'shutdown>) -> Self {
        Self {
            outcome: ThreadOutcome::Completed,
            cleanup: WorkerCleanup::none(),
            execution,
            returned_resources: PendingThreadReturnV1::Empty,
        }
    }

    pub(crate) const fn outcome(&self) -> &ThreadOutcome {
        &self.outcome
    }
}

#[must_use]
struct BoundThreadTerminalCauseV1 {
    outcome: ThreadOutcome,
    cleanup: WorkerCleanup,
}

/// Exact shutdown destination carried out of one lexical started-generation
/// guard.  The constructor remains private to the guard's normal and unwind
/// terminals, so a borrowed shutdown core cannot mint a second publication.
#[must_use = "started worker destination must bind one terminal publication"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct StartedWorkerTerminationSourceV1<'shutdown> {
    shutdown: &'shutdown ShutdownControllerV1,
    slot: usize,
    role: ThreadRole,
}

/// Drop-only borrow of the exact source retained by the lexical panic guard.
/// The wrapper is private and non-cloneable; consuming it performs one fixed
/// abandonment publication without extracting or destroying guard resources.
#[must_use = "panic abandonment source must publish its fixed outcome"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct PanicAbandonmentTerminationSourceV1<'source, 'shutdown> {
    source: &'source StartedWorkerTerminationSourceV1<'shutdown>,
}

#[derive(Clone, Copy)]
#[must_use]
struct RuntimeEmergencyFailureSourceV1;

impl EmergencyFailureSource for RuntimeEmergencyFailureSourceV1 {
    fn load_acquire(&self) -> u64 {
        emergency_failure_code()
    }
}

impl StartedGenerationSealed for StartedWorkerTerminationSourceV1<'_> {}

impl StartedGenerationSealed for PanicAbandonmentTerminationSourceV1<'_, '_> {}

impl<'shutdown>
    WorkerStartedGenerationSourceV1<
        'shutdown,
        'shutdown,
        RuntimeShutdownAtomic,
        RuntimeOutcomeStore,
        ThreadOutcome,
        RuntimeOutcomeState,
        RuntimeOutcomeStore,
        RuntimeEmergencyFailureSourceV1,
    > for StartedWorkerTerminationSourceV1<'shutdown>
{
    fn publication_core(&self) -> &'shutdown RuntimeShutdownPublication {
        &self.shutdown.publication
    }

    fn outcome_slot(&self) -> &'shutdown RuntimeWorkerOutcomeCore {
        let owner = self.shutdown.valid_worker_owner(self.slot);
        let destination = self.shutdown.worker_outcome(owner).unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!(
                "{:?} termination selected an unavailable outcome slot",
                self.role
            ))
        });
        &destination.core
    }

    fn emergency_source(&self) -> RuntimeEmergencyFailureSourceV1 {
        RuntimeEmergencyFailureSourceV1
    }

    fn fatal_owner(&self) -> FatalOwnerIdentityV1 {
        let owner = self.shutdown.valid_worker_owner(self.slot);
        FatalOwnerIdentityV1::worker(owner)
    }
}

impl<'shutdown>
    WorkerStartedGenerationSourceV1<
        'shutdown,
        'shutdown,
        RuntimeShutdownAtomic,
        RuntimeOutcomeStore,
        ThreadOutcome,
        RuntimeOutcomeState,
        RuntimeOutcomeStore,
        RuntimeEmergencyFailureSourceV1,
    > for PanicAbandonmentTerminationSourceV1<'_, 'shutdown>
{
    fn publication_core(&self) -> &'shutdown RuntimeShutdownPublication {
        &self.source.shutdown.publication
    }

    fn outcome_slot(&self) -> &'shutdown RuntimeWorkerOutcomeCore {
        let owner = self.source.shutdown.valid_worker_owner(self.source.slot);
        let destination = self
            .source
            .shutdown
            .worker_outcome(owner)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!(
                    "{:?} abandonment selected an unavailable outcome slot",
                    self.source.role
                ))
            });
        &destination.core
    }

    fn emergency_source(&self) -> RuntimeEmergencyFailureSourceV1 {
        RuntimeEmergencyFailureSourceV1
    }

    fn fatal_owner(&self) -> FatalOwnerIdentityV1 {
        let owner = self.source.shutdown.valid_worker_owner(self.source.slot);
        FatalOwnerIdentityV1::worker(owner)
    }
}

impl TerminalEvidenceSealed for BoundThreadTerminalCauseV1 {}

impl WorkerRunTerminalEvidenceV1<ThreadOutcome> for BoundThreadTerminalCauseV1 {
    fn outcome(&self) -> ThreadOutcome {
        self.outcome
    }

    fn into_cleanup(self) -> WorkerTerminationCleanupV1 {
        Runtime(self.cleanup)
    }
}

impl WorkerTerminalOutcomeV1 for ThreadOutcome {
    fn is_failure(self) -> bool {
        !matches!(self, Self::Completed)
    }

    fn completed() -> Self {
        Self::Completed
    }

    fn unexpected_exit() -> Self {
        Self::Failed(RuntimeFailure::fatal_static(
            "worker exited before shutdown",
        ))
    }

    fn authority_emergency() -> Self {
        Self::Failed(RuntimeFailure::fatal_static(
            "worker stopped after an authority emergency",
        ))
    }
}

#[must_use]
pub(crate) struct SupervisorWakeConsumerV1(SingleConsumerTransferV1<Arc<SupervisorWakeSharedV1>>);

type RuntimeShutdownAtomic = AuthorityAtomic<RuntimeSupervisorV1, AtomicU64>;
type RuntimeOutcomeState = AuthorityAtomic<RuntimeSupervisorV1, AtomicU8>;
type RuntimeOutcomeStore = AuthorityOnceLock<RuntimeSupervisorV1, ThreadOutcome>;
type RuntimeWorkerOutcomeCore = ThreadOutcomePublicationV1<
    RuntimeOutcomeState,
    RuntimeOutcomeStore,
    ThreadOutcome,
    WorkerOutcomeRole,
>;
type RuntimeShutdownPublication =
    ShutdownPublicationV1<RuntimeShutdownAtomic, RuntimeOutcomeStore, ThreadOutcome>;

pub(crate) struct RuntimeStopCoreV1 {
    requested: AuthorityAtomic<RuntimeSupervisorV1, AtomicBool>,
}

impl ReviewedSynchronizationOwnerV1 for RuntimeStopCoreV1 {}

impl ExactAtomicProtocolOwnerV1 for RuntimeStopCoreV1 {
    const PROTOCOL_ID: crate::authority::AtomicProtocolId = RuntimeStopPublicationV1;
    const TYPE_IDENTITY: TypeIdentity = TypeIdentity::RuntimeStopCoreV1;
}

impl RuntimeStopCoreV1 {
    const fn new() -> Self {
        Self {
            requested: AuthorityAtomic::new_bool(
                false,
                <Self as ExactAtomicProtocolOwnerV1>::PROTOCOL_ID,
            ),
        }
    }

    #[inline]
    fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    #[inline]
    fn observe_requested(&self) -> Option<ObservedRuntimeStopV1> {
        self.requested
            .load(Ordering::Acquire)
            .then_some(ObservedRuntimeStopV1 { _private: () })
    }

    #[inline]
    fn publish_requested(&self) {
        self.requested.store(true, Ordering::Release);
    }
}

/// Causal proof that the runtime stop core was observed after its release
/// publication. The token carries no caller-selected outcome and cannot be
/// constructed or cloned outside this module.
#[must_use = "an observed runtime stop must be consumed by a terminal transition"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ObservedRuntimeStopV1 {
    _private: (),
}

#[must_use = "worker runtime-stop capability must remain live through packet finality"]
pub(crate) struct RuntimeStopViewV1 {
    core: Arc<RuntimeStopCoreV1>,
}

impl Clone for RuntimeStopViewV1 {
    fn clone(&self) -> Self {
        Self {
            core: clone_shared_owner(&self.core),
        }
    }
}

mod runtime_stop_source_sealed {
    pub trait Sealed {}
}

pub(crate) trait RuntimeStopSourceV1: runtime_stop_source_sealed::Sealed {
    fn is_requested(&self) -> bool;

    fn observe_requested(&self) -> Option<ObservedRuntimeStopV1>;
}

impl runtime_stop_source_sealed::Sealed for RuntimeStopViewV1 {}

impl RuntimeStopSourceV1 for RuntimeStopViewV1 {
    #[inline]
    fn is_requested(&self) -> bool {
        self.core.is_requested()
    }

    #[inline]
    fn observe_requested(&self) -> Option<ObservedRuntimeStopV1> {
        self.core.observe_requested()
    }
}

pub(crate) struct WorkerCleanup;

impl WorkerCleanup {
    pub(crate) const fn none() -> Self {
        Self
    }

    pub(crate) const fn run(self) {}
}

#[must_use]
pub(crate) struct ShutdownSupervisionV1<'shutdown> {
    transaction: ShutdownSupervisionTransactionV1<
        'shutdown,
        RuntimeShutdownAtomic,
        RuntimeOutcomeStore,
        ThreadOutcome,
    >,
}

impl ShutdownSupervisionV1<'_> {
    pub(crate) fn finish_or_force_exit(
        self,
        mut supervisor: ThreadSupervisorV1,
    ) -> JoinedRuntimeEvidenceV1 {
        let Some(guard) = supervisor.process_deadline.take() else {
            immediate_exit(INVARIANT_EXIT_STATUS);
        };
        let shutdown = clone_shared_owner(&supervisor.shutdown);
        let Some(deadline) = shutdown.process_deadline.absolute_deadline() else {
            immediate_exit(INVARIANT_EXIT_STATUS);
        };
        let completed = supervisor.finish_until(deadline);
        let final_state = self.transaction.complete();
        let status = if completed {
            decode_exit_status(final_state).unwrap_or(INVARIANT_EXIT_STATUS)
        } else {
            INVARIANT_EXIT_STATUS
        };
        JoinedRuntimeEvidenceV1::new(shutdown, guard, status)
    }
}

struct WorkerOutcomeSlot {
    core: RuntimeWorkerOutcomeCore,
}

impl WorkerOutcomeSlot {
    const fn new() -> Self {
        Self {
            core: ThreadOutcomePublicationV1::new_worker(
                AuthorityAtomic::new_u8(0, ThreadOutcomeProtocol),
                AuthorityOnceLock::new(),
            ),
        }
    }

    #[cfg(test)]
    fn load(&self) -> Option<ThreadOutcome> {
        self.core.load()
    }

    fn load_terminal(&self) -> Option<ThreadOutcome> {
        self.core.load_terminal()
    }
}

pub(crate) struct ShutdownControllerV1 {
    #[cfg(unix)]
    signal_handle: AuthorityOnceLock<RuntimeSupervisorV1, signal_hook::iterator::Handle>,
    process_deadline: process_deadline::ProcessDeadlineRuntimeV1,
    publication: RuntimeShutdownPublication,
    stop_core: Arc<RuntimeStopCoreV1>,
    worker_outcomes: Box<[WorkerOutcomeSlot]>,
    supervisor_wake: Arc<SupervisorWakeSharedV1>,
    startup_wake: AuthorityOnceLock<RuntimeSupervisorV1, readiness::RuntimeReadinessWakeProducerV1>,
    audit_workers: WorkerAuditRegistry,
    control_wake: AuthorityOnceLock<WakeGeneration, PendingControlWakeProducerV1>,
}

impl ReviewedSynchronizationOwnerV1 for ShutdownControllerV1 {}

#[must_use = "fatal publisher capability must remain bound to its registered runtime owner"]
pub(crate) struct RuntimeOwnerFatalPublisherV1<Owner> {
    shutdown: Arc<ShutdownControllerV1>,
    _owner: std::marker::PhantomData<fn(Owner)>,
}

pub(crate) type RuntimeFatalPublisherV1 = RuntimeOwnerFatalPublisherV1<RuntimeOwnerV1>;

pub(crate) trait FatalOwnerCapabilityV1: Sized {
    fn publisher(
        core: &RuntimeShutdownPublication,
    ) -> FatalPublisherV1<'_, Self, RuntimeShutdownAtomic, RuntimeOutcomeStore, ThreadOutcome>;
}

impl FatalOwnerCapabilityV1 for RuntimeOwnerV1 {
    fn publisher(
        core: &RuntimeShutdownPublication,
    ) -> FatalPublisherV1<'_, Self, RuntimeShutdownAtomic, RuntimeOutcomeStore, ThreadOutcome> {
        core.runtime_fatal_publisher()
    }
}

impl FatalOwnerCapabilityV1 for SupervisorOwnerV1 {
    fn publisher(
        core: &RuntimeShutdownPublication,
    ) -> FatalPublisherV1<'_, Self, RuntimeShutdownAtomic, RuntimeOutcomeStore, ThreadOutcome> {
        core.supervisor_fatal_publisher()
    }
}

impl ShutdownControllerV1 {
    pub(crate) fn bootstrap_from_workspace(
        dimension: ShutdownWorkspaceDimensionV1,
    ) -> io::Result<(Arc<Self>, SupervisorWakeConsumerV1)> {
        Self::bootstrap_inner(dimension)
    }

    #[cfg(test)]
    pub(crate) fn bootstrap(
        thread_slots: usize,
    ) -> io::Result<(Arc<Self>, SupervisorWakeConsumerV1)> {
        Self::bootstrap_inner(ShutdownWorkspaceDimensionV1::for_test(thread_slots))
    }

    #[cfg(test)]
    pub(crate) fn new(thread_slots: usize) -> io::Result<Arc<Self>> {
        Self::bootstrap(thread_slots).map(|(shutdown, _events)| shutdown)
    }

    fn bootstrap_inner(
        dimension: ShutdownWorkspaceDimensionV1,
    ) -> io::Result<(Arc<Self>, SupervisorWakeConsumerV1)> {
        let capacity = dimension.into_capacity();
        let thread_slots = capacity.get();
        if thread_slots == 0 {
            return Err(io::Error::other(
                "shutdown supervision requires a main outcome slot",
            ));
        }
        let supervisor_wake = SupervisorWakeSharedV1::new();
        let worker_slots = thread_slots
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("shutdown supervision requires a main outcome slot"))?;
        let mut worker_outcomes = Vec::new();
        worker_outcomes
            .try_reserve_exact(worker_slots)
            .map_err(|_| io::Error::other("could not allocate supervised thread outcomes"))?;
        worker_outcomes.resize_with(worker_slots, WorkerOutcomeSlot::new);
        let shutdown = Arc::new(Self {
            process_deadline: process_deadline::ProcessDeadlineRuntimeV1::new(),
            publication: ShutdownPublicationV1::new(
                AuthorityAtomic::new_u64(SHUTDOWN_RUNNING, ShutdownPublication),
                AuthorityAtomic::new_u64(0, DiagnosticCounter),
                AuthorityOnceLock::new(),
            ),
            stop_core: Arc::new(RuntimeStopCoreV1::new()),
            worker_outcomes: worker_outcomes.into_boxed_slice(),
            supervisor_wake: clone_shared_owner(&supervisor_wake),
            startup_wake: AuthorityOnceLock::new(),
            audit_workers: WorkerAuditRegistry::from_workspace(capacity)?,
            control_wake: AuthorityOnceLock::new(),
            #[cfg(unix)]
            signal_handle: AuthorityOnceLock::new(),
        });
        Ok((
            shutdown,
            SupervisorWakeConsumerV1(SingleConsumerTransferV1::new(supervisor_wake)),
        ))
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn audit_worker_records_into(
        &self,
        expected: &[WorkerAuditIdentity],
        records: &mut Vec<AuditThreadRecord>,
    ) -> Result<(), WorkerAuditAggregationError> {
        self.audit_workers.aggregate_into(expected, records)
    }

    #[inline]
    pub(crate) fn is_requested(&self) -> bool {
        self.publication.is_requested()
    }

    pub(crate) fn stop_view(&self) -> RuntimeStopViewV1 {
        RuntimeStopViewV1 {
            core: clone_shared_owner(&self.stop_core),
        }
    }

    pub(crate) fn request_graceful(&self) {
        self.process_deadline.arm_before_publication();
        if !self.publication.request_graceful() {
            // A concurrent graceful or fatal publication already has authority.
        }
        self.notify_shutdown_changed();
    }

    pub(crate) fn request_signal(&self, observation: ObservedShutdownSignalV1) {
        self.process_deadline.arm_before_publication();
        if !self.publication.request_signal(observation) {
            // A concurrent graceful or fatal publication already has authority.
        }
        self.notify_shutdown_changed();
    }

    pub(crate) fn register_control_wake(
        &self,
        wake: PendingControlWakeProducerV1,
    ) -> io::Result<()> {
        self.control_wake
            .set(wake)
            .map_err(|_| io::Error::other("control-plane wake was registered twice"))
    }

    pub(crate) fn register_startup_wake(
        &self,
        wake: readiness::RuntimeReadinessWakeProducerV1,
    ) -> io::Result<()> {
        self.startup_wake
            .set(wake)
            .map_err(|_| io::Error::other("runtime-startup wake was registered twice"))
    }

    pub(crate) fn runtime_fatal_publisher(
        self: &Arc<Self>,
    ) -> RuntimeOwnerFatalPublisherV1<RuntimeOwnerV1> {
        self.owner_fatal_publisher()
    }

    fn supervisor_fatal_publisher(
        self: &Arc<Self>,
    ) -> RuntimeOwnerFatalPublisherV1<SupervisorOwnerV1> {
        self.owner_fatal_publisher()
    }

    fn owner_fatal_publisher<Owner>(self: &Arc<Self>) -> RuntimeOwnerFatalPublisherV1<Owner> {
        RuntimeOwnerFatalPublisherV1 {
            shutdown: clone_shared_owner(self),
            _owner: std::marker::PhantomData,
        }
    }

    fn finish_fatal_publication(&self, publication: FatalPublicationV1) {
        if !publication.primary_won && !publication.secondary_recorded {
            publish_process_fatal_static("fatal publication produced no terminal disposition");
        }
        self.notify_shutdown_changed();
    }

    fn publish_thread_panic_abandonment(source: PanicAbandonmentTerminationSourceV1<'_, '_>) {
        let shutdown = source.source.shutdown;
        shutdown.process_deadline.arm_before_publication();
        let slot = source.source.slot;
        let role = source.source.role;
        if shutdown.worker_outcome(slot).is_none() {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(3));
            return;
        };
        let panic_message = match role {
            ThreadRole::ClientWorker => "supervised client worker panicked",
            ThreadRole::UpstreamWorker => "supervised upstream worker panicked",
            ThreadRole::DiagnosticPrinter => "supervised diagnostic printer panicked",
            ThreadRole::Watchdog => "supervised watchdog panicked",
            ThreadRole::StatsPrinter => "supervised stats printer panicked",
            ThreadRole::ControlPlane => "supervised control plane panicked",
            ThreadRole::TopologyPreparation => "supervised topology preparation panicked",
            #[cfg(unix)]
            ThreadRole::SignalHandler => "supervised signal handler panicked",
        };
        let evidence = BoundThreadTerminalCauseV1 {
            outcome: ThreadOutcome::Panicked(BoundedFailureMessage::from_static(panic_message)),
            cleanup: WorkerCleanup::none(),
        };
        if let Ok(abandonment) =
            WorkerStartedGenerationSourceV1::bind_worker_termination(source, evidence).publish()
        {
            abandonment.publish_fixed_abandonment();
        } else {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(5));
        }
        // This function is reachable from `PanicTerminalGuardV1::drop`.  The
        // wake is a preallocated atomic publication plus `Thread::unpark`;
        // normal resource cleanup remains owned by consuming terminal paths.
        shutdown.notify_thread_terminal();
    }

    fn notify_shutdown_changed(&self) {
        #[cfg(unix)]
        if let Some(handle) = self.signal_handle.get() {
            handle.close();
        }
        self.stop_core.publish_requested();
        #[cfg(not(test))]
        {
            PROCESS_SHUTDOWN_REQUESTED.publish_requested();
        }
        self.supervisor_wake.notify();
        if let Some(wake) = self.startup_wake.get() {
            wake.notify_all();
        }
        if let Some(wake) = self.control_wake.get() {
            wake.notify();
        }
    }

    fn notify_thread_terminal(&self) {
        self.supervisor_wake.notify();
    }

    fn valid_worker_owner(&self, requested: usize) -> usize {
        if self.worker_outcome(requested).is_some() {
            return requested;
        }
        fatal_invariant_or_shutdown(format_args!(
            "worker termination selected an unavailable outcome slot"
        ))
    }

    fn worker_outcome(&self, slot: usize) -> Option<&WorkerOutcomeSlot> {
        slot.checked_sub(1)
            .and_then(|index| self.worker_outcomes.get(index))
    }

    fn has_worker_slot(&self, slot: usize) -> bool {
        self.worker_outcome(slot).is_some()
    }

    #[cfg(test)]
    pub(crate) fn outcome(&self, slot: usize) -> Option<ThreadOutcome> {
        if slot == 0 {
            self.publication.first_cause()
        } else {
            self.worker_outcome(slot).and_then(WorkerOutcomeSlot::load)
        }
    }

    fn terminal_outcome(&self, slot: usize) -> Option<ThreadOutcome> {
        self.worker_outcome(slot)
            .and_then(WorkerOutcomeSlot::load_terminal)
    }

    #[cfg(test)]
    pub(crate) fn terminal_outcome_for_test(&self, slot: usize) -> Option<ThreadOutcome> {
        self.terminal_outcome(slot)
    }

    #[cfg(test)]
    fn secondary_failure_count(&self) -> usize {
        usize::try_from(self.publication.secondary_failure_count()).unwrap_or(usize::MAX)
    }

    pub(crate) fn begin_supervision(&self) -> Option<ShutdownSupervisionV1<'_>> {
        #[cfg(unix)]
        if self.is_requested()
            && let Some(handle) = self.signal_handle.get()
        {
            handle.close();
        }
        self.publication
            .begin_supervision()
            .map(|transaction| ShutdownSupervisionV1 { transaction })
    }

    #[cfg(test)]
    pub(crate) fn exit_status(&self) -> Option<i32> {
        decode_exit_status(self.publication.state_snapshot())
    }

    #[cfg(test)]
    pub(crate) fn fatal_owner_ordinal(&self) -> Option<u64> {
        self.publication.fatal_owner_value()
    }

    pub(crate) fn primary_fatal_outcome(&self) -> Option<ThreadOutcome> {
        self.publication.first_cause()
    }

    pub(crate) fn wait_for_change(&self) {
        self.supervisor_wake.begin_drain();
        if self.is_requested() || emergency_failure_code() != 0 {
            return;
        }
        self.supervisor_wake.wait();
    }
}

impl runtime_stop_source_sealed::Sealed for ShutdownControllerV1 {}

impl RuntimeStopSourceV1 for ShutdownControllerV1 {
    #[inline]
    fn is_requested(&self) -> bool {
        ShutdownControllerV1::is_requested(self)
    }

    #[inline]
    fn observe_requested(&self) -> Option<ObservedRuntimeStopV1> {
        self.stop_core.observe_requested()
    }
}

impl<T> runtime_stop_source_sealed::Sealed for Arc<T> where T: RuntimeStopSourceV1 + ?Sized {}

impl<T> RuntimeStopSourceV1 for Arc<T>
where
    T: RuntimeStopSourceV1 + ?Sized,
{
    #[inline]
    fn is_requested(&self) -> bool {
        self.as_ref().is_requested()
    }

    #[inline]
    fn observe_requested(&self) -> Option<ObservedRuntimeStopV1> {
        self.as_ref().observe_requested()
    }
}

impl<Owner: FatalOwnerCapabilityV1> RuntimeOwnerFatalPublisherV1<Owner> {
    pub(crate) fn publish_failure_message(&self, message: std::fmt::Arguments<'_>) {
        self.shutdown.process_deadline.arm_before_publication();
        let Some(scope) = begin_fatal_publication_scope() else {
            return;
        };
        let publication =
            Owner::publisher(&self.shutdown.publication).publish(RuntimeFailure::fatal(message));
        scope.terminal_release();
        self.shutdown.finish_fatal_publication(publication);
    }

    pub(crate) fn publish_failure_static(&self, message: &'static str) {
        self.publish_failure_message(format_args!("{message}"));
    }

    fn publish_panic(&self, report: BoundedFailureMessage) {
        self.shutdown.process_deadline.arm_before_publication();
        let Some(scope) = begin_fatal_publication_scope() else {
            return;
        };
        let publication = Owner::publisher(&self.shutdown.publication).publish(report);
        scope.terminal_release();
        self.shutdown.finish_fatal_publication(publication);
    }

    pub(crate) fn publish_emergency(&self, emergency_code: u64) {
        self.publish_failure_message(format_args!(
            "{}",
            crate::authority::emergency_failure_report(emergency_code)
        ));
    }
}

mod process_deadline;
mod process_finality;
pub(crate) use process_deadline::JoinedRuntimeEvidenceV1;
#[cfg(test)]
pub(crate) use process_deadline::exit_retired_runtime;
#[cfg(all(test, not(loom)))]
pub(crate) use process_deadline::process_deadline_fault_reached_for_test;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use process_deadline::{ModeledRetirementCompletionV1, modeled_retirement_deadline_v1};
use process_finality::{begin_fatal_publication_scope, decode_exit_status, stop_poisoned_thread};
pub(crate) use process_finality::{
    fatal_invariant_or_shutdown, fatal_invariant_or_shutdown_static, immediate_exit,
    process_shutdown_requested, register_shutdown_controller,
};

struct SupervisedThread {
    slot: usize,
    role: ThreadRole,
    handle: Option<JoinHandle<crate::app_runtime::ReturnedWorkerResourcesV1>>,
}

#[must_use]
pub(crate) struct ThreadSupervisorV1 {
    process_deadline: std::mem::ManuallyDrop<Option<process_deadline::ProcessDeadlineGuardV1>>,
    shutdown: std::mem::ManuallyDrop<Arc<ShutdownControllerV1>>,
    fatal_publisher: std::mem::ManuallyDrop<RuntimeOwnerFatalPublisherV1<SupervisorOwnerV1>>,
    wake: std::mem::ManuallyDrop<Arc<SupervisorWakeSharedV1>>,
    threads: std::mem::ManuallyDrop<Vec<SupervisedThread>>,
    startup_transfers: std::mem::ManuallyDrop<Box<[Arc<supervisor::StartupTaskTransferV1>]>>,
    never_started_cancellations:
        std::mem::ManuallyDrop<Vec<supervisor::NeverStartedTaskCancellationReceiptV1>>,
    next_slot: usize,
    expected_audit_workers: std::mem::ManuallyDrop<Vec<WorkerAuditIdentity>>,
    #[cfg(any(test, feature = "authority-audit"))]
    audit_records: std::mem::ManuallyDrop<Vec<AuditThreadRecord>>,
    deferred_observability: std::mem::ManuallyDrop<Option<SupervisorDiagnosticsV1>>,
    #[cfg(test)]
    reject_next_os_spawn: bool,
    #[cfg(test)]
    panic_after_os_spawn_before_publish: bool,
}

mod panic_boundary;
mod readiness;
mod supervisor;
mod supervisor_workspace;
pub(crate) use panic_boundary::PanicTerminalGuardV1;
#[cfg(test)]
#[cfg(not(loom))]
pub(crate) use readiness::ControlPlaneReadyV1;
pub(crate) use readiness::readiness_workspace_bytes_v1;
pub(crate) use readiness::{
    ControlPlaneBootstrapTokenV1, ReadyWorkerV1, RuntimeConstructedV1, RuntimeServingV1,
    WorkerBootstrapTokenV1,
};
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use supervisor::publish_upstream_startup_failure_for_test;
#[cfg(test)]
pub(crate) use supervisor::terminalize_client_worker_stats_for_test;
pub(crate) use supervisor_workspace::{shutdown_workspace_bytes_v1, supervisor_inventory_bytes_v1};

#[cfg(test)]
mod tests;
