#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::AtomicBoolAuthority;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::LoomAtomicBool;
use crate::atomic_core::{AtomicU8Authority, AtomicU64Authority, AtomicU64Value};
use crate::authority::AuthorityOnceLock;
use crate::authority::AuthoritySpec;
use crate::authority::ReviewedSynchronizationBorrowV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::runtime_support::BoundedFailureMessage;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::ThreadOutcome;
use crate::runtime_support::ThreadOutcome::Failed;
use crate::runtime_support::ThreadOutcome::Panicked;
use crate::runtime_support::WorkerCleanup;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

pub(crate) mod signal_observation;

pub(crate) const SHUTDOWN_KIND_MASK: u64 = 0b11;
pub(crate) const SHUTDOWN_RUNNING: u64 = 0;
pub(crate) const SHUTDOWN_GRACEFUL: u64 = 1;
pub(crate) const SHUTDOWN_FATAL_PUBLISHING: u64 = 2;
pub(crate) const SHUTDOWN_FATAL_PUBLISHED: u64 = 3;
pub(crate) const SHUTDOWN_VALUE_SHIFT: u32 = 2;

const OUTCOME_EMPTY: u8 = 0;
const OUTCOME_CAUSE_READY_RUNNING_CLEANUP: u8 = 1;
const OUTCOME_CLEANUP_CLAIMED: u8 = 2;
const OUTCOME_TERMINAL_READY: u8 = 3;

#[cfg(any(all(test, loom), all(test, miri)))]
fn copied_outcome_from_lock<Outcome, Guard, Error>(locked: Result<Guard, Error>) -> Option<Outcome>
where
    Outcome: Copy,
    Guard: std::ops::Deref<Target = Option<Outcome>>,
{
    locked.ok().and_then(|stored| *stored)
}

#[must_use]
pub(crate) enum WorkerTerminationCleanupV1 {
    Runtime(WorkerCleanup),
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Modeled(Option<loom::sync::Arc<LoomAtomicBool>>),
    #[cfg(test)]
    RetentionProbe(std::sync::Arc<()>),
    #[cfg(all(test, miri))]
    MiriRetentionProbe(&'static std::sync::atomic::AtomicUsize),
}

impl WorkerTerminationCleanupV1 {
    fn execute(self) {
        match self {
            Self::Runtime(cleanup) => cleanup.run(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            Self::Modeled(completed) => {
                if let Some(completed) = completed {
                    completed.store_release(true);
                }
            }
            #[cfg(test)]
            Self::RetentionProbe(owner) => drop(owner),
            #[cfg(all(test, miri))]
            Self::MiriRetentionProbe(releases) => {
                releases.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
impl WorkerTerminationCleanupV1 {
    #[cfg(loom)]
    pub(crate) const fn none() -> Self {
        Self::Modeled(None)
    }

    #[cfg(loom)]
    pub(crate) const fn recording(completed: loom::sync::Arc<LoomAtomicBool>) -> Self {
        Self::Modeled(Some(completed))
    }

    pub(crate) const fn retention_probe(owner: std::sync::Arc<()>) -> Self {
        Self::RetentionProbe(owner)
    }

    #[cfg(miri)]
    pub(crate) const fn miri_retention_probe(
        releases: &'static std::sync::atomic::AtomicUsize,
    ) -> Self {
        Self::MiriRetentionProbe(releases)
    }
}

#[cfg(all(test, not(loom)))]
mod allocation_tests;

#[cfg(all(test, miri))]
mod miri_owner_tests;

#[must_use = "supervision must be completed through this origin-bound transaction"]
pub(crate) struct ShutdownSupervisionTransactionV1<'core, State, Store, Outcome> {
    core: &'core ShutdownPublicationV1<State, Store, Outcome>,
    observed_state: u64,
}

impl<State, Store, Outcome> ReviewedSynchronizationBorrowV1
    for ShutdownSupervisionTransactionV1<'_, State, Store, Outcome>
{
}

pub(crate) trait EmergencyFailureSource {
    fn load_acquire(&self) -> u64;
}

impl<T: EmergencyFailureSource + ?Sized> EmergencyFailureSource for &T {
    fn load_acquire(&self) -> u64 {
        (*self).load_acquire()
    }
}

pub(crate) enum WorkerOutcomeRole {}
pub(crate) enum RuntimeOwnerV1 {}
pub(crate) enum SupervisorOwnerV1 {}
#[cfg(all(test, loom))]
pub(crate) enum ModeledFatalOwnerV1<const OWNER: u64> {}

pub(crate) mod worker_terminal_evidence_seal {
    pub(crate) trait Sealed {}
}

/// Closed bridge from a role body's exact terminal evidence into publication.
/// Implementations are fixed in this module so publication cannot be driven by
/// a caller-selected outcome or cleanup token.
pub(crate) trait WorkerRunTerminalEvidenceV1<Outcome>:
    worker_terminal_evidence_seal::Sealed
{
    fn outcome(&self) -> Outcome;
    fn into_cleanup(self) -> WorkerTerminationCleanupV1;
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use]
struct ModeledWorkerRunTerminalEvidenceV1 {
    outcome: u8,
    cleanup: WorkerTerminationCleanupV1,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ModeledWorkerRunTerminalEvidenceV1 {
    const fn new(outcome: u8, cleanup: WorkerTerminationCleanupV1) -> Self {
        Self { outcome, cleanup }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl worker_terminal_evidence_seal::Sealed for ModeledWorkerRunTerminalEvidenceV1 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl WorkerRunTerminalEvidenceV1<u8> for ModeledWorkerRunTerminalEvidenceV1 {
    fn outcome(&self) -> u8 {
        self.outcome
    }

    fn into_cleanup(self) -> WorkerTerminationCleanupV1 {
        self.cleanup
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerTerminationError {
    OutcomeAlreadyPublished,
    CleanupOwnershipLost,
}

#[derive(Clone, Copy)]
enum WorkerFatalPublicationOrderV1 {
    ExactSlotFirst,
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    WeakenedGlobalFirst,
}

#[must_use = "worker cleanup must be completed through this origin-bound transaction"]
pub(crate) struct WorkerTerminationTransactionV1<'core, State: AtomicU8Authority, Store, Outcome> {
    core: &'core ThreadOutcomePublicationV1<State, Store, Outcome, WorkerOutcomeRole>,
    fatal: Option<FatalPublicationV1>,
    cleanup: Option<ManuallyDrop<WorkerTerminationCleanupV1>>,
    armed: bool,
}

/// Exact worker destination, emergency source, and body-produced completion
/// bound before any terminal state is published.  Its only publication entry
/// consumes the complete owner and accepts no caller-selected result.
#[must_use = "bound worker termination must publish or retain its exact resources"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundWorkerTerminationPublicationV1<
    'core,
    'slot,
    State,
    Store,
    Outcome,
    SlotState: AtomicU8Authority,
    SlotStore,
    Emergency,
    Evidence,
> {
    core: &'core ShutdownPublicationV1<State, Store, Outcome>,
    slot: &'slot ThreadOutcomePublicationV1<SlotState, SlotStore, Outcome, WorkerOutcomeRole>,
    emergency_source: Emergency,
    evidence: Option<ManuallyDrop<Evidence>>,
    fatal_owner: FatalOwnerIdentityV1,
    armed: bool,
}

impl<'core, 'slot, State, Store, Outcome, SlotState, SlotStore, Emergency, Evidence>
    BoundWorkerTerminationPublicationV1<
        'core,
        'slot,
        State,
        Store,
        Outcome,
        SlotState,
        SlotStore,
        Emergency,
        Evidence,
    >
where
    State: AtomicU64Authority + AtomicU64Value,
    Store: OutcomeStore<Outcome>,
    SlotState: AtomicU8Authority,
    SlotStore: OutcomeStore<Outcome>,
    Outcome: WorkerTerminalOutcomeV1,
    Emergency: EmergencyFailureSource,
    Evidence: WorkerRunTerminalEvidenceV1<Outcome>,
{
    pub(crate) fn publish(
        self,
    ) -> Result<
        WorkerTerminationTransactionV1<'slot, SlotState, SlotStore, Outcome>,
        WorkerTerminationError,
    > {
        self.publish_ordered(WorkerFatalPublicationOrderV1::ExactSlotFirst)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn publish_global_first_for_negative_control(
        self,
    ) -> Result<
        WorkerTerminationTransactionV1<'slot, SlotState, SlotStore, Outcome>,
        WorkerTerminationError,
    > {
        self.publish_ordered(WorkerFatalPublicationOrderV1::WeakenedGlobalFirst)
    }

    fn publish_ordered(
        mut self,
        order: WorkerFatalPublicationOrderV1,
    ) -> Result<
        WorkerTerminationTransactionV1<'slot, SlotState, SlotStore, Outcome>,
        WorkerTerminationError,
    > {
        let evidence = self.evidence.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound worker termination lost its body completion")
        });
        let run_outcome = evidence.outcome();
        let first_emergency = self.emergency_source.load_acquire();
        let shutdown_state = self.core.raw_state();
        let final_emergency = if first_emergency == 0 && !run_outcome.is_failure() {
            self.emergency_source.load_acquire()
        } else {
            first_emergency
        };
        let selected = if final_emergency != 0 {
            Some(Outcome::authority_emergency())
        } else if run_outcome.is_failure() {
            Some(run_outcome)
        } else {
            (shutdown_state & SHUTDOWN_KIND_MASK == SHUTDOWN_RUNNING).then(Outcome::unexpected_exit)
        };

        let fatal = if let Some(outcome) = selected {
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            let weakened_fatal =
                matches!(order, WorkerFatalPublicationOrderV1::WeakenedGlobalFirst)
                    .then(|| self.core.publish_fatal(outcome, self.fatal_owner));
            self.slot
                .outcome
                .install(OutcomePublicationV1::new(outcome))
                .map_err(|_| WorkerTerminationError::OutcomeAlreadyPublished)?;
            self.slot
                .state
                .store_release(OUTCOME_CAUSE_READY_RUNNING_CLEANUP);
            if self
                .slot
                .state
                .compare_acqrel(OUTCOME_CAUSE_READY_RUNNING_CLEANUP, OUTCOME_CLEANUP_CLAIMED)
                .is_err()
            {
                return Err(WorkerTerminationError::CleanupOwnershipLost);
            }
            // The exact worker slot must accept and claim its cause before it
            // may compete for the process-global fatal publication. Otherwise
            // a stale/rejected slot can poison the global first cause without
            // ever becoming terminally observable at its own destination.
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            let fatal = weakened_fatal
                .unwrap_or_else(|| self.core.publish_fatal(outcome, self.fatal_owner));
            #[cfg(not(all(test, loom, not(miri), not(target_env = "musl"))))]
            let fatal = {
                let _ = order;
                self.core.publish_fatal(outcome, self.fatal_owner)
            };
            Some(fatal)
        } else {
            self.slot
                .outcome
                .install(OutcomePublicationV1::new(Outcome::completed()))
                .map_err(|_| WorkerTerminationError::OutcomeAlreadyPublished)?;
            self.slot
                .state
                .compare_acqrel(OUTCOME_EMPTY, OUTCOME_CLEANUP_CLAIMED)
                .map_err(|_| WorkerTerminationError::CleanupOwnershipLost)?;
            None
        };
        let evidence = self.evidence.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("published worker termination lost its body cleanup")
        });
        let cleanup = ManuallyDrop::into_inner(evidence).into_cleanup();
        self.armed = false;
        Ok(WorkerTerminationTransactionV1 {
            core: self.slot,
            fatal,
            cleanup: Some(ManuallyDrop::new(cleanup)),
            armed: true,
        })
    }
}

impl<State, Store, Outcome, SlotState, SlotStore, Emergency, Evidence> Drop
    for BoundWorkerTerminationPublicationV1<
        '_,
        '_,
        State,
        Store,
        Outcome,
        SlotState,
        SlotStore,
        Emergency,
        Evidence,
    >
where
    SlotState: AtomicU8Authority,
{
    #[doc = "pkthere-allocation-owner|bound-worker-termination-publication-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(13));
        }
    }
}

pub(crate) mod worker_started_generation_seal {
    pub(crate) trait Sealed {}
}

/// Sealed source consumed from one lexical started-generation guard.  It is
/// the only production authority that can bind a worker terminal destination.
pub(crate) trait WorkerStartedGenerationSourceV1<
    'core,
    'slot,
    State,
    Store,
    Outcome,
    SlotState: AtomicU8Authority,
    SlotStore,
    Emergency,
>: worker_started_generation_seal::Sealed
{
    fn publication_core(&self) -> &'core ShutdownPublicationV1<State, Store, Outcome>;

    fn outcome_slot(
        &self,
    ) -> &'slot ThreadOutcomePublicationV1<SlotState, SlotStore, Outcome, WorkerOutcomeRole>;

    fn emergency_source(&self) -> Emergency;

    fn fatal_owner(&self) -> FatalOwnerIdentityV1;

    fn bind_worker_termination<Evidence>(
        self,
        evidence: Evidence,
    ) -> BoundWorkerTerminationPublicationV1<
        'core,
        'slot,
        State,
        Store,
        Outcome,
        SlotState,
        SlotStore,
        Emergency,
        Evidence,
    >
    where
        Self: Sized,
    {
        let core = self.publication_core();
        let slot = self.outcome_slot();
        let emergency_source = self.emergency_source();
        let fatal_owner = self.fatal_owner();
        BoundWorkerTerminationPublicationV1 {
            core,
            slot,
            emergency_source,
            evidence: Some(ManuallyDrop::new(evidence)),
            fatal_owner,
            armed: true,
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct PanicTerminalGuardV1<'state, State: AtomicU8Authority> {
    state: &'state State,
    armed: bool,
}

impl<State: AtomicU8Authority> PanicTerminalGuardV1<'_, State> {
    fn publish(mut self) -> bool {
        let published = self
            .state
            .compare_release(OUTCOME_CLEANUP_CLAIMED, OUTCOME_TERMINAL_READY)
            .is_ok();
        self.armed = false;
        published
    }
}

impl<State: AtomicU8Authority> Drop for PanicTerminalGuardV1<'_, State> {
    #[doc = "pkthere-allocation-owner|panic-terminal-guard-v1|drop"]
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(not(test))]
        latch_emergency_failure_code(runtime_fatal_emergency_failure_code(9));
        if self
            .state
            .compare_release(OUTCOME_CLEANUP_CLAIMED, OUTCOME_TERMINAL_READY)
            .is_err()
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(11));
        }
    }
}

pub(crate) trait WorkerTerminalOutcomeV1: Copy {
    fn is_failure(self) -> bool;
    fn completed() -> Self;
    fn unexpected_exit() -> Self;
    fn authority_emergency() -> Self;
}

impl<State, Store, Outcome> WorkerTerminationTransactionV1<'_, State, Store, Outcome>
where
    State: AtomicU8Authority,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    pub(crate) const fn fatal(&self) -> Option<FatalPublicationV1> {
        self.fatal
    }

    /// Consumes the exact transaction into its fixed armed-Drop terminal.
    /// This deliberately skips normal cleanup; Drop retains that resource and
    /// publishes only the preallocated terminal-ready state.
    pub(crate) fn publish_fixed_abandonment(self) {}

    /// Runs the cleanup resource moved into this transaction before publishing
    /// terminal readiness. No caller-supplied operation can enter this phase.
    pub(crate) fn complete(mut self) -> bool {
        let cleanup = self.cleanup.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("worker termination lost its exact cleanup permit")
        });
        self.armed = false;
        let terminal = PanicTerminalGuardV1 {
            state: &self.core.state,
            armed: true,
        };
        ManuallyDrop::into_inner(cleanup).execute();
        terminal.publish()
    }
}

impl<State, Store, Outcome> Drop for WorkerTerminationTransactionV1<'_, State, Store, Outcome>
where
    State: AtomicU8Authority,
{
    #[doc = "pkthere-allocation-owner|worker-termination-transaction-v1|drop"]
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // No cleanup protocol is invoked on abandonment. The production token
        // is inert; Drop publishes only fixed preallocated terminal evidence.
        #[cfg(not(test))]
        latch_emergency_failure_code(runtime_fatal_emergency_failure_code(10));
        if self
            .core
            .state
            .compare_release(OUTCOME_CLEANUP_CLAIMED, OUTCOME_TERMINAL_READY)
            .is_err()
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(12));
        }
    }
}

mod outcome_store_seal {
    pub trait Sealed {}
}

/// A terminal outcome selected inside the publication core. The payload is
/// intentionally inaccessible outside this module.
#[must_use = "sealed terminal publication evidence must be installed or retained"]
pub(crate) struct OutcomePublicationV1<Outcome>(Outcome);

impl<Outcome> OutcomePublicationV1<Outcome> {
    fn new(outcome: Outcome) -> Self {
        Self(outcome)
    }

    fn into_outcome(self) -> Outcome {
        self.0
    }
}

pub(crate) trait OutcomeStore<Outcome: Copy>: outcome_store_seal::Sealed {
    fn install(
        &self,
        publication: OutcomePublicationV1<Outcome>,
    ) -> Result<(), OutcomePublicationV1<Outcome>>;
    fn load(&self) -> Option<Outcome>;
}

impl<Tag, Outcome> outcome_store_seal::Sealed for AuthorityOnceLock<Tag, Outcome>
where
    Tag: AuthoritySpec,
    Outcome: Copy,
{
}

impl<Tag, Outcome> OutcomeStore<Outcome> for AuthorityOnceLock<Tag, Outcome>
where
    Tag: AuthoritySpec,
    Outcome: Copy,
{
    fn install(
        &self,
        publication: OutcomePublicationV1<Outcome>,
    ) -> Result<(), OutcomePublicationV1<Outcome>> {
        self.set(publication.into_outcome())
            .map_err(OutcomePublicationV1::new)
    }

    fn load(&self) -> Option<Outcome> {
        self.get().copied()
    }
}

#[must_use = "thread outcome publication storage must remain owned through terminal observation"]
pub(crate) struct ThreadOutcomePublicationV1<State, Store, Outcome, Role> {
    state: State,
    outcome: Store,
    _outcome: std::marker::PhantomData<fn(Outcome, Role)>,
}

impl<State, Store, Outcome, Role> ThreadOutcomePublicationV1<State, Store, Outcome, Role>
where
    State: AtomicU8Authority,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    const fn new(state: State, outcome: Store) -> Self {
        Self {
            state,
            outcome,
            _outcome: std::marker::PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn load(&self) -> Option<Outcome> {
        (self.state.load_acquire() != OUTCOME_EMPTY)
            .then(|| self.outcome.load())
            .flatten()
    }

    pub(crate) fn load_terminal(&self) -> Option<Outcome> {
        (self.state.load_acquire() == OUTCOME_TERMINAL_READY)
            .then(|| self.outcome.load())
            .flatten()
    }
}

impl<State, Store, Outcome> ThreadOutcomePublicationV1<State, Store, Outcome, WorkerOutcomeRole>
where
    State: AtomicU8Authority,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    pub(crate) const fn new_worker(state: State, outcome: Store) -> Self {
        Self::new(state, outcome)
    }
}

#[must_use = "shutdown publication storage must remain owned through process finality"]
#[doc = "pkthere-semantic-classification|terminal-state-store"]
pub(crate) struct ShutdownPublicationV1<State, Store, Outcome> {
    state: State,
    secondary_count: State,
    first_cause: Store,
    _outcome: std::marker::PhantomData<fn(Outcome)>,
}

#[derive(Clone, Copy)]
#[must_use = "fatal publication ownership must stay typed"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct FatalOwnerIdentityV1(u64);

impl FatalOwnerIdentityV1 {
    pub(crate) const fn runtime() -> Self {
        Self(1 << SHUTDOWN_VALUE_SHIFT)
    }

    pub(crate) const fn supervisor() -> Self {
        Self(2 << SHUTDOWN_VALUE_SHIFT)
    }

    pub(crate) const fn worker(slot: usize) -> Self {
        Self(((slot as u64) + 3) << SHUTDOWN_VALUE_SHIFT)
    }

    #[cfg(all(test, loom))]
    const fn modeled<const OWNER: u64>() -> Self {
        Self(OWNER << SHUTDOWN_VALUE_SHIFT)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "fatal publication disposition must wake the shutdown observer"]
pub(crate) struct FatalPublicationV1 {
    pub(crate) primary_won: bool,
    pub(crate) secondary_recorded: bool,
}

#[must_use = "fatal publication capability must remain bound to its registered owner"]
pub(crate) struct FatalPublisherV1<'core, Owner, State, Store, Outcome> {
    core: &'core ShutdownPublicationV1<State, Store, Outcome>,
    fatal_owner: FatalOwnerIdentityV1,
    _owner: std::marker::PhantomData<fn(Owner)>,
}

mod fatal_cause_seal {
    pub trait Sealed {}
}

/// A causal input accepted by the fatal-publication core. Implementations are
/// sealed here so a caller cannot manufacture a terminal `Outcome` and ask
/// the publisher to install it.
pub(crate) trait FatalCausalEvidenceV1<Outcome>: fatal_cause_seal::Sealed {
    fn into_terminal_outcome(self) -> Outcome;
}

impl fatal_cause_seal::Sealed for RuntimeFailure {}

impl FatalCausalEvidenceV1<ThreadOutcome> for RuntimeFailure {
    fn into_terminal_outcome(self) -> ThreadOutcome {
        Failed(self)
    }
}

impl fatal_cause_seal::Sealed for BoundedFailureMessage {}

impl FatalCausalEvidenceV1<ThreadOutcome> for BoundedFailureMessage {
    fn into_terminal_outcome(self) -> ThreadOutcome {
        Panicked(self)
    }
}

impl<State, Store, Outcome> ShutdownPublicationV1<State, Store, Outcome>
where
    State: AtomicU64Authority + AtomicU64Value,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    pub(crate) const fn new(state: State, secondary_count: State, first_cause: Store) -> Self {
        Self {
            state,
            secondary_count,
            first_cause,
            _outcome: std::marker::PhantomData,
        }
    }

    fn raw_state(&self) -> u64 {
        AtomicU64Authority::load_acquire(&self.state)
    }

    pub(crate) fn is_requested(&self) -> bool {
        self.raw_state() & SHUTDOWN_KIND_MASK != SHUTDOWN_RUNNING
    }

    #[cfg(test)]
    pub(crate) fn state_snapshot(&self) -> u64 {
        self.raw_state()
    }

    pub(crate) fn fatal_owner_value(&self) -> Option<u64> {
        let state = self.raw_state();
        matches!(
            state & SHUTDOWN_KIND_MASK,
            SHUTDOWN_FATAL_PUBLISHING | SHUTDOWN_FATAL_PUBLISHED
        )
        .then_some(state >> SHUTDOWN_VALUE_SHIFT)
    }

    pub(crate) fn first_cause(&self) -> Option<Outcome> {
        self.fatal_owner_value()
            .and_then(|_| self.first_cause.load())
    }

    #[cfg(test)]
    pub(crate) fn secondary_failure_count(&self) -> u64 {
        AtomicU64Value::load_acquire(&self.secondary_count)
    }

    /// Requests normal graceful completion. The terminal status is fixed by
    /// this causal operation and cannot be selected by its caller.
    pub(crate) fn request_graceful(&self) -> bool {
        let encoded = SHUTDOWN_GRACEFUL;
        self.state.compare_acqrel(SHUTDOWN_RUNNING, encoded).is_ok()
    }

    pub(crate) fn begin_supervision(
        &self,
    ) -> Option<ShutdownSupervisionTransactionV1<'_, State, Store, Outcome>> {
        let observed_state = self.raw_state();
        (observed_state & SHUTDOWN_KIND_MASK != SHUTDOWN_RUNNING).then_some(
            ShutdownSupervisionTransactionV1 {
                core: self,
                observed_state,
            },
        )
    }

    pub(crate) fn runtime_fatal_publisher(
        &self,
    ) -> FatalPublisherV1<'_, RuntimeOwnerV1, State, Store, Outcome> {
        FatalPublisherV1 {
            core: self,
            fatal_owner: FatalOwnerIdentityV1::runtime(),
            _owner: std::marker::PhantomData,
        }
    }

    pub(crate) fn supervisor_fatal_publisher(
        &self,
    ) -> FatalPublisherV1<'_, SupervisorOwnerV1, State, Store, Outcome> {
        FatalPublisherV1 {
            core: self,
            fatal_owner: FatalOwnerIdentityV1::supervisor(),
            _owner: std::marker::PhantomData,
        }
    }

    #[cfg(all(test, loom))]
    fn modeled_fatal_publisher<const OWNER: u64>(
        &self,
    ) -> FatalPublisherV1<'_, ModeledFatalOwnerV1<OWNER>, State, Store, Outcome> {
        FatalPublisherV1 {
            core: self,
            fatal_owner: FatalOwnerIdentityV1::modeled::<OWNER>(),
            _owner: std::marker::PhantomData,
        }
    }

    fn publish_fatal(
        &self,
        outcome: Outcome,
        fatal_owner: FatalOwnerIdentityV1,
    ) -> FatalPublicationV1 {
        let primary_won = if self
            .first_cause
            .install(OutcomePublicationV1::new(outcome))
            .is_ok()
        {
            self.publish_fatal_owner(fatal_owner)
        } else {
            false
        };
        let secondary_recorded = !primary_won && self.increment_secondary_count();
        FatalPublicationV1 {
            primary_won,
            secondary_recorded,
        }
    }

    fn increment_secondary_count(&self) -> bool {
        loop {
            let current = AtomicU64Value::load_acquire(&self.secondary_count);
            let Some(next) = current.checked_add(1) else {
                return false;
            };
            if self.secondary_count.compare_acqrel(current, next).is_ok() {
                return true;
            }
        }
    }

    fn publish_fatal_owner(&self, fatal_owner: FatalOwnerIdentityV1) -> bool {
        let publishing = SHUTDOWN_FATAL_PUBLISHING | fatal_owner.0;
        let published = SHUTDOWN_FATAL_PUBLISHED | fatal_owner.0;
        loop {
            let current = AtomicU64Authority::load_acquire(&self.state);
            match current & SHUTDOWN_KIND_MASK {
                SHUTDOWN_FATAL_PUBLISHING | SHUTDOWN_FATAL_PUBLISHED => return false,
                SHUTDOWN_RUNNING | SHUTDOWN_GRACEFUL => {
                    if self.state.compare_acqrel(current, publishing).is_ok() {
                        self.state.store_release(published);
                        return true;
                    }
                }
                _ => return false,
            }
        }
    }
}

impl<'core, Owner, State, Store, Outcome> FatalPublisherV1<'core, Owner, State, Store, Outcome>
where
    State: AtomicU64Authority + AtomicU64Value,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    pub(crate) fn publish<Cause>(self, cause: Cause) -> FatalPublicationV1
    where
        Cause: FatalCausalEvidenceV1<Outcome>,
    {
        self.core
            .publish_fatal(cause.into_terminal_outcome(), self.fatal_owner)
    }
}

impl<State, Store, Outcome> ShutdownSupervisionTransactionV1<'_, State, Store, Outcome>
where
    State: AtomicU64Authority + AtomicU64Value,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    /// Acquires the final shutdown state after the exact supervisor owner has
    /// completed outside this low-level publication core.
    pub(crate) fn complete(self) -> u64 {
        let final_state = self.core.raw_state();
        if final_state & SHUTDOWN_KIND_MASK == SHUTDOWN_RUNNING {
            self.observed_state
        } else {
            final_state
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) mod loom_tests;
