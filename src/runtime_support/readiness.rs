use super::{RuntimeFailure, RuntimeStopSourceV1};
use crate::app_runtime::ReadinessWorkspaceDimensionV1;
use crate::atomic_core::AtomicU8Authority;
use crate::atomic_core::PendingWakeCoreV1;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::OperationId::AllowedShutdownWait;
use crate::authority::audited_operation;
use crate::authority::clone_shared_owner;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_ready;
use crate::authority::tags::RuntimeSupervisorV1;
use crate::authority::{AuditDirection, WorkerAuditIdentity};
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::InitializedWorkerResourcesV1;
use std::fmt;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::time::Instant;

const SLOT_EXPECTED: u8 = 0;
const SLOT_READY: u8 = 1;
const SLOT_FAILED: u8 = 2;
const RUNTIME_CONSTRUCTED: u8 = 0;
const WORKERS_SPAWNED: u8 = 1;
const ALL_WORKERS_READY: u8 = 2;
const RUNTIME_SERVING: u8 = 3;
const RUNTIME_FAILED: u8 = 4;
const MAIN_STARTUP_WAITER: usize = 0;
const CONTROL_STARTUP_WAITER: usize = 1;
const WORKER_STARTUP_WAITER_OFFSET: usize = 2;

type ProductionReadinessAtomic = AuthorityAtomic<RuntimeSupervisorV1, AtomicU8>;
type ReadinessWakeAtomicV1 = AuthorityAtomic<RuntimeSupervisorV1, AtomicBool>;

mod workspace;
pub(crate) use workspace::readiness_workspace_bytes_v1;

struct RuntimeReadinessWaiterV1 {
    core: PendingWakeCoreV1<ReadinessWakeAtomicV1>,
    thread: AuthorityOnceLock<RuntimeSupervisorV1, std::thread::Thread>,
}

struct RuntimeReadinessWakeSharedV1 {
    waiters: Box<[RuntimeReadinessWaiterV1]>,
}

#[must_use]
pub(crate) struct RuntimeReadinessWakeProducerV1 {
    shared: Arc<RuntimeReadinessWakeSharedV1>,
}

impl RuntimeReadinessWakeSharedV1 {
    fn register_current_thread(&self, waiter: usize) -> Result<(), RuntimeReadinessError> {
        let waiter = self
            .waiters
            .get(waiter)
            .ok_or(RuntimeReadinessError::InvalidLifecycle)?;
        waiter
            .thread
            .set(std::thread::current())
            .map_err(|_| RuntimeReadinessError::InvalidLifecycle)?;
        if waiter.core.publication_raced_with_drain()
            && let Some(thread) = waiter.thread.get()
        {
            thread.unpark();
        }
        Ok(())
    }

    fn begin_drain(&self, waiter: usize) -> Result<(), RuntimeReadinessError> {
        self.waiters
            .get(waiter)
            .ok_or(RuntimeReadinessError::InvalidLifecycle)?
            .core
            .begin_drain();
        Ok(())
    }

    fn wait_until(&self, waiter: usize, deadline: Instant) -> Result<(), RuntimeReadinessError> {
        let waiter = self
            .waiters
            .get(waiter)
            .ok_or(RuntimeReadinessError::InvalidLifecycle)?;
        if !waiter.core.publication_raced_with_drain() {
            let wait = audited_operation(AllowedShutdownWait);
            std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
            wait.terminal_release();
        }
        Ok(())
    }

    fn notify_all(&self) {
        for waiter in &self.waiters {
            waiter.core.publish();
            if let Some(thread) = waiter.thread.get() {
                thread.unpark();
            }
        }
    }
}

impl RuntimeReadinessWakeProducerV1 {
    pub(crate) fn notify_all(&self) {
        self.shared.notify_all();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeReadinessError {
    CapacityOverflow,
    DuplicateReady(WorkerAuditIdentity),
    FailedBeforeReady(WorkerAuditIdentity),
    MissingWorker(WorkerAuditIdentity),
    MissingControlPlane,
    ControlPlaneFailedBeforeReady,
    ShutdownDuringStartup,
    StartupTimeout(WorkerAuditIdentity),
    ControlPlaneStartupTimeout,
    WrongIdentity {
        expected: WorkerAuditIdentity,
        actual: WorkerAuditIdentity,
    },
    InvalidLifecycle,
}

impl fmt::Display for RuntimeReadinessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityOverflow => formatter.write_str("runtime readiness capacity overflow"),
            Self::DuplicateReady(identity) => {
                write!(formatter, "worker {identity:?} published readiness twice")
            }
            Self::FailedBeforeReady(identity) => {
                write!(formatter, "worker {identity:?} failed before readiness")
            }
            Self::MissingWorker(identity) => {
                write!(formatter, "worker {identity:?} was not spawned")
            }
            Self::MissingControlPlane => formatter.write_str("control plane was not spawned"),
            Self::ControlPlaneFailedBeforeReady => {
                formatter.write_str("control plane failed before readiness")
            }
            Self::ShutdownDuringStartup => {
                formatter.write_str("shutdown was requested during runtime startup")
            }
            Self::StartupTimeout(identity) => {
                write!(
                    formatter,
                    "worker {identity:?} did not become ready before startup timeout"
                )
            }
            Self::ControlPlaneStartupTimeout => {
                formatter.write_str("control plane did not become ready before startup timeout")
            }
            Self::WrongIdentity { expected, actual } => write!(
                formatter,
                "worker readiness identity mismatch: expected {expected:?}, got {actual:?}"
            ),
            Self::InvalidLifecycle => formatter.write_str("invalid runtime readiness lifecycle"),
        }
    }
}

struct WorkerReadinessSlotV1<State> {
    identity: WorkerAuditIdentity,
    state: State,
}

impl<State> WorkerReadinessSlotV1<State> {
    const fn new(identity: WorkerAuditIdentity, state: State) -> Self {
        Self { identity, state }
    }
}

/// The complete atomic startup lifecycle used by production and Loom.
#[must_use]
struct RuntimeReadinessCoreV1<State> {
    lifecycle: State,
    control_plane: State,
    workers: Box<[WorkerReadinessSlotV1<State>]>,
}

impl<State: AtomicU8Authority> RuntimeReadinessCoreV1<State> {
    const fn new(
        lifecycle: State,
        control_plane: State,
        workers: Box<[WorkerReadinessSlotV1<State>]>,
    ) -> Self {
        Self {
            lifecycle,
            control_plane,
            workers,
        }
    }

    fn publish_control_plane_ready(&self) -> Result<(), RuntimeReadinessError> {
        if !matches!(
            self.lifecycle.load_acquire(),
            RUNTIME_CONSTRUCTED | WORKERS_SPAWNED | ALL_WORKERS_READY
        ) {
            return Err(RuntimeReadinessError::InvalidLifecycle);
        }
        self.control_plane
            .compare_release(SLOT_EXPECTED, SLOT_READY)
            .map(|_| ())
            .map_err(|_| RuntimeReadinessError::InvalidLifecycle)
    }

    fn fail_control_plane(&self) {
        loop {
            let state = self.control_plane.load_acquire();
            if state == SLOT_FAILED || self.lifecycle.load_acquire() == RUNTIME_SERVING {
                break;
            }
            if !matches!(state, SLOT_EXPECTED | SLOT_READY) {
                break;
            }
            if self
                .control_plane
                .compare_release(state, SLOT_FAILED)
                .is_ok()
            {
                break;
            }
        }
        self.fail_startup();
    }

    fn publish_worker_ready(
        &self,
        slot: usize,
        actual: WorkerAuditIdentity,
    ) -> Result<(), RuntimeReadinessError> {
        let worker = self
            .workers
            .get(slot)
            .ok_or(RuntimeReadinessError::WrongIdentity {
                expected: actual,
                actual,
            })?;
        if worker.identity != actual {
            return Err(RuntimeReadinessError::WrongIdentity {
                expected: worker.identity,
                actual,
            });
        }
        if self.lifecycle.load_acquire() != WORKERS_SPAWNED {
            return Err(RuntimeReadinessError::InvalidLifecycle);
        }
        worker
            .state
            .compare_release(SLOT_EXPECTED, SLOT_READY)
            .map(|_| ())
            .map_err(|observed| match observed {
                SLOT_FAILED => RuntimeReadinessError::FailedBeforeReady(actual),
                SLOT_READY => RuntimeReadinessError::DuplicateReady(actual),
                _ => RuntimeReadinessError::InvalidLifecycle,
            })
    }

    fn fail_worker(&self, slot: usize) {
        let Some(worker) = self.workers.get(slot) else {
            self.fail_startup();
            return;
        };
        loop {
            let state = worker.state.load_acquire();
            if state == SLOT_FAILED {
                break;
            }
            if !matches!(state, SLOT_EXPECTED | SLOT_READY) {
                break;
            }
            if worker.state.compare_release(state, SLOT_FAILED).is_ok() {
                break;
            }
        }
        self.fail_startup();
    }

    fn publish_workers_spawned(&self) -> Result<(), RuntimeReadinessError> {
        self.lifecycle
            .compare_acqrel(RUNTIME_CONSTRUCTED, WORKERS_SPAWNED)
            .map(|_| ())
            .map_err(|_| RuntimeReadinessError::InvalidLifecycle)
    }

    fn try_publish_all_workers_ready(
        &self,
    ) -> Result<Option<WorkerAuditIdentity>, RuntimeReadinessError> {
        let lifecycle = self.lifecycle.load_acquire();
        if lifecycle == RUNTIME_FAILED {
            if let Some(worker) = self
                .workers
                .iter()
                .find(|worker| worker.state.load_acquire() == SLOT_FAILED)
            {
                return Err(RuntimeReadinessError::FailedBeforeReady(worker.identity));
            }
            return Err(RuntimeReadinessError::InvalidLifecycle);
        }
        if lifecycle != WORKERS_SPAWNED {
            return Err(RuntimeReadinessError::InvalidLifecycle);
        }
        let mut pending = None;
        for worker in &self.workers {
            match worker.state.load_acquire() {
                SLOT_READY => {}
                SLOT_FAILED => {
                    self.fail_startup();
                    return Err(RuntimeReadinessError::FailedBeforeReady(worker.identity));
                }
                SLOT_EXPECTED => pending = Some(worker.identity),
                _ => {
                    self.fail_startup();
                    return Err(RuntimeReadinessError::InvalidLifecycle);
                }
            }
        }
        if pending.is_some() {
            return Ok(pending);
        }
        self.lifecycle
            .compare_acqrel(WORKERS_SPAWNED, ALL_WORKERS_READY)
            .map(|_| None)
            .map_err(|_| RuntimeReadinessError::InvalidLifecycle)
    }

    fn publish_serving(&self) -> Result<(), RuntimeReadinessError> {
        if self.control_plane.load_acquire() != SLOT_READY {
            return Err(RuntimeReadinessError::InvalidLifecycle);
        }
        self.lifecycle
            .compare_acqrel(ALL_WORKERS_READY, RUNTIME_SERVING)
            .map(|_| ())
            .map_err(|_| RuntimeReadinessError::InvalidLifecycle)
    }

    fn fail_startup(&self) {
        loop {
            let state = self.lifecycle.load_acquire();
            if matches!(state, RUNTIME_SERVING | RUNTIME_FAILED) {
                return;
            }
            if self.lifecycle.compare_acqrel(state, RUNTIME_FAILED).is_ok() {
                return;
            }
        }
    }

    #[cfg(test)]
    fn lifecycle_state(&self) -> u8 {
        self.lifecycle.load_acquire()
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn worker_state(&self, slot: usize) -> Option<u8> {
        self.workers
            .get(slot)
            .map(|worker| worker.state.load_acquire())
    }
}

pub(crate) struct RuntimeReadinessV1 {
    core: RuntimeReadinessCoreV1<ProductionReadinessAtomic>,
    wake: Arc<RuntimeReadinessWakeSharedV1>,
    deadline: Instant,
}

#[must_use]
struct RetainedReadinessOwnerV1 {
    owner: ManuallyDrop<Arc<RuntimeReadinessV1>>,
    released: bool,
}

impl RetainedReadinessOwnerV1 {
    fn new(owner: Arc<RuntimeReadinessV1>) -> Self {
        Self {
            owner: ManuallyDrop::new(owner),
            released: false,
        }
    }

    fn release(&mut self) {
        if !self.released {
            // SAFETY: `released` is private and transitions only here, so the
            // retained shared owner is destroyed exactly once on an explicit
            // consuming terminal path and never during abandonment.
            unsafe { ManuallyDrop::drop(&mut self.owner) };
            self.released = true;
        }
    }

    fn into_owner(mut self) -> Arc<RuntimeReadinessV1> {
        self.released = true;
        ManuallyDrop::into_inner(self.owner)
    }
}

impl std::ops::Deref for RetainedReadinessOwnerV1 {
    type Target = Arc<RuntimeReadinessV1>;

    fn deref(&self) -> &Self::Target {
        &self.owner
    }
}

/// `RuntimeConstructedV1` owns every expected worker bootstrap token.
#[must_use = "runtime construction must advance through worker spawning"]
pub(crate) struct RuntimeConstructedV1 {
    readiness: Arc<RuntimeReadinessV1>,
    control_plane: Option<ControlPlaneBootstrapTokenV1>,
    tokens: Vec<Option<WorkerBootstrapTokenV1>>,
}

#[must_use = "spawned workers must reach the bounded readiness barrier"]
pub(crate) struct WorkersSpawnedV1 {
    readiness: Arc<RuntimeReadinessV1>,
}

#[must_use = "all-ready startup must be consumed into runtime serving"]
pub(crate) struct AllWorkersReadyV1 {
    readiness: RetainedReadinessOwnerV1,
    armed: bool,
}

#[must_use = "the serving token records authoritative startup publication"]
pub(crate) struct RuntimeServingV1 {
    readiness: Arc<RuntimeReadinessV1>,
}

#[must_use = "a worker bootstrap token must activate matching initialized resources"]
pub(crate) struct WorkerBootstrapTokenV1 {
    readiness: Option<RetainedReadinessOwnerV1>,
    slot: usize,
    identity: WorkerAuditIdentity,
    armed: bool,
}

#[must_use = "the control-plane bootstrap token must publish readiness exactly once"]
pub(crate) struct ControlPlaneBootstrapTokenV1 {
    readiness: RetainedReadinessOwnerV1,
    armed: bool,
}

#[must_use = "the ready control-plane lifetime must span its event loop"]
pub(crate) struct ControlPlaneReadyV1 {
    readiness: RetainedReadinessOwnerV1,
    armed: bool,
}

#[must_use]
struct ReadyWorkerToken {
    readiness: RetainedReadinessOwnerV1,
    slot: usize,
    armed: bool,
}

#[must_use = "ready worker resources must remain bound to their readiness lifetime"]
pub(crate) struct ReadyWorkerV1<Resources> {
    _lifetime: ReadyWorkerToken,
    // On unwind, Drop publishes only fixed failure evidence; arbitrary worker
    // resources (sockets, arenas, and their transitive destructors) must stay
    // retained for the process-fatal path instead of being cleaned up here.
    resources: Option<std::mem::ManuallyDrop<Resources>>,
}

impl RuntimeConstructedV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeReadinessError> {
        if self.control_plane.is_none() {
            return Err(RuntimeReadinessError::MissingControlPlane);
        }
        Ok(())
    }

    pub(crate) fn from_workspace(
        dimension: ReadinessWorkspaceDimensionV1,
        deadline: Instant,
    ) -> Result<Self, RuntimeReadinessError> {
        Self::new_inner(dimension, deadline)
    }

    #[cfg(test)]
    pub(crate) fn new(
        worker_pairs: usize,
        deadline: Instant,
    ) -> Result<Self, RuntimeReadinessError> {
        Self::new_inner(
            ReadinessWorkspaceDimensionV1::for_test(worker_pairs),
            deadline,
        )
    }

    pub(crate) fn wake_producer(&self) -> RuntimeReadinessWakeProducerV1 {
        RuntimeReadinessWakeProducerV1 {
            shared: clone_shared_owner(&self.readiness.wake),
        }
    }

    pub(crate) fn take_control_plane(
        &mut self,
    ) -> Result<ControlPlaneBootstrapTokenV1, RuntimeReadinessError> {
        self.control_plane
            .take()
            .ok_or(RuntimeReadinessError::MissingControlPlane)
    }

    pub(crate) fn take_worker(
        &mut self,
        identity: WorkerAuditIdentity,
    ) -> Result<WorkerBootstrapTokenV1, RuntimeReadinessError> {
        let direction_offset = match identity.direction {
            AuditDirection::ClientToUpstream => 0,
            AuditDirection::UpstreamToClient => 1,
        };
        let slot = identity
            .worker
            .checked_mul(2)
            .and_then(|slot| slot.checked_add(direction_offset))
            .ok_or(RuntimeReadinessError::CapacityOverflow)?;
        let token = self
            .tokens
            .get_mut(slot)
            .and_then(Option::take)
            .ok_or(RuntimeReadinessError::DuplicateReady(identity))?;
        if token.identity != identity {
            return Err(RuntimeReadinessError::WrongIdentity {
                expected: token.identity,
                actual: identity,
            });
        }
        Ok(token)
    }

    pub(crate) fn workers_spawned(self) -> Result<WorkersSpawnedV1, RuntimeReadinessError> {
        if let Some(missing) = self.tokens.iter().flatten().next() {
            self.readiness.core.fail_startup();
            return Err(RuntimeReadinessError::MissingWorker(missing.identity));
        }
        if self.control_plane.is_some() {
            self.readiness.core.fail_startup();
            return Err(RuntimeReadinessError::MissingControlPlane);
        }
        self.readiness.core.publish_workers_spawned()?;
        self.readiness.wake.notify_all();
        Ok(WorkersSpawnedV1 {
            readiness: clone_shared_owner(&self.readiness),
        })
    }
}

impl WorkersSpawnedV1 {
    pub(crate) fn wait(
        self,
        shutdown: &dyn RuntimeStopSourceV1,
    ) -> Result<AllWorkersReadyV1, RuntimeReadinessError> {
        self.readiness
            .wake
            .register_current_thread(MAIN_STARTUP_WAITER)?;
        loop {
            self.readiness.wake.begin_drain(MAIN_STARTUP_WAITER)?;
            if shutdown.is_requested() {
                self.readiness.core.fail_startup();
                return Err(RuntimeReadinessError::ShutdownDuringStartup);
            }
            match self.readiness.core.control_plane.load_acquire() {
                SLOT_READY => {}
                SLOT_FAILED => {
                    self.readiness.core.fail_startup();
                    return Err(RuntimeReadinessError::ControlPlaneFailedBeforeReady);
                }
                SLOT_EXPECTED if Instant::now() >= self.readiness.deadline => {
                    self.readiness.core.fail_startup();
                    return Err(RuntimeReadinessError::ControlPlaneStartupTimeout);
                }
                SLOT_EXPECTED => {
                    self.readiness
                        .wake
                        .wait_until(MAIN_STARTUP_WAITER, self.readiness.deadline)?;
                    continue;
                }
                _ => {
                    self.readiness.core.fail_startup();
                    return Err(RuntimeReadinessError::InvalidLifecycle);
                }
            }
            match self.readiness.core.try_publish_all_workers_ready()? {
                None => {
                    return Ok(AllWorkersReadyV1 {
                        readiness: RetainedReadinessOwnerV1::new(clone_shared_owner(
                            &self.readiness,
                        )),
                        armed: true,
                    });
                }
                Some(pending) if Instant::now() >= self.readiness.deadline => {
                    self.readiness.core.fail_startup();
                    return Err(RuntimeReadinessError::StartupTimeout(pending));
                }
                Some(_) => self
                    .readiness
                    .wake
                    .wait_until(MAIN_STARTUP_WAITER, self.readiness.deadline)?,
            }
        }
    }
}

impl ControlPlaneBootstrapTokenV1 {
    fn finish_activation_failure(&mut self) {
        self.readiness.core.fail_control_plane();
        self.readiness.wake.notify_all();
        self.readiness.release();
        self.armed = false;
    }

    /// Consume an admitted control-plane startup that will never execute.
    /// This is normal pre-start finality, so it publishes the same failed
    /// readiness state and wakeup as a failed activation rather than relying
    /// on the token's unwind-only `Drop` path.
    pub(crate) fn cancel_before_start(mut self) {
        self.finish_activation_failure();
    }

    pub(crate) fn activate(
        mut self,
        shutdown: &dyn RuntimeStopSourceV1,
    ) -> Result<ControlPlaneReadyV1, RuntimeFailure> {
        if shutdown.is_requested() {
            self.finish_activation_failure();
            return Err(RuntimeFailure::fatal(format_args!(
                "shutdown was requested before control-plane readiness"
            )));
        }
        if let Err(error) = self.readiness.core.publish_control_plane_ready() {
            self.finish_activation_failure();
            return Err(RuntimeFailure::fatal(format_args!("{error}")));
        }
        self.readiness.wake.notify_all();
        self.armed = false;
        let ready = ControlPlaneReadyV1 {
            readiness: RetainedReadinessOwnerV1::new(clone_shared_owner(&self.readiness)),
            armed: true,
        };
        self.readiness.release();
        Ok(ready)
    }
}

impl ControlPlaneReadyV1 {
    pub(crate) fn finish(mut self) {
        self.armed = false;
        self.readiness.release();
    }

    pub(crate) fn wait_until_serving(
        &self,
        shutdown: &dyn RuntimeStopSourceV1,
    ) -> Result<(), RuntimeFailure> {
        self.readiness
            .wake
            .register_current_thread(CONTROL_STARTUP_WAITER)
            .map_err(|error| RuntimeFailure::fatal(format_args!("{error}")))?;
        loop {
            self.readiness
                .wake
                .begin_drain(CONTROL_STARTUP_WAITER)
                .map_err(|error| RuntimeFailure::fatal(format_args!("{error}")))?;
            match self.readiness.core.lifecycle.load_acquire() {
                RUNTIME_SERVING => return Ok(()),
                RUNTIME_FAILED => {
                    return Err(RuntimeFailure::fatal(format_args!(
                        "runtime startup failed after control-plane readiness"
                    )));
                }
                _ if shutdown.is_requested() => {
                    return Err(RuntimeFailure::fatal(format_args!(
                        "shutdown was requested before runtime serving"
                    )));
                }
                _ => self
                    .readiness
                    .wake
                    .wait_until(CONTROL_STARTUP_WAITER, self.readiness.deadline)
                    .map_err(|error| RuntimeFailure::fatal(format_args!("{error}")))?,
            }
        }
    }
}

impl Drop for ControlPlaneBootstrapTokenV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-readiness-controlplanebootstraptoken-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.readiness.core.lifecycle.store_release(RUNTIME_FAILED);
        }
    }
}

impl Drop for ControlPlaneReadyV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-readiness-controlplaneready-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.readiness.core.lifecycle.store_release(RUNTIME_FAILED);
        }
    }
}

impl AllWorkersReadyV1 {
    pub(crate) fn serve(
        mut self,
        shutdown: &dyn RuntimeStopSourceV1,
    ) -> Result<RuntimeServingV1, RuntimeReadinessError> {
        if shutdown.is_requested() {
            self.readiness.core.fail_startup();
            self.readiness.wake.notify_all();
            self.readiness.release();
            self.armed = false;
            return Err(RuntimeReadinessError::ShutdownDuringStartup);
        }
        if let Err(error) = self.readiness.core.publish_serving() {
            self.readiness.core.fail_startup();
            self.readiness.wake.notify_all();
            self.readiness.release();
            self.armed = false;
            return Err(error);
        }
        self.readiness.wake.notify_all();
        self.armed = false;
        let serving = RuntimeServingV1 {
            readiness: clone_shared_owner(&self.readiness),
        };
        self.readiness.release();
        Ok(serving)
    }
}

impl RuntimeServingV1 {
    pub(crate) fn expected_workers(&self) -> usize {
        self.readiness.core.workers.len()
    }
}

impl WorkerBootstrapTokenV1 {
    pub(crate) fn cancel_before_start(mut self) {
        self.finish_activation_failure();
    }

    fn finish_activation_failure(&mut self) {
        if let Some(readiness) = self.readiness.as_mut() {
            readiness.core.fail_worker(self.slot);
            readiness.wake.notify_all();
            readiness.release();
        }
        self.armed = false;
    }

    fn readiness(&self) -> &RuntimeReadinessV1 {
        self.readiness.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("armed worker bootstrap lost readiness ownership")
        })
    }

    fn take_readiness(&mut self) -> Arc<RuntimeReadinessV1> {
        self.readiness
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "published worker readiness ownership is missing",
                )
            })
            .into_owner()
    }

    pub(crate) fn activate<Resources>(
        mut self,
        resources: Resources,
        shutdown: &dyn RuntimeStopSourceV1,
    ) -> Result<ReadyWorkerV1<Resources>, (RuntimeFailure, Resources)>
    where
        Resources: InitializedWorkerResourcesV1,
    {
        // Retain resources across unwind; only explicit pre-ready errors return them.
        let resources = std::mem::ManuallyDrop::new(resources);
        let actual = resources.readiness_identity();
        if actual != self.identity {
            let error = RuntimeReadinessError::WrongIdentity {
                expected: self.identity,
                actual,
            };
            self.finish_activation_failure();
            return Err((
                RuntimeFailure::fatal(format_args!("{error}")),
                std::mem::ManuallyDrop::into_inner(resources),
            ));
        }
        let Some(waiter) = self.slot.checked_add(WORKER_STARTUP_WAITER_OFFSET) else {
            self.finish_activation_failure();
            return Err((
                RuntimeFailure::fatal_static("worker readiness waiter index overflowed"),
                std::mem::ManuallyDrop::into_inner(resources),
            ));
        };
        if let Err(error) = self.readiness().wake.register_current_thread(waiter) {
            self.finish_activation_failure();
            return Err((
                RuntimeFailure::fatal(format_args!("{error}")),
                std::mem::ManuallyDrop::into_inner(resources),
            ));
        }
        loop {
            let readiness = self.readiness();
            if let Err(error) = readiness.wake.begin_drain(waiter) {
                self.finish_activation_failure();
                return Err((
                    RuntimeFailure::fatal(format_args!("{error}")),
                    std::mem::ManuallyDrop::into_inner(resources),
                ));
            }
            match readiness.core.lifecycle.load_acquire() {
                WORKERS_SPAWNED => break,
                RUNTIME_CONSTRUCTED => {
                    if shutdown.is_requested() {
                        readiness.core.fail_startup();
                        let error = RuntimeReadinessError::ShutdownDuringStartup;
                        self.finish_activation_failure();
                        return Err((
                            RuntimeFailure::fatal(format_args!("{error}")),
                            std::mem::ManuallyDrop::into_inner(resources),
                        ));
                    }
                    if Instant::now() >= readiness.deadline {
                        readiness.core.fail_startup();
                        let error = RuntimeReadinessError::StartupTimeout(self.identity);
                        self.finish_activation_failure();
                        return Err((
                            RuntimeFailure::fatal(format_args!("{error}")),
                            std::mem::ManuallyDrop::into_inner(resources),
                        ));
                    }
                    if let Err(error) = readiness.wake.wait_until(waiter, readiness.deadline) {
                        self.finish_activation_failure();
                        return Err((
                            RuntimeFailure::fatal(format_args!("{error}")),
                            std::mem::ManuallyDrop::into_inner(resources),
                        ));
                    }
                }
                RUNTIME_FAILED => {
                    let error = RuntimeReadinessError::FailedBeforeReady(self.identity);
                    self.finish_activation_failure();
                    return Err((
                        RuntimeFailure::fatal(format_args!("{error}")),
                        std::mem::ManuallyDrop::into_inner(resources),
                    ));
                }
                _ => {
                    let error = RuntimeReadinessError::InvalidLifecycle;
                    self.finish_activation_failure();
                    return Err((
                        RuntimeFailure::fatal(format_args!("{error}")),
                        std::mem::ManuallyDrop::into_inner(resources),
                    ));
                }
            }
        }
        let readiness = self.readiness();
        if let Err(error) = readiness.core.publish_worker_ready(self.slot, actual) {
            self.finish_activation_failure();
            return Err((
                RuntimeFailure::fatal(format_args!("{error}")),
                std::mem::ManuallyDrop::into_inner(resources),
            ));
        }
        let ready = ReadyWorkerV1 {
            _lifetime: ReadyWorkerToken {
                readiness: RetainedReadinessOwnerV1::new(self.take_readiness()),
                slot: self.slot,
                armed: true,
            },
            resources: Some(resources),
        };
        ready._lifetime.readiness.wake.notify_all();
        self.armed = false;
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_ready(actual);
        Ok(ready)
    }
}

impl<Resources> ReadyWorkerV1<Resources> {
    pub(crate) fn resources_mut(&mut self) -> &mut Resources {
        self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!("ready worker lost its initialized resources"))
        })
    }

    pub(crate) fn into_resources(mut self) -> Resources {
        self._lifetime
            .readiness
            .core
            .fail_worker(self._lifetime.slot);
        self._lifetime.readiness.wake.notify_all();
        self._lifetime.armed = false;
        self._lifetime.readiness.release();
        std::mem::ManuallyDrop::into_inner(self.resources.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready worker resources were consumed twice")
        }))
    }
}

impl Drop for WorkerBootstrapTokenV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-readiness-workerbootstraptoken-drop|drop"]
    fn drop(&mut self) {
        if self.armed
            && let Some(readiness) = self.readiness.as_ref()
        {
            readiness.core.lifecycle.store_release(RUNTIME_FAILED);
        }
    }
}

impl Drop for ReadyWorkerToken {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-readiness-readyworkertoken-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.readiness.core.lifecycle.store_release(RUNTIME_FAILED);
        }
    }
}

impl Drop for AllWorkersReadyV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-runtime-support-readiness-allworkersready-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.readiness.core.lifecycle.store_release(RUNTIME_FAILED);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) mod loom_tests;
