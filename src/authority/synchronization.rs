#[cfg(test)]
use super::tags;
use super::{
    AuditedOperationScope, AuthorityError, AuthorityInstance, AuthoritySpec, AuthorityTryLockError,
    OperationId, audit,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(all(test, loom))]
use crate::authority::mutex_loom::modeled_tracked_value_for_write;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown;
#[cfg(any(test, feature = "authority-audit"))]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(any(test, feature = "authority-audit"))]
use crate::runtime_support::publish_process_fatal;
#[cfg(all(test, loom))]
use loom::{
    cell::{MutPtr, UnsafeCell},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool as ModeledAtomicBool, AtomicU8 as ModeledAtomicU8},
    },
};
#[cfg(not(all(test, loom)))]
use std::cell::UnsafeCell;
use std::marker::PhantomData;
#[cfg(any(test, feature = "authority-audit"))]
use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
#[cfg(all(not(all(test, loom)), any(test, feature = "authority-audit")))]
use std::sync::{Mutex, MutexGuard};

#[cfg(all(test, loom))]
mod modeled_operation_loom;
#[cfg(all(test, loom))]
pub(crate) use modeled_operation_loom::modeled_operation;

const CONTROL_PLANE_CELL_FREE: u8 = 0;
const CONTROL_PLANE_CELL_CLAIMED: u8 = 1;
const CONTROL_PLANE_CELL_POISONED: u8 = 2;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn load_modeled_copy_cell<T: Copy>(cell: &UnsafeCell<T>) -> T {
    cell.with(|value| {
        // SAFETY: modeled authority owns this read; Loom rejects overlap.
        unsafe { *value }
    })
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn store_modeled_copy_cell<T>(cell: &UnsafeCell<T>, value: T) {
    cell.with_mut(|slot| {
        // SAFETY: modeled authority owns this write; Loom rejects overlap.
        unsafe { *slot = value };
    });
}

#[cfg(test)]
std::thread_local! {
    static TEST_AUTHORITY_MUTEX_ABANDONMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_authority_mutex_abandonments_for_test() {
    TEST_AUTHORITY_MUTEX_ABANDONMENTS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn authority_mutex_abandonments_for_test() -> u64 {
    TEST_AUTHORITY_MUTEX_ABANDONMENTS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_authority_mutex_abandonment() {
    TEST_AUTHORITY_MUTEX_ABANDONMENTS.with(|count| {
        count.set(count.get().saturating_add(1));
    });
}

#[cfg(all(not(test), feature = "authority-audit"))]
fn record_authority_mutex_abandonment() {
    latch_emergency_failure_code(runtime_fatal_emergency_failure_code(5));
}

/// Compiler-visible tag for the small set of physical owners that may contain
/// reviewed synchronization primitives. The repository policy derives this
/// set from every implementation of this behavior-free marker and applies the
/// callback/unsafe/resource rules to each one. Adding an implementation cannot
/// bypass review because it expands the policy's governed owner set.
#[doc = "pkthere-semantic-marker|reviewed-synchronization-owner"]
pub(crate) trait ReviewedSynchronizationOwnerV1 {}

/// Classification applied only after the generated semantic ownership index
/// has discovered the complete authority-bearing type surface. Implementors
/// must move through typestate by value and may not borrow a second authority
/// already held by the transaction.
#[doc = "pkthere-semantic-marker|sealed-consuming-transaction"]
pub(crate) trait SealedConsumingTransactionV1 {}

pub(crate) fn assert_sealed_consuming_transaction_v1<T: SealedConsumingTransactionV1>() {}

/// Compiler-visible tag for a view/token whose generic synchronization
/// arguments are borrowed from another physical owner. The policy still scans
/// the view's own fields and raw-pointer surface; this marker only prevents a
/// concrete backend type argument from being misclassified as owned storage.
pub(crate) trait ReviewedSynchronizationBorrowV1 {}

pub(crate) fn assert_reviewed_synchronization_borrow_v1<T: ReviewedSynchronizationBorrowV1>() {}

fn assert_reviewed_synchronization_owner<T: ReviewedSynchronizationOwnerV1>() {}

#[cfg(any(test, feature = "authority-audit"))]
fn publish_poison(id: super::AuthorityId) {
    publish_process_fatal(format_args!("synchronization authority {id:?} is poisoned"));
}

pub(crate) struct EmergencyFailureLatch {
    first_code: std::sync::atomic::AtomicU64,
    secondary_count: std::sync::atomic::AtomicU64,
}

impl ReviewedSynchronizationOwnerV1 for EmergencyFailureLatch {}

impl EmergencyFailureLatch {
    pub(crate) const fn new() -> Self {
        Self {
            first_code: std::sync::atomic::AtomicU64::new(0),
            secondary_count: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn latch(&self, code: u64) {
        if self
            .first_code
            .compare_exchange(
                0,
                code,
                std::sync::atomic::Ordering::Release,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_err()
            && let Err(saturated_count) = self.secondary_count.try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |count| count.checked_add(1),
            )
        {
            // The emergency evidence is deliberately bounded. Once the
            // counter reaches MAX, later failures leave it saturated.
            self.secondary_count
                .store(saturated_count, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn load(&self) -> (u64, u64) {
        (
            self.first_code.load(std::sync::atomic::Ordering::Acquire),
            self.secondary_count
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }
}

#[cfg(any(test, feature = "authority-audit"))]
pub(crate) struct AuthorityMutex<Tag: AuthoritySpec, T> {
    inner: Mutex<T>,
    instance: AuthorityInstance,
    audit_state: audit::MutexAuditState,
    _tag: PhantomData<Tag>,
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> ReviewedSynchronizationOwnerV1 for AuthorityMutex<Tag, T> {}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> AuthorityMutex<Tag, T> {
    #[cfg(test)]
    fn try_lock_backend(&self) -> Result<MutexGuard<'_, T>, AuthorityTryLockError> {
        match self.inner.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::WouldBlock) => Err(AuthorityTryLockError::WouldBlock),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                drop(poisoned.into_inner());
                publish_poison(Tag::RECORD.id);
                Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                    Tag::RECORD.id,
                )))
            }
        }
    }

    #[cfg(all(test, loom))]
    fn lock_backend(&self) -> Result<MutexGuard<'_, T>, AuthorityError> {
        let operation = AuditedOperationScope::enter(OperationId::MutexLock)?;
        let result = self.inner.lock().map_err(|poisoned| {
            drop(poisoned.into_inner());
            publish_poison(Tag::RECORD.id);
            AuthorityError::Poisoned(Tag::RECORD.id)
        });
        operation.terminal_release();
        result
    }

    pub(crate) fn new(value: T, instance: AuthorityInstance) -> Self {
        assert_reviewed_synchronization_owner::<Self>();
        Self {
            inner: Mutex::new(value),
            instance,
            audit_state: audit::MutexAuditState::new(),
            _tag: PhantomData,
        }
    }

    #[track_caller]
    pub(crate) fn lock(&self) -> Result<AuthorityMutexGuard<'_, Tag, T>, AuthorityError> {
        let operation = AuditedOperationScope::enter(OperationId::MutexLock)?;
        if let Err(error) = audit::validate_acquisition(self.instance) {
            operation.terminal_release();
            return Err(error);
        }
        let guard = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                audit::begin_mutex_wait(
                    &self.audit_state,
                    self.instance,
                    std::panic::Location::caller().line(),
                );
                let waited = self.inner.lock();
                audit::finish_mutex_wait();
                match waited {
                    Ok(guard) => guard,
                    Err(poisoned) => {
                        drop(poisoned.into_inner());
                        publish_poison(Tag::RECORD.id);
                        operation.terminal_release();
                        return Err(AuthorityError::Poisoned(Tag::RECORD.id));
                    }
                }
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                drop(poisoned.into_inner());
                publish_poison(Tag::RECORD.id);
                operation.terminal_release();
                return Err(AuthorityError::Poisoned(Tag::RECORD.id));
            }
        };
        audit::mark_mutex_acquired(&self.audit_state, self.instance);
        if let Err(error) = audit::acquire(self.instance, std::panic::Location::caller()) {
            audit::mark_mutex_released(&self.audit_state, self.instance);
            drop(guard);
            operation.terminal_release();
            return Err(error);
        }
        operation.terminal_release();
        Ok(AuthorityMutexGuard {
            guard: Some(ManuallyDrop::new(guard)),
            instance: self.instance,
            audit_state: &self.audit_state,
            _tag: PhantomData,
        })
    }

    #[cfg(test)]
    pub(crate) fn try_lock(
        &self,
    ) -> Result<AuthorityMutexGuard<'_, Tag, T>, AuthorityTryLockError> {
        let operation = AuditedOperationScope::enter(OperationId::MutexTryLock)
            .map_err(AuthorityTryLockError::Authority)?;
        if let Err(error) = audit::validate_acquisition(self.instance) {
            operation.terminal_release();
            return Err(AuthorityTryLockError::Authority(error));
        }
        let guard = match self.try_lock_backend() {
            Ok(guard) => guard,
            Err(error) => {
                operation.terminal_release();
                return Err(error);
            }
        };
        audit::mark_mutex_acquired(&self.audit_state, self.instance);
        if let Err(error) = audit::acquire(self.instance, std::panic::Location::caller()) {
            audit::mark_mutex_released(&self.audit_state, self.instance);
            drop(guard);
            operation.terminal_release();
            return Err(AuthorityTryLockError::Authority(error));
        }
        operation.terminal_release();
        Ok(AuthorityMutexGuard {
            guard: Some(ManuallyDrop::new(guard)),
            instance: self.instance,
            audit_state: &self.audit_state,
            _tag: PhantomData,
        })
    }
}

/// Per-actor authority state used by Loom without sharing the production
/// audit's standard thread-local stack. It observes the wrapper; protocol
/// correctness never reads this state.
#[cfg(all(test, loom))]
pub(crate) struct ModeledAuthorityContextV1 {
    held: Mutex<Vec<AuthorityInstance>>,
    operations: Mutex<Vec<OperationId>>,
    abandoned: ModeledAtomicBool,
}

#[cfg(all(test, loom))]
impl ModeledAuthorityContextV1 {
    pub(crate) fn new() -> Self {
        Self {
            held: Mutex::new(Vec::new()),
            operations: Mutex::new(Vec::new()),
            abandoned: ModeledAtomicBool::new(false),
        }
    }

    pub(super) fn acquire(&self, instance: AuthorityInstance) -> Result<(), AuthorityError> {
        let mut held = self
            .held
            .lock()
            .map_err(|_| AuthorityError::AuditViolation)?;
        if let Some(conflict) = audit::validate_instance_sequence(held.iter().copied(), instance)? {
            return Err(AuthorityError::AcquisitionConflict {
                held: conflict,
                held_at: 0,
                requested: instance,
                requested_at: std::panic::Location::caller().line(),
            });
        }
        held.push(instance);
        Ok(())
    }

    pub(super) fn release(&self, instance: AuthorityInstance) {
        let Ok(mut held) = self.held.lock() else {
            return;
        };
        if held.pop() != Some(instance) {
            held.clear();
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.held.lock().is_ok_and(|held| held.is_empty())
            && self
                .operations
                .lock()
                .is_ok_and(|operations| operations.is_empty())
    }

    pub(super) fn was_abandoned(&self) -> bool {
        self.abandoned.load(Ordering::Acquire)
    }
}

#[cfg(all(test, loom))]
#[must_use = "modeled authority ownership must remain held until guard release"]
pub(crate) struct ModeledAuthorityMutexGuardV1<'a, Tag: AuthoritySpec, T> {
    guard: Option<MutexGuard<'a, T>>,
    context: &'a ModeledAuthorityContextV1,
    instance: AuthorityInstance,
    _tag: PhantomData<Tag>,
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> Deref for ModeledAuthorityMutexGuardV1<'_, Tag, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.guard.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("modeled authority mutex guard was already released")
        })
    }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> DerefMut for ModeledAuthorityMutexGuardV1<'_, Tag, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("modeled authority mutex guard was already released")
        })
    }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> ModeledAuthorityMutexGuardV1<'_, Tag, T> {
    pub(crate) fn terminal_release(mut self) {
        let guard = self.guard.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("modeled authority mutex guard terminalized twice")
        });
        self.context.release(self.instance);
        drop(guard);
    }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> Drop for ModeledAuthorityMutexGuardV1<'_, Tag, T> {
    fn drop(&mut self) {
        if self.guard.is_some() {
            self.context.abandoned.store(true, Ordering::Release);
            if let Some(guard) = self.guard.take() {
                std::mem::forget(guard);
            }
        }
    }
}

#[cfg(all(test, loom))]
#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> AuthorityMutex<Tag, T> {
    pub(crate) fn try_lock_modeled<'a>(
        &'a self,
        context: &'a ModeledAuthorityContextV1,
    ) -> Result<ModeledAuthorityMutexGuardV1<'a, Tag, T>, AuthorityTryLockError> {
        context
            .acquire(self.instance)
            .map_err(AuthorityTryLockError::Authority)?;
        match self.try_lock_backend() {
            Ok(guard) => Ok(ModeledAuthorityMutexGuardV1 {
                guard: Some(guard),
                context,
                instance: self.instance,
                _tag: PhantomData,
            }),
            Err(error) => {
                context.release(self.instance);
                Err(error)
            }
        }
    }

    pub(crate) fn lock_modeled<'a>(
        &'a self,
        context: &'a ModeledAuthorityContextV1,
    ) -> Result<ModeledAuthorityMutexGuardV1<'a, Tag, T>, AuthorityError> {
        context.acquire(self.instance)?;
        match self.lock_backend() {
            Ok(guard) => Ok(ModeledAuthorityMutexGuardV1 {
                guard: Some(guard),
                context,
                instance: self.instance,
                _tag: PhantomData,
            }),
            Err(error) => {
                context.release(self.instance);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
#[cfg(any(test, feature = "authority-audit"))]
impl<T: Default> AuthorityMutex<tags::Diagnostic, T> {
    pub(crate) fn try_lock_reinitializing_default(
        &self,
    ) -> Result<(AuthorityMutexGuard<'_, tags::Diagnostic, T>, bool), AuthorityTryLockError> {
        audit::validate_acquisition(self.instance).map_err(AuthorityTryLockError::Authority)?;
        let (guard, reinitialized) = match self.inner.try_lock() {
            Ok(guard) => (guard, false),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(AuthorityTryLockError::WouldBlock);
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                let guard = poisoned.into_inner();
                #[cfg(not(loom))]
                {
                    let mut guard = guard;
                    *guard = T::default();
                    self.inner.clear_poison();
                    (guard, true)
                }
                #[cfg(loom)]
                {
                    drop(guard);
                    return Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                        <tags::Diagnostic as AuthoritySpec>::RECORD.id,
                    )));
                }
            }
        };
        audit::mark_mutex_acquired(&self.audit_state, self.instance);
        if let Err(error) = audit::acquire(self.instance, std::panic::Location::caller()) {
            audit::mark_mutex_released(&self.audit_state, self.instance);
            drop(guard);
            return Err(AuthorityTryLockError::Authority(error));
        }
        Ok((
            AuthorityMutexGuard {
                guard: Some(ManuallyDrop::new(guard)),
                instance: self.instance,
                audit_state: &self.audit_state,
                _tag: PhantomData,
            },
            reinitialized,
        ))
    }
}

#[must_use]
#[cfg(any(test, feature = "authority-audit"))]
// This is an exclusive data lease, not a phase-changing transaction. Its
// mutable dereference is the protected operation; release remains consuming.
#[doc = "pkthere-semantic-classification|synchronization-owner"]
pub(crate) struct AuthorityMutexGuard<'a, Tag: AuthoritySpec, T> {
    guard: Option<ManuallyDrop<MutexGuard<'a, T>>>,
    instance: AuthorityInstance,
    audit_state: &'a audit::MutexAuditState,
    _tag: PhantomData<Tag>,
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> SealedConsumingTransactionV1 for AuthorityMutexGuard<'_, Tag, T> {}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> Deref for AuthorityMutexGuard<'_, Tag, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self.guard.as_deref() {
            Some(value) => value,
            None => fatal_invariant_or_shutdown(format_args!(
                "authority guard was accessed while released for a wait"
            )),
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> DerefMut for AuthorityMutexGuard<'_, Tag, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self.guard.as_deref_mut() {
            Some(value) => value,
            None => fatal_invariant_or_shutdown(format_args!(
                "authority guard was mutably accessed while released for a wait"
            )),
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> AuthorityMutexGuard<'_, Tag, T> {
    /// Consumes the exact held mutex authority into its only normal unlock.
    pub(crate) fn terminal_release(mut self) {
        let guard = self.guard.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("authority mutex guard terminalized twice")
        });
        audit::release(self.instance);
        audit::mark_mutex_released(self.audit_state, self.instance);
        drop(ManuallyDrop::into_inner(guard));
    }
}

#[cfg(any(test, feature = "authority-audit"))]
impl<Tag: AuthoritySpec, T> Drop for AuthorityMutexGuard<'_, Tag, T> {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-synchronization-authoritymutexguard-drop|drop"]
    fn drop(&mut self) {
        if self.guard.is_some() {
            record_authority_mutex_abandonment();
        }
    }
}

#[must_use = "control-plane cell ownership must be installed or explicitly discarded"]
/// Nonblocking exclusive ownership for state whose only runtime writer is the control plane.
///
/// The state word is the sole claim: its CAS grants the guard access, the consuming terminal
/// publishes mutations and returns `Free`, and armed destruction publishes terminal poison.
/// The primitive has no blocking wait, retry loop, callback, or poison recovery.
///
/// SAFETY: only the unique non-cloneable guard minted by the CAS reaches the `UnsafeCell`.
pub(crate) struct ControlPlaneCellV1<Tag: AuthoritySpec, T> {
    #[cfg(not(all(test, loom)))]
    state: AuthorityAtomic<Tag, AtomicU8>,
    #[cfg(all(test, loom))]
    state: AuthorityAtomic<Tag, ModeledAtomicU8>,
    // SAFETY: only the non-cloneable CAS guard accesses this storage; Loom retains its tracked
    // `MutPtr` for that entire ownership interval.
    value: UnsafeCell<T>,
    instance: AuthorityInstance,
}

impl<Tag: AuthoritySpec, T> ReviewedSynchronizationOwnerV1 for ControlPlaneCellV1<Tag, T> {}

// SAFETY: only the unique CAS guard accesses `value`; moving `T` between threads is sound when
// `T: Send`, and shared cell references never expose a shared reference to the contained value.
unsafe impl<Tag: AuthoritySpec, T: Send> Sync for ControlPlaneCellV1<Tag, T> {}

impl<Tag: AuthoritySpec, T> ControlPlaneCellV1<Tag, T> {
    pub(crate) fn new(value: T, instance: AuthorityInstance) -> Self {
        assert_reviewed_synchronization_owner::<Self>();
        #[cfg(not(all(test, loom)))]
        let claim_word = AtomicU8::new(CONTROL_PLANE_CELL_FREE);
        #[cfg(all(test, loom))]
        let claim_word = ModeledAtomicU8::new(CONTROL_PLANE_CELL_FREE);
        Self {
            state: Self::new_claim_word(claim_word),
            value: UnsafeCell::new(value),
            instance,
        }
    }

    pub(crate) fn discard_uninstalled(self) {}

    #[track_caller]
    pub(crate) fn try_lock(
        &self,
    ) -> Result<ControlPlaneCellGuardV1<'_, Tag, T>, AuthorityTryLockError> {
        audit::validate_atomic_access(Tag::RECORD.id, Tag::ATOMIC_PROTOCOL, Ordering::Acquire);
        if self.state.inner.load(Ordering::Acquire) == CONTROL_PLANE_CELL_POISONED {
            return Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                Tag::RECORD.id,
            )));
        }
        audit::validate_acquisition(self.instance).map_err(AuthorityTryLockError::Authority)?;
        audit::validate_atomic_access(Tag::RECORD.id, Tag::ATOMIC_PROTOCOL, Ordering::AcqRel);
        match self.state.inner.compare_exchange(
            CONTROL_PLANE_CELL_FREE,
            CONTROL_PLANE_CELL_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(CONTROL_PLANE_CELL_POISONED) => {
                return Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                    Tag::RECORD.id,
                )));
            }
            Err(_) => return Err(AuthorityTryLockError::WouldBlock),
        }
        if let Err(error) = audit::acquire(self.instance, std::panic::Location::caller()) {
            self.release_claim();
            return Err(AuthorityTryLockError::Authority(error));
        }
        Ok(ControlPlaneCellGuardV1 {
            owner: self,
            armed: true,
            #[cfg(all(test, loom))]
            value: Some(ManuallyDrop::new(self.value.get_mut())),
            _tag: PhantomData,
        })
    }

    #[track_caller]
    pub(crate) fn lock(&self) -> Result<ControlPlaneCellGuardV1<'_, Tag, T>, AuthorityError> {
        self.try_lock().map_err(|error| match error {
            AuthorityTryLockError::WouldBlock => {
                AuthorityError::ExclusiveOwnershipBusy(Tag::RECORD.id)
            }
            AuthorityTryLockError::Authority(error) => error,
        })
    }

    fn new_claim_word<Atomic>(inner: Atomic) -> AuthorityAtomic<Tag, Atomic> {
        AuthorityAtomic {
            inner,
            protocol: Tag::ATOMIC_PROTOCOL,
            _tag: PhantomData,
        }
    }

    fn release_claim(&self) {
        audit::validate_atomic_access(Tag::RECORD.id, Tag::ATOMIC_PROTOCOL, Ordering::Release);
        self.state
            .inner
            .store(CONTROL_PLANE_CELL_FREE, Ordering::Release);
    }

    fn poison_claim(&self) {
        self.state
            .inner
            .store(CONTROL_PLANE_CELL_POISONED, Ordering::Release);
        #[cfg(not(test))]
        latch_emergency_failure_code(runtime_fatal_emergency_failure_code(4));
    }

    #[cfg(all(test, loom))]
    pub(crate) fn is_claimed_for_test(&self) -> bool {
        self.state.inner.load(Ordering::Acquire) == CONTROL_PLANE_CELL_CLAIMED
    }
}

#[must_use = "control-plane cell authority must remain held until guard release"]
// The claim owns mutable access; its core governs lifecycle and poison exclusion.
#[doc = "pkthere-semantic-classification|synchronization-owner"]
pub(crate) struct ControlPlaneCellGuardV1<'a, Tag: AuthoritySpec, T> {
    owner: &'a ControlPlaneCellV1<Tag, T>,
    armed: bool,
    #[cfg(all(test, loom))]
    value: Option<ManuallyDrop<MutPtr<T>>>,
    _tag: PhantomData<Tag>,
}

impl<Tag: AuthoritySpec, T> SealedConsumingTransactionV1 for ControlPlaneCellGuardV1<'_, Tag, T> {}

impl<Tag: AuthoritySpec, T> Deref for ControlPlaneCellGuardV1<'_, Tag, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        #[cfg(all(test, loom))]
        return modeled_tracked_value_for_read(&self.value);
        #[cfg(not(all(test, loom)))]
        // SAFETY: construction requires the unique CAS ownership claim and the
        // guard cannot be cloned. The claim remains set for this lifetime.
        unsafe {
            &*self.owner.value.get()
        }
    }
}

impl<Tag: AuthoritySpec, T> DerefMut for ControlPlaneCellGuardV1<'_, Tag, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        #[cfg(all(test, loom))]
        return modeled_tracked_value_for_write(&mut self.value);
        #[cfg(not(all(test, loom)))]
        // SAFETY: the non-cloneable guard is the sole owner admitted by the
        // state word, so no other reference to the value can coexist.
        unsafe {
            &mut *self.owner.value.get()
        }
    }
}

impl<Tag: AuthoritySpec, T> Drop for ControlPlaneCellGuardV1<'_, Tag, T> {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-synchronization-controlplanecellguard-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            // An armed lexical exit is abandonment even without a panic. The
            // partially-mutated value is never exposed to a successor.
            self.owner.poison_claim();
        }
    }
}

impl<Tag: AuthoritySpec, T> ControlPlaneCellGuardV1<'_, Tag, T> {
    /// Consumes the exact cell claim into the sole normal Free transition.
    pub(crate) fn terminal_release(mut self) {
        #[cfg(all(test, loom))]
        drop(self.value.take().map(ManuallyDrop::into_inner));
        audit::release(self.owner.instance);
        self.owner.release_claim();
        self.armed = false;
    }
}

#[cfg(all(test, miri))]
mod miri_tests;
#[cfg(test)]
mod poison_tests;

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> ControlPlaneCellV1<Tag, T> {
    /// Exercises the same CAS ownership and tracked value access as production
    /// while using an actor-scoped audit context instead of process TLS.
    pub(crate) fn try_lock_modeled<'a>(
        &'a self,
        context: &'a ModeledAuthorityContextV1,
    ) -> Result<ModeledControlPlaneCellGuardV1<'a, Tag, T>, AuthorityTryLockError> {
        if self.state.inner.load(Ordering::Acquire) == CONTROL_PLANE_CELL_POISONED {
            return Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                Tag::RECORD.id,
            )));
        }
        context
            .acquire(self.instance)
            .map_err(AuthorityTryLockError::Authority)?;
        let claim = self.state.inner.compare_exchange(
            CONTROL_PLANE_CELL_FREE,
            CONTROL_PLANE_CELL_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if let Err(observed) = claim {
            context.release(self.instance);
            return if observed == CONTROL_PLANE_CELL_POISONED {
                Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
                    Tag::RECORD.id,
                )))
            } else {
                Err(AuthorityTryLockError::WouldBlock)
            };
        }
        Ok(ModeledControlPlaneCellGuardV1 {
            owner: Some(self),
            context,
            value: Some(ManuallyDrop::new(self.value.get_mut())),
            _tag: PhantomData,
        })
    }
}

#[cfg(all(test, loom))]
#[must_use = "modeled control-plane authority must remain held until guard release"]
pub(crate) struct ModeledControlPlaneCellGuardV1<'a, Tag: AuthoritySpec, T> {
    owner: Option<&'a ControlPlaneCellV1<Tag, T>>,
    context: &'a ModeledAuthorityContextV1,
    value: Option<ManuallyDrop<MutPtr<T>>>,
    _tag: PhantomData<Tag>,
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> Deref for ModeledControlPlaneCellGuardV1<'_, Tag, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.modeled_value_for_read()
    }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> DerefMut for ModeledControlPlaneCellGuardV1<'_, Tag, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.modeled_value_for_write()
    }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> ModeledControlPlaneCellGuardV1<'_, Tag, T> {
    fn modeled_value_for_read(&self) -> &T {
        modeled_tracked_value_for_read(&self.value)
    }

    fn modeled_value_for_write(&mut self) -> &mut T {
        modeled_tracked_value_for_write(&mut self.value)
    }

    /// Models the fixed unwind terminal transition without asking Loom to
    /// treat an actor panic as a successful execution. Native and Miri tests
    /// separately exercise the real `thread::panicking()` Drop path.
    pub(crate) fn poison_for_modeled_unwind(mut self) {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "modeled control-plane owner terminalizes exactly once",
            )
        });
        self.context.abandoned.store(true, Ordering::Release);
        owner.poison_claim();
    }

    /// Exact weakened control: releases an abandoned claim as Free instead of
    /// terminal Poisoned so Loom can prove that a successor observes partial
    /// mutation. Production never calls this transition.
    pub(crate) fn weakened_release_abandoned_claim(mut self) {
        drop(self.value.take().map(ManuallyDrop::into_inner));
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("weakened modeled owner terminalizes exactly once")
        });
        self.context.release(owner.instance);
        owner.release_claim();
    }

    pub(crate) fn terminal_release(mut self) {
        drop(self.value.take().map(ManuallyDrop::into_inner));
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "modeled control-plane owner terminalizes exactly once",
            )
        });
        self.context.release(owner.instance);
        owner.release_claim();
    }
}

#[cfg(all(test, loom))]
fn modeled_tracked_value_for_read<T>(value: &Option<ManuallyDrop<MutPtr<T>>>) -> &T {
    let Some(value) = value.as_ref() else {
        fatal_invariant_or_shutdown_static(
            "control-plane cell guard lost its tracked value ownership",
        );
    };
    // SAFETY: the tracked pointer remains owned by the non-cloneable guard for
    // the full CAS-claim interval. This path creates only a shared view.
    let tracked: &MutPtr<T> = value;
    unsafe { &*tracked.deref() }
}

#[cfg(all(test, loom))]
impl<Tag: AuthoritySpec, T> Drop for ModeledControlPlaneCellGuardV1<'_, Tag, T> {
    fn drop(&mut self) {
        let Some(owner) = self.owner.take() else {
            return;
        };
        self.context.abandoned.store(true, Ordering::Release);
        owner.poison_claim();
    }
}

#[track_caller]
pub(crate) fn audited_operation(operation: OperationId) -> AuditedOperationScope {
    match AuditedOperationScope::enter(operation) {
        Ok(scope) => scope,
        Err(error) => fatal_invariant_or_shutdown(format_args!(
            "{operation:?} operation scope rejected its held authorities: {error}"
        )),
    }
}

#[must_use]
pub(crate) struct AuthorityAtomic<Tag: AuthoritySpec, Atomic> {
    pub(super) inner: Atomic,
    pub(super) protocol: super::AtomicProtocolId,
    pub(super) _tag: PhantomData<Tag>,
}

impl<Tag: AuthoritySpec, Atomic> ReviewedSynchronizationOwnerV1 for AuthorityAtomic<Tag, Atomic> {}

pub(crate) trait AtomicCompareExchange {
    type Value;

    fn compare_exchange_raw(
        &self,
        current: Self::Value,
        new: Self::Value,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Self::Value, Self::Value>;
}

pub(crate) trait AtomicCheckedAdd {
    type Value;

    fn checked_add_raw(
        &self,
        increment: Self::Value,
        set_order: Ordering,
        fetch_order: Ordering,
    ) -> Result<Self::Value, Self::Value>;

    fn saturating_add_raw(
        &self,
        increment: Self::Value,
        set_order: Ordering,
        fetch_order: Ordering,
    ) -> Self::Value;
}

macro_rules! impl_atomic_compare_exchange {
    ($atomic:ty, $value:ty) => {
        impl AtomicCompareExchange for $atomic {
            type Value = $value;

            fn compare_exchange_raw(
                &self,
                current: Self::Value,
                new: Self::Value,
                success: Ordering,
                failure: Ordering,
            ) -> Result<Self::Value, Self::Value> {
                self.compare_exchange(current, new, success, failure)
            }
        }
    };
}

macro_rules! impl_atomic_checked_add {
    ($atomic:ty, $value:ty) => {
        impl AtomicCheckedAdd for $atomic {
            type Value = $value;

            fn checked_add_raw(
                &self,
                increment: Self::Value,
                set_order: Ordering,
                fetch_order: Ordering,
            ) -> Result<Self::Value, Self::Value> {
                self.try_update(set_order, fetch_order, |value| value.checked_add(increment))
            }

            fn saturating_add_raw(
                &self,
                increment: Self::Value,
                set_order: Ordering,
                fetch_order: Ordering,
            ) -> Self::Value {
                self.try_update(set_order, fetch_order, |value| {
                    Some(value.saturating_add(increment))
                })
                .unwrap_or_else(|value| value)
            }
        }
    };
}

// The process-deadline production primitive is indexed as an explicit impl so
// its reviewed CAS body and type binding are part of the semantic proof.
impl AtomicCompareExchange for AtomicU64 {
    type Value = u64;

    fn compare_exchange_raw(
        &self,
        current: Self::Value,
        new: Self::Value,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Self::Value, Self::Value> {
        self.compare_exchange(current, new, success, failure)
    }
}
impl_atomic_compare_exchange!(AtomicBool, bool);
impl_atomic_compare_exchange!(AtomicU8, u8);
impl_atomic_compare_exchange!(AtomicU32, u32);
#[cfg(all(test, loom))]
impl_atomic_compare_exchange!(ModeledAtomicBool, bool);
impl_atomic_checked_add!(AtomicU64, u64);
impl_atomic_checked_add!(AtomicU16, u16);
impl_atomic_checked_add!(AtomicUsize, usize);

mod atomic_extensions;
pub(crate) use atomic_extensions::AuthorityOnceLock;
