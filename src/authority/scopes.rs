use super::{AuthorityError, AuthorityInstance, AuthoritySpec, OperationId, audit};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::alloc::Layout;
use std::fmt;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Weak;
use std::sync::atomic::AtomicUsize;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
const LOOM_SCOPE_ACTOR_STACK_BYTES: usize = 4 * 1024 * 1024;
#[cfg(all(test, any(miri, all(loom, not(target_env = "musl")))))]
use crate::authority::runtime_wait::finalize_current_thread;

#[cfg(test)]
std::thread_local! {
    static TEST_SCOPE_ABANDONMENTS: std::cell::Cell<[u64; 3]> = const { std::cell::Cell::new([0; 3]) };
}

fn record_scope_abandonment(kind: usize) {
    #[cfg(test)]
    TEST_SCOPE_ABANDONMENTS.with(|counts| {
        let mut next = counts.get();
        next[kind] = next[kind].saturating_add(1);
        counts.set(next);
    });
    #[cfg(not(test))]
    latch_emergency_failure_code(runtime_fatal_emergency_failure_code(6 + kind as u8));
}

#[cfg(test)]
pub(crate) fn reset_scope_abandonments_for_test() {
    TEST_SCOPE_ABANDONMENTS.with(|counts| counts.set([0; 3]));
}

#[cfg(test)]
pub(crate) fn scope_abandonments_for_test() -> [u64; 3] {
    TEST_SCOPE_ABANDONMENTS.with(std::cell::Cell::get)
}

/// The only production boundary for incrementing a standard shared-owner
/// reference count. Serving-worker audit can therefore attribute the RMW even
/// when no project authority guard is currently held.
#[track_caller]
pub(crate) fn clone_shared_owner<T: ?Sized>(owner: &Arc<T>) -> Arc<T> {
    let operation = super::audited_operation(OperationId::RefcountClone);
    let clone = Arc::clone(owner);
    operation.terminal_release();
    clone
}

/// Heap request for a sized standard shared owner, including its two counters
/// and alignment. Constructor-byte tests keep this layout tied to the active
/// standard library; this is not the size of the pointer stored by its caller.
pub(crate) fn shared_owner_allocation_bytes_v1<T>() -> Option<usize> {
    let (layout, _) = Layout::new::<[AtomicUsize; 2]>()
        .extend(Layout::new::<T>())
        .ok()?;
    Some(layout.pad_to_align().size())
}

/// The only production boundary for upgrading a standard weak shared owner.
#[cfg(test)]
#[track_caller]
pub(crate) fn upgrade_shared_owner<T: ?Sized>(owner: &Weak<T>) -> Option<Arc<T>> {
    let operation = super::audited_operation(OperationId::RefcountUpgrade);
    let upgraded = owner.upgrade();
    operation.terminal_release();
    upgraded
}

#[must_use]
pub(crate) struct AuthorityScope<Tag: AuthoritySpec> {
    instance: AuthorityInstance,
    active: bool,
    _tag: PhantomData<Tag>,
}

impl<Tag: AuthoritySpec> super::SealedConsumingTransactionV1 for AuthorityScope<Tag> {}

impl<Tag: AuthoritySpec> fmt::Debug for AuthorityScope<Tag> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorityScope")
            .field("instance", &self.instance)
            .field("active", &self.active)
            .finish()
    }
}

#[must_use]
pub(crate) struct AuditedOperationScope {
    id: OperationId,
    active: bool,
}

impl super::SealedConsumingTransactionV1 for AuditedOperationScope {}

#[must_use]
pub(crate) struct AuditedPollWait {
    active: bool,
    operation: Option<ManuallyDrop<AuditedOperationScope>>,
}

impl super::SealedConsumingTransactionV1 for AuditedPollWait {}

impl Drop for AuditedPollWait {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-scopes-auditedpollwait-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            record_scope_abandonment(1);
        }
    }
}

impl AuditedPollWait {
    pub(crate) fn terminal_release(mut self) {
        audit::finish_poll_wait();
        self.active = false;
        let operation = ManuallyDrop::into_inner(self.operation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("poll wait lost its exact operation token")
        }));
        operation.terminal_release();
    }
}

impl AuditedOperationScope {
    #[track_caller]
    pub(crate) fn enter(id: OperationId) -> Result<Self, AuthorityError> {
        audit::enter_operation(id)?;
        Ok(Self { id, active: true })
    }

    #[track_caller]
    pub(crate) fn begin_poll_wait(self) -> AuditedPollWait {
        if !matches!(
            self.id,
            OperationId::AllowedIngressWait
                | OperationId::AllowedReadinessWait
                | OperationId::AllowedShutdownWait
        ) || !self.active
        {
            fatal_invariant_or_shutdown(format_args!(
                "poll wait requires one live registered poll-wait operation token"
            ));
        }
        audit::begin_poll_wait(self.id, std::panic::Location::caller().line());
        AuditedPollWait {
            active: true,
            operation: Some(ManuallyDrop::new(self)),
        }
    }

    pub(crate) fn terminal_release(mut self) {
        if self.active {
            audit::leave_operation(self.id);
            self.active = false;
        }
    }
}

impl Drop for AuditedOperationScope {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-scopes-auditedoperationscope-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            record_scope_abandonment(2);
        }
    }
}

impl<Tag: AuthoritySpec> AuthorityScope<Tag> {
    #[track_caller]
    pub(crate) fn enter(instance: AuthorityInstance) -> Result<Self, AuthorityError> {
        Self::enter_at(instance, std::panic::Location::caller())
    }

    pub(crate) fn enter_at(
        instance: AuthorityInstance,
        location: &'static std::panic::Location<'static>,
    ) -> Result<Self, AuthorityError> {
        audit::acquire(instance, location)?;
        Ok(Self {
            instance,
            active: true,
            _tag: PhantomData,
        })
    }

    /// Consumes the exact authority scope into its normal terminal release.
    /// Ownership-bearing transaction cores use this form so a caller cannot
    /// separate release from destruction or pair it with another permit.
    pub(crate) fn terminal_release(mut self) {
        if self.active {
            audit::release(self.instance);
            self.active = false;
        }
    }
}

impl<Tag: AuthoritySpec> Drop for AuthorityScope<Tag> {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-scopes-authorityscope-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            record_scope_abandonment(0);
        }
    }
}

/// Consuming bootstrap ownership for a value with exactly one runtime consumer.
///
/// The wrapped value cannot be cloned or claimed through shared state. Startup
/// must move this token directly into the component that owns consumption.
#[must_use]
pub(crate) struct SingleConsumerTransferV1<T> {
    value: T,
}

impl<T> SingleConsumerTransferV1<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self { value }
    }

    pub(crate) fn transfer(self) -> T {
        self.value
    }
}

#[cfg(all(test, not(loom)))]
mod allocation_tests {
    use super::{AuditedOperationScope, OperationId};
    use crate::allocation_test_support::count_allocations;
    use crate::authority::runtime_wait::finalize_current_thread;
    use crate::authority::runtime_wait::initialize_current_thread;

    #[test]
    #[doc = "pkthere-evidence|audited-poll-wait-normal-terminal-native|AUTH-UNWIND-001|production-core|native|authority::scopes::allocation_tests::normal_poll_wait_terminal_releases_exact_operation_without_allocation"]
    #[doc = "pkthere-allocation-supplement|audited-poll-wait-normal-terminal-v1"]
    fn normal_poll_wait_terminal_releases_exact_operation_without_allocation() {
        std::thread::spawn(|| {
            initialize_current_thread();
            super::reset_scope_abandonments_for_test();
            let operation = AuditedOperationScope::enter(OperationId::AllowedShutdownWait)
                .expect("enter exact poll-wait operation");
            let wait = operation.begin_poll_wait();
            let ((), allocations) = count_allocations(|| wait.terminal_release());
            assert_eq!(allocations, 0);
            assert_eq!(super::scope_abandonments_for_test(), [0; 3]);
            finalize_current_thread();
        })
        .join()
        .expect("join exact poll-wait terminal allocation actor");
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
fn spawn_scope_actor<T: Send + 'static>(
    actor: impl FnOnce() -> T + Send + 'static,
) -> loom::thread::JoinHandle<T> {
    loom::thread::Builder::new()
        .stack_size(LOOM_SCOPE_ACTOR_STACK_BYTES)
        .spawn(actor)
        .expect("spawn modeled scope actor")
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|audited-poll-wait-consuming-terminal-loom|AUTH-UNWIND-001|production-core|loom|authority::scopes::production_audited_poll_wait_terminalizes_each_exact_operation_once"]
fn production_audited_poll_wait_terminalizes_each_exact_operation_once() {
    loom::model(|| {
        let actor = || {
            assert!(super::runtime_wait::initialize_current_thread());
            let operation = AuditedOperationScope::enter(OperationId::AllowedShutdownWait)
                .expect("enter modeled poll-wait operation");
            operation.begin_poll_wait().terminal_release();
            assert_eq!(
                super::operation_count_for_test(OperationId::AllowedShutdownWait),
                1
            );
            finalize_current_thread();
        };
        let first = spawn_scope_actor(actor);
        let second = spawn_scope_actor(actor);
        first.join().expect("first exact poll-wait actor");
        second.join().expect("second exact poll-wait actor");
    });
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "split poll-wait finality escaped fixed abandonment evidence")]
#[doc = "pkthere-evidence|audited-poll-wait-split-finality-weakened|AUTH-UNWIND-001|negative-control|loom|authority::scopes::weakened_split_poll_wait_cleanup_cannot_consume_the_bound_owner"]
fn weakened_split_poll_wait_cleanup_cannot_consume_the_bound_owner() {
    loom::model(|| {
        let actor = spawn_scope_actor(|| {
            assert!(super::runtime_wait::initialize_current_thread());
            reset_scope_abandonments_for_test();
            let operation = AuditedOperationScope::enter(OperationId::AllowedShutdownWait)
                .expect("enter weakened poll-wait operation");
            let mut wait = operation.begin_poll_wait();

            // Exact weakened behavior: separately finish the wait and extract
            // its operation token without consuming the bound transaction.
            audit::finish_poll_wait();
            let operation = ManuallyDrop::into_inner(
                wait.operation
                    .take()
                    .expect("weakened operation token remains bound"),
            );
            operation.terminal_release();
            drop(wait);
            let abandonments = scope_abandonments_for_test();
            finalize_current_thread();
            abandonments
        });
        assert_eq!(
            actor.join().expect("weakened split-finality actor"),
            [0; 3],
            "split poll-wait finality escaped fixed abandonment evidence"
        );
    });
}

#[cfg(all(test, miri))]
#[test]
#[doc = "pkthere-miri|Audited poll-wait ManuallyDrop operation custody transfers exactly once|pkthere|--bin|pkthere|authority::scopes::audited_poll_wait_normal_terminal_releases_exact_operation_once"]
fn audited_poll_wait_normal_terminal_releases_exact_operation_once() {
    assert!(super::runtime_wait::initialize_current_thread());
    reset_scope_abandonments_for_test();
    let operation = AuditedOperationScope::enter(OperationId::AllowedShutdownWait)
        .expect("enter Miri poll-wait operation");
    operation.begin_poll_wait().terminal_release();
    assert_eq!(scope_abandonments_for_test(), [0; 3]);
    assert_eq!(
        super::operation_count_for_test(OperationId::AllowedShutdownWait),
        1
    );
    finalize_current_thread();
}
