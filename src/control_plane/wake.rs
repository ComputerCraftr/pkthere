use crate::atomic_core::AtomicBoolAuthority as _;
use crate::atomic_core::PendingWakeCoreV1;
use crate::authority::AtomicProtocolId::ControlWakeCoalescing;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::OperationId;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::audited_operation;
use crate::authority::clone_shared_owner;
use crate::authority::tags::WakeGeneration;
use crate::runtime_support::{RuntimeFailure, ShutdownControllerV1};
use std::sync::Arc;
use std::time::Instant;

/// Durable, capacity-one control-plane wake ownership.
///
/// Queue and lifecycle state are authoritative. This token only prevents the
/// consumer from sleeping after a producer has published durable work. `Full`
/// therefore means that an equivalent wake is already pending.
#[must_use]
pub(crate) struct PendingControlWakeProducerV1 {
    shared: Arc<ControlWakeSharedV1>,
}

#[must_use]
pub(crate) struct PendingControlWakeConsumerV1 {
    shared: Arc<ControlWakeSharedV1>,
}

struct ControlWakeSharedV1 {
    core: PendingWakeCoreV1<AuthorityAtomic<WakeGeneration, std::sync::atomic::AtomicBool>>,
    thread: AuthorityOnceLock<WakeGeneration, std::thread::Thread>,
    closed: AuthorityAtomic<WakeGeneration, std::sync::atomic::AtomicBool>,
}

// The physical wrapper owns two facets of the cataloged ControlWakeCoalescing
// protocol: the pending/drain core and its monotonic producer-close latch.
impl ReviewedSynchronizationOwnerV1 for ControlWakeSharedV1 {}

pub(crate) fn pending_control_wake_v1()
-> (PendingControlWakeProducerV1, PendingControlWakeConsumerV1) {
    let shared = Arc::new(ControlWakeSharedV1 {
        core: PendingWakeCoreV1::new(AuthorityAtomic::new_bool(false, ControlWakeCoalescing)),
        thread: AuthorityOnceLock::new(),
        closed: AuthorityAtomic::new_bool(false, ControlWakeCoalescing),
    });
    (
        PendingControlWakeProducerV1 {
            shared: clone_shared_owner(&shared),
        },
        PendingControlWakeConsumerV1 { shared },
    )
}

impl PendingControlWakeProducerV1 {
    pub(crate) fn clone_for_transfer(&self) -> Self {
        Self {
            shared: clone_shared_owner(&self.shared),
        }
    }

    /// Explicit cold-path retirement for a producer that never entered a
    /// worker publication. Keeping the refcount release out of an abandonment
    /// `Drop` preserves fixed-evidence-only unwind behavior.
    pub(crate) fn terminal_release(self) {}

    /// Consumes the unique producer for a private auxiliary-thread wake and
    /// publishes permanent close evidence before waking its consumer.
    pub(super) fn terminal_close_consumer(self) {
        self.shared.closed.store_release(true);
        if let Some(thread) = self.shared.thread.get() {
            thread.unpark();
        }
    }

    #[track_caller]
    pub(crate) fn notify(&self) {
        self.shared.core.publish();
        if let Some(thread) = self.shared.thread.get() {
            let operation = audited_operation(OperationId::ControlWakeHint);
            thread.unpark();
            operation.terminal_release();
        }
    }
}

impl PendingControlWakeConsumerV1 {
    #[cfg(test)]
    pub(crate) fn producer_for_test(&self) -> PendingControlWakeProducerV1 {
        PendingControlWakeProducerV1 {
            shared: clone_shared_owner(&self.shared),
        }
    }

    pub(crate) fn register_current_thread(&self) -> Result<(), RuntimeFailure> {
        self.shared
            .thread
            .set(std::thread::current())
            .map_err(|_| RuntimeFailure::fatal_static("control wake consumer registered twice"))?;
        if self.shared.core.publication_raced_with_drain()
            && let Some(thread) = self.shared.thread.get()
        {
            thread.unpark();
        }
        Ok(())
    }

    pub(super) fn begin_drain(&self) -> Result<(), RuntimeFailure> {
        self.shared.core.begin_drain();
        Ok(())
    }

    pub(super) fn publication_raced_with_drain(&self) -> bool {
        self.shared.core.publication_raced_with_drain()
    }

    #[track_caller]
    pub(crate) fn wait_until(
        &self,
        deadline: Instant,
        shutdown: &ShutdownControllerV1,
    ) -> Result<(), RuntimeFailure> {
        if shutdown.is_requested() {
            return Ok(());
        }
        if self.publication_raced_with_drain() {
            return Ok(());
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default();
        let wait = audited_operation(OperationId::ControlWakeWait);
        std::thread::park_timeout(remaining);
        wait.terminal_release();
        Ok(())
    }

    /// Event-loop wait used after shutdown has been requested while physical
    /// worker-resource acknowledgements are still outstanding. Unlike the
    /// serving wait, shutdown itself is not a reason to return immediately;
    /// only a persistent publication token or the absolute retirement
    /// deadline completes this idle phase.
    pub(crate) fn wait_for_retirement_until(&self, deadline: Instant) {
        if self.publication_raced_with_drain() {
            return;
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default();
        let wait = audited_operation(OperationId::ControlWakeWait);
        std::thread::park_timeout(remaining);
        wait.terminal_release();
    }

    pub(crate) fn wait(&self) -> Result<(), RuntimeFailure> {
        if self.shared.closed.load_acquire() {
            return Err(RuntimeFailure::fatal_static("control wake producer closed"));
        }
        if !self.publication_raced_with_drain() {
            let wait = audited_operation(OperationId::ControlWakeWait);
            std::thread::park();
            wait.terminal_release();
        }
        if self.shared.closed.load_acquire() {
            Err(RuntimeFailure::fatal_static("control wake producer closed"))
        } else {
            Ok(())
        }
    }
}
