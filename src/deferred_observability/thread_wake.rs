use crate::atomic_core::PendingWakeCoreV1;
use crate::authority::AuthorityOnceLock;
use crate::authority::audited_operation;
use crate::authority::{AtomicProtocolId, AuthorityAtomic, OperationId, tags};
use std::io;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

type DiagnosticWakeAtomicV1 = AuthorityAtomic<tags::Diagnostic, AtomicBool>;

pub(super) struct DiagnosticThreadWakeV1 {
    core: PendingWakeCoreV1<DiagnosticWakeAtomicV1>,
    thread: AuthorityOnceLock<tags::Diagnostic, std::thread::Thread>,
}

impl DiagnosticThreadWakeV1 {
    pub(super) fn new() -> Self {
        Self {
            core: PendingWakeCoreV1::new(AuthorityAtomic::new_bool(
                false,
                AtomicProtocolId::DiagnosticWakeCoalescingV1,
            )),
            thread: AuthorityOnceLock::new(),
        }
    }

    pub(super) fn register_current_thread(&self) -> io::Result<()> {
        self.thread
            .set(std::thread::current())
            .map_err(|_| io::Error::other("diagnostic thread registered twice"))?;
        if self.core.publication_raced_with_drain()
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
        Ok(())
    }

    pub(super) fn notify(&self) {
        self.core.publish();
        if let Some(thread) = self.thread.get() {
            let operation = audited_operation(OperationId::DiagnosticWakeHint);
            thread.unpark();
            operation.terminal_release();
        }
    }

    pub(super) fn begin_drain(&self) {
        self.core.begin_drain();
    }

    pub(super) fn publication_raced_with_drain(&self) -> bool {
        self.core.publication_raced_with_drain()
    }

    pub(super) fn wait_until(&self, deadline: Option<Instant>) {
        if self.publication_raced_with_drain() {
            return;
        }
        let wait = audited_operation(OperationId::DiagnosticDeadlineWait);
        if let Some(deadline) = deadline {
            std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
        } else {
            std::thread::park();
        }
        wait.terminal_release();
    }
}
