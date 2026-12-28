use super::{PayloadSendResult, RetainedPayloadSendResultV1, SyncBackendTerminalV1};
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::control_plane::WorkerSyncSendTaskV1;
use crate::net::session::HandledSendOutcome;
use loom::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const MODELED_SYNC_BACKEND_READY: usize = 0;
const MODELED_SYNC_BACKEND_CONSUMED: usize = 1;

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum ModeledSyncSubmissionObservationV1 {
    Submitted,
    Failed,
}

/// Exact modeled socket authority. A send result comes only from competing for
/// its one backend operation; callers cannot select a terminal disposition.
#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct ModeledSyncSocketBackendV1 {
    state: AtomicUsize,
}

#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct ModeledSyncSocketSendAuthorityV1<'backend> {
    backend: &'backend ModeledSyncSocketBackendV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct ModeledSyncSocketFailureAuthorityV1<'backend> {
    backend: &'backend ModeledSyncSocketBackendV1,
}

/// Bounded syscall transaction used only by Loom to mint the same sealed send
/// evidence consumed by the production worker-local packet owner. The exact
/// backend authority is retained until the zero-argument operation executes.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ModeledSyncSocketSendV1<'backend> {
    authority: ModeledSyncSocketSendAuthorityV1<'backend>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundModeledSyncSocketSendV1<'backend> {
    send: ModeledSyncSocketSendV1<'backend>,
    task: WorkerSyncSendTaskV1,
}

impl ModeledSyncSocketBackendV1 {
    pub(crate) fn new() -> Self {
        Self {
            state: AtomicUsize::new(MODELED_SYNC_BACKEND_READY),
        }
    }

    /// Consumes the bootstrap into one exact send authority and one independent
    /// environment authority that may close the modeled backend. Neither owner
    /// is cloneable or mintable again from the shared core.
    pub(crate) fn into_owners(
        &mut self,
    ) -> (
        ModeledSyncSocketSendAuthorityV1<'_>,
        ModeledSyncSocketFailureAuthorityV1<'_>,
    ) {
        let backend: &ModeledSyncSocketBackendV1 = self;
        (
            ModeledSyncSocketSendAuthorityV1 { backend },
            ModeledSyncSocketFailureAuthorityV1 { backend },
        )
    }
}

impl<'backend> ModeledSyncSocketSendAuthorityV1<'backend> {
    pub(crate) fn bind_send(self) -> ModeledSyncSocketSendV1<'backend> {
        ModeledSyncSocketSendV1 { authority: self }
    }

    pub(crate) fn bind_task(
        self,
        task: WorkerSyncSendTaskV1,
    ) -> BoundModeledSyncSocketSendV1<'backend> {
        BoundModeledSyncSocketSendV1 {
            send: self.bind_send(),
            task,
        }
    }
}

impl ModeledSyncSocketFailureAuthorityV1<'_> {
    pub(crate) fn close(self) {
        let _closed = self.backend.state.compare_exchange(
            MODELED_SYNC_BACKEND_READY,
            MODELED_SYNC_BACKEND_CONSUMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

impl ModeledSyncSocketSendV1<'_> {
    pub(crate) fn execute(self) -> SyncBackendTerminalV1 {
        let observation = if self
            .authority
            .backend
            .state
            .compare_exchange(
                MODELED_SYNC_BACKEND_READY,
                MODELED_SYNC_BACKEND_CONSUMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            ModeledSyncSubmissionObservationV1::Submitted
        } else {
            ModeledSyncSubmissionObservationV1::Failed
        };
        let outcome = match observation {
            ModeledSyncSubmissionObservationV1::Submitted => HandledSendOutcome::Sent {
                retried_unconnected: false,
                used_unconnected: false,
            },
            ModeledSyncSubmissionObservationV1::Failed => HandledSendOutcome::Failed,
        };
        let at = Instant::now();
        SyncBackendTerminalV1 {
            result: PayloadSendResult::Retained(RetainedPayloadSendResultV1 {
                outcome,
                attempted_at: at,
                completed_at: at,
                deferred_control: None,
            }),
        }
    }
}

impl BoundModeledSyncSocketSendV1<'_> {
    pub(crate) fn execute(self) -> CompletedWorkerSyncSendV1 {
        let terminal = self.send.execute();
        self.task.bind_backend(terminal)
    }
}
