#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::StatsFinality;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::net::packet_transaction::client_loop::ClientPacketRunFailureV1;
use crate::net::packet_transaction::upstream::UpstreamPacketRunFailureV1;
use crate::runtime_support::{RuntimeFailure, ThreadOutcome, WorkerBootstrapTokenV1};
use crate::stats::ProducerSealResult::DeadlineExceeded;
use crate::stats::ProducerSealResult::Failed;
use crate::stats::ProducerSealResult::Sealed;
use crate::stats::StatsRecorder;
use std::mem::ManuallyDrop;

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
static WORKER_PACKET_FINALITY_ABANDONMENTS_V1: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
fn record_worker_packet_finality_abandonment_v1() {
    WORKER_PACKET_FINALITY_ABANDONMENTS_V1.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
fn reset_worker_packet_finality_abandonments_v1() {
    WORKER_PACKET_FINALITY_ABANDONMENTS_V1.store(0, Ordering::Relaxed);
}

#[cfg(test)]
fn worker_packet_finality_abandonments_v1() -> u64 {
    WORKER_PACKET_FINALITY_ABANDONMENTS_V1.load(Ordering::Relaxed)
}

/// Unique worker-local authority for the interval in which packet admission,
/// retained storage, receive owners, and receive-frontier obligations may be
/// live. It is minted at worker entry and must be consumed to create drained
/// evidence; a bare `Result` can no longer impersonate packet finality.
#[must_use = "worker packet-finality authority must be consumed at worker termination"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct WorkerPacketFinalityOwnerV1 {
    armed: bool,
}

#[must_use = "bound worker completion must publish exact packet finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundWorkerPacketCompletionV1 {
    owner: WorkerPacketFinalityOwnerV1,
}

#[must_use = "bound worker failure must publish exact packet finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundWorkerPacketFailureV1 {
    owner: WorkerPacketFinalityOwnerV1,
    failure: RuntimeFailure,
}

mod sealed {
    pub trait WorkerPacketRunCausalEvidenceSealedV1 {}
}

/// Sealed causal evidence emitted by a concrete worker loop after it has
/// observed a real failing operation. Sibling modules cannot add a caller-
/// selected terminal value to this surface because they cannot implement the
/// private sealing trait.
pub(super) trait WorkerPacketRunCausalEvidenceV1:
    sealed::WorkerPacketRunCausalEvidenceSealedV1
{
    fn into_failure(self) -> RuntimeFailure;
}

/// Proof that the concrete worker loop has closed packet admission, resolved
/// every worker-local packet and receive-frontier obligation, and returned its
/// receive resources.  Only the worker implementation can mint this token.
#[must_use = "worker packet finality must be followed by statistics sealing"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct WorkerPacketFinalityDrainedV1 {
    result: Result<(), RuntimeFailure>,
    startup_failure: ManuallyDrop<Option<WorkerBootstrapTokenV1>>,
}

/// Proof that packet finality preceded the worker recorder's terminal seal.
#[must_use = "sealed worker statistics must reach terminal publication"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct WorkerStatsSealedV1 {
    result: Result<(), RuntimeFailure>,
    startup_failure: ManuallyDrop<Option<WorkerBootstrapTokenV1>>,
}

pub(super) fn begin_worker_packet_finality() -> WorkerPacketFinalityOwnerV1 {
    WorkerPacketFinalityOwnerV1 { armed: true }
}

impl WorkerPacketFinalityOwnerV1 {
    pub(super) fn bind_completed(self) -> BoundWorkerPacketCompletionV1 {
        BoundWorkerPacketCompletionV1 { owner: self }
    }

    pub(super) fn bind_failure(
        self,
        failure: impl WorkerPacketRunCausalEvidenceV1,
    ) -> BoundWorkerPacketFailureV1 {
        BoundWorkerPacketFailureV1 {
            owner: self,
            failure: failure.into_failure(),
        }
    }
}

impl BoundWorkerPacketCompletionV1 {
    pub(super) fn terminalize(mut self) -> WorkerPacketFinalityDrainedV1 {
        self.owner.armed = false;
        WorkerPacketFinalityDrainedV1 {
            result: Ok(()),
            startup_failure: ManuallyDrop::new(None),
        }
    }
}

impl BoundWorkerPacketFailureV1 {
    pub(super) fn terminalize_startup_failure(
        mut self,
        token: WorkerBootstrapTokenV1,
    ) -> WorkerPacketFinalityDrainedV1 {
        self.owner.armed = false;
        WorkerPacketFinalityDrainedV1 {
            result: Err(self.failure),
            startup_failure: ManuallyDrop::new(Some(token)),
        }
    }

    pub(super) fn terminalize(mut self) -> WorkerPacketFinalityDrainedV1 {
        self.owner.armed = false;
        WorkerPacketFinalityDrainedV1 {
            result: Err(self.failure),
            startup_failure: ManuallyDrop::new(None),
        }
    }
}

impl Drop for WorkerPacketFinalityOwnerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-finality-workerpacketfinalityowner-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(30));
            #[cfg(test)]
            record_worker_packet_finality_abandonment_v1();
        }
    }
}

impl WorkerPacketFinalityDrainedV1 {
    pub(crate) fn seal_stats(self, recorder: StatsRecorder) -> WorkerStatsSealedV1 {
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(StatsFinality);
        let stats_result = match recorder.publish_final() {
            Sealed => Ok(()),
            DeadlineExceeded => Err(RuntimeFailure::fatal_static(
                "worker statistics final publication timed out",
            )),
            Failed => Err(RuntimeFailure::fatal_static(
                "worker statistics final publication failed",
            )),
        };
        WorkerStatsSealedV1 {
            result: self.result.and(stats_result),
            startup_failure: self.startup_failure,
        }
    }
}

impl WorkerStatsSealedV1 {
    #[cfg(test)]
    pub(crate) fn into_result(self) -> Result<(), RuntimeFailure> {
        assert!(
            self.startup_failure.is_none(),
            "startup owner must reach supervised terminal"
        );
        self.result
    }

    pub(crate) fn supervision_outcome(&self) -> ThreadOutcome {
        match self.result {
            Ok(()) => ThreadOutcome::Completed,
            Err(error) => ThreadOutcome::Failed(error),
        }
    }

    pub(crate) fn complete_after_publication(self) {
        if let Some(token) = ManuallyDrop::into_inner(self.startup_failure) {
            token.cancel_before_start();
        }
    }
}

#[cfg(test)]
mod tests;

impl sealed::WorkerPacketRunCausalEvidenceSealedV1 for ClientPacketRunFailureV1 {}

impl sealed::WorkerPacketRunCausalEvidenceSealedV1 for UpstreamPacketRunFailureV1 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests;
