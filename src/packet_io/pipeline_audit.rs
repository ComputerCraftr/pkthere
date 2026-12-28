#[cfg(all(test, not(loom)))]
use crate::authority::AtomicProtocolId::DiagnosticCounter as DiagnosticCounterProtocol;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::AuditedOperationScope;
#[cfg(all(test, not(loom)))]
use crate::authority::AuthorityAtomic;
#[cfg(test)]
use crate::authority::OperationId::PipelineBarrier;
#[cfg(all(feature = "authority-audit", not(test)))]
use crate::authority::OperationId::PipelineCheckpoint;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::{
    PipelineAfterSend, PipelineBeforeSend, PipelineFlowLane, PipelineReceive, PipelineReplay,
    PipelineSequence, PipelineSnapshot, PipelineSocket,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_pipeline_stage;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
#[cfg(all(test, not(loom)))]
use crate::authority::tags::DiagnosticCounter as DiagnosticCounterTag;
use crate::runtime_support::acknowledge_unavailable_target_input;
#[cfg(any(test, feature = "authority-audit"))]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(all(test, not(loom)))]
use crate::test_timing::PIPELINE_BARRIER_WAIT_SLICE;
#[cfg(all(test, not(loom)))]
use crate::test_timing::PIPELINE_SUITE_WAIT;
#[cfg(all(test, not(loom)))]
const TEST_BARRIER_TOKEN_SHIFT: u32 = 4;
#[cfg(all(test, not(loom)))]
const TEST_BARRIER_DIRECTION_BIT: u64 = 1 << 3;
#[cfg(all(test, not(loom)))]
static TEST_PIPELINE_SUITE_ACTIVE: AuthorityAtomic<
    DiagnosticCounterTag,
    std::sync::atomic::AtomicBool,
> = AuthorityAtomic::new_bool(false, DiagnosticCounterProtocol);

#[cfg(all(test, not(loom)))]
static NEXT_TEST_BARRIER_TOKEN: AuthorityAtomic<
    DiagnosticCounterTag,
    std::sync::atomic::AtomicU64,
> = AuthorityAtomic::new_u64(1, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static ARMED_TEST_BARRIER: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static ARRIVED_TEST_BARRIER: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static RELEASED_TEST_BARRIER: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static OBSERVED_TEST_BARRIER: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static OBSERVED_TEST_ARRIVAL: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);
#[cfg(all(test, not(loom)))]
static OBSERVED_TEST_PROGRESS: AuthorityAtomic<DiagnosticCounterTag, std::sync::atomic::AtomicU64> =
    AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol);

macro_rules! pipeline_stages {
    ($($stage:ident($send:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        pub(crate) enum PipelineStage {
            $($stage),+
        }

        #[cfg(all(test, not(loom)))]
        impl PipelineStage {
            pub(super) const ALL: [Self; pipeline_stages!(@count $($stage),+)] = [$(Self::$stage),+];

            pub(super) const fn is_send(self) -> bool {
                match self {
                    $(Self::$stage => $send),+
                }
            }
        }
    };
    (@count $($stage:ident),+) => {
        <[()]>::len(&[$(pipeline_stages!(@unit $stage)),+])
    };
    (@unit $stage:ident) => { () };
}

pipeline_stages!(
    FlowLaneAcquired(false),
    SnapshotValidated(true),
    ReceiveCompleted(false),
    ReplayAdmitted(false),
    DestinationSocketAcquired(true),
    SequenceReserved(true),
    BeforeSend(true),
    AfterSend(true),
);

#[cfg(all(test, not(loom)))]
thread_local! {
    static TEST_PIPELINE_TOKEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, not(loom)))]
fn encoded_test_barrier(token: u64, c2u: bool, stage: PipelineStage) -> u64 {
    (token << TEST_BARRIER_TOKEN_SHIFT)
        | (u64::from(c2u) * TEST_BARRIER_DIRECTION_BIT)
        | stage as u64
}

#[cfg(all(test, not(loom)))]
fn pause_for_test_barrier(c2u: bool, stage: PipelineStage) {
    let token = TEST_PIPELINE_TOKEN.get();
    if token == 0 {
        return;
    }
    let encoded = encoded_test_barrier(token, c2u, stage);
    let observed = OBSERVED_TEST_BARRIER.load(std::sync::atomic::Ordering::Acquire);
    if observed >> TEST_BARRIER_TOKEN_SHIFT == token
        && (observed & TEST_BARRIER_DIRECTION_BIT) == (encoded & TEST_BARRIER_DIRECTION_BIT)
    {
        OBSERVED_TEST_PROGRESS.store(encoded, std::sync::atomic::Ordering::Release);
    }
    if observed == encoded {
        OBSERVED_TEST_ARRIVAL.store(encoded, std::sync::atomic::Ordering::Release);
    }
    if ARMED_TEST_BARRIER.load(std::sync::atomic::Ordering::Acquire) != encoded {
        return;
    }
    ARRIVED_TEST_BARRIER.store(encoded, std::sync::atomic::Ordering::Release);
    while RELEASED_TEST_BARRIER.load(std::sync::atomic::Ordering::Acquire) != encoded {
        std::thread::park_timeout(PIPELINE_BARRIER_WAIT_SLICE);
    }
}

#[cfg(all(test, not(loom)))]
#[must_use]
pub(crate) struct TestPipelineThreadToken {
    previous: u64,
}

#[cfg(all(test, not(loom)))]
#[must_use]
pub(crate) struct TestPipelineSuiteGuard;

#[cfg(all(test, not(loom)))]
impl TestPipelineSuiteGuard {
    pub(crate) fn acquire() -> Result<Self, &'static str> {
        let deadline = std::time::Instant::now() + PIPELINE_SUITE_WAIT;
        loop {
            match TEST_PIPELINE_SUITE_ACTIVE.compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self),
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::park_timeout(PIPELINE_BARRIER_WAIT_SLICE);
                }
                Err(_) => return Err("another pipeline audit test did not finish"),
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
impl Drop for TestPipelineSuiteGuard {
    fn drop(&mut self) {
        TEST_PIPELINE_SUITE_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(all(test, not(loom)))]
impl TestPipelineThreadToken {
    pub(crate) fn install(token: u64) -> Self {
        let previous = TEST_PIPELINE_TOKEN.replace(token);
        Self { previous }
    }
}

#[cfg(all(test, not(loom)))]
impl Drop for TestPipelineThreadToken {
    fn drop(&mut self) {
        TEST_PIPELINE_TOKEN.set(self.previous);
    }
}

#[cfg(all(test, not(loom)))]
#[must_use]
pub(crate) struct TestPipelinePause {
    token: u64,
    encoded: u64,
    observed: u64,
    released: bool,
}

#[cfg(all(test, not(loom)))]
impl TestPipelinePause {
    pub(crate) fn arm(c2u: bool, stage: PipelineStage) -> Result<Self, &'static str> {
        let token = NEXT_TEST_BARRIER_TOKEN
            .checked_add(
                1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| "pipeline test barrier token exhausted")?;
        let encoded = encoded_test_barrier(token, c2u, stage);
        let observed = encoded_test_barrier(token, !c2u, PipelineStage::AfterSend);
        OBSERVED_TEST_BARRIER
            .compare_exchange(
                0,
                observed,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| "one pipeline audit test armed overlapping observation")?;
        ARMED_TEST_BARRIER
            .compare_exchange(
                0,
                encoded,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| {
                OBSERVED_TEST_BARRIER.store(0, std::sync::atomic::Ordering::Release);
                "one pipeline audit test armed overlapping barriers"
            })?;
        ARRIVED_TEST_BARRIER.store(0, std::sync::atomic::Ordering::Release);
        RELEASED_TEST_BARRIER.store(0, std::sync::atomic::Ordering::Release);
        OBSERVED_TEST_ARRIVAL.store(0, std::sync::atomic::Ordering::Release);
        OBSERVED_TEST_PROGRESS.store(0, std::sync::atomic::Ordering::Release);
        Ok(Self {
            token,
            encoded,
            observed,
            released: false,
        })
    }

    pub(crate) const fn token(&self) -> u64 {
        self.token
    }

    pub(crate) fn wait_until_arrived(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if ARRIVED_TEST_BARRIER.load(std::sync::atomic::Ordering::Acquire) == self.encoded {
                return true;
            }
            std::thread::park_timeout(PIPELINE_BARRIER_WAIT_SLICE);
        }
        false
    }

    pub(crate) fn wait_until_opposite_sent(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if OBSERVED_TEST_ARRIVAL.load(std::sync::atomic::Ordering::Acquire) == self.observed {
                return true;
            }
            std::thread::park_timeout(PIPELINE_BARRIER_WAIT_SLICE);
        }
        false
    }

    pub(crate) fn opposite_progress(&self) -> Option<PipelineStage> {
        let encoded = OBSERVED_TEST_PROGRESS.load(std::sync::atomic::Ordering::Acquire);
        if encoded >> TEST_BARRIER_TOKEN_SHIFT != self.token
            || (encoded & TEST_BARRIER_DIRECTION_BIT)
                != (self.observed & TEST_BARRIER_DIRECTION_BIT)
        {
            return None;
        }
        match encoded & (TEST_BARRIER_DIRECTION_BIT - 1) {
            0 => Some(PipelineStage::FlowLaneAcquired),
            1 => Some(PipelineStage::SnapshotValidated),
            2 => Some(PipelineStage::ReceiveCompleted),
            3 => Some(PipelineStage::ReplayAdmitted),
            4 => Some(PipelineStage::DestinationSocketAcquired),
            5 => Some(PipelineStage::SequenceReserved),
            6 => Some(PipelineStage::BeforeSend),
            7 => Some(PipelineStage::AfterSend),
            _ => None,
        }
    }

    pub(crate) fn release(&mut self) {
        if self.released {
            return;
        }
        RELEASED_TEST_BARRIER.store(self.encoded, std::sync::atomic::Ordering::Release);
        OBSERVED_TEST_BARRIER.store(0, std::sync::atomic::Ordering::Release);
        if ARMED_TEST_BARRIER
            .compare_exchange(
                self.encoded,
                0,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
            && !std::thread::panicking()
        {
            fatal_invariant_or_shutdown_static(
                "pipeline test barrier ownership changed before release",
            );
        }
        self.released = true;
    }
}

#[cfg(all(test, not(loom)))]
impl Drop for TestPipelinePause {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(any(test, feature = "authority-audit"))]
#[inline]
pub(crate) fn checkpoint(c2u: bool, stage: PipelineStage) {
    record_worker_phase(match stage {
        PipelineStage::FlowLaneAcquired => PipelineFlowLane,
        PipelineStage::SnapshotValidated => PipelineSnapshot,
        PipelineStage::ReceiveCompleted => PipelineReceive,
        PipelineStage::ReplayAdmitted => PipelineReplay,
        PipelineStage::DestinationSocketAcquired => PipelineSocket,
        PipelineStage::SequenceReserved => PipelineSequence,
        PipelineStage::BeforeSend => PipelineBeforeSend,
        PipelineStage::AfterSend => PipelineAfterSend,
    });
    record_pipeline_stage(c2u, stage as usize);
    #[cfg(test)]
    let operation_id = PipelineBarrier;
    #[cfg(all(feature = "authority-audit", not(test)))]
    let operation_id = PipelineCheckpoint;
    let operation = AuditedOperationScope::enter(operation_id).unwrap_or_else(|error| {
        acknowledge_unavailable_target_input((stage, error));
        fatal_invariant_or_shutdown_static("pipeline audit stage rejected its held authorities")
    });
    #[cfg(all(test, not(loom)))]
    pause_for_test_barrier(c2u, stage);
    operation.terminal_release();
}

#[cfg(not(any(test, feature = "authority-audit")))]
#[inline]
pub(crate) fn checkpoint(c2u: bool, stage: PipelineStage) {
    acknowledge_unavailable_target_input((c2u, stage));
}
