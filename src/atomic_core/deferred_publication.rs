use super::AtomicU64Authority;
use crate::authority::AuditedOperationScope;
use crate::authority::OperationId::RefcountClone;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::sync::Arc;
const SINK_STARTUP: u8 = 0;
const SINK_ACTIVE: u8 = 1;
const SINK_DEGRADED: u8 = 2;
const FINALITY_REQUESTED: u64 = 1_u64 << 63;
const FINALITY_READY: u64 = 1_u64 << 62;
const FINALITY_PRODUCER_MASK: u64 = FINALITY_READY - 1;
pub(crate) const DIAGNOSTIC_PACKET_DETAIL_BYTES_V1: usize = 2_048;
pub(crate) const DIAGNOSTIC_PACKET_DETAIL_STORAGE_BYTES_V1: usize =
    size_of::<DiagnosticPacketDetailBlockV1>();

#[cfg(test)]
std::thread_local! {
    static TEST_SINK_CAPABILITY_ABANDONMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_sink_capability_abandonment() {
    #[cfg(test)]
    TEST_SINK_CAPABILITY_ABANDONMENTS.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    crate::authority::latch_emergency_failure_code(
        crate::authority::deferred_observation_emergency_failure_code(10),
    );
}

#[cfg(test)]
pub(super) fn reset_sink_capability_abandonments_for_test() {
    TEST_SINK_CAPABILITY_ABANDONMENTS.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn sink_capability_abandonments_for_test() -> u64 {
    TEST_SINK_CAPABILITY_ABANDONMENTS.with(std::cell::Cell::get)
}
#[cfg(not(all(loom, test)))]
fn clone_publication_owner<T>(owner: &Arc<T>) -> Arc<T> {
    let operation = AuditedOperationScope::enter(RefcountClone).unwrap_or_else(|error| {
        fatal_invariant_or_shutdown(format_args!(
            "deferred-publication owner clone violated authority policy: {error}"
        ))
    });
    let clone = Arc::clone(owner);
    operation.terminal_release();
    clone
}
#[cfg(all(loom, test))]
fn clone_publication_owner<T>(owner: &Arc<T>) -> Arc<T> {
    Arc::clone(owner)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeferredFinalityErrorV1 {
    ProducerCountExceeded,
    ProducerUnderflow,
    DuplicateFinalization,
}

pub(crate) struct DeferredProducerFinalityCoreV1<State: AtomicU64Authority> {
    state: State,
}

impl<State: AtomicU64Authority> DeferredProducerFinalityCoreV1<State> {
    pub(crate) fn new(state: State, producers: u64) -> Result<Self, DeferredFinalityErrorV1> {
        if producers == 0 || producers > FINALITY_PRODUCER_MASK {
            return Err(DeferredFinalityErrorV1::ProducerCountExceeded);
        }
        if state.load_acquire() != producers {
            return Err(DeferredFinalityErrorV1::ProducerCountExceeded);
        }
        Ok(Self { state })
    }

    pub(crate) fn seal_producer(&self) -> Result<bool, DeferredFinalityErrorV1> {
        loop {
            let current = self.state.load_acquire();
            let producers = current & FINALITY_PRODUCER_MASK;
            if producers == 0 {
                return Err(DeferredFinalityErrorV1::ProducerUnderflow);
            }
            let remaining = producers - 1;
            let mut next = (current & !FINALITY_PRODUCER_MASK) | remaining;
            if remaining == 0 && current & FINALITY_REQUESTED != 0 {
                next |= FINALITY_READY;
            }
            if self.state.compare_acqrel(current, next).is_ok() {
                return Ok(next & FINALITY_READY != 0);
            }
        }
    }

    pub(crate) fn request_finalization(&self) -> Result<bool, DeferredFinalityErrorV1> {
        loop {
            let current = self.state.load_acquire();
            if current & FINALITY_REQUESTED != 0 {
                return Err(DeferredFinalityErrorV1::DuplicateFinalization);
            }
            let mut next = current | FINALITY_REQUESTED;
            if current & FINALITY_PRODUCER_MASK == 0 {
                next |= FINALITY_READY;
            }
            if self.state.compare_acqrel(current, next).is_ok() {
                return Ok(next & FINALITY_READY != 0);
            }
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.state.load_acquire() & FINALITY_READY != 0
    }
}

#[doc = "pkthere-output-protocol|deferred-router"]
pub(crate) trait DeferredSinkResourceV1<Frame> {
    fn emit(&mut self, frame: Frame);
}

#[must_use = "startup sink ownership must be handed off or degraded explicitly"]
pub(crate) struct StartupSinkTransactionCoreV1<State: super::AtomicU8Authority, Sink> {
    state: ManuallyDrop<Arc<State>>,
    sink: Option<ManuallyDrop<Sink>>,
}

#[must_use = "printer sink bootstrap must activate or degrade its owned sink"]
pub(crate) struct PrinterSinkBootstrapCoreV1<State: super::AtomicU8Authority, Sink> {
    state: ManuallyDrop<Arc<State>>,
    sink: Option<ManuallyDrop<Sink>>,
}

#[must_use]
pub(crate) struct SinkDegradationCapabilityV1<State: super::AtomicU8Authority> {
    state: Option<ManuallyDrop<Arc<State>>>,
}

#[must_use = "active sink ownership must reach stopped or degraded finality"]
pub(crate) struct ActiveSinkTransactionCoreV1<State: super::AtomicU8Authority, Sink> {
    state: ManuallyDrop<Arc<State>>,
    sink: Option<ManuallyDrop<Sink>>,
    armed: bool,
}

#[must_use]
pub(crate) enum SinkHandoffResultV1<State: super::AtomicU8Authority, Sink> {
    Active(ActiveSinkTransactionCoreV1<State, Sink>),
    Degraded,
}

fn degrade_sink<State: super::AtomicU8Authority>(state: &State) {
    loop {
        let current = state.load_acquire();
        if current == SINK_DEGRADED {
            return;
        }
        if state.compare_acqrel(current, SINK_DEGRADED).is_ok() {
            return;
        }
    }
}

impl<State: super::AtomicU8Authority, Sink> StartupSinkTransactionCoreV1<State, Sink> {
    pub(crate) fn new(state: State, sink: Sink) -> Self {
        Self {
            state: ManuallyDrop::new(Arc::new(state)),
            sink: Some(ManuallyDrop::new(sink)),
        }
    }

    pub(crate) fn prepare(
        mut self,
    ) -> (
        PrinterSinkBootstrapCoreV1<State, Sink>,
        SinkDegradationCapabilityV1<State>,
    ) {
        let sink = self.sink.take().map(ManuallyDrop::into_inner);
        let state = clone_publication_owner(&self.state);
        // SAFETY: the startup state owner is released exactly once on this
        // explicit consuming preparation path. Abandonment Drop retains it.
        unsafe { ManuallyDrop::drop(&mut self.state) };
        (
            PrinterSinkBootstrapCoreV1 {
                state: ManuallyDrop::new(clone_publication_owner(&state)),
                sink: sink.map(ManuallyDrop::new),
            },
            SinkDegradationCapabilityV1 {
                state: Some(ManuallyDrop::new(state)),
            },
        )
    }
}

impl<State: super::AtomicU8Authority, Sink> Drop for StartupSinkTransactionCoreV1<State, Sink> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-startupsinktransactioncore-drop|drop"]
    fn drop(&mut self) {
        if self.sink.is_some() {
            // Fixed poison only; retain the physical sink during abandonment.
            self.state.store_release(SINK_DEGRADED);
        }
    }
}

impl<State: super::AtomicU8Authority, Sink> PrinterSinkBootstrapCoreV1<State, Sink> {
    pub(crate) fn cancel_before_start(mut self) {
        degrade_sink(self.state.as_ref());
        if let Some(sink) = self.sink.take() {
            drop(ManuallyDrop::into_inner(sink));
        }
        // SAFETY: this consuming rejection owns the unstarted sink transaction.
        // No handoff can follow; abandonment never releases this anchor.
        unsafe { ManuallyDrop::drop(&mut self.state) };
    }

    pub(crate) fn handoff(mut self) -> SinkHandoffResultV1<State, Sink> {
        if self.state.compare_acqrel(SINK_STARTUP, SINK_ACTIVE).is_ok() {
            let active = ActiveSinkTransactionCoreV1 {
                state: ManuallyDrop::new(clone_publication_owner(&self.state)),
                sink: self.sink.take(),
                armed: true,
            };
            // SAFETY: handoff transfers the sink and releases this bootstrap's
            // sole shared state owner exactly once.
            unsafe { ManuallyDrop::drop(&mut self.state) };
            SinkHandoffResultV1::Active(active)
        } else {
            if let Some(sink) = self.sink.take() {
                drop(ManuallyDrop::into_inner(sink));
            }
            // SAFETY: rejected handoff explicitly releases the bootstrap state.
            unsafe { ManuallyDrop::drop(&mut self.state) };
            SinkHandoffResultV1::Degraded
        }
    }
}

impl<State: super::AtomicU8Authority, Sink> Drop for PrinterSinkBootstrapCoreV1<State, Sink> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-printersinkbootstrapcore-drop|drop"]
    fn drop(&mut self) {
        if self.sink.is_some() {
            self.state.store_release(SINK_DEGRADED);
        }
    }
}

impl<State: super::AtomicU8Authority> SinkDegradationCapabilityV1<State> {
    pub(crate) fn degrade(mut self) {
        let state = self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "sink degradation capability lost its exact state owner",
            )
        });
        degrade_sink(state.as_ref());
        drop(ManuallyDrop::into_inner(state));
    }

    pub(crate) fn release(mut self) {
        let state = self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "sink degradation capability lost its exact state owner",
            )
        });
        drop(ManuallyDrop::into_inner(state));
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn is_degraded_for_test(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(|state| state.load_acquire() == SINK_DEGRADED)
    }
}

impl<State: super::AtomicU8Authority> Drop for SinkDegradationCapabilityV1<State> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-sinkdegradationcapability-drop|drop"]
    fn drop(&mut self) {
        if let Some(state) = self.state.as_ref() {
            // The state machine is monotone STARTUP -> ACTIVE/DEGRADED, so a
            // competing handoff can invalidate at most one CAS attempt. The
            // fixed abandonment record is independent from normal degradation.
            record_sink_capability_abandonment();
            degrade_sink(state.as_ref());
            // The exact strong anchor remains retained so abandonment cannot
            // run refcount finalization.
        }
    }
}

impl<State: super::AtomicU8Authority, Sink> ActiveSinkTransactionCoreV1<State, Sink> {
    pub(crate) fn emit<Frame>(&mut self, frame: Frame)
    where
        Sink: DeferredSinkResourceV1<Frame>,
    {
        if self.state.load_acquire() == SINK_ACTIVE
            && let Some(sink) = self.sink.as_mut()
        {
            sink.emit(frame);
        }
    }

    pub(crate) fn finish(mut self) {
        degrade_sink(self.state.as_ref());
        if let Some(sink) = self.sink.take() {
            drop(ManuallyDrop::into_inner(sink));
        }
        self.armed = false;
        // SAFETY: explicit active finality releases the state owner once;
        // abandonment Drop never reaches this operation.
        unsafe { ManuallyDrop::drop(&mut self.state) };
    }
}

impl<State: super::AtomicU8Authority, Sink> Drop for ActiveSinkTransactionCoreV1<State, Sink> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-activesinktransactioncore-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.state.store_release(SINK_DEGRADED);
        }
    }
}

struct DiagnosticPacketDetailBlockV1 {
    length: usize,
    bytes: [u8; DIAGNOSTIC_PACKET_DETAIL_BYTES_V1],
}

type RetainedDiagnosticDetailBlockV1 = Option<ManuallyDrop<Box<DiagnosticPacketDetailBlockV1>>>;

#[cfg(test)]
std::thread_local! {
    static TEST_DETAIL_ABANDONMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_DETAIL_RETIREMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_DETAIL_CANCELLATION_RETIREMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_detail_abandonment() {
    #[cfg(test)]
    TEST_DETAIL_ABANDONMENTS.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    crate::authority::latch_emergency_failure_code(
        crate::authority::deferred_observation_emergency_failure_code(9),
    );
}

fn detail_block_ref(owner: &RetainedDiagnosticDetailBlockV1) -> &DiagnosticPacketDetailBlockV1 {
    owner
        .as_ref()
        .map(|block| block.as_ref())
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("diagnostic detail owner lost its physical block")
        })
}

fn detail_block_mut(
    owner: &mut RetainedDiagnosticDetailBlockV1,
) -> &mut DiagnosticPacketDetailBlockV1 {
    owner
        .as_mut()
        .map(|block| block.as_mut())
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("diagnostic detail owner lost its physical block")
        })
}

#[must_use]
pub(crate) struct FreeDiagnosticDetailV1 {
    block: RetainedDiagnosticDetailBlockV1,
}
#[must_use]
pub(crate) struct QueuedDiagnosticDetailV1 {
    block: RetainedDiagnosticDetailBlockV1,
}
#[must_use]
pub(crate) struct ConsumerDiagnosticDetailV1 {
    block: RetainedDiagnosticDetailBlockV1,
}
#[must_use]
pub(crate) struct ReturnedDiagnosticDetailV1 {
    block: RetainedDiagnosticDetailBlockV1,
}

#[must_use]
pub(crate) struct CancellableDiagnosticEnvelopeV1 {
    pub(crate) record: crate::deferred_observability::DiagnosticRecordV1,
    pub(crate) detail: Option<QueuedDiagnosticDetailV1>,
    pub(crate) original_length: usize,
}

impl super::DeferredSpscCancellationValueV1 for CancellableDiagnosticEnvelopeV1 {
    fn cancel_from_closed_lane(mut self, evidence: super::DeferredSpscCancellationEvidenceV1) {
        if let Some(detail) = self.detail.take() {
            detail.cancel_from_closed_lane(evidence);
        }
    }
}

impl FreeDiagnosticDetailV1 {
    pub(crate) fn new() -> Self {
        Self {
            block: Some(ManuallyDrop::new(Box::new(DiagnosticPacketDetailBlockV1 {
                length: 0,
                bytes: [0; DIAGNOSTIC_PACKET_DETAIL_BYTES_V1],
            }))),
        }
    }

    /// Consumes the sole free owner and returns a captured queue token. No
    /// caller can retain mutable access to the underlying detail block.
    pub(crate) fn capture(mut self, packet: &[u8]) -> QueuedDiagnosticDetailV1 {
        let block = detail_block_mut(&mut self.block);
        block.length = packet.len().min(DIAGNOSTIC_PACKET_DETAIL_BYTES_V1);
        if let Some(source) = packet.get(..block.length)
            && let Some(destination) = block.bytes.get_mut(..block.length)
        {
            destination.copy_from_slice(source);
        }
        QueuedDiagnosticDetailV1 {
            block: Some(self.block.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "free diagnostic detail transferred its block twice",
                )
            })),
        }
    }

    pub(crate) fn retire(mut self) {
        let block = self.block.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("free diagnostic detail retired its block twice")
        });
        #[cfg(test)]
        TEST_DETAIL_RETIREMENTS.with(|count| count.set(count.get().saturating_add(1)));
        drop(ManuallyDrop::into_inner(block));
    }

    #[cfg(test)]
    pub(crate) fn reset_lifecycle_evidence_for_test() {
        TEST_DETAIL_ABANDONMENTS.with(|count| count.set(0));
        TEST_DETAIL_RETIREMENTS.with(|count| count.set(0));
        TEST_DETAIL_CANCELLATION_RETIREMENTS.with(|count| count.set(0));
    }

    #[cfg(test)]
    pub(crate) fn abandonments_for_test() -> u64 {
        TEST_DETAIL_ABANDONMENTS.with(std::cell::Cell::get)
    }

    #[cfg(test)]
    pub(crate) fn retirements_for_test() -> u64 {
        TEST_DETAIL_RETIREMENTS.with(std::cell::Cell::get)
    }

    #[cfg(test)]
    pub(crate) fn cancellation_retirements_for_test() -> u64 {
        TEST_DETAIL_CANCELLATION_RETIREMENTS.with(std::cell::Cell::get)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn is_cleared_for_test(&self) -> bool {
        detail_block_ref(&self.block).length == 0
    }
}

impl QueuedDiagnosticDetailV1 {
    pub(crate) fn cancel(mut self) -> FreeDiagnosticDetailV1 {
        FreeDiagnosticDetailV1 {
            block: Some(self.block.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "queued diagnostic detail cancelled its block twice",
                )
            })),
        }
    }

    pub(crate) fn consume(mut self) -> ConsumerDiagnosticDetailV1 {
        ConsumerDiagnosticDetailV1 {
            block: Some(self.block.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "queued diagnostic detail consumed its block twice",
                )
            })),
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn bytes_for_test(&self) -> &[u8] {
        let block = detail_block_ref(&self.block);
        block.bytes.get(..block.length).unwrap_or(&[])
    }
}

impl super::DeferredSpscCancellationValueV1 for QueuedDiagnosticDetailV1 {
    fn cancel_from_closed_lane(self, _evidence: super::DeferredSpscCancellationEvidenceV1) {
        #[cfg(test)]
        TEST_DETAIL_CANCELLATION_RETIREMENTS.with(|count| count.set(count.get().saturating_add(1)));
        self.cancel().retire();
    }
}

impl ConsumerDiagnosticDetailV1 {
    pub(crate) fn bytes(&self) -> &[u8] {
        let block = detail_block_ref(&self.block);
        block.bytes.get(..block.length).unwrap_or(&[])
    }

    /// Consumes consumer ownership, clears observational contents, and mints
    /// the only token accepted by the producer-side return queue.
    pub(crate) fn return_cleared(mut self) -> ReturnedDiagnosticDetailV1 {
        detail_block_mut(&mut self.block).length = 0;
        ReturnedDiagnosticDetailV1 {
            block: Some(self.block.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "consumer diagnostic detail returned its block twice",
                )
            })),
        }
    }
}

impl ReturnedDiagnosticDetailV1 {
    pub(crate) fn free(mut self) -> FreeDiagnosticDetailV1 {
        FreeDiagnosticDetailV1 {
            block: Some(self.block.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "returned diagnostic detail freed its block twice",
                )
            })),
        }
    }
}

impl super::DeferredSpscCancellationValueV1 for ReturnedDiagnosticDetailV1 {
    fn cancel_from_closed_lane(self, _evidence: super::DeferredSpscCancellationEvidenceV1) {
        #[cfg(test)]
        TEST_DETAIL_CANCELLATION_RETIREMENTS.with(|count| count.set(count.get().saturating_add(1)));
        self.free().retire();
    }
}

impl Drop for FreeDiagnosticDetailV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-freediagnosticdetail-drop|drop"]
    fn drop(&mut self) {
        if self.block.is_some() {
            record_detail_abandonment();
        }
    }
}

impl Drop for QueuedDiagnosticDetailV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-queueddiagnosticdetail-drop|drop"]
    fn drop(&mut self) {
        if self.block.is_some() {
            record_detail_abandonment();
        }
    }
}

impl Drop for ConsumerDiagnosticDetailV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-consumerdiagnosticdetail-drop|drop"]
    fn drop(&mut self) {
        if self.block.is_some() {
            record_detail_abandonment();
        }
    }
}

impl Drop for ReturnedDiagnosticDetailV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-deferred-publication-returneddiagnosticdetail-drop|drop"]
    fn drop(&mut self) {
        if self.block.is_some() {
            record_detail_abandonment();
        }
    }
}
