use crate::atomic_core::DIAGNOSTIC_PACKET_DETAIL_BYTES_V1;
use crate::atomic_core::DIAGNOSTIC_PACKET_DETAIL_STORAGE_BYTES_V1;
use crate::atomic_core::{
    CancellableDiagnosticEnvelopeV1, ConsumerDiagnosticDetailV1, DeferredProducerFinalityCoreV1,
    DeferredSpscCancelValuesV1, DeferredSpscConsumerV1, DeferredSpscProducerV1,
    DeferredSpscPushErrorV1, FreeDiagnosticDetailV1, QueuedDiagnosticDetailV1,
    ReturnedDiagnosticDetailV1,
};
use crate::authority::SealedConsumingTransactionV1;
#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::authority::tags::Diagnostic;
use crate::authority::{AuditedOperationScope, AuthorityAtomic, OperationId};
use crate::cli::MAX_FORWARDING_THREADS;
use crate::logging::DiagnosticPrinterV1;
use std::cell::RefCell;
use std::io;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

mod record_types;
mod slot;
mod thread_wake;
mod timing_lane;
pub(crate) use record_types::{
    DiagnosticCodeV1, DiagnosticDirectionV1, DiagnosticLevelV1, DiagnosticPacketParseV1,
    DiagnosticReasonV1, DiagnosticRecordV1, DiagnosticSinkRouteV1, SocketTransitionActionV1,
};
use slot::drain_rendered_bounded;
use thread_wake::DiagnosticThreadWakeV1;
pub(crate) use timing_lane::{
    TIMING_EVIDENCE_CAPACITY_V1, TimingConsumerV1, TimingEvidencePublishV1, TimingProducerV1,
    publish_icmp_realtime_summary, publish_icmp_timing_record,
};

pub(crate) const COMPACT_QUEUE_CAPACITY: usize = 64;
pub(crate) const DETAIL_BLOCK_COUNT: usize = 8;
pub(crate) const PACKET_DETAIL_BYTES: usize = DIAGNOSTIC_PACKET_DETAIL_BYTES_V1;
pub(crate) const PACKET_DETAIL_STORAGE_BYTES: usize = DIAGNOSTIC_PACKET_DETAIL_STORAGE_BYTES_V1;
const CONTROL_QUEUE_CAPACITY: usize = COMPACT_QUEUE_CAPACITY + MAX_FORWARDING_THREADS;
const STATS_OUTPUT_QUEUE_CAPACITY: usize = 8;

pub(crate) use slot::workspace_bytes_v1;
pub(crate) const DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1: usize = 3;
// Keep the lossy diagnostic domain from starving the independently owned stats
// output lane. A blocked physical sink can still stop this sole sink owner, but
// once it can make progress again no diagnostic burst may monopolize a drain
// pass indefinitely.
const DIAGNOSTIC_RENDER_BUDGET_PER_PASS: usize = 256;
const CORRELATION_RETENTION: Duration = Duration::from_secs(5);

type DiagnosticAtomicU64 = AuthorityAtomic<Diagnostic, AtomicU64>;
type DiagnosticFinalityCoreV1 = DeferredProducerFinalityCoreV1<DiagnosticAtomicU64>;
type FreeDetailV1 = FreeDiagnosticDetailV1;
type QueuedDetailV1 = QueuedDiagnosticDetailV1;
type ConsumerDetailV1 = ConsumerDiagnosticDetailV1;
type ReturnedDetailV1 = ReturnedDiagnosticDetailV1;
type DiagnosticEnvelopeV1 = CancellableDiagnosticEnvelopeV1;
type DiagnosticRecordProducerLaneV1<const N: usize> =
    DeferredSpscProducerV1<DiagnosticEnvelopeV1, N, DeferredSpscCancelValuesV1>;
type DiagnosticRecordConsumerLaneV1<const N: usize> =
    DeferredSpscConsumerV1<DiagnosticEnvelopeV1, N, DeferredSpscCancelValuesV1>;
type ReturnedDetailProducerLaneV1 =
    DeferredSpscProducerV1<ReturnedDetailV1, DETAIL_BLOCK_COUNT, DeferredSpscCancelValuesV1>;
type ReturnedDetailConsumerLaneV1 =
    DeferredSpscConsumerV1<ReturnedDetailV1, DETAIL_BLOCK_COUNT, DeferredSpscCancelValuesV1>;

fn capture_detail(detail: FreeDetailV1, packet: &[u8]) -> QueuedDetailV1 {
    detail.capture(packet)
}

fn detail_bytes(detail: &ConsumerDetailV1) -> &[u8] {
    detail.bytes()
}

fn return_detail(detail: ConsumerDetailV1) -> ReturnedDetailV1 {
    detail.return_cleared()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum DiagnosticPublishResultV1 {
    Published,
    Suppressed,
    DroppedFull,
    Degraded,
}

impl DiagnosticPublishResultV1 {
    /// Explicitly records that this best-effort observational result has no
    /// protocol or forwarding disposition.
    pub(crate) const fn discard_observational(self) {}
}

#[must_use]
#[doc = "pkthere-semantic-classification|diagnostic-publication-owner"]
pub(crate) struct WorkerDiagnosticProducerV1 {
    worker: usize,
    direction: DiagnosticDirectionV1,
    returned_details: ReturnedDetailConsumerLaneV1,
    records: DiagnosticRecordProducerV1,
    timing: Option<TimingProducerV1>,
    // Timing rows may be minted while serving authority is still live. The
    // worker's authority-free flush owns notification, including timing-only
    // batches and the final batch on explicit worker termination.
    timing_wake_pending: bool,
    // Packet-detail blocks are stable, bootstrap-owned storage. Armed
    // abandonment must retain them; explicit producer sealing is the only
    // path which frees them.
    details: ManuallyDrop<[Option<FreeDetailV1>; DETAIL_BLOCK_COUNT]>,
    // Bootstrap-owned fixed storage. Keeping the queue behind one pointer
    // avoids copying every envelope through runtime/worker/TLS handoffs.
    // Abandonment retains the allocation; only explicit sealing frees it.
    pending: ManuallyDrop<Box<[Option<DiagnosticEnvelopeV1>; COMPACT_QUEUE_CAPACITY]>>,
    pending_head: usize,
    pending_len: usize,
    losses: u64,
    capture_copies: u64,
    capture_bytes: u64,
    // Notification ownership follows the same finality rule as the queue and
    // detail storage. Dropping an armed producer must not decrement it.
    wake: ManuallyDrop<Arc<DiagnosticThreadWakeV1>>,
    seal: DiagnosticProducerSealV1,
}

#[must_use = "diagnostic producer sealing must reach finality"]
struct DiagnosticProducerSealV1 {
    finality: ManuallyDrop<Arc<DiagnosticFinalityCoreV1>>,
    wake: ManuallyDrop<Arc<DiagnosticThreadWakeV1>>,
    active: bool,
}

#[must_use = "diagnostic record producer authority must be terminally released"]
enum DiagnosticRecordProducerV1 {
    Worker(DiagnosticRecordProducerLaneV1<COMPACT_QUEUE_CAPACITY>),
    Control(DiagnosticRecordProducerLaneV1<CONTROL_QUEUE_CAPACITY>),
}

#[must_use = "diagnostic record consumer authority must be closed or terminally released"]
enum DiagnosticRecordConsumerV1 {
    Worker(DiagnosticRecordConsumerLaneV1<COMPACT_QUEUE_CAPACITY>),
    Control(DiagnosticRecordConsumerLaneV1<CONTROL_QUEUE_CAPACITY>),
    Closed,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum DiagnosticRecordPushV1 {
    Published,
    Full(DiagnosticEnvelopeV1),
    ConsumerClosed(DiagnosticEnvelopeV1),
    CursorExhausted(DiagnosticEnvelopeV1),
    Corrupted(DiagnosticEnvelopeV1),
}

impl DiagnosticRecordProducerV1 {
    fn try_push(&mut self, envelope: DiagnosticEnvelopeV1) -> DiagnosticRecordPushV1 {
        let result = match self {
            Self::Worker(producer) => producer.try_push(envelope),
            Self::Control(producer) => producer.try_push(envelope),
        };
        match result {
            Ok(()) => DiagnosticRecordPushV1::Published,
            Err(DeferredSpscPushErrorV1::Full(returned)) => DiagnosticRecordPushV1::Full(returned),
            Err(DeferredSpscPushErrorV1::ConsumerClosed(returned)) => {
                DiagnosticRecordPushV1::ConsumerClosed(returned)
            }
            Err(DeferredSpscPushErrorV1::CursorExhausted(returned)) => {
                DiagnosticRecordPushV1::CursorExhausted(returned)
            }
            Err(DeferredSpscPushErrorV1::Corrupted(returned)) => {
                DiagnosticRecordPushV1::Corrupted(returned)
            }
        }
    }

    fn terminal_release(self) {
        match self {
            Self::Worker(producer) => producer.terminal_release(),
            Self::Control(producer) => producer.terminal_release(),
        }
    }
}

impl DiagnosticRecordConsumerV1 {
    fn try_pop(&mut self) -> io::Result<Option<DiagnosticEnvelopeV1>> {
        match self {
            Self::Worker(consumer) => consumer.try_pop(),
            Self::Control(consumer) => consumer.try_pop(),
            Self::Closed => return Ok(None),
        }
        .map_err(|_| io::Error::other("diagnostic SPSC cursor state is corrupted"))
    }

    fn close(&mut self) {
        match std::mem::replace(self, Self::Closed) {
            Self::Worker(consumer) => consumer.close(),
            Self::Control(consumer) => consumer.close(),
            Self::Closed => {}
        }
    }

    fn cancel_queued(&mut self) {
        match std::mem::replace(self, Self::Closed) {
            Self::Worker(consumer) => consumer.close(),
            Self::Control(consumer) => consumer.close(),
            Self::Closed => {}
        }
    }

    fn terminal_release(self) {
        match self {
            Self::Worker(consumer) => consumer.close(),
            Self::Control(consumer) => consumer.close(),
            Self::Closed => {}
        }
    }
}

#[must_use]
struct DiagnosticConsumerSlotV1 {
    returned_details: ReturnedDetailProducerLaneV1,
    records: DiagnosticRecordConsumerV1,
    timing: Option<TimingConsumerV1>,
}

#[must_use]
struct ClaimedDiagnosticRecordV1 {
    slot: usize,
    record: DiagnosticRecordV1,
    detail: Option<ConsumerDetailV1>,
    original_length: usize,
}

#[must_use = "diagnostic consumer bootstrap must activate or degrade the sink"]
pub(crate) struct DiagnosticConsumerBootstrapV1 {
    slots: ManuallyDrop<Box<[DiagnosticConsumerSlotV1]>>,
    stats_output: ManuallyDrop<StatsOutputConsumerV1>,
    finality: ManuallyDrop<Arc<DiagnosticFinalityCoreV1>>,
    wake: ManuallyDrop<Arc<DiagnosticThreadWakeV1>>,
    correlation: ManuallyDrop<DiagnosticCorrelationV1>,
    active: bool,
}

/// Exact diagnostic-lane and sink ownership after the prepared sink handoff.
/// Abandonment retains the physical sink; only `run` performs drain/finality.
#[must_use = "the bound diagnostic consumer must run to terminal sink finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ActiveDiagnosticConsumerV1 {
    consumer: ManuallyDrop<DiagnosticConsumerBootstrapV1>,
    sink: ManuallyDrop<DiagnosticPrinterV1>,
    active: bool,
}

#[must_use]
pub(crate) struct StatsOutputProducerV1 {
    producer: DeferredSpscProducerV1<String, STATS_OUTPUT_QUEUE_CAPACITY>,
    // Retained on abandonment; released only after the producer endpoint has
    // terminalized normally.
    wake: ManuallyDrop<Arc<DiagnosticThreadWakeV1>>,
}

#[must_use = "stats output consumer authority must be terminally released"]
struct StatsOutputConsumerV1 {
    consumer: Option<DeferredSpscConsumerV1<String, STATS_OUTPUT_QUEUE_CAPACITY>>,
}

impl StatsOutputProducerV1 {
    pub(crate) fn try_publish(&mut self, frame: String) -> Result<(), String> {
        self.producer
            .try_push(frame)
            .map(|()| self.wake.notify())
            .map_err(|error| match error {
                DeferredSpscPushErrorV1::Full(frame)
                | DeferredSpscPushErrorV1::ConsumerClosed(frame)
                | DeferredSpscPushErrorV1::CursorExhausted(frame)
                | DeferredSpscPushErrorV1::Corrupted(frame) => frame,
            })
    }

    pub(crate) fn terminal_release(self) {
        let Self { producer, wake } = self;
        producer.terminal_release();
        drop(ManuallyDrop::into_inner(wake));
    }
}

impl StatsOutputConsumerV1 {
    fn terminal_release(self) {
        if let Some(consumer) = self.consumer {
            consumer.close();
        }
    }
}

pub(crate) struct DiagnosticFinalizerV1 {
    finality: Arc<DiagnosticFinalityCoreV1>,
    wake: Arc<DiagnosticThreadWakeV1>,
}

#[must_use]
pub(crate) struct SupervisorDiagnosticsV1 {
    control: WorkerDiagnosticProducerV1,
    finalizer: DiagnosticFinalizerV1,
}

#[must_use]
pub(crate) struct DiagnosticRuntimeV1 {
    producers: Vec<Option<WorkerDiagnosticProducerV1>>,
    auxiliaries: Vec<Option<WorkerDiagnosticProducerV1>>,
    stats_output: Option<StatsOutputProducerV1>,
    supervisor: Option<SupervisorDiagnosticsV1>,
    consumer: Option<DiagnosticConsumerBootstrapV1>,
}

thread_local! {
    // The complete producer remains armed across the worker body. TLS teardown
    // after unwinding must not run its endpoint/refcount/resource cleanup;
    // normal finality extracts it explicitly through `InstalledWorkerDiagnosticsV1`.
    static WORKER_PRODUCER: RefCell<Option<ManuallyDrop<WorkerDiagnosticProducerV1>>> = const {
        RefCell::new(None)
    };
}

impl SupervisorDiagnosticsV1 {
    pub(crate) fn try_publish(&mut self, record: DiagnosticRecordV1) -> DiagnosticPublishResultV1 {
        self.control.try_publish(record, None)
    }

    pub(crate) fn flush_startup_records(&mut self) {
        startup_records::flush_into(&mut self.control);
    }

    pub(crate) fn finish(self) {
        let Self { control, finalizer } = self;
        control.seal();
        if finalizer.finality.request_finalization().is_err() {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(3));
        }
        finalizer.wake.notify();
    }
}

impl DiagnosticProducerSealV1 {
    fn finish(&mut self) {
        if !self.active {
            return;
        }
        if self.finality.seal_producer().is_err() {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(4));
        }
        self.wake.notify();
        self.active = false;
        // SAFETY: explicit producer sealing is the sole normal terminal path.
        // Armed abandonment retains both shared owners for process teardown.
        unsafe {
            ManuallyDrop::drop(&mut self.wake);
            ManuallyDrop::drop(&mut self.finality);
        }
    }
}

impl Drop for DiagnosticProducerSealV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-deferred-observability-diagnosticproducerseal-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(4));
        }
    }
}

impl WorkerDiagnosticProducerV1 {
    pub(crate) fn seal(self) {
        let mut retained = ManuallyDrop::new(self);
        retained.flush_staged().discard_observational();
        // SAFETY: the fallible/audited flush boundary completed while the
        // complete producer was retained. This is the sole consuming normal
        // terminal extraction.
        let mut terminal = unsafe { ManuallyDrop::take(&mut retained) };
        terminal.records.terminal_release();
        if let Some(lane) = terminal.timing.take() {
            lane.terminal_release();
        }
        loop {
            match terminal.returned_details.try_pop() {
                Ok(Some(detail)) => detail.free().retire(),
                Ok(None) => break,
                Err(_) => {
                    #[cfg(not(test))]
                    latch_emergency_failure_code(deferred_observation_emergency_failure_code(9));
                    break;
                }
            }
        }
        terminal.returned_details.close();
        terminal.seal.finish();
        drop(ManuallyDrop::into_inner(terminal.wake));
        for detail in ManuallyDrop::into_inner(terminal.details)
            .into_iter()
            .flatten()
        {
            detail.retire();
        }
        drop(ManuallyDrop::into_inner(terminal.pending));
    }

    fn stage(
        &mut self,
        record: DiagnosticRecordV1,
        packet_detail: Option<&[u8]>,
    ) -> DiagnosticPublishResultV1 {
        self.reclaim_one_detail();
        let detail = 'capture: {
            let Some(packet) = packet_detail else {
                break 'capture None;
            };
            let Ok(scope) = AuditedOperationScope::enter(OperationId::DiagnosticCapturePrefix)
            else {
                // Capture is observational. If the authority graph rejects
                // this boundary, preserve packet disposition and omit detail
                // instead of performing an ungoverned copy.
                break 'capture None;
            };
            match self.take_detail() {
                Some(detail) => {
                    self.capture_copies = self.capture_copies.saturating_add(1);
                    self.capture_bytes = self.capture_bytes.saturating_add(
                        u64::try_from(packet.len().min(PACKET_DETAIL_BYTES)).unwrap_or(u64::MAX),
                    );
                    let detail = capture_detail(detail, packet);
                    scope.terminal_release();
                    break 'capture Some(detail);
                }
                None => {
                    scope.terminal_release();
                    break 'capture None;
                }
            }
        };
        let envelope = DiagnosticEnvelopeV1 {
            record,
            detail,
            original_length: packet_detail.map_or(0, <[u8]>::len),
        };
        if self.pending_len == COMPACT_QUEUE_CAPACITY {
            let mut envelope = envelope;
            if let Some(detail) = envelope.detail.take() {
                self.return_local_detail(detail.cancel());
            }
            self.record_loss();
            return DiagnosticPublishResultV1::DroppedFull;
        }
        let index = (self.pending_head + self.pending_len) % COMPACT_QUEUE_CAPACITY;
        self.pending[index] = Some(envelope);
        self.pending_len += 1;
        DiagnosticPublishResultV1::Published
    }

    /// Offers every locally staged observation to the shared SPSC exactly
    /// once. Callers invoke this only at authority-free worker-loop boundaries.
    fn flush_staged(&mut self) -> DiagnosticPublishResultV1 {
        let mut result = DiagnosticPublishResultV1::Suppressed;
        if self.timing_wake_pending {
            let Ok(scope) = AuditedOperationScope::enter(OperationId::DiagnosticTryPublish) else {
                return DiagnosticPublishResultV1::Degraded;
            };
            self.wake.notify();
            self.timing_wake_pending = false;
            scope.terminal_release();
            result = DiagnosticPublishResultV1::Published;
        }
        while self.pending_len != 0 {
            let Ok(scope) = AuditedOperationScope::enter(OperationId::DiagnosticTryPublish) else {
                // The staged records remain locally owned. The audit failure
                // is already latched by operation entry; publishing anyway
                // would let an observational queue operation escape its
                // authority-free boundary.
                return DiagnosticPublishResultV1::Degraded;
            };
            let index = self.pending_head;
            let Some(envelope) = self.pending[index].take() else {
                scope.terminal_release();
                self.record_loss();
                self.pending_head = (self.pending_head + 1) % COMPACT_QUEUE_CAPACITY;
                self.pending_len -= 1;
                result = DiagnosticPublishResultV1::Degraded;
                continue;
            };
            self.pending_head = (self.pending_head + 1) % COMPACT_QUEUE_CAPACITY;
            self.pending_len -= 1;
            let details = &mut self.details;
            let outcome = match self.records.try_push(envelope) {
                DiagnosticRecordPushV1::Published => {
                    self.wake.notify();
                    DiagnosticPublishResultV1::Published
                }
                DiagnosticRecordPushV1::Full(mut returned) => {
                    if let Some(detail) = returned.detail.take() {
                        return_local_detail_to(details, detail.cancel());
                    }
                    DiagnosticPublishResultV1::DroppedFull
                }
                DiagnosticRecordPushV1::ConsumerClosed(mut returned)
                | DiagnosticRecordPushV1::CursorExhausted(mut returned)
                | DiagnosticRecordPushV1::Corrupted(mut returned) => {
                    if let Some(detail) = returned.detail.take() {
                        return_local_detail_to(details, detail.cancel());
                    }
                    DiagnosticPublishResultV1::Degraded
                }
            };
            scope.terminal_release();
            if outcome != DiagnosticPublishResultV1::Published {
                self.record_loss();
            }
            result = outcome;
        }
        result
    }

    fn try_publish(
        &mut self,
        record: DiagnosticRecordV1,
        packet_detail: Option<&[u8]>,
    ) -> DiagnosticPublishResultV1 {
        let result = self.stage(record, packet_detail);
        if result == DiagnosticPublishResultV1::Published {
            self.flush_staged()
        } else {
            result
        }
    }

    #[cfg(test)]
    pub(crate) const fn evidence(&self) -> (u64, u64, u64) {
        (self.losses, self.capture_copies, self.capture_bytes)
    }

    pub(crate) const fn evidence_snapshot(&self) -> (u64, u64, u64) {
        (self.losses, self.capture_copies, self.capture_bytes)
    }

    fn reclaim_one_detail(&mut self) {
        match self.returned_details.try_pop() {
            Ok(Some(detail)) => self.return_local_detail(detail.free()),
            Ok(None) => {}
            Err(_) => {
                self.record_loss();
            }
        }
    }

    fn take_detail(&mut self) -> Option<FreeDetailV1> {
        self.details.iter_mut().find_map(Option::take)
    }

    fn return_local_detail(&mut self, detail: FreeDetailV1) {
        return_local_detail_to(&mut self.details, detail);
    }

    fn record_loss(&mut self) {
        let Ok(scope) = AuditedOperationScope::enter(OperationId::DiagnosticLossCounter) else {
            return;
        };
        self.losses = self.losses.saturating_add(1);
        scope.terminal_release();
    }
}

fn return_local_detail_to(
    details: &mut [Option<FreeDetailV1>; DETAIL_BLOCK_COUNT],
    detail: FreeDetailV1,
) {
    if let Some(slot) = details.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(detail);
    } else {
        #[cfg(not(test))]
        latch_emergency_failure_code(deferred_observation_emergency_failure_code(1));
        #[cfg(test)]
        drop(detail);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkerProducerMissingV1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkerProducerAlreadyInstalledV1;

/// Non-cloneable ownership of one installed thread-local diagnostic producer.
/// This lifecycle never executes caller code or catches unwinding.
#[must_use = "installed worker diagnostics must be sealed before worker exit"]
pub(crate) struct InstalledWorkerDiagnosticsV1 {
    active: bool,
}

pub(crate) fn install_worker_diagnostics_v1(
    producer: WorkerDiagnosticProducerV1,
) -> Result<InstalledWorkerDiagnosticsV1, WorkerProducerAlreadyInstalledV1> {
    let mut producer = ManuallyDrop::new(producer);
    WORKER_PRODUCER.with(|slot| {
        let mut installed = slot.borrow_mut();
        // SAFETY: the mutable TLS slot borrow is established before this sole
        // extraction. A panic while acquiring it retains the complete producer;
        // both branches below consume the producer through exact finality.
        let producer = unsafe { ManuallyDrop::take(&mut producer) };
        if installed.is_some() {
            // Duplicate installation is a normal pre-start rejection. Consume
            // and seal the exact rejected producer here; no caller-owned error
            // can drop or reconstruct its terminal disposition.
            producer.seal();
            return Err(WorkerProducerAlreadyInstalledV1);
        }
        *installed = Some(ManuallyDrop::new(producer));
        Ok(InstalledWorkerDiagnosticsV1 { active: true })
    })
}

impl InstalledWorkerDiagnosticsV1 {
    pub(crate) fn finish(mut self) -> Result<WorkerDiagnosticProducerV1, WorkerProducerMissingV1> {
        let producer = WORKER_PRODUCER.with(|slot| {
            let mut borrowed = slot.borrow_mut();
            let Some(producer) = borrowed.take() else {
                return Err(WorkerProducerMissingV1);
            };
            let mut producer = ManuallyDrop::into_inner(producer);
            producer.flush_staged().discard_observational();
            Ok(producer)
        })?;
        self.active = false;
        Ok(producer)
    }
}

impl Drop for InstalledWorkerDiagnosticsV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-deferred-observability-installedworkerdiagnostics-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            // Armed abandonment performs no formatting, flushing, locking, or
            // normal terminal protocol. The outer thread boundary owns failure.
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(2));
        }
    }
}

/// Flushes worker-local observations only at an authority-free loop boundary.
pub(crate) fn flush_worker_diagnostics_v1() {
    WORKER_PRODUCER.with(|slot| {
        if let Some(producer) = slot.borrow_mut().as_mut() {
            producer.flush_staged().discard_observational();
        }
    });
}

pub(crate) fn publish_worker_record(
    record: DiagnosticRecordV1,
    packet_detail: Option<&[u8]>,
) -> DiagnosticPublishResultV1 {
    WORKER_PRODUCER.with(|slot| {
        if let Some(producer) = slot.borrow_mut().as_mut() {
            return producer.stage(record, packet_detail);
        }
        if packet_detail.is_none() {
            return startup_records::try_publish(record);
        }
        DiagnosticPublishResultV1::Degraded
    })
}

pub(crate) fn publish_worker_reason(
    level: DiagnosticLevelV1,
    reason: DiagnosticReasonV1,
    values: [u64; 4],
) -> DiagnosticPublishResultV1 {
    WORKER_PRODUCER.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(producer) = slot.as_mut() else {
            return DiagnosticPublishResultV1::Degraded;
        };
        let mut record = DiagnosticRecordV1::worker(
            level,
            DiagnosticCodeV1::WorkerObservation,
            producer.worker,
            producer.direction,
        );
        record.values[0] = reason as u64;
        record.values[1..5].copy_from_slice(&values);
        producer.stage(record, None)
    })
}

pub(crate) fn publish_worker_reason_if(
    enabled: bool,
    level: DiagnosticLevelV1,
    reason: DiagnosticReasonV1,
    values: [u64; 4],
) -> DiagnosticPublishResultV1 {
    if enabled {
        publish_worker_reason(level, reason, values)
    } else {
        DiagnosticPublishResultV1::Suppressed
    }
}

impl DiagnosticConsumerBootstrapV1 {
    pub(crate) fn cancel_before_start(mut self) {
        // This is an explicit startup rejection, not successful observation.
        // Closing each endpoint prevents new admission. The SPSC core retains
        // any in-flight/queued values until the producer also terminalizes.
        self.degrade();
        self.release_terminal_resources();
    }

    pub(crate) fn bind_sink(self, sink: DiagnosticPrinterV1) -> ActiveDiagnosticConsumerV1 {
        ActiveDiagnosticConsumerV1 {
            consumer: ManuallyDrop::new(self),
            sink: ManuallyDrop::new(sink),
            active: true,
        }
    }

    fn try_claim_next(&mut self) -> Option<ClaimedDiagnosticRecordV1> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            let envelope = match slot.records.try_pop() {
                Ok(envelope) => envelope,
                Err(_) => {
                    slot.records.close();
                    None
                }
            };
            if let Some(mut envelope) = envelope {
                return Some(ClaimedDiagnosticRecordV1 {
                    slot: index,
                    record: envelope.record,
                    detail: envelope.detail.take().map(QueuedDetailV1::consume),
                    original_length: envelope.original_length,
                });
            }
        }
        None
    }

    pub(crate) fn degrade(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.records.cancel_queued();
            if let Some(lane) = slot.timing.take() {
                lane.close();
            }
        }
        if let Some(consumer) = self.stats_output.consumer.take() {
            consumer.close();
        }
    }

    fn finalization_requested(&self) -> bool {
        self.finality.is_ready()
    }

    fn release_terminal_resources(&mut self) {
        self.active = false;
        // SAFETY: normal serving has drained, or explicit startup rejection
        // has closed admission. This private terminal owns the sole extraction
        // of both endpoint aggregates. Armed abandonment never enters it.
        let slots = unsafe { ManuallyDrop::take(&mut self.slots) };
        // SAFETY: paired with the same exclusive normal terminal above.
        let stats_output = unsafe { ManuallyDrop::take(&mut self.stats_output) };
        for slot in slots.into_vec() {
            slot.records.terminal_release();
            if let Some(lane) = slot.timing {
                lane.close();
            }
            slot.returned_details.terminal_release();
        }
        stats_output.terminal_release();
        // SAFETY: after every endpoint has terminalized, release the two exact
        // shared lifetime anchors once. The custom Drop observes inactive.
        unsafe {
            ManuallyDrop::drop(&mut self.finality);
            ManuallyDrop::drop(&mut self.wake);
            ManuallyDrop::drop(&mut self.correlation);
        }
    }
}

impl ActiveDiagnosticConsumerV1 {
    pub(crate) fn run(mut self) {
        run_active_diagnostic_consumer(&mut self);
        self.consumer.release_terminal_resources();
        // SAFETY: final draining made the consumer inert; release its shell
        // explicitly so abandonment still retains the armed physical lanes.
        unsafe { ManuallyDrop::drop(&mut self.consumer) };
        // SAFETY: this is the unique normal terminal path. The active bit is
        // cleared before `self` drops, and abandonment never extracts the sink.
        let sink = unsafe { ManuallyDrop::take(&mut self.sink) };
        self.active = false;
        sink.finish();
    }
}

fn run_active_diagnostic_consumer(active: &mut ActiveDiagnosticConsumerV1) {
    if active.consumer.wake.register_current_thread().is_err() {
        active.consumer.degrade();
        return;
    }
    while !active.consumer.finalization_requested() {
        active.consumer.wake.begin_drain();
        drain_stats_output(active);
        let diagnostics_remain = drain_rendered_bounded(active);
        active.consumer.correlation.expire(Instant::now());
        drain_stats_output(active);
        if diagnostics_remain
            || active.consumer.finalization_requested()
            || active.consumer.wake.publication_raced_with_drain()
        {
            continue;
        }
        active
            .consumer
            .wake
            .wait_until(active.consumer.correlation.next_expiry_deadline());
    }
    while drain_rendered_bounded(active) {
        drain_stats_output(active);
    }
    active.consumer.correlation.finalize(&mut active.sink);
    drain_stats_output(active);
    active.consumer.degrade();
}

fn drain_stats_output(active: &mut ActiveDiagnosticConsumerV1) {
    loop {
        let result = match active.consumer.stats_output.consumer.as_mut() {
            Some(consumer) => consumer.try_pop(),
            None => return,
        };
        match result {
            Ok(Some(frame)) => active
                .sink
                .emit(DiagnosticLevelV1::Info, format_args!("{frame}")),
            Ok(None) => break,
            Err(_) => {
                let consumer = active.consumer.stats_output.consumer.take();
                if let Some(consumer) = consumer {
                    consumer.close();
                }
                break;
            }
        }
    }
}

impl SealedConsumingTransactionV1 for ActiveDiagnosticConsumerV1 {}

impl Drop for ActiveDiagnosticConsumerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-deferred-observability-activediagnosticconsumer-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(6));
        }
    }
}

impl Drop for DiagnosticConsumerBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-deferred-observability-diagnosticconsumerbootstrap-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(5));
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DiagnosticRecordViewV1<'detail> {
    pub(crate) record: DiagnosticRecordV1,
    pub(crate) detail: Option<&'detail [u8]>,
    pub(crate) original_length: usize,
}

#[cfg(test)]
pub(crate) struct TestDrainedDiagnosticV1 {
    pub(crate) record: DiagnosticRecordV1,
    pub(crate) detail: Option<Vec<u8>>,
    pub(crate) original_length: usize,
}

mod render;
mod render_names;
mod startup_records;
use render::DiagnosticCorrelationV1;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
