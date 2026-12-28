use crate::app_runtime::StatsWorkspaceDimensionV1;
use crate::atomic_core::DeferredSpscConsumerV1;
use crate::atomic_core::DeferredSpscCoreOwnerV1;
use crate::atomic_core::DeferredSpscProducerV1;
use crate::atomic_core::OrderedFrontierErrorV1;
use crate::atomic_core::OrderedLatencyConsumerV1;
use crate::atomic_core::OrderedLatencyCoreOwnerV1;
use crate::atomic_core::OrderedLatencyProducerV1;
use crate::atomic_core::ReceiveFrontierReservationV1;
use crate::atomic_core::ReceivedFrontierPacketV1;
use crate::atomic_core::SpscWakeCoreV1;
use crate::atomic_core::deferred_spsc_owned_v1;
use crate::atomic_core::ordered_latency_frontier_v1;
use crate::authority::AtomicProtocolId::DiagnosticCounter;
use crate::authority::AtomicProtocolId::StatsFinality;
use crate::authority::AtomicProtocolId::StatsWakeCoalescing;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::OperationId::StatsDeadlineWait;
use crate::authority::OperationId::StatsWakeHint;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::audited_operation;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::authority::tags::DiagnosticCounter as DiagnosticCounterTag;
use crate::authority::tags::StatsPublication;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::Snapshot;
use crate::stats::finality_core::{
    AcceptedStatsPublicationV1, ProducerLifecycle, QueuedStatsPublicationV1, StatsFinalityError,
    StatsFinalityV1, StatsProducerSealingRequestV1, StatsProducerSealingV1,
    StatsPublicationProgressV1, StatsPublicationV1,
};
use crate::stats::ordered_latency::StatsCollectorStorageV1;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

pub(super) const STATS_PUBLICATION_QUEUE_CAPACITY: usize = 4;
#[cfg(not(miri))]
pub(super) const STATS_LATENCY_QUEUE_CAPACITY: usize = 4096;
/// Miri executes the identical const-generic ordered-frontier algorithm with a
/// two-entry ownership-model dimension. Native and release builds retain the
/// full 4,096-entry runtime capacity; this proves ownership and terminal
/// behavior only, never production capacity or workspace sizing.
#[cfg(miri)]
pub(super) const STATS_LATENCY_QUEUE_CAPACITY: usize = 2;
const STATS_LATENCY_SERVICE_THRESHOLD: u64 = 256;

pub(super) const fn workspace_outer_bytes_v1(producer_count: usize) -> usize {
    producer_count
        .saturating_mul(
            std::mem::size_of::<StatsProducerV1>()
                .saturating_add(std::mem::size_of::<ClaimedStatsProducerV1>()),
        )
        .saturating_add(std::mem::size_of::<StatsPublicationLifecycleV1>())
        .saturating_add(std::mem::size_of::<EnabledStats>())
        .saturating_add(std::mem::size_of::<StatsAggregatorBootstrap>())
        .saturating_add(std::mem::size_of::<StatsRecorderBootstrapV1>())
}

type ProductionStatsFinality = StatsFinalityV1<
    AuthorityAtomic<StatsPublication, AtomicU8>,
    AuthorityAtomic<StatsPublication, AtomicU64>,
>;
type ProductionStatsSealingV1<'finality> = StatsProducerSealingV1<
    'finality,
    AuthorityAtomic<StatsPublication, AtomicU8>,
    AuthorityAtomic<StatsPublication, AtomicU64>,
>;
type StatsWakeAtomicV1 = AuthorityAtomic<StatsPublication, std::sync::atomic::AtomicBool>;
#[doc = "pkthere-semantic-classification|synchronization-owner"]
pub(super) struct StatsThreadWakeV1 {
    core: SpscWakeCoreV1<StatsWakeAtomicV1>,
    thread: AuthorityOnceLock<StatsPublication, std::thread::Thread>,
}

impl StatsThreadWakeV1 {
    fn new() -> Self {
        Self {
            core: SpscWakeCoreV1::new(AuthorityAtomic::new_bool(false, StatsWakeCoalescing)),
            thread: AuthorityOnceLock::new(),
        }
    }

    pub(super) fn register_current_thread(&self) -> Result<(), RuntimeFailure> {
        self.thread
            .set(std::thread::current())
            .map_err(|_| RuntimeFailure::fatal_static("stats thread registered twice"))?;
        if self.core.is_pending()
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
        Ok(())
    }

    pub(super) fn notify(&self) {
        let needs_transport_token = !self.core.is_pending();
        self.core.publish();
        if needs_transport_token && let Some(thread) = self.thread.get() {
            let operation = audited_operation(StatsWakeHint);
            thread.unpark();
            operation.terminal_release();
        }
    }

    pub(super) fn begin_drain(&self) {
        self.core.begin_drain();
    }

    pub(super) fn publication_raced_with_drain(&self) -> bool {
        self.core.is_pending()
    }

    pub(super) fn wait_until(&self, deadline: Instant) {
        if self.publication_raced_with_drain() {
            return;
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default();
        let wait = audited_operation(StatsDeadlineWait);
        std::thread::park_timeout(remaining);
        wait.terminal_release();
    }
}

pub(super) struct StatsProducerV1 {
    finality: ProductionStatsFinality,
    pub(super) wake: StatsThreadWakeV1,
}

impl ReviewedSynchronizationOwnerV1 for StatsProducerV1 {}

#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct ClaimedStatsProducerV1 {
    state: Arc<StatsProducerV1>,
    lifecycle: Arc<StatsPublicationLifecycleV1>,
    producer:
        DeferredSpscProducerV1<StatsPublicationV1<Snapshot>, STATS_PUBLICATION_QUEUE_CAPACITY>,
    latency: OrderedLatencyProducerV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>,
    progress: StatsPublicationProgressV1,
}

impl StatsProducerV1 {
    fn new() -> Self {
        Self {
            finality: StatsFinalityV1::new(
                AuthorityAtomic::new_u8(ProducerLifecycle::Unclaimed as u8, StatsFinality),
                AuthorityAtomic::new_u64(0, StatsFinality),
                AuthorityAtomic::new_u64(0, StatsFinality),
                AuthorityAtomic::new_u64(0, StatsFinality),
                AuthorityAtomic::new_u64(0, StatsFinality),
            ),
            wake: StatsThreadWakeV1::new(),
        }
    }

    pub(super) fn lifecycle(&self) -> Result<ProducerLifecycle, RuntimeFailure> {
        self.finality.lifecycle().map_err(stats_finality_failure)
    }

    pub(super) fn abandon(&self) -> bool {
        match self.finality.abandon() {
            Ok(abandoned) => abandoned,
            Err(_) => {
                publish_process_fatal_static("stats producer abandonment failed");
                false
            }
        }
    }

    fn claim_endpoint(
        self: &Arc<Self>,
        lifecycle: &Arc<StatsPublicationLifecycleV1>,
        producer: DeferredSpscProducerV1<
            StatsPublicationV1<Snapshot>,
            STATS_PUBLICATION_QUEUE_CAPACITY,
        >,
        latency: OrderedLatencyProducerV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>,
    ) -> Result<ClaimedStatsProducerV1, RuntimeFailure> {
        let progress = self
            .finality
            .claim(&producer)
            .map_err(stats_finality_failure)?;
        Ok(ClaimedStatsProducerV1 {
            state: clone_shared_owner(self),
            lifecycle: clone_shared_owner(lifecycle),
            producer,
            latency,
            progress,
        })
    }

    pub(super) fn accept_next(
        &self,
        consumer: &mut DeferredSpscConsumerV1<
            StatsPublicationV1<Snapshot>,
            STATS_PUBLICATION_QUEUE_CAPACITY,
        >,
        last_sequence: &mut u64,
    ) -> Result<Option<AcceptedStatsPublicationV1<Snapshot>>, RuntimeFailure> {
        self.finality
            .accept_next(consumer, last_sequence)
            .map_err(stats_finality_failure)
    }

    pub(super) fn acknowledged(&self) -> Result<bool, RuntimeFailure> {
        self.finality.acknowledged().map_err(stats_finality_failure)
    }

    #[cfg(test)]
    pub(super) fn acknowledged_generation_for_test(&self) -> u64 {
        self.finality.acknowledged_generation_for_test()
    }
}

impl ClaimedStatsProducerV1 {
    pub(super) fn next_sequence(&self) -> u64 {
        self.progress.next_sequence()
    }

    pub(super) fn sequence_exhausted(&self) -> bool {
        self.progress.sequence_exhausted()
    }

    fn state(&self) -> &StatsProducerV1 {
        self.state.as_ref()
    }

    fn lifecycle_owner(&self) -> &StatsPublicationLifecycleV1 {
        self.lifecycle.as_ref()
    }

    pub(super) fn mark_final_flush_incomplete(&self) {
        self.lifecycle_owner()
            .final_flush_incomplete
            .store(true, Ordering::Release);
    }

    pub(super) fn notify_progress(&self) {
        self.state().wake.notify();
    }

    pub(super) fn notify_latency_pressure(&self) {
        if self
            .latency
            .service_pressure_reached(STATS_LATENCY_SERVICE_THRESHOLD)
        {
            self.notify_progress();
        }
    }

    pub(super) fn reserve_receive(
        &mut self,
    ) -> Result<
        ReceiveFrontierReservationV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>,
        OrderedFrontierErrorV1,
    > {
        let reservation = self.latency.reserve()?;
        Ok(reservation)
    }

    pub(super) fn receive_succeeded(
        &mut self,
        reservation: ReceiveFrontierReservationV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>,
        received_at: Instant,
    ) -> Result<
        ReceivedFrontierPacketV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>,
        OrderedFrontierErrorV1,
    > {
        self.latency.receive_succeeded(reservation, received_at)
    }

    pub(super) fn lifecycle(&self) -> Result<ProducerLifecycle, RuntimeFailure> {
        self.state().lifecycle()
    }

    pub(super) fn begin_sealing(
        &mut self,
    ) -> Result<StatsSealingPublicationV1<'_>, RuntimeFailure> {
        // The claimed endpoint is the exact producer authority. It may be
        // asked to seal by process final publication or by its own normal
        // terminal path; either one starts the same one-shot lifecycle.
        self.lifecycle_owner().ensure_final_flush_started();
        let state = self.state.as_ref();
        let sealing = match (StatsProducerSealingRequestV1 {
            finality: &state.finality,
        })
        .begin()
        .map_err(stats_finality_failure)
        {
            Ok(sealing) => sealing,
            Err(error) => {
                self.lifecycle
                    .final_flush_incomplete
                    .store(true, Ordering::Release);
                let abandoned = state.abandon();
                let recorded = abandoned
                    && self
                        .lifecycle
                        .abandoned_producers
                        .checked_add(1, Ordering::Release, Ordering::Relaxed)
                        .is_ok();
                if !recorded {
                    #[cfg(not(test))]
                    latch_emergency_failure_code(stats_emergency_failure_code(3));
                }
                return Err(error);
            }
        };
        Ok(StatsSealingPublicationV1 {
            sealing,
            producer: &mut self.producer,
            progress: &mut self.progress,
            lifecycle: self.lifecycle.as_ref(),
            wake: &state.wake,
        })
    }

    pub(super) fn queue_publication(
        &mut self,
        publication: StatsPublicationV1<Snapshot>,
    ) -> QueuedStatsPublicationV1<Snapshot> {
        let queued = self.state.finality.queue_publication(
            &mut self.producer,
            &mut self.progress,
            publication,
        );
        if matches!(queued, QueuedStatsPublicationV1::Queued(_)) {
            self.notify_progress();
            if self.progress.sequence_exhausted() {
                publish_process_fatal_static("stats producer sequence exhausted");
            }
        }
        queued
    }

    pub(super) fn terminal_release(self) {
        let Self {
            state,
            lifecycle,
            producer,
            latency,
            progress: _,
        } = self;
        producer.terminal_release();
        latency.terminal_release();
        drop(state);
        drop(lifecycle);
    }
}

#[must_use = "stats sealing publication authority must finish or abandon exactly once"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(super) struct StatsSealingPublicationV1<'producer> {
    sealing: ProductionStatsSealingV1<'producer>,
    producer: &'producer mut DeferredSpscProducerV1<
        StatsPublicationV1<Snapshot>,
        STATS_PUBLICATION_QUEUE_CAPACITY,
    >,
    lifecycle: &'producer StatsPublicationLifecycleV1,
    wake: &'producer StatsThreadWakeV1,
    progress: &'producer mut StatsPublicationProgressV1,
}

impl StatsSealingPublicationV1<'_> {
    pub(super) fn flush_marker_queued(&self) -> bool {
        self.progress.flush_marker_queued()
    }
    pub(super) fn queue_publication(
        &mut self,
        publication: StatsPublicationV1<Snapshot>,
    ) -> QueuedStatsPublicationV1<Snapshot> {
        let queued = self
            .sealing
            .queue_publication(self.producer, self.progress, publication);
        if matches!(queued, QueuedStatsPublicationV1::Queued(_)) {
            self.wake.notify();
            if self.progress.sequence_exhausted() {
                publish_process_fatal_static("stats producer sequence exhausted");
            }
        }
        queued
    }

    pub(super) fn queue_flush_marker(&mut self) -> QueuedStatsPublicationV1<Snapshot> {
        let through_sequence = self.progress.last_queued_sequence();
        let queued =
            self.sealing
                .queue_flush_marker(self.producer, self.progress, through_sequence);
        if matches!(queued, QueuedStatsPublicationV1::Queued(_)) {
            self.wake.notify();
        }
        queued
    }

    pub(super) fn finish(self) -> Result<(), RuntimeFailure> {
        self.sealing.finish().map_err(stats_finality_failure)
    }

    pub(super) fn abandon(self) -> bool {
        self.lifecycle
            .final_flush_incomplete
            .store(true, Ordering::Release);
        let abandoned = self.sealing.abandon().unwrap_or(false);
        if !abandoned {
            return false;
        }
        self.lifecycle
            .abandoned_producers
            .checked_add(1, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    }
}

pub(super) fn stats_finality_failure(error: StatsFinalityError) -> RuntimeFailure {
    RuntimeFailure::fatal(format_args!("stats producer finality failed: {error:?}"))
}

/// Process-wide stats publication finality shared only by sealed producer
/// endpoints and the control-side stats runtime. The control-side owner keeps
/// one reference until every producer has terminated, so a serving worker can
/// never perform final destruction of the publication lifecycle.
pub(super) struct StatsPublicationLifecycleV1 {
    pub(super) flush_generation: AuthorityAtomic<StatsPublication, AtomicU64>,
    pub(super) final_flush_incomplete: AuthorityAtomic<StatsPublication, AtomicBool>,
    pub(super) abandoned_producers: AuthorityAtomic<DiagnosticCounterTag, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for StatsPublicationLifecycleV1 {}

impl StatsPublicationLifecycleV1 {
    fn new() -> Self {
        Self {
            flush_generation: AuthorityAtomic::new_u64(0, StatsFinality),
            final_flush_incomplete: AuthorityAtomic::new_bool(false, StatsFinality),
            abandoned_producers: AuthorityAtomic::new_u64(0, DiagnosticCounter),
        }
    }

    pub(super) fn ensure_final_flush_started(&self) {
        loop {
            let current = self.flush_generation.load(Ordering::Acquire);
            if current != 0 {
                return;
            }
            match self
                .flush_generation
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(observed) if observed != 0 => return,
                Err(_) => {}
            }
        }
    }
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct EnabledStats {
    pub(super) producers: Box<[Arc<StatsProducerV1>]>,
    pub(super) lifecycle: Arc<StatsPublicationLifecycleV1>,
    pub(super) start: AuthorityOnceLock<StatsPublication, Instant>,
    pub(super) latency_cores:
        Box<[OrderedLatencyCoreOwnerV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>]>,
    pub(super) publication_cores: Box<
        [DeferredSpscCoreOwnerV1<StatsPublicationV1<Snapshot>, STATS_PUBLICATION_QUEUE_CAPACITY>],
    >,
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct StatsAggregatorBootstrap {
    pub(super) consumers: Box<
        [DeferredSpscConsumerV1<StatsPublicationV1<Snapshot>, STATS_PUBLICATION_QUEUE_CAPACITY>],
    >,
    pub(super) latency_consumers:
        Box<[OrderedLatencyConsumerV1<Instant, STATS_LATENCY_QUEUE_CAPACITY>]>,
    pub(super) collector_storage: StatsCollectorStorageV1,
}

impl StatsAggregatorBootstrap {
    pub(crate) fn terminal_release(self) {
        for consumer in self.consumers {
            consumer.close();
        }
        for consumer in self.latency_consumers {
            consumer.terminal_release();
        }
        drop(self.collector_storage);
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn without_one_consumer_for_initialization_failure_test(self) -> Self {
        let Self {
            consumers,
            latency_consumers,
            collector_storage,
        } = self;
        let mut consumers = consumers.into_vec();
        consumers
            .pop()
            .expect("populated statistics bootstrap has a consumer")
            .close();
        Self {
            consumers: consumers.into_boxed_slice(),
            latency_consumers,
            collector_storage,
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct StatsRecorderBootstrapV1 {
    producers: Box<[Option<ClaimedStatsProducerV1>]>,
}

#[must_use = "enabled statistics bootstrap ownership must be distributed exactly once"]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct EnabledStatsBootstrapV1 {
    pub(super) shared: Arc<EnabledStats>,
    pub(super) recorders: StatsRecorderBootstrapV1,
    pub(super) aggregator: StatsAggregatorBootstrap,
}

impl StatsRecorderBootstrapV1 {
    pub(super) fn disabled() -> Self {
        Self {
            producers: Box::new([]),
        }
    }

    pub(super) fn take(
        &mut self,
        producer_index: usize,
    ) -> Result<ClaimedStatsProducerV1, RuntimeFailure> {
        self.producers
            .get_mut(producer_index)
            .and_then(Option::take)
            .ok_or_else(|| {
                RuntimeFailure::fatal(format_args!(
                    "stats producer endpoint {producer_index} is missing or was transferred twice"
                ))
            })
    }

    pub(crate) fn terminal_release(self) {
        for producer in self.producers.into_vec().into_iter().flatten() {
            producer.terminal_release();
        }
    }

    #[cfg(test)]
    pub(super) fn terminal_release_for_test(self) {
        self.terminal_release();
    }
}

impl EnabledStats {
    #[cfg(all(test, miri))]
    pub(super) fn empty_for_miri_owner_boundary() -> Arc<Self> {
        Arc::new(Self {
            producers: Box::new([]),
            lifecycle: Arc::new(StatsPublicationLifecycleV1::new()),
            start: AuthorityOnceLock::new(),
            latency_cores: Box::new([]),
            publication_cores: Box::new([]),
        })
    }

    pub(super) fn terminal_release(self) {
        let Self {
            producers,
            lifecycle,
            start,
            latency_cores,
            publication_cores,
        } = self;
        for owner in latency_cores {
            owner.terminal_release();
        }
        for owner in publication_cores {
            owner.terminal_release();
        }
        drop(producers);
        drop(lifecycle);
        drop(start);
    }

    fn bootstrap_inner(
        producer_capacity: StatsWorkspaceDimensionV1,
    ) -> io::Result<EnabledStatsBootstrapV1> {
        let (producer_count, collector_dimension) = producer_capacity.into_topology();
        let collector_storage = StatsCollectorStorageV1::from_workspace(collector_dimension)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut states = Vec::new();
        states
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats producer slots"))?;
        let mut producer_endpoints = Vec::new();
        producer_endpoints
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats producer endpoints"))?;
        let mut consumers = Vec::new();
        consumers
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats consumer endpoints"))?;
        let mut latency_consumers = Vec::new();
        latency_consumers
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats latency consumers"))?;
        let mut latency_cores = Vec::new();
        latency_cores
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats latency owners"))?;
        let mut publication_cores = Vec::new();
        publication_cores
            .try_reserve_exact(producer_count)
            .map_err(|_| io::Error::other("could not allocate stats publication owners"))?;
        let lifecycle = Arc::new(StatsPublicationLifecycleV1::new());
        for producer_index in 0..producer_count {
            let (publication_core, producer, consumer) = deferred_spsc_owned_v1()
                .map_err(|_| io::Error::other("stats SPSC capacity is invalid"))?
                .into_parts();
            let state = Arc::new(StatsProducerV1::new());
            let (latency_core, latency_producer, latency_consumer) =
                ordered_latency_frontier_v1(producer_index)
                    .map_err(|_| io::Error::other("stats latency frontier is invalid"))?
                    .into_parts();
            let endpoint = state
                .claim_endpoint(&lifecycle, producer, latency_producer)
                .map_err(|error| io::Error::other(error.to_string()))?;
            states.push(state);
            producer_endpoints.push(Some(endpoint));
            consumers.push(consumer);
            latency_consumers.push(latency_consumer);
            latency_cores.push(latency_core);
            publication_cores.push(publication_core);
        }
        let shared = Arc::new(Self {
            producers: states.into_boxed_slice(),
            lifecycle,
            start: AuthorityOnceLock::new(),
            latency_cores: latency_cores.into_boxed_slice(),
            publication_cores: publication_cores.into_boxed_slice(),
        });
        if shared.retained_core_owner_count() != (producer_count, producer_count) {
            return Err(io::Error::other(
                "stats SPSC/frontier physical owner count does not match producer count",
            ));
        }
        Ok(EnabledStatsBootstrapV1 {
            shared,
            recorders: StatsRecorderBootstrapV1 {
                producers: producer_endpoints.into_boxed_slice(),
            },
            aggregator: StatsAggregatorBootstrap {
                consumers: consumers.into_boxed_slice(),
                latency_consumers: latency_consumers.into_boxed_slice(),
                collector_storage,
            },
        })
    }

    pub(super) fn bootstrap_from_workspace(
        producer_count: StatsWorkspaceDimensionV1,
    ) -> io::Result<EnabledStatsBootstrapV1> {
        Self::bootstrap_inner(producer_count)
    }

    #[cfg(test)]
    pub(super) fn bootstrap(producer_count: usize) -> io::Result<EnabledStatsBootstrapV1> {
        Self::bootstrap_inner(StatsWorkspaceDimensionV1::for_test(producer_count))
    }

    fn retained_core_owner_count(&self) -> (usize, usize) {
        (self.latency_cores.len(), self.publication_cores.len())
    }

    pub(super) fn all_live_producers_acknowledged(&self) -> Result<bool, RuntimeFailure> {
        self.producers.iter().try_fold(true, |complete, producer| {
            Ok(complete && producer.acknowledged()?)
        })
    }
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) enum StatsRuntime {
    Disabled,
    Enabled(Arc<EnabledStats>),
}

#[cfg(test)]
mod tests;
