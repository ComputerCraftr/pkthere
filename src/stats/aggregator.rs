use crate::atomic_core::DeferredSpscConsumerV1;
use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::authority::AuditedOperationScope;
use crate::authority::OperationId::StatsOutputTryPublish;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, stats_emergency_failure_code};
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::StatsOutputProducerV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::IcmpSequenceObservationV1;
use crate::net::sock_mgr::SocketObservationConsumerV1;
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::{
    RuntimeFailure, ShutdownControllerV1, fatal_invariant_or_shutdown_static,
};
use crate::stats::StatsPrinterInputs;
use crate::stats::deadline::StatsDeadlineOwnerV1;
use crate::stats::finality_core::{AcceptedStatsPublicationV1, StatsFinalPublicationDispositionV1};
use crate::stats::ordered_latency::OrderedLatencyMergeV1;
use crate::stats::ordered_latency::rounded_ewma;
use crate::stats::publication::STATS_PUBLICATION_QUEUE_CAPACITY;
use crate::stats::publication::{EnabledStats, StatsAggregatorBootstrap};
use crate::stats::render::SnapshotRenderInput;
use crate::stats::render::render_snapshot;
use crate::stats::{Snapshot, Stats};
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct StatsAggregator {
    shared: Arc<EnabledStats>,
    consumers: Box<
        [DeferredSpscConsumerV1<
            super::StatsPublicationV1<Snapshot>,
            { STATS_PUBLICATION_QUEUE_CAPACITY },
        >],
    >,
    snapshot: Snapshot,
    last_sequences: Box<[u64]>,
    ordered_latency: OrderedLatencyMergeV1,
    c2u_ewma_ns: Option<f64>,
    u2c_ewma_ns: Option<f64>,
    output: StatsOutputProducerV1,
    socket_observations: SocketObservationConsumerV1,
    control_wake: PendingControlWakeProducerV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct AggregatorRunGuard {
    shared: ManuallyDrop<Arc<EnabledStats>>,
}

#[must_use = "statistics serving must retire storage or retain it on abandonment"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct StatsServingOwnerV1 {
    aggregator: ManuallyDrop<StatsAggregator>,
    flow_states: ManuallyDrop<Vec<Arc<FlowRuntimeStateV1>>>,
    sequence_states: ManuallyDrop<Vec<IcmpSequenceObservationV1>>,
    shutdown: ManuallyDrop<Arc<ShutdownControllerV1>>,
    guard: AggregatorRunGuard,
}

#[must_use = "statistics initialization must produce a serving owner or explicit failure finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct StatsInitializationOwnerV1 {
    shared: Option<ManuallyDrop<Arc<EnabledStats>>>,
    bootstrap: ManuallyDrop<StatsAggregatorBootstrap>,
    inputs: ManuallyDrop<StatsPrinterInputs>,
    active: bool,
}

#[must_use = "prepared statistics serving must execute its complete owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PreparedStatsServingV1 {
    aggregator: ManuallyDrop<StatsAggregator>,
    flow_states: ManuallyDrop<Vec<Arc<FlowRuntimeStateV1>>>,
    sequence_states: ManuallyDrop<Vec<IcmpSequenceObservationV1>>,
    every_secs: u64,
    shutdown: ManuallyDrop<Arc<ShutdownControllerV1>>,
    active: bool,
}

#[must_use = "aggregate statistics finality must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct StatsFinalPublicationV1<'owner> {
    aggregator: &'owner mut StatsAggregator,
    flow_states: &'owner [Arc<FlowRuntimeStateV1>],
    sequence_states: &'owner [IcmpSequenceObservationV1],
    start: Instant,
    deadline: MonotonicDeadlineV1<SystemMonotonicClockV1>,
    abandonment: AggregatorRunGuard,
}

impl<'owner> StatsFinalPublicationV1<'owner> {
    pub(super) fn new(
        aggregator: &'owner mut StatsAggregator,
        flow_states: &'owner [Arc<FlowRuntimeStateV1>],
        sequence_states: &'owner [IcmpSequenceObservationV1],
        start: Instant,
    ) -> Self {
        let abandonment = AggregatorRunGuard {
            shared: ManuallyDrop::new(clone_shared_owner(&aggregator.shared)),
        };
        Self {
            aggregator,
            flow_states,
            sequence_states,
            start,
            deadline: MonotonicDeadlineV1::after(
                SystemMonotonicClockV1,
                super::STATS_FINAL_FLUSH_DEADLINE,
            ),
            abandonment,
        }
    }

    pub(super) fn execute(self) -> Result<(), RuntimeFailure> {
        // Starting the process-wide flush is part of this consuming final
        // publication transaction. No separate epoch/result can escape and
        // be paired with a different aggregator or producer.
        self.aggregator
            .shared
            .lifecycle
            .ensure_final_flush_started();
        for producer in &self.aggregator.shared.producers {
            producer.wake.notify();
        }
        let disposition = loop {
            self.aggregator.drain_all()?;
            if self.aggregator.shared.all_live_producers_acknowledged()? {
                break StatsFinalPublicationDispositionV1::Complete;
            }
            if self.deadline.reached() {
                break StatsFinalPublicationDispositionV1::Incomplete;
            }
            self.aggregator.wait_until(self.deadline.instant());
        };
        let abandoned = self
            .aggregator
            .shared
            .lifecycle
            .abandoned_producers
            .load(Ordering::Acquire);
        // Collection success proves producer finality, not completeness of
        // observations already lost while the consumer was stalled. This bit
        // is monotonic for the complete runtime lifetime; never clear a
        // producer's earlier incomplete evidence on a successful final drain.
        if disposition == StatsFinalPublicationDispositionV1::Incomplete || abandoned != 0 {
            self.aggregator
                .shared
                .lifecycle
                .final_flush_incomplete
                .store(true, Ordering::Release);
        }
        let elapsed = self.aggregator.elapsed_secs(self.start, Instant::now());
        self.aggregator
            .print_snapshot(self.flow_states, self.sequence_states, elapsed);
        self.abandonment.complete();
        if disposition == StatsFinalPublicationDispositionV1::Incomplete {
            Err(RuntimeFailure::fatal_static(
                "stats final publication did not collect every producer",
            ))
        } else {
            Ok(())
        }
    }
}

impl AggregatorRunGuard {
    fn complete(self) {
        let mut terminal = ManuallyDrop::new(self);
        // SAFETY: the outer `ManuallyDrop` suppresses the evidence-only Drop;
        // this consuming normal terminal owns the sole permitted decrement of
        // the retained statistics owner.
        unsafe { ManuallyDrop::drop(&mut terminal.shared) };
    }

    fn fail(self) {
        self.shared
            .lifecycle
            .final_flush_incomplete
            .store(true, Ordering::Release);
        self.complete();
    }
}

impl Drop for AggregatorRunGuard {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-aggregator-aggregatorrunguard-drop|drop"]
    fn drop(&mut self) {
        self.shared
            .lifecycle
            .final_flush_incomplete
            .store(true, Ordering::Release);
        // Abandonment retains `shared`; Drop publishes only the fixed atomic
        // failure bit and cannot cascade through queue/storage destructors.
    }
}

impl StatsServingOwnerV1 {
    fn terminal_release(self) {
        let Self {
            aggregator,
            flow_states,
            sequence_states,
            shutdown,
            guard,
        } = self;
        ManuallyDrop::into_inner(aggregator).terminal_release_storage();
        drop(ManuallyDrop::into_inner(flow_states));
        drop(ManuallyDrop::into_inner(sequence_states));
        drop(ManuallyDrop::into_inner(shutdown));
        guard.complete();
    }

    fn terminal_failure(self) {
        let Self {
            aggregator,
            flow_states,
            sequence_states,
            shutdown,
            guard,
        } = self;
        ManuallyDrop::into_inner(aggregator).terminal_release_storage();
        drop(ManuallyDrop::into_inner(flow_states));
        drop(ManuallyDrop::into_inner(sequence_states));
        drop(ManuallyDrop::into_inner(shutdown));
        guard.fail();
    }

    fn serve_until_shutdown(&mut self, every_secs: u64) -> Result<(), RuntimeFailure> {
        for producer in &self.aggregator.shared.producers {
            producer.wake.register_current_thread()?;
        }
        let print_period = Duration::from_secs(every_secs.max(1));
        let start =
            self.aggregator.shared.start.get().copied().ok_or_else(|| {
                RuntimeFailure::fatal(format_args!("stats start time is missing"))
            })?;
        let mut render_deadline =
            StatsDeadlineOwnerV1::new(start, print_period).map_err(|error| {
                RuntimeFailure::fatal(format_args!("stats render deadline failed: {error:?}"))
            })?;
        loop {
            self.aggregator
                .wait_until(render_deadline.next_deadline().map_err(|error| {
                    RuntimeFailure::fatal(format_args!("stats render deadline failed: {error:?}"))
                })?);
            self.aggregator.drain_all()?;

            let now = Instant::now();
            if render_deadline.observe(now).map_err(|error| {
                RuntimeFailure::fatal(format_args!("stats render deadline failed: {error:?}"))
            })? {
                let elapsed = self.aggregator.elapsed_secs(start, now);
                self.aggregator
                    .print_snapshot(&self.flow_states, &self.sequence_states, elapsed);
            }

            if self.shutdown.is_requested() {
                StatsFinalPublicationV1::new(
                    &mut self.aggregator,
                    &self.flow_states,
                    &self.sequence_states,
                    start,
                )
                .execute()?;
                return Ok(());
            }
        }
    }
}

impl StatsInitializationOwnerV1 {
    fn new(
        bootstrap: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> Self {
        Self {
            shared: None,
            bootstrap,
            inputs,
            active: true,
        }
    }

    fn initialize(
        mut self,
        shared: &Arc<EnabledStats>,
    ) -> Result<PreparedStatsServingV1, RuntimeFailure> {
        self.shared = Some(ManuallyDrop::new(clone_shared_owner(shared)));
        if shared.producers.len() != self.bootstrap.consumers.len()
            || shared.producers.len() != self.bootstrap.latency_consumers.len()
        {
            return self.fail(RuntimeFailure::fatal_static(
                "stats bootstrap owner topology differs",
            ));
        }
        if let Err(error) = OrderedLatencyMergeV1::<
            { crate::stats::STATS_LATENCY_QUEUE_CAPACITY_V1 },
            Instant,
            SystemMonotonicClockV1,
        >::validate_workspace(
            &self.bootstrap.latency_consumers,
            &self.bootstrap.collector_storage,
        ) {
            return self.fail(error);
        }
        if shared.start.set(self.inputs.start).is_err() {
            return self.fail(RuntimeFailure::fatal_static(
                "stats start time was published twice",
            ));
        }

        let shared = self.shared.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats initialization lost shared ownership")
        });
        // SAFETY: every fallible initialization check is complete. These are
        // the sole normal extractions from the armed owner and the remaining
        // construction is a non-fallible field transfer.
        let bootstrap = unsafe { ManuallyDrop::take(&mut self.bootstrap) };
        // SAFETY: paired with the exact initialized input owner above.
        let inputs = unsafe { ManuallyDrop::take(&mut self.inputs) };
        self.active = false;
        let shared = ManuallyDrop::into_inner(shared);
        let StatsAggregatorBootstrap {
            consumers,
            latency_consumers,
            collector_storage,
        } = bootstrap;
        let (last_sequences, ordered_latency) = OrderedLatencyMergeV1::from_validated_workspace(
            latency_consumers,
            collector_storage,
            SystemMonotonicClockV1,
        );
        let StatsPrinterInputs {
            socket_observations,
            control_wake,
            flow_states,
            sequence_states,
            start: _,
            every_secs,
            shutdown,
            output,
        } = inputs;
        Ok(PreparedStatsServingV1 {
            aggregator: ManuallyDrop::new(StatsAggregator {
                shared,
                consumers,
                snapshot: Snapshot::default(),
                last_sequences,
                ordered_latency,
                c2u_ewma_ns: None,
                u2c_ewma_ns: None,
                output,
                socket_observations,
                control_wake,
            }),
            flow_states: ManuallyDrop::new(flow_states),
            sequence_states: ManuallyDrop::new(sequence_states),
            every_secs,
            shutdown: ManuallyDrop::new(shutdown),
            active: true,
        })
    }

    fn fail(mut self, error: RuntimeFailure) -> Result<PreparedStatsServingV1, RuntimeFailure> {
        // SAFETY: explicit early-failure finality owns both prepared aggregates
        // and disarms abandonment before running their normal retirement.
        let bootstrap = unsafe { ManuallyDrop::take(&mut self.bootstrap) };
        // SAFETY: paired with the same consuming failure terminal.
        let inputs = unsafe { ManuallyDrop::take(&mut self.inputs) };
        let shared = self.shared.take().map(ManuallyDrop::into_inner);
        self.active = false;
        for consumer in bootstrap.consumers {
            consumer.close();
        }
        for consumer in bootstrap.latency_consumers {
            consumer.terminal_release();
        }
        drop(bootstrap.collector_storage);
        inputs.socket_observations.terminal_release();
        inputs.output.terminal_release();
        drop(inputs.control_wake);
        drop(inputs.flow_states);
        drop(inputs.sequence_states);
        drop(inputs.shutdown);
        drop(shared);
        Err(error)
    }
}

impl Drop for StatsInitializationOwnerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-aggregator-statsinitializationowner-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(2));
        }
    }
}

impl PreparedStatsServingV1 {
    pub(super) fn execute(mut self) -> Result<(), RuntimeFailure> {
        // Clone while the complete prepared owner is still armed. If the
        // audited clone boundary panics, Drop retains every physical owner.
        let guard = AggregatorRunGuard {
            shared: ManuallyDrop::new(clone_shared_owner(&self.aggregator.shared)),
        };
        // SAFETY: after the only fallible serving-custody step above, this
        // consuming transition moves every prepared owner into the already
        // retained serving transaction exactly once.
        let aggregator = unsafe { ManuallyDrop::take(&mut self.aggregator) };
        // SAFETY: paired with the same consuming transition.
        let flow_states = unsafe { ManuallyDrop::take(&mut self.flow_states) };
        // SAFETY: paired with the same consuming transition.
        let sequence_states = unsafe { ManuallyDrop::take(&mut self.sequence_states) };
        // SAFETY: paired with the same consuming transition.
        let shutdown = unsafe { ManuallyDrop::take(&mut self.shutdown) };
        self.active = false;
        let mut serving = StatsServingOwnerV1 {
            aggregator: ManuallyDrop::new(aggregator),
            flow_states: ManuallyDrop::new(flow_states),
            sequence_states: ManuallyDrop::new(sequence_states),
            shutdown: ManuallyDrop::new(shutdown),
            guard,
        };
        match serving.serve_until_shutdown(self.every_secs) {
            Ok(()) => {
                serving.terminal_release();
                Ok(())
            }
            Err(error) => {
                serving.terminal_failure();
                Err(error)
            }
        }
    }
}

impl Drop for PreparedStatsServingV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-aggregator-preparedstatsserving-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(2));
        }
    }
}

impl StatsAggregator {
    pub(super) fn prepare(
        shared: &Arc<EnabledStats>,
        bootstrap: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> Result<PreparedStatsServingV1, RuntimeFailure> {
        StatsInitializationOwnerV1::new(bootstrap, inputs).initialize(shared)
    }

    #[cfg(all(test, not(loom)))]
    pub(super) fn panic_during_initialization_for_test(
        shared: &Arc<EnabledStats>,
        bootstrap: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> ! {
        let mut initialization = StatsInitializationOwnerV1::new(bootstrap, inputs);
        initialization.shared = Some(ManuallyDrop::new(clone_shared_owner(shared)));
        let _retained = ManuallyDrop::new(initialization);
        panic!("injected panic during populated statistics initialization");
    }

    pub(super) fn reject_prepared(
        bootstrap: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
        error: RuntimeFailure,
    ) -> Result<PreparedStatsServingV1, RuntimeFailure> {
        StatsInitializationOwnerV1::new(bootstrap, inputs).fail(error)
    }

    #[cfg(test)]
    pub(super) fn new(
        shared: Arc<EnabledStats>,
        bootstrap: StatsAggregatorBootstrap,
        start: Instant,
        output: StatsOutputProducerV1,
        socket_observations: SocketObservationConsumerV1,
        control_wake: PendingControlWakeProducerV1,
    ) -> Result<Self, RuntimeFailure> {
        if shared.start.set(start).is_err() {
            return Err(RuntimeFailure::fatal(format_args!(
                "stats start time was published twice"
            )));
        }
        if shared.producers.len() != bootstrap.consumers.len()
            || shared.producers.len() != bootstrap.latency_consumers.len()
        {
            return Err(RuntimeFailure::fatal_static(
                "stats bootstrap owner topology differs",
            ));
        }
        let (last_sequences, ordered_latency) = OrderedLatencyMergeV1::from_workspace(
            bootstrap.latency_consumers,
            bootstrap.collector_storage,
            SystemMonotonicClockV1,
        )?;
        Ok(Self {
            shared,
            consumers: bootstrap.consumers,
            snapshot: Snapshot::default(),
            last_sequences,
            ordered_latency,
            c2u_ewma_ns: None,
            u2c_ewma_ns: None,
            output,
            socket_observations,
            control_wake,
        })
    }

    fn terminal_release_storage(self) {
        let Self {
            shared,
            consumers,
            snapshot,
            last_sequences,
            ordered_latency,
            c2u_ewma_ns,
            u2c_ewma_ns,
            output,
            socket_observations,
            control_wake,
        } = self;
        for consumer in consumers {
            consumer.close();
        }
        ordered_latency.terminal_release();
        socket_observations.terminal_release();
        acknowledge_unavailable_target_input(snapshot);
        drop(last_sequences);
        acknowledge_unavailable_target_input(c2u_ewma_ns);
        acknowledge_unavailable_target_input(u2c_ewma_ns);
        output.terminal_release();
        drop(control_wake);
        drop(shared);
    }

    fn elapsed_secs(&self, start: Instant, now: Instant) -> u64 {
        match now.checked_duration_since(start) {
            Some(elapsed) => elapsed.as_secs(),
            None => {
                self.shared
                    .lifecycle
                    .final_flush_incomplete
                    .store(true, Ordering::Release);
                0
            }
        }
    }

    fn drain_all(&mut self) -> Result<(), RuntimeFailure> {
        let observation_count = self.socket_observations.drain().map_err(|error| {
            RuntimeFailure::fatal(format_args!(
                "stats socket observation drain failed: {error}"
            ))
        })?;
        if observation_count != 0 {
            self.control_wake.notify();
        }
        for producer in &self.shared.producers {
            producer.wake.begin_drain();
        }
        for index in 0..self.shared.producers.len() {
            self.drain_producer(index)?;
        }
        self.ordered_latency
            .drain_available(&mut self.c2u_ewma_ns, &mut self.u2c_ewma_ns)?;
        if self
            .shared
            .producers
            .iter()
            .any(|producer| producer.wake.publication_raced_with_drain())
        {
            // The producer that won after `begin_drain` also owns a persistent
            // transport token. Returning to the event loop consumes that token
            // immediately; correctness never depends on the render deadline.
            return Ok(());
        }
        Ok(())
    }

    fn wait_until(&self, deadline: Instant) {
        if self
            .shared
            .producers
            .iter()
            .any(|producer| producer.wake.publication_raced_with_drain())
        {
            return;
        }
        if let Some(producer) = self.shared.producers.first() {
            producer.wake.wait_until(deadline);
        }
    }

    fn drain_producer(&mut self, index: usize) -> Result<(), RuntimeFailure> {
        let producer = self.shared.producers.get(index).ok_or_else(|| {
            RuntimeFailure::fatal(format_args!(
                "stats control referenced unknown producer {index}"
            ))
        })?;
        let Some(last) = self.last_sequences.get_mut(index) else {
            return Err(RuntimeFailure::fatal(format_args!(
                "stats producer {index} has no sequence slot"
            )));
        };
        let consumer = self.consumers.get_mut(index).ok_or_else(|| {
            RuntimeFailure::fatal(format_args!(
                "stats producer {index} has no consumer endpoint"
            ))
        })?;
        while let Some(publication) = producer.accept_next(consumer, last)? {
            if let AcceptedStatsPublicationV1::Delta(delta) = publication {
                Stats::merge_snapshot(&mut self.snapshot, delta);
            }
        }
        Ok(())
    }

    fn print_snapshot(
        &mut self,
        flow_states: &[Arc<FlowRuntimeStateV1>],
        sequence_states: &[IcmpSequenceObservationV1],
        uptime_seconds: u64,
    ) {
        let rendered = render_snapshot(SnapshotRenderInput {
            snapshot: self.snapshot,
            socket_observations: self.socket_observations.snapshots(),
            flow_states,
            sequence_states,
            c2u_ewma_ns: rounded_ewma(self.c2u_ewma_ns),
            u2c_ewma_ns: rounded_ewma(self.u2c_ewma_ns),
            uptime: uptime_seconds,
            final_flush_incomplete: self
                .shared
                .lifecycle
                .final_flush_incomplete
                .load(Ordering::Acquire),
        });
        let frame = rendered.to_string();
        let Ok(scope) = AuditedOperationScope::enter(StatsOutputTryPublish) else {
            return;
        };
        drop(self.output.try_publish(frame));
        scope.terminal_release();
    }

    #[cfg(test)]
    pub(super) const fn snapshot_for_test(&self) -> Snapshot {
        self.snapshot
    }
}

#[cfg(test)]
mod tests;
