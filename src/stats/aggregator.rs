use super::finality_core::AcceptedStatsPublication;
use super::publication::{
    EnabledStats, STATS_CONTROL_FALLBACK, STATS_PUBLICATION_QUEUE_CAPACITY,
    StatsAggregatorBootstrap, StatsControl, StatsProducer,
};
use super::{Snapshot, Stats};
use crate::flow_state::FlowRuntimeState;
use crate::net::icmp_sequence::SharedIcmpSequenceState;
use crate::net::sock_mgr::SocketManager;
use crate::runtime_support::{RuntimeFailure, ShutdownController};
use crossbeam_channel::RecvTimeoutError;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
enum RenderAction {
    Wait,
    Interval,
    Final,
}

// A delayed collector renders at most once, then resumes the original
// whole-second timeline. No catch-up loop or Instant + user duration.
struct RenderSchedule {
    start: Instant,
    period_secs: NonZeroU64,
    next: Duration,
}

impl RenderSchedule {
    fn new(start: Instant, every_secs: u64) -> Self {
        let period_secs = NonZeroU64::new(every_secs).unwrap_or(NonZeroU64::MIN);
        Self {
            start,
            period_secs,
            next: Duration::from_secs(period_secs.get()),
        }
    }

    fn wait_timeout(&self, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.start);
        self.next
            .saturating_sub(elapsed)
            .min(STATS_CONTROL_FALLBACK)
    }

    fn observe(&mut self, now: Instant, shutdown: &ShutdownController) -> RenderAction {
        if shutdown.is_requested() {
            return RenderAction::Final;
        }
        let elapsed = now.saturating_duration_since(self.start);
        if elapsed < self.next {
            return RenderAction::Wait;
        }
        // Round to the first whole period strictly after this observation.
        let seconds = elapsed.as_secs();
        let remaining = self.period_secs.get() - seconds % self.period_secs;
        self.next = Duration::from_secs(seconds).saturating_add(Duration::from_secs(remaining));
        RenderAction::Interval
    }
}

#[derive(Default)]
struct IntervalLatency {
    packets: u64,
    latency_ns: u128,
    ewma_ns: u64,
}

impl IntervalLatency {
    fn update(&mut self, totals: &super::DirectionSnapshot) {
        let packets = totals.pkts.saturating_sub(self.packets);
        let latency = totals.lat_sum_ns.saturating_sub(self.latency_ns);
        if packets != 0 {
            self.ewma_ns =
                Stats::ewma_compute(self.ewma_ns, Stats::average_ns(latency, packets), packets);
        }
        self.packets = totals.pkts;
        self.latency_ns = totals.lat_sum_ns;
    }
}

pub(super) struct StatsAggregator {
    shared: Arc<EnabledStats>,
    control: crate::authority::AuthorityChannelReceiver<
        crate::authority::tags::StatsPublication,
        StatsControl,
    >,
    snapshot: Snapshot,
    last_sequences: Box<[u64]>,
    c2u: IntervalLatency,
    u2c: IntervalLatency,
}

struct AggregatorRunGuard {
    shared: Arc<EnabledStats>,
    completed: bool,
}

impl AggregatorRunGuard {
    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for AggregatorRunGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.shared
                .final_flush_incomplete
                .store(true, Ordering::Release);
        }
    }
}

impl StatsAggregator {
    pub(super) fn new(
        shared: Arc<EnabledStats>,
        bootstrap: StatsAggregatorBootstrap,
        start: Instant,
    ) -> Result<Self, RuntimeFailure> {
        if shared.start.set(start).is_err() {
            return Err(RuntimeFailure::fatal(format_args!(
                "stats start time was published twice"
            )));
        }
        let last_sequences = vec![0; shared.producers.len()].into_boxed_slice();
        Ok(Self {
            shared,
            control: bootstrap.receiver.transfer(),
            snapshot: Snapshot::default(),
            last_sequences,
            c2u: IntervalLatency::default(),
            u2c: IntervalLatency::default(),
        })
    }

    pub(super) fn run(
        mut self,
        sock_mgrs: Vec<Arc<SocketManager>>,
        flow_states: Vec<Arc<FlowRuntimeState>>,
        sequence_states: Vec<Arc<SharedIcmpSequenceState>>,
        every_secs: u64,
        shutdown: Arc<ShutdownController>,
    ) -> Result<(), RuntimeFailure> {
        let run_guard = AggregatorRunGuard {
            shared: Arc::clone(&self.shared),
            completed: false,
        };
        let start =
            self.shared.start.get().copied().ok_or_else(|| {
                RuntimeFailure::fatal(format_args!("stats start time is missing"))
            })?;
        let mut schedule = RenderSchedule::new(start, every_secs);
        loop {
            let control = self
                .control
                .recv_timeout(schedule.wait_timeout(Instant::now()));
            match control {
                Ok(StatsControl::ProducerReady(index)) => self.drain_producer(index)?,
                Ok(StatsControl::FlushRequested) | Err(RecvTimeoutError::Timeout) => {
                    self.drain_all()?;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(RuntimeFailure::fatal(format_args!(
                        "stats control channel disconnected"
                    )));
                }
            }

            let now = Instant::now();
            let action = schedule.observe(now, &shutdown);
            let observed = match action {
                RenderAction::Wait => continue,
                RenderAction::Interval => now,
                RenderAction::Final => {
                    self.drain_until_final_marker(now + super::STATS_FINAL_FLUSH_DEADLINE)?;
                    Instant::now()
                }
            };
            self.update_interval_ewma();
            self.print_snapshot(
                &sock_mgrs,
                &flow_states,
                &sequence_states,
                observed.saturating_duration_since(start).as_secs(),
            );
            if action == RenderAction::Final {
                run_guard.complete();
                return Ok(());
            }
        }
    }

    fn drain_until_final_marker(&mut self, deadline: Instant) -> Result<(), RuntimeFailure> {
        let generation = self.shared.begin_final_flush();
        while Instant::now() < deadline {
            self.drain_all()?;
            if self.finish_if_acknowledged(generation)? {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let control = self
                .control
                .recv_timeout(STATS_CONTROL_FALLBACK.min(remaining));
            match control {
                Ok(StatsControl::ProducerReady(index)) => self.drain_producer(index)?,
                Ok(StatsControl::FlushRequested) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.shared
            .final_flush_incomplete
            .store(true, Ordering::Release);
        self.collect_final_publications()
    }

    fn finish_if_acknowledged(&mut self, generation: u64) -> Result<bool, RuntimeFailure> {
        if !self.shared.all_live_producers_acknowledged(generation)? {
            return Ok(false);
        }
        // A producer can publish and abandon between drain_all and the
        // acquire above. Abandonment has no marker to force a drain.
        self.collect_final_publications()?;
        Ok(true)
    }

    // Never wait or rearm here. Even if a producer is still active at the
    // deadline, take at most one queue capacity and retain the timeout.
    fn collect_final_publications(&mut self) -> Result<(), RuntimeFailure> {
        for (producer, last) in self.shared.producers.iter().zip(&mut self.last_sequences) {
            Self::drain_available(producer, last, &mut self.snapshot)?;
        }
        Ok(())
    }

    fn drain_all(&mut self) -> Result<(), RuntimeFailure> {
        for index in 0..self.shared.producers.len() {
            self.drain_batch(index)?;
        }
        Ok(())
    }

    fn drain_producer(&mut self, index: usize) -> Result<(), RuntimeFailure> {
        let recover = self.shared.take_missed_hint();
        self.drain_batch(index)?;
        if recover {
            for other in 0..self.shared.producers.len() {
                if other != index {
                    self.drain_batch(other)?;
                }
            }
        }
        Ok(())
    }

    fn drain_batch(&mut self, index: usize) -> Result<(), RuntimeFailure> {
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
        let observed_generation = producer.ready_generation();
        Self::drain_available(producer, last, &mut self.snapshot)?;
        // Requeue refills instead of spinning on one producer through
        // shutdown, a print boundary, or another producer's ready hint.
        if producer.rearm_notification(observed_generation) {
            self.shared.notify_producer_ready(index, true);
        }
        Ok(())
    }

    fn drain_available(
        producer: &StatsProducer,
        last: &mut u64,
        snapshot: &mut Snapshot,
    ) -> Result<(), RuntimeFailure> {
        for _ in 0..STATS_PUBLICATION_QUEUE_CAPACITY {
            let Some(publication) = producer.accept_next(last)? else {
                break;
            };
            if let AcceptedStatsPublication::Delta(delta) = publication {
                Stats::merge_snapshot(snapshot, delta);
            }
        }
        Ok(())
    }

    fn update_interval_ewma(&mut self) {
        self.c2u.update(&self.snapshot.c2u);
        self.u2c.update(&self.snapshot.u2c);
    }

    fn print_snapshot(
        &self,
        sock_mgrs: &[Arc<SocketManager>],
        flow_states: &[Arc<FlowRuntimeState>],
        sequence_states: &[Arc<SharedIcmpSequenceState>],
        uptime_seconds: u64,
    ) {
        let rendered = super::render::render_snapshot(super::render::SnapshotRenderInput {
            snapshot: self.snapshot,
            sock_mgrs,
            flow_states,
            sequence_states,
            c2u_ewma_ns: self.c2u.ewma_ns,
            u2c_ewma_ns: self.u2c.ewma_ns,
            uptime: uptime_seconds,
            final_flush_incomplete: self.shared.final_flush_incomplete.load(Ordering::Acquire),
        });
        Stats::safe_println(&rendered.to_string());
    }
}

#[cfg(test)]
mod tests;
