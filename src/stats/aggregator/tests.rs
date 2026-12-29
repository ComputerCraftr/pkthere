use super::StatsAggregator;
use crate::stats::{Stats, StatsRuntime};
use std::time::Instant;

fn enabled_stats(
    producers: usize,
) -> (
    Stats,
    std::sync::Arc<super::EnabledStats>,
    super::StatsAggregatorBootstrap,
) {
    let (stats, aggregator) = Stats::bootstrap(producers, true).expect("create enabled stats");
    let shared = match &stats.runtime {
        StatsRuntime::Enabled(shared) => std::sync::Arc::clone(shared),
        StatsRuntime::Disabled => unreachable!("requested enabled stats"),
    };
    (stats, shared, aggregator.expect("enabled stats aggregator"))
}

#[test]
fn flush_marker_acknowledges_only_after_preceding_delta_is_drained() {
    let (stats, shared, aggregator) = enabled_stats(1);
    let mut recorder = stats.try_recorder(0).expect("claim producer recorder");
    recorder.update_at(Instant::now(), |snapshot| snapshot.c2u.pkts = 1);
    assert_eq!(
        recorder.seal_until(7, Instant::now() + std::time::Duration::from_secs(1)),
        super::super::ProducerSealResult::Sealed
    );
    let producer = &shared.producers[0];
    assert_eq!(producer.acknowledged_generation_for_test(), 0);

    let mut aggregator =
        StatsAggregator::new(std::sync::Arc::clone(&shared), aggregator, Instant::now())
            .expect("start aggregator");
    aggregator.drain_producer(0).expect("drain producer");

    assert_eq!(aggregator.snapshot.c2u.pkts, 1);
    assert_eq!(producer.acknowledged_generation_for_test(), 7);
}

#[test]
fn collector_cannot_clear_an_earlier_supervisor_timeout() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let recorder = stats.recorder(0);
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    stats.request_final_flush(Instant::now());
    assert!(stats.final_flush_incomplete());

    let generation = recorder.begin_final_flush();
    let deadline = Instant::now() + super::super::STATS_FINAL_FLUSH_DEADLINE;
    assert_eq!(
        recorder.seal_until(generation, deadline),
        super::super::ProducerSealResult::Sealed
    );
    aggregator.drain_until_final_marker(deadline).unwrap();
    assert!(
        stats.final_flush_incomplete(),
        "late collection erased timeout"
    );
}

#[test]
fn supervisor_cannot_clear_an_earlier_collector_timeout() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let recorder = stats.recorder(0);
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    aggregator.drain_until_final_marker(Instant::now()).unwrap();
    assert!(stats.final_flush_incomplete());

    let generation = recorder.begin_final_flush();
    let deadline = Instant::now() + super::super::STATS_FINAL_FLUSH_DEADLINE;
    assert_eq!(
        recorder.seal_until(generation, deadline),
        super::super::ProducerSealResult::Sealed
    );
    aggregator.drain_all().unwrap();
    stats.request_final_flush(deadline);
    assert!(
        stats.final_flush_incomplete(),
        "late supervision erased timeout"
    );
}

#[test]
fn draining_a_stalled_queue_preserves_counts_and_missing_marker_evidence() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let mut recorder = stats.recorder(0);
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    for _ in 0..super::super::publication::STATS_PUBLICATION_QUEUE_CAPACITY {
        recorder.update_at(Instant::now(), |snapshot| snapshot.c2u.pkts = 1);
        recorder.flush();
    }
    let generation = recorder.begin_final_flush();
    assert_eq!(
        recorder.seal_until(generation, Instant::now()),
        super::super::ProducerSealResult::DeadlineExceeded
    );
    assert!(stats.final_flush_incomplete());
    aggregator
        .drain_until_final_marker(Instant::now() + super::super::STATS_FINAL_FLUSH_DEADLINE)
        .unwrap();
    assert_eq!(
        aggregator.snapshot.c2u.pkts,
        super::super::publication::STATS_PUBLICATION_QUEUE_CAPACITY as u64
    );
    assert_eq!(
        aggregator.shared.producers[0].acknowledged_generation_for_test(),
        0
    );
    assert!(stats.final_flush_incomplete());
}

#[test]
fn supervisor_wakes_collector_even_if_worker_started_flush_before_shutdown() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let recorder = stats.recorder(0);
    let generation = recorder.begin_final_flush();
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    let deadline = Instant::now() + super::super::STATS_FINAL_FLUSH_DEADLINE;
    assert_eq!(
        recorder.seal_until(generation, deadline),
        super::super::ProducerSealResult::Sealed
    );
    // The worker may finish while the process is still running. Consume all
    // queued hints as a serving collector would before the supervisor arrives.
    while aggregator
        .control
        .recv_timeout(std::time::Duration::ZERO)
        .is_ok()
    {
        aggregator.drain_all().unwrap();
    }
    assert!(
        aggregator
            .shared
            .all_live_producers_acknowledged(generation)
            .unwrap()
    );
    stats.request_final_flush(deadline);
    assert!(
        matches!(
            aggregator.control.recv_timeout(std::time::Duration::ZERO),
            Ok(super::StatsControl::FlushRequested)
        ),
        "supervisor lost the shutdown wake for an existing flush generation"
    );
    assert_eq!(aggregator.shared.begin_final_flush(), generation);
    assert!(!stats.final_flush_incomplete());
}

#[test]
fn expired_final_wait_retains_delta_published_after_the_last_drain() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let mut recorder = stats.recorder(0);
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    aggregator.drain_all().unwrap();
    recorder.update_at(Instant::now(), |snapshot| snapshot.c2u.pkts = 3);
    recorder.flush();
    drop(recorder);
    aggregator.drain_until_final_marker(Instant::now()).unwrap();
    assert!(stats.final_flush_incomplete());
    assert_eq!(
        aggregator.snapshot.c2u.pkts, 3,
        "lost published stats at shutdown"
    );
    aggregator.drain_all().unwrap();
    assert_eq!(aggregator.snapshot.c2u.pkts, 3);
    assert_eq!(
        aggregator.shared.producers[0].acknowledged_generation_for_test(),
        0
    );
}

#[test]
fn abandonment_between_drain_and_completion_retains_the_final_queue() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let mut recorder = stats.recorder(0);
    let mut aggregator =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    let generation = recorder.begin_final_flush();
    aggregator.drain_all().unwrap();
    assert!(!aggregator.finish_if_acknowledged(generation).unwrap());
    let capacity = super::super::publication::STATS_PUBLICATION_QUEUE_CAPACITY;
    for _ in 0..capacity {
        recorder.update_at(Instant::now(), |snapshot| snapshot.u2c.pkts = 1);
        recorder.flush();
    }
    drop(recorder);
    assert!(aggregator.finish_if_acknowledged(generation).unwrap());
    assert_eq!(aggregator.snapshot.u2c.pkts, capacity as u64);
    assert_eq!(
        aggregator.shared.producers[0].acknowledged_generation_for_test(),
        0
    );
    assert!(stats.final_flush_incomplete());
}

#[test]
fn busy_producer_cannot_strand_another_producers_dropped_ready_hint() {
    let (stats, shared, bootstrap) = enabled_stats(2);
    let mut busy = stats.recorder(0);
    let mut quiet = stats.recorder(1);
    let mut collector =
        StatsAggregator::new(shared, bootstrap, Instant::now()).expect("start aggregator");
    // A timeout or flush sweep can drain a producer before its ready hint
    // is received. Fill the control channel with those now-stale hints.
    for _ in 0..4 {
        busy.update_at(Instant::now(), |delta| delta.c2u.pkts = 1);
        busy.flush();
        collector.drain_all().unwrap();
    }
    quiet.update_at(Instant::now(), |delta| delta.u2c.pkts = 7);
    quiet.flush();
    // Keep receiving real messages so the idle fallback cannot rescue us.
    for _ in 0..4 {
        let hint = collector.control.recv_timeout(std::time::Duration::ZERO);
        let Ok(super::StatsControl::ProducerReady(0)) = hint else {
            panic!("expected the busy producer's queued hint");
        };
        busy.update_at(Instant::now(), |delta| delta.c2u.pkts = 1);
        busy.flush();
        collector.drain_producer(0).unwrap();
    }
    assert_eq!(collector.snapshot.u2c.pkts, 7, "ready hint lost under load");
    assert_eq!(collector.snapshot.c2u.pkts, 8);
    collector.drain_all().unwrap();
    assert_eq!(collector.snapshot.u2c.pkts, 7, "delta counted twice");
}

#[test]
fn shutdown_wakes_idle_collector_before_supervisor_flush() {
    for fatal in [false, true] {
        let (stats, shared, bootstrap) = enabled_stats(1);
        let (shutdown, _events) =
            super::ShutdownController::bootstrap(1, stats.shutdown_wake()).unwrap();
        // Publish before the collector starts and before the supervisor can
        // request a flush. No producer or fallback timer can supply the hint.
        if fatal {
            shutdown.request_fatal(super::RuntimeFailure::fatal(format_args!(
                "collector probe"
            )));
        } else {
            shutdown.request_graceful(130);
        }
        let collector = StatsAggregator::new(shared, bootstrap, Instant::now()).unwrap();
        assert!(
            matches!(
                collector.control.recv_timeout(std::time::Duration::ZERO),
                Ok(super::StatsControl::FlushRequested)
            ),
            "shutdown was published without waking the collector"
        );
        assert!(shutdown.is_requested());
        assert!(!stats.final_flush_incomplete());
    }
}

#[test]
fn shutdown_hint_saturation_and_disconnect_preserve_the_primary_cause() {
    let (stats, shared, bootstrap) = enabled_stats(1);
    let (shutdown, _events) =
        super::ShutdownController::bootstrap(1, stats.shutdown_wake()).unwrap();
    let collector = StatsAggregator::new(shared, bootstrap, Instant::now()).unwrap();
    // Fill the one-producer inbox with ordinary ready hints before either
    // shutdown publication. Neither transition may require spare capacity.
    for _ in 0..3 {
        collector.shared.notify_producer_ready(0, true);
    }
    shutdown.request_graceful(130);
    let failure = super::RuntimeFailure::fatal(format_args!("fatal during shutdown"));
    shutdown.request_fatal(failure);
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        collector.control.recv_timeout(std::time::Duration::ZERO),
        Ok(super::StatsControl::ProducerReady(0))
    ));
    drop(collector);
    shutdown.request_graceful(0);
    assert_eq!(
        shutdown.primary_fatal_outcome(),
        Some(crate::runtime_support::ThreadOutcome::Failed(failure))
    );
}

#[test]
fn render_deadlines_skip_missed_periods_without_drifting() {
    let (shutdown, _events) = super::ShutdownController::bootstrap(1, None).unwrap();
    let start = Instant::now();
    let mut schedule = super::RenderSchedule::new(start, 2);
    for (millis, expected) in [
        (1999, super::RenderAction::Wait),
        (2375, super::RenderAction::Interval),
        (4000, super::RenderAction::Interval),
        (31999, super::RenderAction::Interval),
        (31999, super::RenderAction::Wait),
        (32000, super::RenderAction::Interval),
    ] {
        let now = start + std::time::Duration::from_millis(millis);
        assert_eq!(schedule.observe(now, &shutdown), expected, "at {millis} ms");
    }
}

#[test]
fn render_deadline_yields_to_already_requested_shutdown() {
    let (shutdown, _events) = super::ShutdownController::bootstrap(1, None).unwrap();
    let start = Instant::now();
    let mut schedule = super::RenderSchedule::new(start, 1);
    shutdown.request_graceful(0);
    assert_eq!(
        schedule.observe(start + std::time::Duration::from_secs(1), &shutdown),
        super::RenderAction::Final
    );
}

#[test]
fn render_wait_respects_the_next_boundary_and_control_fallback() {
    use std::time::Duration;
    let (shutdown, _events) = super::ShutdownController::bootstrap(1, None).unwrap();
    let start = Instant::now();
    let mut schedule = super::RenderSchedule::new(start, 0);
    assert_eq!(schedule.wait_timeout(start), super::STATS_CONTROL_FALLBACK);
    let due = start + Duration::from_secs(1);
    assert_eq!(
        schedule.wait_timeout(due - Duration::from_nanos(1)),
        Duration::from_nanos(1)
    );
    assert_eq!(schedule.wait_timeout(due), Duration::ZERO);
    assert_eq!(
        schedule.observe(due, &shutdown),
        super::RenderAction::Interval
    );
    assert_eq!(schedule.wait_timeout(due), super::STATS_CONTROL_FALLBACK);
    let distant = super::RenderSchedule::new(start, u64::MAX);
    assert_eq!(distant.wait_timeout(due), super::STATS_CONTROL_FALLBACK);
}

#[test]
fn interval_latency_uses_only_new_totals_in_each_direction() {
    let (_stats, shared, bootstrap) = enabled_stats(1);
    let mut collector = StatsAggregator::new(shared, bootstrap, Instant::now()).unwrap();
    collector.snapshot.c2u.pkts = 2;
    collector.snapshot.c2u.lat_sum_ns = 80;
    collector.snapshot.u2c.pkts = 1;
    collector.snapshot.u2c.lat_sum_ns = 29;
    collector.update_interval_ewma();
    assert_eq!(collector.c2u.ewma_ns, 40);
    assert_eq!(collector.u2c.ewma_ns, 29);

    collector.snapshot.c2u.pkts += 1;
    collector.snapshot.c2u.lat_sum_ns += 1_000_000;
    collector.update_interval_ewma();
    let expected = Stats::ewma_compute(40, 1_000_000, 1);
    assert_ne!(expected, 40);
    assert_eq!(collector.c2u.ewma_ns, expected);
    collector.update_interval_ewma();
    assert_eq!(collector.c2u.ewma_ns, expected);
    assert_eq!(collector.u2c.ewma_ns, 29);
}
