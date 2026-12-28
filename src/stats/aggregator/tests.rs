use super::{StatsAggregator, StatsInitializationOwnerV1};
use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::control_plane::pending_control_wake_v1;
use crate::deferred_observability::DiagnosticRuntimeV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::sock_mgr::SocketObservationLaneV1;
use crate::net::sock_mgr::socket_observation_lane_v1;
use crate::runtime_support::RuntimeFailure;
use crate::stats::EWMA_LN_BETA;
use crate::stats::ProducerSealResult;
use crate::stats::STATS_LATENCY_QUEUE_CAPACITY_V1;
use crate::stats::StatsBootstrapV1;
use crate::stats::StatsPrinterInputs;
use crate::stats::StatsReceiveReservationV1;
use crate::stats::StatsReceivedPacketV1::Disabled;
use crate::stats::StatsReceivedPacketV1::Tracked;
use crate::stats::StatsRecorder;
use crate::stats::StatsRecorderBootstrapV1;
use crate::stats::aggregator::StatsFinalPublicationV1;
#[cfg(miri)]
use crate::stats::publication::EnabledStats;
use crate::stats::test_support::record_send_at;
use crate::stats::test_support::send_add;
use crate::stats::{Stats, StatsRuntime};
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

fn enabled_stats(
    producers: usize,
) -> (
    Stats,
    StatsRecorderBootstrapV1,
    std::sync::Arc<super::EnabledStats>,
    super::StatsAggregatorBootstrap,
) {
    let StatsBootstrapV1 {
        stats,
        recorders,
        aggregator,
    } = Stats::bootstrap(producers, true).expect("create enabled stats");
    let shared = match &stats.runtime {
        StatsRuntime::Enabled(shared) => std::sync::Arc::clone(shared),
        StatsRuntime::Disabled => unreachable!("requested enabled stats"),
    };
    (
        stats,
        recorders,
        shared,
        aggregator.expect("enabled stats aggregator"),
    )
}

#[test]
#[doc = "pkthere-allocation-supplement|stats-aggregator-preallocated-construction-v1"]
fn flush_marker_acknowledges_only_after_preceding_delta_is_drained() {
    let (stats, mut recorders, shared, aggregator) = enabled_stats(1);
    let mut recorder = stats
        .take_recorder(&mut recorders, 0)
        .expect("claim producer recorder");
    let now = Instant::now();
    record_send_at(&mut recorder, true, 0, now, now, now);
    assert_eq!(
        recorder.publish_final(),
        super::super::ProducerSealResult::Sealed
    );
    let producer = &shared.producers[0];
    assert_eq!(producer.acknowledged_generation_for_test(), 0);

    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("create diagnostic output lane");
    let output = diagnostics.take_stats_output().expect("claim stats output");
    let SocketObservationLaneV1 {
        owner: _observation_owner,
        producer: _observation_producer,
        consumer: observation_consumer,
    } = socket_observation_lane_v1(Vec::new()).expect("create test socket observation lane");
    let (control_wake, _control_consumer) = pending_control_wake_v1();

    let (aggregator, allocations) = count_allocations(|| {
        StatsAggregator::new(
            std::sync::Arc::clone(&shared),
            aggregator,
            Instant::now(),
            output,
            observation_consumer,
            control_wake,
        )
    });
    assert_eq!(
        allocations, 0,
        "collector startup only installs planned bootstrap arrays"
    );
    let mut aggregator = aggregator.expect("start aggregator");
    aggregator.drain_producer(0).expect("drain producer");

    assert_eq!(aggregator.snapshot.c2u.pkts, 1);
    assert_eq!(producer.acknowledged_generation_for_test(), 1);
}

fn aggregator_with_output(
    shared: std::sync::Arc<super::EnabledStats>,
    bootstrap: super::StatsAggregatorBootstrap,
    start: Instant,
) -> StatsAggregator {
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("create diagnostic output lane");
    let SocketObservationLaneV1 {
        owner: observation_owner,
        producer: observation_producer,
        consumer: observation_consumer,
    } = socket_observation_lane_v1(Vec::new()).expect("create test socket observation lane");
    let (control_wake, _control_consumer) = pending_control_wake_v1();
    // The collector gets exactly one output producer and one socket consumer.
    // Explicitly retire the peers that this standalone fixture never starts.
    let output = diagnostics.take_stats_output().expect("claim stats output");
    let consumer = diagnostics
        .take_consumer()
        .expect("claim diagnostic consumer");
    diagnostics
        .take_supervisor()
        .expect("claim supervisor diagnostics")
        .finish();
    diagnostics.seal_unclaimed().expect("seal unused producers");
    consumer.cancel_before_start();
    observation_producer.terminal_release();
    observation_owner.terminal_release();
    StatsAggregator::new(
        shared,
        bootstrap,
        start,
        output,
        observation_consumer,
        control_wake,
    )
    .expect("start stats aggregator")
}

fn printer_inputs_for_test() -> StatsPrinterInputs {
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic output lane");
    let SocketObservationLaneV1 {
        owner: _observation_owner,
        producer: _observation_producer,
        consumer: socket_observations,
    } = socket_observation_lane_v1(Vec::new()).expect("socket observation lane");
    let (control_wake, _control_consumer) = pending_control_wake_v1();
    StatsPrinterInputs {
        socket_observations,
        control_wake,
        flow_states: Vec::new(),
        sequence_states: Vec::new(),
        start: Instant::now(),
        every_secs: 1,
        shutdown: crate::runtime_support::ShutdownControllerV1::new(1).expect("shutdown"),
        output: diagnostics.take_stats_output().expect("stats output"),
    }
}

#[test]
fn stats_initialization_topology_failure_consumes_real_bootstrap_and_input_owners() {
    let (empty_stats, empty_recorders, empty_shared, empty_bootstrap) = enabled_stats(0);
    let (populated_stats, populated_recorders, _populated_shared, populated_bootstrap) =
        enabled_stats(1);
    let super::StatsAggregatorBootstrap {
        consumers,
        latency_consumers,
        collector_storage,
    } = populated_bootstrap;
    let mut consumers = consumers.into_vec();
    consumers
        .pop()
        .expect("populated bootstrap has a consumer")
        .close();
    let populated_bootstrap = super::StatsAggregatorBootstrap {
        consumers: consumers.into_boxed_slice(),
        latency_consumers,
        collector_storage,
    };
    let retained = std::sync::Arc::strong_count(&empty_shared);

    let result = StatsAggregator::prepare(
        &empty_shared,
        ManuallyDrop::new(populated_bootstrap),
        ManuallyDrop::new(printer_inputs_for_test()),
    );
    assert!(result.is_err(), "mismatched topology initialized");
    assert_eq!(
        std::sync::Arc::strong_count(&empty_shared),
        retained,
        "the early-failure terminal retained its temporary shared owner"
    );

    empty_recorders.terminal_release_for_test();
    for consumer in empty_bootstrap.consumers {
        consumer.close();
    }
    for consumer in empty_bootstrap.latency_consumers {
        consumer.terminal_release();
    }
    drop(empty_bootstrap.collector_storage);
    drop(empty_shared);
    empty_stats.terminal_release();
    populated_recorders.terminal_release_for_test();
    populated_stats.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-aggregator-statsinitializationowner-drop|drop"]
fn armed_stats_initialization_drop_retains_real_bootstrap_and_inputs_without_heap_work() {
    let (stats, recorders, shared, bootstrap) = enabled_stats(1);
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let mut inputs = printer_inputs_for_test();
    inputs.flow_states.push(Arc::clone(&flow));
    let owner: StatsInitializationOwnerV1 =
        StatsInitializationOwnerV1::new(ManuallyDrop::new(bootstrap), ManuallyDrop::new(inputs));
    let retained = Arc::strong_count(&flow);
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0, "armed initialization Drop allocated");
    assert_eq!(
        deallocations, 0,
        "armed initialization Drop released owned storage"
    );
    assert_eq!(
        Arc::strong_count(&flow),
        retained,
        "abandonment released its flow owner"
    );
    let _retained_outer_owners = ManuallyDrop::new((stats, recorders, shared, flow));
}

#[test]
fn stats_initialization_failure_terminal_consumes_the_exact_real_input_owners() {
    let (stats, recorders, shared, bootstrap) = enabled_stats(1);
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let mut inputs = printer_inputs_for_test();
    inputs.flow_states.push(Arc::clone(&flow));
    let owner =
        StatsInitializationOwnerV1::new(ManuallyDrop::new(bootstrap), ManuallyDrop::new(inputs));
    let retained = Arc::strong_count(&flow);
    let result = owner.fail(RuntimeFailure::fatal_static("test initialization failure"));
    assert!(result.is_err());
    assert_eq!(
        Arc::strong_count(&flow),
        retained - 1,
        "failure terminal must release the exact input owner"
    );
    recorders.terminal_release_for_test();
    drop(flow);
    drop(shared);
    stats.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-aggregator-preparedstatsserving-drop|drop"]
fn prepared_stats_serving_abandonment_retains_complete_actual_owner() {
    let (stats, recorders, shared, bootstrap) = enabled_stats(0);
    let prepared = StatsAggregator::prepare(
        &shared,
        ManuallyDrop::new(bootstrap),
        ManuallyDrop::new(printer_inputs_for_test()),
    )
    .expect("prepare actual stats serving owner");
    let retained = std::sync::Arc::strong_count(&shared);
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(prepared)));
    assert_eq!(allocations, 0, "prepared abandonment allocated");
    assert_eq!(deallocations, 0, "prepared abandonment released storage");
    assert_eq!(
        std::sync::Arc::strong_count(&shared),
        retained,
        "prepared abandonment released its shared owner"
    );
    let _retained_outer_owners = ManuallyDrop::new((stats, recorders, shared));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-aggregator-aggregatorrunguard-drop|drop"]
fn aggregator_run_guard_armed_drop_is_allocation_free_and_retains_shared_owner() {
    let (_stats, _recorders, shared, _bootstrap) = enabled_stats(1);
    let owner: super::AggregatorRunGuard = super::AggregatorRunGuard {
        shared: std::mem::ManuallyDrop::new(std::sync::Arc::clone(&shared)),
    };
    let retained_count = std::sync::Arc::strong_count(&shared);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&shared), retained_count);
    assert!(
        shared
            .lifecycle
            .final_flush_incomplete
            .load(std::sync::atomic::Ordering::Acquire),
        "abandonment must publish fixed incomplete evidence"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|stats-serving-owner-abandonment-retention-v1"]
fn complete_stats_serving_owner_abandonment_retains_actual_runtime_storage() {
    let (_stats, _recorders, shared, bootstrap) = enabled_stats(0);
    let aggregator =
        aggregator_with_output(std::sync::Arc::clone(&shared), bootstrap, Instant::now());
    let shutdown = crate::runtime_support::ShutdownControllerV1::new(1).expect("shutdown");
    let owner = super::StatsServingOwnerV1 {
        aggregator: std::mem::ManuallyDrop::new(aggregator),
        flow_states: std::mem::ManuallyDrop::new(Vec::new()),
        sequence_states: std::mem::ManuallyDrop::new(Vec::new()),
        shutdown: std::mem::ManuallyDrop::new(shutdown),
        guard: super::AggregatorRunGuard {
            shared: std::mem::ManuallyDrop::new(std::sync::Arc::clone(&shared)),
        },
    };
    let retained = std::sync::Arc::strong_count(&shared);
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0, "abandonment allocated");
    assert_eq!(deallocations, 0, "abandonment released runtime storage");
    assert_eq!(std::sync::Arc::strong_count(&shared), retained);
    assert!(
        shared
            .lifecycle
            .final_flush_incomplete
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

#[test]
#[doc = "pkthere-miri|The complete statistics serving owner releases its real aggregator, observation, output, shutdown and evidence owners only through its consuming terminal"]
fn complete_stats_serving_owner_normal_terminal_releases_actual_runtime_storage() {
    let (stats, recorders, shared, bootstrap) = enabled_stats(0);
    let aggregator =
        aggregator_with_output(std::sync::Arc::clone(&shared), bootstrap, Instant::now());
    let shutdown = crate::runtime_support::ShutdownControllerV1::new(1).expect("shutdown");
    let owner = super::StatsServingOwnerV1 {
        aggregator: std::mem::ManuallyDrop::new(aggregator),
        flow_states: std::mem::ManuallyDrop::new(Vec::new()),
        sequence_states: std::mem::ManuallyDrop::new(Vec::new()),
        shutdown: std::mem::ManuallyDrop::new(shutdown),
        guard: super::AggregatorRunGuard {
            shared: std::mem::ManuallyDrop::new(std::sync::Arc::clone(&shared)),
        },
    };
    let retained = std::sync::Arc::strong_count(&shared);
    owner.terminal_release();
    assert_eq!(std::sync::Arc::strong_count(&shared), retained - 2);
    recorders.terminal_release();
    drop(shared);
    stats.terminal_release();
}

#[test]
#[doc = "pkthere-miri|Stats aggregator ManuallyDrop terminal releases exact shared owner"]
fn aggregator_run_guard_complete_releases_retained_owner_exactly_once() {
    #[cfg(miri)]
    let shared = EnabledStats::empty_for_miri_owner_boundary();
    #[cfg(not(miri))]
    let (stats, recorders, shared, bootstrap) = enabled_stats(1);
    let owner: super::AggregatorRunGuard = super::AggregatorRunGuard {
        shared: std::mem::ManuallyDrop::new(std::sync::Arc::clone(&shared)),
    };
    let retained_count = std::sync::Arc::strong_count(&shared);
    owner.complete();
    assert_eq!(
        std::sync::Arc::strong_count(&shared),
        retained_count - 1,
        "the normal terminal releases exactly its retained owner",
    );
    #[cfg(not(miri))]
    recorders.terminal_release_for_test();
    #[cfg(not(miri))]
    for consumer in bootstrap.consumers {
        consumer.close();
    }
    #[cfg(not(miri))]
    for consumer in bootstrap.latency_consumers {
        consumer.terminal_release();
    }
    #[cfg(not(miri))]
    drop(shared);
    #[cfg(not(miri))]
    stats.terminal_release();
    #[cfg(miri)]
    match std::sync::Arc::try_unwrap(shared) {
        Ok(shared) => shared.terminal_release(),
        Err(shared) => {
            std::mem::forget(shared);
            panic!("Miri boundary retained a foreign statistics owner");
        }
    }
}

#[test]
#[doc = "pkthere-allocation-supplement|stats-final-publication-transitive-abandonment-v1"]
fn final_publication_armed_drop_is_allocation_free_and_retains_aggregator_owner() {
    let (_stats, _recorders, shared, bootstrap) = enabled_stats(1);
    let start = Instant::now();
    let mut aggregator = aggregator_with_output(std::sync::Arc::clone(&shared), bootstrap, start);
    let owner: super::StatsFinalPublicationV1<'_> =
        StatsFinalPublicationV1::new(&mut aggregator, &[], &[], start);
    let retained_count = std::sync::Arc::strong_count(&shared);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&shared), retained_count);
    assert!(
        shared
            .lifecycle
            .final_flush_incomplete
            .load(std::sync::atomic::Ordering::Acquire),
        "abandonment must publish fixed incomplete evidence"
    );
    assert_eq!(aggregator.snapshot_for_test(), super::Snapshot::default());
}

fn complete_ordered_receive(
    recorder: &mut StatsRecorder,
    c2u: bool,
    bytes: u64,
    received_at: Instant,
    latency_ns: u64,
) {
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish receive frontier");
    send_add(
        recorder,
        c2u,
        bytes,
        received,
        received_at,
        received_at + Duration::from_nanos(latency_ns),
    );
}

fn assert_ewma_numerically_equal(actual: Option<f64>, expected: f64) {
    let actual = actual.expect("ordered EWMA");
    let tolerance = f64::EPSILON * expected.abs().max(1.0) * 2.0;
    assert!(
        (actual - expected).abs() <= tolerance,
        "actual {actual:?} differs from expected {expected:?}"
    );
}

#[test]
fn idle_stream_does_not_block_an_available_ordered_sample() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    let received = start + Duration::from_nanos(10);
    complete_ordered_receive(&mut first, true, 1, received, 50);

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator.drain_all().expect("drain available sample");
    assert_eq!(
        super::super::ordered_latency::rounded_ewma(aggregator.c2u_ewma_ns),
        50
    );
    drop(second);
}

#[test]
fn outstanding_earlier_receive_blocks_only_until_its_real_completion() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let mut second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    let first_at = start + Duration::from_nanos(100);
    let reservation = first.reserve_receive();
    let first_received = first
        .receive_succeeded(reservation, first_at)
        .expect("publish earlier receive frontier");
    complete_ordered_receive(&mut second, true, 1, start + Duration::from_nanos(101), 20);

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator
        .drain_all()
        .expect("observe outstanding predecessor");
    assert_eq!(aggregator.c2u_ewma_ns, None);

    send_add(
        &mut first,
        true,
        1,
        first_received,
        first_at,
        first_at + Duration::from_nanos(10),
    );
    aggregator.drain_all().expect("drain completed predecessor");
    let beta = EWMA_LN_BETA.exp();
    let expected = beta.mul_add(10.0, (1.0 - beta) * 20.0);
    assert_ewma_numerically_equal(aggregator.c2u_ewma_ns, expected);
}

#[test]
fn cancelled_receive_reservation_does_not_hold_a_later_completed_sample() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let mut second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    let reservation = first.reserve_receive();
    complete_ordered_receive(&mut second, true, 1, start + Duration::from_nanos(20), 30);

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator
        .drain_all()
        .expect("reserved receive holds the frontier");
    assert_eq!(aggregator.c2u_ewma_ns, None);

    first.cancel_receive(reservation);
    aggregator
        .drain_all()
        .expect("cancelled receive releases the frontier");
    assert_eq!(
        super::super::ordered_latency::rounded_ewma(aggregator.c2u_ewma_ns),
        30
    );
}

#[test]
fn outstanding_later_receive_does_not_hold_an_earlier_completed_sample() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let mut second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    complete_ordered_receive(&mut first, true, 1, start + Duration::from_nanos(10), 11);
    let reservation = second.reserve_receive();
    let later = second
        .receive_succeeded(reservation, start + Duration::from_nanos(20))
        .expect("publish later receive frontier");

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator
        .drain_all()
        .expect("later unfinished receive is not a predecessor");
    assert_eq!(
        super::super::ordered_latency::rounded_ewma(aggregator.c2u_ewma_ns),
        11
    );
    match later {
        Tracked(received) => received.exclude(),
        Disabled { .. } => panic!("expected tracked receive"),
    }
}

#[test]
fn equal_timestamps_use_worker_then_local_sequence_as_the_stable_order() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let mut second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    let received_at = start + Duration::from_nanos(10);
    complete_ordered_receive(&mut second, true, 1, received_at, 20);
    complete_ordered_receive(&mut first, true, 1, received_at, 10);

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator.drain_all().expect("drain tied timestamps");
    let beta = EWMA_LN_BETA.exp();
    let expected = beta.mul_add(10.0, (1.0 - beta) * 20.0);
    assert_ewma_numerically_equal(aggregator.c2u_ewma_ns, expected);
}

#[test]
fn ordered_latency_merges_workers_by_timestamp_not_drain_order() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(2);
    let mut first = stats
        .take_recorder(&mut recorders, 0)
        .expect("first recorder");
    let mut second = stats
        .take_recorder(&mut recorders, 1)
        .expect("second recorder");
    let start = Instant::now() - Duration::from_secs(1);
    for (recorder, offset, latency) in [(&mut first, 100, 1_000), (&mut second, 50, 500)] {
        let received = start + Duration::from_nanos(offset);
        complete_ordered_receive(recorder, true, 1, received, latency);
    }
    let received = start + Duration::from_nanos(400);
    complete_ordered_receive(&mut first, true, 1, received, 4_000);
    let received = start + Duration::from_nanos(300);
    complete_ordered_receive(&mut second, true, 1, received, 3_000);

    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    aggregator.drain_all().expect("ordered merge");

    let beta = EWMA_LN_BETA.exp();
    let expected = [500.0_f64, 1_000.0, 3_000.0, 4_000.0]
        .into_iter()
        .reduce(|previous, sample| beta.mul_add(previous, (1.0 - beta) * sample))
        .expect("samples");
    assert_ewma_numerically_equal(aggregator.c2u_ewma_ns, expected);
    assert_eq!(
        aggregator.ordered_latency.refresh_counts_for_test(),
        (1, 4),
        "one wake refreshes all heads once, then updates only each winner path"
    );
}

#[test]
#[doc = "pkthere-evidence|stats-delayed-consumer-bounded-loss|STATS-FRONTIER-CERTIFICATION-001|production-core|native"]
#[doc = "pkthere-allocation-supplement|stats-stalled-consumer-bounded-loss-v1"]
fn stalled_consumer_preserves_order_and_loss_evidence_after_recovery() {
    let (stats, mut recorders, shared, bootstrap) = enabled_stats(1);
    let mut recorder = stats.take_recorder(&mut recorders, 0).expect("recorder");
    let start = Instant::now() - Duration::from_secs(1);
    let mut aggregator = aggregator_with_output(shared, bootstrap, start);
    let capacity = STATS_LATENCY_QUEUE_CAPACITY_V1 as u64;
    let lost = 17;
    // No consumer runs until after the bounded ring has filled. Producer
    // progress, packet totals and all retained observations must survive.
    let ((), allocations) = count_allocations(|| {
        for sequence in 0..capacity + lost {
            complete_ordered_receive(
                &mut recorder,
                true,
                1,
                start + Duration::from_nanos(sequence),
                sequence + 1,
            );
        }
    });
    assert_eq!(
        allocations, 0,
        "consumer starvation cannot allocate on the packet thread"
    );
    assert!(stats.final_flush_incomplete());
    recorder.flush();
    aggregator.drain_all().expect("resume stalled consumer");
    let snapshot = aggregator.snapshot_for_test();
    assert_eq!(snapshot.c2u.pkts, capacity + lost);
    assert_eq!(snapshot.latency_reservation_drops, lost);
    assert!(snapshot.accounting_overflowed);
    let beta = EWMA_LN_BETA.exp();
    let expected = (1..=capacity)
        .map(|value| value as f64)
        .reduce(|previous, sample| beta.mul_add(previous, (1.0 - beta) * sample))
        .expect("retained samples");
    assert_ewma_numerically_equal(aggregator.c2u_ewma_ns, expected);

    let retained_ewma = aggregator.c2u_ewma_ns.expect("retained ordered batch");
    let reservation = recorder.reserve_receive();
    assert!(
        matches!(reservation, StatsReceiveReservationV1::Tracked(_)),
        "reclaimed generation is reusable"
    );
    let received_at = start + Duration::from_micros(100);
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("resumed receive");
    send_add(
        &mut recorder,
        true,
        1,
        received,
        received_at,
        received_at + Duration::from_nanos(9),
    );
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    StatsFinalPublicationV1::new(&mut aggregator, &[], &[], start)
        .execute()
        .expect("all producer terminals were collected despite lost latency observations");
    assert!(
        stats.final_flush_incomplete(),
        "final ACK cannot erase previously lost evidence"
    );
    assert_eq!(aggregator.snapshot_for_test().c2u.pkts, capacity + lost + 1);
    assert_eq!(
        aggregator.snapshot_for_test().latency_reservation_drops,
        lost
    );
    assert_ewma_numerically_equal(
        aggregator.c2u_ewma_ns,
        beta.mul_add(retained_ewma, (1.0 - beta) * 9.0),
    );
}
