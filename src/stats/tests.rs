use super::{PacketRejectionCategory, Snapshot, Stats, StatsPublicationV1};
use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
use crate::atomic_core::DeferredSpscConsumerV1;
use crate::atomic_core::OrderedFrontierErrorV1;
use crate::atomic_core::OrderedFrontierV1;
use crate::atomic_core::OrderedLatencyConsumerV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::atomic_core::complete_modeled;
use crate::atomic_core::deferred_spsc_v1;
use crate::atomic_core::ordered_latency_frontier_v1;
use crate::authority::AuthorityId::StatsPublication;
use crate::authority::OperationId::StatsWakeHint;
use crate::authority::clone_shared_owner;
use crate::authority::operation_count_for_test;
use crate::authority::shared_rmw_count_for_test;
use crate::control_plane::pending_control_wake_v1;
use crate::deferred_observability::DiagnosticRuntimeV1;
use crate::net::sock_mgr::SocketObservationLaneV1;
use crate::net::sock_mgr::socket_observation_lane_v1;
use crate::stats::DirectionSnapshot;
use crate::stats::RecorderRuntime;
use crate::stats::StatsAggregator;
use crate::stats::StatsReceivedPacketV1;
use crate::stats::StatsRuntime;
use crate::stats::finality_core::AcceptedStatsPublicationV1;
use crate::stats::finality_core::StatsPublicationKind;
use crate::stats::publication::STATS_PUBLICATION_QUEUE_CAPACITY;
use crate::stats::test_support::record_send_at;
use crate::stats::test_support::send_add;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn received_for_test(received_at: Instant) -> super::StatsReceivedPacketV1 {
    StatsReceivedPacketV1::for_test(received_at)
}

#[test]
#[cfg(not(loom))]
fn recorder_heap_allocation_is_included_in_whole_runtime_workspace() {
    let mut runtime = Stats::with_worker_shards(1);
    let (recorder, allocated) = count_allocation_bytes(|| runtime.recorder(0));
    assert_eq!(allocated, std::mem::size_of::<super::EnabledRecorder>());
    assert!(
        super::workspace_bytes_v1(1, true)
            >= allocated + std::mem::size_of::<super::StatsRecorder>()
    );
    assert_eq!(super::workspace_bytes_v1(usize::MAX, true), usize::MAX);
    assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
}

#[test]
#[cfg(not(loom))]
fn unstarted_recorder_uses_the_consuming_fixed_cancellation_terminal() {
    let stats = Stats::new(1, false).expect("disabled statistics runtime");
    let recorder = stats.try_recorder(0).expect("disabled recorder");
    recorder
        .cancel_before_start()
        .expect("fixed pre-start cancellation");
    stats.terminal_release();
}

fn certified_frontier_for_test<const N: usize>(
    consumer: &mut OrderedLatencyConsumerV1<Instant, N>,
) -> Result<OrderedFrontierV1<Instant>, OrderedFrontierErrorV1> {
    consumer
        .certified_frontier(&SystemMonotonicClockV1)
        .map(|observation| observation.into_parts().0)
}

impl super::StatsRecorder {
    pub(crate) fn flush(&mut self) {
        if let RecorderRuntime::Enabled(enabled) = self.runtime_mut() {
            enabled.publish_pending(Instant::now());
        }
    }
}

pub(super) fn drain_for_test(
    enabled: &super::EnabledStats,
    consumers: &mut [DeferredSpscConsumerV1<
        super::StatsPublicationV1<super::Snapshot>,
        { STATS_PUBLICATION_QUEUE_CAPACITY },
    >],
    snapshot: &mut super::Snapshot,
    last_sequences: &mut [u64],
) {
    assert_eq!(enabled.producers.len(), last_sequences.len());
    assert_eq!(enabled.producers.len(), consumers.len());
    for ((producer, consumer), last_sequence) in
        enabled.producers.iter().zip(consumers).zip(last_sequences)
    {
        while let Some(publication) = producer
            .accept_next(consumer, last_sequence)
            .expect("test stats publication ordering")
        {
            if let AcceptedStatsPublicationV1::Delta(delta) = publication {
                Stats::merge_snapshot(snapshot, delta);
            }
        }
    }
}

fn execute_final_publication_for_test(
    stats: &Stats,
    bootstrap: super::StatsAggregatorBootstrap,
) -> super::Snapshot {
    let StatsRuntime::Enabled(shared) = &stats.runtime else {
        return Snapshot::default();
    };
    let start = Instant::now();
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("create test stats output lane");
    let output = diagnostics
        .take_stats_output()
        .expect("claim test stats output lane");
    let SocketObservationLaneV1 {
        owner: _observation_owner,
        producer: _observation_producer,
        consumer: observation_consumer,
    } = socket_observation_lane_v1(Vec::new()).expect("create test socket observation lane");
    let (control_wake, _control_consumer) = pending_control_wake_v1();
    let mut aggregator = StatsAggregator::new(
        clone_shared_owner(shared),
        bootstrap,
        start,
        output,
        observation_consumer,
        control_wake,
    )
    .expect("construct test stats aggregator");
    super::aggregator::StatsFinalPublicationV1::new(&mut aggregator, &[], &[], start)
        .execute()
        .expect("execute final stats publication");
    aggregator.snapshot_for_test()
}

#[test]
fn aggregated_snapshot_matches_sum_of_shards() {
    let mut stats = Stats::with_worker_shards(2);
    let mut shard0 = stats.recorder(0);
    let mut shard1 = stats.recorder(1);
    let now = Instant::now();
    send_add(
        &mut shard0,
        true,
        10,
        received_for_test(now),
        now + Duration::from_micros(4),
        now + Duration::from_micros(10),
    );
    send_add(
        &mut shard1,
        true,
        5,
        received_for_test(now),
        now + Duration::from_micros(8),
        now + Duration::from_micros(20),
    );
    shard1.receive_error(false);
    shard0.spurious_readiness();
    shard0.drop_oversize(true);
    shard0.handshake_invalid_control();
    shard1.handshake_stale_ack();
    shard0.flush();
    shard1.flush();

    let snap = stats.load_snapshot();
    assert_eq!(snap.c2u.pkts, 2);
    assert_eq!(snap.c2u.bytes, 15);
    assert_eq!(snap.u2c.errs, 1);
    assert_eq!(snap.u2c.receive_errors, 1);
    assert_eq!(snap.control.spurious_readiness_events, 1);
    assert_eq!(snap.c2u.drops_oversize, 1);
    assert_eq!(snap.control.handshake_invalid_control, 1);
    assert_eq!(snap.control.handshake_stale_ack, 1);
    assert_eq!(snap.c2u.bytes_max, 10);
    assert_eq!(snap.c2u.lat_max_ns, 20_000);
}

#[test]
fn packet_layer_rejections_keep_distinct_schema_counters() {
    let mut stats = Stats::with_worker_shards(1);
    let mut shard = stats.recorder(0);
    for category in [
        PacketRejectionCategory::IpMissingHeader,
        PacketRejectionCategory::IpInvalidVersion,
        PacketRejectionCategory::IpTruncatedHeader,
        PacketRejectionCategory::IpDeclaredLengthInvalid,
        PacketRejectionCategory::IpCaptureTruncated,
        PacketRejectionCategory::IpFragmented,
        PacketRejectionCategory::IpReservedFlag,
        PacketRejectionCategory::IpExtensionChain,
        PacketRejectionCategory::IpRoutingUnsupported,
        PacketRejectionCategory::IpJumbogramUnsupported,
        PacketRejectionCategory::IpSourceMismatch,
        PacketRejectionCategory::IpDestinationMismatch,
        PacketRejectionCategory::UnrelatedIpProtocol,
        PacketRejectionCategory::IcmpMalformed,
    ] {
        shard.packet_rejection(category);
    }
    shard.flush();
    let snapshot = stats.load_snapshot();
    assert_eq!(snapshot.network.ip_missing_header, 1);
    assert_eq!(snapshot.network.ip_invalid_version, 1);
    assert_eq!(snapshot.network.ip_truncated_header, 1);
    assert_eq!(snapshot.network.ip_declared_length_invalid, 1);
    assert_eq!(snapshot.network.ip_capture_truncated, 1);
    assert_eq!(snapshot.network.ip_fragmented, 1);
    assert_eq!(snapshot.network.ip_reserved_flag, 1);
    assert_eq!(snapshot.network.ip_extension_chain, 1);
    assert_eq!(snapshot.network.ip_routing_unsupported, 1);
    assert_eq!(snapshot.network.ip_jumbogram_unsupported, 1);
    assert_eq!(snapshot.network.ip_source_mismatch, 1);
    assert_eq!(snapshot.network.ip_destination_mismatch, 1);
    assert_eq!(snapshot.network.unrelated_ip_protocol, 1);
    assert_eq!(snapshot.network.icmp_malformed, 1);
}

#[test]
fn nanosecond_accounting_preserves_sub_microsecond_samples() {
    let mut stats = Stats::with_worker_shards(1);
    let mut shard = stats.recorder(0);
    let now = Instant::now();
    send_add(
        &mut shard,
        true,
        1,
        received_for_test(now),
        now + Duration::from_nanos(199),
        now + Duration::from_nanos(499),
    );
    shard.flush();

    let snap = stats.load_snapshot();
    assert_eq!(snap.c2u.lat_sum_ns, 499);
    assert_eq!(snap.c2u.lat_max_ns, 499);
    assert_eq!(snap.c2u.queue_sum_ns, 199);
    assert_eq!(snap.c2u.service_sum_ns, 300);
    assert_eq!(
        snap.c2u.lat_sum_ns,
        snap.c2u.queue_sum_ns + snap.c2u.service_sum_ns
    );
    assert_eq!(Stats::average_ns(snap.c2u.lat_sum_ns, snap.c2u.pkts), 499);
}

#[test]
fn unforwarded_receive_is_terminal_before_final_publication() {
    let super::StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator: bootstrap,
    } = Stats::bootstrap(1, true).expect("bootstrap stats");
    let bootstrap = bootstrap.expect("enabled stats aggregator");
    let mut recorder = stats
        .take_recorder(&mut recorders, 0)
        .expect("claim stats recorder");
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish receive frontier");

    received.bind_exclusion(&mut recorder).terminalize();

    let successor_at = received_at + Duration::from_nanos(1);
    let successor = recorder.reserve_receive();
    let successor = recorder
        .receive_succeeded(successor, successor_at)
        .expect("reuse frontier after exclusion");
    send_add(
        &mut recorder,
        true,
        7,
        successor,
        successor_at,
        successor_at + Duration::from_nanos(1),
    );
    assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
    let snapshot = execute_final_publication_for_test(&stats, bootstrap);

    assert!(!stats.final_flush_incomplete());
    assert_eq!(snapshot.c2u.pkts, 1);
    assert_eq!(snapshot.c2u.bytes, 7);
}

#[test]
fn receive_syscall_error_after_a_prior_success_preserves_both_terminal_owners() {
    let super::StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator: bootstrap,
    } = Stats::bootstrap(1, true).expect("bootstrap stats");
    let bootstrap = bootstrap.expect("enabled stats aggregator");
    let mut recorder = stats
        .take_recorder(&mut recorders, 0)
        .expect("claim stats recorder");
    let received_at = Instant::now();
    let prior = recorder.reserve_receive();
    let prior = recorder
        .receive_succeeded(prior, received_at)
        .expect("publish prior successful receive");

    let failed_syscall = recorder.reserve_receive();
    recorder.cancel_receive(failed_syscall);
    prior.bind_exclusion(&mut recorder).terminalize();

    assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
    let snapshot = execute_final_publication_for_test(&stats, bootstrap);
    assert!(!stats.final_flush_incomplete());
    assert_eq!(snapshot.c2u.pkts, 0);
    assert_eq!(snapshot.u2c.pkts, 0);
}

#[test]
fn zero_resolution_send_is_reported_without_fabricating_latency() {
    let mut stats = Stats::with_worker_shards(1);
    let mut shard = stats.recorder(0);
    let now = Instant::now();
    send_add(&mut shard, true, 0, received_for_test(now), now, now);
    shard.flush();

    let snap = stats.load_snapshot();
    assert_eq!(snap.c2u.pkts, 1);
    assert_eq!(snap.c2u.queue_sum_ns, 0);
    assert_eq!(snap.c2u.service_sum_ns, 0);
    assert_eq!(snap.c2u.lat_sum_ns, 0);
    assert_eq!(snap.c2u.zero_resolution_samples, 1);
    assert_eq!(Stats::average_ns(snap.c2u.lat_sum_ns, snap.c2u.pkts), 0);
}

#[test]
fn backwards_monotonic_timestamps_exclude_ordered_latency_and_mark_stats_incomplete() {
    let mut stats = Stats::with_worker_shards(1);
    let mut shard = stats.recorder(0);
    let received_at = Instant::now() + Duration::from_millis(1);
    let reservation = shard.reserve_receive();
    let received = shard
        .receive_succeeded(reservation, received_at)
        .expect("publish tracked receive timestamp");

    send_add(
        &mut shard,
        true,
        7,
        received,
        received_at,
        received_at - Duration::from_nanos(1),
    );
    shard.flush();

    let snapshot = stats.load_snapshot();
    assert_eq!(snapshot.c2u.pkts, 1, "packet accounting remains available");
    assert_eq!(
        snapshot.c2u.lat_sum_ns, 0,
        "corrupt timing is not fabricated"
    );
    assert!(
        snapshot.accounting_overflowed,
        "timing stream is incomplete"
    );
    assert!(stats.final_flush_incomplete());
}

#[test]
fn snapshot_merge_is_order_independent_for_totals_and_maxima() {
    let left = super::Snapshot {
        c2u: super::DirectionSnapshot {
            pkts: 2,
            bytes: 7,
            lat_sum_ns: 11,
            lat_max_ns: 8,
            ..DirectionSnapshot::default()
        },
        ..Snapshot::default()
    };
    let right = super::Snapshot {
        c2u: super::DirectionSnapshot {
            pkts: 3,
            bytes: 13,
            lat_sum_ns: 17,
            lat_max_ns: 9,
            ..DirectionSnapshot::default()
        },
        ..Snapshot::default()
    };
    let mut forward = Snapshot::default();
    Stats::merge_snapshot(&mut forward, left);
    Stats::merge_snapshot(&mut forward, right);
    let mut reverse = Snapshot::default();
    Stats::merge_snapshot(&mut reverse, right);
    Stats::merge_snapshot(&mut reverse, left);
    assert_eq!(forward.c2u.pkts, reverse.c2u.pkts);
    assert_eq!(forward.c2u.bytes, reverse.c2u.bytes);
    assert_eq!(forward.c2u.lat_sum_ns, reverse.c2u.lat_sum_ns);
    assert_eq!(forward.c2u.lat_max_ns, reverse.c2u.lat_max_ns);
}

#[test]
fn u128_projection_reports_loss_instead_of_hiding_saturation() {
    assert_eq!(Stats::project_u128(u128::from(u64::MAX)), (u64::MAX, false));
    assert_eq!(
        Stats::project_u128(u128::from(u64::MAX) + 1),
        (u64::MAX, true)
    );
}

#[test]
fn categorical_errors_preserve_the_compatibility_aggregate() {
    let mut stats = Stats::with_worker_shards(1);
    let mut shard = stats.recorder(0);
    shard.receive_error(true);
    shard.user_send_error(true);
    shard.control_send_error(true);
    shard.malformed_packet(true);
    shard.wrong_peer_drop(true);
    shard.wrong_source_drop(true);
    shard.handshake_invalid_drop(true);
    shard.replay_drop(true);
    shard.icmp_abuse_budget_drop(true);
    shard.stale_session_drop(true);
    shard.invariant_failure(true);
    shard.topology_error(true);
    shard.flush();

    let snap = stats.load_snapshot();
    assert_eq!(snap.c2u.errs, 7);
    assert_eq!(snap.c2u.receive_errors, 1);
    assert_eq!(snap.c2u.user_send_errors, 1);
    assert_eq!(snap.c2u.control_send_errors, 1);
    assert_eq!(snap.c2u.admission_drops, 7);
    assert_eq!(snap.admission.malformed_packets, 1);
    assert_eq!(snap.admission.wrong_peer_drops, 1);
    assert_eq!(snap.admission.wrong_source_drops, 1);
    assert_eq!(snap.admission.handshake_invalid_drops, 1);
    assert_eq!(snap.admission.replay_drops, 1);
    assert_eq!(snap.admission.icmp_abuse_budget_drops, 1);
    assert_eq!(snap.admission.stale_session_drops, 1);
    assert_eq!(snap.admission.invariant_failures, 1);
    assert_eq!(snap.c2u.topology_errors, 1);
}

#[test]
fn concurrent_writers_publish_coherent_wide_snapshots() {
    const WRITERS: usize = 4;
    const ITERATIONS: usize = 64;

    let mut stats = Stats::with_worker_shards(WRITERS);
    let workers = (0..WRITERS)
        .map(|index| {
            let mut recorder = stats.recorder(index);
            thread::spawn(move || {
                let now = Instant::now();
                for _ in 0..ITERATIONS {
                    send_add(
                        &mut recorder,
                        true,
                        3,
                        received_for_test(now),
                        now + Duration::from_nanos(2),
                        now + Duration::from_nanos(7),
                    );
                }
                assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
            })
        })
        .collect::<Vec<_>>();

    for worker in workers {
        worker.join().expect("join stats writer");
    }
    let snap = stats.load_snapshot();
    let expected_packets = (WRITERS * ITERATIONS) as u64;
    assert_eq!(snap.c2u.pkts, expected_packets);
    assert_eq!(snap.c2u.bytes, u128::from(expected_packets * 3));
    assert_eq!(snap.c2u.lat_sum_ns, u128::from(expected_packets * 7));
    assert_eq!(snap.c2u.lat_max_ns, 7);
}

#[test]
fn thread_owned_recorder_batches_and_explicitly_flushes() {
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let now = Instant::now();
    for _ in 0..255 {
        record_send_at(
            &mut recorder,
            true,
            3,
            now,
            now + Duration::from_nanos(2),
            now + Duration::from_nanos(7),
        );
    }
    let snapshot = stats.load_snapshot();
    assert_eq!(snapshot.c2u.pkts, 0, "sub-batch writes stay thread-local");
    recorder.flush();
    let snapshot = stats.load_snapshot();
    assert_eq!(snapshot.c2u.pkts, 255);
    assert_eq!(snapshot.c2u.bytes, 765);
    assert_eq!(snapshot.c2u.lat_sum_ns, 1_785);
}

#[test]
#[doc = "pkthere-evidence|local-recorder-thread-owned|LOCAL-RECORDER-OWNERSHIP-001|production-core|native|stats::tests::thread_owned_recorder_packet_updates_use_no_allocation_or_queue_rmw"]
#[doc = "pkthere-allocation-supplement|local-recorder-packet-updates-v1"]
fn thread_owned_recorder_packet_updates_use_no_allocation_or_queue_rmw() {
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let now = Instant::now();
    let queue_rmws = shared_rmw_count_for_test(StatsPublication);
    let (_, allocations) = count_allocations(|| {
        for _ in 0..128 {
            record_send_at(&mut recorder, true, 3, now, now, now);
        }
    });
    assert_eq!(allocations, 0);
    assert_eq!(
        crate::authority::shared_rmw_count_for_test(
            crate::authority::AuthorityId::StatsPublication,
        ),
        queue_rmws,
        "packet accounting must not perform an administrative wake RMW"
    );
    assert_eq!(
        stats.load_snapshot().c2u.pkts,
        0,
        "packet updates remain worker-owned until maintenance"
    );
    recorder.flush();
    assert_eq!(stats.load_snapshot().c2u.pkts, 128);
}

#[test]
fn ordered_latency_wakes_only_at_queue_pressure_and_coalesces_the_hint() {
    thread::spawn(|| {
        let mut stats = Stats::with_worker_shards(1);
        let mut recorder = stats.recorder(0);
        let StatsRuntime::Enabled(shared) = &stats.runtime else {
            panic!("test requested enabled stats");
        };
        shared.producers[0]
            .wake
            .register_current_thread()
            .expect("register pressure-wake consumer");
        let before = operation_count_for_test(StatsWakeHint);

        for sequence in 0..255_u64 {
            let received_at = Instant::now();
            let reservation = recorder.reserve_receive();
            let received = recorder
                .receive_succeeded(reservation, received_at)
                .expect("publish receive");
            send_add(
                &mut recorder,
                true,
                0,
                received,
                received_at,
                received_at + Duration::from_nanos(sequence),
            );
            let RecorderRuntime::Enabled(enabled) = recorder.runtime() else {
                panic!("test requested enabled recorder");
            };
            enabled.producer.notify_latency_pressure();
        }
        assert_eq!(
            crate::authority::operation_count_for_test(
                crate::authority::OperationId::StatsWakeHint,
            ),
            before,
            "sparse and sub-pressure samples do not unpark the stats thread"
        );

        for sequence in 255..300_u64 {
            let received_at = Instant::now();
            let reservation = recorder.reserve_receive();
            let received = recorder
                .receive_succeeded(reservation, received_at)
                .expect("publish pressure receive");
            send_add(
                &mut recorder,
                true,
                0,
                received,
                received_at,
                received_at + Duration::from_nanos(sequence),
            );
            let RecorderRuntime::Enabled(enabled) = recorder.runtime() else {
                panic!("test requested enabled recorder");
            };
            enabled.producer.notify_latency_pressure();
        }
        assert_eq!(
            crate::authority::operation_count_for_test(
                crate::authority::OperationId::StatsWakeHint,
            ),
            before + 1,
            "one persistent wake token coalesces the complete pressure burst"
        );
    })
    .join()
    .expect("pressure wake test thread");
}

#[test]
fn frontier_idle_certification_is_fresh_for_every_merge_observation() {
    let (_owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<Instant, 1>(0)
        .expect("ordered frontier")
        .into_parts();
    let before = shared_rmw_count_for_test(StatsPublication);
    assert_eq!(
        certified_frontier_for_test(&mut consumer),
        Ok(crate::atomic_core::OrderedFrontierV1::Idle)
    );
    let first_certification = shared_rmw_count_for_test(StatsPublication);
    assert_eq!(
        first_certification,
        before + 1,
        "first scan certifies the slot"
    );
    for _ in 0..32 {
        assert_eq!(
            certified_frontier_for_test(&mut consumer),
            Ok(crate::atomic_core::OrderedFrontierV1::Idle)
        );
    }
    assert_eq!(
        crate::authority::shared_rmw_count_for_test(
            crate::authority::AuthorityId::StatsPublication,
        ),
        first_certification + 32,
        "each merge decision based on idleness receives a fresh certification"
    );

    let received_at = Instant::now();
    let reservation = producer.reserve().expect("reserve certified slot");
    let received = producer
        .receive_succeeded(reservation, received_at)
        .expect("publish receive");
    complete_modeled(&mut producer, received, true, 1).expect("complete receive");
    let sample = consumer.pop_complete().expect("consume completed sample");
    assert_eq!(sample.received_at, received_at);
    assert_eq!(sample.producer, 0);
    assert!(sample.c2u);
    assert_eq!(sample.latency_ns, 1);
    let before_reuse = shared_rmw_count_for_test(StatsPublication);
    assert_eq!(
        certified_frontier_for_test(&mut consumer),
        Ok(crate::atomic_core::OrderedFrontierV1::Idle)
    );
    assert_eq!(
        crate::authority::shared_rmw_count_for_test(
            crate::authority::AuthorityId::StatsPublication,
        ),
        before_reuse + 1,
        "physical-slot reuse receives a fresh frontier certification"
    );
}

#[test]
fn queue_full_delta_is_retained_and_later_published_exactly() {
    const EVENTS_PER_DELTA: usize = 256;
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let now = Instant::now();
    for _ in 0..5 {
        for _ in 0..EVENTS_PER_DELTA {
            record_send_at(
                &mut recorder,
                true,
                1,
                now,
                now,
                now + Duration::from_nanos(1),
            );
        }
        // Packet updates remain thread-local. The worker maintenance boundary
        // publishes after packet authorities are released.
        recorder.maintenance();
    }

    let StatsRuntime::Enabled(shared) = &stats.stats.runtime else {
        panic!("test stats runtime must be enabled");
    };
    let mut last_sequences = vec![0; shared.producers.len()];
    let mut cumulative = Snapshot::default();
    drain_for_test(
        shared,
        &mut stats.aggregator.consumers,
        &mut cumulative,
        &mut last_sequences,
    );
    assert_eq!(
        cumulative.c2u.pkts,
        u64::try_from(EVENTS_PER_DELTA).unwrap() * 4,
        "the fifth delta remains producer-owned while the four-slot queue is full"
    );
    recorder.maintenance();
    drain_for_test(
        shared,
        &mut stats.aggregator.consumers,
        &mut cumulative,
        &mut last_sequences,
    );
    assert_eq!(
        cumulative.c2u.pkts,
        u64::try_from(EVENTS_PER_DELTA).unwrap() * 5
    );
}

#[test]
fn final_flush_waits_for_each_distinct_worker_recorder() {
    let super::StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator: bootstrap,
    } = Stats::bootstrap(2, true).expect("bootstrap stats");
    let bootstrap = bootstrap.expect("enabled stats aggregator");
    let recorders = (0..2)
        .map(|index| {
            stats
                .take_recorder(&mut recorders, index)
                .expect("claim distinct stats producer")
        })
        .collect::<Vec<_>>();
    let stats = Arc::new(stats);
    let stop = Arc::new(AtomicBool::new(false));
    let workers = recorders
        .into_iter()
        .map(|mut recorder| {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let now = Instant::now();
                send_add(
                    &mut recorder,
                    true,
                    1,
                    received_for_test(now),
                    now,
                    now + Duration::from_nanos(1),
                );
                while !stop.load(Ordering::Acquire) {
                    recorder.maintenance();
                    thread::yield_now();
                }
                assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
            })
        })
        .collect::<Vec<_>>();

    stop.store(true, Ordering::Release);
    let snapshot = execute_final_publication_for_test(&stats, bootstrap);
    for worker in workers {
        worker.join().expect("join recorder worker");
    }
    assert!(!stats.final_flush_incomplete());
    assert_eq!(snapshot.c2u.pkts, 2);
}

#[test]
fn final_flush_accepts_a_recorder_that_already_flushed_and_exited() {
    let super::StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator: bootstrap,
    } = Stats::bootstrap(1, true).expect("bootstrap stats");
    let bootstrap = bootstrap.expect("enabled stats aggregator");
    {
        let mut recorder = stats
            .take_recorder(&mut recorders, 0)
            .expect("claim final-flush producer");
        let now = Instant::now();
        send_add(
            &mut recorder,
            true,
            3,
            received_for_test(now),
            now,
            now + Duration::from_nanos(1),
        );
        assert_eq!(recorder.publish_final(), super::ProducerSealResult::Sealed);
    }

    let snapshot = execute_final_publication_for_test(&stats, bootstrap);

    assert!(!stats.final_flush_incomplete());
    assert_eq!(snapshot.c2u.pkts, 1);
    assert_eq!(snapshot.c2u.bytes, 3);
}

#[test]
fn disabled_stats_create_a_noop_recorder() {
    let stats = Stats::new(usize::MAX, false).expect("disabled stats require no allocation");
    assert!(!stats.is_enabled());
    let recorder = stats.try_recorder(usize::MAX).expect("disabled recorder");
    assert!(recorder.is_disabled());
}

#[test]
#[doc = "pkthere-allocation-supplement|inline-stats-publication-boundary-v1"]
fn inline_stats_publication_allocates_nothing_at_the_queue_boundary() {
    let (mut producer, mut consumer) =
        deferred_spsc_v1::<StatsPublicationV1<Snapshot>, STATS_PUBLICATION_QUEUE_CAPACITY>()
            .expect("nonzero stats publication capacity");
    let (publication_kind, allocations) = count_allocations(|| {
        let publication = StatsPublicationV1::delta(1, Snapshot::default());
        producer.try_push(publication).expect("publish stats delta");
        consumer
            .try_pop()
            .expect("consume stats delta")
            .map(|publication| publication.kind)
    });

    assert_eq!(publication_kind, Some(StatsPublicationKind::Delta));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|stats-recorder-unstarted-abandonment-v1"]
fn claimed_but_unstarted_recorder_drop_does_not_run_normal_finality() {
    let mut stats = Stats::with_worker_shards(1);
    let recorder: super::StatsRecorder = stats.recorder(0);
    let ((), allocations) = count_allocations(|| drop(recorder));

    assert_eq!(allocations, 0);
    assert!(!stats.final_flush_incomplete());
    let StatsRuntime::Enabled(shared) = &stats.runtime else {
        panic!("test requested enabled stats");
    };
    assert_eq!(
        shared.lifecycle.abandoned_producers.load(Ordering::Acquire),
        0
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|explicit-stats-sealing-v1"]
fn explicit_stats_sealing_completes_without_allocation() {
    let mut stats = Stats::with_worker_shards(1);
    let recorder = stats.recorder(0);
    let (result, allocations) = count_allocations(|| recorder.publish_final());

    assert_eq!(result, super::ProducerSealResult::Sealed);
    assert_eq!(allocations, 0);
    assert!(!stats.final_flush_incomplete());
    stats.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|local-recorder-panic-drop-is-noncleaning|LOCAL-RECORDER-OWNERSHIP-001|production-core|native|stats::tests::worker_panic_drop_does_not_run_stats_cleanup"]
fn worker_panic_drop_does_not_run_stats_cleanup() {
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let now = Instant::now();
        send_add(
            &mut recorder,
            true,
            9,
            received_for_test(now),
            now + Duration::from_nanos(2),
            now + Duration::from_nanos(5),
        );
        panic!("injected worker panic");
    }));
    assert!(panic.is_err());

    let snapshot = stats.load_snapshot();
    assert_eq!(snapshot.c2u.pkts, 0);
    assert_eq!(snapshot.c2u.bytes, 0);
    assert!(!stats.final_flush_incomplete());
    let StatsRuntime::Enabled(shared) = &stats.runtime else {
        panic!("test requested enabled stats");
    };
    assert_eq!(
        shared.lifecycle.abandoned_producers.load(Ordering::Acquire),
        0
    );
}
