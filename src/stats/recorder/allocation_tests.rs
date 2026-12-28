use super::{
    BoundStatsPacketSendV1, ProducerLifecycle, RecorderRuntime, StatsSealingTransactionV1,
};
use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::atomic_core::SystemMonotonicClockV1;
use crate::net::session::PacketSendFinalityV1;
use crate::stats::BoundStatsPacketExclusionV1;
use crate::stats::Stats;
use crate::stats::StatsAggregatorBootstrap;
use crate::stats::StatsBootstrapV1;
use crate::stats::StatsRecorder;
use crate::stats::StatsRuntime;
use std::sync::atomic::Ordering;
use std::time::Instant;

fn enabled_recorder() -> (Stats, StatsRecorder, StatsAggregatorBootstrap) {
    let StatsBootstrapV1 {
        stats,
        mut recorders,
        aggregator,
    } = Stats::bootstrap(1, true).expect("bootstrap production stats owners");
    let recorder = stats
        .take_recorder(&mut recorders, 0)
        .expect("claim exact producer endpoint");
    (
        stats,
        recorder,
        aggregator.expect("enabled stats have an aggregator endpoint"),
    )
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-recorder-boundstatspacketexclusion-drop|drop"]
fn bound_packet_exclusion_armed_drop_retains_frontier_without_heap_work() {
    let (_stats, mut recorder, mut aggregator) = enabled_recorder();
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish exact receive frontier");
    let owner: BoundStatsPacketExclusionV1<'_> = received.bind_exclusion(&mut recorder);
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    let observation = aggregator.latency_consumers[0]
        .certified_frontier(&SystemMonotonicClockV1)
        .expect("certify retained frontier")
        .into_parts()
        .0;
    assert!(matches!(
        observation,
        crate::atomic_core::OrderedFrontierV1::Received {
            received_at: retained,
            producer: 0,
            local_sequence: _,
        } if retained == received_at
    ));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-recorder-statsrecorder-drop|drop"]
fn enabled_recorder_armed_drop_retains_producer_without_heap_work() {
    let (stats, recorder, _aggregator) = enabled_recorder();
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(recorder)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert!(!stats.final_flush_incomplete());
    let StatsRuntime::Enabled(shared) = &stats.runtime else {
        panic!("enabled bootstrap returned disabled stats");
    };
    assert_eq!(
        shared.lifecycle.abandoned_producers.load(Ordering::Acquire),
        0
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-recorder-boundstatspacketsend-drop|drop"]
fn bound_packet_send_armed_drop_is_allocation_free_and_retains_receive_frontier() {
    let (_stats, mut recorder, mut aggregator) = enabled_recorder();
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish exact receive frontier");
    let owner: BoundStatsPacketSendV1<'_> = received.bind_send_completion(
        &mut recorder,
        PacketSendFinalityV1::modeled_forwarded(true, 17, received_at, received_at),
    );
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    let observation = aggregator.latency_consumers[0]
        .certified_frontier(&SystemMonotonicClockV1)
        .expect("certify retained frontier")
        .into_parts()
        .0;
    assert!(matches!(
        observation,
        crate::atomic_core::OrderedFrontierV1::Received {
            received_at: retained,
            producer: 0,
            local_sequence: _,
        } if retained == received_at
    ));
    assert_eq!(recorder.packet_count_for_test(true), 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-hot-stats-recorder-boundstatspacketsend-terminalize|invoke"]
fn bound_packet_send_terminalize_is_allocation_free() {
    let (_stats, mut recorder, _aggregator) = enabled_recorder();
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish exact receive frontier");
    let owner: BoundStatsPacketSendV1<'_> = received.bind_send_completion(
        &mut recorder,
        PacketSendFinalityV1::modeled_forwarded(true, 17, received_at, received_at),
    );
    let ((), allocations) = count_allocations(|| owner.terminalize());
    assert_eq!(allocations, 0);
    assert_eq!(recorder.packet_count_for_test(true), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-stats-recorder-statssealingtransaction-drop|drop"]
fn sealing_transaction_armed_drop_is_allocation_free_and_publishes_fixed_abandonment() {
    let (stats, mut recorder, _aggregator) = enabled_recorder();
    let StatsRuntime::Enabled(shared) = &stats.runtime else {
        panic!("enabled bootstrap returned disabled stats");
    };
    let RecorderRuntime::Enabled(enabled) = recorder.runtime_mut() else {
        panic!("enabled bootstrap returned disabled recorder");
    };
    let owner: StatsSealingTransactionV1<'_> =
        StatsSealingTransactionV1::begin(enabled).expect("begin production sealing");
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        shared.producers[0].lifecycle().expect("retained lifecycle"),
        ProducerLifecycle::Abandoned
    );
    assert_eq!(
        shared.lifecycle.abandoned_producers.load(Ordering::Acquire),
        0,
        "transaction Drop must not run rich producer abandonment cleanup"
    );
}
