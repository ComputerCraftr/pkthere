use super::{ExactEwmaBatchV1, rounded_ewma};
#[cfg(not(loom))]
use super::{StatsCollectorStorageV1, collector_workspace_bytes_v1};
#[cfg(not(loom))]
use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
#[cfg(not(loom))]
use crate::app_runtime::StatsCollectorDimensionV1;
#[cfg(not(loom))]
use crate::atomic_core::SystemMonotonicClockV1;
use crate::atomic_core::complete_modeled;
use crate::atomic_core::ordered_latency_frontier_v1;
use crate::stats::EWMA_LN_BETA;
use crate::stats::ordered_latency::OrderedLatencyMergeV1;
use std::time::{Duration, Instant};

#[test]
fn rounded_ewma_preserves_boundaries_and_saturates() {
    assert_eq!(rounded_ewma(None), 0);
    assert_eq!(rounded_ewma(Some(f64::NAN)), 0);
    assert_eq!(rounded_ewma(Some(-1.0)), 0);
    assert_eq!(rounded_ewma(Some(0.49)), 0);
    assert_eq!(rounded_ewma(Some(0.5)), 1);
    assert_eq!(
        rounded_ewma(Some(4_503_599_627_370_497.0)),
        4_503_599_627_370_497
    );
    assert_eq!(rounded_ewma(Some(18_446_744_073_709_551_616.0)), u64::MAX);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|stats-collector-workspace-capacity-v1"]
fn planned_collector_arrays_match_exact_heap_bytes_and_reject_endpoint_mismatch() {
    for producers in [0, 1, 2, 3, 5, 8, 16] {
        let dimension = StatsCollectorDimensionV1::for_test(producers);
        let (storage, bytes) = count_allocation_bytes(|| {
            StatsCollectorStorageV1::<Instant>::from_workspace(dimension)
        });
        let storage = storage.expect("planned collector allocation");
        assert_eq!(bytes, collector_workspace_bytes_v1(producers));
        assert_eq!(storage.last_sequences.len(), producers);
        assert_eq!(storage.frontiers.len(), producers);
        assert_eq!(storage.idle_certificates.len(), producers);
        assert_eq!(storage.complete_tree.len(), storage.received_tree.len());
        assert!(storage.last_sequences.iter().all(|sequence| *sequence == 0));
        let (result, allocations) = count_allocations(|| {
            OrderedLatencyMergeV1::<4>::from_workspace(
                Box::new([]),
                storage,
                SystemMonotonicClockV1,
            )
        });
        assert_eq!(
            allocations, 0,
            "installation never creates a second capacity"
        );
        if producers == 0 {
            result
                .expect("matching empty endpoints")
                .1
                .terminal_release();
        } else {
            assert!(
                result.is_err(),
                "endpoint length cannot replace the planned dimension"
            );
        }
    }
    assert!(StatsCollectorDimensionV1::layout_for_budget(usize::MAX).is_none());
    assert_eq!(collector_workspace_bytes_v1(usize::MAX), usize::MAX);
}

fn assert_numerically_equal(actual: f64, expected: f64) {
    let tolerance = f64::EPSILON * expected.abs().max(1.0) * 2.0;
    assert!(
        (actual - expected).abs() <= tolerance,
        "actual {actual:?} differs from expected {expected:?}"
    );
}

#[test]
fn affine_batch_is_exactly_the_ordered_per_sample_recurrence() {
    let beta = EWMA_LN_BETA.exp();
    let mut expected = Some(7.0_f64);
    let mut batch = ExactEwmaBatchV1 { value: expected };
    for sample in [11_u64, 19, 23, 31] {
        expected = Some(beta.mul_add(expected.expect("EWMA state"), (1.0 - beta) * sample as f64));
        batch.push(sample);
    }
    let mut actual = Some(7.0);
    batch.apply(&mut actual);
    assert_numerically_equal(
        actual.expect("batched EWMA"),
        expected.expect("per-sample EWMA"),
    );
}

#[test]
fn affine_batch_preserves_first_sample_initialization() {
    let beta = EWMA_LN_BETA.exp();
    let expected = beta.mul_add(5.0, (1.0 - beta) * 13.0);
    let mut batch = ExactEwmaBatchV1 { value: None };
    batch.push(5);
    batch.push(13);
    let mut actual = None;
    batch.apply(&mut actual);
    assert_eq!(actual, Some(expected));
}

#[test]
fn delayed_consumer_batch_boundaries_do_not_change_the_ordered_recurrence() {
    let mut uninterrupted = ExactEwmaBatchV1 { value: Some(7.0) };
    let mut interrupted = Some(7.0);
    for chunk in 0..64_u64 {
        let mut batch = ExactEwmaBatchV1 { value: interrupted };
        for offset in 0..64 {
            let sample = chunk * 64 + offset;
            uninterrupted.push(sample);
            batch.push(sample);
        }
        batch.apply(&mut interrupted);
    }
    let mut expected = None;
    uninterrupted.apply(&mut expected);
    assert_eq!(
        interrupted, expected,
        "consumer scheduling must not change statistics"
    );
}

#[test]
fn persistent_tournament_refreshes_all_streams_once_then_only_the_winner() {
    let (_first_owner, mut first_producer, first_consumer) =
        ordered_latency_frontier_v1::<Instant, 4>(0)
            .expect("first ordered frontier")
            .into_parts();
    let (_idle_owner, _idle_producer, idle_consumer) = ordered_latency_frontier_v1::<Instant, 4>(1)
        .expect("idle ordered frontier")
        .into_parts();
    let start = Instant::now();
    let reservation = first_producer.reserve().expect("reserve first sample");
    let received = first_producer
        .receive_succeeded(reservation, start)
        .expect("publish first receive");
    complete_modeled(&mut first_producer, received, true, 3).expect("complete first sample");
    let reservation = first_producer.reserve().expect("reserve second sample");
    let received = first_producer
        .receive_succeeded(reservation, start + Duration::from_nanos(1))
        .expect("publish second receive");
    complete_modeled(&mut first_producer, received, true, 5).expect("complete second sample");
    let mut merge =
        OrderedLatencyMergeV1::<4>::new(vec![first_consumer, idle_consumer].into_boxed_slice())
            .expect("ordered merge");
    let mut c2u = None;
    let mut u2c = None;

    merge
        .drain_available(&mut c2u, &mut u2c)
        .expect("drain ordered samples");

    assert_eq!(merge.full_refreshes, 1);
    assert_eq!(merge.incremental_refreshes, 2);
}
