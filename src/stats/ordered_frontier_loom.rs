use crate::atomic_core::complete_modeled;
use crate::atomic_core::frontier_with_post_rmw_certificate_for_negative_control;
use crate::atomic_core::{
    LoomMonotonicClockV1, MonotonicClockV1, OrderedFrontierErrorV1, OrderedFrontierV1,
    OrderedLatencyConsumerV1, OrderedLatencySampleV1, ordered_latency_frontier_v1,
};
use crate::stats::StatsLatencyCompletionEvidenceV1;
use crate::stats::ordered_latency::{OrderedLatencyMergeV1, rounded_ewma};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
struct InterlockedCertificationClockV1 {
    sample_started: Arc<AtomicBool>,
    earlier_receive_published: Arc<AtomicBool>,
}

impl MonotonicClockV1 for InterlockedCertificationClockV1 {
    type Instant = u64;
    type Duration = u64;

    fn sample(&self) -> Self::Instant {
        self.sample_started.store(true, Ordering::Release);
        while !self.earlier_receive_published.load(Ordering::Acquire) {
            thread::yield_now();
        }
        102
    }

    fn checked_add(
        &self,
        instant: Self::Instant,
        duration: Self::Duration,
    ) -> Option<Self::Instant> {
        instant.checked_add(duration)
    }
}

fn certified_state<Timestamp: Copy, const N: usize, Clock>(
    consumer: &mut OrderedLatencyConsumerV1<Timestamp, N>,
    clock: &Clock,
) -> Result<OrderedFrontierV1<Timestamp>, OrderedFrontierErrorV1>
where
    Clock: MonotonicClockV1<Instant = Timestamp>,
{
    consumer
        .certified_frontier(clock)
        .map(|observation| observation.into_parts().0)
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-completion|STATS-FINALITY-001|production-core|loom|stats::ordered_frontier_loom::production_receive_frontier_never_exposes_partial_completion"]
fn production_receive_frontier_never_exposes_partial_completion() {
    loom::model(|| {
        let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(4)
            .expect("frontier")
            .into_parts();
        let clock = LoomMonotonicClockV1::new(0);
        let reservation = producer.reserve().expect("reserve");
        let received = producer
            .receive_succeeded(reservation, 10)
            .expect("received");
        let completion = thread::spawn(move || {
            complete_modeled(&mut producer, received, true, 17)?;
            Ok::<_, OrderedFrontierErrorV1>(producer)
        });
        let mut observed_complete = false;
        for _ in 0..3 {
            match certified_state(&mut consumer, &clock).expect("frontier state") {
                OrderedFrontierV1::Received { received_at, .. } => {
                    assert_eq!(received_at, 10);
                    thread::yield_now();
                }
                OrderedFrontierV1::Reserved => {
                    // Completion owns the slot while it installs the payload
                    // and returns the lifetime anchor. The consumer must wait;
                    // it may not observe either field before terminal Release.
                    thread::yield_now();
                }
                OrderedFrontierV1::Complete(sample) => {
                    assert_eq!(
                        sample,
                        OrderedLatencySampleV1 {
                            received_at: 10,
                            producer: 4,
                            local_sequence: 0,
                            c2u: true,
                            latency_ns: 17,
                        }
                    );
                    observed_complete = true;
                    break;
                }
                state => panic!("unexpected frontier state: {state:?}"),
            }
        }
        let producer = completion
            .join()
            .expect("completion actor")
            .expect("complete");
        if !observed_complete {
            let mut final_state =
                certified_state(&mut consumer, &clock).expect("completed frontier");
            for _ in 0..2 {
                if matches!(final_state, OrderedFrontierV1::Complete(_)) {
                    break;
                }
                thread::yield_now();
                final_state =
                    certified_state(&mut consumer, &clock).expect("completed frontier recheck");
            }
            assert!(
                matches!(final_state, OrderedFrontierV1::Complete(_)),
                "joined completion left {final_state:?}, identity={}",
                consumer.identity_for_test(),
            );
        }
        producer.terminal_release();
        consumer.terminal_release();
        owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-stalled-consumer-slot-reuse|STATS-FRONTIER-CERTIFICATION-001|production-core|loom|stats::ordered_frontier_loom::consumer_reclamation_races_with_full_ring_without_overwriting_observations"]
fn consumer_reclamation_races_with_full_ring_without_overwriting_observations() {
    loom::model(|| {
        let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let reservation = producer.reserve().expect("first generation");
        let received = producer
            .receive_succeeded(reservation, 10)
            .expect("first receive");
        complete_modeled(&mut producer, received, true, 11).expect("first completion");
        assert!(matches!(
            producer.reserve(),
            Err(OrderedFrontierErrorV1::Full)
        ));
        let actor = thread::spawn(move || {
            let sample = consumer.pop_complete().expect("retained observation");
            assert_eq!(
                (sample.local_sequence, sample.received_at, sample.latency_ns),
                (0, 10, 11)
            );
            consumer
        });
        let attempt = producer.reserve();
        let mut consumer = actor.join().expect("consumer resumes");
        let reservation = match attempt {
            Ok(reservation) => reservation,
            Err(OrderedFrontierErrorV1::Full) => producer.reserve().expect("reclaimed generation"),
            Err(error) => panic!("reclamation cannot corrupt frontier: {error:?}"),
        };
        let received = producer
            .receive_succeeded(reservation, 20)
            .expect("second receive");
        complete_modeled(&mut producer, received, true, 21).expect("second completion");
        let sample = consumer.pop_complete().expect("second observation");
        assert_eq!(
            (sample.local_sequence, sample.received_at, sample.latency_ns),
            (1, 20, 21)
        );
        producer.terminal_release();
        consumer.terminal_release();
        owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-explicit-exclusion|STATS-FINALITY-001|production-core|loom|stats::ordered_frontier_loom::production_explicit_receive_exclusion_releases_exactly_one_sequence"]
fn production_explicit_receive_exclusion_releases_exactly_one_sequence() {
    loom::model(|| {
        let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let clock = LoomMonotonicClockV1::new(0);
        let reservation = producer.reserve().expect("reserve");
        let received = producer
            .receive_succeeded(reservation, 3)
            .expect("received");
        let exclusion = thread::spawn(move || {
            received.exclude();
            producer
        });
        let mut producer = exclusion.join().expect("exclusion actor");
        assert_eq!(
            certified_state(&mut consumer, &clock),
            Ok(OrderedFrontierV1::Idle)
        );
        let successor = producer
            .reserve()
            .expect("slot reusable at next generation");
        successor.cancel();
        assert_eq!(
            certified_state(&mut consumer, &clock),
            Ok(OrderedFrontierV1::Idle)
        );
        producer.terminal_release();
        consumer.terminal_release();
        owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-global-order|STATS-FINALITY-001|production-core|loom|stats::ordered_frontier_loom::production_tournament_waits_only_for_a_real_earlier_receive"]
fn production_tournament_waits_only_for_a_real_earlier_receive() {
    loom::model(|| {
        let start = Instant::now();
        let (first_owner, mut first_producer, first_consumer) =
            ordered_latency_frontier_v1::<Instant, 1>(0)
                .expect("first frontier")
                .into_parts();
        let (second_owner, mut second_producer, second_consumer) =
            ordered_latency_frontier_v1::<Instant, 1>(1)
                .expect("second frontier")
                .into_parts();
        let reservation = first_producer.reserve().expect("reserve first");
        let first = first_producer
            .receive_succeeded(reservation, start + Duration::from_nanos(10))
            .expect("receive first");
        let reservation = second_producer.reserve().expect("reserve second");
        let second = second_producer
            .receive_succeeded(reservation, start + Duration::from_nanos(11))
            .expect("receive second");
        StatsLatencyCompletionEvidenceV1::modeled(second, true, 20).terminalize();
        let mut merge =
            OrderedLatencyMergeV1::new(vec![first_consumer, second_consumer].into_boxed_slice())
                .expect("merge");
        let mut c2u = None;
        let mut u2c = None;
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("earlier receive holds merge");
        assert_eq!(c2u, None);

        let completion = thread::spawn(move || {
            StatsLatencyCompletionEvidenceV1::modeled(first, true, 10).terminalize();
            first_producer
        });
        let first_producer = completion.join().expect("completion actor");
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("drain ordered samples");
        assert_eq!(rounded_ewma(c2u), 10);
        assert_eq!(u2c, None);
        first_producer.terminal_release();
        second_producer.terminal_release();
        merge.terminal_release();
        first_owner.terminal_release();
        second_owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-idle-independence|STATS-FINALITY-001|production-core|loom|stats::ordered_frontier_loom::production_idle_stream_never_requires_a_watermark"]
fn production_idle_stream_never_requires_a_watermark() {
    loom::model(|| {
        let start = Instant::now();
        let (idle_owner, idle_producer, idle_consumer) =
            ordered_latency_frontier_v1::<Instant, 1>(0)
                .expect("idle frontier")
                .into_parts();
        let (active_owner, mut active_producer, active_consumer) =
            ordered_latency_frontier_v1::<Instant, 1>(1)
                .expect("active frontier")
                .into_parts();
        let reservation = active_producer.reserve().expect("reserve active");
        let received = active_producer
            .receive_succeeded(reservation, start + Duration::from_nanos(1))
            .expect("receive active");
        StatsLatencyCompletionEvidenceV1::modeled(received, false, 31).terminalize();
        let mut merge =
            OrderedLatencyMergeV1::new(vec![idle_consumer, active_consumer].into_boxed_slice())
                .expect("merge");
        let mut c2u = None;
        let mut u2c = None;
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("idle-independent drain");
        assert_eq!(c2u, None);
        assert_eq!(rounded_ewma(u2c), 31);
        idle_producer.terminal_release();
        active_producer.terminal_release();
        merge.terminal_release();
        idle_owner.terminal_release();
        active_owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-concurrent-announcement|STATS-FRONTIER-CERTIFICATION-001|production-core|loom|stats::ordered_frontier_loom::production_minted_earlier_receive_is_visible_before_later_completion"]
fn production_minted_earlier_receive_is_visible_before_later_completion() {
    loom::model(|| {
        let (first_owner, mut first_producer, first_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(0)
                .expect("first frontier")
                .into_parts();
        let (second_owner, mut second_producer, second_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(1)
                .expect("second frontier")
                .into_parts();
        let published = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let producer_published = Arc::clone(&published);
        let producer_release = Arc::clone(&release);
        let producer = thread::spawn(move || {
            let reservation = first_producer.reserve().expect("reserve earlier lane");
            let earlier = first_producer
                .receive_succeeded(reservation, 100)
                .expect("receive earlier sample");
            let reservation = second_producer.reserve().expect("reserve later lane");
            let later = second_producer
                .receive_succeeded(reservation, 101)
                .expect("receive later sample");
            complete_modeled(&mut second_producer, later, true, 20).expect("complete later sample");
            // This witness intentionally supplies no ordering to either lane.
            // Loom may schedule the actor after A's idle certification but
            // before the consumer scans B's newly completed frontier.
            producer_published.store(true, Ordering::Relaxed);
            while !producer_release.load(Ordering::Relaxed) {
                thread::yield_now();
            }
            earlier.exclude();
            (first_producer, second_producer)
        });

        let clock = LoomMonotonicClockV1::new(50);
        let mut merge = OrderedLatencyMergeV1::new_with_clock(
            vec![first_consumer, second_consumer].into_boxed_slice(),
            clock.clone(),
        )
        .expect("merge");
        let mut c2u = None;
        let mut u2c = None;
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("concurrent frontier merge");
        if published.load(Ordering::Relaxed) {
            assert_eq!(
                c2u, None,
                "a later completion passed an already-minted earlier receive"
            );
        }
        release.store(true, Ordering::Relaxed);
        let (first_producer, second_producer) = producer.join().expect("producer actor");
        assert!(clock.advance(100), "modeled certification clock advances");
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("later completion drains after earlier exclusion");
        assert_eq!(rounded_ewma(c2u), 20);
        assert_eq!(u2c, None);
        first_producer.terminal_release();
        second_producer.terminal_release();
        merge.terminal_release();
        first_owner.terminal_release();
        second_owner.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-receive-frontier-pre-rmw-certificate|STATS-FRONTIER-CERTIFICATION-001|production-core|loom|stats::ordered_frontier_loom::production_idle_certificate_samples_before_same_lane_rmw"]
fn production_idle_certificate_samples_before_same_lane_rmw() {
    loom::model(|| {
        let (first_owner, mut first_producer, first_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(0)
                .expect("first frontier")
                .into_parts();
        let (second_owner, mut second_producer, second_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(1)
                .expect("second frontier")
                .into_parts();
        let reservation = second_producer.reserve().expect("reserve later lane");
        let later = second_producer
            .receive_succeeded(reservation, 101)
            .expect("receive later sample");
        complete_modeled(&mut second_producer, later, true, 20).expect("complete later sample");

        let sample_started = Arc::new(AtomicBool::new(false));
        let earlier_receive_published = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let actor_sample_started = Arc::clone(&sample_started);
        let actor_receive_published = Arc::clone(&earlier_receive_published);
        let actor_release = Arc::clone(&release);
        let actor = thread::spawn(move || {
            while !actor_sample_started.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let reservation = first_producer.reserve().expect("reserve earlier lane");
            let earlier = first_producer
                .receive_succeeded(reservation, 100)
                .expect("receive earlier sample");
            actor_receive_published.store(true, Ordering::Release);
            while !actor_release.load(Ordering::Acquire) {
                thread::yield_now();
            }
            earlier.exclude();
            first_producer
        });

        let clock = InterlockedCertificationClockV1 {
            sample_started,
            earlier_receive_published,
        };
        let mut merge = OrderedLatencyMergeV1::new_with_clock(
            vec![first_consumer, second_consumer].into_boxed_slice(),
            clock,
        )
        .expect("merge");
        let mut c2u = None;
        let mut u2c = None;
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("pre-RMW certification merge");
        assert_eq!(c2u, None, "101 passed the earlier receive at 100");
        release.store(true, Ordering::Release);
        let first_producer = actor.join().expect("earlier producer actor");
        merge
            .drain_available(&mut c2u, &mut u2c)
            .expect("drain after earlier exclusion");
        assert_eq!(rounded_ewma(c2u), 20);
        assert_eq!(u2c, None);
        first_producer.terminal_release();
        second_producer.terminal_release();
        merge.terminal_release();
        first_owner.terminal_release();
        second_owner.terminal_release();
    });
}

#[test]
#[should_panic(expected = "post-RMW certificate emitted 101 before 100")]
#[doc = "pkthere-evidence|stats-receive-frontier-post-rmw-negative|STATS-FRONTIER-CERTIFICATION-001|negative-control|loom|stats::ordered_frontier_loom::weakened_post_rmw_certificate_can_emit_later_sample_first"]
fn weakened_post_rmw_certificate_can_emit_later_sample_first() {
    loom::model(|| {
        let (first_owner, mut first_producer, mut first_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(0)
                .expect("first frontier")
                .into_parts();
        let (second_owner, mut second_producer, mut second_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(1)
                .expect("second frontier")
                .into_parts();
        let reservation = second_producer.reserve().expect("reserve later lane");
        let later = second_producer
            .receive_succeeded(reservation, 101)
            .expect("receive later sample");
        complete_modeled(&mut second_producer, later, true, 20).expect("complete later sample");

        let sample_started = Arc::new(AtomicBool::new(false));
        let earlier_receive_published = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let actor_sample_started = Arc::clone(&sample_started);
        let actor_receive_published = Arc::clone(&earlier_receive_published);
        let actor_release = Arc::clone(&release);
        let actor = thread::spawn(move || {
            while !actor_sample_started.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let reservation = first_producer.reserve().expect("reserve earlier lane");
            let earlier = first_producer
                .receive_succeeded(reservation, 100)
                .expect("receive earlier sample");
            actor_receive_published.store(true, Ordering::Release);
            while !actor_release.load(Ordering::Acquire) {
                thread::yield_now();
            }
            earlier.exclude();
            first_producer
        });

        let clock = InterlockedCertificationClockV1 {
            sample_started,
            earlier_receive_published,
        };
        let observation =
            frontier_with_post_rmw_certificate_for_negative_control(&mut first_consumer, &clock)
                .expect("weakened post-RMW observation");
        let (frontier, certificate) = observation.into_parts();
        let violated = matches!(frontier, OrderedFrontierV1::Idle)
            && certificate.is_some_and(|value| 101 < value.certified_before())
            && second_consumer.pop_complete().is_ok();
        release.store(true, Ordering::Release);
        let first_producer = actor.join().expect("earlier producer actor");
        first_producer.terminal_release();
        second_producer.terminal_release();
        first_consumer.terminal_release();
        second_consumer.terminal_release();
        first_owner.terminal_release();
        second_owner.terminal_release();
        if violated {
            panic!("post-RMW certificate emitted 101 before 100");
        }
    });
}

#[test]
#[should_panic(expected = "weakened frontier passed an already-minted earlier receive")]
#[doc = "pkthere-evidence|stats-receive-frontier-stale-free-negative|STATS-FRONTIER-CERTIFICATION-001|negative-control|loom|stats::ordered_frontier_loom::weakened_acquire_only_frontier_can_miss_an_already_minted_receive"]
fn weakened_acquire_only_frontier_can_miss_an_already_minted_receive() {
    loom::model(|| {
        let (first_owner, mut first_producer, mut first_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(0)
                .expect("first frontier")
                .into_parts();
        let (second_owner, mut second_producer, mut second_consumer) =
            ordered_latency_frontier_v1::<u64, 1>(1)
                .expect("second frontier")
                .into_parts();
        assert_eq!(
            certified_state(&mut first_consumer, &LoomMonotonicClockV1::new(50),),
            Ok(OrderedFrontierV1::Idle),
            "establish the stale prior idle certificate"
        );
        let minted = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let producer_minted = Arc::clone(&minted);
        let producer_release = Arc::clone(&release);
        let actor = thread::spawn(move || {
            let reservation = first_producer.reserve().expect("reserve earlier lane");
            let earlier = first_producer
                .receive_succeeded(reservation, 100)
                .expect("receive earlier sample");
            let reservation = second_producer.reserve().expect("reserve later lane");
            let later = second_producer
                .receive_succeeded(reservation, 101)
                .expect("receive later sample");
            complete_modeled(&mut second_producer, later, true, 20).expect("complete later sample");
            producer_minted.store(true, Ordering::Relaxed);
            while !producer_release.load(Ordering::Relaxed) {
                thread::yield_now();
            }
            earlier.exclude();
            (first_producer, second_producer)
        });

        let violated = minted.load(Ordering::Relaxed)
            && matches!(
                crate::atomic_core::frontier_without_certification_for_negative_control(
                    &mut first_consumer,
                )
                .expect("weakened frontier"),
                OrderedFrontierV1::Idle
            )
            && second_consumer.pop_complete().is_ok();
        release.store(true, Ordering::Relaxed);
        let (first_producer, second_producer) = actor.join().expect("producer actor");
        first_producer.terminal_release();
        second_producer.terminal_release();
        first_consumer.terminal_release();
        second_consumer.terminal_release();
        first_owner.terminal_release();
        second_owner.terminal_release();
        if violated {
            panic!("weakened frontier passed an already-minted earlier receive");
        }
    });
}
