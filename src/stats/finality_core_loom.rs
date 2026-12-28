#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::atomic_core::{
    LoomAtomicU8, LoomAtomicU64, StatsPublicationOrderError, deferred_spsc_v1,
};
use crate::stats::finality_core::{
    AcceptedStatsPublicationV1, ProducerLifecycle, QueuedStatsPublicationV1, StatsFinalityError,
    StatsFinalityV1, StatsPublicationV1,
};
use loom::sync::Arc;
use loom::thread;

const QUEUE_CAPACITY: usize = 2;

fn fabricate_generation_for_weakened_control<Delta>(marker: &mut StatsPublicationV1<Delta>) {
    marker.generation = marker.generation.wrapping_add(1);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TinyDelta(u8);

type LoomFinality = StatsFinalityV1<LoomAtomicU8, LoomAtomicU64>;

fn core() -> LoomFinality {
    StatsFinalityV1::new(
        LoomAtomicU8::new(ProducerLifecycle::Unclaimed as u8),
        LoomAtomicU64::new(0),
        LoomAtomicU64::new(0),
        LoomAtomicU64::new(0),
        LoomAtomicU64::new(0),
    )
}

#[test]
#[doc = "pkthere-evidence|stats-finality-fifo-marker|STATS-FINALITY-001|production-core|loom|stats::finality_core_loom::production_stats_core_acknowledges_only_a_fifo_marker_after_its_delta"]
fn production_stats_core_acknowledges_only_a_fifo_marker_after_its_delta() {
    loom::model(|| {
        let core = Arc::new(core());
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, QUEUE_CAPACITY>().expect("queue");
        let mut progress = core.claim(&producer).expect("claim producer");

        let producer_core = Arc::clone(&core);
        let publish = thread::spawn(move || {
            assert!(matches!(
                producer_core.queue_publication(
                    &mut producer,
                    &mut progress,
                    StatsPublicationV1::delta(1, TinyDelta(7)),
                ),
                QueuedStatsPublicationV1::Queued(_)
            ));
            let sealing = producer_core
                .sealing_request_for_test()
                .begin()
                .expect("begin sealing");
            assert!(matches!(
                sealing.queue_flush_marker(&mut producer, &mut progress, 1),
                QueuedStatsPublicationV1::Queued(_)
            ));
            sealing.finish().expect("finish sealing");
            producer.terminal_release();
        });

        let consumer_core = Arc::clone(&core);
        let consume = thread::spawn(move || {
            let mut last_sequence = 0;
            let mut delta = false;
            let mut marker = false;
            while !marker {
                match consumer_core
                    .accept_next(&mut consumer, &mut last_sequence)
                    .expect("accept publication")
                {
                    Some(AcceptedStatsPublicationV1::Delta(TinyDelta(7))) => delta = true,
                    Some(AcceptedStatsPublicationV1::FlushMarker) => marker = true,
                    None => thread::yield_now(),
                    Some(AcceptedStatsPublicationV1::Delta(other)) => {
                        panic!("unexpected delta {other:?}")
                    }
                }
            }
            consumer.close();
            (delta, last_sequence)
        });

        publish.join().expect("producer actor");
        let (delta, last_sequence) = consume.join().expect("consumer actor");
        assert!(delta);
        assert_eq!(last_sequence, 1);
        assert!(core.acknowledged().expect("final acknowledgement"));
    });
}

#[test]
#[doc = "pkthere-evidence|stats-finality-queue-full|STATS-FINALITY-001|production-core|loom|stats::finality_core_loom::production_stats_core_queue_full_returns_owned_delta_for_exact_retry"]
fn production_stats_core_queue_full_returns_owned_delta_for_exact_retry() {
    loom::model(|| {
        let core = core();
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let mut progress = core.claim(&producer).expect("claim producer");
        assert!(matches!(
            core.queue_publication(
                &mut producer,
                &mut progress,
                StatsPublicationV1::delta(1, TinyDelta(5)),
            ),
            QueuedStatsPublicationV1::Queued(_)
        ));
        let QueuedStatsPublicationV1::Returned(retained) = core.queue_publication(
            &mut producer,
            &mut progress,
            StatsPublicationV1::delta(2, TinyDelta(9)),
        ) else {
            panic!("full queue must return the exact publication");
        };
        assert_eq!((retained.sequence, retained.delta), (2, TinyDelta(9)));
        assert_eq!(
            progress.next_sequence(),
            2,
            "full publication must not advance progress"
        );
        assert_eq!(progress.last_queued_sequence(), 1);

        let mut last_sequence = 0;
        assert!(matches!(
            core.accept_next(&mut consumer, &mut last_sequence)
                .expect("first delta"),
            Some(AcceptedStatsPublicationV1::Delta(TinyDelta(5)))
        ));
        assert!(matches!(
            core.queue_publication(&mut producer, &mut progress, retained),
            QueuedStatsPublicationV1::Queued(_)
        ));
        assert_eq!(progress.next_sequence(), 3);
        assert!(matches!(
            core.accept_next(&mut consumer, &mut last_sequence)
                .expect("retained delta"),
            Some(AcceptedStatsPublicationV1::Delta(TinyDelta(9)))
        ));
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-spsc-overlap|STATS-FINALITY-001|production-core|loom|stats::finality_core_loom::production_stats_spsc_publication_and_consumption_overlap_without_lost_delta"]
fn production_stats_spsc_publication_and_consumption_overlap_without_lost_delta() {
    loom::model(|| {
        let core = Arc::new(core());
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let mut progress = core.claim(&producer).expect("claim producer");
        let publishing_core = Arc::clone(&core);
        let publish = thread::spawn(move || {
            let queued = publishing_core.queue_publication(
                &mut producer,
                &mut progress,
                StatsPublicationV1::delta(1, TinyDelta(13)),
            );
            producer.terminal_release();
            queued
        });
        let consuming_core = Arc::clone(&core);
        let consume = thread::spawn(move || {
            let mut last_sequence = 0;
            loop {
                if let Some(publication) = consuming_core
                    .accept_next(&mut consumer, &mut last_sequence)
                    .expect("consume")
                {
                    consumer.close();
                    break (publication, last_sequence);
                }
                thread::yield_now();
            }
        });
        assert!(matches!(
            publish.join().expect("publish actor"),
            QueuedStatsPublicationV1::Queued(_)
        ));
        assert_eq!(
            consume.join().expect("consume actor"),
            (AcceptedStatsPublicationV1::Delta(TinyDelta(13)), 1)
        );
    });
}

#[test]
#[doc = "pkthere-evidence|stats-finality-abandonment|STATS-FINALITY-001|production-core|loom|stats::finality_core_loom::production_stats_core_sealing_and_abandonment_have_one_terminal_owner"]
fn production_stats_core_sealing_and_abandonment_have_one_terminal_owner() {
    loom::model(|| {
        let core = Arc::new(core());
        let (producer, consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let progress = core.claim(&producer).expect("claim producer");
        assert_eq!(progress.next_sequence(), 1);
        let sealing_core = Arc::clone(&core);
        let sealing = thread::spawn(move || {
            let sealing = sealing_core.sealing_request_for_test().begin()?;
            thread::yield_now();
            sealing.abandon().map(|_| ())
        });
        let abandon_core = Arc::clone(&core);
        let abandon = thread::spawn(move || abandon_core.abandon());

        let first = sealing.join().expect("sealing actor");
        let second = abandon.join().expect("abandon actor");
        assert!(first.is_ok() || second.is_ok());
        assert_eq!(core.lifecycle(), Ok(ProducerLifecycle::Abandoned));
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[doc = "pkthere-evidence|stats-finality-marker-order|STA-001|production-core|loom|stats::finality_core_loom::production_stats_core_rejects_marker_before_required_delta"]
fn production_stats_core_rejects_marker_before_required_delta() {
    loom::model(|| {
        let core = Arc::new(core());
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let mut progress = core.claim(&producer).expect("claim producer");
        let sealing = core
            .sealing_request_for_test()
            .begin()
            .expect("begin sealing");
        assert!(matches!(
            sealing.queue_flush_marker(&mut producer, &mut progress, 1),
            QueuedStatsPublicationV1::Queued(_)
        ));
        let marker_core = Arc::clone(&core);
        let marker = thread::spawn(move || {
            let mut last_sequence = 0;
            let accepted = marker_core.accept_next(&mut consumer, &mut last_sequence);
            consumer.close();
            accepted
        });
        let observer_core = Arc::clone(&core);
        let observer = thread::spawn(move || observer_core.lifecycle());
        assert_eq!(
            marker.join().expect("marker actor"),
            Err(StatsFinalityError::PublicationOrder(
                StatsPublicationOrderError::MarkerBeforeDelta
            ))
        );
        assert_eq!(
            observer.join().expect("lifecycle observer"),
            Ok(ProducerLifecycle::Sealing)
        );
        drop(sealing);
        producer.terminal_release();
    });
}

#[test]
#[should_panic(expected = "weakened stats marker omitted its required delta")]
#[doc = "pkthere-evidence|stats-finality-marker-sequence-weakened|STA-001|negative-control|loom|stats::finality_core_loom::weakened_stats_marker_declares_zero_required_delta"]
fn weakened_stats_marker_declares_zero_required_delta() {
    loom::model(|| {
        let core = core();
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().unwrap();
        let mut progress = core.claim(&producer).unwrap();
        let sealing = core.sealing_request_for_test().begin().unwrap();
        assert!(matches!(
            sealing.queue_flush_marker(&mut producer, &mut progress, 0),
            QueuedStatsPublicationV1::Queued(_)
        ));
        let mut last_sequence = 0;
        assert!(
            matches!(
                core.accept_next(&mut consumer, &mut last_sequence),
                Err(StatsFinalityError::PublicationOrder(
                    StatsPublicationOrderError::MarkerBeforeDelta
                ))
            ),
            "weakened stats marker omitted its required delta"
        );
    });
}

#[test]
#[should_panic(expected = "wrong finality owner must reject the marker")]
#[doc = "pkthere-evidence|stats-finality-wrong-owner-weakened|STATS-FINALITY-001|negative-control|loom|stats::finality_core_loom::weakened_stats_marker_wrong_owner_cannot_be_accepted"]
fn weakened_stats_marker_wrong_owner_cannot_be_accepted() {
    loom::model(|| {
        let owner = core();
        let foreign = core();
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let mut progress = owner.claim(&producer).expect("claim owner");
        let foreign_progress = foreign.claim(&producer).expect("claim foreign");
        assert_eq!(foreign_progress.next_sequence(), 1);
        let sealing = owner
            .sealing_request_for_test()
            .begin()
            .expect("begin owner sealing");
        assert!(matches!(
            sealing.queue_flush_marker(&mut producer, &mut progress, 0),
            QueuedStatsPublicationV1::Queued(_)
        ));
        let mut last_sequence = 0;
        assert!(
            foreign
                .accept_next(&mut consumer, &mut last_sequence)
                .expect("wrong finality owner must reject the marker")
                .is_some()
        );
    });
}

#[test]
#[should_panic(expected = "foreign producer must not receive the marker")]
#[doc = "pkthere-evidence|stats-finality-wrong-producer-weakened|STATS-FINALITY-001|negative-control|loom|stats::finality_core_loom::weakened_stats_marker_cannot_be_queued_to_a_foreign_producer"]
fn weakened_stats_marker_cannot_be_queued_to_a_foreign_producer() {
    loom::model(|| {
        let core = core();
        let (owner_producer, _owner_consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("owner queue");
        let (mut foreign_producer, _foreign_consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("foreign queue");
        let mut progress = core.claim(&owner_producer).expect("claim exact producer");
        let sealing = core
            .sealing_request_for_test()
            .begin()
            .expect("begin sealing");
        assert!(
            matches!(
                sealing.queue_flush_marker(&mut foreign_producer, &mut progress, 0),
                QueuedStatsPublicationV1::Queued(_)
            ),
            "foreign producer must not receive the marker"
        );
    });
}

#[test]
#[should_panic(expected = "fabricated generation must never queue")]
#[doc = "pkthere-evidence|stats-finality-fabricated-generation-weakened|STATS-FINALITY-001|negative-control|loom|stats::finality_core_loom::weakened_stats_marker_fabricated_generation_cannot_be_queued"]
fn weakened_stats_marker_fabricated_generation_cannot_be_queued() {
    loom::model(|| {
        let core = core();
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("queue");
        let mut progress = core.claim(&producer).expect("claim producer");
        assert!(matches!(
            core.queue_publication(
                &mut producer,
                &mut progress,
                StatsPublicationV1::delta(1, TinyDelta(1))
            ),
            QueuedStatsPublicationV1::Queued(_)
        ));
        let sealing = core
            .sealing_request_for_test()
            .begin()
            .expect("begin sealing");
        let QueuedStatsPublicationV1::Returned(mut marker) =
            sealing.queue_flush_marker(&mut producer, &mut progress, 1)
        else {
            panic!("full queue must return marker authority");
        };
        fabricate_generation_for_weakened_control(&mut marker);
        let mut last_sequence = 0;
        assert!(
            core.accept_next(&mut consumer, &mut last_sequence)
                .expect("consume delta")
                .is_some()
        );
        assert!(
            matches!(
                sealing.queue_publication(&mut producer, &mut progress, marker),
                QueuedStatsPublicationV1::Queued(_)
            ),
            "fabricated generation must never queue"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|stats-publication-progress-owner|STATS-FINALITY-001|production-core|loom|stats::finality_core_loom::publication_progress_is_bound_to_the_claimed_producer_before_push"]
fn publication_progress_is_bound_to_the_claimed_producer_before_push() {
    loom::model(|| {
        let owner = core();
        let foreign = core();
        let (mut producer, mut consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("owner queue");
        let (other_producer, other_consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("foreign queue");
        let mut progress = owner.claim(&producer).expect("claim owner");
        let mut wrong_progress = foreign.claim(&other_producer).expect("claim foreign");
        let QueuedStatsPublicationV1::Returned(publication) = owner.queue_publication(
            &mut producer,
            &mut wrong_progress,
            StatsPublicationV1::delta(1, TinyDelta(7)),
        ) else {
            panic!("foreign progress must be rejected before publication");
        };
        assert_eq!(progress.next_sequence(), 1);
        assert_eq!(wrong_progress.next_sequence(), 1);
        let mut last_sequence = 0;
        assert!(
            owner
                .accept_next(&mut consumer, &mut last_sequence)
                .expect("empty queue")
                .is_none()
        );
        let QueuedStatsPublicationV1::Queued(receipt) =
            owner.queue_publication(&mut producer, &mut progress, publication)
        else {
            panic!("exact progress queues publication");
        };
        assert_eq!(
            progress.next_sequence(),
            2,
            "progress is committed before receipt exists"
        );
        receipt.terminalize();
        producer.terminal_release();
        other_producer.terminal_release();
        consumer.close();
        other_consumer.close();
    });
}

#[test]
#[should_panic(expected = "foreign progress must never certify queue publication")]
#[doc = "pkthere-evidence|stats-publication-progress-owner-weakened|STATS-FINALITY-001|negative-control|loom|stats::finality_core_loom::weakened_publication_progress_pairs_a_foreign_owner"]
fn weakened_publication_progress_pairs_a_foreign_owner() {
    loom::model(|| {
        let owner = core();
        let foreign = core();
        let (mut producer, _consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("owner queue");
        let (other_producer, _other_consumer) =
            deferred_spsc_v1::<StatsPublicationV1<TinyDelta>, 1>().expect("foreign queue");
        let _progress = owner.claim(&producer).expect("claim owner");
        let mut wrong_progress = foreign.claim(&other_producer).expect("claim foreign");
        assert!(
            matches!(
                owner.queue_publication(
                    &mut producer,
                    &mut wrong_progress,
                    StatsPublicationV1::delta(1, TinyDelta(7))
                ),
                QueuedStatsPublicationV1::Queued(_)
            ),
            "foreign progress must never certify queue publication"
        );
    });
}
