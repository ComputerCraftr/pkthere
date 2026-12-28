use super::{
    DeferredSpscPushErrorV1, FreeDiagnosticDetailV1, QueuedDiagnosticDetailV1,
    ReturnedDiagnosticDetailV1, deferred_spsc_cancellable_v1, deferred_spsc_v1,
};
use crate::atomic_core::deferred_spsc::deferred_spsc_at_cursor_for_test;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;

#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
struct LoomQueuedDropV1(Arc<AtomicU64>);

impl Drop for LoomQueuedDropV1 {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-release-acquire|DIAGNOSTIC-SPSC-LATENCY-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_release_acquire_publishes_exact_value"]
fn production_deferred_spsc_release_acquire_publishes_exact_value() {
    loom::model(|| {
        let (mut producer, mut consumer) = deferred_spsc_v1::<u64, 1>().expect("queue");
        let publish = thread::spawn(move || {
            let result = producer.try_push(41);
            producer.terminal_release();
            result
        });
        let consume = thread::spawn(move || {
            loop {
                if let Some(value) = consumer.try_pop().expect("consume") {
                    consumer.close();
                    return value;
                }
                if consumer.producer_is_closed() {
                    let value = consumer
                        .try_pop()
                        .expect("final consume")
                        .expect("published value remains visible after producer close");
                    consumer.close();
                    return value;
                }
                thread::yield_now();
            }
        });

        publish.join().expect("producer").expect("publish");
        assert_eq!(consume.join().expect("consumer"), 41);
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-full-return|DIAGNOSTIC-SPSC-LATENCY-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_full_returns_exact_unpublished_item"]
fn production_deferred_spsc_full_returns_exact_unpublished_item() {
    loom::model(|| {
        let (mut producer, mut consumer) = deferred_spsc_v1::<u64, 1>().expect("queue");
        producer.try_push(7).expect("first value");
        assert!(matches!(
            producer.try_push(11),
            Err(DeferredSpscPushErrorV1::Full(11))
        ));
        assert_eq!(consumer.try_pop().expect("consume"), Some(7));
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-wraparound|DIAGNOSTIC-SPSC-LATENCY-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_wraparound_preserves_fifo_ownership"]
fn production_deferred_spsc_wraparound_preserves_fifo_ownership() {
    loom::model(|| {
        let (mut producer, mut consumer) = deferred_spsc_v1::<u64, 2>().expect("queue");
        producer.try_push(1).expect("first");
        producer.try_push(2).expect("second");
        assert_eq!(consumer.try_pop().expect("first consume"), Some(1));
        producer.try_push(3).expect("wrapped third");
        assert_eq!(consumer.try_pop().expect("second consume"), Some(2));
        assert_eq!(consumer.try_pop().expect("third consume"), Some(3));
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-consumer-teardown|DEFERRED-PUBLICATION-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_consumer_teardown_returns_owned_item"]
fn production_deferred_spsc_consumer_teardown_returns_owned_item() {
    loom::model(|| {
        let (mut producer, consumer) = deferred_spsc_v1::<u64, 1>().expect("queue");
        consumer.close();
        assert!(matches!(
            producer.try_push(19),
            Err(DeferredSpscPushErrorV1::ConsumerClosed(19))
        ));
        producer.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-retained-core-terminal-release|DEFERRED-PUBLICATION-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_retained_core_retires_queued_storage_after_both_endpoints"]
fn production_deferred_spsc_retained_core_retires_queued_storage_after_both_endpoints() {
    loom::model(|| {
        let drops = Arc::new(AtomicU64::new(0));
        let (owner, mut producer, consumer) =
            super::deferred_spsc_owned_v1::<LoomQueuedDropV1, 1>()
                .expect("owned queue")
                .into_parts();
        producer
            .try_push(LoomQueuedDropV1(Arc::clone(&drops)))
            .expect("publish retained value");
        producer.terminal_release();
        consumer.close();
        assert_eq!(drops.load(Ordering::Acquire), 0);
        owner.terminal_release();
        assert_eq!(drops.load(Ordering::Acquire), 1);
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-independent-workers|DEFERRED-PUBLICATION-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_worker_queues_have_independent_ownership"]
fn production_deferred_spsc_worker_queues_have_independent_ownership() {
    loom::model(|| {
        let (mut first_tx, mut first_rx) = deferred_spsc_v1::<u64, 1>().expect("first");
        let (mut second_tx, mut second_rx) = deferred_spsc_v1::<u64, 1>().expect("second");
        let first = thread::spawn(move || {
            let result = first_tx.try_push(23);
            first_tx.terminal_release();
            result
        });
        let second = thread::spawn(move || {
            let result = second_tx.try_push(29);
            second_tx.terminal_release();
            result
        });
        first.join().expect("first producer").expect("first push");
        second
            .join()
            .expect("second producer")
            .expect("second push");
        assert_eq!(first_rx.try_pop().expect("first pop"), Some(23));
        assert_eq!(second_rx.try_pop().expect("second pop"), Some(29));
        first_rx.close();
        second_rx.close();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-detail-consuming-return|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_detail_return_has_one_consuming_owner"]
fn production_deferred_spsc_detail_return_has_one_consuming_owner() {
    loom::model(|| {
        let (mut outbound, mut inbound) =
            deferred_spsc_v1::<QueuedDiagnosticDetailV1, 1>().expect("outbound");
        let (mut returned, mut reclaim) =
            deferred_spsc_v1::<ReturnedDiagnosticDetailV1, 1>().expect("return");
        let producer = thread::spawn(move || {
            assert!(
                outbound
                    .try_push(FreeDiagnosticDetailV1::new().capture(&[37]))
                    .is_ok(),
                "queue detail"
            );
            loop {
                if let Some(detail) = reclaim.try_pop().expect("reclaim detail") {
                    outbound.terminal_release();
                    reclaim.close();
                    break Some(detail);
                }
                thread::yield_now();
            }
        });
        let consumer = thread::spawn(move || {
            let detail = loop {
                if let Some(detail) = inbound.try_pop().expect("consume detail") {
                    break detail;
                }
                thread::yield_now();
            };
            assert!(
                returned.try_push(detail.consume().return_cleared()).is_ok(),
                "return detail"
            );
            returned.terminal_release();
            inbound.close();
        });
        consumer.join().expect("consumer");
        let detail = producer
            .join()
            .expect("producer")
            .expect("returned detail")
            .free();
        assert!(detail.is_cleared_for_test());
        detail.retire();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-detail-cancel-publication-linearization|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_diagnostic_detail_cancellation_excludes_inflight_publication"]
fn production_diagnostic_detail_cancellation_excludes_inflight_publication() {
    loom::model(|| {
        FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
        let (mut producer, consumer) =
            deferred_spsc_cancellable_v1::<QueuedDiagnosticDetailV1, 1>().expect("detail lane");
        let publishing = thread::spawn(move || {
            let rejected = producer
                .try_push(FreeDiagnosticDetailV1::new().capture(&[31]))
                .err()
                .map(DeferredSpscPushErrorV1::into_value);
            let was_rejected = rejected.is_some();
            producer.terminal_release();
            if let Some(detail) = rejected {
                detail.cancel().retire();
            }
            was_rejected
        });
        let cancelling = thread::spawn(move || {
            consumer.close();
        });
        let rejected = publishing.join().expect("publishing thread");
        cancelling.join().expect("cancelling thread");
        assert_eq!(FreeDiagnosticDetailV1::retirements_for_test(), 1);
        assert_eq!(FreeDiagnosticDetailV1::abandonments_for_test(), 0);
        assert_eq!(
            FreeDiagnosticDetailV1::cancellation_retirements_for_test() + u64::from(rejected),
            1
        );
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-return-cancel-publication-linearization|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_returned_detail_cancellation_consumes_inflight_publication"]
fn production_returned_detail_cancellation_consumes_inflight_publication() {
    loom::model(|| {
        FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
        let (mut producer, consumer) =
            deferred_spsc_cancellable_v1::<ReturnedDiagnosticDetailV1, 1>()
                .expect("returned-detail lane");
        let publishing = thread::spawn(move || {
            let returned = FreeDiagnosticDetailV1::new()
                .capture(&[41])
                .consume()
                .return_cleared();
            let rejected = producer
                .try_push(returned)
                .err()
                .map(DeferredSpscPushErrorV1::into_value);
            let was_rejected = rejected.is_some();
            producer.terminal_release();
            if let Some(detail) = rejected {
                detail.free().retire();
            }
            was_rejected
        });
        let cancelling = thread::spawn(move || {
            consumer.close();
        });
        let rejected = publishing.join().expect("publishing thread");
        cancelling.join().expect("cancelling thread");
        assert_eq!(FreeDiagnosticDetailV1::retirements_for_test(), 1);
        assert_eq!(FreeDiagnosticDetailV1::abandonments_for_test(), 0);
        assert_eq!(
            FreeDiagnosticDetailV1::cancellation_retirements_for_test() + u64::from(rejected),
            1
        );
    });
}

#[test]
#[should_panic(expected = "weakened non-RMW last-owner core missed exact retirement")]
#[doc = "pkthere-evidence|diagnostic-spsc-last-owner-weakened|DIAGNOSTIC-DETAIL-OWNERSHIP-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_non_rmw_last_owner_core_can_miss_exact_retirement"]
fn weakened_non_rmw_last_owner_core_can_miss_exact_retirement() {
    loom::model(|| {
        let retirements = Arc::new(AtomicU64::new(0));
        let (mut producer, consumer) =
            deferred_spsc_v1::<LoomQueuedDropV1, 1>().expect("exact core");
        producer
            .try_push(LoomQueuedDropV1(Arc::clone(&retirements)))
            .expect("publish exact owner");
        let producer = thread::spawn(move || producer.terminal_release_weakened_for_test());
        let consumer = thread::spawn(move || consumer.close_weakened_for_test());
        producer.join().expect("producer terminal");
        consumer.join().expect("consumer terminal");
        assert_eq!(
            retirements.load(Ordering::Acquire),
            1,
            "weakened non-RMW last-owner core missed exact retirement"
        );
    });
}

#[test]
#[should_panic(expected = "weakened close lost the detail cancellation terminal")]
#[doc = "pkthere-evidence|diagnostic-detail-cancel-publication-weakened|DIAGNOSTIC-DETAIL-OWNERSHIP-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_diagnostic_close_does_not_terminalize_inflight_detail"]
fn weakened_diagnostic_close_does_not_terminalize_inflight_detail() {
    loom::model(|| {
        let (mut producer, consumer) =
            deferred_spsc_v1::<QueuedDiagnosticDetailV1, 1>().expect("detail lane");
        let publishing = thread::spawn(move || {
            FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
            let rejected = producer
                .try_push(FreeDiagnosticDetailV1::new().capture(&[37]))
                .err()
                .map(DeferredSpscPushErrorV1::into_value);
            producer.terminal_release();
            if let Some(detail) = rejected {
                detail.cancel().retire();
            }
            FreeDiagnosticDetailV1::retirements_for_test()
        });
        let cancelling = thread::spawn(move || {
            FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
            consumer.close();
            FreeDiagnosticDetailV1::retirements_for_test()
        });
        let published = publishing.join().expect("publishing thread");
        let cancelled = cancelling.join().expect("cancelling thread");
        assert_eq!(
            published + cancelled,
            1,
            "weakened close lost the detail cancellation terminal"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-detail-abandonment-fixed|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_diagnostic_detail_abandonment_retains_the_exact_block"]
fn production_diagnostic_detail_abandonment_retains_the_exact_block() {
    loom::model(|| {
        FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
        let detail = FreeDiagnosticDetailV1::new().capture(&[17]);
        drop(detail);
        assert_eq!(FreeDiagnosticDetailV1::abandonments_for_test(), 1);
        assert_eq!(FreeDiagnosticDetailV1::retirements_for_test(), 0);
    });
}

#[test]
#[should_panic(expected = "weakened normal retirement substituted for abandonment")]
#[doc = "pkthere-evidence|diagnostic-detail-abandonment-weakened|DIAGNOSTIC-DETAIL-OWNERSHIP-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_diagnostic_detail_retirement_substitutes_for_abandonment"]
fn weakened_diagnostic_detail_retirement_substitutes_for_abandonment() {
    loom::model(|| {
        FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
        FreeDiagnosticDetailV1::new().retire();
        assert_eq!(
            FreeDiagnosticDetailV1::abandonments_for_test(),
            1,
            "weakened normal retirement substituted for abandonment"
        );
    });
}

#[test]
#[should_panic(expected = "weakened detail return substituted a foreign owner")]
#[doc = "pkthere-evidence|diagnostic-detail-consuming-return-weakened|DIAGNOSTIC-DETAIL-OWNERSHIP-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_deferred_spsc_detail_return_substitutes_foreign_owner"]
fn weakened_deferred_spsc_detail_return_substitutes_foreign_owner() {
    loom::model(|| {
        let (mut outbound, mut inbound) =
            deferred_spsc_v1::<QueuedDiagnosticDetailV1, 1>().expect("outbound");
        let (mut returned, mut reclaim) =
            deferred_spsc_v1::<QueuedDiagnosticDetailV1, 1>().expect("return");
        let producer = thread::spawn(move || {
            assert!(
                outbound
                    .try_push(FreeDiagnosticDetailV1::new().capture(&[37]))
                    .is_ok(),
                "queue detail"
            );
            let detail = loop {
                if let Some(detail) = reclaim.try_pop().expect("reclaim detail") {
                    break detail;
                }
                thread::yield_now();
            };
            assert_eq!(
                detail.bytes_for_test(),
                &[37],
                "weakened detail return substituted a foreign owner"
            );
            outbound.terminal_release();
            reclaim.close();
        });
        let consumer = thread::spawn(move || {
            let exact = loop {
                if let Some(detail) = inbound.try_pop().expect("consume detail") {
                    break detail;
                }
                thread::yield_now();
            };
            drop(exact);
            assert!(
                returned
                    .try_push(FreeDiagnosticDetailV1::new().capture(&[99]))
                    .is_ok(),
                "return foreign detail"
            );
            returned.terminal_release();
            inbound.close();
        });
        consumer.join().expect("consumer");
        producer.join().expect("producer");
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-detail-rejection-return|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_detail_rejection_returns_exact_owner"]
fn production_deferred_spsc_detail_rejection_returns_exact_owner() {
    loom::model(|| {
        let (mut producer, mut consumer) = deferred_spsc_v1::<_, 1>().expect("queue");
        assert!(
            producer
                .try_push(FreeDiagnosticDetailV1::new().capture(&[41]))
                .is_ok(),
            "first detail"
        );
        let second = FreeDiagnosticDetailV1::new().capture(&[43]);
        let Err(DeferredSpscPushErrorV1::Full(second)) = producer.try_push(second) else {
            panic!("full queue must return the exact detail owner");
        };
        assert_eq!(second.bytes_for_test(), &[43]);
        second.cancel().retire();
        let first = consumer.try_pop().expect("consume").expect("first detail");
        assert_eq!(first.bytes_for_test(), &[41]);
        first.cancel().retire();
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-spsc-cursor-exhaustion|DIAGNOSTIC-SPSC-LATENCY-001|production-core|loom|atomic_core::deferred_spsc_loom::production_deferred_spsc_cursor_exhaustion_returns_exact_item_and_closes_producer"]
fn production_deferred_spsc_cursor_exhaustion_returns_exact_item_and_closes_producer() {
    loom::model(|| {
        let (mut producer, consumer) =
            deferred_spsc_at_cursor_for_test::<u64, 1>(u64::MAX).expect("queue");
        assert!(matches!(
            producer.try_push(53),
            Err(DeferredSpscPushErrorV1::CursorExhausted(53))
        ));
        assert!(matches!(
            producer.try_push(59),
            Err(DeferredSpscPushErrorV1::ConsumerClosed(59))
        ));
        producer.terminal_release();
        consumer.close();
    });
}

#[test]
#[should_panic(expected = "weakened SPSC publication exposed stale slot data")]
#[doc = "pkthere-evidence|diagnostic-spsc-weakened-ordering|DIAGNOSTIC-SPSC-LATENCY-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_diagnostic_spsc_without_release_acquire_exposes_stale_data"]
fn weakened_diagnostic_spsc_without_release_acquire_exposes_stale_data() {
    loom::model(|| {
        let value = Arc::new(AtomicU64::new(0));
        let published = Arc::new(AtomicBool::new(false));
        let producer_value = Arc::clone(&value);
        let producer_published = Arc::clone(&published);
        let producer = thread::spawn(move || {
            producer_value.store(47, Ordering::Relaxed);
            producer_published.store(true, Ordering::Relaxed);
        });
        let consumer_value = Arc::clone(&value);
        let consumer_published = Arc::clone(&published);
        let consumer = thread::spawn(move || {
            if consumer_published.load(Ordering::Relaxed)
                && consumer_value.load(Ordering::Relaxed) != 47
            {
                panic!("weakened SPSC publication exposed stale slot data");
            }
        });
        producer.join().expect("producer");
        consumer.join().expect("consumer");
    });
}

#[test]
#[should_panic(expected = "weakened copied SPSC producer lost one accepted item")]
#[doc = "pkthere-evidence|diagnostic-spsc-weakened-producer-copy|DEFERRED-PUBLICATION-OWNERSHIP-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_diagnostic_spsc_copied_producer_capability_loses_ownership"]
fn weakened_diagnostic_spsc_copied_producer_capability_loses_ownership() {
    loom::model(|| {
        let shared_head = Arc::new(AtomicU64::new(0));
        let accepted = Arc::new(AtomicU64::new(0));
        let first_head = Arc::clone(&shared_head);
        let first_accepted = Arc::clone(&accepted);
        let first = thread::spawn(move || {
            let observed = first_head.load(Ordering::Acquire);
            first_accepted.fetch_add(1, Ordering::Relaxed);
            first_head.store(observed + 1, Ordering::Release);
        });
        let second_head = Arc::clone(&shared_head);
        let second_accepted = Arc::clone(&accepted);
        let second = thread::spawn(move || {
            let observed = second_head.load(Ordering::Acquire);
            second_accepted.fetch_add(1, Ordering::Relaxed);
            second_head.store(observed + 1, Ordering::Release);
        });
        first.join().expect("first producer");
        second.join().expect("second producer");
        if accepted.load(Ordering::Acquire) == 2 && shared_head.load(Ordering::Acquire) != 2 {
            panic!("weakened copied SPSC producer lost one accepted item");
        }
    });
}

#[test]
#[should_panic(expected = "weakened diagnostic detail reached two terminal owners")]
#[doc = "pkthere-evidence|diagnostic-detail-weakened-return|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|atomic_core::deferred_spsc_loom::weakened_diagnostic_detail_return_without_cas_duplicates_ownership"]
fn weakened_diagnostic_detail_return_without_cas_duplicates_ownership() {
    loom::model(|| {
        let terminal = Arc::new(AtomicU64::new(0));
        let first_terminal = Arc::clone(&terminal);
        let first = thread::spawn(move || {
            first_terminal.fetch_add(1, Ordering::AcqRel);
        });
        let second_terminal = Arc::clone(&terminal);
        let second = thread::spawn(move || {
            second_terminal.fetch_add(1, Ordering::AcqRel);
        });
        first.join().expect("first owner");
        second.join().expect("second owner");
        if terminal.load(Ordering::Acquire) != 1 {
            panic!("weakened diagnostic detail reached two terminal owners");
        }
    });
}
