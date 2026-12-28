use super::{DeferredSpscPushErrorV1, deferred_spsc_owned_v1, deferred_spsc_v1};
use crate::allocation_test_support::count_allocations;
use crate::atomic_core::deferred_spsc::reset_spsc_abandonments_for_test;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn full_returns_the_exact_unpublished_item() {
    let (mut producer, mut consumer) = deferred_spsc_v1::<String, 1>().expect("queue");
    producer.try_push("first".to_owned()).expect("first");
    let returned = producer.try_push("second".to_owned()).unwrap_err();
    assert!(matches!(returned, DeferredSpscPushErrorV1::Full(value) if value == "second"));
    assert_eq!(consumer.try_pop().expect("pop").as_deref(), Some("first"));
    producer.terminal_release();
    consumer.close();
}

#[test]
fn independent_queues_do_not_share_cursor_state() {
    let (mut first_tx, mut first_rx) = deferred_spsc_v1::<u8, 2>().expect("first");
    let (mut second_tx, mut second_rx) = deferred_spsc_v1::<u8, 2>().expect("second");
    first_tx.try_push(1).expect("first push");
    second_tx.try_push(2).expect("second push");
    assert_eq!(second_rx.try_pop().expect("second pop"), Some(2));
    assert_eq!(first_rx.try_pop().expect("first pop"), Some(1));
    first_tx.terminal_release();
    first_rx.close();
    second_tx.terminal_release();
    second_rx.close();
}

#[test]
#[doc = "pkthere-miri|Deferred SPSC queued-value teardown|pkthere|--bin|pkthere|atomic_core::deferred_spsc_tests::teardown_drops_each_queued_value_exactly_once"]
fn teardown_drops_each_queued_value_exactly_once() {
    #[must_use]
    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let (mut producer, consumer) = deferred_spsc_v1::<DropCounter, 2>().expect("queue");
    assert!(producer.try_push(DropCounter(Arc::clone(&drops))).is_ok());
    assert!(producer.try_push(DropCounter(Arc::clone(&drops))).is_ok());
    producer.terminal_release();
    consumer.close();
    assert_eq!(drops.load(Ordering::Relaxed), 2);
}

#[test]
#[doc = "pkthere-miri|Retained Deferred SPSC core owner releases producer consumer queued storage and core anchors exactly once|pkthere|--bin|pkthere|atomic_core::deferred_spsc_tests::retained_core_owner_prevents_endpoint_drop_from_finalizing_queued_values"]
fn retained_core_owner_prevents_endpoint_drop_from_finalizing_queued_values() {
    #[must_use]
    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let (owner, mut producer, consumer) = deferred_spsc_owned_v1::<DropCounter, 1>()
        .expect("owned queue")
        .into_parts();
    assert!(producer.try_push(DropCounter(Arc::clone(&drops))).is_ok());
    producer.terminal_release();
    consumer.close();
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    owner.terminal_release();
    assert_eq!(drops.load(Ordering::Relaxed), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-spsc-deferredspsccoreowner-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-spsc-deferredspscproducer-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-spsc-deferredspscconsumer-drop|drop"]
fn armed_spsc_drop_is_allocation_free_fixed_evidence_and_retains_storage() {
    reset_spsc_abandonments_for_test();
    let (owner, producer, consumer): (
        super::DeferredSpscCoreOwnerV1<u8, 1>,
        super::DeferredSpscProducerV1<u8, 1>,
        super::DeferredSpscConsumerV1<u8, 1>,
    ) = deferred_spsc_owned_v1::<u8, 1>()
        .expect("owned queue")
        .into_parts();
    let ((), allocations) = count_allocations(|| {
        drop(producer);
        drop(consumer);
        drop(owner);
    });
    assert_eq!(allocations, 0);
    assert_eq!(
        super::deferred_spsc::spsc_abandonments_for_test(),
        [0, 1, 1, 1]
    );
}

#[test]
fn endpoint_closure_consumes_every_callable_capability_before_owner_retirement() {
    let (owner, producer, consumer) = deferred_spsc_owned_v1::<u8, 1>()
        .expect("owned queue")
        .into_parts();
    producer.terminal_release();
    consumer.close();
    owner.terminal_release();
}
