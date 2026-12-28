use crate::allocation_test_support::{
    count_allocations, count_endpoint_normalizations, count_payload_copies,
    record_endpoint_normalization, record_payload_copy,
};
use crate::test_timing::EXACT_DATAGRAM_DELIVERY_WAIT;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const EXACT_DELIVERY_WINDOW: usize = 64;

pub(crate) struct ExactDatagramDeliveryProgress {
    received: Arc<AtomicUsize>,
    sent: usize,
}

impl ExactDatagramDeliveryProgress {
    pub(crate) fn new() -> (Self, Arc<AtomicUsize>) {
        let received = Arc::new(AtomicUsize::new(0));
        (
            Self {
                received: Arc::clone(&received),
                sent: 0,
            },
            received,
        )
    }

    pub(crate) fn record_receive(received: &AtomicUsize, count: usize) {
        received.store(count, Ordering::Release);
    }

    pub(crate) fn record_send(&mut self) {
        self.sent += 1;
        let deadline = Instant::now() + EXACT_DATAGRAM_DELIVERY_WAIT;
        loop {
            let received = self.received.load(Ordering::Acquire);
            if self.sent.saturating_sub(received) < EXACT_DELIVERY_WINDOW {
                break;
            }
            assert!(
                Arc::strong_count(&self.received) > 1,
                "exact datagram delivery peer terminated: sent={} received={received}",
                self.sent
            );
            assert!(
                Instant::now() < deadline,
                "exact datagram delivery stalled: sent={} received={received}",
                self.sent
            );
            std::thread::yield_now();
        }
    }
}

#[test]
fn exact_datagram_progress_fails_when_its_receiver_terminates() {
    let (delivery, receiver) = ExactDatagramDeliveryProgress::new();
    drop(receiver);
    let failure = std::panic::catch_unwind(move || {
        let mut delivery = delivery;
        for _ in 0..EXACT_DELIVERY_WINDOW {
            delivery.record_send();
        }
    })
    .expect_err("a vanished receiver cannot leave the test spinning forever");
    let message = failure.downcast_ref::<String>().expect("formatted failure");
    assert_eq!(
        message,
        "exact datagram delivery peer terminated: sent=64 received=0"
    );
}

#[test]
fn nested_payload_copy_scopes_preserve_inner_and_outer_counts() {
    let ((_, inner), outer) = count_payload_copies(|| {
        record_payload_copy();
        let inner = count_payload_copies(record_payload_copy).1;
        record_payload_copy();
        ((), inner)
    });
    assert_eq!(inner, 1);
    assert_eq!(outer, 3);
}

#[test]
fn endpoint_normalization_scope_counts_only_explicit_conversions() {
    let (_, normalizations) = count_endpoint_normalizations(record_endpoint_normalization);
    assert_eq!(normalizations, 1);
}

#[test]
#[doc = "pkthere-allocation-supplement|allocation-counter-unwind-restoration-v1"]
fn allocation_scope_restores_tracking_after_unwind() {
    let panic = std::panic::catch_unwind(|| {
        count_allocations(|| panic!("injected allocation scope panic"));
    });
    assert!(panic.is_err());
    let (_, allocations) = count_allocations(|| ());
    assert_eq!(allocations, 0);
}

#[test]
fn payload_copy_scope_restores_tracking_after_unwind() {
    let panic = std::panic::catch_unwind(|| {
        count_payload_copies(|| {
            record_payload_copy();
            panic!("injected payload scope panic");
        });
    });
    assert!(panic.is_err());
    record_payload_copy();
    let (_, copies) = count_payload_copies(|| ());
    assert_eq!(copies, 0);
}
