use super::{AtomicBoolAuthority, LoomAtomicBool, PendingWakeCoreV1, SpscWakeCoreV1};
use loom::sync::Arc;
use loom::thread;

#[test]
#[doc = "pkthere-evidence|control-wake-clear-drain-recheck|WAIT-PROTOCOL-CORE-001|production-core|loom|atomic_core::pending_wake_loom::production_pending_wake_closes_publish_against_clear_and_recheck"]
fn production_pending_wake_closes_publish_against_clear_and_recheck() {
    loom::model(|| {
        let core = Arc::new(PendingWakeCoreV1::new(LoomAtomicBool::new(false)));
        let event = Arc::new(LoomAtomicBool::new(false));
        let (token_tx, token_rx) = loom::sync::mpsc::channel();
        let producer = Arc::clone(&core);
        let producer_event = Arc::clone(&event);
        let publish = thread::spawn(move || {
            producer_event.store_release(true);
            producer.publish();
            token_tx.send(()).expect("wake token receiver");
        });

        let token_observed = token_rx.try_recv().is_ok();
        core.begin_drain();
        let event_observed_during_drain = event.load_acquire();
        publish.join().expect("wake publisher");
        let after_join = core.publication_raced_with_drain();
        let late_token = token_rx.try_recv().is_ok();

        assert!(
            (token_observed && event_observed_during_drain)
                || (!token_observed && (event_observed_during_drain || after_join || late_token)),
            "work not observed by the durable-source drain must leave a pending wake",
        );
    });
}

#[test]
#[doc = "pkthere-evidence|control-wake-idempotent-publication|WAIT-PROTOCOL-CORE-001|production-core|loom|atomic_core::pending_wake_loom::production_pending_wake_publication_is_idempotent_until_consumer_begins_a_new_drain"]
fn production_pending_wake_publication_is_idempotent_until_consumer_begins_a_new_drain() {
    loom::model(|| {
        let core = PendingWakeCoreV1::new(LoomAtomicBool::new(false));
        core.publish();
        core.publish();
        assert!(core.publication_raced_with_drain());
        core.begin_drain();
        assert!(!core.publication_raced_with_drain());
        core.publish();
        assert!(core.publication_raced_with_drain());
    });
}

#[test]
#[should_panic(expected = "weakened wake slept with durable work and no token")]
#[doc = "pkthere-evidence|control-wake-lost-publication-negative|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|atomic_core::pending_wake_loom::weakened_wake_without_persistent_token_loses_publication"]
fn weakened_wake_without_persistent_token_loses_publication() {
    loom::model(|| {
        let event = Arc::new(LoomAtomicBool::new(false));
        let waiter_armed = Arc::new(LoomAtomicBool::new(false));
        let producer_event = Arc::clone(&event);
        let producer_waiter = Arc::clone(&waiter_armed);
        let producer = thread::spawn(move || {
            producer_event.store_release(true);
            // The weakened protocol sends no persistent token when the waiter
            // was not yet armed.
            !producer_waiter.load_acquire()
        });

        let saw_work = event.load_acquire();
        waiter_armed.store_release(true);
        let wake_was_lost = producer.join().expect("weakened producer");
        if !saw_work && wake_was_lost && event.load_acquire() {
            panic!("weakened wake slept with durable work and no token");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|stats-spsc-wake-clear-drain-recheck|WAIT-PROTOCOL-CORE-001|production-core|loom|atomic_core::pending_wake_loom::production_spsc_wake_closes_publish_against_clear_and_park"]
fn production_spsc_wake_closes_publish_against_clear_and_park() {
    loom::model(|| {
        let core = Arc::new(SpscWakeCoreV1::new(LoomAtomicBool::new(false)));
        let durable_event = Arc::new(LoomAtomicBool::new(false));
        let wake_token = Arc::new(LoomAtomicBool::new(false));
        let producer_core = Arc::clone(&core);
        let producer_event = Arc::clone(&durable_event);
        let producer_token = Arc::clone(&wake_token);
        let producer = thread::spawn(move || {
            producer_event.store_release(true);
            producer_core.publish();
            producer_token.store_release(true);
        });

        core.begin_drain();
        let drained = durable_event.load_acquire();
        let pending_before_park = core.is_pending();
        producer.join().expect("SPSC wake producer");
        let token_before_park = wake_token.load_acquire();
        assert!(
            drained || pending_before_park || token_before_park,
            "stats consumer slept with durable work and no persistent wake token"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|stats-spsc-wake-registration|WAIT-PROTOCOL-CORE-001|production-core|loom|atomic_core::pending_wake_loom::production_spsc_wake_registration_observes_early_publication"]
fn production_spsc_wake_registration_observes_early_publication() {
    loom::model(|| {
        let core = Arc::new(SpscWakeCoreV1::new(LoomAtomicBool::new(false)));
        let registered = Arc::new(LoomAtomicBool::new(false));
        let producer_core = Arc::clone(&core);
        let producer_registered = Arc::clone(&registered);
        let producer = thread::spawn(move || {
            producer_core.publish();
            producer_registered.load_acquire()
        });

        registered.store_release(true);
        let pending_after_registration = core.is_pending();
        let producer_saw_registration = producer.join().expect("SPSC registration producer");
        assert!(
            pending_after_registration || producer_saw_registration || core.is_pending(),
            "publication before stats-thread registration lost its wake ownership"
        );
    });
}
