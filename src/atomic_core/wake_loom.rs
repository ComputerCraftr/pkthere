use super::{WakePublicationV1, clear_wake_pending, publish_wake_generation, wake_drain_is_stable};
use crate::atomic_core::publication_control::weakened_finish_detached_wake_for_loom;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
#[doc = "pkthere-evidence|wake-publication-clear-recheck|WAKE-PROTOCOL-001|production-core|loom|atomic_core::wake_loom::primitive_wake_pending_clear_requires_authoritative_recheck"]
fn primitive_wake_pending_clear_requires_authoritative_recheck() {
    loom::model(|| {
        let wake_state = Arc::new(AtomicU64::new(1));
        let producer_state = Arc::clone(&wake_state);
        let producer = thread::spawn(move || {
            let publication = publish_wake_generation(&*producer_state).expect("publish");
            match publication {
                WakePublicationV1::Coalesced => {}
                WakePublicationV1::Owner(owner) => owner.bind_modeled_send(true).terminalize(),
            }
        });
        let consumer_state = Arc::clone(&wake_state);
        let consumer = thread::spawn(move || {
            let observed_before_clear = consumer_state.load(Ordering::Acquire);
            let cleared_generation = clear_wake_pending(&*consumer_state);
            (
                observed_before_clear,
                wake_drain_is_stable(&*consumer_state, cleared_generation),
            )
        });

        producer.join().unwrap();
        let (observed_before_clear, stable) = consumer.join().unwrap();
        if observed_before_clear & 2 != 0 {
            assert!(!stable, "active publication ownership cannot be drained");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|wake-publication-owner-finality|WAKE-PROTOCOL-001|production-core|loom|atomic_core::wake_loom::production_wake_owner_prevents_stable_drain_until_enqueue_completes"]
fn production_wake_owner_prevents_stable_drain_until_enqueue_completes() {
    loom::model(|| {
        let wake_state = AtomicU64::new(0);
        let WakePublicationV1::Owner(owner) =
            publish_wake_generation(&wake_state).expect("claim publication")
        else {
            panic!("idle wake state must grant publication ownership");
        };
        let publishing = clear_wake_pending(&wake_state);
        assert!(!wake_drain_is_stable(&wake_state, publishing));
        owner.bind_modeled_send(true).terminalize();
        let queued = clear_wake_pending(&wake_state);
        assert!(wake_drain_is_stable(&wake_state, queued));
    });
}

#[test]
#[doc = "pkthere-evidence|wake-publication-abandonment|WAKE-PROTOCOL-001|primitive-only|loom|atomic_core::wake_loom::production_abandoned_wake_owner_never_reopens_normal_publication"]
fn production_abandoned_wake_owner_never_reopens_normal_publication() {
    loom::model(|| {
        let wake_state = AtomicU64::new(0);
        let WakePublicationV1::Owner(owner) =
            publish_wake_generation(&wake_state).expect("claim publication")
        else {
            panic!("idle wake state must grant publication ownership");
        };
        drop(owner);
        let abandoned = clear_wake_pending(&wake_state);
        assert!(
            !wake_drain_is_stable(&wake_state, abandoned),
            "abandonment must remain fail-closed instead of invoking normal completion"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|wake-publication-completion-race|WAKE-PROTOCOL-001|production-core|loom|atomic_core::wake_loom::production_wake_completion_racing_drain_never_reports_false_stability"]
fn production_wake_completion_racing_drain_never_reports_false_stability() {
    loom::model(|| {
        let wake_state = Arc::new(AtomicU64::new(0));
        let resolver_state = Arc::clone(&wake_state);
        let resolver = thread::spawn(move || {
            let WakePublicationV1::Owner(owner) =
                publish_wake_generation(resolver_state.as_ref()).expect("claim publication")
            else {
                panic!("idle wake state must grant publication ownership");
            };
            owner.bind_modeled_send(true).terminalize();
        });
        let drain_state = Arc::clone(&wake_state);
        let drain = thread::spawn(move || {
            let generation = clear_wake_pending(drain_state.as_ref());
            wake_drain_is_stable(drain_state.as_ref(), generation)
        });
        resolver.join().expect("wake resolver");
        drain.join().expect("wake drain");
        let final_generation = clear_wake_pending(wake_state.as_ref());
        assert!(wake_drain_is_stable(wake_state.as_ref(), final_generation));
    });
}

#[test]
#[should_panic(expected = "detached wake result crossed publication owners")]
#[doc = "pkthere-evidence|wake-publication-bound-result-weakened|WAKE-PROTOCOL-001|negative-control|loom|atomic_core::wake_loom::weakened_detached_wake_result_can_cross_publication_owners"]
fn weakened_detached_wake_result_can_cross_publication_owners() {
    loom::model(|| {
        let first = AtomicU64::new(0);
        let second = AtomicU64::new(0);
        let WakePublicationV1::Owner(_first_owner) =
            publish_wake_generation(&first).expect("claim first publication")
        else {
            panic!("idle first wake state must grant publication ownership");
        };
        let WakePublicationV1::Owner(_second_owner) =
            publish_wake_generation(&second).expect("claim second publication")
        else {
            panic!("idle second wake state must grant publication ownership");
        };
        weakened_finish_detached_wake_for_loom(&second, true);
        let cleared = clear_wake_pending(&second);
        assert!(
            !wake_drain_is_stable(&second, cleared),
            "detached wake result crossed publication owners"
        );
    });
}
