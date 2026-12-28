use super::deferred_publication::{
    reset_sink_capability_abandonments_for_test, sink_capability_abandonments_for_test,
};
use super::{
    DeferredFinalityErrorV1, DeferredProducerFinalityCoreV1, DeferredSinkResourceV1, LoomAtomicU8,
    LoomAtomicU64, SinkHandoffResultV1, StartupSinkTransactionCoreV1,
};
use crate::authority::AtomicProtocolId::DiagnosticCounter as DiagnosticCounterProtocol;
use crate::authority::AuthorityAtomic;
use crate::authority::tags::DiagnosticCounter;
use loom::sync::atomic::AtomicU8;
use loom::thread;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Loom-side instance of the compiler-cataloged diagnostic counter owner.
/// Keeping the catalog owner's exact type identity visible here binds both
/// evidence counters to `AtomicProtocolId::DiagnosticCounter`; the surrounding
/// `std::sync::Arc` remains evidence custody and never enters the modeled sink
/// publication core.
#[must_use]
struct DiagnosticSequenceV1 {
    next: AuthorityAtomic<DiagnosticCounter, AtomicU64>,
}

impl DiagnosticSequenceV1 {
    fn new() -> Self {
        Self {
            next: AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol),
        }
    }

    fn fetch_add(&self, value: u64, ordering: Ordering) -> u64 {
        self.next.fetch_add(value, ordering)
    }

    fn load(&self, ordering: Ordering) -> u64 {
        self.next.load(ordering)
    }
}

fn sink_evidence_counter() -> Arc<DiagnosticSequenceV1> {
    Arc::new(DiagnosticSequenceV1::new())
}

#[must_use = "modeled sink ownership must reach an explicit terminal state"]
struct LoomSinkV1 {
    drops: Arc<DiagnosticSequenceV1>,
    emissions: Arc<DiagnosticSequenceV1>,
}

impl DeferredSinkResourceV1<u8> for LoomSinkV1 {
    fn emit(&mut self, value: u8) {
        self.emissions
            .fetch_add(u64::from(value), Ordering::Relaxed);
    }
}

impl Drop for LoomSinkV1 {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
#[doc = "pkthere-evidence|diagnostic-finality-producer-drain|DIAGNOSTIC-SHUTDOWN-FINALITY-001|production-core|loom|atomic_core::deferred_publication_loom::production_deferred_final_drain_waits_for_every_registered_producer"]
fn production_deferred_final_drain_waits_for_every_registered_producer() {
    loom::model(|| {
        let finality = Arc::new(
            DeferredProducerFinalityCoreV1::new(LoomAtomicU64::new(2), 2).expect("two producers"),
        );
        let first_core = Arc::clone(&finality);
        let first = thread::spawn(move || first_core.seal_producer().expect("first seal"));
        let second_core = Arc::clone(&finality);
        let second = thread::spawn(move || second_core.seal_producer().expect("second seal"));
        let request_core = Arc::clone(&finality);
        let request = thread::spawn(move || {
            request_core
                .request_finalization()
                .expect("one finalization request")
        });

        let terminal_owners = u8::from(first.join().expect("first producer"))
            + u8::from(second.join().expect("second producer"))
            + u8::from(request.join().expect("finalizer"));
        assert_eq!(terminal_owners, 1);
        assert!(finality.is_ready());
    });
}

#[test]
#[should_panic(
    expected = "weakened final drain observed sealed state before producer terminal evidence"
)]
#[doc = "pkthere-evidence|diagnostic-finality-producer-drain-weakened|DIAGNOSTIC-SHUTDOWN-FINALITY-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_deferred_final_drain_uses_relaxed_producer_publication"]
fn weakened_deferred_final_drain_uses_relaxed_producer_publication() {
    loom::model(|| {
        let terminal_evidence = Arc::new(AtomicU8::new(0));
        let live_producers = Arc::new(AtomicU8::new(1));
        let producer_evidence = Arc::clone(&terminal_evidence);
        let producer_count = Arc::clone(&live_producers);
        let producer = thread::spawn(move || {
            producer_evidence.store(1, Ordering::Relaxed);
            producer_count.store(0, Ordering::Relaxed);
        });
        let final_evidence = Arc::clone(&terminal_evidence);
        let final_count = Arc::clone(&live_producers);
        let finalizer = thread::spawn(move || {
            while final_count.load(Ordering::Relaxed) != 0 {
                thread::yield_now();
            }
            assert_eq!(
                final_evidence.load(Ordering::Relaxed),
                1,
                "weakened final drain observed sealed state before producer terminal evidence"
            );
        });
        producer.join().expect("producer actor");
        finalizer.join().expect("finalizer actor");
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-finality-terminal-errors|DIAGNOSTIC-SHUTDOWN-FINALITY-001|production-core|loom|atomic_core::deferred_publication_loom::production_deferred_finality_rejects_duplicate_request_and_producer_underflow"]
fn production_deferred_finality_rejects_duplicate_request_and_producer_underflow() {
    loom::model(|| {
        let finality =
            DeferredProducerFinalityCoreV1::new(LoomAtomicU64::new(1), 1).expect("one producer");
        assert!(!finality.request_finalization().expect("first request"));
        assert_eq!(
            finality.request_finalization(),
            Err(DeferredFinalityErrorV1::DuplicateFinalization)
        );
        assert!(finality.seal_producer().expect("producer seal"));
        assert_eq!(
            finality.seal_producer(),
            Err(DeferredFinalityErrorV1::ProducerUnderflow)
        );
        assert!(finality.is_ready());
    });
}

#[test]
#[should_panic(expected = "weakened finalizer ignored a live producer")]
#[doc = "pkthere-evidence|diagnostic-finality-weakened-live-producer|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_diagnostic_finalizer_ignores_live_producer_ownership"]
fn weakened_diagnostic_finalizer_ignores_live_producer_ownership() {
    loom::model(|| {
        let finality =
            DeferredProducerFinalityCoreV1::new(LoomAtomicU64::new(1), 1).expect("one producer");
        let weakened_ready = finality
            .request_finalization()
            .expect("finalization request");
        if !weakened_ready {
            panic!("weakened finalizer ignored a live producer");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-terminal-handoff|SINK-HANDOFF-CORE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_sink_degradation_cannot_be_revived_by_late_handoff"]
fn production_diagnostic_sink_degradation_cannot_be_revived_by_late_handoff() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let emissions = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: Arc::clone(&emissions),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        let degrade = thread::spawn(move || degradation.degrade());
        let activate = thread::spawn(move || bootstrap.handoff());

        degrade.join().expect("degrade sink");
        match activate.join().expect("activate sink") {
            SinkHandoffResultV1::Active(mut owner) => {
                owner.emit(1);
                owner.finish();
            }
            SinkHandoffResultV1::Degraded => {}
        }
        assert_eq!(drops.load(Ordering::Acquire), 1);
        assert!(emissions.load(Ordering::Acquire) <= 1);
    });
}

#[test]
#[should_panic(expected = "weakened late handoff revived a terminally degraded sink")]
#[doc = "pkthere-evidence|diagnostic-sink-terminal-handoff-weakened|SINK-HANDOFF-CORE-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_diagnostic_sink_handoff_overwrites_terminal_degradation"]
fn weakened_diagnostic_sink_handoff_overwrites_terminal_degradation() {
    const ACTIVE: u8 = 1;
    const DEGRADED: u8 = 2;
    loom::model(|| {
        let state = Arc::new(AtomicU8::new(0));
        let degradation_state = Arc::clone(&state);
        let degradation = thread::spawn(move || {
            degradation_state.store(DEGRADED, Ordering::Release);
        });
        let handoff_state = Arc::clone(&state);
        let handoff = thread::spawn(move || {
            thread::yield_now();
            handoff_state.store(ACTIVE, Ordering::Release);
        });
        degradation.join().expect("degradation actor");
        handoff.join().expect("handoff actor");
        assert_eq!(
            state.load(Ordering::Acquire),
            DEGRADED,
            "weakened late handoff revived a terminally degraded sink"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-owner-abandonment-retains|OUTPUT-SINK-EXCLUSIVE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_sink_owner_abandonment_retains_the_physical_sink"]
fn production_diagnostic_sink_owner_abandonment_retains_the_physical_sink() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let emissions = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: Arc::clone(&emissions),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        let mut active = match bootstrap.handoff() {
            SinkHandoffResultV1::Active(active) => active,
            SinkHandoffResultV1::Degraded => panic!("uncontended handoff degraded"),
        };
        active.emit(1);
        let degrade = thread::spawn(move || degradation.degrade());
        drop(active);
        degrade.join().expect("degradation actor");
        assert_eq!(emissions.load(Ordering::Acquire), 1);
        assert_eq!(drops.load(Ordering::Acquire), 0);
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-consumer-panic-retains|SINK-HANDOFF-CORE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_sink_consumer_panic_retains_owner_and_preserves_degradation"]
fn production_diagnostic_sink_consumer_panic_retains_owner_and_preserves_degradation() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let emissions = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions,
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        let consumer = thread::spawn(move || {
            let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _active = match bootstrap.handoff() {
                    SinkHandoffResultV1::Active(active) => active,
                    SinkHandoffResultV1::Degraded => return,
                };
                panic!("modeled diagnostic consumer panic");
            }));
            assert!(unwind.is_err(), "modeled diagnostic consumer must unwind");
        });
        consumer.join().expect("consumer unwind boundary");
        degradation.degrade();
        assert_eq!(drops.load(Ordering::Acquire), 0);
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-bootstrap-abandonment-fixed-poison|OUTPUT-SINK-EXCLUSIVE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_sink_bootstrap_abandonment_poisons_once_and_retains_physical_sink"]
fn production_diagnostic_sink_bootstrap_abandonment_poisons_once_and_retains_physical_sink() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: sink_evidence_counter(),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        drop(bootstrap);
        assert!(degradation.is_degraded_for_test());
        degradation.release();
        assert_eq!(drops.load(Ordering::Acquire), 0);
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-capability-abandonment-fixed|OUTPUT-SINK-EXCLUSIVE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_sink_degradation_capability_abandonment_is_fixed_and_retained"]
fn production_diagnostic_sink_degradation_capability_abandonment_is_fixed_and_retained() {
    loom::model(|| {
        reset_sink_capability_abandonments_for_test();
        let drops = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: sink_evidence_counter(),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        drop(degradation);
        assert_eq!(sink_capability_abandonments_for_test(), 1);
        assert!(matches!(bootstrap.handoff(), SinkHandoffResultV1::Degraded));
        assert_eq!(drops.load(Ordering::Acquire), 1);
    });
}

#[test]
#[should_panic(expected = "weakened capability abandonment lost fixed sink poison")]
#[doc = "pkthere-evidence|diagnostic-sink-capability-abandonment-weakened|OUTPUT-SINK-EXCLUSIVE-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_diagnostic_sink_capability_release_substitutes_for_abandonment"]
fn weakened_diagnostic_sink_capability_release_substitutes_for_abandonment() {
    loom::model(|| {
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: sink_evidence_counter(),
                emissions: sink_evidence_counter(),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        degradation.release();
        assert!(
            matches!(bootstrap.handoff(), SinkHandoffResultV1::Degraded),
            "weakened capability abandonment lost fixed sink poison"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-unstarted-cancellation|SINK-HANDOFF-CORE-001|production-core|loom|atomic_core::deferred_publication_loom::production_diagnostic_unstarted_cancellation_retires_once"]
fn production_diagnostic_unstarted_cancellation_retires_once() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let emissions = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: Arc::clone(&emissions),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        let cancelling = thread::spawn(move || bootstrap.cancel_before_start());
        cancelling.join().expect("unstarted cancellation completes");
        assert!(degradation.is_degraded_for_test());
        degradation.release();
        assert_eq!(drops.load(Ordering::Acquire), 1);
        assert_eq!(emissions.load(Ordering::Acquire), 0);
    });
}

#[test]
#[should_panic(expected = "abandonment cannot substitute for normal unstarted cancellation")]
#[doc = "pkthere-evidence|diagnostic-sink-unstarted-cancellation-weakened|SINK-HANDOFF-CORE-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_diagnostic_cancellation_abandons_instead_of_retiring"]
fn weakened_diagnostic_cancellation_abandons_instead_of_retiring() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let startup = StartupSinkTransactionCoreV1::new(
            LoomAtomicU8::new(0),
            LoomSinkV1 {
                drops: Arc::clone(&drops),
                emissions: sink_evidence_counter(),
            },
        );
        let (bootstrap, degradation) = startup.prepare();
        drop(bootstrap);
        assert!(degradation.is_degraded_for_test());
        assert_eq!(
            drops.load(Ordering::Acquire),
            1,
            "abandonment cannot substitute for normal unstarted cancellation"
        );
    });
}

#[test]
#[should_panic(expected = "weakened bootstrap Drop destroyed the physical sink")]
#[doc = "pkthere-evidence|diagnostic-sink-bootstrap-implicit-drop-negative|OUTPUT-SINK-EXCLUSIVE-001|negative-control|loom|atomic_core::deferred_publication_loom::weakened_diagnostic_sink_bootstrap_implicitly_destroys_physical_sink"]
fn weakened_diagnostic_sink_bootstrap_implicitly_destroys_physical_sink() {
    loom::model(|| {
        let drops = sink_evidence_counter();
        let weakened_sink = LoomSinkV1 {
            drops: Arc::clone(&drops),
            emissions: sink_evidence_counter(),
        };
        drop(weakened_sink);
        assert_eq!(
            drops.load(Ordering::Acquire),
            0,
            "weakened bootstrap Drop destroyed the physical sink",
        );
    });
}
