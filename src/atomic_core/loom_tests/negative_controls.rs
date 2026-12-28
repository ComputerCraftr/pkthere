use super::{
    IdleTransitionAttempt, LoomActivityPublication, LoomIdleTransition, LoomMonotonicClockV1,
    acknowledge_epoch_lane_for_writer, attempt_idle_transition, close_epoch_gate,
};
use crate::atomic_core::EPOCH_LANE_ACTIVE_BIT;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

#[test]
#[should_panic(expected = "weakened cross-atomic admission hid a reader after gate closure")]
#[doc = "pkthere-evidence|epoch-lane-reader-writer-race-weakened|SEQCST-DEPENDENCY-001|negative-control|loom|atomic_core::loom_tests::negative_controls::weakened_epoch_lane_admission_omits_post_claim_gate_revalidation"]
fn weakened_epoch_lane_admission_omits_post_claim_gate_revalidation() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let (observed_tx, observed_rx) = loom::sync::mpsc::channel();
        let (closed_tx, closed_rx) = loom::sync::mpsc::channel();
        let reader_gate = Arc::clone(&gate);
        let reader_lane = Arc::clone(&lane);
        let reader = thread::spawn(move || {
            assert_eq!(reader_gate.load(Ordering::Acquire), 0);
            observed_tx.send(()).expect("announce open observation");
            closed_rx.recv().expect("writer finished closure");
            reader_lane.store(EPOCH_LANE_ACTIVE_BIT, Ordering::Release);
            true
        });
        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer = thread::spawn(move || {
            observed_rx.recv().expect("reader observed gate");
            let transition = close_epoch_gate(writer_gate).expect("close gate");
            assert_eq!(
                acknowledge_epoch_lane_for_writer(&*writer_lane, &transition),
                Ok(true)
            );
            let next = transition.next_epoch();
            transition
                .finish()
                .expect("finish closure")
                .retain_closed()
                .expect("retain closed gate");
            closed_tx.send(()).expect("announce closed gate");
            next
        });
        assert!(reader.join().expect("reader actor"));
        assert_eq!(
            lane.load(Ordering::Acquire),
            writer.join().expect("writer actor"),
            "weakened cross-atomic admission hid a reader after gate closure"
        );
    });
}

#[test]
#[should_panic(
    expected = "weakened idle transition paired current authority with a retired generation"
)]
#[doc = "pkthere-evidence|idle-transition-retired-generation-weakened|IDLE-TRANSITION-CORE-001|negative-control|loom|atomic_core::loom_tests::negative_controls::weakened_idle_transition_uses_retired_generation_as_current_authority"]
fn weakened_idle_transition_uses_retired_generation_as_current_authority() {
    const CURRENT: u64 = 2;
    const RETIRED: u64 = 1;
    const CUTOFF: u64 = 15;
    loom::model(|| {
        thread::spawn(|| {
            let transition = LoomIdleTransition {
                gate: Arc::new(AtomicU64::new(0)),
                lane: Arc::new(AtomicU64::new(0)),
                current: LoomActivityPublication {
                    sequence: Arc::new(AtomicU64::new(0)),
                    generation: Arc::new(AtomicU64::new(CURRENT)),
                    tick: Arc::new(AtomicU64::new(10)),
                },
                retired: Some(LoomActivityPublication {
                    sequence: Arc::new(AtomicU64::new(0)),
                    generation: Arc::new(AtomicU64::new(RETIRED)),
                    tick: Arc::new(AtomicU64::new(20)),
                }),
                drain: Arc::new((Mutex::new(()), Condvar::new())),
                gate_closed: None,
                revalidated_tick: None,
                expected_generation: RETIRED,
                timeout_cutoff: CUTOFF,
            };
            let clock = LoomMonotonicClockV1::new(CUTOFF);
            assert!(
                matches!(
                    attempt_idle_transition(&clock, transition),
                    Ok(IdleTransitionAttempt::Authorized(_))
                ),
                "weakened idle transition paired current authority with a retired generation"
            );
        })
        .join()
        .expect("weakened idle-transition actor");
    });
}
