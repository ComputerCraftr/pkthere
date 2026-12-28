#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::atomic_core::AtomicObservationWord;
use crate::flow_state::tests::observation_core::{
    ControlObservationConstructionV1, ControlObservationV1, ObservationLifecycleError,
};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::sync::mpsc;
use loom::thread;

const MAX_GENERATION: u64 = u64::MAX >> 2;
const PHASE_MASK: u64 = 0b11;
const POLLING: u64 = 1;
const OBSERVED: u64 = 2;

struct LoomObservationAtomic(AtomicU64);

impl LoomObservationAtomic {
    fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }
}

fn observation_core<const WORDS: usize>() -> ControlObservationV1<LoomObservationAtomic, WORDS> {
    observation_core_with_maximum(MAX_GENERATION)
}

fn observation_core_with_maximum<const WORDS: usize>(
    maximum_generation: u64,
) -> ControlObservationV1<LoomObservationAtomic, WORDS> {
    ControlObservationV1::new(ControlObservationConstructionV1 {
        next_generation: LoomObservationAtomic::new(0),
        state: LoomObservationAtomic::new(0),
        observed_tick: LoomObservationAtomic::new(0),
        binding: std::array::from_fn(|_| LoomObservationAtomic::new(0)),
        maximum_generation,
        generation_shift: 2,
        phase_mask: PHASE_MASK,
        polling_state_tag: POLLING,
        observed_state_tag: OBSERVED,
    })
}

impl AtomicObservationWord for LoomObservationAtomic {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn load_relaxed(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }

    fn store_relaxed(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    fn store_release(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-receive-timeout|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_receive_and_timeout_never_expose_partial_binding"]
fn production_observation_receive_and_timeout_never_expose_partial_binding() {
    loom::model(|| {
        let core = Arc::new(observation_core::<2>());
        let publisher_core = Arc::clone(&core);
        let publisher = thread::spawn(move || {
            let polling = publisher_core.begin().expect("polling owner");
            let observed = polling
                .receive_succeeded(97)
                .publish_modeled(&[41, 73])
                .expect("exact observation");
            let exact = publisher_core.blocks_exact(&[41, 73], 100);
            observed
                .release()
                .expect("release exact observation")
                .complete();
            exact
        });
        let reader_core = Arc::clone(&core);
        let reader = thread::spawn(move || reader_core.observed());
        assert!(publisher.join().expect("publisher"));
        if let Some((binding, tick)) = reader.join().unwrap() {
            assert_eq!((binding, tick), ([41, 73], 97));
        }
        assert!(core.begin().is_ok());
    });
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-receive-failure|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_receive_failure_consumes_the_poll_terminal"]
fn production_observation_receive_failure_consumes_the_poll_terminal() {
    loom::model(|| {
        let core = observation_core::<1>();
        let polling = core.begin().unwrap();
        polling
            .receive_succeeded(0)
            .clear()
            .expect("received observation rejection terminal")
            .complete();
        assert!(core.begin().is_ok());
    });
}

#[test]
#[doc = "pkthere-evidence|observation-overlapping-writer|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_lifecycle_rejects_overlapping_lane_writers"]
fn production_observation_lifecycle_rejects_overlapping_lane_writers() {
    loom::model(|| {
        let core = Arc::new(observation_core::<1>());
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let first_core = Arc::clone(&core);
        let first = thread::spawn(move || {
            let owner = first_core.begin();
            ready_tx.send(()).expect("first owner ready");
            release_rx.recv().expect("release first owner");
            let acquired = owner.is_ok();
            owner
                .expect("first polling owner")
                .receive_succeeded(0)
                .clear()
                .expect("reject first received observation")
                .complete();
            acquired
        });
        ready_rx.recv().expect("first owner acquired");
        let second_core = Arc::clone(&core);
        let second = thread::spawn(move || second_core.begin().is_ok());
        assert!(!second.join().unwrap());
        release_tx.send(()).expect("release first");
        assert!(first.join().unwrap());
        assert!(core.begin().is_ok());
    });
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-unrelated-clear|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_unrelated_receive_consumes_into_cleared_terminal_state"]
fn production_observation_unrelated_receive_consumes_into_cleared_terminal_state() {
    loom::model(|| {
        let core = observation_core::<1>();
        core.begin()
            .unwrap()
            .receive_succeeded(13)
            .clear()
            .expect("cleared observation")
            .complete();
        assert!(core.begin().is_ok());
    });
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-exact-expiry|ICMP-OBS-BINDING-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_expiry_requires_the_exact_binding_and_predeadline_receive"]
fn production_observation_expiry_requires_the_exact_binding_and_predeadline_receive() {
    loom::model(|| {
        let core = Arc::new(observation_core::<2>());
        let (observed_tx, observed_rx) = mpsc::channel();
        let (expiry_checked_tx, expiry_checked_rx) = mpsc::channel();
        let publisher_core = Arc::clone(&core);
        let publisher = thread::spawn(move || {
            let observed = publisher_core
                .begin()
                .unwrap()
                .receive_succeeded(97)
                .publish_modeled(&[41, 73])
                .expect("publish exact");
            observed_tx
                .send(())
                .expect("publish exact-observation ownership");
            expiry_checked_rx
                .recv()
                .expect("expiry checked retained observation");
            let exact = publisher_core.blocks_exact(&[41, 73], 100);
            observed
                .release()
                .expect("release exact observation")
                .complete();
            exact
        });
        let expiry_core = Arc::clone(&core);
        let expiry = thread::spawn(move || {
            observed_rx
                .recv()
                .expect("observe retained exact-observation ownership");
            let result = (
                expiry_core.blocks_exact(&[41, 73], 100),
                expiry_core.blocks_exact(&[41, 74], 100),
                expiry_core.blocks_exact(&[41, 73], 97),
            );
            expiry_checked_tx
                .send(())
                .expect("release retained observation owner");
            result
        });
        let publisher_exact = publisher.join().unwrap();
        let (exact, wrong_binding, at_deadline) = expiry.join().unwrap();
        assert!(!wrong_binding);
        assert!(!at_deadline);
        assert!(exact);
        assert!(publisher_exact);
    });
}

#[test]
#[should_panic(expected = "weakened observation binding accepted a foreign ICMP identity")]
#[doc = "pkthere-evidence|observation-binding-truncated-weakened|ICMP-OBS-BINDING-001|negative-control|loom|net::flow_state::tests::observation_core_loom::weakened_observation_binding_omits_final_identity_word"]
fn weakened_observation_binding_omits_final_identity_word() {
    loom::model(|| {
        let core = observation_core::<2>();
        let observed = core
            .begin()
            .unwrap()
            .receive_succeeded(97)
            .publish_modeled(&[41, 73])
            .unwrap();
        assert!(
            !core.weakened_blocks_without_last_word_for_model(&[41, 74], 100),
            "weakened observation binding accepted a foreign ICMP identity"
        );
        observed.release().unwrap().complete();
    });
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-unwind|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_unwind_retains_lane_and_excludes_successor"]
fn production_observation_unwind_retains_lane_and_excludes_successor() {
    loom::model(|| {
        let core = Arc::new(observation_core::<1>());
        let unwinding_core = Arc::clone(&core);
        let unwinding = thread::spawn(move || {
            let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _received = unwinding_core.begin().unwrap().receive_succeeded(17);
                panic!("modeled receive classification unwind");
            }));
            assert!(unwind.is_err(), "modeled received observation must unwind");
        });
        unwinding.join().expect("receive unwind boundary");
        assert!(matches!(
            core.begin(),
            Err(ObservationLifecycleError::Occupied)
        ));
    });
}

#[test]
#[should_panic(expected = "weakened abandonment clearing admitted a successor")]
#[doc = "pkthere-evidence|observation-lifecycle-weakened-abandon-clear|CONTROL-OBSERVATION-TRANSACTION-001|negative-control|loom|net::flow_state::tests::observation_core_loom::weakened_treating_abandonment_as_receive_unavailable_would_admit_a_successor"]
fn weakened_treating_abandonment_as_receive_unavailable_would_admit_a_successor() {
    loom::model(|| {
        let core = observation_core::<1>();
        core.begin()
            .expect("first owner")
            .receive_succeeded(0)
            .clear()
            .expect("the intentionally weakened fabricated receive clears")
            .complete();
        assert!(
            core.begin().is_err(),
            "weakened abandonment clearing admitted a successor"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|observation-lifecycle-generation-exhaustion|CONTROL-OBSERVATION-TRANSACTION-001|production-core|loom|net::flow_state::tests::observation_core_loom::production_observation_generation_exhaustion_returns_no_owner"]
fn production_observation_generation_exhaustion_returns_no_owner() {
    loom::model(|| {
        let core = observation_core_with_maximum::<1>(1);
        let owner = core.begin().expect("first generation");
        owner
            .receive_succeeded(0)
            .clear()
            .expect("first received rejection terminal")
            .complete();
        assert!(matches!(
            core.begin(),
            Err(ObservationLifecycleError::GenerationExhausted)
        ));
    });
}
