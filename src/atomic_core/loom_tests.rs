use super::{
    ActivityPublicationError, AllocationStepError, AtomicBoolAuthority, AtomicObservationWord,
    AtomicU8Authority, AtomicU64Authority, AtomicU64Value, ExpectedPublicationError,
    IdleTransitionAttempt, IdleTransitionBackend, LoomMonotonicClockV1, MaintenanceRepairCore,
    acknowledge_epoch_lane_for_writer, acquire_epoch_lane, allocate_bounded_u64,
    attempt_idle_transition, close_epoch_gate, lane_drain_wait_required, publish_activity_lane,
    publish_expected_u64, publish_observation_words, read_activity_lane, read_observation_binding,
};
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

mod negative_controls;

#[must_use]
struct LoomIdleReservation {
    transition: Option<super::ClosedEpochGateV1<Arc<AtomicU64>>>,
}

struct LoomIdleAuthorization {
    reservation: LoomIdleReservation,
    deadline: super::RevalidatedDeadlineV1<u64>,
}

struct LoomActivityPublication {
    sequence: Arc<AtomicU64>,
    generation: Arc<AtomicU64>,
    tick: Arc<AtomicU64>,
}

struct LoomIdleTransition {
    gate: Arc<AtomicU64>,
    lane: Arc<AtomicU64>,
    current: LoomActivityPublication,
    retired: Option<LoomActivityPublication>,
    drain: Arc<(Mutex<()>, Condvar)>,
    gate_closed: Option<Arc<AtomicBool>>,
    revalidated_tick: Option<Arc<AtomicU64>>,
    expected_generation: u64,
    timeout_cutoff: u64,
}

impl IdleTransitionBackend for LoomIdleTransition {
    type Reservation = LoomIdleReservation;
    type Authorization = LoomIdleAuthorization;
    type Error = ();
    type Instant = u64;

    fn tentative_timeout(&mut self, now: u64) -> Result<bool, Self::Error> {
        Ok(now >= self.timeout_cutoff
            && self
                .current_tick()
                .is_some_and(|tick| tick <= self.timeout_cutoff))
    }

    fn reserve_and_drain(&mut self) -> Result<Self::Reservation, Self::Error> {
        let transition = close_epoch_gate(Arc::clone(&self.gate)).map_err(|_| ())?;
        if let Some(gate_closed) = &self.gate_closed {
            gate_closed.store(true, Ordering::Release);
        }
        let (coordination, wake) = &*self.drain;
        let mut guard = coordination.lock().map_err(|_| ())?;
        while !acknowledge_epoch_lane_for_writer(&*self.lane, &transition).map_err(|_| ())? {
            guard = wake.wait(guard).map_err(|_| ())?;
        }
        drop(guard);
        let transition = transition.finish().map_err(|_| ())?;
        Ok(LoomIdleReservation {
            transition: Some(transition),
        })
    }

    fn revalidate_after_drain(
        &mut self,
        _reservation: &Self::Reservation,
        now: u64,
    ) -> Result<bool, Self::Error> {
        let current = self.current_tick();
        if let Some(revalidated_tick) = &self.revalidated_tick {
            revalidated_tick.store(current.unwrap_or(u64::MAX), Ordering::Release);
        }
        if let Some(retired) = &self.retired {
            assert_eq!(
                read_activity_lane(
                    &*retired.sequence,
                    &*retired.generation,
                    &*retired.tick,
                    self.expected_generation,
                ),
                None,
                "retired-flow activity must be excluded",
            );
        }
        Ok(now >= self.timeout_cutoff && current.is_some_and(|tick| tick <= self.timeout_cutoff))
    }

    fn authorize(
        self,
        reservation: Self::Reservation,
        deadline: super::RevalidatedDeadlineV1<Self::Instant>,
    ) -> Self::Authorization {
        LoomIdleAuthorization {
            reservation,
            deadline,
        }
    }
}

impl LoomIdleTransition {
    fn current_tick(&self) -> Option<u64> {
        read_activity_lane(
            &*self.current.sequence,
            &*self.current.generation,
            &*self.current.tick,
            self.expected_generation,
        )
    }
}

impl Drop for LoomIdleReservation {
    fn drop(&mut self) {
        let transition = self.transition.take().expect("idle reservation gate");
        assert!(transition.reopen().is_ok());
    }
}

impl AtomicU64Authority for AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        AtomicU64::compare_exchange(self, current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicBoolAuthority for AtomicBool {
    fn load_acquire(&self) -> bool {
        self.load(Ordering::Acquire)
    }

    fn claim_acqrel(&self) -> bool {
        self.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn store_release(&self, value: bool) {
        self.store(value, Ordering::Release);
    }
}

impl AtomicU64Value for AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

impl AtomicU8Authority for AtomicU8 {
    fn load_acquire(&self) -> u8 {
        self.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u8) {
        self.store(value, Ordering::Release);
    }

    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        AtomicU8::compare_exchange(self, current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        AtomicU8::compare_exchange(self, current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicObservationWord for AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn load_relaxed(&self) -> u64 {
        self.load(Ordering::Relaxed)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }

    fn store_relaxed(&self, value: u64) {
        self.store(value, Ordering::Relaxed);
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

struct WeakPublication(AtomicU64);

impl AtomicU64Authority for WeakPublication {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
    }
}

#[test]
#[doc = "pkthere-evidence|bounded-ticket-allocation|ATOMIC-PUBLICATION-CATALOG-001|primitive-only|loom|atomic_core::loom_tests::primitive_core_allocates_unique_bounded_tickets"]
fn primitive_core_allocates_unique_bounded_tickets() {
    loom::model(|| {
        let next = Arc::new(AtomicU64::new(1));
        let serving = Arc::new(AtomicU64::new(1));
        let first = Arc::clone(&next);
        let second = Arc::clone(&next);
        let first_serving = Arc::clone(&serving);
        let second_serving = Arc::clone(&serving);
        let a = thread::spawn(move || allocate_bounded_u64(&*first, &*first_serving, 4));
        let b = thread::spawn(move || allocate_bounded_u64(&*second, &*second_serving, 4));
        let mut tickets = [a.join().unwrap().unwrap(), b.join().unwrap().unwrap()];
        tickets.sort_unstable();
        assert_eq!(tickets, [1, 2]);
        assert_eq!(
            allocate_bounded_u64(&*next, &*serving, 2),
            Err(AllocationStepError::QueueFull)
        );
    });
}

#[test]
#[doc = "pkthere-evidence|expected-version-publication|ATOMIC-PUBLICATION-CATALOG-001|primitive-only|loom|atomic_core::loom_tests::primitive_core_rejects_stale_version_publication"]
fn primitive_core_rejects_stale_version_publication() {
    loom::model(|| {
        let version = Arc::new(AtomicU64::new(0));
        let first = Arc::clone(&version);
        let second = Arc::clone(&version);
        let a = thread::spawn(move || publish_expected_u64(&*first, 0));
        let b = thread::spawn(move || publish_expected_u64(&*second, 0));
        let outcomes = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(outcomes.iter().filter(|value| **value == Ok(1)).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|value| **value == Err(ExpectedPublicationError::Changed(1)))
                .count(),
            1
        );
    });
}

#[test]
#[should_panic(expected = "weakened publication exposed stale data")]
#[doc = "pkthere-evidence|atomic-publication-weakened-release|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|atomic_core::loom_tests::production_core_model_detects_weakened_release_publication"]
fn production_core_model_detects_weakened_release_publication() {
    loom::model(|| {
        let data = Arc::new(AtomicUsize::new(0));
        let version = Arc::new(WeakPublication(AtomicU64::new(0)));
        let writer_data = Arc::clone(&data);
        let writer_version = Arc::clone(&version);
        let reader_data = Arc::clone(&data);
        let reader_version = Arc::clone(&version);

        let writer = thread::spawn(move || {
            writer_data.store(1, Ordering::Relaxed);
            assert_eq!(publish_expected_u64(&*writer_version, 0), Ok(1));
        });
        let reader = thread::spawn(move || {
            if reader_version.load_acquire() == 1 {
                assert_eq!(
                    reader_data.load(Ordering::Relaxed),
                    1,
                    "weakened publication exposed stale data"
                );
            }
        });

        writer.join().unwrap();
        reader.join().unwrap();
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-reader-writer-race|SEQCST-DEPENDENCY-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_generational_handshake_never_hides_an_admitted_reader"]
fn production_epoch_lane_generational_handshake_never_hides_an_admitted_reader() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let reader_gate = Arc::clone(&gate);
        let reader_lane = Arc::clone(&lane);
        let reader = thread::spawn(move || {
            let result = acquire_epoch_lane(&*reader_gate, &*reader_lane);
            if let Ok(permit) = result {
                thread::yield_now();
                permit.release().expect("release admitted reader");
                true
            } else {
                false
            }
        });
        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer = thread::spawn(move || {
            let transition =
                close_epoch_gate(Arc::clone(&writer_gate)).expect("close generational gate");
            while !acknowledge_epoch_lane_for_writer(&*writer_lane, &transition)
                .expect("acknowledge reader lane")
            {
                thread::yield_now();
            }
            let next_epoch = transition.next_epoch();
            transition
                .finish()
                .expect("finish gate closure")
                .retain_closed()
                .expect("retain closed gate");
            next_epoch
        });

        reader.join().expect("join epoch-lane reader");
        let next_epoch = writer.join().unwrap();
        assert_eq!(lane.load(Ordering::Acquire), next_epoch);
        assert_eq!(
            super::decode_epoch_gate(gate.load(Ordering::Acquire)),
            Ok((super::EpochGatePhase::Closed, next_epoch))
        );
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-closed-reader|SEQCST-DEPENDENCY-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_rejects_reader_after_writer_finishes_closure"]
fn production_epoch_lane_rejects_reader_after_writer_finishes_closure() {
    loom::model(|| {
        let gate = AtomicU64::new(0);
        let lane = AtomicU64::new(0);
        let transition = close_epoch_gate(&gate).expect("close gate");
        assert_eq!(
            acknowledge_epoch_lane_for_writer(&lane, &transition),
            Ok(true)
        );
        transition
            .finish()
            .expect("finish closure")
            .retain_closed()
            .expect("retain closed gate");
        assert!(matches!(
            acquire_epoch_lane(&gate, &lane),
            Err(super::LaneAdmissionError::Closed)
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-multiple-lanes|SEQCST-DEPENDENCY-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_writer_drains_multiple_simultaneous_lanes"]
fn production_epoch_lane_writer_drains_multiple_simultaneous_lanes() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let first_lane = Arc::new(AtomicU64::new(0));
        let second_lane = Arc::new(AtomicU64::new(0));
        let first_permit = acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&first_lane))
            .expect("acquire first simultaneous lane");
        let second_permit = acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&second_lane))
            .expect("acquire second simultaneous lane");

        let writer_gate = Arc::clone(&gate);
        let writer_first = Arc::clone(&first_lane);
        let writer_second = Arc::clone(&second_lane);
        let writer = thread::spawn(move || {
            let transition = close_epoch_gate(Arc::clone(&writer_gate)).expect("close gate");
            loop {
                let first_ready = acknowledge_epoch_lane_for_writer(&*writer_first, &transition)
                    .expect("acknowledge first lane");
                let second_ready = acknowledge_epoch_lane_for_writer(&*writer_second, &transition)
                    .expect("acknowledge second lane");
                if first_ready && second_ready {
                    break;
                }
                thread::yield_now();
            }
            let next_epoch = transition.next_epoch();
            transition
                .finish()
                .expect("finish closure")
                .retain_closed()
                .expect("retain closed gate");
            next_epoch
        });

        thread::yield_now();
        first_permit.release().expect("release first reader");
        thread::yield_now();
        second_permit.release().expect("release second reader");
        let next_epoch = writer.join().expect("writer");
        assert_eq!(first_lane.load(Ordering::Acquire), next_epoch);
        assert_eq!(second_lane.load(Ordering::Acquire), next_epoch);
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-stale-release|SEQCST-DEPENDENCY-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_rejects_stale_generation_release"]
fn production_epoch_lane_rejects_stale_generation_release() {
    loom::model(|| {
        let gate = AtomicU64::new(2);
        let stale_lane = AtomicU64::new(super::EPOCH_LANE_ACTIVE_BIT);
        assert_eq!(
            super::release_epoch_lane(&gate, &stale_lane, 0),
            Err(super::LaneAdmissionError::Occupied)
        );
        assert_eq!(
            stale_lane.load(Ordering::Acquire),
            super::EPOCH_LANE_ACTIVE_BIT
        );

        let current_gate = AtomicU64::new(0);
        let current_lane = AtomicU64::new(0);
        let permit =
            acquire_epoch_lane(&current_gate, &current_lane).expect("acquire current lane");
        permit.release().expect("release current reader");
        let transition = close_epoch_gate(&current_gate).expect("close current gate");
        assert_eq!(
            acknowledge_epoch_lane_for_writer(&current_lane, &transition),
            Ok(true)
        );
        transition
            .finish()
            .expect("finish current closure")
            .retain_closed()
            .expect("retain current closure");
    });
}

#[test]
#[should_panic(expected = "copied epoch released a foreign lane")]
#[doc = "pkthere-evidence|epoch-lane-copied-authority|FLOW-LANE-ADMISSION-001|negative-control|loom|atomic_core::loom_tests::weakened_copied_epoch_can_release_a_foreign_lane"]
fn weakened_copied_epoch_can_release_a_foreign_lane() {
    loom::model(|| {
        let gate = AtomicU64::new(0);
        let first_lane = AtomicU64::new(0);
        let second_lane = AtomicU64::new(0);
        let first = acquire_epoch_lane(&gate, &first_lane).expect("first exact permit");
        let second = acquire_epoch_lane(&gate, &second_lane).expect("second exact permit");

        let copied_epoch = first.epoch();
        if super::release_epoch_lane(&gate, &second_lane, copied_epoch).is_ok() {
            // The production API never exports this scalar-based operation;
            // only `second.release()` owns this lane. This weakened control
            // demonstrates the wrong-lane pairing the consuming permit seals.
            panic!("copied epoch released a foreign lane");
        }

        first.release().expect("release first exact permit");
        second.release().expect("release second exact permit");
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-generation-exhaustion|SEQCST-DEPENDENCY-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_reports_generation_exhaustion_without_leaking_a_reader"]
fn production_epoch_lane_reports_generation_exhaustion_without_leaking_a_reader() {
    loom::model(|| {
        let gate = AtomicU64::new(super::EPOCH_GENERATION_MASK);
        let lane = AtomicU64::new(super::EPOCH_GENERATION_MASK);
        let permit = acquire_epoch_lane(&gate, &lane).expect("acquire final generation");
        permit.release().expect("release final-generation reader");
        assert_eq!(lane.load(Ordering::Acquire), super::EPOCH_GENERATION_MASK);
        assert!(matches!(
            close_epoch_gate(&gate),
            Err(super::EpochGateTransitionError::EpochExhausted)
        ));

        let normal_gate = AtomicU64::new(0);
        let normal_lane = AtomicU64::new(0);
        let normal_permit =
            acquire_epoch_lane(&normal_gate, &normal_lane).expect("acquire normal lane");
        normal_permit.release().expect("release normal reader");
        let transition = close_epoch_gate(&normal_gate).expect("close normal gate");
        assert_eq!(
            acknowledge_epoch_lane_for_writer(&normal_lane, &transition),
            Ok(true)
        );
        transition
            .finish()
            .expect("finish normal closure")
            .retain_closed()
            .expect("retain normal closure");
    });
}

#[test]
#[should_panic(expected = "weakened lane handshake hid an admitted reader")]
#[doc = "pkthere-evidence|lane-admission-weakened-store-scan|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|atomic_core::loom_tests::weakened_lane_store_and_scan_recreates_hidden_reader"]
fn weakened_lane_store_and_scan_recreates_hidden_reader() {
    const CLOSED: u64 = 1 << 63;
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));

        let reader_gate = Arc::clone(&gate);
        let reader_lane = Arc::clone(&lane);
        let reader = thread::spawn(move || {
            let observed = reader_gate.load(Ordering::Acquire);
            if observed & CLOSED != 0 {
                return false;
            }
            reader_lane.store(1, Ordering::Release);
            reader_gate.load(Ordering::Acquire) == observed
        });

        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer = thread::spawn(move || {
            let closed = writer_gate
                .compare_exchange(0, CLOSED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
            closed && writer_lane.load(Ordering::Acquire) == 0
        });

        if reader.join().unwrap() && writer.join().unwrap() {
            panic!("weakened lane handshake hid an admitted reader");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-abandonment-retains-authority|FLOW-LANE-ADMISSION-001|production-core|loom|atomic_core::loom_tests::production_epoch_lane_abandonment_excludes_successor"]
fn production_epoch_lane_abandonment_excludes_successor() {
    loom::model(|| {
        let gate = AtomicU64::new(0);
        let lane = AtomicU64::new(0);
        let permit = acquire_epoch_lane(&gate, &lane).unwrap();
        drop(permit);
        assert!(matches!(
            acquire_epoch_lane(&gate, &lane),
            Err(super::LaneAdmissionError::Occupied)
        ));
        assert!(super::epoch_lane_is_active(lane.load(Ordering::Acquire)));
        assert_eq!(gate.load(Ordering::Acquire), 0);
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-lane-drain-wake|WAIT-PROTOCOL-CORE-001|primitive-only|loom|atomic_core::loom_tests::primitive_lane_drain_never_sleeps_past_the_last_reader_wake"]
fn primitive_lane_drain_never_sleeps_past_the_last_reader_wake() {
    loom::model(|| {
        let lane = Arc::new(AtomicU64::new(1));
        let wake_generation = Arc::new(AtomicU64::new(0));
        let reader_lane = Arc::clone(&lane);
        let reader_generation = Arc::clone(&wake_generation);
        let reader = thread::spawn(move || {
            reader_lane.store(0, Ordering::Release);
            reader_generation.fetch_add(1, Ordering::AcqRel);
        });

        let observed_generation = wake_generation.load(Ordering::Acquire);
        let lanes_active = lane.load(Ordering::Acquire) != 0;
        let current_generation = wake_generation.load(Ordering::Acquire);
        let should_wait =
            lane_drain_wait_required(lanes_active, observed_generation, current_generation, false);
        reader.join().unwrap();
        if lane.load(Ordering::Acquire) == 0
            && wake_generation.load(Ordering::Acquire) != observed_generation
        {
            assert!(
                !should_wait || lanes_active,
                "writer cannot sleep after observing the last-reader generation change"
            );
        }
    });
}

#[test]
#[doc = "pkthere-evidence|activity-lane-coherence|ATOMIC-PUBLICATION-CATALOG-001|primitive-only|loom|atomic_core::loom_tests::primitive_activity_lane_never_exposes_a_mixed_epoch_and_tick"]
fn primitive_activity_lane_never_exposes_a_mixed_epoch_and_tick() {
    loom::model(|| {
        let sequence = Arc::new(AtomicU64::new(0));
        let epoch = Arc::new(AtomicU64::new(1));
        let tick = Arc::new(AtomicU64::new(10));
        let writer_sequence = Arc::clone(&sequence);
        let writer_epoch = Arc::clone(&epoch);
        let writer_tick = Arc::clone(&tick);
        let writer = thread::spawn(move || {
            publish_activity_lane(&*writer_sequence, &*writer_epoch, &*writer_tick, 2, 20)
        });
        let reader_sequence = Arc::clone(&sequence);
        let reader_epoch = Arc::clone(&epoch);
        let reader_tick = Arc::clone(&tick);
        let reader = thread::spawn(move || {
            read_activity_lane(&*reader_sequence, &*reader_epoch, &*reader_tick, 2)
        });
        assert_eq!(
            writer.join().unwrap(),
            Ok::<_, ActivityPublicationError>(())
        );
        if let Some(observed) = reader.join().unwrap() {
            assert_eq!(observed, 20);
        }
        assert_eq!(read_activity_lane(&*sequence, &*epoch, &*tick, 2), Some(20));
    });
}

#[test]
#[doc = "pkthere-evidence|watchdog-idle-revalidation-bounded|WATCHDOG-IDLE-DEADLINE-001|bounded-model|loom|atomic_core::loom_tests::bounded_idle_transition_revalidates_concurrent_activity_after_reader_drain"]
fn bounded_idle_transition_revalidates_concurrent_activity_after_reader_drain() {
    const FLOW_GENERATION: u64 = 1;
    const TIMEOUT_CUTOFF: u64 = 15;
    const NEW_ACTIVITY: u64 = 20;
    for publish_new_activity in [false, true] {
        let mut model = loom::model::Builder::new();
        model.max_threads = 3;
        model.preemption_bound = Some(2);
        model.check(move || {
        let gate = Arc::new(AtomicU64::new(0));
        let reader_lane = Arc::new(AtomicU64::new(0));
        let activity_sequence = Arc::new(AtomicU64::new(0));
        let activity_generation = Arc::new(AtomicU64::new(FLOW_GENERATION));
        let activity_tick = Arc::new(AtomicU64::new(10));
        let reader_admitted = Arc::new(AtomicBool::new(false));
        let activity_published = Arc::new(AtomicBool::new(false));
        let gate_closed = Arc::new(AtomicBool::new(false));
        let revalidated_tick = Arc::new(AtomicU64::new(u64::MAX));
        let reader_drain = Arc::new((Mutex::new(()), Condvar::new()));

        let packet_gate = Arc::clone(&gate);
        let packet_lane = Arc::clone(&reader_lane);
        let packet_sequence = Arc::clone(&activity_sequence);
        let packet_generation = Arc::clone(&activity_generation);
        let packet_tick = Arc::clone(&activity_tick);
        let packet_published = Arc::clone(&activity_published);
        let packet_drain = Arc::clone(&reader_drain);
        let packet_admitted = Arc::clone(&reader_admitted);
        let packet_gate_closed = Arc::clone(&gate_closed);
        let packet = thread::spawn(move || {
            let Ok(permit) = acquire_epoch_lane(&*packet_gate, &*packet_lane) else {
                return;
            };
            packet_admitted.store(true, Ordering::Release);
            while !packet_gate_closed.load(Ordering::Acquire) {
                thread::yield_now();
            }
            if publish_new_activity {
                let publication = publish_activity_lane(
                    &*packet_sequence,
                    &*packet_generation,
                    &*packet_tick,
                    FLOW_GENERATION,
                    NEW_ACTIVITY,
                );
                assert_eq!(publication, Ok(()));
                packet_published.store(true, Ordering::Release);
            }
            permit.release().expect("release activity reader");
            let (coordination, wake) = &*packet_drain;
            let guard = coordination.lock().unwrap();
            wake.notify_all();
            drop(guard);
        });

        let watchdog_gate = Arc::clone(&gate);
        let watchdog_lane = Arc::clone(&reader_lane);
        let watchdog_sequence = Arc::clone(&activity_sequence);
        let watchdog_generation = Arc::clone(&activity_generation);
        let watchdog_tick = Arc::clone(&activity_tick);
        let watchdog_closed = Arc::clone(&gate_closed);
        let watchdog_revalidated_tick = Arc::clone(&revalidated_tick);
        let watchdog_drain = Arc::clone(&reader_drain);
        while !reader_admitted.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let transition = LoomIdleTransition {
            gate: watchdog_gate,
            lane: watchdog_lane,
            current: LoomActivityPublication {
                sequence: watchdog_sequence,
                generation: watchdog_generation,
                tick: watchdog_tick,
            },
            retired: None,
            drain: watchdog_drain,
            gate_closed: Some(watchdog_closed),
            revalidated_tick: Some(watchdog_revalidated_tick),
            expected_generation: FLOW_GENERATION,
            timeout_cutoff: TIMEOUT_CUTOFF,
        };
        let clock = LoomMonotonicClockV1::new(TIMEOUT_CUTOFF);
        let timeout_authorized = match attempt_idle_transition(&clock, transition) {
            Ok(IdleTransitionAttempt::Authorized(authorization)) => {
                assert_eq!(authorization.deadline.sampled_at(), TIMEOUT_CUTOFF);
                drop(authorization.reservation);
                true
            }
            Ok(IdleTransitionAttempt::NotDue | IdleTransitionAttempt::Cancelled) => false,
            Err(()) => panic!("idle transition failed"),
        };

        packet.join().unwrap();
        if activity_published.load(Ordering::Acquire) {
            assert!(
                !timeout_authorized,
                "current-flow activity published by an admitted reader must cancel timeout; revalidated_tick={}",
                revalidated_tick.load(Ordering::Acquire)
            );
        } else {
            assert!(
                timeout_authorized,
                "timeout may commit only after the admitted reader drains without newer activity"
            );
        }
        if gate_closed.load(Ordering::Acquire) {
            assert_eq!(
                gate.load(Ordering::Acquire),
                1,
                "cancelled or completed transition must reopen at a fresh epoch"
            );
        }
        });
    }
}

#[test]
#[doc = "pkthere-evidence|watchdog-idle-revalidation-deep|WATCHDOG-IDLE-DEADLINE-001|production-core|loom|atomic_core::loom_tests::production_idle_transition_revalidation_core_is_uncapped_after_reader_drain"]
fn production_idle_transition_revalidation_core_is_uncapped_after_reader_drain() {
    const FLOW_GENERATION: u64 = 1;
    const TIMEOUT_CUTOFF: u64 = 15;
    const NEW_ACTIVITY: u64 = 20;
    for publish_new_activity in [false, true] {
        loom::model(move || {
            let gate = Arc::new(AtomicU64::new(0));
            let reader_lane = Arc::new(AtomicU64::new(0));
            let activity_sequence = Arc::new(AtomicU64::new(0));
            let activity_generation = Arc::new(AtomicU64::new(FLOW_GENERATION));
            let activity_tick = Arc::new(AtomicU64::new(10));
            let reader_drain = Arc::new((Mutex::new(()), Condvar::new()));
            let reader_admitted = Arc::new(AtomicBool::new(false));
            let gate_closed = Arc::new(AtomicBool::new(false));

            let packet_gate = Arc::clone(&gate);
            let packet_lane = Arc::clone(&reader_lane);
            let packet_sequence = Arc::clone(&activity_sequence);
            let packet_generation = Arc::clone(&activity_generation);
            let packet_tick = Arc::clone(&activity_tick);
            let packet_drain = Arc::clone(&reader_drain);
            let packet_admitted = Arc::clone(&reader_admitted);
            let packet_gate_closed = Arc::clone(&gate_closed);
            let packet = thread::spawn(move || {
                let permit = acquire_epoch_lane(&*packet_gate, &*packet_lane)
                    .expect("admit the exact packet reader");
                packet_admitted.store(true, Ordering::Release);
                while !packet_gate_closed.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                if publish_new_activity {
                    assert_eq!(
                        publish_activity_lane(
                            &*packet_sequence,
                            &*packet_generation,
                            &*packet_tick,
                            FLOW_GENERATION,
                            NEW_ACTIVITY,
                        ),
                        Ok(())
                    );
                }
                permit.release().expect("drain exact packet reader");
                let (coordination, wake) = &*packet_drain;
                let guard = coordination.lock().expect("reader-drain coordination");
                wake.notify_all();
                drop(guard);
            });
            while !reader_admitted.load(Ordering::Acquire) {
                thread::yield_now();
            }

            let transition = LoomIdleTransition {
                gate: Arc::clone(&gate),
                lane: Arc::clone(&reader_lane),
                current: LoomActivityPublication {
                    sequence: Arc::clone(&activity_sequence),
                    generation: Arc::clone(&activity_generation),
                    tick: Arc::clone(&activity_tick),
                },
                retired: None,
                drain: reader_drain,
                gate_closed: Some(gate_closed),
                revalidated_tick: None,
                expected_generation: FLOW_GENERATION,
                timeout_cutoff: TIMEOUT_CUTOFF,
            };
            let clock = LoomMonotonicClockV1::new(TIMEOUT_CUTOFF);
            let authorized = match attempt_idle_transition(&clock, transition) {
                Ok(IdleTransitionAttempt::Authorized(authorization)) => {
                    drop(authorization.reservation);
                    true
                }
                Ok(IdleTransitionAttempt::NotDue | IdleTransitionAttempt::Cancelled) => false,
                Err(()) => panic!("idle revalidation core failed"),
            };
            packet.join().expect("packet reader actor");
            assert_eq!(authorized, !publish_new_activity);
            assert_eq!(gate.load(Ordering::Acquire), 1);
        });
    }
}

#[test]
#[doc = "pkthere-evidence|idle-transition-retired|IDLE-TRANSITION-CORE-001|production-core|loom|atomic_core::loom_tests::production_idle_transition_ignores_retired_flow_activity"]
fn production_idle_transition_ignores_retired_flow_activity() {
    const CURRENT_FLOW_GENERATION: u64 = 2;
    const TIMEOUT_CUTOFF: u64 = 15;
    loom::model(|| {
        thread::spawn(|| {
            let gate = Arc::new(AtomicU64::new(0));
            let lane = Arc::new(AtomicU64::new(0));
            let current_sequence = Arc::new(AtomicU64::new(0));
            let current_generation = Arc::new(AtomicU64::new(CURRENT_FLOW_GENERATION));
            let current_tick = Arc::new(AtomicU64::new(10));
            let retired_sequence = Arc::new(AtomicU64::new(0));
            let retired_generation = Arc::new(AtomicU64::new(1));
            let retired_tick = Arc::new(AtomicU64::new(20));

            let transition = LoomIdleTransition {
                gate: Arc::clone(&gate),
                lane: Arc::clone(&lane),
                current: LoomActivityPublication {
                    sequence: current_sequence,
                    generation: current_generation,
                    tick: current_tick,
                },
                retired: Some(LoomActivityPublication {
                    sequence: retired_sequence,
                    generation: retired_generation,
                    tick: retired_tick,
                }),
                drain: Arc::new((Mutex::new(()), Condvar::new())),
                gate_closed: None,
                revalidated_tick: None,
                expected_generation: CURRENT_FLOW_GENERATION,
                timeout_cutoff: TIMEOUT_CUTOFF,
            };
            let clock = LoomMonotonicClockV1::new(TIMEOUT_CUTOFF);
            let result = attempt_idle_transition(&clock, transition);
            let Ok(IdleTransitionAttempt::Authorized(authorization)) = result else {
                panic!("retired activity must not cancel the current-flow timeout");
            };
            assert_eq!(authorization.deadline.sampled_at(), TIMEOUT_CUTOFF);
            drop(authorization.reservation);
            assert_eq!(gate.load(Ordering::Acquire), 1);
        })
        .join()
        .expect("retired-flow idle-transition actor");
    });
}

#[test]
#[doc = "pkthere-evidence|observation-word-coherence|ATOMIC-PUBLICATION-CATALOG-001|primitive-only|loom|atomic_core::loom_tests::primitive_observation_publication_never_exposes_a_mixed_binding"]
fn primitive_observation_publication_never_exposes_a_mixed_binding() {
    loom::model(|| {
        const POLLING: u64 = 5;
        const OBSERVED: u64 = 6;
        let state = Arc::new(AtomicU64::new(POLLING));
        let binding = Arc::new([AtomicU64::new(0)]);
        let tick = Arc::new(AtomicU64::new(0));
        let writer_state = Arc::clone(&state);
        let writer_binding = Arc::clone(&binding);
        let writer_tick = Arc::clone(&tick);
        let writer = thread::spawn(move || {
            publish_observation_words(
                &*writer_state,
                &*writer_binding,
                &*writer_tick,
                POLLING,
                OBSERVED,
                &[41],
                73,
            )
        });
        let reader_state = Arc::clone(&state);
        let reader_binding = Arc::clone(&binding);
        let reader_tick = Arc::clone(&tick);
        let reader = thread::spawn(move || {
            read_observation_binding(
                reader_state.as_ref(),
                reader_binding.as_ref(),
                reader_tick.as_ref(),
                0b11,
                0b10,
            )
        });
        assert_eq!(writer.join().unwrap(), Ok(()));
        if let Some((binding, observed_tick)) = reader.join().unwrap() {
            assert_eq!((binding[0], observed_tick), (41, 73));
        }
    });
}

#[test]
#[doc = "pkthere-evidence|maintenance-publication|ATOMIC-PUBLICATION-CATALOG-001|production-core|loom|atomic_core::loom_tests::production_maintenance_publication_owns_repair_and_never_exposes_stale_late_deadline"]
fn production_maintenance_publication_owns_repair_and_never_exposes_stale_late_deadline() {
    loom::model(|| {
        let epoch = Arc::new(AtomicU64::new(0));
        let deadline = Arc::new(AtomicU64::new(u64::MAX));
        let owner = Arc::new(AtomicBool::new(false));
        let writer_epoch = Arc::clone(&epoch);
        let writer_deadline = Arc::clone(&deadline);
        let writer_owner = Arc::clone(&owner);
        let writer = thread::spawn(move || {
            let authoritative = AtomicU64::new(1);
            let core = MaintenanceRepairCore::new(
                &authoritative,
                &*writer_epoch,
                &*writer_deadline,
                &*writer_owner,
            );
            core.try_begin()
                .expect("claim maintenance repair")
                .publish(7);
        });
        let reader_epoch = Arc::clone(&epoch);
        let reader_deadline = Arc::clone(&deadline);
        let reader = thread::spawn(move || {
            if reader_epoch.load(Ordering::Acquire) == 1 {
                assert_eq!(
                    reader_deadline.load(Ordering::Acquire),
                    7,
                    "published maintenance epoch exposed a stale-late deadline"
                );
            }
        });
        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(epoch.load(Ordering::Acquire), 1);
        assert_eq!(deadline.load(Ordering::Acquire), 7);
        assert!(!owner.load(Ordering::Acquire));
    });
}

#[test]
#[doc = "pkthere-evidence|maintenance-abandonment-successor-exclusion|ATOMIC-PUBLICATION-CATALOG-001|production-core|loom|atomic_core::loom_tests::production_abandoned_maintenance_repair_never_reopens_to_a_successor"]
fn production_abandoned_maintenance_repair_never_reopens_to_a_successor() {
    loom::model(|| {
        let epoch = AtomicU64::new(0);
        let deadline = AtomicU64::new(u64::MAX);
        let owner = AtomicBool::new(false);
        let core = MaintenanceRepairCore::new(&epoch, &epoch, &deadline, &owner);
        let transaction = core.try_begin().expect("claim maintenance repair");
        drop(transaction);
        assert!(
            core.try_begin().is_none(),
            "abandonment must retain the claim so partially written state cannot gain a successor"
        );
        assert!(owner.load(Ordering::Acquire));
    });
}

#[test]
#[should_panic(expected = "weakened abandonment admitted a successor")]
#[doc = "pkthere-evidence|maintenance-abandonment-weakened-release|ATOMIC-PUBLICATION-CATALOG-001|negative-control|loom|atomic_core::loom_tests::weakened_maintenance_abandonment_release_admits_a_successor"]
fn weakened_maintenance_abandonment_release_admits_a_successor() {
    loom::model(|| {
        let epoch = AtomicU64::new(0);
        let deadline = AtomicU64::new(u64::MAX);
        let owner = AtomicBool::new(false);
        let core = MaintenanceRepairCore::new(&epoch, &epoch, &deadline, &owner);
        let transaction = core.try_begin().expect("claim maintenance repair");
        drop(transaction);
        // Exact weakened control: restoring the old Drop behavior reopens the
        // claim even though an interrupted writer could have changed only the
        // deadline word.
        owner.store(false, Ordering::Release);
        if core.try_begin().is_some() {
            panic!("weakened abandonment admitted a successor");
        }
    });
}
