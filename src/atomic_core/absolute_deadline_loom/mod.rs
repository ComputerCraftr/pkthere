use super::AbsoluteDeadlineCoreV1;

#[test]
#[doc = "pkthere-evidence|absolute-deadline-no-drift|ABSOLUTE-DEADLINE-CORE-001|production-core|loom|atomic_core::absolute_deadline_loom::production_absolute_deadline_skips_without_rescheduling_from_observation"]
fn production_absolute_deadline_skips_without_rescheduling_from_observation() {
    loom::model(|| {
        loom::thread::spawn(|| {
            let mut core =
                AbsoluteDeadlineCoreV1::new(0, 1_000, 3, 0).expect("rational deadline core");
            assert_eq!(core.skip_past(666), Ok(3));
            assert_eq!(core.next_deadline(), Ok(1_000));
            assert_eq!(core.advance_by(1), Ok(4));
            assert_eq!(core.next_deadline(), Ok(1_333));
        })
        .join()
        .expect("deadline owner actor");
    });
}

#[test]
#[should_panic(expected = "observation-relative deadline drifted from the absolute cadence")]
#[doc = "pkthere-evidence|absolute-deadline-observation-relative-weakened|ABSOLUTE-DEADLINE-CORE-001|negative-control|loom|atomic_core::absolute_deadline_loom::weakened_absolute_deadline_reschedules_from_observation"]
fn weakened_absolute_deadline_reschedules_from_observation() {
    loom::model(|| {
        loom::thread::spawn(|| {
            let mut weakened = AbsoluteDeadlineCoreV1::new(666, 1_000, 3, 0)
                .expect("observation-relative deadline core");
            weakened.advance_by(1).expect("advance weakened cadence");
            assert_eq!(
                weakened.next_deadline(),
                Ok(1_333),
                "observation-relative deadline drifted from the absolute cadence"
            );
        })
        .join()
        .expect("weakened deadline owner actor");
    });
}

#[test]
#[doc = "pkthere-evidence|absolute-deadline-domain-independence|TIMING-DOMAIN-SEPARATION-001|production-core|loom|atomic_core::absolute_deadline_loom::production_absolute_deadline_owners_advance_independently"]
fn production_absolute_deadline_owners_advance_independently() {
    loom::model(|| {
        let first = loom::thread::spawn(|| {
            let mut core = AbsoluteDeadlineCoreV1::new(0, 10, 1, 1).expect("first domain");
            core.skip_past(35).expect("advance first domain");
            core.next_deadline().expect("first deadline")
        });
        let second = loom::thread::spawn(|| {
            let mut core = AbsoluteDeadlineCoreV1::new(0, 7, 1, 1).expect("second domain");
            core.skip_past(15).expect("advance second domain");
            core.next_deadline().expect("second deadline")
        });
        assert_eq!(first.join().expect("first actor"), 40);
        assert_eq!(second.join().expect("second actor"), 21);
    });
}

#[test]
#[should_panic(expected = "shared deadline core coupled independent timing domains")]
#[doc = "pkthere-evidence|absolute-deadline-domain-sharing-weakened|TIMING-DOMAIN-SEPARATION-001|negative-control|loom|atomic_core::absolute_deadline_loom::weakened_absolute_deadline_owners_share_one_cadence_core"]
fn weakened_absolute_deadline_owners_share_one_cadence_core() {
    loom::model(|| {
        let shared = loom::sync::Arc::new(loom::sync::Mutex::new(
            AbsoluteDeadlineCoreV1::new(0, 10, 1, 1).expect("shared weakened domain"),
        ));
        let first_shared = loom::sync::Arc::clone(&shared);
        let first = loom::thread::spawn(move || {
            let mut core = first_shared.lock().expect("first shared deadline owner");
            core.skip_past(35).expect("advance first shared domain");
            core.next_deadline().expect("first shared deadline")
        });
        let second_shared = loom::sync::Arc::clone(&shared);
        let second = loom::thread::spawn(move || {
            let mut core = second_shared.lock().expect("second shared deadline owner");
            core.skip_past(15).expect("advance second shared domain");
            core.next_deadline().expect("second shared deadline")
        });
        assert_eq!(
            (
                first.join().expect("first weakened actor"),
                second.join().expect("second weakened actor"),
            ),
            (40, 21),
            "shared deadline core coupled independent timing domains"
        );
    });
}
