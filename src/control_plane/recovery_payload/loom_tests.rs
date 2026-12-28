use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::recovery_payload::test_support::retained_completion;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};

#[test]
#[doc = "pkthere-evidence|bound-recovery-completion-publication|WORKER-RESOURCE-RETURN-001|production-core|loom|control_plane::recovery_payload::loom_tests::production_bound_recovery_completion_publishes_exactly_once"]
fn production_bound_recovery_completion_publishes_exactly_once() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| loom::model(check_bound_recovery_completion_publication))
        .expect("spawn deep recovery model")
        .join()
        .expect("deep recovery model");
}

fn check_bound_recovery_completion_publication() {
    let publications = loom::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let (wake, _wake_consumer) = pending_control_wake_v1();
            let mut bootstrap =
                super::recovery_payload_lanes_v1(1, &wake).expect("modeled recovery lanes");
            let mut worker = bootstrap
                .take_client_worker(0)
                .expect("modeled worker recovery endpoint");
            let mut control = bootstrap
                .take_control_plane()
                .expect("modeled control recovery endpoint");
            let probe = std::sync::Arc::new(());
            // The consuming transaction itself owns `&mut WorkerRecoveryPayloadV1`,
            // so a second production publisher cannot coexist. Exercise that
            // actual terminal core uncapped; the weakened control below supplies
            // the concurrent duplicate-permit schedule that the type excludes.
            retained_completion(&mut worker, probe)
                .terminalize()
                .expect("publish bound modeled completion");
            let request = control.lanes[0]
                .completions
                .try_pop()
                .expect("consume modeled completion")
                .expect("one modeled completion publication");
            assert!(request.retention_probe.is_some());
            assert!(
                control.lanes[0]
                    .completions
                    .try_pop()
                    .expect("check duplicate modeled completion")
                    .is_none(),
                "consuming publication emitted more than once"
            );
            let super::WorkerRecoveryPayloadV1 {
                retention,
                tasks,
                completions,
                wake: _,
            } = worker;
            retention.retention.terminal_release();
            tasks.close();
            completions.terminal_release();
            let lane = control
                .lanes
                .into_vec()
                .pop()
                .expect("one modeled recovery lane");
            lane.retention.close();
            lane.tasks.terminal_release();
            lane.completions.close();
            1_usize
        })
        .expect("spawn modeled recovery transaction");
    assert_eq!(
        publications.join().expect("modeled recovery transaction"),
        1
    );
}

#[test]
#[should_panic(expected = "cloneable weakened recovery permit published twice")]
#[doc = "pkthere-evidence|bound-recovery-completion-duplicate-negative|WORKER-RESOURCE-RETURN-001|negative-control|loom|control_plane::recovery_payload::loom_tests::weakened_cloneable_recovery_permit_publishes_twice"]
fn weakened_cloneable_recovery_permit_publishes_twice() {
    loom::model(|| {
        let publications = Arc::new(AtomicUsize::new(0));
        let duplicate = Arc::clone(&publications);
        let first = loom::thread::spawn(move || {
            duplicate.fetch_add(1, Ordering::Release);
        });
        let duplicate = Arc::clone(&publications);
        let second = loom::thread::spawn(move || {
            duplicate.fetch_add(1, Ordering::Release);
        });
        first.join().expect("first weakened publication");
        second.join().expect("second weakened publication");
        assert_eq!(
            publications.load(Ordering::Acquire),
            1,
            "cloneable weakened recovery permit published twice"
        );
    });
}
