use super::{TX_ROLLOVER_LANE_CAPACITY, TxRolloverCompletionPermitV1, TxRolloverCompletionV1};
use crate::atomic_core::deferred_spsc_v1;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

#[test]
#[doc = "pkthere-evidence|tx-rollover-owned-completion|LIFECYCLE-API-SURFACE-001|production-core|loom|control_plane::session_controls::rollover_loom_tests::production_rollover_cancellation_returns_only_to_its_owned_flow_lane"]
fn production_rollover_cancellation_returns_only_to_its_owned_flow_lane() {
    loom::model(|| {
        let (completion, mut worker) =
            deferred_spsc_v1::<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>()
                .expect("completion lane");
        let permit = TxRolloverCompletionPermitV1 {
            flow_index: 7,
            lane: completion,
        };
        let observed = Arc::new(AtomicBool::new(false));
        let control = thread::spawn(move || {
            permit
                .resolve_shutdown()
                .expect("actual cancellation transaction")
        });
        let observed_by_worker = Arc::clone(&observed);
        let worker = thread::spawn(move || {
            loop {
                if let Some(completion) = worker.try_pop().expect("completion lane remains valid") {
                    assert!(!completion.is_activated());
                    assert!(!completion.is_awaiting_handshake());
                    observed_by_worker.store(true, Ordering::Release);
                    break;
                }
                thread::yield_now();
            }
            worker.close();
        });
        let returned = control.join().expect("control owner");
        worker.join().expect("worker owner");
        assert_eq!(returned.flow_index, 7);
        returned.lane.terminal_release();
        assert!(observed.load(Ordering::Acquire));
    });
}

#[test]
#[doc = "pkthere-evidence|tx-rollover-shutdown-closed-consumer|PROCESS-SHUTDOWN-FINALITY-001|production-core|loom|control_plane::session_controls::rollover_loom_tests::shutdown_returns_exact_completion_lane_after_worker_consumer_closes"]
fn shutdown_returns_exact_completion_lane_after_worker_consumer_closes() {
    loom::model(|| {
        let (completion, worker) =
            deferred_spsc_v1::<TxRolloverCompletionV1, TX_ROLLOVER_LANE_CAPACITY>()
                .expect("completion lane");
        let permit = TxRolloverCompletionPermitV1 {
            flow_index: 9,
            lane: completion,
        };
        let worker = thread::spawn(move || worker.close());
        worker.join().expect("worker consumer terminal");
        let returned = permit
            .resolve_shutdown()
            .expect("closed worker is terminal shutdown evidence");
        assert_eq!(returned.flow_index, 9);
        returned.lane.terminal_release();
    });
}

#[test]
#[should_panic(expected = "weakened rollover result crossed its flow owner")]
#[doc = "pkthere-evidence|tx-rollover-wrong-flow-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom|control_plane::session_controls::rollover_loom_tests::weakened_copied_flow_and_fabricated_result_can_cross_completion_lanes"]
fn weakened_copied_flow_and_fabricated_result_can_cross_completion_lanes() {
    loom::model(|| {
        let (mut lane_zero, mut worker_zero) =
            deferred_spsc_v1::<bool, TX_ROLLOVER_LANE_CAPACITY>().expect("lane zero");
        let (mut lane_one, mut worker_one) =
            deferred_spsc_v1::<bool, TX_ROLLOVER_LANE_CAPACITY>().expect("lane one");
        let copied_flow = 1_usize;
        let fabricated_activated = true;
        let lanes = [&mut lane_zero, &mut lane_one];
        lanes[copied_flow]
            .try_push(fabricated_activated)
            .expect("weakened completion");
        let zero = worker_zero.try_pop().expect("lane zero");
        let one = worker_one.try_pop().expect("lane one");
        lane_zero.terminal_release();
        lane_one.terminal_release();
        worker_zero.close();
        worker_one.close();
        assert!(
            zero == Some(true) && one.is_none(),
            "weakened rollover result crossed its flow owner"
        );
    });
}
