use super::{
    ClientFlowCompletionPermitV1, ClientFlowTransitionCompletionV1,
    StaleAssociationCompletionPermitV1, StaleAssociationTransitionCompletionV1,
    TRANSITION_LANE_CAPACITY,
};
use crate::atomic_core::deferred_spsc_v1;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

#[test]
#[doc = "pkthere-evidence|control-transition-owned-completion|LIFECYCLE-API-SURFACE-001|production-core|loom|control_plane::transitions::loom_tests::production_owned_completion_survives_retry_and_terminalizes_its_exact_lane_once"]
fn production_owned_completion_survives_retry_and_terminalizes_its_exact_lane_once() {
    loom::model(|| {
        let (completion, mut worker) =
            deferred_spsc_v1::<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>()
                .expect("completion lane");
        let permit = StaleAssociationCompletionPermitV1 {
            worker_index: 0,
            completion,
        };
        let observed = Arc::new(AtomicBool::new(false));
        let control = thread::spawn(move || {
            thread::yield_now();
            permit
                .terminalize_recovered_for_test()
                .expect("exact completion")
        });
        let observed_by_worker = Arc::clone(&observed);
        let worker = thread::spawn(move || {
            loop {
                if let Some(completion) = worker.try_pop().expect("completion lane remains valid") {
                    assert!(matches!(
                        completion,
                        StaleAssociationTransitionCompletionV1::Recovered
                    ));
                    observed_by_worker.store(true, Ordering::Release);
                    break;
                }
                thread::yield_now();
            }
            worker.close();
        });
        let completed = control.join().expect("control completion");
        worker.join().expect("worker completion");
        assert_eq!(completed.worker_index, 0);
        completed.completion.terminal_release();
        assert!(observed.load(Ordering::Acquire));
    });
}

#[test]
#[doc = "pkthere-evidence|control-transition-shutdown-completion|LIFECYCLE-API-SURFACE-001|production-core|loom|control_plane::transitions::loom_tests::production_shutdown_rejection_consumes_exact_client_flow_completion_authority"]
fn production_shutdown_rejection_consumes_exact_client_flow_completion_authority() {
    loom::model(|| {
        let (completion, mut worker) =
            deferred_spsc_v1::<ClientFlowTransitionCompletionV1, TRANSITION_LANE_CAPACITY>()
                .expect("completion lane");
        let permit = ClientFlowCompletionPermitV1 {
            flow_index: 3,
            completion,
        };
        let control = thread::spawn(move || {
            permit
                .terminalize_rejected_for_test()
                .expect("shutdown rejection")
        });
        let worker = thread::spawn(move || {
            loop {
                if let Some(completion) = worker.try_pop().expect("completion lane remains valid") {
                    assert!(matches!(
                        completion,
                        ClientFlowTransitionCompletionV1::Rejected
                    ));
                    break;
                }
                thread::yield_now();
            }
            worker.close();
        });
        let completed = control.join().expect("control completion");
        worker.join().expect("worker completion");
        assert_eq!(completed.flow_index, 3);
        completed.completion.terminal_release();
    });
}

#[test]
#[should_panic(expected = "weakened copied transition index crossed completion lanes")]
#[doc = "pkthere-evidence|control-transition-wrong-owner-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom|control_plane::transitions::loom_tests::weakened_copied_index_can_pair_a_terminal_result_with_the_wrong_lane"]
fn weakened_copied_index_can_pair_a_terminal_result_with_the_wrong_lane() {
    loom::model(|| {
        let (mut lane_zero, mut worker_zero) =
            deferred_spsc_v1::<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>()
                .expect("lane zero");
        let (mut lane_one, mut worker_one) =
            deferred_spsc_v1::<StaleAssociationTransitionCompletionV1, TRANSITION_LANE_CAPACITY>()
                .expect("lane one");
        // This deliberately recreates the removed API: a copied index selects
        // a producer independently of the owned request.
        let copied_indices = [1_usize, 0_usize];
        let lanes = [&mut lane_zero, &mut lane_one];
        assert!(
            lanes[copied_indices[0]]
                .try_push(StaleAssociationTransitionCompletionV1::Recovered)
                .is_ok(),
            "weakened completion"
        );
        assert!(
            lanes[copied_indices[1]]
                .try_push(StaleAssociationTransitionCompletionV1::Rejected)
                .is_ok(),
            "weakened completion"
        );
        let zero = worker_zero.try_pop().expect("lane zero");
        let one = worker_one.try_pop().expect("lane one");
        assert!(
            matches!(
                zero,
                Some(StaleAssociationTransitionCompletionV1::Recovered)
            ) && matches!(one, Some(StaleAssociationTransitionCompletionV1::Rejected)),
            "weakened copied transition index crossed completion lanes"
        );
    });
}
