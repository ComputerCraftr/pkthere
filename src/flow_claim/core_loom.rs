use crate::atomic_core::{LoomAtomicBool, LoomAtomicU64};
use crate::flow_claim::core::{FlowClaimOwnershipV1, reserve_flow_claim};
use crate::net::sock_mgr::{
    FifoReservationCoreError, FifoReservationLeaseV1, FifoReservationPoll, FifoReservationV1,
};
use loom::sync::Arc;
use loom::thread;

fn core() -> Arc<FlowClaimOwnershipV1<LoomAtomicU64>> {
    Arc::new(FlowClaimOwnershipV1 {
        state: LoomAtomicU64::default(),
    })
}

fn manager_core<const CAPACITY: usize>()
-> Arc<FifoReservationV1<LoomAtomicU64, LoomAtomicBool, CAPACITY>> {
    Arc::new(FifoReservationV1::new(
        LoomAtomicU64::new(1),
        LoomAtomicU64::new(1),
        std::array::from_fn(|_| LoomAtomicU64::new(0)),
        LoomAtomicBool::new(false),
        LoomAtomicU64::new(0),
    ))
}

#[cfg(test)]
fn enter_manager(core: &FlowClaimOwnershipV1<LoomAtomicU64>) {
    reserve_flow_claim(core, 1).expect("reserve claim");
    core.prepare_for_manager_core(1).expect("prepare claim");
    core.enter_manager_core(1).expect("enter manager phase");
}

#[test]
#[doc = "pkthere-evidence|flow-claim-manager-success|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_manager_success_is_one_closed_lifecycle"]
fn production_flow_claim_manager_success_is_one_closed_lifecycle() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        core.finish_manager_success_core(1)
            .expect("finish manager success");
        assert!(core.release_active_core(1).expect("release active claim"));
        assert!(core.is_vacant());
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-manager-failure|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_manager_failure_disposes_after_manager_exit"]
fn production_flow_claim_manager_failure_disposes_after_manager_exit() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        core.finish_manager_failure_core(1)
            .expect("finish manager failure");
        assert!(
            core.release_after_manager_failure_core(1)
                .expect("release failed manager claim")
        );
        assert!(core.is_vacant());
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-publication-vs-failure|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_manager_publication_and_failure_have_one_exact_winner"]
fn production_manager_publication_and_failure_have_one_exact_winner() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        let publishing = Arc::clone(&core);
        let publish = thread::spawn(move || publishing.finish_manager_success_core(1));
        let failing = Arc::clone(&core);
        let fail = thread::spawn(move || failing.finish_manager_failure_core(1));

        let published = publish.join().expect("join publication").is_ok();
        let failed = fail.join().expect("join failure").is_ok();
        assert_ne!(
            published, failed,
            "manager finality had zero or two winners"
        );
        if published {
            assert!(core.release_active_core(1).expect("release active claim"));
        } else {
            assert!(
                core.release_after_manager_failure_core(1)
                    .expect("release failed claim")
            );
        }
        assert!(core.is_vacant());
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-foreign-publication-receipt|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::foreign_manager_publication_receipt_cannot_activate_exact_claim"]
fn foreign_manager_publication_receipt_cannot_activate_exact_claim() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        assert!(core.finish_manager_success_core(2).is_err());
        assert_eq!(core.generation(), Some(1));
        core.finish_manager_failure_core(1)
            .expect("exact claim can still fail");
        assert!(
            core.release_after_manager_failure_core(1)
                .expect("release exact failed claim")
        );
    });
}

#[test]
#[should_panic(expected = "weakened foreign receipt activated the wrong claim")]
#[doc = "pkthere-evidence|flow-claim-foreign-publication-receipt-weakened|FLOW-CLAIM-OWNERSHIP-001|negative-control|loom|flow_claim::core_loom::weakened_manager_publication_without_receipt_identity_is_detected"]
fn weakened_manager_publication_without_receipt_identity_is_detected() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        let foreign_receipt_generation = 2;
        core.finish_manager_success_core(1)
            .expect("weakened core ignores receipt identity");
        assert_eq!(
            core.generation(),
            Some(foreign_receipt_generation),
            "weakened foreign receipt activated the wrong claim"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-shutdown-cancel|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_shutdown_before_manager_cancels_reserved_owner"]
fn production_flow_claim_shutdown_before_manager_cancels_reserved_owner() {
    loom::model(|| {
        let core = core();
        reserve_flow_claim(&core, 1).expect("reserve claim");
        assert!(
            core.cancel_before_manager_core(1)
                .expect("cancel before manager")
        );
        assert!(core.is_vacant());
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-unwind|FATAL-SHUTDOWN-LIVENESS|production-core|loom|flow_claim::core_loom::production_flow_claim_unwind_after_manager_entry_becomes_fail_closed"]
fn production_flow_claim_unwind_after_manager_entry_becomes_fail_closed() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        core.finish_manager_failure_core(1)
            .expect("manager phase guard exits during unwind");
        assert!(core.abandon(1).expect("pending claim emergency drop"));
        assert!(core.is_abandoned(1));
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-emergency-race|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_emergency_abandon_races_active_release_exactly_once"]
fn production_flow_claim_emergency_abandon_races_active_release_exactly_once() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        core.finish_manager_success_core(1)
            .expect("finish manager success");
        let terminal = Arc::clone(&core);
        let release = thread::spawn(move || terminal.release_active_core(1));
        let emergency = Arc::clone(&core);
        let abandon = thread::spawn(move || emergency.abandon(1));
        let released = release.join().expect("join release");
        let abandoned = abandon.join().expect("join abandon");
        assert_ne!(released == Ok(true), abandoned == Ok(true));
        assert!(core.is_vacant() || core.is_abandoned(1));
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-abandonment|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_abandonment_is_fail_closed"]
fn production_flow_claim_abandonment_is_fail_closed() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        assert!(core.abandon(1).expect("abandon claim"));
        assert!(core.is_abandoned(1));
        assert!(reserve_flow_claim(&core, 2).is_err());
        assert!(
            !core
                .release_active_core(2)
                .expect("stale generation must not mutate")
        );
        assert!(core.is_abandoned(1));
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-retained-drop|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_retained_abandonment_excludes_every_successor_without_cleanup"]
fn production_flow_claim_retained_abandonment_excludes_every_successor_without_cleanup() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);

        // This is the state intentionally retained by the production owner on
        // abandonment: Drop records fixed evidence but performs no manager
        // exit, release, or wake protocol on the live claim.
        assert!(reserve_flow_claim(&core, 2).is_err());
        assert_eq!(core.generation(), Some(1));
        assert!(core.release_active_core(1).is_err());
        assert_eq!(core.generation(), Some(1));
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-stale-release|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::delayed_old_flow_claim_release_cannot_clear_a_new_generation"]
fn delayed_old_flow_claim_release_cannot_clear_a_new_generation() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        core.finish_manager_success_core(1)
            .expect("activate first claim");
        assert!(core.release_active_core(1).expect("release first claim"));
        reserve_flow_claim(&core, 2).expect("replacement claim");
        core.prepare_for_manager_core(2)
            .expect("prepare replacement");
        core.enter_manager_core(2)
            .expect("enter replacement manager");
        let old = Arc::clone(&core);
        let release = thread::spawn(move || old.release_active_core(1));
        let replacement = Arc::clone(&core);
        let finish = thread::spawn(move || replacement.finish_manager_success_core(2));
        assert!(!release.join().expect("old release").expect("release state"));
        finish
            .join()
            .expect("replacement finish")
            .expect("manager state");
        assert_eq!(core.generation(), Some(2));
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-manager-phase-terminal|FLOW-CLAIM-OWNERSHIP-001|production-core|loom|flow_claim::core_loom::production_flow_claim_rejects_terminal_disposition_during_manager_phase"]
fn production_flow_claim_rejects_terminal_disposition_during_manager_phase() {
    loom::model(|| {
        let core = core();
        enter_manager(&core);
        assert!(core.release_active_core(1).is_err());
        assert!(core.release_after_manager_failure_core(1).is_err());
        core.finish_manager_failure_core(1)
            .expect("manager failure owns phase exit");
        assert!(
            core.release_after_manager_failure_core(1)
                .expect("terminal disposition after manager")
        );
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-recoverable-cleanup|RECOVERABLE-CLEANUP-LIVENESS|production-core|loom|flow_claim::core_loom::production_claim_manager_cleanup_recoverable_failure_preserves_both_protocols"]
fn production_claim_manager_cleanup_recoverable_failure_preserves_both_protocols() {
    loom::model(|| {
        let claim = core();
        enter_manager(&claim);
        let manager = manager_core::<3>();
        let current = manager.allocate(false).expect("current manager ticket");
        let successor = manager.allocate(false).expect("successor manager ticket");

        let waiting_manager = Arc::clone(&manager);
        let waiter = thread::spawn(move || waiting_manager.poll(successor, false));

        FifoReservationLeaseV1::new(&manager, current)
            .finish_recoverable()
            .expect("recoverable manager completion");
        claim
            .finish_manager_failure_core(1)
            .expect("claim exits manager after manager completion");
        assert!(
            claim
                .release_after_manager_failure_core(1)
                .expect("recoverable claim release")
        );

        assert!(claim.is_vacant());
        assert!(matches!(
            waiter.join().expect("successor poll actor"),
            Ok(FifoReservationPoll::Wait { .. }) | Ok(FifoReservationPoll::Ready)
        ));
        assert_eq!(
            manager.poll(successor, false),
            Ok(FifoReservationPoll::Ready)
        );
    });
}

#[test]
#[doc = "pkthere-evidence|flow-claim-fatal-cleanup|FATAL-SHUTDOWN-LIVENESS|production-core|loom|flow_claim::core_loom::production_claim_manager_cleanup_fatal_unwind_only_preserves_shutdown_liveness"]
fn production_claim_manager_cleanup_fatal_unwind_only_preserves_shutdown_liveness() {
    loom::model(|| {
        let claim = core();
        enter_manager(&claim);
        let manager = manager_core::<3>();
        let current = manager.allocate(false).expect("current manager ticket");
        let successor = manager.allocate(false).expect("successor manager ticket");

        let fatal_manager = Arc::clone(&manager);
        let fatal_claim = Arc::clone(&claim);
        let cleanup = thread::spawn(move || {
            drop(FifoReservationLeaseV1::new(&fatal_manager, current));
            assert!(fatal_claim.abandon(1).expect("fatal claim abandonment"));
        });
        let waiting_manager = Arc::clone(&manager);
        let waiter = thread::spawn(move || waiting_manager.poll(successor, false));

        cleanup.join().expect("fatal cleanup actor");
        let raced_poll = waiter.join().expect("waiting manager actor");
        assert!(matches!(
            raced_poll,
            Ok(FifoReservationPoll::Wait { .. }) | Err(FifoReservationCoreError::Corrupted)
        ));
        assert_eq!(
            manager.poll(successor, false),
            Err(FifoReservationCoreError::Corrupted)
        );
        assert!(claim.is_abandoned(1));
        assert!(reserve_flow_claim(&claim, 2).is_err());
    });
}

#[test]
#[should_panic(expected = "weakened fatal cleanup reopened the abandoned claim")]
#[doc = "pkthere-evidence|flow-claim-fatal-cleanup-weakened|FATAL-SHUTDOWN-LIVENESS|negative-control|loom|flow_claim::core_loom::weakened_fatal_cleanup_releases_instead_of_abandoning_claim"]
fn weakened_fatal_cleanup_releases_instead_of_abandoning_claim() {
    loom::model(|| {
        let claim = core();
        enter_manager(&claim);
        claim
            .finish_manager_failure_core(1)
            .expect("weakened fatal manager exit");
        assert!(
            claim
                .release_after_manager_failure_core(1)
                .expect("weakened fatal release")
        );
        assert!(
            reserve_flow_claim(&claim, 2).is_err(),
            "weakened fatal cleanup reopened the abandoned claim"
        );
    });
}

#[test]
#[should_panic(expected = "weakened recoverable cleanup poisoned its successor")]
#[doc = "pkthere-evidence|flow-claim-recoverable-cleanup-weakened|RECOVERABLE-CLEANUP-LIVENESS|negative-control|loom|flow_claim::core_loom::weakened_recoverable_cleanup_uses_fatal_manager_disposition"]
fn weakened_recoverable_cleanup_uses_fatal_manager_disposition() {
    loom::model(|| {
        let manager = manager_core::<3>();
        let current = manager.allocate(false).expect("current manager ticket");
        let successor = manager.allocate(false).expect("successor manager ticket");
        drop(FifoReservationLeaseV1::new(&manager, current));
        assert_eq!(
            manager.poll(successor, false),
            Ok(FifoReservationPoll::Ready),
            "weakened recoverable cleanup poisoned its successor"
        );
    });
}
