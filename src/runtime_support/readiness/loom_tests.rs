use super::{
    ALL_WORKERS_READY, RUNTIME_CONSTRUCTED, RUNTIME_FAILED, RUNTIME_SERVING,
    RuntimeReadinessCoreV1, RuntimeReadinessError, SLOT_EXPECTED, SLOT_FAILED, SLOT_READY,
    WORKERS_SPAWNED, WorkerReadinessSlotV1,
};
use crate::atomic_core::{AtomicU8Authority, LoomAtomicU8};
use crate::authority::{AuditDirection, WorkerAuditIdentity};
use loom::sync::Arc;
use loom::thread;

fn identity(direction: AuditDirection) -> WorkerAuditIdentity {
    WorkerAuditIdentity {
        worker: 0,
        direction,
    }
}

fn readiness_core() -> RuntimeReadinessCoreV1<LoomAtomicU8> {
    RuntimeReadinessCoreV1::new(
        LoomAtomicU8::new(RUNTIME_CONSTRUCTED),
        LoomAtomicU8::new(SLOT_EXPECTED),
        vec![
            WorkerReadinessSlotV1::new(
                identity(AuditDirection::ClientToUpstream),
                LoomAtomicU8::new(SLOT_EXPECTED),
            ),
            WorkerReadinessSlotV1::new(
                identity(AuditDirection::UpstreamToClient),
                LoomAtomicU8::new(SLOT_EXPECTED),
            ),
        ]
        .into_boxed_slice(),
    )
}

#[test]
#[doc = "pkthere-evidence|runtime-readiness-all-workers|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_runtime_serving_requires_every_worker_ready"]
fn loom_readiness_runtime_serving_requires_every_worker_ready() {
    loom::model(|| {
        let core = Arc::new(readiness_core());
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");

        let client_core = Arc::clone(&core);
        let client = thread::spawn(move || {
            client_core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
        });
        let upstream_core = Arc::clone(&core);
        let upstream = thread::spawn(move || {
            upstream_core.publish_worker_ready(1, identity(AuditDirection::UpstreamToClient))
        });

        client.join().expect("join client").expect("client ready");
        upstream
            .join()
            .expect("join upstream")
            .expect("upstream ready");
        assert_eq!(core.try_publish_all_workers_ready(), Ok(None));
        assert_eq!(core.lifecycle_state(), ALL_WORKERS_READY);
        core.publish_serving().expect("runtime serving");
        assert_eq!(core.lifecycle_state(), RUNTIME_SERVING);
    });
}

#[test]
#[doc = "pkthere-evidence|runtime-readiness-worker-loss|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_worker_loss_is_terminal_even_after_ready_publication"]
fn loom_readiness_worker_loss_is_terminal_even_after_ready_publication() {
    loom::model(|| {
        let core = Arc::new(readiness_core());
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");
        let ready_core = Arc::clone(&core);
        let ready = thread::spawn(move || {
            ready_core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
        });
        let failed_core = Arc::clone(&core);
        let failed = thread::spawn(move || failed_core.fail_worker(0));
        let ready_result = ready.join().expect("join ready publisher");
        failed.join().expect("join failure publisher");
        assert!(matches!(
            ready_result,
            Ok(())
                | Err(RuntimeReadinessError::FailedBeforeReady(_))
                | Err(RuntimeReadinessError::InvalidLifecycle)
        ));
        assert_eq!(core.worker_state(0), Some(SLOT_FAILED));
        assert_eq!(core.lifecycle_state(), RUNTIME_FAILED);
        assert!(matches!(
            core.try_publish_all_workers_ready(),
            Err(RuntimeReadinessError::FailedBeforeReady(_))
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|runtime-readiness-serving-race|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_worker_loss_and_serving_have_one_winner"]
fn loom_readiness_worker_loss_and_serving_have_one_winner() {
    loom::model(|| {
        let core = Arc::new(readiness_core());
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");
        core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
            .expect("client ready");
        core.publish_worker_ready(1, identity(AuditDirection::UpstreamToClient))
            .expect("upstream ready");
        assert_eq!(core.try_publish_all_workers_ready(), Ok(None));

        let serving_core = Arc::clone(&core);
        let serving = thread::spawn(move || serving_core.publish_serving());
        let failed_core = Arc::clone(&core);
        let failed = thread::spawn(move || failed_core.fail_worker(0));
        let serving_result = serving.join().expect("join serving publisher");
        failed.join().expect("join failure publisher");
        match core.lifecycle_state() {
            RUNTIME_SERVING => assert!(serving_result.is_ok()),
            RUNTIME_FAILED => assert!(serving_result.is_err()),
            state => panic!("unexpected runtime readiness state {state}"),
        }
        assert_eq!(core.worker_state(0), Some(SLOT_FAILED));
    });
}

#[test]
#[doc = "pkthere-evidence|runtime-readiness-identity-and-duplicate|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_rejects_wrong_identity_and_duplicate_publication"]
fn loom_readiness_rejects_wrong_identity_and_duplicate_publication() {
    loom::model(|| {
        let core = readiness_core();
        assert_eq!(core.lifecycle_state(), RUNTIME_CONSTRUCTED);
        assert!(matches!(
            core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream)),
            Err(RuntimeReadinessError::InvalidLifecycle)
        ));
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");
        assert_eq!(core.lifecycle_state(), WORKERS_SPAWNED);
        assert!(matches!(
            core.publish_worker_ready(0, identity(AuditDirection::UpstreamToClient)),
            Err(RuntimeReadinessError::WrongIdentity { .. })
        ));
        assert_eq!(core.worker_state(0), Some(SLOT_EXPECTED));
        core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
            .expect("first readiness publication");
        assert_eq!(core.worker_state(0), Some(SLOT_READY));
        assert!(matches!(
            core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream)),
            Err(RuntimeReadinessError::DuplicateReady(_))
        ));
    });
}

#[test]
#[should_panic(expected = "weakened readiness publication admitted the wrong worker identity")]
#[doc = "pkthere-evidence|runtime-readiness-unbound-identity-weakened|RUNTIME-READINESS-001|negative-control|loom|runtime_support::readiness::loom_tests::weakened_readiness_publication_without_identity_binding_admits_wrong_worker"]
fn weakened_readiness_publication_without_identity_binding_admits_wrong_worker() {
    loom::model(|| {
        let core = readiness_core();
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");

        // Exact weakened control: publishing the slot state directly omits the
        // production core's slot/identity comparison. A worker carrying the
        // upstream identity can therefore falsely satisfy the client slot.
        let wrong_identity = identity(AuditDirection::UpstreamToClient);
        assert_ne!(core.workers[0].identity, wrong_identity);
        core.workers[0].state.store_release(SLOT_READY);
        core.publish_worker_ready(1, wrong_identity)
            .expect("upstream worker ready");
        assert_eq!(core.try_publish_all_workers_ready(), Ok(None));
        core.publish_serving().expect("weakened runtime serving");
        if core.lifecycle_state() == RUNTIME_SERVING {
            panic!("weakened readiness publication admitted the wrong worker identity");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|loom-readiness-control-plane-required|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_control_plane_is_required_for_runtime_serving"]
fn loom_readiness_control_plane_is_required_for_runtime_serving() {
    loom::model(|| {
        let core = readiness_core();
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
            .expect("client ready");
        core.publish_worker_ready(1, identity(AuditDirection::UpstreamToClient))
            .expect("upstream ready");
        assert_eq!(core.try_publish_all_workers_ready(), Ok(None));
        assert_eq!(
            core.publish_serving(),
            Err(RuntimeReadinessError::InvalidLifecycle)
        );
        core.publish_control_plane_ready()
            .expect("control plane ready");
        core.publish_serving().expect("runtime serving");
        assert_eq!(core.lifecycle_state(), RUNTIME_SERVING);
    });
}

#[test]
#[doc = "pkthere-evidence|loom-readiness-control-plane-failure|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_control_plane_failure_prevents_runtime_serving"]
fn loom_readiness_control_plane_failure_prevents_runtime_serving() {
    loom::model(|| {
        let core = Arc::new(readiness_core());
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_worker_ready(0, identity(AuditDirection::ClientToUpstream))
            .expect("client ready");
        core.publish_worker_ready(1, identity(AuditDirection::UpstreamToClient))
            .expect("upstream ready");
        let ready_core = Arc::clone(&core);
        let ready = thread::spawn(move || ready_core.publish_control_plane_ready());
        let failed_core = Arc::clone(&core);
        let failed = thread::spawn(move || failed_core.fail_control_plane());
        let ready_result = ready.join().expect("join readiness publisher");
        failed.join().expect("join failure publisher");
        assert_eq!(core.lifecycle_state(), RUNTIME_FAILED);
        assert!(core.publish_serving().is_err());
        assert!(ready_result.is_ok() || ready_result.is_err());
    });
}

#[test]
#[doc = "pkthere-evidence|runtime-readiness-retained-drop|RUNTIME-READINESS-001|production-core|loom|runtime_support::readiness::loom_tests::loom_readiness_abandonment_fact_excludes_serving_without_cleanup_or_wake"]
fn loom_readiness_abandonment_fact_excludes_serving_without_cleanup_or_wake() {
    loom::model(|| {
        let core = readiness_core();
        core.publish_workers_spawned().expect("workers spawned");
        core.publish_control_plane_ready()
            .expect("control plane ready");

        // Production abandonment Drop performs exactly this fixed terminal
        // publication and intentionally does not run the wake protocol.
        core.lifecycle.store_release(RUNTIME_FAILED);

        assert_eq!(core.lifecycle_state(), RUNTIME_FAILED);
        assert!(core.publish_serving().is_err());
        assert!(matches!(
            core.try_publish_all_workers_ready(),
            Err(RuntimeReadinessError::InvalidLifecycle)
        ));
    });
}
