use super::{LoomAtomicBool, WorkerSocketOwnershipClaimV1};
use loom::sync::Arc;
use loom::thread;

#[test]
#[doc = "pkthere-evidence|worker-socket-physical-owner-claim|WORKER-RESOURCE-RETURN-001|production-core|loom|atomic_core::worker_socket_ownership_loom::production_worker_socket_claim_has_one_prepared_owner"]
fn production_worker_socket_claim_has_one_prepared_owner() {
    loom::model(|| {
        let core = Arc::new(WorkerSocketOwnershipClaimV1::new(LoomAtomicBool::new(
            false,
        )));
        let first = Arc::clone(&core);
        let second = Arc::clone(&core);
        let a = thread::spawn(move || first.try_prepare());
        let b = thread::spawn(move || second.try_prepare());
        assert_ne!(
            a.join().expect("first claimant"),
            b.join().expect("second claimant"),
            "exactly one physical publication owner must be prepared",
        );
        assert!(!core.try_prepare());
    });
}

#[test]
#[doc = "pkthere-evidence|worker-socket-physical-owner-retirement|WORKER-RESOURCE-RETURN-001|production-core|loom|atomic_core::worker_socket_ownership_loom::production_worker_socket_claim_reopens_only_after_control_plane_retirement"]
fn production_worker_socket_claim_reopens_only_after_control_plane_retirement() {
    loom::model(|| {
        let core = WorkerSocketOwnershipClaimV1::new(LoomAtomicBool::new(false));
        assert!(core.try_prepare());
        assert!(!core.try_prepare());
        core.retire_control_plane();
        assert!(core.try_prepare());
    });
}
