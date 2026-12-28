use super::AtomicBoolAuthority;

/// One AcqRel linearization point for the physical worker socket owner of a
/// lane. The surrounding consuming publication types carry the resource;
/// this core prevents duplicate preparation for the same lane generation.
pub(crate) struct WorkerSocketOwnershipClaimV1<Atomic> {
    owned: Atomic,
}

impl<Atomic> WorkerSocketOwnershipClaimV1<Atomic>
where
    Atomic: AtomicBoolAuthority,
{
    pub(crate) const fn new(owned: Atomic) -> Self {
        Self { owned }
    }

    pub(crate) fn try_prepare(&self) -> bool {
        self.owned.claim_acqrel()
    }

    pub(crate) fn retire_control_plane(&self) {
        self.owned.store_release(false);
    }
}

#[cfg(all(test, miri))]
mod miri_tests {
    use super::WorkerSocketOwnershipClaimV1;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    #[test]
    #[doc = "pkthere-miri|Worker socket I/O publication claim and physical-owner custody release exactly once|pkthere|--bin|pkthere|atomic_core::worker_socket_ownership::miri_tests::worker_socket_claim_rejects_duplicate_owner_and_releases_exact_resource"]
    fn worker_socket_claim_rejects_duplicate_owner_and_releases_exact_resource() {
        let claim = WorkerSocketOwnershipClaimV1::new(AtomicBool::new(false));
        let physical = Arc::new(());

        assert!(claim.try_prepare());
        let exact_owner = Arc::clone(&physical);
        assert!(!claim.try_prepare());
        assert_eq!(Arc::strong_count(&physical), 2);

        claim.retire_control_plane();
        drop(exact_owner);
        assert_eq!(Arc::strong_count(&physical), 1);
        assert!(claim.try_prepare());
        claim.retire_control_plane();
    }
}
