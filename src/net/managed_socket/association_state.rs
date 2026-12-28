use super::{AssociationState, AssociationStateV1};
use crate::authority::AtomicProtocolId::SocketGateAssociation;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::socket_topology_emergency_failure_code;
use crate::authority::tags::SocketAssociation;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::authority::{load_modeled_copy_cell, store_modeled_copy_cell};

pub(super) trait AssociationClaimAtomicV1: Sized {
    fn new_unclaimed() -> Self;
    fn try_claim(&self) -> bool;
    fn release(&self);
    fn poison(&self);
}

pub(super) trait AssociationStateStorageV1: Sized {
    fn new(state: AssociationStateV1) -> Self;
    fn read_claimed(&self) -> AssociationStateV1;
    fn write_claimed(&self, state: AssociationStateV1);
}

pub(super) struct AssociationStateCoreV1<Atomic, Storage> {
    claimed: Atomic,
    state: Storage,
}

#[must_use = "claimed association-state ownership must publish or release its CAS state"]
pub(super) struct ClaimedAssociationStateV1<'core, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    core: &'core AssociationStateCoreV1<Atomic, Storage>,
    armed: bool,
}

#[must_use = "published association-state ownership must be explicitly released"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PublishedAssociationStateV1<'core, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    core: &'core AssociationStateCoreV1<Atomic, Storage>,
    armed: bool,
}

impl<Atomic, Storage> AssociationStateCoreV1<Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    pub(super) fn new(state: AssociationStateV1) -> Self {
        Self {
            claimed: Atomic::new_unclaimed(),
            state: Storage::new(state),
        }
    }

    pub(super) fn try_claim(&self) -> Option<ClaimedAssociationStateV1<'_, Atomic, Storage>> {
        self.claimed
            .try_claim()
            .then_some(ClaimedAssociationStateV1 {
                core: self,
                armed: true,
            })
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn is_available_for_test(&self) -> bool {
        let Some(claim) = self.try_claim() else {
            return false;
        };
        claim.release();
        true
    }
}

impl<'core, Atomic, Storage> ClaimedAssociationStateV1<'core, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    pub(super) fn snapshot(&self) -> (AssociationState, std::net::SocketAddr) {
        self.core.state.read_claimed().snapshot()
    }

    pub(super) fn association(&self) -> AssociationState {
        self.core.state.read_claimed().association
    }

    pub(super) fn required_local_bind(&self) -> std::net::SocketAddr {
        self.core.state.read_claimed().required_local_bind
    }

    pub(super) fn publish(
        mut self,
        association: AssociationState,
        required_local_bind: std::net::SocketAddr,
    ) -> PublishedAssociationStateV1<'core, Atomic, Storage> {
        self.core
            .state
            .write_claimed(AssociationStateV1::new(association, required_local_bind));
        self.armed = false;
        PublishedAssociationStateV1 {
            core: self.core,
            armed: true,
        }
    }

    pub(super) fn release(mut self) {
        self.core.claimed.release();
        self.armed = false;
    }
}

impl<Atomic, Storage> Drop for ClaimedAssociationStateV1<'_, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-association-state-claimedassociationstate-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.core.claimed.poison();
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_topology_emergency_failure_code(8));
        }
    }
}

impl<Atomic, Storage> PublishedAssociationStateV1<'_, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    pub(super) fn release(mut self) {
        self.armed = false;
        self.core.claimed.release();
    }
}

impl<Atomic, Storage> Drop for PublishedAssociationStateV1<'_, Atomic, Storage>
where
    Atomic: AssociationClaimAtomicV1,
    Storage: AssociationStateStorageV1,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-association-state-publishedassociationstate-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.core.claimed.poison();
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_topology_emergency_failure_code(9));
        }
    }
}

// SAFETY: the private CAS-owned claim is the only read/write path, with
// Acquire/Release publication around every complete Copy state transition.
pub(super) struct StdAssociationStateStorageV1(std::cell::UnsafeCell<AssociationStateV1>);

impl ReviewedSynchronizationOwnerV1 for StdAssociationStateStorageV1 {}

impl AssociationStateStorageV1 for StdAssociationStateStorageV1 {
    fn new(state: AssociationStateV1) -> Self {
        Self(std::cell::UnsafeCell::new(state))
    }

    fn read_claimed(&self) -> AssociationStateV1 {
        // SAFETY: `ClaimedAssociationStateV1` is minted only after the single
        // CAS ownership word changes from false to true. The cell is private,
        // and every read/write occurs through that non-cloneable claim.
        unsafe { *self.0.get() }
    }

    fn write_claimed(&self, state: AssociationStateV1) {
        // SAFETY: the caller holds the unique CAS claim described above. A
        // Release store in the claim's Drop publishes the complete Copy value
        // before another claimant can access the cell.
        unsafe { self.0.get().write(state) };
    }
}

// SAFETY: the only access to the UnsafeCell is through the CAS-owned claim.
// The state is Copy and contains no references, and claim release uses Release
// ordering while acquisition uses AcqRel ordering.
unsafe impl Sync for StdAssociationStateStorageV1 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
// SAFETY: Loom instruments the same private CAS-owned storage contract as the
// standard backend and reports overlapping access to this modeled cell.
pub(super) struct LoomAssociationStateStorageV1(loom::cell::UnsafeCell<AssociationStateV1>);

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ReviewedSynchronizationOwnerV1 for LoomAssociationStateStorageV1 {}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl AssociationStateStorageV1 for LoomAssociationStateStorageV1 {
    fn new(state: AssociationStateV1) -> Self {
        Self(loom::cell::UnsafeCell::new(state))
    }

    fn read_claimed(&self) -> AssociationStateV1 {
        load_modeled_copy_cell(&self.0)
    }

    fn write_claimed(&self, state: AssociationStateV1) {
        store_modeled_copy_cell(&self.0, state);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl AssociationClaimAtomicV1 for loom::sync::atomic::AtomicU8 {
    fn new_unclaimed() -> Self {
        Self::new(0)
    }

    fn try_claim(&self) -> bool {
        self.compare_exchange(
            0,
            1,
            loom::sync::atomic::Ordering::AcqRel,
            loom::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    }

    fn release(&self) {
        self.store(0, loom::sync::atomic::Ordering::Release);
    }

    fn poison(&self) {
        self.store(2, loom::sync::atomic::Ordering::Release);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) type LoomAssociationStateCoreV1 =
    AssociationStateCoreV1<loom::sync::atomic::AtomicU8, LoomAssociationStateStorageV1>;

pub(super) type ProductionAssociationStateCoreV1 = AssociationStateCoreV1<
    AuthorityAtomic<SocketAssociation, std::sync::atomic::AtomicU8>,
    StdAssociationStateStorageV1,
>;

impl AssociationClaimAtomicV1 for AuthorityAtomic<SocketAssociation, std::sync::atomic::AtomicU8> {
    fn new_unclaimed() -> Self {
        Self::new_u8(0, SocketGateAssociation)
    }

    fn try_claim(&self) -> bool {
        self.compare_exchange(
            0,
            1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    }

    fn release(&self) {
        self.store(0, std::sync::atomic::Ordering::Release);
    }

    fn poison(&self) {
        self.store(2, std::sync::atomic::Ordering::Release);
    }
}
#[cfg(test)]
mod association_state_tests {
    use super::{ClaimedAssociationStateV1, ProductionAssociationStateCoreV1};
    use crate::allocation_test_support::count_allocations;
    use crate::net::managed_socket::{AssociationState, AssociationStateV1};
    use std::net::SocketAddr;

    #[test]
    #[doc = "pkthere-miri|Managed-socket association UnsafeCell claim|pkthere|--bin|pkthere|net::managed_socket::association_state::association_state_tests::production_association_claim_exclusively_reads_writes_and_releases"]
    fn production_association_claim_exclusively_reads_writes_and_releases() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1000));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2000));
        let core = ProductionAssociationStateCoreV1::new(AssociationStateV1::new(
            AssociationState::Unconnected { epoch: 1 },
            local,
        ));
        let claim: ClaimedAssociationStateV1<'_, _, _> = core.try_claim().expect("initial claim");
        assert!(core.try_claim().is_none());
        claim
            .publish(AssociationState::Connected { peer, epoch: 2 }, local)
            .release();
        let claim = core.try_claim().expect("released claim");
        assert_eq!(
            claim.snapshot(),
            (AssociationState::Connected { peer, epoch: 2 }, local)
        );
        claim.release();
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-association-state-claimedassociationstate-drop|drop"]
    fn abandoned_production_association_claim_is_allocation_free_and_excludes_successors() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1001));
        let core = ProductionAssociationStateCoreV1::new(AssociationStateV1::new(
            AssociationState::Unconnected { epoch: 1 },
            local,
        ));
        let claim: ClaimedAssociationStateV1<'_, _, _> = core.try_claim().expect("initial claim");
        let ((), allocations) = count_allocations(|| drop(claim));
        assert_eq!(allocations, 0);
        assert!(core.try_claim().is_none());
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-association-state-publishedassociationstate-drop|drop"]
    fn abandoned_published_association_is_allocation_free_and_excludes_successors() {
        let local = SocketAddr::from(([127, 0, 0, 1], 1002));
        let peer = SocketAddr::from(([127, 0, 0, 1], 2002));
        let core = ProductionAssociationStateCoreV1::new(AssociationStateV1::new(
            AssociationState::Unconnected { epoch: 1 },
            local,
        ));
        let published: super::PublishedAssociationStateV1<'_, _, _> = core
            .try_claim()
            .expect("initial claim")
            .publish(AssociationState::Connected { peer, epoch: 2 }, local);

        let ((), allocations) = count_allocations(|| drop(published));

        assert_eq!(allocations, 0);
        assert!(core.try_claim().is_none());
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod association_state_loom {
    use super::{AssociationState, AssociationStateV1, LoomAssociationStateCoreV1};
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU8, Ordering};
    use loom::thread;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    #[doc = "pkthere-evidence|association-coherent-publication|ASSOCIATION-STATE-COHESION-001|production-core|loom|net::managed_socket::association_state::association_state_loom::association_authority_publishes_state_and_required_bind_coherently"]
    fn association_authority_publishes_state_and_required_bind_coherently() {
        loom::model(|| {
            let old_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7);
            let new_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
            let state = Arc::new(LoomAssociationStateCoreV1::new(AssociationStateV1::new(
                AssociationState::Unconnected { epoch: 1 },
                old_bind,
            )));
            let owner = state.try_claim().expect("initial association owner");
            let contender_state = Arc::clone(&state);
            let contender = thread::spawn(move || {
                assert!(
                    contender_state.try_claim().is_none(),
                    "a second actor must not access the physical association cell"
                );
            });
            contender.join().expect("association contender");
            owner
                .publish(AssociationState::Unconnected { epoch: 2 }, new_bind)
                .release();
            let successor = state
                .try_claim()
                .expect("post-publication association owner");
            assert_eq!(
                successor.snapshot(),
                (AssociationState::Unconnected { epoch: 2 }, new_bind)
            );
            successor.release();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|association-claim-unwind|ASSOCIATION-STATE-COHESION-001|production-core|loom|net::managed_socket::association_state::association_state_loom::association_claim_unwind_poison_excludes_successors"]
    fn association_claim_unwind_poison_excludes_successors() {
        loom::model(|| {
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7);
            let state = Arc::new(LoomAssociationStateCoreV1::new(AssociationStateV1::new(
                AssociationState::Unconnected { epoch: 1 },
                bind,
            )));
            let writer_state = Arc::clone(&state);
            let writer = thread::spawn(move || {
                catch_unwind(AssertUnwindSafe(|| {
                    let _claim = writer_state.try_claim().expect("association writer");
                    panic!("injected association owner unwind");
                }))
            });
            assert!(writer.join().expect("association unwind actor").is_err());
            assert!(
                state.try_claim().is_none(),
                "an abandoned association claim must poison the owner word permanently"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened association abandonment admitted a successor")]
    #[doc = "pkthere-evidence|association-claim-unwind-weakened-control|ASSOCIATION-STATE-COHESION-001|negative-control|loom|net::managed_socket::association_state::association_state_loom::weakened_association_abandonment_release_admits_successor"]
    fn weakened_association_abandonment_release_admits_successor() {
        loom::model(|| {
            let owner = Arc::new(AtomicU8::new(0));
            assert_eq!(
                owner.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire),
                Ok(0)
            );
            // Exact weakening: abandonment publishes Free instead of Poisoned.
            owner.store(0, Ordering::Release);
            if owner
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                panic!("weakened association abandonment admitted a successor");
            }
        });
    }
}
