use super::{AtomicBoolAuthority, AtomicU64Value};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;

pub(crate) struct MaintenanceRepairCore<'a, Epoch, Deadline, Owner> {
    authoritative_epoch: &'a Epoch,
    published_epoch: &'a Epoch,
    deadline_hint: &'a Deadline,
    repair_owner: &'a Owner,
}

impl<'a, Epoch, Deadline, Owner> MaintenanceRepairCore<'a, Epoch, Deadline, Owner>
where
    Epoch: AtomicU64Value,
    Deadline: AtomicU64Value,
    Owner: AtomicBoolAuthority,
{
    pub(crate) const fn new(
        authoritative_epoch: &'a Epoch,
        published_epoch: &'a Epoch,
        deadline_hint: &'a Deadline,
        repair_owner: &'a Owner,
    ) -> Self {
        Self {
            authoritative_epoch,
            published_epoch,
            deadline_hint,
            repair_owner,
        }
    }

    pub(crate) fn try_begin(
        &self,
    ) -> Option<MaintenanceRepairTransactionV1<'a, Epoch, Deadline, Owner>> {
        if !self.repair_owner.claim_acqrel() {
            return None;
        }
        // Sample before the caller reads either pool. A later invalidation
        // must remain dirty, never certify an older snapshot as current.
        Some(MaintenanceRepairTransactionV1 {
            observed_epoch: self.authoritative_epoch.load_acquire(),
            published_epoch: self.published_epoch,
            deadline_hint: self.deadline_hint,
            repair_owner: self.repair_owner,
            armed: true,
            _thread_bound: std::marker::PhantomData,
        })
    }

    /// A dirty generation is immediate work, not a certified deadline hint.
    pub(crate) fn current_deadline_hint(&self) -> Option<u64> {
        let published = self.published_epoch.load_acquire();
        let hint = self.deadline_hint.load_acquire();
        (published == self.authoritative_epoch.load_acquire()).then_some(hint)
    }
}

#[must_use = "maintenance repair ownership must be published or released"]
pub(crate) struct MaintenanceRepairTransactionV1<
    'a,
    Epoch: AtomicU64Value,
    Deadline: AtomicU64Value,
    Owner: AtomicBoolAuthority,
> {
    observed_epoch: u64,
    published_epoch: &'a Epoch,
    deadline_hint: &'a Deadline,
    repair_owner: &'a Owner,
    armed: bool,
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl<Epoch, Deadline, Owner> MaintenanceRepairTransactionV1<'_, Epoch, Deadline, Owner>
where
    Epoch: AtomicU64Value,
    Deadline: AtomicU64Value,
    Owner: AtomicBoolAuthority,
{
    pub(crate) fn publish(mut self, deadline_tick: u64) {
        self.deadline_hint.store_release(deadline_tick);
        self.published_epoch.store_release(self.observed_epoch);
        self.repair_owner.store_release(false);
        self.armed = false;
    }
}

impl<Epoch, Deadline, Owner> Drop for MaintenanceRepairTransactionV1<'_, Epoch, Deadline, Owner>
where
    Epoch: AtomicU64Value,
    Deadline: AtomicU64Value,
    Owner: AtomicBoolAuthority,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-maintenance-repair-maintenancerepairtransaction-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            // Abandonment cannot safely authorize a successor: the deadline
            // may already have been written while the epoch publication was
            // interrupted.  Retain the claim permanently and publish only
            // fixed, allocation-free fatal evidence.
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(12));
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{MaintenanceRepairCore, MaintenanceRepairTransactionV1};
    use crate::allocation_test_support::count_allocations;
    use crate::authority::tags::Maintenance;
    use crate::authority::{AtomicProtocolId, AuthorityAtomic};

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-maintenance-repair-maintenancerepairtransaction-drop|drop"]
    fn abandoned_maintenance_repair_drop_is_allocation_free_and_fail_closed() {
        let epoch: AuthorityAtomic<Maintenance, _> =
            AuthorityAtomic::new_u64(0, AtomicProtocolId::MaintenanceRepairOwnership);
        let deadline: AuthorityAtomic<Maintenance, _> =
            AuthorityAtomic::new_u64(u64::MAX, AtomicProtocolId::MaintenanceRepairOwnership);
        let owner: AuthorityAtomic<Maintenance, _> =
            AuthorityAtomic::new_bool(false, AtomicProtocolId::MaintenanceRepairOwnership);
        let core = MaintenanceRepairCore::new(&epoch, &epoch, &deadline, &owner);
        let transaction: MaintenanceRepairTransactionV1<'_, _, _, _> =
            core.try_begin().expect("claim maintenance repair");
        let ((), allocations) = count_allocations(|| drop(transaction));
        assert_eq!(allocations, 0);
        assert!(core.try_begin().is_none());
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod models {
    use super::MaintenanceRepairCore;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use loom::thread;

    fn overlapping_snapshot_and_invalidation(weakened: bool) {
        loom::model(move || {
            let authoritative = Arc::new(AtomicU64::new(1));
            let published = Arc::new(AtomicU64::new(0));
            let source_deadline = Arc::new(AtomicU64::new(100));
            let hint = Arc::new(AtomicU64::new(u64::MAX));
            let owner = Arc::new(AtomicBool::new(false));
            let mutation_epoch = Arc::clone(&authoritative);
            let mutation_deadline = Arc::clone(&source_deadline);
            let mutation = thread::spawn(move || {
                mutation_deadline.store(7, Ordering::Release);
                mutation_epoch.store(2, Ordering::Release);
            });
            let core = MaintenanceRepairCore::new(
                authoritative.as_ref(),
                published.as_ref(),
                hint.as_ref(),
                owner.as_ref(),
            );
            let mut repair = core.try_begin().expect("exclusive repair owner");
            let sampled_deadline = source_deadline.load(Ordering::Acquire);
            if weakened {
                // The former production caller sampled the epoch after the
                // pools, thereby certifying a potentially older snapshot.
                repair.observed_epoch = authoritative.load(Ordering::Acquire);
            }
            repair.publish(sampled_deadline);
            mutation.join().expect("invalidation completes");
            if let Some(certified_deadline) = core.current_deadline_hint() {
                assert_eq!(
                    certified_deadline,
                    source_deadline.load(Ordering::Acquire),
                    "maintenance repair certified a pre-invalidation deadline",
                );
            }
        });
    }

    #[test]
    #[doc = "pkthere-evidence|maintenance-snapshot-invalidation-epoch|ATOMIC-PUBLICATION-CATALOG-001|production-core|loom|atomic_core::maintenance_repair::models::repair_preserves_overlapping_pool_invalidation"]
    fn repair_preserves_overlapping_pool_invalidation() {
        overlapping_snapshot_and_invalidation(false);
    }

    #[test]
    #[should_panic(expected = "maintenance repair certified a pre-invalidation deadline")]
    #[doc = "pkthere-evidence|maintenance-late-epoch-weakened|ATOMIC-PUBLICATION-CATALOG-001|negative-control|loom|atomic_core::maintenance_repair::models::weakened_post_snapshot_epoch_swallows_invalidation"]
    fn weakened_post_snapshot_epoch_swallows_invalidation() {
        overlapping_snapshot_and_invalidation(true);
    }
}
