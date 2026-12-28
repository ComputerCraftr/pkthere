use super::{AuthorityMutex, ControlPlaneCellV1};
use crate::authority::AuthorityId::{
    Maintenance as MaintenanceId, SessionPoolTxV1 as SessionPoolTxId,
};
use crate::authority::AuthorityInstance;
use crate::authority::tags::{Maintenance, SessionPoolTxV1};

#[test]
#[doc = "pkthere-miri|Authority mutex ManuallyDrop guard custody transfers exactly once|pkthere|--bin|pkthere|authority::synchronization::miri_tests::authority_mutex_guard_terminal_releases_physical_owner_once"]
fn authority_mutex_guard_terminal_releases_physical_owner_once() {
    let mutex =
        AuthorityMutex::<Maintenance, u64>::new(5, AuthorityInstance::singleton(MaintenanceId));
    let mut guard = mutex.lock().expect("claim Miri authority mutex");
    *guard = 9;
    guard.terminal_release();
    let guard = mutex.lock().expect("reclaim released Miri authority mutex");
    assert_eq!(*guard, 9);
    guard.terminal_release();
}

#[test]
#[doc = "pkthere-miri|Control-plane CAS UnsafeCell ownership|pkthere|--bin|pkthere|authority::synchronization::miri_tests::control_plane_cell_exclusively_mutates_and_releases"]
fn control_plane_cell_exclusively_mutates_and_releases() {
    let cell = ControlPlaneCellV1::<SessionPoolTxV1, u64>::new(
        7,
        AuthorityInstance::singleton(SessionPoolTxId),
    );
    {
        let mut owner = cell.try_lock().expect("claim control-plane cell");
        assert_eq!(*owner, 7);
        *owner = 11;
        std::thread::scope(|scope| {
            let contender = scope.spawn(|| cell.try_lock().map(|_| ()));
            assert!(matches!(
                contender.join().expect("join control-plane contender"),
                Err(crate::authority::AuthorityTryLockError::WouldBlock)
            ));
        });
        owner.terminal_release();
    }
    let owner = cell.try_lock().expect("reclaim released cell");
    assert_eq!(*owner, 11);
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-miri|Control-plane CAS unwind poison successor exclusion|pkthere|--bin|pkthere|authority::synchronization::miri_tests::control_plane_cell_unwind_poison_excludes_successor"]
fn control_plane_cell_unwind_poison_excludes_successor() {
    let cell = std::sync::Arc::new(ControlPlaneCellV1::<SessionPoolTxV1, u64>::new(
        7,
        AuthorityInstance::singleton(SessionPoolTxId),
    ));
    let panic_cell = std::sync::Arc::clone(&cell);
    assert!(
        std::thread::spawn(move || {
            let mut guard = panic_cell.lock().expect("claim cell");
            *guard = 11;
            panic!("partial mutation");
        })
        .join()
        .is_err()
    );
    assert!(matches!(
        cell.try_lock(),
        Err(crate::authority::AuthorityTryLockError::Authority(
            crate::authority::AuthorityError::Poisoned(
                crate::authority::AuthorityId::SessionPoolTxV1
            )
        ))
    ));
}
