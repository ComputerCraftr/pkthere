use super::{AuthorityMutex, ControlPlaneCellV1};
use crate::allocation_test_support::count_allocations;
use crate::authority::{
    AuthorityError, AuthorityId, AuthorityInstance, AuthorityTryLockError, tags,
};
use std::sync::Arc;

#[test]
#[doc = "pkthere-allocation-supplement|synchronization-normal-terminal-v1"]
fn normal_synchronization_terminals_release_exact_owners_without_allocation() {
    let mutex = AuthorityMutex::<tags::Maintenance, u64>::new(
        3,
        AuthorityInstance::singleton(AuthorityId::Maintenance),
    );
    let guard = mutex.lock().expect("claim exact authority mutex");
    let ((), mutex_allocations) = count_allocations(|| guard.terminal_release());
    assert_eq!(mutex_allocations, 0);
    mutex
        .lock()
        .expect("reclaim exact authority mutex")
        .terminal_release();

    let cell = ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
        7,
        AuthorityInstance::singleton(AuthorityId::SessionPoolTxV1),
    );
    let guard = cell.lock().expect("claim exact control-plane cell");
    let ((), cell_allocations) = count_allocations(|| guard.terminal_release());
    assert_eq!(cell_allocations, 0);
    cell.lock()
        .expect("reclaim exact control-plane cell")
        .terminal_release();
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-unwind-poison|CONTROL-PLANE-CELL-UNWIND-POISON-001|production-core|native|authority::synchronization::poison_tests::unwinding_mutation_permanently_excludes_successor"]
fn unwinding_mutation_permanently_excludes_successor() {
    let cell = Arc::new(ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
        7,
        AuthorityInstance {
            id: AuthorityId::SessionPoolTxV1,
            flow: 91,
            direction: 0,
            kind: 0,
            session: 1,
        },
    ));
    let panic_cell = Arc::clone(&cell);
    let result = std::thread::spawn(move || {
        let mut claimed = panic_cell.lock().expect("claim control-plane cell");
        *claimed = 11;
        panic!("modeled partial mutation");
    })
    .join();
    assert!(result.is_err());
    assert!(matches!(
        cell.try_lock(),
        Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
            AuthorityId::SessionPoolTxV1
        )))
    ));
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-armed-drop-poison|CONTROL-PLANE-CELL-UNWIND-POISON-001|production-core|native|authority::synchronization::poison_tests::armed_nonterminal_drop_permanently_excludes_successor"]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-synchronization-controlplanecellguard-drop|drop"]
fn armed_nonterminal_drop_permanently_excludes_successor() {
    let cell = ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
        7,
        AuthorityInstance {
            id: AuthorityId::SessionPoolTxV1,
            flow: 92,
            direction: 0,
            kind: 0,
            session: 1,
        },
    );
    let mut claimed: super::ControlPlaneCellGuardV1<'_, tags::SessionPoolTxV1, u64> =
        cell.lock().expect("claim control-plane cell");
    *claimed = 13;
    let ((), allocations) = count_allocations(|| drop(claimed));
    assert_eq!(allocations, 0);
    assert!(matches!(
        cell.try_lock(),
        Err(AuthorityTryLockError::Authority(AuthorityError::Poisoned(
            AuthorityId::SessionPoolTxV1
        )))
    ));
}
