use crate::allocation_test_support::count_allocations;
use crate::flow_state::runtime::handshake_control_send::BoundReplyIdControlSocketAccountingV1;
use std::sync::Arc;

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-handshake-control-send-boundreplyidcontrolsocketaccounting-drop|drop"]
fn armed_bound_control_accounting_drop_is_fixed_and_retains_exact_context_evidence() {
    let probe = Arc::new(());
    let owner: BoundReplyIdControlSocketAccountingV1<'_, '_, '_, '_> =
        BoundReplyIdControlSocketAccountingV1::retained_only_for_allocation_test(Arc::clone(
            &probe,
        ));
    assert_eq!(Arc::strong_count(&probe), 2);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        Arc::strong_count(&probe),
        2,
        "armed Drop must retain the prebound context evidence"
    );
}

#[test]
#[doc = "pkthere-miri|Control-send accounting ManuallyDrop custody releases its exact retained owner once|pkthere|--bin|pkthere|net::flow_state::runtime::handshake_control_send_allocation_tests::normal_bound_control_accounting_terminal_releases_exact_context_once"]
fn normal_bound_control_accounting_terminal_releases_exact_context_once() {
    let probe = Arc::new(());
    let owner = BoundReplyIdControlSocketAccountingV1::retained_only_for_allocation_test(
        Arc::clone(&probe),
    );
    assert_eq!(Arc::strong_count(&probe), 2);
    owner.terminal_release_retained_probe();
    assert_eq!(
        Arc::strong_count(&probe),
        1,
        "normal terminal must release the exact retained context once"
    );
}

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-allocation-supplement|control-send-accounting-normal-terminal-v1"]
fn normal_bound_control_accounting_terminal_is_allocation_free() {
    let probe = Arc::new(());
    let owner = BoundReplyIdControlSocketAccountingV1::retained_only_for_allocation_test(
        Arc::clone(&probe),
    );
    let ((), allocations) = count_allocations(|| {
        owner.terminal_release_retained_probe();
    });
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 1);
}
