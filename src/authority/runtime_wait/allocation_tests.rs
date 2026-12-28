use super::{
    AuditThreadRegistration, RUNTIME_WAIT_REGISTRY, RuntimeGraphMutation, WaitSlotMutation,
    checked_increment, current_wait_slot, finalize_current_thread, initialize_current_thread,
};
use crate::allocation_test_support::count_allocations;
use std::sync::atomic::Ordering;

static RUNTIME_WAIT_ALLOCATION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serialize_runtime_wait_allocation_evidence() -> std::sync::MutexGuard<'static, ()> {
    RUNTIME_WAIT_ALLOCATION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-runtime-wait-auditthreadregistration-drop|drop"]
fn abandoned_audit_thread_registration_drop_allocates_nothing_and_retains_slot() {
    let _evidence_guard = serialize_runtime_wait_allocation_evidence();
    std::thread::spawn(|| {
        let registration: AuditThreadRegistration = AuditThreadRegistration::new();
        let token = registration.token;
        let slot_index = registration.slot.expect("audit registration slot");
        let ((), allocations) = count_allocations(|| drop(registration));
        assert_eq!(allocations, 0);
        let slot = &RUNTIME_WAIT_REGISTRY.slots[slot_index];
        assert_eq!(slot.registered_thread.load(Ordering::Acquire), token);
        assert!(
            slot.registered_thread
                .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        );
    })
    .join()
    .expect("join registration allocation actor");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-runtime-wait-runtimegraphmutation-drop|drop"]
fn abandoned_runtime_graph_mutation_drop_allocates_nothing_and_retains_mutation() {
    let _evidence_guard = serialize_runtime_wait_allocation_evidence();
    std::thread::spawn(|| {
        let mutation: RuntimeGraphMutation = RuntimeGraphMutation::begin();
        assert!(mutation.active);
        let ((), allocations) = count_allocations(|| drop(mutation));
        assert_eq!(allocations, 0);
        assert!(
            RUNTIME_WAIT_REGISTRY
                .graph_mutations
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| value
                    .checked_sub(1))
                .is_ok()
        );
    })
    .join()
    .expect("join graph-mutation allocation actor");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-runtime-wait-waitslotmutation-drop|drop"]
fn abandoned_wait_slot_mutation_drop_allocates_nothing_and_retains_graph_owner() {
    let _evidence_guard = serialize_runtime_wait_allocation_evidence();
    std::thread::spawn(|| {
        assert!(initialize_current_thread());
        let slot = current_wait_slot().expect("registered runtime wait slot");
        let mutation: WaitSlotMutation =
            WaitSlotMutation::begin().expect("begin wait-slot mutation");
        let odd_sequence = slot.sequence.load(Ordering::Acquire);
        let ((), allocations) = count_allocations(|| drop(mutation));
        assert_eq!(allocations, 0);
        assert_eq!(slot.sequence.load(Ordering::Acquire), odd_sequence);
        assert!(
            slot.sequence
                .try_update(Ordering::AcqRel, Ordering::Acquire, checked_increment)
                .is_ok()
        );
        assert!(
            RUNTIME_WAIT_REGISTRY
                .graph_mutations
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| value
                    .checked_sub(1))
                .is_ok()
        );
        finalize_current_thread();
    })
    .join()
    .expect("join wait-slot allocation actor");
}

#[test]
#[doc = "pkthere-evidence|runtime-wait-normal-terminal-native|WAIT-PROTOCOL-CORE-001|production-core|native|authority::runtime_wait::allocation_tests::normal_wait_slot_terminal_releases_exact_graph_owner_without_allocation"]
#[doc = "pkthere-allocation-supplement|runtime-wait-normal-terminal-v1"]
fn normal_wait_slot_terminal_releases_exact_graph_owner_without_allocation() {
    let _evidence_guard = serialize_runtime_wait_allocation_evidence();
    std::thread::spawn(|| {
        assert!(initialize_current_thread());
        let slot = current_wait_slot().expect("registered runtime wait slot");
        let mutation = WaitSlotMutation::begin().expect("begin wait-slot mutation");
        assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 1);
        assert!(
            RUNTIME_WAIT_REGISTRY
                .graph_mutations
                .load(Ordering::Acquire)
                >= 1,
            "the exact odd slot must retain at least its own graph mutation"
        );
        let ((), allocations) = count_allocations(|| mutation.terminal_finish());
        assert_eq!(allocations, 0);
        assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 0);
        finalize_current_thread();
    })
    .join()
    .expect("join normal wait-slot terminal actor");
}
