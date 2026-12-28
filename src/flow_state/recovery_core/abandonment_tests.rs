use super::{
    BoundRecoveryCustodySlotV1, RecoveryInitialSendCompletionV1, RecoveryPayloadCustodyV1,
    RecoveryPhysicalPayloadV1,
};
use crate::allocation_test_support::count_allocations;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::recovery_core::RecoveryShutdownTransitionV1;
use crate::flow_state::session_lifecycles::InvalidatedControlLeasesV1;
use crate::net::framing_shim::SessionId;
use crate::runtime_support::RecoveryShutdownEvidenceV1;
use crate::runtime_support::ShutdownControllerV1;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn awaiting_payload<Payload>(payload: Payload) -> RecoveryPayloadCustodyV1<Payload> {
    let session = SessionId::new(301).expect("session");
    let (_, _, owner) = RecoveryPayloadCustodyV1::new_after_initial_send(
        FlowOwnershipIdV1::allocate_for_test(),
        payload,
        Instant::now() + Duration::from_secs(1),
        RecoveryInitialSendCompletionV1::scripted_sent(session, 7),
    );
    owner
}

fn shutdown_evidence() -> RecoveryShutdownEvidenceV1 {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown.request_graceful();
    let permit = shutdown
        .process_shutdown_finality_permit()
        .expect("published shutdown finality");
    permit.authorize_flow().split().1
}

#[test]
#[doc = "pkthere-evidence|recovery-payload-abandonment-retains|RECOVERY-SEND-CORE-001|production-core|native|net::flow_state::recovery_core::abandonment_tests::armed_recovery_custody_drop_is_allocation_free_and_retains_the_physical_payload"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-recovery-core-recoveryphysicalpayload-drop|drop"]
fn armed_recovery_custody_drop_is_allocation_free_and_retains_the_physical_payload() {
    // First measure the armed physical owner itself, then the complete
    // custody path. A wrapper drop alone cannot prove which field ran.
    let anchor = Arc::new(());
    let payload: RecoveryPhysicalPayloadV1<Arc<()>> =
        RecoveryPhysicalPayloadV1::bind(Arc::clone(&anchor));
    let ((), physical_allocations) = count_allocations(|| drop(payload));
    assert_eq!(physical_allocations, 0);
    assert_eq!(Arc::strong_count(&anchor), 2);

    let physical = Arc::new(());
    let owner = awaiting_payload(Arc::clone(&physical));
    assert_eq!(Arc::strong_count(&physical), 2);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        Arc::strong_count(&physical),
        2,
        "abandonment must retain rather than destructor-terminalize the payload"
    );
}

#[test]
#[doc = "pkthere-evidence|recovery-reset-finality-abandonment-retains|RECOVERY-SEND-CORE-001|production-core|native|net::flow_state::recovery_core::abandonment_tests::armed_reset_finality_drop_is_allocation_free_and_retains_both_authorities"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-recovery-core-boundrecoveryresetfinality-drop|drop"]
fn armed_reset_finality_drop_is_allocation_free_and_retains_both_authorities() {
    assert_ne!(
        std::mem::size_of::<super::BoundRecoveryResetFinalityV1<Arc<()>>>(),
        0
    );
    let physical = Arc::new(());
    let owner = awaiting_payload(Arc::clone(&physical));
    let mut tx = SessionPoolTxLifecycleV1::new(1);
    let proof = InvalidatedControlLeasesV1::advance(&mut tx);
    let bound = owner.bind_reset_finality(proof);
    assert_eq!(Arc::strong_count(&physical), 2);
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
    assert_eq!(
        Arc::strong_count(&physical),
        2,
        "reset abandonment must retain the exact payload and invalidation proof",
    );
}

#[test]
#[doc = "pkthere-evidence|recovery-payload-explicit-terminal|RECOVERY-SEND-CORE-001|production-core|native|net::flow_state::recovery_core::abandonment_tests::normal_recovery_terminal_explicitly_releases_the_physical_payload"]
fn normal_recovery_terminal_explicitly_releases_the_physical_payload() {
    let physical = Arc::new(());
    let owner = awaiting_payload(Arc::clone(&physical));
    let terminal = owner.finish_for_shutdown(shutdown_evidence());
    let RecoveryShutdownTransitionV1::Finished(returned) = terminal else {
        panic!("available recovery custody must finish immediately")
    };
    assert_eq!(Arc::strong_count(&physical), 2);
    drop(returned.finish());
    assert_eq!(Arc::strong_count(&physical), 1);
}

#[test]
#[doc = "pkthere-miri|Recovery reset ManuallyDrop custody transfers exactly once|pkthere|--bin|pkthere|net::flow_state::recovery_core::abandonment_tests::reset_finality_extracts_each_retained_owner_exactly_once"]
fn reset_finality_extracts_each_retained_owner_exactly_once() {
    let physical = Arc::new(());
    let owner = awaiting_payload(Arc::clone(&physical));
    let mut tx = SessionPoolTxLifecycleV1::new(1);
    let proof = InvalidatedControlLeasesV1::advance(&mut tx);
    let terminal = owner.bind_reset_finality(proof).finish();
    let RecoveryShutdownTransitionV1::Finished(returned) = terminal else {
        panic!("available reset-finality custody must finish immediately")
    };
    assert_eq!(Arc::strong_count(&physical), 2);
    drop(returned.finish());
    assert_eq!(Arc::strong_count(&physical), 1);
}

#[test]
#[doc = "pkthere-evidence|recovery-bound-slot-abandonment-retains|RECOVERY-SEND-CORE-001|production-core|native|net::flow_state::recovery_core::abandonment_tests::abandoned_bound_recovery_slot_retains_custody_without_allocation_or_storage_rewrite"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-recovery-core-boundrecoverycustodyslot-drop|drop"]
fn abandoned_bound_recovery_slot_retains_custody_without_allocation_or_storage_rewrite() {
    let physical = Arc::new(());
    let session = SessionId::new(302).expect("session");
    let (_, _, owner) = RecoveryPayloadCustodyV1::new_after_initial_send(
        FlowOwnershipIdV1::allocate_for_test(),
        Arc::clone(&physical),
        Instant::now() + Duration::from_secs(1),
        RecoveryInitialSendCompletionV1::scripted_failed(session, 8),
    );
    let mut slot = Some(owner);
    let bound = BoundRecoveryCustodySlotV1::bind(&mut slot).expect("bind exact slot");
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
    assert!(slot.is_none(), "abandonment must not rewrite storage");
    assert_eq!(Arc::strong_count(&physical), 2);
}
