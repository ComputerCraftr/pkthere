use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::atomic_core::deferred_publication::{
    ActiveSinkTransactionCoreV1, DIAGNOSTIC_PACKET_DETAIL_BYTES_V1, FreeDiagnosticDetailV1,
    PrinterSinkBootstrapCoreV1, SinkHandoffResultV1, StartupSinkTransactionCoreV1,
    reset_sink_capability_abandonments_for_test, sink_capability_abandonments_for_test,
};
use crate::atomic_core::publication_control::{
    BoundWakeSocketSendV1, WakePublicationOwnerV1, WakePublicationV1, clear_wake_pending,
    publish_wake_generation, wake_drain_is_stable,
};
use crate::atomic_core::{
    ClosedEpochGateV1, ClosingEpochGateV1, EpochLanePermit, acquire_epoch_lane, close_epoch_gate,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[must_use]
struct RetainedSinkV1(Arc<AtomicUsize>);

impl Drop for RetainedSinkV1 {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-closedepochgate-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-closingepochgate-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-epochlanepermit-drop|drop"]
fn armed_epoch_authority_drop_is_allocation_free_and_retains_every_exact_owner() {
    let closing_gate = Arc::new(AtomicU64::new(0));
    let closing: ClosingEpochGateV1<Arc<AtomicU64>> =
        close_epoch_gate(Arc::clone(&closing_gate)).expect("closing gate");

    let closed_gate = Arc::new(AtomicU64::new(0));
    let closed: ClosedEpochGateV1<Arc<AtomicU64>> = close_epoch_gate(Arc::clone(&closed_gate))
        .expect("closing gate")
        .finish()
        .expect("closed gate");

    let lane_gate = Arc::new(AtomicU64::new(0));
    let lane_state = Arc::new(AtomicU64::new(0));
    let permit: EpochLanePermit<Arc<AtomicU64>, Arc<AtomicU64>> =
        acquire_epoch_lane(Arc::clone(&lane_gate), Arc::clone(&lane_state)).expect("admitted lane");

    let ((), allocations) = count_allocations(|| {
        drop(closing);
        drop(closed);
        drop(permit);
    });

    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&closing_gate), 2);
    assert_eq!(Arc::strong_count(&closed_gate), 2);
    assert_eq!(Arc::strong_count(&lane_gate), 2);
    assert_eq!(Arc::strong_count(&lane_state), 2);
    assert_ne!(lane_state.load(Ordering::Acquire), 0);
}

#[test]
#[doc = "pkthere-miri|Epoch gate and lane ManuallyDrop owners release exactly once on explicit terminal paths|pkthere|--bin|pkthere|atomic_core::allocation_tests::epoch_gate_and_lane_terminal_paths_release_each_exact_owner_once"]
fn epoch_gate_and_lane_terminal_paths_release_each_exact_owner_once() {
    let cancelled_gate = Arc::new(AtomicU64::new(0));
    close_epoch_gate(Arc::clone(&cancelled_gate))
        .expect("close for cancellation")
        .cancel()
        .expect("cancel exact closing owner");
    assert_eq!(Arc::strong_count(&cancelled_gate), 1);

    let reopened_gate = Arc::new(AtomicU64::new(0));
    close_epoch_gate(Arc::clone(&reopened_gate))
        .expect("close for reopening")
        .finish()
        .expect("finish exact closing owner")
        .reopen()
        .expect("reopen exact closed owner");
    assert_eq!(Arc::strong_count(&reopened_gate), 1);

    let retained_gate = Arc::new(AtomicU64::new(0));
    close_epoch_gate(Arc::clone(&retained_gate))
        .expect("close for retained closure")
        .finish()
        .expect("finish retained closure")
        .retain_closed()
        .expect("release owner while retaining closed state");
    assert_eq!(Arc::strong_count(&retained_gate), 1);

    let lane_gate = Arc::new(AtomicU64::new(0));
    let lane_state = Arc::new(AtomicU64::new(0));
    acquire_epoch_lane(Arc::clone(&lane_gate), Arc::clone(&lane_state))
        .expect("admit exact lane owner")
        .release()
        .expect("release exact lane owner");
    assert_eq!(Arc::strong_count(&lane_gate), 1);
    assert_eq!(Arc::strong_count(&lane_state), 1);
    assert_eq!(lane_state.load(Ordering::Acquire), 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-startupsinktransactioncore-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-printersinkbootstrapcore-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-activesinktransactioncore-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-sinkdegradationcapability-drop|drop"]
fn armed_sink_transaction_drop_is_allocation_free_and_retains_physical_sinks() {
    let drops = Arc::new(AtomicUsize::new(0));
    let startup: StartupSinkTransactionCoreV1<_, RetainedSinkV1> =
        StartupSinkTransactionCoreV1::new(
            std::sync::atomic::AtomicU8::new(0),
            RetainedSinkV1(Arc::clone(&drops)),
        );

    let bootstrap_source = StartupSinkTransactionCoreV1::new(
        std::sync::atomic::AtomicU8::new(0),
        RetainedSinkV1(Arc::clone(&drops)),
    );
    let (bootstrap, _degradation): (PrinterSinkBootstrapCoreV1<_, RetainedSinkV1>, _) =
        bootstrap_source.prepare();

    let active_source = StartupSinkTransactionCoreV1::new(
        std::sync::atomic::AtomicU8::new(0),
        RetainedSinkV1(Arc::clone(&drops)),
    );
    let (active_bootstrap, _active_degradation) = active_source.prepare();
    let active: ActiveSinkTransactionCoreV1<_, RetainedSinkV1> = match active_bootstrap.handoff() {
        SinkHandoffResultV1::Active(active) => active,
        SinkHandoffResultV1::Degraded => panic!("uncontended sink handoff degraded"),
    };

    let degradation_source = StartupSinkTransactionCoreV1::new(
        std::sync::atomic::AtomicU8::new(0),
        RetainedSinkV1(Arc::clone(&drops)),
    );
    let (degradation_bootstrap, degradation) = degradation_source.prepare();
    reset_sink_capability_abandonments_for_test();

    let (((), deallocations), allocations) = count_allocations(|| {
        count_deallocations(|| {
            drop(degradation);
        })
    });
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert_eq!(sink_capability_abandonments_for_test(), 1);
    assert!(matches!(
        degradation_bootstrap.handoff(),
        SinkHandoffResultV1::Degraded
    ));

    let ((), allocations) = count_allocations(|| {
        drop(startup);
        drop(bootstrap);
        drop(active);
    });

    assert_eq!(allocations, 0);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&drops), 4);
}

#[test]
#[doc = "pkthere-miri|Deferred sink ManuallyDrop custody releases each physical sink exactly once on explicit active and degraded terminal paths|pkthere|--bin|pkthere|atomic_core::allocation_tests::deferred_sink_terminal_paths_release_each_exact_owner_once"]
fn deferred_sink_terminal_paths_release_each_exact_owner_once() {
    let drops = Arc::new(AtomicUsize::new(0));

    let active_source = StartupSinkTransactionCoreV1::new(
        std::sync::atomic::AtomicU8::new(0),
        RetainedSinkV1(Arc::clone(&drops)),
    );
    let (active_bootstrap, active_degradation) = active_source.prepare();
    let active = match active_bootstrap.handoff() {
        SinkHandoffResultV1::Active(active) => active,
        SinkHandoffResultV1::Degraded => panic!("uncontended sink handoff degraded"),
    };
    active.finish();
    active_degradation.release();
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    assert_eq!(Arc::strong_count(&drops), 1);

    let degraded_source = StartupSinkTransactionCoreV1::new(
        std::sync::atomic::AtomicU8::new(0),
        RetainedSinkV1(Arc::clone(&drops)),
    );
    let (degraded_bootstrap, degradation) = degraded_source.prepare();
    degradation.degrade();
    assert!(matches!(
        degraded_bootstrap.handoff(),
        SinkHandoffResultV1::Degraded
    ));
    assert_eq!(drops.load(Ordering::Relaxed), 2);
    assert_eq!(Arc::strong_count(&drops), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-freediagnosticdetail-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-queueddiagnosticdetail-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-consumerdiagnosticdetail-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-deferred-publication-returneddiagnosticdetail-drop|drop"]
fn armed_diagnostic_detail_states_retain_storage_without_deallocation() {
    FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
    let free = FreeDiagnosticDetailV1::new();
    let queued = FreeDiagnosticDetailV1::new().capture(&[1]);
    let consumer = FreeDiagnosticDetailV1::new().capture(&[2]).consume();
    let returned = FreeDiagnosticDetailV1::new()
        .capture(&[3])
        .consume()
        .return_cleared();

    let (((), deallocations), allocations) = count_allocations(|| {
        count_deallocations(|| {
            drop(free);
            drop(queued);
            drop(consumer);
            drop(returned);
        })
    });

    assert_eq!((allocations, deallocations), (0, 0));
    assert_eq!(FreeDiagnosticDetailV1::abandonments_for_test(), 4);
}

#[test]
#[doc = "pkthere-miri|Diagnostic detail consuming typestates release the exact block only through explicit free retirement|pkthere|--bin|pkthere|atomic_core::allocation_tests::diagnostic_detail_normal_terminal_releases_one_exact_block"]
fn diagnostic_detail_normal_terminal_releases_one_exact_block() {
    FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
    let free = FreeDiagnosticDetailV1::new()
        .capture(&[7, 9])
        .consume()
        .return_cleared()
        .free();
    let ((), deallocations) = count_deallocations(|| free.retire());
    assert_eq!(deallocations, 1);
    assert_eq!(FreeDiagnosticDetailV1::abandonments_for_test(), 0);
}

#[test]
#[should_panic(expected = "weakened diagnostic detail Drop deallocated armed storage")]
fn weakened_diagnostic_detail_owner_implicitly_deallocates_armed_storage() {
    let weakened = Box::new([0_u8; DIAGNOSTIC_PACKET_DETAIL_BYTES_V1]);
    let ((), deallocations) = count_deallocations(|| drop(weakened));
    assert_eq!(
        deallocations, 0,
        "weakened diagnostic detail Drop deallocated armed storage"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-publication-control-boundwakesocketsend-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-publication-control-wakepublicationowner-drop|drop"]
fn armed_wake_publication_drop_is_allocation_free_and_keeps_publication_unresolved() {
    let owner_state = AtomicU64::new(0);
    let owner: WakePublicationOwnerV1<'_, AtomicU64> =
        match publish_wake_generation(&owner_state).expect("wake publication") {
            WakePublicationV1::Owner(owner) => owner,
            WakePublicationV1::Coalesced => panic!("first wake publication was coalesced"),
        };

    let bound_state = AtomicU64::new(0);
    let bound_owner = match publish_wake_generation(&bound_state).expect("wake publication") {
        WakePublicationV1::Owner(owner) => owner,
        WakePublicationV1::Coalesced => panic!("first wake publication was coalesced"),
    };
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind wake socket");
    let bound: BoundWakeSocketSendV1<'_, '_, AtomicU64> = bound_owner.bind_socket(&socket);

    let ((), allocations) = count_allocations(|| {
        drop(owner);
        drop(bound);
    });

    assert_eq!(allocations, 0);
    let owner_snapshot = clear_wake_pending(&owner_state);
    let bound_snapshot = clear_wake_pending(&bound_state);
    assert!(!wake_drain_is_stable(&owner_state, owner_snapshot));
    assert!(!wake_drain_is_stable(&bound_state, bound_snapshot));
}
