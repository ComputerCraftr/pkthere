use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::control_plane::publication::pending_worker::weakened_test_support::complete_without_exact_retirement;
use crate::control_plane::publication::{
    PendingWorkerPublicationV1, test_support::PublicationFixtureV1,
};
use crate::control_plane::transitions::ControlClientFlowTransitionsV1;
use crate::net::framing_shim::SessionId;

#[must_use = "handshake fixture must finish its pending publication"]
struct HandshakePublicationFixtureV1 {
    runtime: PublicationFixtureV1,
    pending: Option<PendingWorkerPublicationV1>,
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-handshake-physical-publications|drop"]
fn abandoned_handshake_physical_publications_retain_allocation() {
    let owner: super::HandshakePhysicalPublicationsV1 = super::HandshakePhysicalPublicationsV1 {
        publications: std::mem::ManuallyDrop::new(Some(Vec::with_capacity(4))),
    };
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-pending-handshake-publication|drop"]
fn abandoned_actual_pending_handshake_keeps_flow_visibility_closed() {
    let mut fixture = HandshakePublicationFixtureV1::new();
    let pending = fixture.pending.take().unwrap();
    let crate::control_plane::publication::PendingWorkerPublicationV1 { lifecycle, .. } = pending;
    let crate::control_plane::publication::PendingWorkerLifecycleV1::Handshake(owner) = lifecycle
    else {
        panic!("actual handshake produced another publication kind");
    };
    let owner: super::PendingHandshakePublicationV1 = owner;
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert!(fixture.runtime.flow.try_watchdog_topology_read().is_err());
    std::mem::forget(fixture);
}

impl HandshakePublicationFixtureV1 {
    fn new() -> Self {
        let mut runtime = PublicationFixtureV1::new();
        let pending = Some(runtime.begin_upstream_handshake(79));
        assert!(runtime.flow.try_watchdog_topology_read().is_err());
        Self { runtime, pending }
    }

    fn acknowledge(&mut self) {
        self.runtime.acknowledge();
        assert!(
            self.runtime
                .flow
                .take_due_upstream_reply_payload_send_control_plane(std::time::Instant::now())
                .is_none(),
            "payload was activated merely by collecting worker ACKs"
        );
    }

    fn finish(self, activated: bool) {
        let payload = self
            .runtime
            .flow
            .take_due_upstream_reply_payload_send_control_plane(std::time::Instant::now());
        if activated {
            assert_eq!(
                crate::net::packet_transaction::test_support::resolve_reply_payload_for_test(
                    payload.expect("exact handshake payload activated"),
                    true,
                ),
                crate::flow_state::ReplyPayloadDisposition::Sent
            );
        } else {
            assert!(payload.is_none());
        }
        self.runtime.finish();
    }
}

#[test]
#[doc = "pkthere-evidence|handshake-gate-closed-activation-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|control_plane::publication::handshake::tests::actual_handshake_publication_completes_retained_flow_after_both_worker_acks"]
#[doc = "pkthere-allocation-supplement|handshake-publication-gate-closed-completion-v1"]
fn actual_handshake_publication_completes_retained_flow_after_both_worker_acks() {
    let mut fixture = HandshakePublicationFixtureV1::new();
    fixture.acknowledge();
    let pending = fixture.pending.take().unwrap();
    let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
    let (result, allocations) = count_allocations(|| {
        fixture
            .runtime
            .coordinator
            .complete_pending_generation(pending, &mut transitions, None)
    });
    assert!(result.unwrap().is_none());
    assert_eq!(allocations, 0);
    fixture
        .runtime
        .flow
        .try_watchdog_topology_read()
        .unwrap()
        .release();
    transitions.terminal_release().unwrap();
    fixture.finish(true);
}

#[test]
fn actual_matched_handshake_derives_normal_and_configured_reflected_receive_sessions() {
    for reflected in [false, true] {
        let mut runtime = PublicationFixtureV1::new();
        runtime.cfg.debug_behavior.icmp_kernel_echo_self_handshake = reflected;
        let pending = runtime.begin_upstream_handshake(79);
        let mut fixture = HandshakePublicationFixtureV1 {
            runtime,
            pending: Some(pending),
        };
        let transmit = SessionId::new(79).unwrap();
        let worker = fixture
            .runtime
            .sequences
            .upstream_worker_capability(0)
            .unwrap();
        worker.assert_installed_pair_for_test(
            transmit,
            if reflected {
                transmit
            } else {
                transmit.response_session_id().unwrap()
            },
        );
        worker.retire_control_plane();
        fixture.acknowledge();
        let pending = fixture.pending.take().unwrap();
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        assert!(
            fixture
                .runtime
                .coordinator
                .complete_pending_generation(pending, &mut transitions, None)
                .unwrap()
                .is_none()
        );
        transitions.terminal_release().unwrap();
        fixture.finish(true);
    }
}

fn foreign_retirement<const WEAK: bool>() {
    let mut fixture = HandshakePublicationFixtureV1::new();
    fixture.acknowledge();
    let pending = fixture.pending.take().unwrap();
    let actual = fixture
        .runtime
        .coordinator
        .complete_generation_retirement(pending.binding.identity)
        .unwrap();
    fixture
        .runtime
        .coordinator
        .mark_generation_started()
        .unwrap();
    let foreign = fixture
        .runtime
        .coordinator
        .complete_generation_retirement(fixture.runtime.coordinator.active_generation.unwrap())
        .unwrap();
    assert_ne!(actual.identity, foreign.identity);
    let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
    let (result, frees) = count_deallocations(|| {
        if WEAK {
            complete_without_exact_retirement(pending, foreign, &mut transitions)
        } else {
            pending.complete_after_exact_retirement(foreign, &mut transitions, None)
        }
    });
    if WEAK {
        fixture
            .runtime
            .flow
            .try_watchdog_topology_read()
            .unwrap()
            .release();
    } else {
        assert_eq!(frees, 0);
        assert!(fixture.runtime.flow.try_watchdog_topology_read().is_err());
    }
    transitions.terminal_release().unwrap();
    fixture.finish(WEAK);
    assert!(
        result.is_err(),
        "foreign generation activated the exact handshake payload"
    );
}

#[test]
#[doc = "pkthere-evidence|handshake-complete-owner-foreign-retirement|MANAGER-ACK-FINALITY-001|production-core|native|control_plane::publication::handshake::tests::actual_foreign_retirement_cannot_complete_retained_handshake"]
fn actual_foreign_retirement_cannot_complete_retained_handshake() {
    foreign_retirement::<false>();
}

#[test]
#[should_panic(expected = "foreign generation activated the exact handshake payload")]
#[doc = "pkthere-evidence|handshake-complete-owner-foreign-retirement-weakened|MANAGER-ACK-FINALITY-001|negative-control|native|control_plane::publication::handshake::tests::weakened_foreign_retirement_activates_retained_handshake"]
fn weakened_foreign_retirement_activates_retained_handshake() {
    foreign_retirement::<true>();
}
