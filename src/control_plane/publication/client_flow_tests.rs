use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::control_plane::publication::pending_worker::weakened_test_support::complete_without_exact_retirement;
use crate::control_plane::publication::test_support::PublicationFixtureV1;
use crate::control_plane::transitions::{
    ClientFlowTransitionCompletionV1, ControlClientFlowTransitionsV1,
    WorkerClientFlowTransitionPendingV1, WorkerClientFlowTransitionProgressV1,
};

struct ClientPublicationFixture {
    runtime: PublicationFixtureV1,
    transitions: ControlClientFlowTransitionsV1,
    request: Option<WorkerClientFlowTransitionPendingV1>,
    pending: Option<crate::control_plane::PendingWorkerPublicationV1>,
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-pending-client-flow-publication|drop"]
fn abandoned_actual_pending_client_publication_keeps_visibility_closed() {
    let mut fixture = ClientPublicationFixture::new();
    let pending = fixture.pending.take().unwrap();
    let crate::control_plane::publication::PendingWorkerPublicationV1 { lifecycle, .. } = pending;
    let crate::control_plane::publication::PendingWorkerLifecycleV1::ClientFlow(owner) = lifecycle
    else {
        panic!("actual client flow produced another publication kind");
    };
    let owner: super::PendingClientFlowPublicationV1 = owner;
    let (((), allocations), deallocations) =
        count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert!(fixture.runtime.flow.try_watchdog_topology_read().is_err());
    std::mem::forget(fixture);
}

impl ClientPublicationFixture {
    fn new() -> Self {
        Self::from_runtime(PublicationFixtureV1::new())
    }

    fn from_runtime(mut runtime: PublicationFixtureV1) -> Self {
        let request = runtime.admitted_client_request();
        let (transitions, request, pending) = runtime.begin_client_request(request);
        Self {
            runtime,
            transitions,
            request: Some(request),
            pending: Some(pending),
        }
    }

    fn finish(mut self, activated: bool) {
        match self.request.take().unwrap().try_complete().unwrap() {
            WorkerClientFlowTransitionProgressV1::Complete { ready, result } => {
                assert!(activated);
                assert!(matches!(
                    result,
                    ClientFlowTransitionCompletionV1::Activated(_)
                ));
                ready.terminal_release();
            }
            WorkerClientFlowTransitionProgressV1::Pending(request) => {
                assert!(!activated);
                request.terminal_release();
            }
        }
        assert_eq!(self.transitions.terminal_release().is_ok(), activated);
        self.runtime.finish();
    }
}

#[test]
fn synchronized_client_publication_uses_actual_icmp_manager_and_both_workers() {
    let mut fixture = ClientPublicationFixture::from_runtime(PublicationFixtureV1::synchronized());
    fixture.runtime.acknowledge();
    let pending = fixture.pending.take().unwrap();
    assert!(
        fixture
            .runtime
            .coordinator
            .complete_pending_generation(pending, &mut fixture.transitions, None,)
            .unwrap()
            .is_none()
    );
    let handles = fixture.runtime.manager.managers.get_mut()[0]
        .capture_startup_handles()
        .unwrap();
    assert!(handles.route.upstream.policy.icmp.is_some());
    assert!(handles.route.listener.policy.icmp.is_none());
    handles.retire_control_plane();
    fixture.finish(true);
}

#[test]
#[doc = "pkthere-evidence|client-publication-actual-worker-ack-finality|LIFECYCLE-API-SURFACE-001|production-core|native|control_plane::publication::client_flow::tests::actual_client_publication_restores_exact_lane_after_both_worker_acks"]
#[doc = "pkthere-allocation-supplement|client-publication-gate-closed-completion-v1"]
fn actual_client_publication_restores_exact_lane_after_both_worker_acks() {
    let mut fixture = ClientPublicationFixture::new();
    fixture.runtime.acknowledge();
    let pending = fixture.pending.take().unwrap();
    let (result, allocations) = count_allocations(|| {
        fixture.runtime.coordinator.complete_pending_generation(
            pending,
            &mut fixture.transitions,
            None,
        )
    });
    assert!(result.unwrap().is_none());
    assert_eq!(allocations, 0);
    fixture
        .runtime
        .flow
        .try_watchdog_topology_read()
        .unwrap()
        .release();
    fixture.finish(true);
}

fn wrong_retirement<const WEAKENED: bool>() {
    let mut fixture = ClientPublicationFixture::new();
    fixture.runtime.acknowledge();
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
    let (result, frees) = count_deallocations(|| {
        if WEAKENED {
            complete_without_exact_retirement(pending, foreign, &mut fixture.transitions)
        } else {
            pending.complete_after_exact_retirement(foreign, &mut fixture.transitions, None)
        }
    });
    if WEAKENED {
        fixture
            .runtime
            .flow
            .try_watchdog_topology_read()
            .unwrap()
            .release();
        fixture.finish(true);
    } else {
        assert_eq!(frees, 0);
        assert!(fixture.runtime.flow.try_watchdog_topology_read().is_err());
        fixture.finish(false);
    }
    assert!(
        result.is_err(),
        "foreign generation completed actual client request"
    );
}

#[test]
#[doc = "pkthere-evidence|client-publication-exact-retirement|SEALED-EVIDENCE-NONFRAGMENTATION-001|production-core|native|control_plane::publication::client_flow::tests::actual_later_retirement_cannot_complete_prior_client_request"]
fn actual_later_retirement_cannot_complete_prior_client_request() {
    wrong_retirement::<false>();
}

#[test]
#[doc = "pkthere-evidence|client-publication-retirement-weakened|SEALED-EVIDENCE-NONFRAGMENTATION-001|negative-control|native|control_plane::publication::client_flow::tests::weakened_retirement_identity_completes_wrong_client_generation"]
#[should_panic(expected = "foreign generation completed actual client request")]
fn weakened_retirement_identity_completes_wrong_client_generation() {
    wrong_retirement::<true>();
}
