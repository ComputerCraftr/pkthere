pub(in crate::control_plane) use super::handshake_fixture::committing_request;
use super::{BoundHandshakeTransitionCancellationV1, BoundHandshakeTransitionExecutionV1};
use crate::allocation_test_support::count_allocations;
use crate::control_plane::execution::BoundStaleAssociationTransitionExecutionV1;
use crate::control_plane::transitions::{
    UpstreamHandshakeCommitRequestV1, owned_handshake_transition_v1,
};
use crate::flow_state::FlowRuntimeStateV1;
use std::sync::Arc;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-execution-boundhandshaketransitioncancellation-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-execution-boundhandshaketransitionexecution-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-execution-boundstaleassociationtransitionexecution-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-transitions-upstreamhandshakecommitrequest-drop|drop"]
fn armed_handshake_request_and_bound_cancellation_drop_are_allocation_free_and_retain_commit_authority()
 {
    let direct_flow = FlowRuntimeStateV1::new();
    let request: UpstreamHandshakeCommitRequestV1 = committing_request(&direct_flow, 71);

    let bound_flow = Arc::new(FlowRuntimeStateV1::new());
    let bound_request = committing_request(&bound_flow, 72);
    let flows = vec![Arc::clone(&bound_flow)];
    let bound: BoundHandshakeTransitionCancellationV1<'_> =
        owned_handshake_transition_v1(0, bound_request)
            .bind_cancellation(&flows)
            .expect("bind exact cancellation owner");

    let execution_flow = Arc::new(FlowRuntimeStateV1::new());
    let execution_request = committing_request(&execution_flow, 73);
    let execution: BoundHandshakeTransitionExecutionV1<'_> =
        BoundHandshakeTransitionExecutionV1::retained_only_for_test(owned_handshake_transition_v1(
            0,
            execution_request,
        ));
    let stale_probe = Arc::new(());
    let stale = BoundStaleAssociationTransitionExecutionV1::retained_only_for_test(Arc::clone(
        &stale_probe,
    ));

    let ((), allocations) = count_allocations(|| {
        drop(request);
        drop(bound);
        drop(execution);
        drop(stale);
    });

    assert_eq!(allocations, 0);
    assert!(!direct_flow.upstream_reply_id_acked());
    assert!(!bound_flow.upstream_reply_id_acked());
    assert!(!execution_flow.upstream_reply_id_acked());
    assert_eq!(Arc::strong_count(&stale_probe), 2);
}

#[test]
#[doc = "pkthere-evidence|bound-handshake-cancellation-terminal|MANAGER-ACK-FINALITY-001|production-core|native|control_plane::execution::allocation_tests::bound_handshake_cancellation_terminal_consumes_exact_request_once"]
#[doc = "pkthere-miri|Bound handshake cancellation ManuallyDrop custody transfers once into exact rollback authority|pkthere|--bin|pkthere|control_plane::execution::allocation_tests::bound_handshake_cancellation_terminal_consumes_exact_request_once"]
fn bound_handshake_cancellation_terminal_consumes_exact_request_once() {
    let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
    let request = committing_request(&flow, 74);
    let flows = vec![Arc::clone(&flow)];
    owned_handshake_transition_v1(0, request)
        .bind_cancellation(&flows)
        .expect("bind exact cancellation owner")
        .terminalize()
        .expect("consume exact rollback authority");
    assert!(!flow.upstream_reply_id_acked());
}
