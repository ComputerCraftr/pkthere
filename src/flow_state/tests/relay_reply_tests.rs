#[cfg(all(not(loom), not(miri)))]
use crate::allocation_test_support::count_allocation_bytes;
use crate::allocation_test_support::count_allocations;
#[cfg(all(not(loom), not(miri)))]
use crate::app_runtime::RelayReplyAllocationDimensionV1;
#[cfg(all(not(loom), not(miri)))]
use crate::flow_state::relay_reply_workspace_bytes_v1;
use crate::flow_state::tests::FlowRuntimeStateV1;
use crate::flow_state::tests::relay_reply::ArmedKeyedRelayReplyV1;
use crate::flow_state::tests::relay_reply::ArmedTransportRelayReplyV1;
use crate::flow_state::tests::relay_reply::RelayReplyRejectionV1;
use crate::flow_state::tests::relay_reply::RelayTransportArmPublicationV1;
use crate::flow_state::tests::relay_reply::RelayTransportObservationPublicationV1;
use crate::flow_state::tests::relay_reply::relay_transport_test_publications_v1;
use crate::flow_state::tests::relay_reply::replacement_relay_transport_test_publications_v1;
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::admitted_reply_sequence_for_relay_test;
use crate::net::icmp_sequence::relay_marker_for_test;

type Core = super::ProductionRelayReplyCoreV1;

#[test]
#[cfg(all(not(loom), not(miri)))]
fn relay_constructor_allocates_exactly_the_consumed_dimension() {
    for capacity in [1, 2, 7, 4_096] {
        let dimension = RelayReplyAllocationDimensionV1::for_test(capacity);
        let (core, allocated) = count_allocation_bytes(|| Core::from_workspace(dimension));
        assert_eq!(allocated, relay_reply_workspace_bytes_v1(capacity));
        drop(core);
    }
}

fn origin(marker: u64) -> AdmittedReplySequenceV1 {
    admitted_reply_sequence_for_relay_test(marker)
}
fn marker(origin: AdmittedReplySequenceV1) -> u64 {
    relay_marker_for_test(origin)
}

fn session(value: u64) -> SessionId {
    SessionId::new(value).expect("nonzero test session")
}

fn response_session(request: SessionId) -> SessionId {
    request.response_session_id().expect("response session")
}

fn arm_socket() -> RelayTransportArmPublicationV1 {
    relay_transport_test_publications_v1().0
}

fn observed_socket() -> RelayTransportObservationPublicationV1 {
    relay_transport_test_publications_v1().1
}

fn replacement_arm_socket() -> RelayTransportArmPublicationV1 {
    replacement_relay_transport_test_publications_v1().0
}

fn replacement_observed_socket() -> RelayTransportObservationPublicationV1 {
    replacement_relay_transport_test_publications_v1().1
}

#[test]
fn keyed_reply_returns_exact_origin_once_and_rejects_wrong_identity() {
    let core = Core::with_keyed_capacity(4);
    let request = session(11);
    let response = response_session(request);
    core.arm_keyed(origin(1), response, 9, 100, 0)
        .expect("arm keyed correlation")
        .backend_sent_for_test()
        .expect("publish keyed correlation");

    assert!(matches!(
        core.consume_keyed(request, 9, 50),
        Err(RelayReplyRejectionV1::WrongSession)
    ));
    assert!(matches!(
        core.consume_keyed(response, 13, 50),
        Err(RelayReplyRejectionV1::WrongSession)
    ));
    assert_eq!(
        marker(core.consume_keyed(response, 9, 50).expect("origin")),
        1
    );
    assert!(matches!(
        core.consume_keyed(response, 9, 50),
        Err(RelayReplyRejectionV1::VacantAfterResponse)
    ));
}

#[test]
#[doc = "pkthere-evidence|relay-keyed-reserve-publication-native|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::flow_state::tests::relay_reply_tests::keyed_reply_survives_reserve_only_publication_without_permit_overwrite"]
fn keyed_reply_survives_reserve_only_publication_without_permit_overwrite() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    activate_upstream_session(&state, 17);
    let request = session(17);
    let response = response_session(request);
    let armed_epoch = state.flow_epoch();
    state
        .relay_replies
        .arm_keyed(origin(2), response, 9, 100, 0)
        .expect("arm exact keyed reply before reserve publication")
        .backend_sent_for_test()
        .expect("commit exact keyed reply before reserve publication");

    state
        .reserve_client_flow()
        .publish_admission_snapshot_and_cancel()
        .expect("publish reserve-only topology generation");
    assert!(state.flow_epoch() > armed_epoch);
    assert!(matches!(
        state
            .relay_replies
            .arm_keyed(origin(3), response, 9, 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    assert!(matches!(
        state.relay_replies.consume_keyed(request, 9, 50),
        Err(RelayReplyRejectionV1::WrongSession)
    ));
    assert_eq!(
        marker(
            state
                .relay_replies
                .consume_keyed(response, 9, 50)
                .expect("reserve publication preserves exact keyed reply")
        ),
        2
    );
    assert!(matches!(
        state.relay_replies.consume_keyed(response, 9, 50),
        Err(RelayReplyRejectionV1::VacantAfterResponse)
    ));
}

#[test]
fn keyed_modulo_occupant_cannot_be_overwritten_and_reuses_after_terminal() {
    let core = Core::with_keyed_capacity(2);
    let first = core
        .arm_keyed(origin(10), session(20), 1, 100, 0)
        .expect("arm first modulo occupant");
    assert!(matches!(
        core.arm_keyed(origin(20), session(20), 3, 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    first
        .backend_failed_for_test()
        .expect("terminalize failed send");
    core.arm_keyed(origin(20), session(20), 3, 100, 0)
        .expect("reuse incremented slot")
        .backend_sent_for_test()
        .expect("publish replacement");
    assert_eq!(
        marker(core.consume_keyed(session(20), 3, 50).expect("origin")),
        20
    );
}

#[test]
fn transport_is_single_flight_and_tombstoned_until_horizon_reclamation() {
    let core = Core::with_keyed_capacity(1);
    core.arm_transport(origin(7), arm_socket(), 100, 0)
        .expect("arm transport")
        .backend_sent_for_test()
        .expect("publish transport");
    assert!(matches!(
        core.arm_transport(origin(8), arm_socket(), 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    assert_eq!(
        marker(
            core.consume_transport(observed_socket(), 50)
                .expect("origin")
        ),
        7
    );
    assert!(matches!(
        core.consume_transport(observed_socket(), 51),
        Err(RelayReplyRejectionV1::VacantAfterResponse)
    ));
    let second = core
        .arm_transport(origin(8), arm_socket(), 100, 0)
        .expect("reuse after exact consume");
    assert!(matches!(
        core.arm_transport(origin(9), arm_socket(), 200, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    assert_eq!(
        core.reclaim_expired(101),
        0,
        "pre-backend owner cannot be reclaimed"
    );
    second
        .backend_failed_for_test()
        .expect("terminalize second transport send");
    core.arm_transport(origin(9), arm_socket(), 200, 0)
        .expect("reuse after exact consume")
        .backend_failed_for_test()
        .expect("terminalize third transport send");
}

#[test]
fn transport_reply_survives_topology_generation_change() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    activate_upstream_session(&state, 17);
    let armed_epoch = state.flow_epoch();
    let send = state
        .relay_replies
        .arm_transport(origin(17), arm_socket(), 100, 0)
        .expect("arm transport before topology publication");

    state
        .reserve_client_flow()
        .publish_admission_snapshot_and_cancel()
        .expect("publish reserve-only topology generation");
    assert!(state.flow_epoch() > armed_epoch);
    assert!(matches!(
        state
            .relay_replies
            .arm_transport(origin(18), arm_socket(), 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    assert_eq!(
        marker(
            state
                .relay_replies
                .consume_transport(observed_socket(), 50)
                .expect("exact transport permit")
        ),
        17
    );
    send.backend_sent_for_test()
        .expect("backend terminal completes response-first transaction");
}

#[test]
fn transport_reply_rejects_replacement_socket_publication() {
    let core = Core::with_keyed_capacity(1);
    core.arm_transport(origin(18), arm_socket(), 100, 0)
        .expect("arm original socket publication")
        .backend_sent_for_test()
        .expect("commit original socket publication");
    assert!(matches!(
        core.consume_transport(replacement_observed_socket(), 50),
        Err(RelayReplyRejectionV1::WrongSocketPublication)
    ));
    assert_eq!(
        marker(
            core.consume_transport(observed_socket(), 50)
                .expect("original publication remains exact")
        ),
        18
    );
    core.arm_transport(origin(19), replacement_arm_socket(), 100, 0)
        .expect("replacement publication after exact terminal")
        .backend_failed_for_test()
        .expect("terminalize replacement publication");
}

#[test]
fn rollover_reclamation_and_armed_drop_are_fixed_and_non_destructive() {
    let core = Core::with_keyed_capacity(2);
    let abandoned = core
        .arm_keyed(origin(1), session(30), 2, 100, 0)
        .expect("arm abandoned reply");
    drop(abandoned);
    assert!(core.abandonment_latched());
    assert!(matches!(
        core.arm_keyed(origin(2), session(30), 2, 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    assert_eq!(
        core.reclaim_downstream_session(session(30)),
        0,
        "pre-backend abandonment is retained"
    );

    let committed_core = Core::with_keyed_capacity(1);
    committed_core
        .arm_keyed(origin(3), session(31), 2, 200, 0)
        .expect("arm committed mapping")
        .backend_sent_for_test()
        .expect("commit mapping");
    assert_eq!(committed_core.reclaim_downstream_session(session(31)), 1);
    assert!(matches!(
        committed_core.consume_keyed(session(31), 2, 100),
        Err(RelayReplyRejectionV1::Vacant)
    ));
}

#[test]
fn immediate_reply_is_retained_until_backend_success_terminalizes_owner() {
    let core = Core::with_keyed_capacity(1);
    let send = core
        .arm_keyed(origin(44), session(40), 4, 100, 0)
        .expect("arm before syscall");
    assert_eq!(
        marker(
            core.consume_keyed(session(40), 4, 50)
                .expect("immediate reply")
        ),
        44
    );
    assert!(matches!(
        core.arm_keyed(origin(45), session(40), 4, 100, 0),
        Err(RelayReplyRejectionV1::Occupied)
    ));
    send.backend_sent_for_test()
        .expect("backend confirms immediate reply send");
    core.arm_keyed(origin(45), session(40), 4, 100, 0)
        .expect("slot reusable after both terminals")
        .backend_failed_for_test()
        .expect("cancel replacement");
}

#[test]
#[doc = "pkthere-allocation-supplement|relay-reply-hot-path-v1"]
fn relay_reply_hot_path_allocates_nothing() {
    let core = Core::with_keyed_capacity(1);
    let admitted = origin(61);
    let ((), allocations) = count_allocations(|| {
        let send = core
            .arm_keyed(admitted, session(50), 12, 100, 0)
            .expect("arm allocation probe");
        let returned = core
            .consume_keyed(session(50), 12, 50)
            .expect("consume allocation probe");
        assert_eq!(marker(returned), 61);
        send.backend_sent_for_test()
            .expect("terminalize allocation probe");
    });
    assert_eq!(allocations, 0, "relay reply hot path allocated");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-relay-reply-armed-keyed-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-relay-reply-armed-transport-drop|drop"]
fn relay_reply_armed_drop_allocates_nothing_and_retains_the_slot() {
    let core = Core::with_keyed_capacity(1);
    let abandoned_keyed: ArmedKeyedRelayReplyV1<'_, _, _> = core
        .arm_keyed(origin(62), session(51), 13, 100, 0)
        .expect("arm keyed drop allocation probe");
    let abandoned_transport: ArmedTransportRelayReplyV1<'_, _, _> = core
        .arm_transport(origin(62), arm_socket(), 100, 0)
        .expect("arm drop allocation probe");
    let ((), drop_allocations) = count_allocations(|| {
        drop(abandoned_keyed);
        drop(abandoned_transport);
    });
    assert_eq!(drop_allocations, 0, "armed relay reply Drop allocated");
    assert!(core.abandonment_latched());
}
