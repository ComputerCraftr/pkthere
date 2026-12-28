use super::WorkerSequenceOwnersV1;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::sequence_startup::WorkerStartupPlanV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::worker_support::test_support::unused_manager;

#[test]
#[doc = "pkthere-evidence|worker-sequence-startup-rejection-retires-capabilities|WORKER-RESOURCE-RETURN-001|production-core|native|control_plane::sequence_startup::tests::topology_admission_rejection_retires_both_cloned_sequence_capabilities"]
fn topology_admission_rejection_retires_both_cloned_sequence_capabilities() {
    let flow = FlowRuntimeStateV1::new();
    let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_before = client.strong_owner_count_for_test();
    let upstream_before = upstream.strong_owner_count_for_test();
    let owners =
        WorkerSequenceOwnersV1::bind(&flow, &client, &upstream, FlowReaderLane::new(usize::MAX))
            .expect("bind exact flow owners");
    assert!(owners.prepare_worker_capabilities().is_err());
    assert_eq!(client.strong_owner_count_for_test(), client_before);
    assert_eq!(upstream.strong_owner_count_for_test(), upstream_before);
}

#[test]
#[doc = "pkthere-evidence|worker-sequence-startup-receiver-rejection-retires-capabilities|WORKER-RESOURCE-RETURN-001|production-core|native|control_plane::sequence_startup::tests::receiver_construction_rejection_retires_handles_wake_and_both_sequence_capabilities"]
fn receiver_construction_rejection_retires_handles_wake_and_both_sequence_capabilities() {
    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind startup rejection peer")
        .local_addr()
        .expect("startup rejection peer address");
    let mut manager = unused_manager(peer);
    let flow = FlowRuntimeStateV1::new();
    let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_before = client.strong_owner_count_for_test();
    let upstream_before = upstream.strong_owner_count_for_test();
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let owners = WorkerSequenceOwnersV1::bind(&flow, &client, &upstream, FlowReaderLane::new(0))
        .expect("bind exact flow owners");
    let result = owners
        .bind_client_startup(
            &mut manager,
            WorkerStartupPlanV1::new(0, 1, ReceiveWorkspaceDimensionV1::for_test(0)),
            control_wake,
        )
        .execute();
    let error = match result {
        Ok(_) => panic!("non-profile receive pool size must reject startup"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(client.strong_owner_count_for_test(), client_before);
    assert_eq!(upstream.strong_owner_count_for_test(), upstream_before);
}
