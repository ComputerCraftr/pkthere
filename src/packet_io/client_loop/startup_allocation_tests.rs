use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::control_plane::pending_control_wake_v1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::PacketReceiver;
use crate::net::packet_transaction::client_loop::startup::ClientStartupAssemblyCoreV1;
use crate::net::packet_transaction::client_loop::startup::ClientStartupResourcesV1;
use crate::net::packet_transaction::client_loop::startup::assemble_client_startup_resources_v1;
use crate::net::packet_transaction::client_loop::startup::retained_startup_owner_for_allocation_test;
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::test_support::unused_manager_with_worker_io_lanes;
use crate::net::sock_mgr::ReceiverRole::Listener;
use std::sync::Arc;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-startup-clientstartupresources-drop|drop"]
fn armed_client_startup_drop_is_fixed_and_retains_the_exact_publication_owner() {
    let retained = Arc::new(());
    let owner: ClientStartupResourcesV1 =
        retained_startup_owner_for_allocation_test(Arc::clone(&retained));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&retained), 2);
}

#[test]
#[doc = "pkthere-allocation-supplement|client-startup-rejection-finality-v1"]
#[doc = "pkthere-evidence|client-startup-send-capability-rejection-retires-composite-owner|WORKER-RESOURCE-RETURN-001|production-core|native|net::packet_transaction::client_loop::startup_allocation_tests::client_send_capability_rejection_explicitly_retires_every_startup_owner_without_allocation"]
fn client_send_capability_rejection_explicitly_retires_every_startup_owner_without_allocation() {
    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind client startup rejection peer")
        .local_addr()
        .expect("client startup rejection peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 1);
    let handles = manager
        .capture_startup_handles()
        .expect("capture client startup rejection handles");
    let receiver = PacketReceiver::new(
        manager
            .claim_receiver(Listener, 0)
            .expect("claim client startup rejection receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate client startup rejection receiver");
    let (control_wake, _control_wake_consumer) = pending_control_wake_v1();
    let client_owner = IcmpSequenceArenaOwnerV1::new();
    let upstream_owner = IcmpSequenceArenaOwnerV1::new();
    let client_sequence = client_owner.worker_capability();
    let upstream_sequence = upstream_owner.worker_capability();

    let (result, allocations) = count_allocations(|| {
        assemble_client_startup_resources_v1(
            handles,
            receiver,
            1,
            control_wake,
            client_sequence,
            upstream_sequence,
        )
    });
    assert!(result.is_err());
    assert_eq!(allocations, 0);
    assert_eq!(client_owner.strong_owner_count_for_test(), 2);
    assert_eq!(upstream_owner.strong_owner_count_for_test(), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|client-startup-assembly-core-v1|drop"]
fn armed_client_startup_assembly_retains_actual_resources_without_heap_work() {
    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind client startup peer")
        .local_addr()
        .expect("client startup peer address");
    let mut manager = unused_manager_with_worker_io_lanes(peer, 1);
    let handles = manager.capture_startup_handles().expect("capture handles");
    let receiver = PacketReceiver::new(
        manager.claim_receiver(Listener, 0).expect("claim receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate receiver");
    let (wake, _consumer) = pending_control_wake_v1();
    let client = IcmpSequenceArenaOwnerV1::new();
    let upstream = IcmpSequenceArenaOwnerV1::new();
    let client_before = client.strong_owner_count_for_test();
    let upstream_before = upstream.strong_owner_count_for_test();
    let owner: ClientStartupAssemblyCoreV1 = ClientStartupAssemblyCoreV1::new(
        handles,
        receiver,
        0,
        wake,
        client.worker_capability(),
        upstream.worker_capability(),
    );
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    // Each retained capability owns one Tx and one Rx reference.
    assert_eq!(client.strong_owner_count_for_test(), client_before + 2);
    assert_eq!(upstream.strong_owner_count_for_test(), upstream_before + 2);
}
