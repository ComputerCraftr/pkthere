use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::cli::SupportedProtocol;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey::Udp;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::framing_shim::SessionId;
use crate::net::managed_socket::ManagedSocket;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::packet_admission::OwnedAdmittedWirePacketV1;
use crate::net::packet_transaction::receive::PacketReceiver;
use crate::net::packet_transaction::receive::ReceiveBufferOwnerV1;
use crate::net::packet_transaction::receive::ReceiveStatsFinalityV1;
use crate::net::packet_transaction::receive::finality::BoundClassifiedReceiveRejectionV1;
use crate::net::packet_transaction::receive::finality::BoundPreClassificationReceiveRejectionV1;
use crate::net::packet_transaction::receive::finality::reset_receive_composite_abandonments_v1;
use crate::net::packet_transaction::receive::lease::BoundReceiveSyscallV1;
use crate::net::packet_transaction::receive::lease::ReceiveBufferLeaseV1;
use crate::net::packet_transaction::receive::lease::ReceiveSyscallOutcomeV1::Received;
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
use crate::net::packet_transaction::test_support::unused_manager;
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::net::sock_mgr::ReceiverRegistryV1;
use crate::net::sock_mgr::ReceiverRole::Upstream;
use crate::net::sock_mgr::StateVersion;
use crate::stats::Stats;
use crate::stats::StatsRecorder;
use crate::test_timing::SOCKET_IO_TEST_WAIT;
use pkthere_socket_policy::v1::{PeerVerification, SocketRole};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
fn unreadable_poll_does_not_pin_timed_control_state() {
    let flow_state = FlowRuntimeStateV1::new();
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"pending");
    let buffered = BufferedPayload::from_event_at(&event, None, Instant::now());
    flow_state
        .begin_upstream_reply_id_handshake(2002, SessionId::for_tests().get(), 1, buffered)
        .assert_started_for_test();

    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create socket");
    socket
        .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
        .expect("bind socket");
    let local_bind = socket
        .local_addr()
        .expect("bound socket address")
        .as_socket()
        .expect("bound INET socket address");
    let managed =
        ManagedSocket::from_unconnected(socket, PeerVerification::RequirePeerAddr, local_bind)
            .expect("manage socket");
    managed
        .configure_worker_io_lanes(1)
        .expect("register the production worker I/O lane");
    managed
        .bind_authority_identity(SocketRole::Upstream, 0, 1, false)
        .expect("bind production receiver authority identity");
    let mut registry = ReceiverRegistryV1::new(&managed);
    let mut receiver = registry
        .claim(0)
        .expect("claim production receiver slot")
        .activate()
        .expect("activate production receiver slot");
    let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind wake socket");
    let prepared = receiver
        .prepare_for_flow_admission()
        .expect("prepare receiver before flow admission");

    let readiness = receiver
        .wait_until_readable_or_wake(prepared, &wake, Duration::ZERO)
        .expect("poll empty packet and wake sockets");

    assert_eq!(readiness.flags(), (false, false));
    assert_eq!(
        flow_state.control_observation_count_for_tests(),
        0,
        "an empty readiness wait must not own a control observation"
    );
}

#[test]
#[doc = "pkthere-evidence|worker-receive-finality-abandonment-negative|STATS-FINALITY-001|negative-control|native|net::packet_transaction::receive::blocking_tests::armed_post_receive_finality_abandonment_latches_the_exact_fatal_identity"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-finality-receivestatsfinality-drop|drop"]
fn armed_post_receive_finality_abandonment_latches_the_exact_fatal_identity() {
    reset_receive_composite_abandonments_v1();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, Instant::now())
        .expect("arm production receive finality");
    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin abandoned receive lease");
    let finality = ReceiveStatsFinalityV1::new_received_for_test(lease, received);

    let finality: super::ReceiveStatsFinalityV1<'_> = finality;
    let ((), allocations) = count_allocations(|| drop(finality));
    assert_eq!(allocations, 0);
    assert_eq!(super::finality::receive_composite_abandonments_v1(), 1);
}

fn received_wire_packet_for_allocation_evidence<'pool>(
    pool: &'pool mut ReceiveBufferPoolV1,
    recorder: &mut StatsRecorder,
) -> super::ReceivedWirePacket<'static, 'pool> {
    let owner = ReceiveBufferOwnerV1::create();
    let lease =
        ReceiveBufferLeaseV1::new(owner, pool).expect("bind allocation-evidence receive lease");
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, Instant::now())
        .expect("publish allocation-evidence receive frontier");
    let receive = ReceiveStatsFinalityV1::new_received_for_test(lease, received);
    let flow = Udp(LogicalEndpoint::from_socket_addr(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        31001,
    ))));
    let flow_snapshot = FlowRuntimeStateV1::new()
        .admission_snapshot()
        .for_packet(None);

    super::ReceivedWirePacket {
        length: 0,
        received_at: Instant::now(),
        admitted: OwnedAdmittedWirePacketV1::empty_user_payload_for_receive_finality_test(),
        admitted_identity: AdmittedPacketIdentityV1::for_test(flow, None),
        receive,
        authority: super::ReceiveAuthority {
            topology_epoch: 0,
            publication_version: StateVersion::INITIAL,
            receiver_generation: 0,
            association_epoch: 0,
            evidence_generation: 0,
            flow_epoch: 0,
        },
        flow_snapshot,
        flow_read: None,
        control_observation: None,
    }
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-boundwirepacketnosend-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-boundadmittedpacketnosend-drop|drop"]
fn armed_bound_packet_no_send_drops_are_fixed_and_retain_composite_owners() {
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);

    let mut wire_pool = ReceiveBufferPoolV1::new(1).expect("wire receive pool");
    let wire: super::BoundWirePacketNoSendV1<'_, '_, '_> =
        received_wire_packet_for_allocation_evidence(&mut wire_pool, &mut recorder)
            .bind_no_send(&mut recorder);
    let ((), wire_allocations) = count_allocations(|| drop(wire));
    assert_eq!(wire_allocations, 0);
    assert_eq!(
        wire_pool.len(),
        0,
        "wire abandonment retains physical storage"
    );

    let mut admitted_pool = ReceiveBufferPoolV1::new(1).expect("admitted receive pool");
    let admitted: super::BoundAdmittedPacketNoSendV1<'_, '_, '_> =
        received_wire_packet_for_allocation_evidence(&mut admitted_pool, &mut recorder)
            .into_admitted()
            .bind_no_send(&mut recorder);
    let ((), admitted_allocations) = count_allocations(|| drop(admitted));
    assert_eq!(admitted_allocations, 0);
    assert_eq!(
        admitted_pool.len(),
        0,
        "admitted abandonment retains physical storage"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|admitted-buffer-composite-transfer-v1"]
#[doc = "pkthere-evidence|admitted-buffer-composite-transfer|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::receive::blocking_tests::admitted_buffer_conversion_transfers_exact_storage_and_stats_without_allocation"]
fn admitted_buffer_conversion_transfers_exact_storage_and_stats_without_allocation() {
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut pool = ReceiveBufferPoolV1::new(1).expect("buffered receive pool");
    let admitted =
        received_wire_packet_for_allocation_evidence(&mut pool, &mut recorder).into_admitted();

    let (payload, allocations) = count_allocations(|| {
        admitted
            .into_buffered_payload(&mut recorder)
            .expect("convert exact admitted receive composite")
    });
    assert_eq!(allocations, 0);
    assert_eq!(pool.len(), 0, "buffered payload owns physical storage");

    payload
        .bind_retire_without_send(&mut recorder)
        .terminalize();
    assert_eq!(pool.len(), 0, "rich terminal retired the physical owner");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-packetreceiver-drop|drop"]
fn armed_packet_receiver_drop_is_fixed_and_retains_transport_owners() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind packet-receiver peer")
        .local_addr()
        .expect("packet-receiver peer address");
    let mut manager = unused_manager(peer);
    let receiver: super::PacketReceiver = PacketReceiver::new(
        manager
            .claim_receiver(Upstream, 0)
            .expect("claim packet receiver"),
        ReceiveWorkspaceDimensionV1::for_test(super::RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate packet receiver");

    let ((), allocations) = count_allocations(|| drop(receiver));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-boundreceivesyscall-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-boundpreclassificationreceiverejection-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-boundclassifiedreceiverejection-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-receive-boundreceivesyscall-execute|invoke"]
#[doc = "pkthere-evidence|bound-receive-syscall-zero-allocation|LIFECYCLE-API-SURFACE-001|production-core|native|net::packet_transaction::receive::blocking_tests::bound_receive_syscall_and_composite_terminal_allocate_nothing"]
fn bound_receive_syscall_and_composite_terminal_allocate_nothing() {
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create receive socket");
    socket
        .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
        .expect("bind receive socket");
    let local_bind = socket
        .local_addr()
        .expect("bound receive address")
        .as_socket()
        .expect("bound INET receive address");
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
    sender
        .send_to(b"bound-receive", local_bind)
        .expect("queue bound receive datagram");
    let managed =
        ManagedSocket::from_unconnected(socket, PeerVerification::RequirePeerAddr, local_bind)
            .expect("manage receive socket");
    managed
        .configure_worker_io_lanes(1)
        .expect("register receive worker lane");
    managed
        .bind_authority_identity(SocketRole::Upstream, 0, 1, false)
        .expect("bind receive authority identity");
    let mut registry = ReceiverRegistryV1::new(&managed);
    let mut receiver = registry
        .claim(0)
        .expect("claim receive slot")
        .activate()
        .expect("activate receive slot");
    let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind wake socket");
    let prepared = receiver
        .prepare_for_flow_admission()
        .expect("prepare receive authority");
    let readiness = receiver
        .wait_until_readable_or_wake(prepared, &wake, SOCKET_IO_TEST_WAIT)
        .expect("wait for queued datagram");
    assert_eq!(readiness.flags(), (true, false));

    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin bound receive lease");
    let stats = Stats::new(usize::MAX, false).expect("disabled receive stats");
    let mut recorder = stats
        .try_recorder(usize::MAX)
        .expect("disabled receive recorder");
    let transaction: BoundReceiveSyscallV1<'_, '_, '_> = lease.bind_syscall(
        readiness
            .revalidate()
            .expect("revalidate exact receive owner"),
        &mut recorder,
        pkthere_socket_policy::v1::ReceiveSyscall::RecvFrom,
        pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
            mechanism: pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
            maximum_datagram_bytes: MAX_RECEIVE_CAPTURE,
            required_capture_bytes: MAX_RECEIVE_CAPTURE,
        },
    );
    let (allocations, terminal_allocations) = {
        let (outcome, allocations) = count_allocations(|| transaction.execute());
        let receive = match outcome {
            Received(receive) => receive,
            _ => panic!("queued datagram did not produce bound receive evidence"),
        };
        let (_, terminal_allocations) = count_allocations(|| {
            receive.bind_no_send(&mut recorder).terminalize();
        });
        (allocations, terminal_allocations)
    };
    assert_eq!(allocations, 0);
    assert_eq!(terminal_allocations, 0);
    assert_eq!(pool.len(), 1);
    pool.pop()
        .expect("returned receive owner")
        .retire_terminal();

    sender
        .send_to(b"abandoned-pre-classification", local_bind)
        .expect("queue pre-classification abandonment datagram");
    let prepared = receiver
        .prepare_for_flow_admission()
        .expect("prepare pre-classification receive authority");
    let readiness = receiver
        .wait_until_readable_or_wake(prepared, &wake, SOCKET_IO_TEST_WAIT)
        .expect("wait for pre-classification datagram");
    let pre_owner = ReceiveBufferOwnerV1::create();
    let mut pre_pool = ReceiveBufferPoolV1::new(1).expect("pre-classification fixed receive pool");
    let pre_lease = ReceiveBufferLeaseV1::new(pre_owner, &mut pre_pool)
        .expect("begin pre-classification receive lease");
    let pre_receive = match pre_lease
        .bind_syscall(
            readiness
                .revalidate()
                .expect("revalidate exact receive owner"),
            &mut recorder,
            pkthere_socket_policy::v1::ReceiveSyscall::RecvFrom,
            pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
                mechanism:
                    pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
                maximum_datagram_bytes: MAX_RECEIVE_CAPTURE,
                required_capture_bytes: MAX_RECEIVE_CAPTURE,
            },
        )
        .execute()
    {
        Received(receive) => receive,
        _ => panic!("pre-classification datagram did not produce receive evidence"),
    };
    let pre_rejection: BoundPreClassificationReceiveRejectionV1 = pre_receive
        .without_control::<'static>()
        .bind_reject_before_classification(&mut recorder);
    let (_, pre_drop_allocations) = count_allocations(|| drop(pre_rejection));
    assert_eq!(pre_drop_allocations, 0);

    sender
        .send_to(b"abandoned-classified", local_bind)
        .expect("queue classified abandonment datagram");
    let prepared = receiver
        .prepare_for_flow_admission()
        .expect("prepare classified receive authority");
    let readiness = receiver
        .wait_until_readable_or_wake(prepared, &wake, SOCKET_IO_TEST_WAIT)
        .expect("wait for classified datagram");
    let classified_owner = ReceiveBufferOwnerV1::create();
    let mut classified_pool = ReceiveBufferPoolV1::new(1).expect("classified fixed receive pool");
    let classified_lease = ReceiveBufferLeaseV1::new(classified_owner, &mut classified_pool)
        .expect("begin classified receive lease");
    let classified_receive = match classified_lease
        .bind_syscall(
            readiness
                .revalidate()
                .expect("revalidate exact receive owner"),
            &mut recorder,
            pkthere_socket_policy::v1::ReceiveSyscall::RecvFrom,
            pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
                mechanism:
                    pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
                maximum_datagram_bytes: MAX_RECEIVE_CAPTURE,
                required_capture_bytes: MAX_RECEIVE_CAPTURE,
            },
        )
        .execute()
    {
        Received(receive) => receive,
        _ => panic!("classified datagram did not produce receive evidence"),
    };
    let classified_rejection: BoundClassifiedReceiveRejectionV1 = classified_receive
        .without_control::<'static>()
        .classify_unadmitted()
        .bind_rejection(&mut recorder);
    let (_, classified_drop_allocations) = count_allocations(|| drop(classified_rejection));
    assert_eq!(classified_drop_allocations, 0);

    sender
        .send_to(b"abandoned-bound-receive", local_bind)
        .expect("queue abandoned bound receive datagram");
    let prepared = receiver
        .prepare_for_flow_admission()
        .expect("prepare abandoned receive authority");
    let readiness = receiver
        .wait_until_readable_or_wake(prepared, &wake, SOCKET_IO_TEST_WAIT)
        .expect("wait for abandoned queued datagram");
    let abandoned_owner = ReceiveBufferOwnerV1::create();
    let mut abandoned_pool = ReceiveBufferPoolV1::new(1).expect("abandoned fixed receive pool");
    let abandoned_lease = ReceiveBufferLeaseV1::new(abandoned_owner, &mut abandoned_pool)
        .expect("begin abandoned bound receive lease");
    let abandoned: BoundReceiveSyscallV1 = abandoned_lease.bind_syscall(
        readiness
            .revalidate()
            .expect("revalidate exact receive owner"),
        &mut recorder,
        pkthere_socket_policy::v1::ReceiveSyscall::RecvFrom,
        pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
            mechanism: pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
            maximum_datagram_bytes: MAX_RECEIVE_CAPTURE,
            required_capture_bytes: MAX_RECEIVE_CAPTURE,
        },
    );
    let (_, abandonment_allocations) = count_allocations(|| drop(abandoned));
    assert_eq!(abandonment_allocations, 0);
}
