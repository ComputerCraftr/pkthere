use super::{
    UpstreamForwardOutcome, UpstreamPacketStateV1, UpstreamPacketTransactionV1,
    UpstreamWorkerContext,
};
use crate::allocation_test_support::StableForwardAuthoritySnapshot;
use crate::allocation_test_support::count_allocations;
use crate::allocation_test_support::count_payload_copies;
use crate::allocation_test_support_tests::ExactDatagramDeliveryProgress;
use crate::cli::{IcmpReplyIdRequest, RuntimeConfig, SupportedProtocol};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::PendingClientControl::Negotiate;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::activate_receive_session_for_test;
use crate::net::icmp_sequence::bind_admitted_reply_sequence;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::packet_transaction::SequenceContext;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::admission_test_support::icmp_data_packet;
use crate::net::packet_transaction::admission_test_support::{
    synthetic_receive_context, test_config,
};
use crate::net::packet_transaction::admit_wire_packet;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_dispatch::{
    C2uDispatchPacketV1, C2uDispatchResourcesV1, dispatch_relay_for_test,
};
use crate::net::packet_transaction::test_support::forwarding_handles;
use crate::net::packet_transaction::{PacketTraceId, SocketLeg, WorkerSendCapabilityV1};
use crate::net::payload::BorrowedTestPacketOwnerV1;
use crate::net::payload::PayloadEvent;
use crate::net::payload::classify_c2u_data_or_cadence_event;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ShutdownControllerV1;
use crate::stats::{Stats, StatsRecorder};
use crate::test_timing::TEST_THREAD_COMPLETION_WAIT;
use pkthere_socket_policy::v1::{
    PeerSourceRequirement, ProtocolIdRequirement, ReceiveEvidencePolicy,
};
use socket2::Type;
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Instant;

struct TransportRelayRequestResourcesV1<'a> {
    cfg: &'a RuntimeConfig,
    handles: &'a mut WorkerSocketBundleV1,
    flow_state: &'a FlowRuntimeStateV1,
    recorder: &'a mut StatsRecorder,
    shutdown: &'a ShutdownControllerV1,
    request_send_capability: &'a mut WorkerSendCapabilityV1,
    client_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
}

fn dispatch_transport_relay_request(
    resources: TransportRelayRequestResourcesV1<'_>,
    request: &PayloadEvent<'_>,
    received_at: Instant,
    packet_id: u64,
) {
    let TransportRelayRequestResourcesV1 {
        cfg,
        handles,
        flow_state,
        recorder,
        shutdown,
        request_send_capability,
        client_sequence_capability,
        upstream_sequence_capability,
    } = resources;
    classify_c2u_data_or_cadence_event(request, client_sequence_capability)
        .expect("admit transport-relay request sequence");
    let sequence_anchor = crate::net::icmp_sequence::duplicate_worker_sequence_capability_v1(
        upstream_sequence_capability,
    );
    let request_flow_read = flow_state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("acquire transport-relay C2U flow lane");
    let request_snapshot = flow_state
        .admission_snapshot_with_read(&request_flow_read)
        .expect("read transport-relay C2U flow snapshot")
        .for_packet(None);
    let request_permit =
        StableForwardPermitV1::for_upstream_packet(request_flow_read, &request_snapshot, handles);
    let mut client_context = ClientWorkerContext {
        t_start: received_at,
        cfg,
        worker_id: 0,
        flow_lane: FlowReaderLane::new(0),
        flow_state,
        stats: recorder,
        sync_schedule: None,
        sync_custody_storage: Some(
            crate::net::packet_transaction::SyncCustodyBootstrapV1::for_test(),
        ),
        sequence_anchor: &sequence_anchor,
        worker_pair_id: 0,
        exit_code_set: shutdown,
        client_flow_transitions: None,
        stale_association_transitions: None,
        deferred_upstream_control: None,
        tx_pool_control: None,
        tx_rollover: None,
        sync_payload: None,
        recovery_payload: None,
        rx_control: None,
        reply_payload: None,
    };
    dispatch_relay_for_test(
        C2uDispatchResourcesV1 {
            context: &mut client_context,
            handles,
            send_capability: request_send_capability,
            sequences: SequenceContext::new(
                client_sequence_capability,
                upstream_sequence_capability,
            ),
        },
        C2uDispatchPacketV1 {
            packet: BorrowedTestPacketOwnerV1::new(request, received_at).into_transaction(),
            trace: PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id,
            },
            received_at,
            sequence_already_admitted: true,
        },
        request_permit,
    );
    sequence_anchor.retire_control_plane();
}

#[test]
#[doc = "pkthere-allocation-supplement|locked-udp-u2c-production-send-v1"]
#[doc = "pkthere-evidence|hotpath-udp-u2c-allocation|HOTPATH-ALLOC-001|production-core|native|net::packet_transaction::upstream::tests::locked_udp_u2c_production_send_path_is_allocation_copy_and_global_authority_free"]
fn locked_udp_u2c_production_send_path_is_allocation_copy_and_global_authority_free() {
    const COUNTED_PACKETS: usize = 10_000;
    const TOTAL_PACKETS: usize = COUNTED_PACKETS + 1;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP client sink");
    client
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("set client sink timeout");
    let client_address = client.local_addr().expect("client sink address");
    let (mut delivery, received_count) = ExactDatagramDeliveryProgress::new();
    let receiving = std::thread::spawn(move || {
        let mut payload = [0_u8; 16];
        let mut received = 0;
        while received < TOTAL_PACKETS {
            let (length, _) = client
                .recv_from(&mut payload)
                .expect("receive every U2C payload");
            assert_eq!(&payload[..length], b"stable");
            received += 1;
            ExactDatagramDeliveryProgress::record_receive(&received_count, received);
        }
        received
    });
    let upstream_peer =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind upstream source metadata peer");
    let upstream_peer_address = upstream_peer.local_addr().expect("upstream peer address");
    let handles = forwarding_handles(
        SupportedProtocol::UDP,
        client_address,
        upstream_peer_address,
    );
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::UDP;
    let client_endpoint = LogicalEndpoint::from_socket_addr(client_address);
    let flow_key = ClientFlowKey::Udp(client_endpoint);
    let flow_state = FlowRuntimeStateV1::new();
    flow_state
        .reserve_client_flow()
        .publish_locked(flow_key)
        .expect("publish stable U2C UDP flow");
    let stats = Stats::new(1, false).expect("disabled test stats");
    let mut recorder = stats.try_recorder(0).expect("disabled stats recorder");
    let client_sequences = IcmpSequenceArenaOwnerV1::new();
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut client_sequence_capability = client_sequences.worker_capability();
    let mut upstream_sequence_capability = upstream_sequences.worker_capability();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let mut context = UpstreamWorkerContext {
        t_start: Instant::now(),
        cfg: &cfg,
        worker_id: 0,
        worker_pair_id: 0,
        flow_lane: FlowReaderLane::new(0),
        flow_state: &flow_state,
        stats: &mut recorder,
        exit_code_set: &shutdown,
    };
    let upstream_source = socket2::SockAddr::from(upstream_peer_address);
    let upstream_local = handles.route.upstream.upstream_local_filter;
    let mut receive_spec = synthetic_receive_context(
        SocketLeg::UpstreamFacing,
        SupportedProtocol::UDP,
        Type::DGRAM,
        ReceiveEvidencePolicy {
            peer_source: PeerSourceRequirement::SourceMetadata,
            protocol_id: ProtocolIdRequirement::None,
        },
        Some(LogicalEndpoint::from_socket_addr(upstream_peer_address)),
        Some(upstream_local.id()),
        Some(upstream_local.ip()),
    );
    receive_spec.admission.locked_flow = Some(flow_key);
    let mut send_capability = WorkerSendCapabilityV1::new(false, 0, &handles)
        .expect("initialize UDP listener-send send_capability");

    let mut forward_once = |packet_id| {
        let admitted =
            match admit_wire_packet(false, &cfg, receive_spec, b"stable", Some(&upstream_source)) {
                Ok(admitted) => admitted,
                other => panic!("stable U2C UDP packet was not admitted: {other:?}"),
            };
        let flow_read = flow_state
            .try_topology_read(FlowReaderLane::new(0))
            .expect("acquire U2C flow lane");
        let flow_snapshot = flow_state
            .admission_snapshot_with_read(&flow_read)
            .expect("read production U2C flow snapshot")
            .for_packet(None);
        let outcome = UpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                context: &mut context,
                handles: &handles,
                send_capability: &mut send_capability,
                sequences: SequenceContext::new(
                    &mut client_sequence_capability,
                    &mut upstream_sequence_capability,
                ),

                flow_read,
                flow_snapshot,
                packet: BorrowedTestPacketOwnerV1::new(&admitted.event, Instant::now())
                    .into_transaction(),
                trace: PacketTraceId {
                    worker_id: 0,
                    c2u: false,
                    packet_id,
                },
                received_at: Instant::now(),
            })),
        }
        .execute();
        assert!(matches!(outcome.1, UpstreamForwardOutcome::Continue));
        delivery.record_send();
    };

    forward_once(0);
    let forbidden = StableForwardAuthoritySnapshot::capture();
    let (((), copies), allocations) = count_allocations(|| {
        count_payload_copies(|| {
            for packet_id in 1..=COUNTED_PACKETS as u64 {
                forward_once(packet_id);
            }
        })
    });
    assert_eq!(allocations, 0);
    assert_eq!(copies, 0);
    forbidden.assert_unchanged();
    assert_eq!(receiving.join().expect("join U2C UDP sink"), TOTAL_PACKETS);
}

#[test]
#[doc = "pkthere-evidence|transport-origin-icmp-listener-sequence|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::packet_transaction::upstream::tests::udp_upstream_payload_to_icmp_listener_uses_client_transmit_sequence"]
#[doc = "pkthere-allocation-supplement|transport-origin-relay-reply-v1"]
fn udp_upstream_payload_to_icmp_listener_uses_client_transmit_sequence() {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP client sink");
    client
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("set ICMP client sink timeout");
    let client_address = client.local_addr().expect("ICMP client sink address");
    let upstream_peer =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP upstream metadata peer");
    upstream_peer
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("set UDP upstream request timeout");
    let upstream_peer_address = upstream_peer
        .local_addr()
        .expect("UDP upstream peer address");
    let mut handles = forwarding_handles(
        SupportedProtocol::ICMP,
        client_address,
        upstream_peer_address,
    );
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::UDP;

    let client_endpoint = LogicalEndpoint::from_socket_addr(client_address);
    let listener_endpoint = handles.route.listener.listen_local_filter;
    let session = SessionId::for_tests();
    let session_key = SessionKey::initial(session).expect("initial client session key");
    let flow_key = ClientFlowKey::Icmp(client_endpoint);
    let flow_state = FlowRuntimeStateV1::new();
    flow_state
        .set_pending_icmp_client_lock(
            PendingIcmpClientLock {
                flow_key,
                session_key: Some(session_key),
                observed_control: Some(Negotiate {
                    reply_id: client_endpoint.id(),
                }),
                reset_challenge: 0,
                reset_evidence: None,
                listener_flow: SocketLegFlow::new(
                    Some(FlowTuple::new(client_endpoint, listener_endpoint)),
                    Some(FlowTuple::new(listener_endpoint, client_endpoint)),
                ),
            },
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            1,
        )
        .expect("install client transmit session");
    flow_state
        .reserve_client_flow()
        .publish_locked(flow_key)
        .expect("publish client ICMP flow");

    let client_sequences = IcmpSequenceArenaOwnerV1::new();
    install_outbound_request_session(&client_sequences, session)
        .expect("publish client transmit sequence storage");
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut client_sequence_capability = client_sequences.worker_capability();
    let mut upstream_sequence_capability = upstream_sequences.worker_capability();
    activate_receive_session_for_test(&client_sequences, session);
    let original_sequence = 37;
    let request = PayloadEvent::icmp_user_payload(
        client_endpoint.id(),
        listener_endpoint.id(),
        original_sequence,
        session,
        SupportedProtocol::UDP,
        b"request",
    );
    let received_at = Instant::now();
    let stats = Stats::new(1, false).expect("disabled test stats");
    let mut recorder = stats.try_recorder(0).expect("disabled stats recorder");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let mut send_capability = WorkerSendCapabilityV1::new(false, 0, &handles)
        .expect("initialize ICMP listener send capability");
    let mut request_send_capability = WorkerSendCapabilityV1::new(true, 0, &handles)
        .expect("initialize UDP upstream request send capability");
    dispatch_transport_relay_request(
        TransportRelayRequestResourcesV1 {
            cfg: &cfg,
            handles: &mut handles,
            flow_state: &flow_state,
            recorder: &mut recorder,
            shutdown: &shutdown,
            request_send_capability: &mut request_send_capability,
            client_sequence_capability: &mut client_sequence_capability,
            upstream_sequence_capability: &mut upstream_sequence_capability,
        },
        &request,
        received_at,
        1,
    );
    let mut forwarded_request = [0_u8; 128];
    let (forwarded_length, _) = upstream_peer
        .recv_from(&mut forwarded_request)
        .expect("receive production-forwarded UDP request");
    assert_eq!(&forwarded_request[..forwarded_length], b"request");
    let armed_epoch = flow_state.flow_epoch();
    flow_state
        .reserve_client_flow()
        .publish_admission_snapshot_and_cancel()
        .expect("publish reserve-only flow snapshot while relay response is pending");
    assert!(
        flow_state.flow_epoch() > armed_epoch,
        "reserve-only publication must exercise the overbroad flow-epoch interleaving"
    );
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"transport-origin");
    let flow_read = flow_state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("acquire U2C flow lane");
    let flow_snapshot = flow_state
        .admission_snapshot_with_read(&flow_read)
        .expect("read U2C flow snapshot")
        .for_packet(None);

    let (outcome, allocations) = {
        let mut context = UpstreamWorkerContext {
            t_start: Instant::now(),
            cfg: &cfg,
            worker_id: 0,
            worker_pair_id: 0,
            flow_lane: FlowReaderLane::new(0),
            flow_state: &flow_state,
            stats: &mut recorder,
            exit_code_set: &shutdown,
        };
        count_allocations(|| {
            UpstreamPacketTransactionV1 {
                owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                    context: &mut context,
                    handles: &handles,
                    send_capability: &mut send_capability,
                    sequences: SequenceContext::new(
                        &mut client_sequence_capability,
                        &mut upstream_sequence_capability,
                    ),

                    flow_read,
                    flow_snapshot,
                    packet: BorrowedTestPacketOwnerV1::new(&event, Instant::now())
                        .into_transaction(),
                    trace: PacketTraceId {
                        worker_id: 0,
                        c2u: false,
                        packet_id: 1,
                    },
                    received_at,
                })),
            }
            .execute()
        })
    };

    assert!(matches!(outcome.1, UpstreamForwardOutcome::Continue));
    assert_eq!(allocations, 0, "transport-origin relay reply allocated");
    let mut packet = [0_u8; 128];
    let (length, _) = client
        .recv_from(&mut packet)
        .expect("receive framed payload");
    assert!(packet[..length].ends_with(b"transport-origin"));
    let replacement_sequence = original_sequence + 1;
    let replacement_request = PayloadEvent::icmp_user_payload(
        client_endpoint.id(),
        listener_endpoint.id(),
        replacement_sequence,
        session,
        SupportedProtocol::UDP,
        b"replacement-race-request",
    );
    dispatch_transport_relay_request(
        TransportRelayRequestResourcesV1 {
            cfg: &cfg,
            handles: &mut handles,
            flow_state: &flow_state,
            recorder: &mut recorder,
            shutdown: &shutdown,
            request_send_capability: &mut request_send_capability,
            client_sequence_capability: &mut client_sequence_capability,
            upstream_sequence_capability: &mut upstream_sequence_capability,
        },
        &replacement_request,
        Instant::now(),
        2,
    );
    let (forwarded_length, _) = upstream_peer
        .recv_from(&mut forwarded_request)
        .expect("receive replacement-race UDP request");
    assert_eq!(
        &forwarded_request[..forwarded_length],
        b"replacement-race-request"
    );

    handles.route.upstream.evidence_key = handles
        .route
        .upstream
        .evidence_key
        .replacement(upstream_peer_address)
        .expect("advance upstream socket publication generation");
    let replacement_response =
        PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"stale-publication-response");
    let flow_read = flow_state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("acquire replacement-race U2C flow lane");
    let flow_snapshot = flow_state
        .admission_snapshot_with_read(&flow_read)
        .expect("read replacement-race U2C snapshot")
        .for_packet(None);
    let mut context = UpstreamWorkerContext {
        t_start: Instant::now(),
        cfg: &cfg,
        worker_id: 0,
        worker_pair_id: 0,
        flow_lane: FlowReaderLane::new(0),
        flow_state: &flow_state,
        stats: &mut recorder,
        exit_code_set: &shutdown,
    };
    let (_, outcome) = UpstreamPacketTransactionV1 {
        owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
            context: &mut context,
            handles: &handles,
            send_capability: &mut send_capability,
            sequences: SequenceContext::new(
                &mut client_sequence_capability,
                &mut upstream_sequence_capability,
            ),

            flow_read,
            flow_snapshot,
            packet: BorrowedTestPacketOwnerV1::new(&replacement_response, Instant::now())
                .into_transaction(),
            trace: PacketTraceId {
                worker_id: 0,
                c2u: false,
                packet_id: 2,
            },
            received_at: Instant::now(),
        })),
    }
    .execute();
    assert!(
        matches!(outcome, UpstreamForwardOutcome::Fatal),
        "response observed after upstream socket replacement must not consume the old permit"
    );
    request_send_capability
        .retire()
        .expect("retire UDP upstream request send capability");
}

#[test]
#[doc = "pkthere-allocation-supplement|active-icmp-u2c-production-send-v1"]
#[doc = "pkthere-evidence|hotpath-icmp-u2c-allocation|HOTPATH-ALLOC-001|production-core|native|net::packet_transaction::upstream::tests::active_icmp_u2c_production_send_path_is_allocation_copy_and_global_authority_free"]
fn active_icmp_u2c_production_send_path_is_allocation_copy_and_global_authority_free() {
    const COUNTED_PACKETS: usize = 10_000;
    const TOTAL_PACKETS: usize = COUNTED_PACKETS + 1;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP client sink");
    client
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("set ICMP client sink timeout");
    let client_address = client.local_addr().expect("ICMP client sink address");
    let (mut delivery, received_count) = ExactDatagramDeliveryProgress::new();
    let receiving = std::thread::spawn(move || {
        let mut packet = [0_u8; 128];
        let mut received = 0;
        while received < TOTAL_PACKETS {
            let (length, _) = client
                .recv_from(&mut packet)
                .expect("receive every U2C ICMP frame");
            assert!(length > b"stable".len());
            assert!(packet[..length].ends_with(b"stable"));
            received += 1;
            ExactDatagramDeliveryProgress::record_receive(&received_count, received);
        }
        received
    });
    let upstream_peer =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP upstream source peer");
    let upstream_peer_address = upstream_peer
        .local_addr()
        .expect("ICMP upstream peer address");
    let handles = forwarding_handles(
        SupportedProtocol::ICMP,
        client_address,
        upstream_peer_address,
    );
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    let client_endpoint = LogicalEndpoint::from_socket_addr(client_address);
    let listener_endpoint = handles.route.listener.listen_local_filter;
    let session = SessionId::for_tests();
    let session_key = SessionKey::initial(session).expect("initial client session key");
    let flow_key = ClientFlowKey::Icmp(client_endpoint);
    let pending = PendingIcmpClientLock {
        flow_key,
        session_key: Some(session_key),
        observed_control: Some(Negotiate {
            reply_id: client_endpoint.id(),
        }),
        reset_challenge: 0,
        reset_evidence: None,
        listener_flow: SocketLegFlow::new(
            Some(FlowTuple::new(client_endpoint, listener_endpoint)),
            Some(FlowTuple::new(listener_endpoint, client_endpoint)),
        ),
    };
    let flow_state = FlowRuntimeStateV1::new();
    flow_state
        .set_pending_icmp_client_lock(
            pending,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            37,
        )
        .expect("install client ICMP session");
    flow_state
        .reserve_client_flow()
        .publish_locked(flow_key)
        .expect("publish client ICMP flow");
    let stats = Stats::new(1, false).expect("disabled ICMP test stats");
    let mut recorder = stats.try_recorder(0).expect("disabled ICMP stats recorder");
    let client_sequences = IcmpSequenceArenaOwnerV1::new();
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut client_sequence_capability = client_sequences.worker_capability();
    let mut upstream_sequence_capability = upstream_sequences.worker_capability();
    activate_receive_session_for_test(&client_sequences, session);
    activate_receive_session_for_test(&upstream_sequences, session);
    install_outbound_request_session(&upstream_sequences, session)
        .expect("prepare exact upstream request completion storage");
    let client_request = PayloadEvent::icmp_user_payload(
        client_endpoint.id(),
        listener_endpoint.id(),
        37,
        session,
        SupportedProtocol::ICMP,
        b"request",
    );
    classify_c2u_data_or_cadence_event(&client_request, &mut client_sequence_capability)
        .expect("remember client request sequence for U2C replies");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let mut context = UpstreamWorkerContext {
        t_start: Instant::now(),
        cfg: &cfg,
        worker_id: 0,
        worker_pair_id: 0,
        flow_lane: FlowReaderLane::new(0),
        flow_state: &flow_state,
        stats: &mut recorder,
        exit_code_set: &shutdown,
    };
    let upstream_endpoint = handles.route.upstream.upstream_remote_filter;
    let upstream_local = handles.route.upstream.upstream_local_filter;
    let upstream_source = socket2::SockAddr::from(upstream_peer_address);
    let mut receive_spec = synthetic_receive_context(
        SocketLeg::UpstreamFacing,
        SupportedProtocol::ICMP,
        Type::DGRAM,
        ReceiveEvidencePolicy {
            peer_source: PeerSourceRequirement::SourceMetadata,
            protocol_id: ProtocolIdRequirement::ParsedTransportIdentifier,
        },
        Some(upstream_endpoint),
        Some(upstream_local.id()),
        Some(upstream_local.ip()),
    );
    receive_spec.admission.locked_flow = Some(flow_key);
    receive_spec.admission.expected_session_id = Some(session);
    let mut packet = icmp_data_packet(
        upstream_local.id(),
        false,
        upstream_endpoint.id(),
        b"stable",
    );
    let mut send_capability = WorkerSendCapabilityV1::new(false, 0, &handles)
        .expect("initialize ICMP listener-send send_capability");

    let mut forward_once = |packet_id: u64, sequence: u16| {
        let submitted = crate::net::icmp_sequence::reserve_and_publish_outbound_request_seq(
            &upstream_sequences,
            &mut upstream_sequence_capability,
            session,
        )
        .expect("complete exact request before producing its upstream reply");
        assert_eq!(
            submitted, sequence,
            "reply must consume its actual request identity"
        );
        packet[6..8].copy_from_slice(&sequence.to_be_bytes());
        let request = PayloadEvent::icmp_user_payload(
            client_endpoint.id(),
            listener_endpoint.id(),
            sequence,
            session,
            SupportedProtocol::ICMP,
            b"request",
        );
        let origin = bind_admitted_reply_sequence(
            &client_sequence_capability,
            request.icmp_meta().expect("request ICMP identity"),
        )
        .expect("bind exact client-origin sequence");
        let received_at = Instant::now();
        flow_state
            .arm_keyed_relay_reply_for_test(
                origin,
                session,
                sequence,
                received_at,
                std::time::Duration::from_millis(cfg.buffered_datagram_freshness_ms),
            )
            .expect("arm keyed relay reply")
            .backend_sent_for_test()
            .expect("commit keyed relay reply");
        let admitted =
            match admit_wire_packet(false, &cfg, receive_spec, &packet, Some(&upstream_source)) {
                Ok(admitted) => admitted,
                other => panic!("active U2C ICMP packet was not admitted: {other:?}"),
            };
        let flow_read = flow_state
            .try_topology_read(FlowReaderLane::new(0))
            .expect("acquire U2C ICMP flow lane");
        let flow_snapshot = flow_state
            .admission_snapshot_with_read(&flow_read)
            .expect("read production U2C ICMP flow snapshot")
            .for_packet(Some(session));
        let outcome = UpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                context: &mut context,
                handles: &handles,
                send_capability: &mut send_capability,
                sequences: SequenceContext::new(
                    &mut client_sequence_capability,
                    &mut upstream_sequence_capability,
                ),

                flow_read,
                flow_snapshot,
                packet: BorrowedTestPacketOwnerV1::new(&admitted.event, Instant::now())
                    .into_transaction(),
                trace: PacketTraceId {
                    worker_id: 0,
                    c2u: false,
                    packet_id,
                },
                received_at,
            })),
        }
        .execute();
        assert!(matches!(outcome.1, UpstreamForwardOutcome::Continue));
        delivery.record_send();
    };

    forward_once(0, 0);
    let forbidden = StableForwardAuthoritySnapshot::capture();
    let (((), copies), allocations) = count_allocations(|| {
        count_payload_copies(|| {
            for sequence in 1..=COUNTED_PACKETS as u16 {
                forward_once(u64::from(sequence), sequence);
            }
        })
    });
    assert_eq!((allocations, copies), (0, 0));
    forbidden.assert_unchanged();
    assert_eq!(receiving.join().expect("join U2C ICMP sink"), TOTAL_PACKETS);
}
