use super::{PacketBackendSendInputsV1, PreparedPacketBackendSendV1, StableSendPurposeV1};
use super::{explicit_reply_id_ack, reflected_kernel_echo_negotiation_matches};
use crate::allocation_test_support::StableForwardAuthoritySnapshot;
use crate::allocation_test_support::count_allocations;
use crate::allocation_test_support::count_lock_candidate_constructions;
use crate::allocation_test_support::count_payload_copies;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::WorkerFlowMode::SingleFlow;
use crate::cli::default_icmp_ready_session_target;
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::test_support::begin_due_attempt;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::send_transaction_core::BoundStableSendExecutionV1;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::packet_transaction::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::PacketTraceId;
use crate::net::packet_transaction::SocketLeg::ClientFacing;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::WorkerSendCapabilityV1;
use crate::net::packet_transaction::admission_test_support::synthetic_receive_context;
use crate::net::packet_transaction::client_dispatch::C2uDispatchTerminalV1;
use crate::net::packet_transaction::context::StableFlowProjection;
use crate::net::packet_transaction::dispatch::PacketContext;
use crate::net::packet_transaction::dispatch::StableSendPurposeV1::Forward;
use crate::net::packet_transaction::packet_admission::admit_wire_packet;
use crate::net::packet_transaction::packet_dump::PacketDisposition;
use crate::net::packet_transaction::test_support::activate_upstream_session_for_forwarding;
use crate::net::packet_transaction::test_support::unused_manager;
use crate::net::payload::BorrowedTestPacketOwnerV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::IcmpPayloadMeta;
use crate::stats::Stats;
use crate::test_timing::TEST_THREAD_COMPLETION_WAIT;
use std::collections::HashSet;

#[test]
fn every_disposition_has_a_unique_roundtripping_wire_identity() {
    let mut names = HashSet::new();
    for disposition in PacketDisposition::ALL {
        assert!(
            names.insert(disposition.as_str()),
            "duplicate packet disposition wire name: {}",
            disposition.as_str()
        );
        assert_eq!(
            PacketDisposition::from_wire_code(disposition.wire_code()),
            Some(disposition),
            "every emitted disposition must be decoded as the same terminal"
        );
    }
    assert_eq!(names.len(), PacketDisposition::ALL.len());
    assert_eq!(PacketDisposition::from_wire_code(u64::MAX), None);
}

fn icmp_meta(negotiation: Option<ReplyIdNegotiation>) -> IcmpPayloadMeta {
    IcmpPayloadMeta::new(2002, 2002, 7, SessionId::for_tests(), negotiation)
}
#[test]
fn explicit_reply_id_ack_ignores_reflected_negotiation() {
    let reflected = icmp_meta(ReplyIdNegotiation::negotiate(2002));
    assert!(!explicit_reply_id_ack(&reflected));
}
#[test]
fn explicit_reply_id_ack_accepts_ack_only() {
    let ack = icmp_meta(ReplyIdNegotiation::acknowledge(2002));
    assert!(explicit_reply_id_ack(&ack));
}

#[test]
fn reply_id_control_type_cannot_represent_mixed_flags_or_zero_ids() {
    assert_eq!(ReplyIdNegotiation::negotiate(0), None);
    assert_eq!(ReplyIdNegotiation::acknowledge(0), None);
}
#[test]
fn debug_kernel_echo_self_reflection_requires_matching_no_disjoint_id() {
    let reflected = icmp_meta(ReplyIdNegotiation::negotiate(2002));
    assert!(reflected_kernel_echo_negotiation_matches(&reflected, 2002));

    let wrong_id = icmp_meta(ReplyIdNegotiation::negotiate(3003));
    assert!(!reflected_kernel_echo_negotiation_matches(&wrong_id, 2002));

    let explicit = icmp_meta(ReplyIdNegotiation::negotiate(2002));
    assert!(reflected_kernel_echo_negotiation_matches(&explicit, 2002));
}

use super::{UserPayloadRoute, outbound_upstream_session_id, record_user_payload_route};
use crate::allocation_test_support_tests::ExactDatagramDeliveryProgress;
use crate::cli::SupportedProtocol;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::FlowRuntimeStateV1;

#[test]
fn stable_forwarding_authority_does_not_embed_the_session_pool_snapshot() {
    let projection = std::mem::size_of::<StableFlowProjection>();
    let admission = std::mem::size_of::<FlowAdmissionSnapshot>();
    assert!(
        projection <= 40,
        "stable projection grew to {projection} bytes"
    );
    assert!(
        projection < admission,
        "stable projection must not embed the {admission}-byte admission snapshot"
    );
}

#[test]
#[doc = "pkthere-evidence|sync-preflight-returns-live-owner-without-backend|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::dispatch::tests::session_probe_returns_the_complete_live_packet_without_backend_evidence"]
#[doc = "pkthere-allocation-supplement|sync-preflight-live-owner-return-v1"]
fn session_probe_returns_the_complete_live_packet_without_backend_evidence() {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe sink");
    sink.set_nonblocking(true).expect("nonblocking probe sink");
    let manager = unused_manager(sink.local_addr().expect("sink address"));
    let handles = manager
        .capture_startup_handles()
        .expect("socket publication");
    let flow = FlowRuntimeStateV1::new();
    flow.reserve_client_flow()
        .publish_locked(ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 41131)),
        )))
        .expect("publish flow");
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let arena = IcmpSequenceArenaOwnerV1::new();
    let sequence = arena.worker_capability();
    let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).expect("pending lane");
    let mut pending = bootstrap.take_worker(0).expect("exact pending worker");
    let control = bootstrap.take_control_plane().expect("pending control");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"still-owned");
    let payload = BufferedPayload::from_event_at_with_identity_for_test(
        &event,
        None,
        Instant::now(),
        Some(AdmittedPacketIdentityV1::for_test(
            ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                41131,
            )))),
            None,
        )),
    );
    assert!(
        pending
            .admit_or_supersede(payload)
            .expect_admitted("admit")
            .is_none()
    );
    let task = begin_due_attempt(&mut pending).expect("exact complete packet task");
    let lane = FlowReaderLane::new(0);
    let read = flow
        .try_topology_read(lane)
        .expect("actual topology permit");
    let permit = StableForwardPermitV1::for_upstream_state(read, &flow, &handles, false)
        .expect("exact socket and flow permit");
    let snapshot = permit.snapshot();
    let now = Instant::now();
    let mut context =
        PacketContext::new(0, now, now, &cfg, &mut recorder, &flow).with_flow_snapshot(snapshot);
    let (probe, allocations) = count_allocations(|| {
        super::SyncSessionPreparationV1 {
            context: &mut context,
            handles: &handles,
            upstream_sequence_capability: &sequence,
            sync_task: task,
            stable_permit: permit,
        }
        .execute()
    });
    assert_eq!(allocations, 0);
    let super::SyncSessionProbeOutcomeV1::PendingTask(task) = probe else {
        panic!("preflight must return the live task, never a fabricated backend terminal");
    };
    assert_eq!(task.payload().map(BufferedPayload::payload_len), Some(11));
    pending.complete(task).expect("restore exact pending owner");
    let mut packet = [0; 32];
    assert_eq!(
        sink.recv(&mut packet)
            .expect_err("probe cannot submit")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    for payload in pending
        .finish_for_worker_shutdown()
        .expect("finish exact pending owner")
        .into_payloads()
        .into_iter()
        .flatten()
    {
        payload
            .bind_retire_without_send(&mut recorder)
            .terminalize();
    }
    control.finish_for_shutdown();
    sequence.retire_control_plane();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-context-stableforwardpermit-drop|drop"]
fn abandoned_stable_forward_permit_allocates_nothing_and_retains_its_exact_read_lane() {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind permit test sink");
    let manager = unused_manager(receiver.local_addr().expect("permit test sink address"));
    let handles = manager
        .capture_startup_handles()
        .expect("capture socket publication");
    let flow_state = FlowRuntimeStateV1::new();
    let client = LogicalEndpoint::from_socket_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 41_110)));
    flow_state
        .reserve_client_flow()
        .publish_locked(ClientFlowKey::Udp(client))
        .expect("publish stable flow");
    let lane = FlowReaderLane::new(0);
    let flow_read = flow_state
        .try_topology_read(lane)
        .expect("acquire exact topology read lane");
    let permit = StableForwardPermitV1::for_upstream_state(flow_read, &flow_state, &handles, false)
        .expect("bind stable forwarding permit");

    let ((), terminal_allocations) = count_allocations(|| permit.release());
    assert_eq!(
        terminal_allocations, 0,
        "normal stable-permit terminal allocated"
    );
    let flow_read = flow_state
        .try_topology_read(lane)
        .expect("normal terminal released the exact topology read lane");
    let permit = StableForwardPermitV1::for_upstream_state(flow_read, &flow_state, &handles, false)
        .expect("rebind stable forwarding permit for abandonment");

    let ((), allocations) = count_allocations(|| drop(permit));
    assert_eq!(allocations, 0, "armed stable-permit Drop allocated");
    assert!(
        flow_state.try_topology_read(lane).is_err(),
        "armed Drop must retain the exact read authority and exclude a successor"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-context-bound-stable-send-execution-drop|drop"]
fn abandoned_bound_stable_send_allocates_nothing_and_retains_every_authority() {
    let retained = std::sync::Arc::new(());
    let bound: BoundStableSendExecutionV1<_, _, _, _> =
        BoundStableSendExecutionV1::retained_only_for_allocation_test(&retained);
    assert_eq!(std::sync::Arc::strong_count(&retained), 5);

    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0, "bound stable-send Drop allocated");
    assert_eq!(
        std::sync::Arc::strong_count(&retained),
        5,
        "abandonment must retain transaction, flow, socket, and protocol authority"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-dispatch-packet-finality-preparedpacketbackendsend-drop|drop"]
fn abandoned_prepared_packet_backend_send_allocates_nothing_and_retains_packet_and_authority() {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind packet retention sink");
    let manager = unused_manager(
        receiver
            .local_addr()
            .expect("packet retention sink address"),
    );
    let handles = manager
        .capture_startup_handles()
        .expect("capture socket publication");
    let flow_state = FlowRuntimeStateV1::new();
    let client = LogicalEndpoint::from_socket_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 41_109)));
    flow_state
        .reserve_client_flow()
        .publish_locked(ClientFlowKey::Udp(client))
        .expect("publish stable flow");
    let lane = FlowReaderLane::new(0);
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut upstream_sequence = upstream_sequences.worker_capability();
    let mut send_capability =
        WorkerSendCapabilityV1::new(true, 0, &handles).expect("initialize send capability");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained");
    let started = Instant::now();
    let packet = BorrowedTestPacketOwnerV1::new(&event, started).into_transaction();
    let flow_read = flow_state
        .try_topology_read(lane)
        .expect("acquire exact topology read lane");
    let permit = StableForwardPermitV1::for_upstream_state(flow_read, &flow_state, &handles, false)
        .expect("bind stable forwarding permit");
    let prepared = PreparedPacketBackendSendV1::bind(
        packet,
        PacketContext::new(0, started, started, &cfg, &mut recorder, &flow_state),
        super::PacketBackendSendInputsV1 {
            handles: &handles,
            send_capability: &mut send_capability,
            upstream_sequence_capability: &mut upstream_sequence,
            trace: None,
            purpose: Forward,
            stable_permit: permit,
        },
    );
    assert!(
        prepared.retains_exact_packet_owner(),
        "armed transaction must contain the exact packet and stats owner"
    );

    let ((), allocations) = count_allocations(|| drop(prepared));
    assert_eq!(allocations, 0, "armed packet/backend Drop allocated");
    assert!(
        flow_state.try_topology_read(lane).is_err(),
        "armed Drop must retain the exact flow authority and exclude a successor"
    );
}

use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::payload::PayloadEvent;
use socket2::Type;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|hotpath-udp-c2u-allocation|HOTPATH-ALLOC-001|production-core|native|net::packet_transaction::dispatch::tests::locked_udp_production_send_path_is_allocation_and_copy_free_with_exact_delivery"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute|invoke"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute-user-payload|invoke"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute-stable-payload|invoke"]
fn locked_udp_production_send_path_is_allocation_and_copy_free_with_exact_delivery() {
    const COUNTED_PACKETS: usize = 10_000;
    const TOTAL_PACKETS: usize = COUNTED_PACKETS + 3;
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP forwarding sink");
    receiver
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("bound UDP forwarding timeout");
    let remote_address = receiver.local_addr().expect("UDP forwarding sink address");
    let (mut delivery, received_count) = ExactDatagramDeliveryProgress::new();
    let receiving = std::thread::spawn(move || {
        let mut payload = [0_u8; 16];
        let mut received = 0;
        while received < TOTAL_PACKETS {
            let (length, _) = receiver
                .recv_from(&mut payload)
                .expect("receive every forwarded UDP payload");
            assert_eq!(&payload[..length], b"stable");
            received += 1;
            ExactDatagramDeliveryProgress::record_receive(&received_count, received);
        }
        received
    });

    let mut cfg = test_config(Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::UDP;
    let manager = unused_manager(remote_address);
    let handles = manager
        .capture_startup_handles()
        .expect("capture production UDP manager handles");
    let remote_client =
        LogicalEndpoint::from_socket_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 41000)));
    let client_source = socket2::SockAddr::from(remote_client.to_socket_addr());
    let receive_spec = synthetic_receive_context(
        ClientFacing,
        SupportedProtocol::UDP,
        Type::DGRAM,
        pkthere_socket_policy::v1::ReceiveEvidencePolicy {
            peer_source: pkthere_socket_policy::v1::PeerSourceRequirement::SourceMetadata,
            protocol_id: pkthere_socket_policy::v1::ProtocolIdRequirement::None,
        },
        Some(remote_client),
        Some(cfg.listen.id()),
        Some(cfg.listen.ip()),
    );
    let mut receive_spec = receive_spec;
    receive_spec.admission.locked_flow = Some(ClientFlowKey::Udp(remote_client));
    let flow_state = FlowRuntimeStateV1::new();
    flow_state
        .reserve_client_flow()
        .publish_locked(ClientFlowKey::Udp(remote_client))
        .expect("publish stable UDP flow");
    let stats = Stats::new(1, false).expect("disabled allocation test stats");
    let mut recorder = stats.try_recorder(0).expect("disabled stats recorder");
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut upstream_sequence_capability = upstream_sequences.worker_capability();
    let mut send_capability = WorkerSendCapabilityV1::new(true, 0, &handles)
        .expect("initialize UDP send send_capability");
    let started = Instant::now();

    let mut forward_once = |mode: u8| {
        let admitted =
            match admit_wire_packet(true, &cfg, receive_spec, b"stable", Some(&client_source)) {
                Ok(admitted) => admitted,
                other => panic!("locked UDP packet was not admitted: {other:?}"),
            };
        assert!(admitted.lock_candidate().is_none());
        let flow_read = flow_state
            .try_topology_read(FlowReaderLane::new(0))
            .expect("acquire stable UDP flow lane");
        let permit =
            StableForwardPermitV1::for_upstream_state(flow_read, &flow_state, &handles, false)
                .expect("read the production-published flow snapshot");
        let trace = PacketTraceId {
            worker_id: 0,
            c2u: true,
            packet_id: 0,
        };
        let prepared = PreparedPacketBackendSendV1::bind(
            BorrowedTestPacketOwnerV1::new(&admitted.event, started).into_transaction(),
            PacketContext::new(0, started, Instant::now(), &cfg, &mut recorder, &flow_state),
            PacketBackendSendInputsV1 {
                handles: &handles,
                send_capability: &mut send_capability,
                upstream_sequence_capability: &mut upstream_sequence_capability,
                trace: Some(trace),
                purpose: StableSendPurposeV1::Forward,
                stable_permit: permit,
            },
        );
        let outcome = match mode {
            0 => prepared.execute_user_payload(),
            1 => prepared.execute_stable_payload(),
            _ => C2uDispatchTerminalV1::from_stable_backend(prepared.execute(), trace),
        };
        outcome.assert_plain_backend_terminal_for_test(mode == 0);
        delivery.record_send();
    };

    forward_once(0);
    let ((), stable_allocations) = count_allocations(|| forward_once(1));
    let ((), core_allocations) = count_allocations(|| forward_once(2));
    assert_eq!((stable_allocations, core_allocations), (0, 0));
    let forbidden_authorities = StableForwardAuthoritySnapshot::capture();
    let ((((), copies), candidates), allocations) = count_allocations(|| {
        count_lock_candidate_constructions(|| {
            count_payload_copies(|| {
                for _ in 0..COUNTED_PACKETS {
                    forward_once(0);
                }
            })
        })
    });

    assert_eq!((allocations, copies, candidates), (0, 0, 0));
    forbidden_authorities.assert_unchanged();
    assert_eq!(
        receiving.join().expect("join UDP forwarding sink"),
        TOTAL_PACKETS
    );
}

#[test]
#[doc = "pkthere-evidence|hotpath-icmp-c2u-allocation|HOTPATH-ALLOC-001|production-core|native|net::packet_transaction::dispatch::tests::active_icmp_c2u_production_send_path_is_allocation_copy_and_global_authority_free"]
#[doc = "pkthere-allocation-supplement|active-icmp-c2u-production-send-v1"]
fn active_icmp_c2u_production_send_path_is_allocation_copy_and_global_authority_free() {
    const COUNTED_PACKETS: usize = 10_000;
    const TOTAL_PACKETS: usize = COUNTED_PACKETS + 1;
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ICMP frame sink");
    receiver
        .set_read_timeout(Some(TEST_THREAD_COMPLETION_WAIT))
        .expect("set ICMP frame sink timeout");
    let remote_address = receiver.local_addr().expect("ICMP frame sink address");
    let (mut delivery, received_count) = ExactDatagramDeliveryProgress::new();
    let receiving = std::thread::spawn(move || {
        let mut packet = [0_u8; 128];
        let mut received = 0;
        while received < TOTAL_PACKETS {
            let (length, _) = receiver
                .recv_from(&mut packet)
                .expect("receive every forwarded ICMP frame");
            assert!(length > b"stable".len());
            assert!(packet[..length].ends_with(b"stable"));
            received += 1;
            ExactDatagramDeliveryProgress::record_receive(&received_count, received);
        }
        received
    });
    let mut cfg = test_config(Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    let manager = unused_manager(remote_address);
    let handles = manager
        .capture_startup_handles()
        .expect("capture production ICMP test manager handles");
    let client = LogicalEndpoint::from_socket_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 41_000)));
    let flow_key = ClientFlowKey::Udp(client);
    let client_source = socket2::SockAddr::from(client.to_socket_addr());
    let mut receive_spec = synthetic_receive_context(
        ClientFacing,
        SupportedProtocol::UDP,
        Type::DGRAM,
        pkthere_socket_policy::v1::ReceiveEvidencePolicy {
            peer_source: pkthere_socket_policy::v1::PeerSourceRequirement::SourceMetadata,
            protocol_id: pkthere_socket_policy::v1::ProtocolIdRequirement::None,
        },
        Some(client),
        Some(cfg.listen.id()),
        Some(cfg.listen.ip()),
    );
    receive_spec.admission.locked_flow = Some(flow_key);
    let flow_state = FlowRuntimeStateV1::new();
    flow_state
        .reserve_client_flow()
        .publish_locked(flow_key)
        .expect("publish active ICMP forwarding flow");
    activate_upstream_session_for_forwarding(&flow_state, 17);
    let stats = Stats::new(1, false).expect("disabled ICMP test stats");
    let mut recorder = stats.try_recorder(0).expect("disabled ICMP stats recorder");
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    let mut upstream_sequence_capability = upstream_sequences.worker_capability();
    install_outbound_request_session(
        &upstream_sequences,
        SessionId::new(17).expect("nonzero session ID"),
    )
    .expect("install active outbound request session before stable forwarding");
    let mut send_capability = WorkerSendCapabilityV1::new(true, 0, &handles)
        .expect("initialize ICMP send send_capability");
    let started = Instant::now();

    let mut forward_once = || {
        let admitted =
            match admit_wire_packet(true, &cfg, receive_spec, b"stable", Some(&client_source)) {
                Ok(admitted) => admitted,
                other => panic!("stable C2U packet was not admitted: {other:?}"),
            };
        let flow_read = flow_state
            .try_topology_read(FlowReaderLane::new(0))
            .expect("acquire active ICMP flow lane");
        let permit =
            StableForwardPermitV1::for_upstream_state(flow_read, &flow_state, &handles, false)
                .expect("read active ICMP flow snapshot");
        let decision = PreparedPacketBackendSendV1::bind(
            BorrowedTestPacketOwnerV1::new(&admitted.event, started).into_transaction(),
            PacketContext::new(0, started, Instant::now(), &cfg, &mut recorder, &flow_state),
            PacketBackendSendInputsV1 {
                handles: &handles,
                send_capability: &mut send_capability,
                upstream_sequence_capability: &mut upstream_sequence_capability,
                trace: Some(PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 0,
                }),
                purpose: StableSendPurposeV1::Forward,
                stable_permit: permit,
            },
        )
        .execute_user_payload();
        decision.retain_recovery_and_terminalize_for_test(&flow_state, started);
        delivery.record_send();
    };

    forward_once();
    let forbidden = StableForwardAuthoritySnapshot::capture();
    let ((((), copies), candidates), allocations) = count_allocations(|| {
        count_lock_candidate_constructions(|| {
            count_payload_copies(|| {
                for _ in 0..COUNTED_PACKETS {
                    forward_once();
                }
            })
        })
    });
    assert_eq!((allocations, copies, candidates), (0, 0, 0));
    forbidden.assert_unchanged();
    assert_eq!(
        receiving.join().expect("join ICMP frame sink"),
        TOTAL_PACKETS
    );
}

#[test]
fn activity_is_recorded_once_only_for_admitted_user_routes() {
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut stats = stats.recorder(0);
    let flow_state = FlowRuntimeStateV1::new();
    let start = Instant::now();

    record_user_payload_route(
        &mut PacketContext::new(
            0,
            start,
            start + Duration::from_secs(4),
            &cfg,
            &mut stats,
            &flow_state,
        ),
        UserPayloadRoute::ForwardNow,
    );
    let first_activity = flow_state.last_activity_tick_ns();
    assert_ne!(first_activity, 0, "an admitted route must publish activity");

    let route = UserPayloadRoute::DropHandshakePending;
    record_user_payload_route(
        &mut PacketContext::new(
            0,
            start,
            start + Duration::from_secs(9),
            &cfg,
            &mut stats,
            &flow_state,
        ),
        route,
    );
    assert_eq!(
        flow_state.last_activity_tick_ns(),
        first_activity,
        "{route:?} must not refresh activity"
    );

    record_user_payload_route(
        &mut PacketContext::new(
            0,
            start,
            start + Duration::from_secs(7),
            &cfg,
            &mut stats,
            &flow_state,
        ),
        UserPayloadRoute::BufferFirstHandshakePayload,
    );
    let buffered_activity = flow_state.last_activity_tick_ns();
    assert!(
        buffered_activity > first_activity,
        "buffered admitted payload must advance activity"
    );

    record_user_payload_route(
        &mut PacketContext::new(
            0,
            start,
            start + Duration::from_secs(8),
            &cfg,
            &mut stats,
            &flow_state,
        ),
        UserPayloadRoute::BufferSyncPayload,
    );
    assert!(
        flow_state.last_activity_tick_ns() > buffered_activity,
        "a later admitted sync payload must advance activity"
    );
}

#[test]
fn single_flow_activity_uses_direction_lanes_not_global_worker_ids() {
    let mut cfg = test_config(Default);
    cfg.options.worker_flow_mode = SingleFlow;
    let mut stats = Stats::with_worker_shards(2);
    let mut client_stats = stats.recorder(0);
    let mut upstream_stats = stats.recorder(1);
    let flow_state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(
        default_icmp_ready_session_target(),
        4,
    );
    let start = Instant::now();

    record_user_payload_route(
        &mut PacketContext::new(
            8,
            start,
            start + Duration::from_secs(4),
            &cfg,
            &mut client_stats,
            &flow_state,
        ),
        UserPayloadRoute::ForwardNow,
    );
    let client_activity = flow_state.last_activity_tick_ns();
    record_user_payload_route(
        &mut PacketContext::new(
            9,
            start,
            start + Duration::from_secs(6),
            &cfg,
            &mut upstream_stats,
            &flow_state,
        ),
        UserPayloadRoute::ForwardNow,
    );

    assert!(
        flow_state.last_activity_tick_ns() > client_activity,
        "the upstream-direction lane must publish independently of the client lane"
    );
}

#[test]
fn bridge_forwarding_uses_the_destination_leg_session() {
    let flow_state = FlowRuntimeStateV1::new();
    let upstream_session = SessionId::new(22).expect("upstream session");
    let client_session = SessionId::new(11).expect("client session");
    activate_upstream_session_for_forwarding(&flow_state, upstream_session.get());

    let inbound = PayloadEvent::icmp_user_payload(
        1001,
        1101,
        7,
        client_session,
        SupportedProtocol::ICMP,
        b"bridged",
    );
    assert_eq!(
        outbound_upstream_session_id(flow_state.upstream_session_id(), &inbound, None)
            .expect("destination session is active"),
        Some(upstream_session),
        "the inbound client session must not leak onto the upstream leg"
    );
}

#[test]
fn bridge_forwarding_never_falls_back_to_the_inbound_leg_session() {
    let flow_state = FlowRuntimeStateV1::new();
    let inbound = PayloadEvent::icmp_user_payload(
        1001,
        1101,
        7,
        SessionId::new(11).expect("client session"),
        SupportedProtocol::ICMP,
        b"bridged",
    );
    let error = outbound_upstream_session_id(flow_state.upstream_session_id(), &inbound, None)
        .expect_err("an inactive destination leg must fail closed");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}
