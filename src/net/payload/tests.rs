use super::PacketSendOwnerV1;
use crate::allocation_test_support::count_allocations;
use crate::allocation_test_support::count_payload_copies;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::cli::SupportedProtocol;
use crate::net::framing_shim::{
    ICMP_TUNNEL_SHIM_MAX_LEN, IcmpTunnelFrameKind, ReplyIdNegotiation, SessionId,
    encode_icmp_tunnel_prefix_with_source,
};
use crate::net::packet_headers::{SHIM_IS_CADENCE, SHIM_SOURCE_ID_EQUALS_HEADER};
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::PacketStatsObligationV1;
use crate::net::payload::ReceiveBackedPayloadV1;
use crate::net::payload::ReceiveBackedStorageV1;
use crate::net::payload::StatsCompletedPacketOwnerV1;
use crate::net::payload::test_packet_owner::{
    RetainedPacketStatsOwnerV1, buffered_payload_with_probe,
    check_validate_payload_with_mismatched_raw_id, enabled_stats, encode_icmp_frame,
    encode_icmp_user_payload, encode_icmp_user_payload_with_reply_id, publish_through, test_config,
    test_icmp_echo_header, test_sequence_state, tracked_frontier, validate_payload,
};
use crate::net::payload::{
    BufferedPayload, C2uSessionControlDecision, PayloadEvent, U2cDecision,
    classify_c2u_session_control_event, classify_u2c_event, reply_id_negotiation_for_c2u,
    reply_id_negotiation_for_u2c_listener_reply,
};
use crate::net::payload::{build_test_icmp_echo_packet, build_test_ipv4_icmp_packet};
use crate::net::session::PacketSendFinalityV1;
use crate::net::sock_mgr::ReceiverRole::Upstream;
use crate::stats::Stats;
use crate::worker_support::PacketReceiver;
use crate::worker_support::ReceiveBufferLocalReturnsV1;
use crate::worker_support::ReceiveBufferOwnerV1;
use crate::worker_support::RejectionReason;
use crate::worker_support::admission_test_support::icmp_wire_spec;
use crate::worker_support::test_support::unused_manager;
use std::net::Ipv4Addr;
use std::time::Instant;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-packetstatsobligation-drop|drop"]
#[doc = "pkthere-evidence|packet-stats-obligation-drop-retention|WORKER-PACKET-FINALITY-001|production-core|native|net::payload::tests::packet_stats_obligation_binding_allocates_nothing_and_abandonment_retains_exact_owner"]
fn packet_stats_obligation_binding_allocates_nothing_and_abandonment_retains_exact_owner() {
    let physical_owner = std::sync::Arc::new(());
    let owner = RetainedPacketStatsOwnerV1 {
        physical_owner: std::sync::Arc::clone(&physical_owner),
    };
    let obligation: super::PacketStatsObligationV1<RetainedPacketStatsOwnerV1> =
        owner.into_packet_stats_obligation();
    assert_eq!(std::sync::Arc::strong_count(&physical_owner), 2);
    assert!(std::sync::Arc::ptr_eq(
        &obligation
            .owner
            .as_ref()
            .expect("exact owner retained")
            .physical_owner,
        &physical_owner,
    ));
    let ((), allocations) = count_allocations(|| drop(obligation));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&physical_owner),
        2,
        "armed abandonment must retain the exact physical owner"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-packetsendtransaction-drop|drop"]
fn packet_send_transaction_armed_drop_is_allocation_free_and_retains_exact_owner() {
    let physical_owner = std::sync::Arc::new(());
    let owner: super::PacketSendTransactionV1<RetainedPacketStatsOwnerV1> =
        PacketSendTransactionV1::from_owner(RetainedPacketStatsOwnerV1 {
            physical_owner: std::sync::Arc::clone(&physical_owner),
        });
    assert!(std::sync::Arc::ptr_eq(
        &owner
            .owner
            .as_ref()
            .expect("retained packet owner")
            .physical_owner,
        &physical_owner,
    ));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&physical_owner), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-statscompletedpacketowner-drop|drop"]
fn stats_completed_owner_armed_drop_is_allocation_free_and_retains_exact_owner() {
    let physical_owner = std::sync::Arc::new(());
    let owner: super::StatsCompletedPacketOwnerV1<RetainedPacketStatsOwnerV1> =
        StatsCompletedPacketOwnerV1::new(RetainedPacketStatsOwnerV1 {
            physical_owner: std::sync::Arc::clone(&physical_owner),
        });
    assert!(std::sync::Arc::ptr_eq(
        &owner
            .owner
            .as_ref()
            .expect("retained completed owner")
            .physical_owner,
        &physical_owner,
    ));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&physical_owner), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-packetstatsfrontier-drop|drop"]
fn packet_stats_frontier_armed_drop_is_allocation_free_and_retains_receive_authority() {
    let (_stats, mut recorder) = enabled_stats();
    let received_at = Instant::now();
    let owner: super::PacketStatsFrontierV1 = tracked_frontier(&mut recorder, received_at);
    assert!(owner.received.is_some());
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(recorder.packet_count_for_test(true), 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-boundpacketstatsobligation-drop|drop"]
fn bound_stats_obligation_armed_drop_is_allocation_free_and_retains_all_owners() {
    let physical_owner = std::sync::Arc::new(());
    let (_stats, mut recorder) = enabled_stats();
    let received_at = Instant::now();
    let obligation = PacketStatsObligationV1::bind(
        RetainedPacketStatsOwnerV1 {
            physical_owner: std::sync::Arc::clone(&physical_owner),
        },
        tracked_frontier(&mut recorder, received_at),
    );
    let owner: super::BoundPacketStatsObligationV1<RetainedPacketStatsOwnerV1> =
        super::BoundPacketStatsObligationV1 {
            obligation: std::mem::ManuallyDrop::new(Some(obligation)),
            finality: std::mem::ManuallyDrop::new(Some(PacketSendFinalityV1::modeled_forwarded(
                true,
                17,
                received_at,
                received_at,
            ))),
        };
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&physical_owner), 2);
    assert_eq!(recorder.packet_count_for_test(true), 0);
}

#[test]
#[doc = "pkthere-evidence|packet-stats-retained-retry-zero-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::payload::tests::retained_packet_attempt_retry_and_terminal_stats_finality_allocate_nothing"]
#[doc = "pkthere-allocation-supplement|packet-stats-retained-retry-terminal-v1"]
fn retained_packet_attempt_retry_and_terminal_stats_finality_allocate_nothing() {
    let (_stats, mut recorder) = enabled_stats();
    let now = Instant::now();
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retry");
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, now)
        .expect("arm retained packet receive frontier");
    let payload = BufferedPayload::from_event_with_stats_for_test(&event, None, received);

    let ((), allocations) = count_allocations(|| {
        let first = payload.into_packet_stats_obligation();
        let payload = super::BoundPacketStatsObligationV1 {
            obligation: std::mem::ManuallyDrop::new(Some(first)),
            finality: std::mem::ManuallyDrop::new(Some(PacketSendFinalityV1::modeled_forwarded(
                true, 5, now, now,
            ))),
        }
        .terminalize()
        .into_owner();
        assert!(payload.has_stats_frontier());

        let retry = payload.into_packet_stats_obligation();
        let payload = super::BoundPacketStatsObligationV1 {
            obligation: std::mem::ManuallyDrop::new(Some(retry)),
            finality: std::mem::ManuallyDrop::new(Some(PacketSendFinalityV1::modeled_forwarded(
                true, 5, now, now,
            ))),
        }
        .terminalize()
        .into_owner();
        assert!(payload.has_stats_frontier());
        payload
            .bind_retire_without_send(&mut recorder)
            .terminalize();
    });
    assert_eq!(allocations, 0);
    assert_eq!(recorder.packet_count_for_test(true), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-receivebackedstorage-drop|drop"]
fn receive_backed_storage_armed_drop_is_allocation_free_and_retains_buffer_owner() {
    let owner = ReceiveBufferOwnerV1::create_for_test();
    let storage: super::ReceiveBackedStorageV1 =
        ReceiveBackedStorageV1::new(owner, 0..0).expect("bind physical receive storage");
    assert!(storage.owner.is_some());
    assert_eq!(storage.bytes().len(), 0);
    let ((), allocations) = count_allocations(|| drop(storage));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-receivebackedpayload-drop|drop"]
fn receive_backed_payload_armed_drop_is_allocation_free_and_retains_storage_and_frontier() {
    let owner = ReceiveBufferOwnerV1::create_for_test();
    let payload: super::ReceiveBackedPayloadV1 =
        ReceiveBackedPayloadV1::new(owner, 0..0).expect("bind physical receive payload");
    assert!(payload.storage.is_some());
    assert_eq!(payload.bytes().len(), 0);
    let ((), allocations) = count_allocations(|| drop(payload));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-statsexcludedbufferedpayload-drop|drop"]
fn stats_excluded_payload_armed_drop_is_allocation_free_and_retains_packet_storage() {
    let (payload, probe) = buffered_payload_with_probe();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let owner: super::StatsExcludedBufferedPayloadV1 = payload.exclude_packet_stats(&mut recorder);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-boundbufferedpayloadreturn-drop|drop"]
fn bound_buffer_return_armed_drop_is_allocation_free_and_retains_packet_and_return_owner() {
    let (payload, probe) = buffered_payload_with_probe();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut returns =
        ReceiveBufferLocalReturnsV1::new(1).expect("preallocate worker-local returns");
    let owner: super::BoundBufferedPayloadReturnV1<'_> =
        payload.bind_return_without_send(&mut recorder, &mut returns);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
    assert!(returns.is_empty());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-boundbufferedpayloadretire-drop|drop"]
fn bound_buffer_retire_armed_drop_is_allocation_free_and_retains_packet_owner() {
    let (payload, probe) = buffered_payload_with_probe();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let owner: super::BoundBufferedPayloadRetireV1<'_> =
        payload.bind_retire_without_send(&mut recorder);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
}

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-payload-boundbufferedpayloadreclaim-drop|drop"]
fn bound_buffer_reclaim_armed_drop_is_allocation_free_and_retains_packet_and_receiver_borrow() {
    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind receiver-manager peer")
        .local_addr()
        .expect("receiver-manager peer address");
    let mut manager = unused_manager(peer);
    let claim = manager
        .claim_receiver(Upstream, 0)
        .expect("claim exact receive transport");
    let mut receiver = PacketReceiver::new(claim, ReceiveWorkspaceDimensionV1::for_test(4))
        .expect("activate production receiver pool");
    let (payload, probe) = buffered_payload_with_probe();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let owner: super::BoundBufferedPayloadReclaimV1<'_> =
        payload.bind_reclaim_without_send(&mut recorder, &mut receiver);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&probe), 2);
    let _retained_receiver_borrow = &mut receiver;
}

#[inline]
#[test]
fn buffering_copies_user_payload_once_and_moving_preserves_the_owned_bytes() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained payload");
    let (buffered, copies) = count_payload_copies(|| BufferedPayload::from_event(&event, None));
    assert_eq!(copies, 1);

    let identity = buffered.storage_identity();
    let (moved, move_copies) = count_payload_copies(|| buffered);
    assert_eq!(move_copies, 0);
    assert_eq!(moved.storage_identity(), identity);
}

#[test]
fn buffered_payload_retirement_excludes_its_receive_before_producer_sealing() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retire locally");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish tracked receive");
    let payload = BufferedPayload::from_event_with_stats_for_test(&event, None, received);

    payload
        .bind_retire_without_send(&mut recorder)
        .terminalize();

    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "worker-local packet retirement must not strand the final stats frontier"
    );
}

#[test]
fn cadence_buffering_performs_no_full_payload_copy() {
    let event = PayloadEvent::cadence_packet(1001, 7, SessionId::for_tests());
    let (_, copies) = count_payload_copies(|| BufferedPayload::from_event(&event, None));
    assert_eq!(copies, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|outbound-preparation-failures-v1"]
fn outbound_preparation_failure_paths_do_not_allocate() {
    let non_transport = PayloadEvent::session_control(7, 11, 13, SupportedProtocol::UDP, &[], None);
    let (non_transport_result, non_transport_allocations) = count_allocations(|| {
        super::prepare_outbound_payload_event(&non_transport, 11, true, 7, None, None)
    });
    assert_eq!(
        non_transport_result
            .expect_err("UDP control must be rejected")
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(non_transport_allocations, 0);

    let missing_session = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"payload");
    let (missing_session_result, missing_session_allocations) = count_allocations(|| {
        super::prepare_outbound_payload_event(&missing_session, 11, true, 7, None, None)
    });
    assert_eq!(
        missing_session_result
            .expect_err("ICMP send without session must be rejected")
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(missing_session_allocations, 0);

    let mut scratch = [0_u8; ICMP_TUNNEL_SHIM_MAX_LEN];
    let (encode_result, encode_allocations) = count_allocations(|| {
        encode_icmp_tunnel_prefix_with_source(
            IcmpTunnelFrameKind::Cadence,
            11,
            0,
            SessionId::for_tests(),
            None,
            0,
            &mut scratch,
        )
    });
    assert_eq!(
        encode_result
            .expect_err("zero source identity must be rejected")
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(encode_allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|invalid-receive-range-retirement-v1"]
fn invalid_receive_backed_range_retires_storage_without_allocation() {
    let owner = ReceiveBufferOwnerV1::create_for_test();
    let invalid_end = MAX_RECEIVE_CAPTURE + 1;
    let (result, allocations) =
        count_allocations(|| ReceiveBackedPayloadV1::new(owner, 0..invalid_end));
    assert!(result.is_err());
    assert_eq!(allocations, 0);
}

#[test]
fn explicit_icmp_header_id_is_serialized_verbatim() {
    let packet = encode_icmp_user_payload(4242, b"x", true);
    let parser = icmp_wire_spec(None, None).socket.parser;
    let network = parser.parse_network(&packet);
    let parsed = parser.parse_transport(&packet, network);
    let icmp = parsed.icmp.expect("icmp");
    assert_eq!(icmp.identity.destination_id, 4242);
    assert_eq!(
        icmp.identity.source_id.expect("shimmed ICMP source ID"),
        0x2002
    );
    assert_eq!(icmp.seq, 9);
    let (start, end) = parsed.payload_bounds;
    assert_eq!(&packet[start..end], b"x");
}

#[test]
fn zero_length_icmp_user_payload_wire_packet_is_one_byte_longer_than_cadence() {
    let hdr = test_icmp_echo_header(4242, 9, true);
    let mut scratch = [0; ICMP_TUNNEL_SHIM_MAX_LEN];
    let zero_prefix = encode_icmp_tunnel_prefix_with_source(
        IcmpTunnelFrameKind::UserPayload,
        0x1001,
        0x2002,
        SessionId::for_tests(),
        None,
        0,
        &mut scratch,
    )
    .expect("zero-length user prefix");
    let zero_len_user = build_test_icmp_echo_packet(&hdr, zero_prefix, &[]);
    let cadence = build_test_icmp_echo_packet(&hdr, &[], &[]);

    assert_eq!(zero_len_user.len(), cadence.len() + 11);
    assert_eq!(cadence.len(), 8);
}

#[test]
fn validate_payload_accepts_zero_len_udp_wire_and_synthetic_cadence_packet() {
    let cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::ICMP);
    let buf = [];

    let wire = validate_payload(true, &cfg, &buf, None, false)
        .expect("wire zero-length UDP must be treated as user data");
    assert!(matches!(wire, PayloadEvent::UserPayload { .. }));
    assert_eq!(wire.payload_len(), 0);

    let cfg_icmp = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let synthetic = validate_payload(true, &cfg_icmp, &[], None, false)
        .expect("synthetic cadence packet should be accepted");
    assert!(matches!(synthetic, PayloadEvent::CadencePacket { .. }));
    assert_eq!(synthetic.payload_len(), 0);
}

#[test]
fn validate_payload_classifies_shimmed_zero_len_icmp_as_session_control() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_frame(
        0x1234,
        IcmpTunnelFrameKind::SessionControl,
        Some(0x2002),
        &[],
        true,
    );

    let event = validate_payload(true, &cfg, &buf, None, false)
        .expect("wire ICMP session-control packet should decode");
    assert!(matches!(event, PayloadEvent::SessionControl { .. }));
    match event {
        PayloadEvent::SessionControl { icmp, .. } => assert_eq!(icmp.seq(), 9),
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn validate_payload_decodes_zero_len_icmp_user_datagram() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, &[], true);

    let event = validate_payload(true, &cfg, &buf, Some(0x2002), true)
        .expect("ICMP shim should decode zero-length user data");
    assert!(matches!(event, PayloadEvent::UserPayload { .. }));
    assert_eq!(event.payload_len(), 0);
}

#[test]
fn validate_payload_decodes_non_empty_icmp_user_datagram() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, b"abc", true);

    let event = validate_payload(true, &cfg, &buf, Some(0x2002), true)
        .expect("ICMP shim should decode non-empty user data");
    assert!(matches!(event, PayloadEvent::UserPayload { .. }));
    match event {
        PayloadEvent::UserPayload { bytes, .. } => assert_eq!(bytes, b"abc"),
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn validate_payload_uses_source_endpoint_id_as_logical_identifier() {
    let icmp = check_validate_payload_with_mismatched_raw_id(0xAA55, 0x2002, Some(0x2002));
    assert_eq!(icmp.flow_identity().remote_source_id(), 0x2002);
}

#[test]
fn validate_payload_does_not_enforce_external_icmp_id_policy() {
    let icmp = check_validate_payload_with_mismatched_raw_id(0xAA55, 0x2002, Some(0x2002));
    assert_ne!(icmp.flow_identity().remote_source_id(), 0xAA55);
    assert_eq!(icmp.inbound_header_ident(), 0xAA55);
}

#[test]
fn validate_payload_rejects_unframed_empty_icmp() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let empty_icmp = [8u8, 0, 0, 0, 0x04, 0xD2, 0x00, 0x09];
    assert_eq!(
        validate_payload(true, &cfg, &empty_icmp, None, false).unwrap_err(),
        RejectionReason::MalformedIcmpHeader(Some(
            crate::net::packet_headers::IcmpMalformedReason::InvalidShimFlags
        ))
    );
}

#[test]
fn validate_payload_max_payload_zero_allows_empty_data() {
    let mut cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::UDP);
    cfg.max_payload = 0;

    let ok_udp = [];
    let over_udp = [0];

    assert!(validate_payload(true, &cfg, &ok_udp, Some(1001), true,).is_ok());
    assert!(validate_payload(true, &cfg, &over_udp, Some(1001), true,).is_err());

    // ICMP: 1 byte shim (no payload) OK, 2 bytes (shim + 1 byte payload) Fail
    let mut cfg_icmp = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    cfg_icmp.max_payload = 0;

    let ok_icmp = encode_icmp_user_payload_with_reply_id(0x1234, 1001, &[], true);
    let over_icmp = encode_icmp_user_payload_with_reply_id(0x1234, 1001, &[0], true);

    assert!(validate_payload(true, &cfg_icmp, &ok_icmp, Some(1001), true,).is_ok());
    assert!(validate_payload(true, &cfg_icmp, &over_icmp, Some(1001), true,).is_err());
}

#[test]
fn validate_payload_max_payload_excludes_icmp_shim_byte() {
    let mut cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    cfg.max_payload = 3;
    let ok = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, b"abc", true);
    let over = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, b"abcd", true);

    assert!(validate_payload(true, &cfg, &ok, Some(0x2002), true,).is_ok());
    assert!(validate_payload(true, &cfg, &over, Some(0x2002), true,).is_err());
}

#[test]
fn validate_payload_strict_handshake_rejections() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);

    // 1. Valid handshake (Unlocked, Echo Request, SessionControl)
    let mut buf = encode_icmp_frame(
        0x1234,
        IcmpTunnelFrameKind::SessionControl,
        Some(0x2002),
        &[],
        true,
    );
    let res = validate_payload(true, &cfg, &buf, None, false);

    assert!(res.is_ok());
    match res.unwrap() {
        PayloadEvent::SessionControl { icmp, .. } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 0x2002)
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 2. Locked sessions require the already-negotiated reply ID.
    let locked_buf = encode_icmp_frame(
        0x1234,
        IcmpTunnelFrameKind::SessionControl,
        Some(0x3003),
        &[],
        true,
    );
    let res = validate_payload(true, &cfg, &locked_buf, None, true);
    assert!(
        res.is_err(),
        "locked session should require matching negotiated reply ID"
    );
    assert_eq!(
        res.unwrap_err(),
        RejectionReason::IcmpSourceEndpointMismatch
    );

    // 3. Reject Echo Reply
    buf[0] = 0; // Type 0 = Echo Reply
    let res = validate_payload(
        true, // Expected Request (type 8), but got Reply (type 0)
        &cfg, &buf, None, false,
    );
    assert!(res.is_err(), "should reject Echo Reply in C2U");
    assert!(matches!(
        res.unwrap_err(),
        RejectionReason::MalformedIcmpHeader(_)
    ));
}

#[test]
fn validate_payload_accepts_reflected_reply_id_negotiation_on_u2c_without_adopting_it() {
    let cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::ICMP);
    let buf = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, b"x", false);

    let event = validate_payload(false, &cfg, &buf, None, true)
        .expect("reflected source endpoint ID should be tolerated on u2c");
    match event {
        PayloadEvent::UserPayload {
            icmp: Some(icmp), ..
        } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 0x2002);
            assert_eq!(icmp.advertised_reply_id(), None);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn validate_payload_parses_authenticated_unknown_session_for_reset_recovery() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_user_payload(0x1234, &[], true);

    let event = validate_payload(true, &cfg, &buf, None, false)
        .expect("authenticated unknown-session data must reach bounded reset recovery");
    assert!(matches!(event, PayloadEvent::UserPayload { .. }));
}

#[test]
fn validate_payload_adopts_session_control_identifier_on_initial_handshake() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_frame(
        0x1234,
        IcmpTunnelFrameKind::SessionControl,
        Some(0x2002),
        &[],
        true,
    );

    let event = validate_payload(true, &cfg, &buf, None, false)
        .expect("initial ICMP handshake payload should decode");
    match event {
        PayloadEvent::SessionControl { icmp, .. } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 0x2002);
            assert_eq!(icmp.advertised_reply_id(), Some(0x2002));
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn icmp_source_endpoint_id_is_immutable_for_locked_flow_identity() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::ICMP);
    let first = encode_icmp_frame(
        0x1234,
        IcmpTunnelFrameKind::SessionControl,
        Some(0x2002),
        &[],
        true,
    );
    let first_event = validate_payload(true, &cfg, &first, None, false)
        .expect("first C2U reply-ID negotiation should establish pending ICMP identity");
    let PayloadEvent::SessionControl { icmp, .. } = first_event else {
        panic!("expected session control");
    };
    assert_eq!(
        icmp.flow_identity(),
        crate::net::payload::AdmittedIcmpIdentity::new(0x2002, 0x1234)
            .expect("nonzero admitted identity")
    );

    let second = encode_icmp_user_payload_with_reply_id(0x1234, 0x3003, b"b", true);
    let second_err = validate_payload(true, &cfg, &second, Some(0x2002), true)
        .expect_err("locked C2U packet must reject source endpoint mismatch");
    assert_eq!(second_err, RejectionReason::IcmpSourceEndpointMismatch);

    let reflected = encode_icmp_user_payload_with_reply_id(0x1234, 0x2002, b"a", false);
    let reflected_event = validate_payload(false, &cfg, &reflected, None, true)
        .expect("reflected U2C source endpoint should remain payload metadata only");
    let PayloadEvent::UserPayload {
        icmp: Some(icmp), ..
    } = reflected_event
    else {
        panic!("expected reflected ICMP user payload");
    };
    assert_eq!(icmp.reply_id_negotiation(), None);
}

#[test]
fn locked_icmp_c2u_cadence_requires_an_explicit_source_shim() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let mut buf = test_icmp_echo_header(1001, 9, true).to_vec();
    buf.push(SHIM_IS_CADENCE | SHIM_SOURCE_ID_EQUALS_HEADER);
    buf.extend_from_slice(&SessionId::for_tests().get().to_be_bytes());

    let event = validate_payload(true, &cfg, &buf, Some(1001), true)
        .expect("locked C2U cadence packet with matching header ID should be accepted");

    assert!(event.is_cadence_packet());
    match event {
        PayloadEvent::CadencePacket { icmp, .. } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 1001);
            assert_eq!(icmp.inbound_header_ident(), 1001);
            assert_eq!(icmp.advertised_reply_id(), None);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn locked_icmp_c2u_with_truncated_explicit_shim_is_rejected() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let mut buf = test_icmp_echo_header(1001, 9, true).to_vec();
    buf.push(0x40);

    let err = validate_payload(true, &cfg, &buf, Some(0x2002), true)
        .expect_err("locked C2U packet with truncated explicit source shim should be rejected");

    assert!(matches!(err, RejectionReason::MalformedIcmpHeader(_)));
}

#[test]
fn locked_icmp_c2u_with_matching_source_endpoint_is_accepted() {
    let cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    let buf = encode_icmp_user_payload_with_reply_id(1001, 0x2002, b"b", true);

    let event = validate_payload(true, &cfg, &buf, Some(0x2002), true)
        .expect("locked C2U packet with matching source endpoint ID should be accepted");

    match event {
        PayloadEvent::UserPayload {
            icmp: Some(icmp), ..
        } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 0x2002);
            assert_eq!(icmp.advertised_reply_id(), None);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn reply_id_negotiation_for_c2u_uses_advertised_local_reply_id_for_udp_sources() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"abc");

    assert_eq!(
        reply_id_negotiation_for_c2u(&event, false, 4321)
            .expect("secure session ID")
            .map(ReplyIdNegotiation::reply_id),
        Some(4321)
    );
    assert_eq!(
        reply_id_negotiation_for_c2u(&event, true, 4321).expect("acked path"),
        None
    );
}

#[test]
fn session_control_negotiation_carries_independent_source_and_reply_ids() {
    let event = PayloadEvent::session_control_negotiation(
        40000,
        9999,
        7,
        SessionId::for_tests(),
        SupportedProtocol::UDP,
        ReplyIdNegotiation::negotiate(40001).expect("nonzero test reply ID"),
    );

    match event {
        PayloadEvent::SessionControl { icmp, .. } => {
            assert_eq!(icmp.flow_identity().remote_source_id(), 40000);
            assert_eq!(icmp.advertised_reply_id(), Some(40001));
            assert!(icmp.negotiates_reply_id());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

#[test]
fn reply_id_negotiation_for_c2u_supports_independent_source_and_reply_ids() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"abc");

    assert_eq!(
        reply_id_negotiation_for_c2u(&event, false, 40000)
            .expect("secure session ID")
            .map(ReplyIdNegotiation::reply_id),
        Some(40000)
    );
    assert_eq!(
        reply_id_negotiation_for_c2u(&event, true, 40000).expect("acked path"),
        None
    );
}

#[test]
fn reply_id_negotiation_for_c2u_advertises_sender_upstream_reply_id() {
    let event = PayloadEvent::user_payload(2002, 2002, 9, SupportedProtocol::ICMP, b"abc");

    assert_eq!(
        reply_id_negotiation_for_c2u(&event, false, 9999)
            .expect("secure session ID")
            .map(ReplyIdNegotiation::reply_id),
        Some(9999)
    );
}

#[test]
fn reply_id_negotiation_for_u2c_advertises_explicit_listener_reply_id() {
    let event =
        PayloadEvent::session_control(1001, 1001, 9, SupportedProtocol::ICMP, &[], Some(1001));

    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&event, Some(2002)),
        ReplyIdNegotiation::acknowledge(2002)
    );
    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&event, Some(2002)),
        ReplyIdNegotiation::acknowledge(2002)
    );
    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&event, None),
        ReplyIdNegotiation::acknowledge(1001)
    );
    let control = PayloadEvent::session_control(1, 1, 1, SupportedProtocol::ICMP, &[], None);
    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&control, Some(2002)),
        None
    );

    let ack_only = PayloadEvent::session_control_negotiation(
        1,
        1,
        1,
        SessionId::for_tests(),
        SupportedProtocol::ICMP,
        ReplyIdNegotiation::acknowledge(2002).expect("nonzero test reply ID"),
    );
    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&ack_only, Some(2002)),
        None
    );

    let udp_reply = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"reply");
    assert_eq!(
        reply_id_negotiation_for_u2c_listener_reply(&udp_reply, Some(2002)),
        None
    );
}

#[test]
fn reply_id_negotiation_for_c2u_never_emits_for_session_control() {
    let event =
        PayloadEvent::session_control(2002, 2002, 9, SupportedProtocol::ICMP, &[], Some(2002));

    assert_eq!(
        reply_id_negotiation_for_c2u(&event, false, 9999).expect("control path"),
        None
    );
}

#[test]
fn ipv4_header_included_packet_sets_protocol_addresses_and_checksum() {
    let mut hdr = test_icmp_echo_header(0x1234, 7, true);
    let icmp_checksum = pkthere_wire::checksum::checksum16_header(&hdr, b"abc");
    hdr[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
    let icmp = build_test_icmp_echo_packet(&hdr, &[], b"abc");
    let src = Ipv4Addr::new(127, 0, 0, 1);
    let dst = Ipv4Addr::new(127, 0, 0, 2);
    let packet = build_test_ipv4_icmp_packet(src, dst, &icmp);

    assert_eq!(packet[0], 0x45);
    assert_eq!(
        u16::from_be_bytes([packet[2], packet[3]]),
        packet.len() as u16
    );
    assert_eq!(packet[8], 64);
    assert_eq!(packet[9], 1);
    assert_eq!(&packet[12..16], &src.octets());
    assert_eq!(&packet[16..20], &dst.octets());
    let mut sum = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk) as u32)
        .sum::<u32>();
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    assert_eq!(sum, 0xffff);
    assert_eq!(&packet[20..], icmp.as_slice());
}

#[test]
fn classify_u2c_event_rejects_duplicate_user_payload_sequences() {
    let cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::ICMP);
    let sequence_state = test_sequence_state();
    let sequence_capability = sequence_state.worker_capability();
    let event = PayloadEvent::user_payload(1001, 2002, 55, SupportedProtocol::UDP, b"data");
    publish_through(&sequence_state, 55);

    // First time: OK
    assert!(classify_u2c_event(&cfg, &event, &sequence_capability).is_ok());

    // Second time: Duplicate
    let err = classify_u2c_event(&cfg, &event, &sequence_capability).unwrap_err();
    assert!(
        err.to_string().contains("duplicate"),
        "Expected duplicate error, got: {}",
        err
    );
}

#[test]
fn classify_u2c_event_leaves_duplicate_session_control_to_protocol_state() {
    let cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::ICMP);
    let sequence_state = test_sequence_state();
    let sequence_capability = sequence_state.worker_capability();
    let event =
        PayloadEvent::session_control(1001, 2002, 55, SupportedProtocol::UDP, &[], Some(2002));
    publish_through(&sequence_state, 55);

    // First time: OK
    assert!(classify_u2c_event(&cfg, &event, &sequence_capability).is_ok());

    assert_eq!(
        classify_u2c_event(&cfg, &event, &sequence_capability).unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}

#[test]
fn test_session_control_is_consumed_for_udp_listener() {
    let mut cfg = test_config(SupportedProtocol::UDP, SupportedProtocol::ICMP);
    cfg.icmp_sync_pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let sequence_state = test_sequence_state();
    let sequence_capability = sequence_state.worker_capability();
    let event = PayloadEvent::session_control(1001, 2002, 55, SupportedProtocol::UDP, &[], None);
    publish_through(&sequence_state, 55);

    // When listener is UDP, Session Control must be consumed locally, not forwarded.
    assert_eq!(
        classify_u2c_event(&cfg, &event, &sequence_capability).unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}

#[test]
fn test_session_control_replies_locally_for_udp_upstream() {
    let mut cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::UDP);
    cfg.icmp_sync_pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let event = PayloadEvent::session_control(1001, 2002, 55, SupportedProtocol::UDP, &[], None);

    // Non-negotiating session-control frames are consumed; reply-ID negotiation is mandatory
    // for local ACK emission.
    assert_eq!(
        classify_c2u_session_control_event(&cfg, &event).unwrap(),
        C2uSessionControlDecision::Consume
    );
}

#[test]
fn test_session_control_forwards_only_in_icmp_bridge_with_sync() {
    let mut cfg = test_config(SupportedProtocol::ICMP, SupportedProtocol::ICMP);
    cfg.icmp_sync_pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let sequence_state = test_sequence_state();
    let sequence_capability = sequence_state.worker_capability();

    let event1 =
        PayloadEvent::session_control(1001, 2002, 55, SupportedProtocol::ICMP, &[], Some(2002));
    let event2 =
        PayloadEvent::session_control(1001, 2002, 56, SupportedProtocol::ICMP, &[], Some(2002));
    publish_through(&sequence_state, 56);

    // Reply-ID negotiation is answered locally; it is not forwarded as sync cadence.
    assert_eq!(
        classify_c2u_session_control_event(&cfg, &event1).unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
    assert_eq!(
        classify_u2c_event(&cfg, &event2, &sequence_capability).unwrap(),
        U2cDecision::ForwardSessionControl
    );

    // Disable Sync -> Consumed Locally
    cfg.icmp_sync_pps = 0;
    let event3 =
        PayloadEvent::session_control(1001, 2002, 57, SupportedProtocol::ICMP, &[], Some(2002));
    let event4 =
        PayloadEvent::session_control(1001, 2002, 58, SupportedProtocol::ICMP, &[], Some(2002));

    assert_eq!(
        classify_c2u_session_control_event(&cfg, &event3).unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
    assert_eq!(
        classify_u2c_event(&cfg, &event4, &sequence_capability).unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}
