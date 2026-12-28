use super::sync_catchup_window;
use crate::cli::default_icmp_ready_session_target;
use crate::cli::{
    DebugBehavior, DebugLogs, IcmpReplyIdRequest, ListenMode, ReresolveMode, RuntimeConfig,
    RuntimeOptions, SupportedProtocol, TimeoutAction, WorkerFlowMode,
};
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::FlowOwnershipIdV1;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::IcmpSequenceRxLifecycleV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::{
    ACTIVE_COMPLETION_WINDOW_CAPACITY_V1, IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1,
};
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, WorkerIcmpSequenceCapabilityV1, activate_receive_session_for_test,
    publish_outbound_request_seq, publish_outbound_request_through,
    reserve_and_publish_outbound_request_seq, reserve_outbound_request_seq, reset_sequence_state,
};
use crate::net::payload::{
    C2uSessionControlDecision, PayloadEvent, U2cDecision, classify_c2u_session_control_event,
    classify_u2c_event,
};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

static SYNC_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_sync_state() -> MutexGuard<'static, ()> {
    match SYNC_TEST_LOCK.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    }
}

fn localhost_endpoint(id: u16) -> LogicalEndpoint {
    LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, id)),
        id,
    )
}

fn test_config() -> RuntimeConfig {
    RuntimeConfig {
        listen: localhost_endpoint(0),
        listener_source_id_request: IcmpReplyIdRequest::Default,
        listener_reply_id_request: IcmpReplyIdRequest::Default,
        listen_proto: SupportedProtocol::UDP,
        listen_mode: ListenMode::Dynamic,
        listen_str: String::from("UDP:127.0.0.1:0"),
        upstream: localhost_endpoint(0),
        upstream_source_id_request: IcmpReplyIdRequest::Default,
        upstream_reply_id_request: IcmpReplyIdRequest::Default,
        upstream_proto: SupportedProtocol::ICMP,
        upstream_str: String::from("UDP:127.0.0.1:0"),
        options: RuntimeOptions {
            workers: 1,
            worker_flow_mode: WorkerFlowMode::SharedFlow,
            timeout_secs: 1,
            icmp_handshake_timeout_secs: 1,
            on_timeout: TimeoutAction::Drop,
            stats_interval_mins: 60,
            max_payload: 1500,
            icmp_sync_pps:
                pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            icmp_ready_publication_gap_max_ms: 10_250,
            buffered_datagram_freshness_ms: 10_000,
            icmp_ready_session_target: default_icmp_ready_session_target(),
            reresolve_secs: 0,
            reresolve_mode: ReresolveMode::Upstream,
            debug_reresolve_address_file: None,
            #[cfg(unix)]
            run_as_user: None,
            #[cfg(unix)]
            run_as_group: None,
            debug_behavior: DebugBehavior {
                icmp_kernel_echo_self_handshake: false,
                client_unconnected: false,
                upstream_unconnected: false,
                fast_stats: false,
                force_raw_icmp_wildcard_upstream: false,
            },
            debug_logs: DebugLogs {
                packets: false,
                handshake: false,
                sockets: false,
                drops: false,
                packet_dump: false,
            },
        },
    }
}

fn test_user_event(bytes: &[u8], seq: u16, dst_proto: SupportedProtocol) -> PayloadEvent<'_> {
    PayloadEvent::user_payload(1, 1, seq, dst_proto, bytes)
}

fn test_session_control_event(seq: u16, dst_proto: SupportedProtocol) -> PayloadEvent<'static> {
    PayloadEvent::session_control(1, 1, seq, dst_proto, &[], Some(0x9999))
}

fn test_sequence_state() -> IcmpSequenceArenaOwnerV1 {
    let cfg = test_config();
    let replay = IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(
        cfg.icmp_sync_pps,
        Duration::from_millis(cfg.buffered_datagram_freshness_ms),
    )
    .expect("fixture reply horizon");
    let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(2, replay)
        .expect("fixture completion horizon");
    let state = IcmpSequenceArenaOwnerV1::new_client_prepared_with_replay_plan(
        ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
        completion,
        FlowOwnershipIdV1::allocate_for_test(),
        replay,
    );
    activate_test_session(&state, SessionId::for_tests());
    state
}

fn activate_test_session(state: &IcmpSequenceArenaOwnerV1, session_id: SessionId) {
    activate_receive_session_for_test(state, session_id);
}

fn publish_through(state: &IcmpSequenceArenaOwnerV1, sequence: u16) {
    publish_session_through(state, SessionId::for_tests(), sequence);
}

fn publish_session_through(state: &IcmpSequenceArenaOwnerV1, session_id: SessionId, sequence: u16) {
    publish_outbound_request_through(state, session_id, sequence);
}

fn test_reply_id_session_control_event(
    seq: u16,
    dst_proto: SupportedProtocol,
    reply_id: u16,
) -> PayloadEvent<'static> {
    PayloadEvent::session_control(1, 1, seq, dst_proto, &[], Some(reply_id))
}

fn allocate_send_sequence(
    c2u: bool,
    event: &PayloadEvent<'_>,
    will_forward: bool,
    sequence_state: &IcmpSequenceArenaOwnerV1,
    cache: &mut WorkerIcmpSequenceCapabilityV1,
    session_id: Option<SessionId>,
) -> io::Result<Option<u16>> {
    if !will_forward || event.dst_proto() != SupportedProtocol::ICMP {
        return Ok(None);
    }
    if !c2u {
        return event
            .icmp_meta()
            .map(|icmp| Some(icmp.seq()))
            .ok_or_else(|| io::Error::other("reply test event lacks admitted ICMP sequence"));
    }
    let session_id = session_id.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "outbound ICMP frame requires an active session ID",
        )
    })?;
    reserve_and_publish_outbound_request_seq(sequence_state, cache, session_id)
        .map(Some)
        .map_err(io::Error::other)
}

#[test]
fn classify_u2c_concurrent_duplicates_only_allows_one() {
    let _guard = lock_sync_state();
    let cfg = Arc::new(test_config());
    let sequence_state = Arc::new(test_sequence_state());
    let mut seed_cache = sequence_state.worker_capability();
    let seed_event = test_user_event(b"x", 0, SupportedProtocol::ICMP);
    allocate_send_sequence(
        true,
        &seed_event,
        true,
        &sequence_state,
        &mut seed_cache,
        Some(SessionId::for_tests()),
    )
    .expect("seed sequence allocation");

    let thread_count = 16;
    let barrier = Arc::new(Barrier::new(thread_count));
    let mut handles = Vec::new();
    for _ in 0..thread_count {
        let b = barrier.clone();
        let c = cfg.clone();
        let s = sequence_state.clone();
        handles.push(thread::spawn(move || {
            let capability = s.worker_capability();
            let latest = s.latest_for_tests().unwrap_or(0);
            let event = test_user_event(b"race", latest, SupportedProtocol::UDP);
            b.wait();
            classify_u2c_event(&c, &event, &capability)
        }));
    }

    let mut success_count = 0;
    let mut dup_count = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => success_count += 1,
            Err(e) if e.to_string().contains("duplicate") => dup_count += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!(success_count, 1);
    assert_eq!(dup_count, thread_count - 1);
}

#[test]
fn classify_u2c_allows_out_of_order_catch_up() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let mut cache = shared.worker_capability();

    let seed_event = test_user_event(b"x", 0, SupportedProtocol::ICMP);
    allocate_send_sequence(
        true,
        &seed_event,
        true,
        &shared,
        &mut cache,
        Some(SessionId::for_tests()),
    )
    .expect("seed sequence allocation");
    let catchup_window = sync_catchup_window(&cfg).expect("validated response horizon");
    let latest_sequence = u16::try_from(catchup_window + 100).expect("bounded catch-up fixture");
    publish_through(&shared, latest_sequence);

    let latest = test_user_event(b"latest", latest_sequence, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &latest, &cache).is_ok());

    let reordered_sequence = latest_sequence - 1;
    let reordered = test_user_event(b"reordered", reordered_sequence, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &reordered, &cache).is_ok());
    assert!(
        classify_u2c_event(&cfg, &reordered, &cache)
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );

    let stale_seq =
        latest_sequence - u16::try_from(catchup_window + 1).expect("bounded catch-up fixture");
    let stale = test_user_event(b"stale", stale_seq, SupportedProtocol::UDP);
    assert!(
        classify_u2c_event(&cfg, &stale, &cache)
            .unwrap_err()
            .to_string()
            .contains("stale")
    );
}

#[test]
fn classify_u2c_accepts_latest_and_rejects_stale_and_duplicate() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();

    let latest_sequence = u16::try_from(sync_catchup_window(&cfg).unwrap() + 1).unwrap();
    publish_through(&shared, latest_sequence);

    let stale = test_user_event(b"stale", 0, SupportedProtocol::UDP);
    assert!(
        classify_u2c_event(&cfg, &stale, &cache)
            .unwrap_err()
            .to_string()
            .contains("stale")
    );

    let latest = test_user_event(b"latest", latest_sequence, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &latest, &cache).unwrap(),
        U2cDecision::ForwardPayload
    );
    let dup = test_user_event(b"latest", latest_sequence, SupportedProtocol::UDP);
    assert!(
        classify_u2c_event(&cfg, &dup, &cache)
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
}

#[test]
fn classify_u2c_rejects_future_reply_sequence() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();

    publish_through(&shared, 5);

    let event = test_user_event(b"future", 7, SupportedProtocol::UDP);
    assert!(
        classify_u2c_event(&cfg, &event, &cache)
            .unwrap_err()
            .to_string()
            .contains("future")
    );
    assert_eq!(shared.rejection_counters().future, 1);

    publish_through(&shared, 7);
    assert!(
        classify_u2c_event(&cfg, &event, &cache).is_ok(),
        "future rejection must not consume the dedup slot"
    );
}

#[test]
fn classify_u2c_rejects_apparent_wraparound_within_one_session() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();

    publish_through(&shared, 1);

    let event = test_user_event(b"wrap", u16::MAX, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &event, &cache).is_err());
}

#[test]
fn classify_u2c_marks_empty_latest_reply_as_session_control_for_udp_listener() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 5);

    let event = test_session_control_event(5, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}

#[test]
fn classify_u2c_leaves_duplicate_session_control_to_protocol_state() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 5);

    let control = test_session_control_event(5, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &control, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );

    assert_eq!(
        classify_u2c_event(
            &cfg,
            &test_session_control_event(5, SupportedProtocol::UDP),
            &cache
        )
        .unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}

#[test]
fn classify_u2c_leaves_stale_session_control_to_protocol_state() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 1025);

    assert_eq!(
        classify_u2c_event(
            &cfg,
            &test_session_control_event(0, SupportedProtocol::UDP),
            &cache
        )
        .unwrap(),
        U2cDecision::ConsumeSessionControl
    );
    assert_eq!(shared.rejection_counters().stale, 0);
}

#[test]
fn classify_u2c_session_control_does_not_consume_data_replay_slot() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 5);

    let control = test_session_control_event(5, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &control, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );

    let payload = test_user_event(b"latest", 5, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &payload, &cache).unwrap(),
        U2cDecision::ForwardPayload
    );
}

#[test]
fn prepare_send_assigns_distinct_sequences_to_negotiation_control_and_buffered_payload() {
    let _guard = lock_sync_state();
    let shared = test_sequence_state();
    let mut cache = shared.worker_capability();

    let control = test_reply_id_session_control_event(0, SupportedProtocol::ICMP, 2002);
    let session_id = SessionId::for_tests();
    let control_seq =
        allocate_send_sequence(true, &control, true, &shared, &mut cache, Some(session_id))
            .expect("session-control send should allocate ICMP sequence");
    let control_seq = control_seq.expect("session-control destination is ICMP");

    let buffered_payload = test_user_event(b"buffered", 0, SupportedProtocol::ICMP);
    let payload_seq = allocate_send_sequence(
        true,
        &buffered_payload,
        true,
        &shared,
        &mut cache,
        Some(session_id),
    )
    .expect("buffered payload send should allocate ICMP sequence");
    let payload_seq = payload_seq.expect("buffered payload destination is ICMP");

    assert_ne!(control_seq, payload_seq);
    assert_eq!(payload_seq, control_seq.wrapping_add(1));
    assert_eq!(shared.latest_for_tests(), Some(payload_seq));
}

#[test]
fn classify_u2c_forwards_session_control_reply_for_icmp_listener() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.listen_proto = SupportedProtocol::ICMP;
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 5);

    let event = test_session_control_event(5, SupportedProtocol::ICMP);
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ForwardSessionControl
    );
}

#[test]
fn classify_c2u_session_control_replies_locally_when_upstream_is_not_icmp() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.upstream_proto = SupportedProtocol::UDP;
    assert_eq!(
        classify_c2u_session_control_event(
            &cfg,
            &test_session_control_event(11, SupportedProtocol::UDP)
        )
        .unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
}

#[test]
fn classify_c2u_reply_id_session_control_replies_locally_for_icmp_bridge_sync_path() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    assert_eq!(
        classify_c2u_session_control_event(
            &cfg,
            &test_session_control_event(11, SupportedProtocol::ICMP)
        )
        .unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
}

#[test]
fn classify_c2u_reply_id_session_control_replies_locally_for_icmp_bridge() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    assert_eq!(
        classify_c2u_session_control_event(
            &cfg,
            &test_reply_id_session_control_event(11, SupportedProtocol::ICMP, 2002)
        )
        .unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
}

#[test]
fn classify_u2c_handles_session_control_when_sync_is_disabled() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.icmp_sync_pps = 0;
    let shared = test_sequence_state();
    let cache = shared.worker_capability();

    let event1 = test_session_control_event(1, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &event1, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );

    cfg.listen_proto = SupportedProtocol::ICMP;
    let event2 = test_session_control_event(2, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &event2, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl // NOT Forwarded when sync is disabled
    );
}

#[test]
fn classify_u2c_consumes_wire_cadence_packet() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 7);
    let event = PayloadEvent::cadence_packet(0x1234, 7, SessionId::for_tests());
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ConsumeCadence
    );
}

#[test]
fn classify_c2u_handles_session_control_when_sync_is_disabled() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    cfg.icmp_sync_pps = 0;
    assert_eq!(
        classify_c2u_session_control_event(
            &cfg,
            &test_session_control_event(11, SupportedProtocol::ICMP)
        )
        .unwrap(),
        C2uSessionControlDecision::ReplyLocally // NOT Forwarded when sync is disabled
    );
}

#[test]
fn classify_u2c_forwards_regular_icmp_reply_when_sync_is_disabled() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.icmp_sync_pps = 0;
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 77);
    let event = test_user_event(b"plain-icmp", 77, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ForwardPayload
    );
}

#[test]
fn classify_u2c_rejects_duplicate_user_sequence_when_sync_is_disabled() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.icmp_sync_pps = 0;
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 77);
    let event = test_user_event(b"plain-icmp", 77, SupportedProtocol::UDP);
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ForwardPayload
    );

    let duplicate_error = classify_u2c_event(&cfg, &event, &cache)
        .unwrap_err()
        .to_string();
    assert_eq!(duplicate_error, "duplicate ICMP tunnel sequence");
    assert!(!duplicate_error.contains("sync mode"));
}

#[test]
fn classify_u2c_leaves_duplicate_session_control_to_protocol_state_when_sync_is_disabled() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.icmp_sync_pps = 0;
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    let event = test_reply_id_session_control_event(77, SupportedProtocol::UDP, 4040);
    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );

    assert_eq!(
        classify_u2c_event(&cfg, &event, &cache).unwrap(),
        U2cDecision::ConsumeSessionControl
    );
}

#[test]
fn c2u_negotiate_is_idempotently_replyable_before_data_session_activation() {
    let _guard = lock_sync_state();
    let mut cfg = test_config();
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::UDP;
    let shared = IcmpSequenceArenaOwnerV1::new();
    let event = test_session_control_event(0, SupportedProtocol::UDP);

    assert_eq!(
        classify_c2u_session_control_event(&cfg, &event).unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
    assert_eq!(
        classify_c2u_session_control_event(&cfg, &event).unwrap(),
        C2uSessionControlDecision::ReplyLocally
    );
    assert_eq!(shared.tracked_receive_session_count_for_tests(), 0);
}

#[test]
fn session_reset_requires_a_new_session_before_sequence_reuse() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, 12);
    let event = test_user_event(b"first", 12, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &event, &cache).is_ok());

    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let mut rx = IcmpSequenceRxLifecycleV1::new();
    reset_sequence_state(&shared, &mut tx, &mut rx).expect("reset sequence state");
    assert!(
        classify_u2c_event(&cfg, &event, &cache)
            .expect_err("reset must reject data from the old session")
            .to_string()
            .contains("cannot establish")
    );

    let new_session = SessionId::new(2).expect("test session ID is nonzero");
    activate_test_session(&shared, new_session);
    publish_session_through(&shared, new_session, 12);
    let replacement =
        PayloadEvent::icmp_user_payload(1, 1, 12, new_session, SupportedProtocol::UDP, b"second");
    assert!(classify_u2c_event(&cfg, &replacement, &cache).is_ok());
}

#[test]
fn sync_admission_never_treats_sequence_zero_as_a_wrapped_epoch() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    publish_through(&shared, u16::MAX);
    let wrapped = test_user_event(b"wrapped", 0, SupportedProtocol::UDP);

    let error = classify_u2c_event(&cfg, &wrapped, &cache)
        .expect_err("one session cannot wrap its 16-bit sync sequence");
    assert!(error.to_string().contains("stale reply sequence"));
}

#[test]
fn single_flow_uses_independent_sync_states() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared_a = test_sequence_state();
    let shared_b = test_sequence_state();
    let capability_a = shared_a.worker_capability();
    let capability_b = shared_b.worker_capability();

    publish_through(&shared_a, 44);
    publish_through(&shared_b, 44);

    let event = test_user_event(b"a", 44, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &event, &capability_a).is_ok());
    assert!(classify_u2c_event(&cfg, &event, &capability_b).is_ok());
}

#[test]
fn sync_reply_horizon_is_checked_instead_of_silently_clamped() {
    let mut cfg = test_config();
    assert_eq!(
        sync_catchup_window(&cfg).unwrap(),
        usize::try_from(u64::from(cfg.icmp_sync_pps) * cfg.buffered_datagram_freshness_ms / 1_000)
            .expect("fixture horizon is representable")
    );
    cfg.options.icmp_sync_pps = 0;
    assert!(sync_catchup_window(&cfg).is_err());
    cfg.options.icmp_sync_pps = u32::MAX;
    assert!(sync_catchup_window(&cfg).is_err());
}

#[test]
#[doc = "pkthere-evidence|sync-reply-after-downstream-calibration|ICMP-REPLAY-WINDOW-001|production-core|native|net::sync_icmp::tests::reply_survives_downstream_calibration_without_relaxing_duplicate_or_future_checks"]
fn reply_survives_downstream_calibration_without_relaxing_duplicate_or_future_checks() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let cache = shared.worker_capability();
    let elapsed_slots = u16::try_from(
        u128::from(cfg.icmp_sync_pps)
            * pkthere_runtime_profile::SYNC_PRE_SERVICE_CALIBRATION_V1.as_millis()
            / 1_000,
    )
    .expect("calibration fits sequence namespace");
    publish_through(&shared, elapsed_slots);
    let latest = test_user_event(b"latest", elapsed_slots, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &latest, &cache).is_ok());
    let delayed = test_user_event(
        b"retained while downstream calibrates",
        0,
        SupportedProtocol::UDP,
    );
    assert!(classify_u2c_event(&cfg, &delayed, &cache).is_ok());
    assert!(matches!(
        classify_u2c_event(&cfg, &delayed, &cache),
        Err(crate::net::icmp_sequence::SequenceAdmissionError::Duplicate)
    ));
    let future = test_user_event(b"unsent", elapsed_slots + 1, SupportedProtocol::UDP);
    assert!(matches!(
        classify_u2c_event(&cfg, &future, &cache),
        Err(crate::net::icmp_sequence::SequenceAdmissionError::FutureSync)
    ));
}

#[test]
#[doc = "pkthere-evidence|reply-requires-successful-request-terminal|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::sync_icmp::tests::reply_cannot_fill_cancelled_hole_below_a_successful_high_watermark"]
fn reply_cannot_fill_cancelled_hole_below_a_successful_high_watermark() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let mut sender = shared.worker_capability();
    let receiver = shared.worker_capability();
    let cancelled = reserve_outbound_request_seq(&shared, &mut sender, SessionId::for_tests())
        .expect("cancelled request reservation");
    let hole = cancelled.sequence();
    publish_outbound_request_seq(&cancelled);
    cancelled.cancel_normal();
    let sent =
        reserve_and_publish_outbound_request_seq(&shared, &mut sender, SessionId::for_tests())
            .expect("following successfully submitted request");
    let invalid = test_user_event(b"cancelled", hole, SupportedProtocol::UDP);
    assert!(matches!(
        classify_u2c_event(&cfg, &invalid, &receiver),
        Err(crate::net::icmp_sequence::SequenceAdmissionError::RequestNotSubmitted)
    ));
    let valid = test_user_event(b"sent", sent, SupportedProtocol::UDP);
    assert!(classify_u2c_event(&cfg, &valid, &receiver).is_ok());
}

#[test]
fn pending_request_does_not_consume_reply_replay_winner_before_success() {
    let _guard = lock_sync_state();
    let cfg = test_config();
    let shared = test_sequence_state();
    let mut sender = shared.worker_capability();
    let receiver = shared.worker_capability();
    let reserved = reserve_outbound_request_seq(&shared, &mut sender, SessionId::for_tests())
        .expect("request reservation");
    let sequence = reserved.sequence();
    publish_outbound_request_seq(&reserved);
    let in_flight = reserved.arm_data_evidence().expect("request in flight");
    let reply = test_user_event(b"early", sequence, SupportedProtocol::UDP);
    assert!(matches!(
        classify_u2c_event(&cfg, &reply, &receiver),
        Err(crate::net::icmp_sequence::SequenceAdmissionError::SubmissionPending)
    ));
    in_flight
        .complete_success_for_test()
        .expect("successful backend");
    assert!(classify_u2c_event(&cfg, &reply, &receiver).is_ok());
    assert!(matches!(
        classify_u2c_event(&cfg, &reply, &receiver),
        Err(crate::net::icmp_sequence::SequenceAdmissionError::Duplicate)
    ));
}
