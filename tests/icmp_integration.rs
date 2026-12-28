use pkthere_test_support::fixtures::ICMP_CADENCE_PAYLOAD;
use pkthere_test_support::fixtures::{
    DEBUG_TRACE_LOGS, ICMP_STRAY_PAYLOAD, ICMP_SYNC_PAYLOAD, INDEPENDENT_IDS_PAYLOAD,
    LEGIT_PAYLOAD_1, MULTIHOP_PAYLOAD, WRONG_PEER_LEGIT_PORT_ID, WRONG_PEER_STRAY_PORT_ID,
    WRONG_PEER_TARGET_PORT_ID, localhost_ip,
};
use pkthere_test_support::forwarder::{
    ForwarderConfig, ForwarderSession, launch_forwarder, launch_forwarder_with_extra_args,
    snapshot_forwarder_output, try_launch_forwarder,
};
use pkthere_test_support::network::{
    bind_udp_client, default_test_icmp_upstream_arg, localhost_addr, render_canonical_ip_id,
    render_icmp_arg, spawn_udp_echo_server, udp_listen_arg,
};
use pkthere_test_support::raw_icmp::{acquire_icmp_dgram_session_lock, acquire_raw_icmp_lock};
use pkthere_test_support::runtime_asserts::{
    expect_session_stats_json, expect_session_stats_matching, recv_legitimate_echo_with_retry,
    recv_multihop_echo_without_resend, send_until_session_stats_matching, wait_for_locked_client,
};
use pkthere_test_support::timing::{
    CHILD_CLEANUP_WAIT, CLIENT_WAIT, DEFAULT_TEST_IDLE_TIMEOUT, HARNESS_EVENT_WAIT,
    ICMP_CADENCE_IDLE_TIMEOUT_SECS, MULTIHOP_CLIENT_WAIT, MULTIHOP_HANDSHAKE_TIMEOUT_SECS,
    MULTIHOP_NODE_TIMEOUT_SECS, MULTIHOP_STATS_OBSERVATION_WAIT, QUICK_STATS_TIMEOUT_SECS,
    RAW_ICMP_LOCK_WAIT, STATS_OBSERVATION_WAIT, TEST_RETRY_INTERVAL,
    WRONG_SOURCE_TEST_TIMEOUT_SECS,
};
use pkthere_test_support::worker_flow;

use socket2::Domain;
use std::io::ErrorKind;
use std::time::Instant;

const IPV4_CLIENT_BIND_ERR: &str = "IPv4 loopback client bind";
const IPV4_UPSTREAM_BIND_ERR: &str = "IPv4 loopback upstream bind";
const MULTIHOP_NODE1_UPSTREAM_ID: u16 = 1001;
const MULTIHOP_NODE2_LISTEN_ID: u16 = 1101;
const MULTIHOP_NODE2_REPLY_ID: u16 = 1202;
const MULTIHOP_NODE3_LISTEN_ID: u16 = 1303;
const MULTIHOP_NODE3_REPLY_ID: u16 = 1404;
const MULTIHOP_NODE2_IP: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
const MULTIHOP_NODE3_IP: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 3));
const PORTABLE_SEMANTIC_SYNC_PPS: u32 =
    pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
const SYNC_PERFORMANCE_LOGS: &[&str] = &["sockets", "handshake", "packet-dump"];
const ICMP_ENDPOINT_NODE_ERR: &str = "could not launch ICMP endpoint node on raw-capable host";

fn bind_ipv4_client() -> std::net::UdpSocket {
    bind_udp_client(Domain::IPV4).expect(IPV4_CLIENT_BIND_ERR)
}

fn launch_icmp_endpoint_node(
    here: String,
    here_source_id: u16,
    udp_up_addr: std::net::SocketAddr,
    timeout_secs: u64,
    debug_logs: &[&str],
    diagnostic_label: Option<&str>,
) -> ForwarderSession {
    try_launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here,
        there: format!("UDP:{udp_up_addr}"),
        here_source_id: Some(here_source_id),
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(timeout_secs),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs,
        diagnostic_label,
        icmp_handshake_timeout_secs: None,
    })
    .unwrap_or_else(|err| panic!("{ICMP_ENDPOINT_NODE_ERR}:\n{err}"))
}

struct IcmpMiddleNodeConfig<'a> {
    here: String,
    here_source_id: u16,
    there: String,
    there_source_id: u16,
    there_reply_id: u16,
    timeout_secs: u64,
    icmp_sync_pps: u32,
    icmp_handshake_timeout_secs: Option<u64>,
    debug_logs: &'a [&'a str],
    diagnostic_label: Option<&'a str>,
}

fn launch_icmp_middle_node(config: IcmpMiddleNodeConfig<'_>) -> ForwarderSession {
    launch_multihop_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: config.here,
        there: config.there,
        here_source_id: Some(config.here_source_id),
        here_reply_id: None,
        there_source_id: Some(config.there_source_id),
        there_reply_id: Some(config.there_reply_id),
        timeout_action: "exit",
        timeout_secs: Some(config.timeout_secs),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: Some(config.icmp_sync_pps),
        debug_logs: config.debug_logs,
        diagnostic_label: config.diagnostic_label,
        icmp_handshake_timeout_secs: config.icmp_handshake_timeout_secs,
    })
}

fn launch_multihop_forwarder(config: ForwarderConfig<'_>) -> ForwarderSession {
    // This one-submission case requires its packet to remain fresh throughout
    // the existing response deadline, including pre-service calibration at
    // each synchronized hop. The one-second handshake timeout is deliberately
    // independent: inheriting it as packet freshness would require forwarding
    // an expired packet after the mandatory two-second calibration. Do not
    // renew a receive timestamp or widen the response deadline to make it pass.
    launch_forwarder_with_extra_args(
        config,
        &[
            "--buffered-datagram-freshness-ms".to_owned(),
            MULTIHOP_CLIENT_WAIT.as_millis().to_string(),
        ],
    )
}

fn expect_multihop_two_way_payload_stats(
    session: &mut ForwarderSession,
    payload_len: usize,
    name: &str,
) -> serde_json::Value {
    expect_session_stats_matching(session, MULTIHOP_STATS_OBSERVATION_WAIT, name, |stats| {
        stats["c2u_bytes"].as_u64().expect("missing c2u_bytes") == payload_len as u64
            && stats["u2c_bytes"].as_u64().expect("missing u2c_bytes") == payload_len as u64
            && stats["c2u_pkts"].as_u64().expect("missing c2u_pkts") >= 1
            && stats["u2c_pkts"].as_u64().expect("missing u2c_pkts") >= 1
            && worker_flow::find_locked_worker_flow(stats).is_some()
    })
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM topology reality"]
#[doc = "pkthere-release|native-icmp-sync-semantic|ICMP-REALTIME-SLOT-001|capability-semantic|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|icmp_sync_mode_forwards_payload_and_tracks_bytes|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn icmp_sync_mode_forwards_payload_and_tracks_bytes() {
    let handshake_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "icmp_sync_mode_handshake",
    )
    .expect("acquire ICMP DGRAM handshake lock");
    // Single-node kernel-echo topology:
    //   UDP client -> node UDP listener -> ICMP wildcard upstream -> kernel echo
    // The upstream socket negotiates the realized local reply ID with itself via
    // the debug self-handshake path, then forwards only the shimmed user payload
    // back to UDP; sync cadence/control packets must stay internal.
    let client_sock = bind_ipv4_client();
    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: true,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: default_test_icmp_upstream_arg(localhost_ip(Domain::IPV4)),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(ICMP_CADENCE_IDLE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: Some(PORTABLE_SEMANTIC_SYNC_PPS),
        debug_logs: &["drops", "handshake", "packet-dump"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });
    client_sock
        .connect(session.listen_addr)
        .expect("connect to ICMP forwarder (sync cadence)");
    client_sock
        .set_read_timeout(Some(CLIENT_WAIT))
        .expect("set read timeout for sync flow");

    let user_service_requested_at = Instant::now();
    client_sock
        .send(ICMP_SYNC_PAYLOAD)
        .expect("send initial payload to start ICMP tunnel handshake");
    let mut buf = [0u8; 2048];
    let n = client_sock
        .recv(&mut buf)
        .unwrap_or_else(|error| {
            let (stdout, stderr) =
                snapshot_forwarder_output(&session).expect("snapshot failed handshake output");
            panic!(
                "recv initial sync reply from ICMP forwarder: {error}\n=== stdout ===\n{stdout}\n=== stderr ===\n{stderr}"
            )
        });
    assert!(n >= 1, "expected at least 1-byte echoed payload, got {}", n);
    assert!(
        user_service_requested_at.elapsed()
            >= pkthere_runtime_profile::SYNC_PRE_SERVICE_CALIBRATION_V1,
        "synchronized user data escaped the pre-service calibration boundary"
    );
    assert_eq!(
        &buf[..n],
        ICMP_SYNC_PAYLOAD,
        "expected exact echoed payload"
    );
    drop(handshake_guard);

    let stats = expect_session_stats_matching(
        &mut session,
        STATS_OBSERVATION_WAIT,
        "synchronized payload stats did not reach the forwarded counts",
        |stats| stats["c2u_pkts"].as_u64() == Some(1) && stats["u2c_pkts"].as_u64() == Some(1),
    );

    assert_eq!(stats["c2u_pkts"].as_u64().expect("missing c2u_pkts"), 1);
    assert_eq!(
        stats["c2u_bytes"].as_u64().expect("missing c2u_bytes"),
        ICMP_SYNC_PAYLOAD.len() as u64
    );
    assert_eq!(stats["u2c_pkts"].as_u64().expect("missing u2c_pkts"), 1);
    assert_eq!(
        stats["u2c_bytes"].as_u64().expect("missing u2c_bytes"),
        ICMP_SYNC_PAYLOAD.len() as u64
    );
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM topology reality"]
#[doc = "pkthere-release|native-icmp-cadence-timeout-semantic|SYNC-CONTROL-DEDUP-001|capability-semantic|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|icmp_sync_cadence_packets_do_not_prevent_timeout_exit|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn icmp_sync_cadence_packets_do_not_prevent_timeout_exit() {
    let handshake_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "icmp_sync_cadence_handshake",
    )
    .expect("acquire ICMP DGRAM cadence handshake lock");
    // Same kernel-echo topology as the basic sync test. The first user payload
    // establishes reply-ID negotiation; subsequent empty cadence packets keep
    // the ICMP realtime schedule active but must not count as user traffic or
    // reset the idle timeout.
    let client_sock = bind_ipv4_client();
    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: true,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: default_test_icmp_upstream_arg(localhost_ip(Domain::IPV4)),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(ICMP_CADENCE_IDLE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: Some(PORTABLE_SEMANTIC_SYNC_PPS),
        debug_logs: &["drops", "packet-dump"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });
    client_sock
        .connect(session.listen_addr)
        .expect("connect to ICMP forwarder (sync timeout)");

    let payload = ICMP_CADENCE_PAYLOAD;
    client_sock
        .send(payload)
        .expect("send initial payload to start ICMP tunnel handshake");

    client_sock
        .set_read_timeout(Some(CLIENT_WAIT))
        .expect("set read timeout for sync flow");

    let mut saw_echo = false;
    let mut saw_cadence_as_udp_user_data = false;
    let recv_deadline = Instant::now() + DEFAULT_TEST_IDLE_TIMEOUT;
    while Instant::now() < recv_deadline {
        let mut buf = [0u8; 2048];
        match client_sock.recv(&mut buf) {
            Ok(0) => saw_cadence_as_udp_user_data = true,
            Ok(n) => {
                if &buf[..n] == payload {
                    saw_echo = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(e) => panic!("recv sync flow packet: {e}"),
        }
    }

    if !saw_echo {
        let (stdout, stderr) =
            snapshot_forwarder_output(&session).expect("snapshot failed cadence handshake output");
        panic!(
            "expected to receive echoed non-empty payload\n=== stdout ===\n{stdout}\n=== stderr ===\n{stderr}"
        );
    }
    assert!(
        !saw_cadence_as_udp_user_data,
        "ICMP cadence/control traffic must not be surfaced as UDP user payload"
    );

    let exit_deadline = Instant::now() + DEFAULT_TEST_IDLE_TIMEOUT + HARNESS_EVENT_WAIT;
    let status = loop {
        match session.try_status() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= exit_deadline {
                    let (stdout, stderr) = snapshot_forwarder_output(&session)
                        .expect("snapshot cadence timeout output");
                    panic!(
                        "forwarder did not exit on timeout while cadence packets were active\n=== stdout ===\n{stdout}\n=== stderr ===\n{stderr}"
                    );
                }
                std::thread::sleep(TEST_RETRY_INTERVAL);
            }
            Err(e) => panic!("wait error: {e}"),
        }
    };

    if !status.success {
        let (stdout, stderr) =
            snapshot_forwarder_output(&session).expect("snapshot failed timeout exit output");
        panic!(
            "forwarder did not exit cleanly: {status}\n=== stdout ===\n{stdout}\n=== stderr ===\n{stderr}"
        );
    }
    drop(handshake_guard);

    let stats = expect_session_stats_matching(
        &mut session,
        STATS_OBSERVATION_WAIT,
        "stats after timeout did not reach the terminal forwarded counts",
        |stats| {
            stats["c2u_pkts"].as_u64() == Some(1)
                && stats["u2c_pkts"].as_u64() == Some(1)
                && stats["stats_final_flush_incomplete"].as_bool() == Some(false)
        },
    );
    assert_eq!(stats["c2u_pkts"].as_u64().expect("missing c2u_pkts"), 1);
    assert_eq!(
        stats["c2u_bytes"].as_u64().expect("missing c2u_bytes"),
        payload.len() as u64
    );
    assert_eq!(stats["u2c_pkts"].as_u64().expect("missing u2c_pkts"), 1);
    assert_eq!(
        stats["u2c_bytes"].as_u64().expect("missing u2c_bytes"),
        payload.len() as u64
    );
    let (_stdout, stderr) = snapshot_forwarder_output(&session).expect("snapshot cadence logs");
    assert!(
        stderr.contains("\"disposition\":\"consume-cadence\""),
        "{stderr}"
    );
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM topology reality"]
#[doc = "pkthere-release|native-icmp-zero-payload-semantic|WORKER-PACKET-FINALITY-001|capability-semantic|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|zero_len_udp_client_payload_round_trips_over_icmp|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn zero_len_udp_client_payload_round_trips_over_icmp() {
    let handshake_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "zero_len_udp_over_icmp_handshake",
    )
    .expect("acquire zero-length ICMP DGRAM handshake lock");
    // Zero-length UDP data is encoded as a shimmed ICMP user packet, not as an
    // empty cadence packet. The self-handshake still negotiates the local reply
    // ID before the zero-length user payload is delivered back to UDP.
    let client_sock = bind_ipv4_client();
    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: true,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: default_test_icmp_upstream_arg(localhost_ip(Domain::IPV4)),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(QUICK_STATS_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &["drops", "handshake", "packet-dump", "sockets"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });
    client_sock
        .connect(session.listen_addr)
        .expect("connect to ICMP forwarder");
    client_sock
        .set_read_timeout(Some(CLIENT_WAIT))
        .expect("set read timeout");

    client_sock
        .send(&[])
        .expect("send zero-length UDP payload through ICMP hop");

    let mut buf = [0u8; 32];
    match client_sock.recv(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("expected zero-length UDP echo, got {n} bytes"),
        Err(error) => {
            let (stdout, stderr) = snapshot_forwarder_output(&session)
                .expect("snapshot zero-length forwarding failure");
            panic!(
                "unexpected recv error: {error}\n=== stdout ===\n{stdout}\n=== stderr ===\n{stderr}"
            );
        }
    }
    drop(handshake_guard);

    let stats = expect_session_stats_json(&mut session, STATS_OBSERVATION_WAIT, "stats");
    assert_eq!(
        stats["c2u_drops_oversize"]
            .as_u64()
            .expect("missing c2u_drops_oversize"),
        0
    );
    assert_eq!(stats["c2u_pkts"].as_u64().expect("missing c2u_pkts"), 1);
    assert_eq!(stats["u2c_pkts"].as_u64().expect("missing u2c_pkts"), 1);
    assert_eq!(stats["c2u_bytes"].as_u64().expect("missing c2u_bytes"), 0);
    assert_eq!(stats["u2c_bytes"].as_u64().expect("missing u2c_bytes"), 0);
}

#[test]
#[ignore = "privileged DGRAM-to-RAW topology runs through the explicit capability runner"]
#[doc = "pkthere-release|linux-icmp-multihop|PLAT-RAW-MULTIHOP-001|platform-reality|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|icmp_sync_multihop_bridge_preserves_payload_through_pure_icmp_node|-"]
fn icmp_sync_multihop_bridge_preserves_payload_through_pure_icmp_node() {
    let _raw_icmp_guard =
        acquire_raw_icmp_lock(Instant::now() + RAW_ICMP_LOCK_WAIT, "icmp_multihop")
            .expect("acquire RAW ICMP multihop lock");

    let client_sock = bind_ipv4_client();
    let udp_up_server = spawn_udp_echo_server(Domain::IPV4).expect(IPV4_UPSTREAM_BIND_ERR);
    let udp_up_addr = udp_up_server.address();

    // Three-node raw ICMP bridge:
    //   UDP client -> node1 UDP listener
    //   node1:1001      -> node2:1101, replies to node1:1001
    //   node2:1202      -> node3:1303, replies to node2:1202
    //   node3:1404      -> node2:1202, then node2:1202 -> node1:<generated>
    // The listen/destination ID is the Echo identifier for the current hop;
    // the negotiated reply ID is the destination the peer must use on return.
    // Distinct loopback addresses keep the three raw-socket ownership domains
    // disjoint. Reusing one address lets Linux deliver a hop's packet to the
    // wrong connected raw socket, making the topology result scheduler-racy.
    let node3_here = render_icmp_arg(MULTIHOP_NODE3_IP, MULTIHOP_NODE3_LISTEN_ID);
    let mut node3 = launch_icmp_endpoint_node(
        node3_here,
        MULTIHOP_NODE3_REPLY_ID,
        udp_up_addr,
        MULTIHOP_NODE_TIMEOUT_SECS,
        SYNC_PERFORMANCE_LOGS,
        Some("node3"),
    );

    let node2_here = render_icmp_arg(MULTIHOP_NODE2_IP, MULTIHOP_NODE2_LISTEN_ID);
    let node2_there = render_icmp_arg(MULTIHOP_NODE3_IP, MULTIHOP_NODE3_LISTEN_ID);
    let mut node2 = launch_icmp_middle_node(IcmpMiddleNodeConfig {
        here: node2_here,
        here_source_id: MULTIHOP_NODE2_REPLY_ID,
        there: node2_there,
        there_source_id: MULTIHOP_NODE2_REPLY_ID,
        there_reply_id: MULTIHOP_NODE2_REPLY_ID,
        timeout_secs: MULTIHOP_NODE_TIMEOUT_SECS,
        icmp_sync_pps: PORTABLE_SEMANTIC_SYNC_PPS,
        debug_logs: SYNC_PERFORMANCE_LOGS,
        diagnostic_label: Some("node2"),
        icmp_handshake_timeout_secs: Some(MULTIHOP_HANDSHAKE_TIMEOUT_SECS),
    });

    let mut node1 = launch_multihop_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: render_icmp_arg(MULTIHOP_NODE2_IP, MULTIHOP_NODE2_LISTEN_ID),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: Some(MULTIHOP_NODE1_UPSTREAM_ID),
        there_reply_id: Some(MULTIHOP_NODE1_UPSTREAM_ID),
        timeout_action: "exit",
        timeout_secs: Some(MULTIHOP_NODE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: Some(PORTABLE_SEMANTIC_SYNC_PPS),
        debug_logs: SYNC_PERFORMANCE_LOGS,
        diagnostic_label: Some("node1"),
        icmp_handshake_timeout_secs: Some(MULTIHOP_HANDSHAKE_TIMEOUT_SECS),
    });
    client_sock
        .connect(node1.listen_addr)
        .expect("connect client to first forwarder");
    let payload = MULTIHOP_PAYLOAD;
    client_sock.send(payload).expect("send multihop payload");
    let mut buf = [0u8; 2048];
    let n = recv_multihop_echo_without_resend(
        &client_sock,
        &mut buf,
        "three-node raw ICMP bridge",
        "multihop response",
    )
    .unwrap_or_else(|error| {
        panic!(
            "recv multihop reply: {error}\n{}\n{}\n{}",
            node1.diagnostic_snapshot(120),
            node2.diagnostic_snapshot(120),
            node3.diagnostic_snapshot(120),
        )
    });
    assert_eq!(&buf[..n], payload);

    let stats1_final = expect_multihop_two_way_payload_stats(
        &mut node1,
        payload.len(),
        "missing final node 1 stats",
    );
    let stats2_final = expect_multihop_two_way_payload_stats(
        &mut node2,
        payload.len(),
        "missing final node 2 stats",
    );
    let stats3_final = expect_multihop_two_way_payload_stats(
        &mut node3,
        payload.len(),
        "missing final node 3 stats",
    );

    let node1_worker = worker_flow::locked_worker_flow(&stats1_final);
    let node1_upstream_local = worker_flow::worker_str(node1_worker, "upstream_local_filter");
    let node2_worker = worker_flow::locked_worker_flow(&stats2_final);
    let node3_worker = worker_flow::locked_worker_flow(&stats3_final);
    assert_eq!(node1_worker["upstream_sock_type"], "RAW");
    assert_eq!(node2_worker["client_sock_type"], "RAW");
    assert_eq!(node2_worker["upstream_sock_type"], "RAW");
    assert_eq!(node3_worker["client_sock_type"], "RAW");
    let node2_listen = render_canonical_ip_id(MULTIHOP_NODE2_IP, MULTIHOP_NODE2_LISTEN_ID);
    let node2_reply = render_canonical_ip_id(MULTIHOP_NODE2_IP, MULTIHOP_NODE2_REPLY_ID);
    let node1_upstream_source =
        render_canonical_ip_id(localhost_ip(Domain::IPV4), MULTIHOP_NODE1_UPSTREAM_ID);
    let node2_upstream_source =
        render_canonical_ip_id(localhost_ip(Domain::IPV4), MULTIHOP_NODE2_REPLY_ID);
    assert_eq!(node1_upstream_local, node1_upstream_source);
    assert_ne!(node1_upstream_local, node2_upstream_source);
    let node3_listen = render_canonical_ip_id(MULTIHOP_NODE3_IP, MULTIHOP_NODE3_LISTEN_ID);
    let node3_reply = render_canonical_ip_id(MULTIHOP_NODE3_IP, MULTIHOP_NODE3_REPLY_ID);
    worker_flow::assert_flow_tuple(
        node2_worker,
        "listener_flow_inbound",
        &node1_upstream_source,
        &node2_listen,
    );
    worker_flow::assert_flow_tuple(
        node2_worker,
        "listener_flow_outbound",
        &node2_reply,
        &node1_upstream_source,
    );
    assert_eq!(
        worker_flow::worker_str(node2_worker, "upstream_remote_filter"),
        node3_listen
    );
    worker_flow::assert_flow_tuple(
        node2_worker,
        "upstream_flow_outbound",
        &node2_upstream_source,
        &node3_listen,
    );
    worker_flow::assert_flow_tuple(
        node2_worker,
        "upstream_flow_inbound",
        &node3_reply,
        &node2_upstream_source,
    );
    worker_flow::assert_flow_tuple(
        node3_worker,
        "listener_flow_inbound",
        &node2_upstream_source,
        &node3_listen,
    );
    worker_flow::assert_flow_tuple(
        node3_worker,
        "listener_flow_outbound",
        &node3_reply,
        &node2_upstream_source,
    );
}

#[test]
#[ignore = "privileged pure-RAW topology runs through the explicit capability runner"]
#[doc = "pkthere-release|raw-four-disjoint-ids|PLAT-RAW-ENDPOINT-ID-001|platform-reality|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|test_raw_icmp_independent_ids|-"]
fn test_raw_icmp_independent_ids() {
    assert!(
        pkthere_test_support::runtime_capability::production_raw_icmp_forwarding(),
        "RAW forwarding topology requires exact socket and topology capability evidence"
    );
    let _raw_icmp_guard = acquire_raw_icmp_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "raw_icmp_independent_ids",
    )
    .expect("acquire RAW ICMP independent-ID lock");

    let client_sock = bind_ipv4_client();
    let udp_up_server = spawn_udp_echo_server(Domain::IPV4).expect(IPV4_UPSTREAM_BIND_ERR);
    let udp_up_addr = udp_up_server.address();

    let local_ip = localhost_ip(Domain::IPV4);
    let client_source_id: u16 = 40000;
    let client_reply_id: u16 = 40001;
    let server_listen_id: u16 = 9999;
    let server_source_id: u16 = 7777;

    // One logical ICMP datagram connection with four distinct endpoint IDs:
    //   client:40000 -> server:9999  (source ID -> destination/listen ID)
    //   server:7777  -> client:40001 (source ID -> negotiated reply ID)
    // Source IDs identify the sender on every shimmed packet and drive flow
    // locking; reply IDs are only negotiated by session-control frames and then
    // used as the destination ID for reverse traffic.
    let mut node_b = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: render_icmp_arg(local_ip, server_listen_id),
        there: format!("UDP:{udp_up_addr}"),
        here_source_id: Some(server_source_id),
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(MULTIHOP_NODE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: DEBUG_TRACE_LOGS,
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });

    let mut node_a = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: render_icmp_arg(local_ip, server_listen_id),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: Some(client_source_id),
        there_reply_id: Some(client_reply_id),
        timeout_action: "exit",
        timeout_secs: Some(MULTIHOP_NODE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: DEBUG_TRACE_LOGS,
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });

    client_sock
        .connect(node_a.listen_addr)
        .expect("connect client to A");
    client_sock
        .set_read_timeout(Some(CLIENT_WAIT))
        .expect("set client read timeout");
    let payload = INDEPENDENT_IDS_PAYLOAD;
    client_sock.send(payload).expect("send payload");

    let mut buf = [0u8; 2048];
    let n = client_sock.recv(&mut buf).unwrap_or_else(|error| {
        panic!(
            "recv reply over ICMP connection with 4 disjoint IDs: {error}\n{}\n{}",
            node_a.diagnostic_snapshot(100),
            node_b.diagnostic_snapshot(100)
        )
    });
    assert_eq!(&buf[..n], payload);

    let stats_a = expect_session_stats_matching(
        &mut node_a,
        STATS_OBSERVATION_WAIT,
        "did not see stats for node A",
        |s| s["c2u_pkts"].as_u64().expect("missing c2u_pkts") >= 1,
    );
    let stats_b = expect_session_stats_matching(
        &mut node_b,
        STATS_OBSERVATION_WAIT,
        "did not see stats for node B",
        |s| s["c2u_pkts"].as_u64().expect("missing c2u_pkts") >= 1,
    );

    let client_source = render_canonical_ip_id(local_ip, client_source_id);
    let client_reply = render_canonical_ip_id(local_ip, client_reply_id);
    let server_listen = render_canonical_ip_id(local_ip, server_listen_id);
    let server_source = render_canonical_ip_id(local_ip, server_source_id);

    let worker_a = worker_flow::locked_worker_flow(&stats_a);
    assert_eq!(
        worker_flow::worker_str(worker_a, "upstream_local_filter"),
        client_reply
    );
    assert_eq!(
        worker_flow::worker_str(worker_a, "upstream_remote_filter"),
        server_listen
    );
    worker_flow::assert_flow_tuple(
        worker_a,
        "upstream_flow_outbound",
        &client_source,
        &server_listen,
    );
    worker_flow::assert_flow_tuple(
        worker_a,
        "upstream_flow_inbound",
        &server_source,
        &client_reply,
    );

    let worker_b = worker_flow::locked_worker_flow(&stats_b);
    assert_eq!(
        worker_flow::worker_str(worker_b, "listener_local_filter"),
        server_listen
    );
    worker_flow::assert_flow_tuple(
        worker_b,
        "listener_flow_inbound",
        &client_source,
        &server_listen,
    );
    worker_flow::assert_flow_tuple(
        worker_b,
        "listener_flow_outbound",
        &server_source,
        &client_reply,
    );
}

#[test]
#[ignore = "privileged pure-RAW topology runs through the explicit capability runner"]
#[doc = "pkthere-release|raw-wrong-source-id|PLAT-RAW-ADMISSION-001|platform-reality|pkthere|--test|icmp_integration|icmp-integration-test|capability-runtime|true|native-base|native|raw_icmp_locked_flow_rejects_wrong_source_id|-"]
fn raw_icmp_locked_flow_rejects_wrong_source_id() {
    assert!(
        pkthere_test_support::runtime_capability::production_raw_icmp_forwarding(),
        "RAW forwarding topology requires exact socket and topology capability evidence"
    );
    let _raw_icmp_guard = acquire_raw_icmp_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "raw_icmp_wrong_source_ip",
    )
    .expect("acquire RAW ICMP wrong-source lock");
    let client_legit = bind_ipv4_client();
    let client_stray = bind_ipv4_client();
    let udp_up_server = spawn_udp_echo_server(Domain::IPV4).expect(IPV4_UPSTREAM_BIND_ERR);
    let udp_up_addr = udp_up_server.address();
    let local_ip = localhost_ip(Domain::IPV4);

    // Wrong-source topology:
    //   legit:1111 -> target:4141, target replies to legit:1111
    //   stray:2222 -> target:4141
    // The first legit packet locks target's ICMP listener flow by source ID
    // 1111. A later frame with the same destination ID but source ID 2222 must
    // be rejected by admission even though the RAW listener is unconnected.
    let mut node_target = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: render_icmp_arg(local_ip, WRONG_PEER_TARGET_PORT_ID),
        there: format!("UDP:{udp_up_addr}"),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(WRONG_SOURCE_TEST_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &[],
        diagnostic_label: Some("target"),
        icmp_handshake_timeout_secs: None,
    });

    // node_legit forwards UDP -> ICMP target ID 4141, source/reply ID 1111.
    let node_legit = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: render_icmp_arg(local_ip, WRONG_PEER_TARGET_PORT_ID),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: Some(WRONG_PEER_LEGIT_PORT_ID),
        there_reply_id: Some(WRONG_PEER_LEGIT_PORT_ID),
        timeout_action: "exit",
        timeout_secs: Some(WRONG_SOURCE_TEST_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &[],
        diagnostic_label: Some("legit"),
        icmp_handshake_timeout_secs: None,
    });

    client_legit
        .connect(node_legit.listen_addr)
        .expect("connect legit client");

    let mut buf = [0u8; 2048];

    // 1. Establish lock on node_target with legit client (ID 1111)
    let n = recv_legitimate_echo_with_retry(
        &client_legit,
        LEGIT_PAYLOAD_1,
        &mut buf,
        "legit",
        "echo 1",
    )
    .unwrap_or_else(|error| {
        panic!(
            "{error}\nnode target:\n{}\nnode legit:\n{}",
            node_target.diagnostic_snapshot(80),
            node_legit.diagnostic_snapshot(80)
        )
    });
    assert_eq!(&buf[..n], LEGIT_PAYLOAD_1);

    wait_for_locked_client(&mut node_target, HARNESS_EVENT_WAIT).expect("node_target lock");

    // 2. Stop the legitimate RAW sender before starting the stray sender.
    // Windows protocol-zero capture is interface-global, so keeping both
    // senders alive would test capture contention rather than target admission.
    node_legit
        .finish(Instant::now() + CHILD_CLEANUP_WAIT)
        .expect("finish legitimate RAW sender");
    let node_stray = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: render_icmp_arg(local_ip, WRONG_PEER_TARGET_PORT_ID),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: Some(WRONG_PEER_STRAY_PORT_ID),
        there_reply_id: Some(WRONG_PEER_STRAY_PORT_ID),
        timeout_action: "exit",
        timeout_secs: Some(WRONG_SOURCE_TEST_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &[],
        diagnostic_label: Some("stray"),
        icmp_handshake_timeout_secs: None,
    });
    client_stray
        .connect(node_stray.listen_addr)
        .expect("connect stray client");
    send_until_session_stats_matching(
        &client_stray,
        ICMP_STRAY_PAYLOAD,
        &mut node_target,
        STATS_OBSERVATION_WAIT,
        "node_target did not account the injected wrong source",
        |stats| {
            stats["wrong_source_drops"]
                .as_u64()
                .expect("missing wrong_source_drops")
                >= 1
        },
    );

    assert!(
        node_target.is_running().expect("query target status"),
        "wrong-source traffic must not terminate the locked target"
    );
    node_stray
        .finish(Instant::now() + CHILD_CLEANUP_WAIT)
        .expect("finish stray RAW sender");
    node_target
        .finish(Instant::now() + CHILD_CLEANUP_WAIT)
        .expect("finish RAW admission target");
}
