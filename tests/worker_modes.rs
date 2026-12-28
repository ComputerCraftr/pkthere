use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, IcmpSyncReservePlanV1,
    IcmpSyncReserveRequestV1,
};
use pkthere_socket_policy::v1::{
    ProtocolPolicyIntent, SocketCreationPath, SocketRole, TimeoutAction,
    listener_worker_socket_policy, resolve_listener_socket_policy_with_protocol_intent,
};
use pkthere_test_support::authority_evidence::{
    IcmpRealtimeEvidence, parse_correlated_icmp_timing_diagnostics,
};
use pkthere_test_support::fixtures::MULTI_WORKER_CANDIDATE_PREFIX;
use pkthere_test_support::fixtures::{MULTI_WORKER_FOLLOWUP_PAYLOAD, MULTI_WORKER_SHARED_PAYLOAD};
use pkthere_test_support::forwarder::{
    ForwarderConfig, ForwarderSession, launch_forwarder_with_extra_args,
};
use pkthere_test_support::network::{
    UdpEchoServer, bind_udp_client, default_test_icmp_upstream_arg, localhost_addr,
    spawn_udp_multi_peer_echo_server, udp_listen_arg,
};
use pkthere_test_support::raw_icmp::acquire_icmp_dgram_session_lock;
use pkthere_test_support::runtime_asserts::{
    assert_recv_payload, expect_session_stats_matching, final_session_stats_json,
};
use pkthere_test_support::socket_reality::case::{
    ConnectionScenario, RealityCase, RealityOperation,
};
use pkthere_test_support::socket_reality::{diagnostic, verify};
use pkthere_test_support::timing::{
    CHILD_CLEANUP_WAIT, CLIENT_WAIT, DRAIN_WAIT, HARNESS_EVENT_WAIT,
    MULTI_WORKER_ICMP_SYNC_CLIENT_WAIT, MULTI_WORKER_PEER_HANDSHAKE_TIMEOUT,
    MULTI_WORKER_TIMEOUT_SECS, RAW_ICMP_LOCK_WAIT, TEST_POLL_INTERVAL,
};
use pkthere_wire::SupportedProtocol;
use socket2::{Domain, Type};
use std::collections::HashSet;
use std::env;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const WORKER_PAIRS: usize = 3;
const MULTI_WORKER_SYNC_PPS: u32 = pkthere_test_support::release_contract::worker_mode_sync_pps();
const FLOW_CANDIDATES: usize = 64;
const LOSSY_ICMP_PEER_ENV: &str = "PKTHERE_LOSSY_ICMP_PEER_IPV4";
const PEER_READY_PUBLICATION_CAPABILITY: &str =
    "icmp_peer_backed_multi_generation_ready_publication";

fn peer_reserve_plan() -> IcmpSyncReservePlanV1 {
    IcmpSyncReserveRequestV1::new(
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        MULTI_WORKER_PEER_HANDSHAKE_TIMEOUT,
    )
    .plan()
    .expect("peer-backed full-rate reserve contract")
}

#[derive(Clone, Copy)]
enum WorkerConnectionScenario {
    ProductionPolicy,
    ForcedUnconnectedDebug,
}

impl WorkerConnectionScenario {
    const fn debug_client_unconnected(self) -> bool {
        matches!(self, Self::ForcedUnconnectedDebug)
    }
}

#[test]
fn shared_flow_publishes_one_udp_flow_to_all_worker_pairs_ipv4_and_ipv6() {
    for family in [Domain::IPV4, Domain::IPV6] {
        run_shared_flow_case(family, SupportedProtocol::UDP);
    }
}

#[test]
#[ignore = "selected only after exact kernel flow-affinity reality"]
#[doc = "pkthere-release|native-udp-single-flow-distribution-semantic|FLOW-LANE-ADMISSION-001|capability-semantic|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|udp_kernel_flow_affinity_distribution"]
fn single_flow_production_policy_distributes_distinct_udp_flows_across_worker_pairs() {
    assert!(
        listener_worker_socket_policy(WORKER_PAIRS, true).supports_requested_distribution(),
        "selected platform must expose policy-authorized kernel flow affinity"
    );
    for family in [Domain::IPV4, Domain::IPV6] {
        run_single_flow_case(
            family,
            SupportedProtocol::UDP,
            WorkerConnectionScenario::ProductionPolicy,
        );
    }
}

#[test]
#[ignore = "selected only after exact kernel flow-affinity reality"]
#[doc = "pkthere-release|native-udp-single-flow-unconnected-semantic|FLOW-LANE-ADMISSION-001|capability-semantic|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|udp_kernel_flow_affinity_distribution"]
fn single_flow_forced_unconnected_debug_scenario_distributes_distinct_udp_flows() {
    assert!(
        listener_worker_socket_policy(WORKER_PAIRS, true).supports_requested_distribution(),
        "selected platform must expose policy-authorized kernel flow affinity"
    );
    for family in [Domain::IPV4, Domain::IPV6] {
        run_single_flow_case(
            family,
            SupportedProtocol::UDP,
            WorkerConnectionScenario::ForcedUnconnectedDebug,
        );
    }
}

#[test]
#[ignore = "runner-owned capability probe executes before peer-backed worker semantics"]
#[doc = "pkthere-release|native-icmp-peer-ready-publication-reality|ICMP-SESSION-RESERVE-CAPACITY-001|platform-reality|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|icmp_peer_backed_multi_generation_ready_publication"]
fn peer_backed_multi_generation_ready_publication_is_realized() {
    let Some(peer_endpoint) = env::var_os(LOSSY_ICMP_PEER_ENV) else {
        publish_peer_ready_unavailable();
        return;
    };
    let peer_endpoint = peer_endpoint
        .into_string()
        .expect("peer-backed fixture address must be UTF-8");
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "peer_backed_multi_generation_ready_publication_is_realized",
    )
    .expect("acquire ICMP DGRAM session lock for peer-backed capability probe");
    let client = bind_udp_client(Domain::IPV4).expect("bind peer-backed capability client");
    let (mut session, _upstream_echo) = launch_worker_forwarder_with_sync(
        Domain::IPV4,
        SupportedProtocol::ICMP,
        "shared-flow",
        Some(MULTI_WORKER_SYNC_PPS),
    );
    client
        .connect(session.listen_addr)
        .expect("connect peer-backed capability client");
    client
        .set_read_timeout(Some(MULTI_WORKER_ICMP_SYNC_CLIENT_WAIT))
        .expect("set peer-backed capability timeout");
    client
        .send(MULTI_WORKER_SHARED_PAYLOAD)
        .expect("send peer-backed capability payload");
    let mut reply = [0_u8; 2048];
    assert_recv_payload(
        &session,
        &client,
        MULTI_WORKER_SHARED_PAYLOAD,
        &mut reply,
        "peer-backed ready-publication capability",
    );
    let expected_target = peer_reserve_plan().default_ready_session_target() as u64;
    let stats = expect_session_stats_matching(
        &mut session,
        HARNESS_EVENT_WAIT,
        "peer-backed fixture did not publish a complete consumer-visible runway",
        |stats| {
            stats["worker_flows"].as_array().is_some_and(|flows| {
                flows.len() == WORKER_PAIRS
                    && flows.iter().all(|flow| {
                        flow["icmp_ready_session_target"].as_u64() == Some(expected_target)
                            && flow["icmp_transmit_ready_session_count"]
                                .as_u64()
                                .is_some_and(|ready| ready >= expected_target)
                            && flow["icmp_ready_session_publications"]
                                .as_u64()
                                .is_some_and(|published| published >= expected_target)
                            && flow["icmp_reserve_accounting_incomplete"].as_bool() == Some(false)
                            && flow["icmp_reserve_accounting_invariant_failure"].as_bool()
                                == Some(false)
                    })
            })
        },
    );
    assert_certified_peer_reserve_ready(strict_worker_flows(&stats));
    // A single echo can complete before the next worker's first slot.
    // Keep service live for a complete shared-owner rotation and demand a
    // distinct reply afterwards. Shutdown still validates every worker from
    // activation, including any misses during this interval.
    let rotation_ns =
        (WORKER_PAIRS as u64 * 1_000_000_000).div_ceil(u64::from(MULTI_WORKER_SYNC_PPS));
    thread::sleep(Duration::from_nanos(rotation_ns));
    client
        .send(MULTI_WORKER_FOLLOWUP_PAYLOAD)
        .expect("send post-rotation capability payload");
    assert_recv_payload(
        &session,
        &client,
        MULTI_WORKER_FOLLOWUP_PAYLOAD,
        &mut reply,
        "peer-backed ready-publication after worker rotation",
    );
    if let Err(error) = session.terminate(Instant::now() + CHILD_CLEANUP_WAIT) {
        panic!(
            "peer-backed ready-publication capability did not terminate cleanly: {error}\n{}",
            session.diagnostic_snapshot(80)
        );
    }
    let final_stats = final_session_stats_json(&session)
        .expect("peer-backed capability must publish terminal stats");
    assert_eq!(
        final_stats["stats_final_flush_incomplete"].as_bool(),
        Some(false),
        "peer-backed capability did not terminalize its final stats obligations"
    );
    assert_eq!(
        final_stats["stats_accounting_overflowed"].as_bool(),
        Some(false),
        "peer-backed capability overflowed stats accounting"
    );
    let final_flows = strict_worker_flows(&final_stats);
    assert_eq!(
        final_flows.len(),
        WORKER_PAIRS,
        "peer-backed capability lost worker finality evidence"
    );
    assert_certified_peer_reserve_ready(final_flows);
    assert!(
        final_flows.iter().all(|flow| {
            flow["icmp_reserve_accounting_incomplete"].as_bool() == Some(false)
                && flow["icmp_reserve_accounting_invariant_failure"].as_bool() == Some(false)
        }),
        "peer-backed capability terminal stats retained incomplete reserve evidence"
    );
    let realtime = parse_correlated_icmp_timing_diagnostics(
        &session.output_snapshot().stderr_lossy(),
        WORKER_PAIRS,
        u64::from(MULTI_WORKER_SYNC_PPS),
    )
    .expect("peer-backed capability overflowed or omitted realtime evidence");
    assert!(
        realtime
            .iter()
            .all(|record| record.counts.timing_evidence_overflow == 0),
        "peer-backed capability overflowed realtime evidence"
    );
    publish_peer_ready_executed(&stats, &final_stats, &realtime, &peer_endpoint);
}

fn publish_peer_ready_executed(
    stats: &serde_json::Value,
    final_stats: &serde_json::Value,
    realtime: &[IcmpRealtimeEvidence],
    peer_endpoint: &str,
) {
    eprintln!(
        "runtime-capability {}",
        serde_json::json!({
            "capability": PEER_READY_PUBLICATION_CAPABILITY,
            "terminal_result": {"kind": "ExecutedPass"},
            "execution_fingerprint": peer_ready_execution_fingerprint(
                stats,
                final_stats,
                realtime,
                peer_endpoint,
            ),
        })
    );
}

fn publish_peer_ready_unavailable() {
    eprintln!(
        "runtime-capability {}",
        serde_json::json!({
            "capability": PEER_READY_PUBLICATION_CAPABILITY,
            "terminal_result": {
                "kind": "Unavailable",
                "reason": "MissingFixture",
                "failed_stage": "peer-fixture-discovery",
            },
            "execution_fingerprint": peer_ready_unavailable_fingerprint(),
        })
    );
}

fn peer_ready_unavailable_fingerprint() -> serde_json::Value {
    serde_json::json!({
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "fixture_kind": "harness-owned-lossy-icmp-peer-ipv4",
        "probe": "consumer-visible-multi-generation-ready-publication-v1",
    })
}

fn peer_ready_execution_fingerprint(
    stats: &serde_json::Value,
    final_stats: &serde_json::Value,
    realtime: &[IcmpRealtimeEvidence],
    peer_endpoint: &str,
) -> serde_json::Value {
    let case = RealityCase {
        domain: Domain::IPV4,
        target_domain: None,
        protocol: SupportedProtocol::ICMP,
        socket_type: Type::DGRAM,
        socket_path: SocketCreationPath::Datagram,
        policy_role: SocketRole::Upstream,
        connection_scenario: ConnectionScenario::DirectConnected,
        operation: RealityOperation::IcmpDgramSharedId,
    };
    let exact_socket = verify::execution_fingerprint(case)
        .expect("peer-backed capability requires exact kernel/socket fingerprint");
    let mut fingerprint = diagnostic::execution_fingerprint_json(&exact_socket);
    let object = fingerprint
        .as_object_mut()
        .expect("socket fingerprint must be an object");
    object.insert("configured_peer".into(), peer_endpoint.into());
    object.insert("worker_pairs".into(), WORKER_PAIRS.into());
    object.insert(
        "observed_socket_topology".into(),
        strict_worker_flows(stats)
            .iter()
            .map(|flow| {
                serde_json::json!({
                    "flow_key": flow["flow_key"],
                    "listen_socket_evidence": flow["listen_socket_evidence"],
                    "upstream_socket_evidence": flow["upstream_socket_evidence"],
                    "upstream_local_filter": flow["upstream_local_filter"],
                    "upstream_remote_filter": flow["upstream_remote_filter"],
                })
            })
            .collect::<Vec<_>>()
            .into(),
    );
    object.insert(
        "timing_execution_domains".into(),
        realtime
            .iter()
            .map(|record| {
                serde_json::json!({
                    "worker": record.worker,
                    "execution_domain_identity": record.execution_domain.execution_domain_identity,
                    "execution_domain_classified": record.execution_domain.execution_domain_classified,
                    "kernel_identity": record.execution_domain.kernel_identity,
                    "architecture_identity": record.execution_domain.architecture_identity,
                    "clock_backend_identity": record.execution_domain.clock_backend_identity,
                    "cpu_affinity_identity": record.execution_domain.cpu_affinity_identity,
                    "scheduler_policy_identity": record.execution_domain.scheduler_policy_identity,
                    "virtualization_identity": record.execution_domain.virtualization_identity,
                    "ownership_topology_identity": record.execution_domain.ownership_topology_identity,
                    "wait_strategy_identity": record.execution_domain.wait_strategy_identity,
                    "timing_evidence_overflow": record.counts.timing_evidence_overflow,
                })
            })
            .collect::<Vec<_>>()
            .into(),
    );
    object.insert(
        "stats_final_flush_incomplete".into(),
        final_stats["stats_final_flush_incomplete"].clone(),
    );
    object.insert(
        "stats_accounting_overflowed".into(),
        final_stats["stats_accounting_overflowed"].clone(),
    );
    object.insert(
        "probe".into(),
        "consumer-visible-multi-generation-ready-publication-v1".into(),
    );
    fingerprint
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation reserve reality"]
#[doc = "pkthere-release|native-icmp-shared-handshake-semantic|ICMP-SESSION-RESERVE-CAPACITY-001|capability-semantic|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|icmp_peer_backed_multi_generation_ready_publication"]
fn shared_flow_shares_icmp_handshake_state_across_worker_pairs() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "shared_flow_shares_icmp_handshake_state_across_worker_pairs",
    )
    .expect("acquire ICMP DGRAM session lock");
    run_shared_flow_case(Domain::IPV4, SupportedProtocol::ICMP);
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation reserve reality"]
#[doc = "pkthere-release|native-icmp-shared-payload-slot-semantic|WORKER-PACKET-FINALITY-001|capability-semantic|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|icmp_peer_backed_multi_generation_ready_publication"]
fn shared_flow_icmp_sync_uses_one_cross_worker_payload_slot() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "shared_flow_icmp_sync_uses_one_cross_worker_payload_slot",
    )
    .expect("acquire ICMP DGRAM session lock");
    run_shared_flow_icmp_sync_supersession(
        &[MULTI_WORKER_SHARED_PAYLOAD, MULTI_WORKER_FOLLOWUP_PAYLOAD],
        "shared-flow ICMP synchronization",
    );
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation reserve reality"]
#[doc = "pkthere-release|native-icmp-shared-duplicate-burst-semantic|SYNC-CONTROL-DEDUP-001|capability-semantic|pkthere|--test|worker_modes|worker-modes-test|capability-runtime|true|native-base|native|icmp_peer_backed_multi_generation_ready_publication"]
fn shared_flow_icmp_sync_duplicate_burst_cannot_recycle_live_control_storage() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "shared_flow_icmp_sync_duplicate_burst_cannot_recycle_live_control_storage",
    )
    .expect("acquire ICMP DGRAM session lock");
    run_shared_flow_icmp_sync_supersession(
        &[
            MULTI_WORKER_SHARED_PAYLOAD,
            MULTI_WORKER_SHARED_PAYLOAD,
            MULTI_WORKER_SHARED_PAYLOAD,
            MULTI_WORKER_SHARED_PAYLOAD,
            MULTI_WORKER_FOLLOWUP_PAYLOAD,
            MULTI_WORKER_FOLLOWUP_PAYLOAD,
            MULTI_WORKER_FOLLOWUP_PAYLOAD,
            MULTI_WORKER_FOLLOWUP_PAYLOAD,
        ],
        "bursty shared-flow ICMP synchronization",
    );
}

fn run_shared_flow_icmp_sync_supersession(payloads: &[&[u8]], label: &str) {
    let client = bind_udp_client(Domain::IPV4).expect("bind synchronized shared-flow client");
    let (mut session, _upstream_echo) = launch_worker_forwarder_with_sync(
        Domain::IPV4,
        SupportedProtocol::ICMP,
        "shared-flow",
        Some(MULTI_WORKER_SYNC_PPS),
    );
    client
        .connect(session.listen_addr)
        .expect("connect synchronized shared-flow client");
    client
        .set_read_timeout(Some(MULTI_WORKER_ICMP_SYNC_CLIENT_WAIT))
        .expect("set synchronized shared-flow client timeout");
    for payload in payloads {
        client
            .send(payload)
            .expect("send synchronized shared-flow payload");
    }

    let mut buffer = [0_u8; 2048];
    let mut received = Vec::with_capacity(payloads.len());
    let first_len = client.recv(&mut buffer).unwrap_or_else(|error| {
        panic!(
            "{label}: first synchronized reply failed: {error}\n{}",
            session.diagnostic_snapshot(40)
        )
    });
    received.push(buffer[..first_len].to_vec());
    client
        .set_read_timeout(Some(DRAIN_WAIT))
        .expect("set synchronized shared-flow drain timeout");
    while received.len() < payloads.len() {
        match client.recv(&mut buffer) {
            Ok(received_len) => received.push(buffer[..received_len].to_vec()),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                break;
            }
            Err(error) => panic!(
                "{label}: synchronized reply drain failed: {error}\n{}",
                session.diagnostic_snapshot(40)
            ),
        }
    }
    assert!(
        received
            .iter()
            .all(|reply| payloads.contains(&reply.as_slice())),
        "{label}: synchronized reply was not one of the admitted payloads\n{}",
        session.diagnostic_snapshot(40)
    );
    assert_eq!(
        received.last().map(Vec::as_slice),
        Some(MULTI_WORKER_FOLLOWUP_PAYLOAD),
        "{label}: the newest admitted payload did not win supersession\n{}",
        session.diagnostic_snapshot(40)
    );
    let forwarded = received.len() as u64;

    let stats = expect_session_stats_matching(
        &mut session,
        HARNESS_EVENT_WAIT,
        "synchronized shared-flow payload was not accounted exactly once",
        |stats| {
            stats["locked_worker_pairs"].as_u64() == Some(WORKER_PAIRS as u64)
                && stats["c2u_pkts"].as_u64() == Some(forwarded)
                && stats["u2c_pkts"].as_u64() == Some(forwarded)
        },
    );
    let flows = strict_worker_flows(&stats);
    assert_eq!(flows.len(), WORKER_PAIRS);
    assert_certified_peer_reserve_ready(flows);
    finish_worker_forwarder(session, "synchronized shared-flow forwarder");
}

fn run_shared_flow_case(family: Domain, proto: SupportedProtocol) {
    let client = bind_udp_client(family).expect("bind shared-flow client");
    let client_addr = client.local_addr().expect("shared-flow client address");
    let (mut session, _upstream_echo) = launch_worker_forwarder(family, proto, "shared-flow");
    client
        .connect(session.listen_addr)
        .expect("connect shared-flow client");

    let mut buf = [0u8; 2048];
    for payload in [MULTI_WORKER_SHARED_PAYLOAD, MULTI_WORKER_FOLLOWUP_PAYLOAD] {
        client.send(payload).expect("send shared-flow payload");
        assert_recv_payload(
            &session,
            &client,
            payload,
            &mut buf,
            &format!("shared-flow {family:?} {}", proto.to_str()),
        );
    }

    let stats = expect_session_stats_matching(
        &mut session,
        HARNESS_EVENT_WAIT,
        "shared-flow workers did not publish one shared lock",
        |stats| {
            stats["locked_worker_pairs"].as_u64() == Some(WORKER_PAIRS as u64)
                && stats["c2u_pkts"].as_u64() == Some(2)
                && stats["u2c_pkts"].as_u64() == Some(2)
        },
    );
    let flows = strict_worker_flows(&stats);
    assert_worker_slots(flows);
    assert_eq!(flows.len(), WORKER_PAIRS);
    if proto == SupportedProtocol::ICMP {
        let upstream_local_identities = flows
            .iter()
            .map(|flow| {
                flow["upstream_local_filter"]
                    .as_str()
                    .expect("shared ICMP upstream local identity")
            })
            .collect::<HashSet<_>>();
        let upstream_remote_identities = flows
            .iter()
            .map(|flow| {
                flow["upstream_remote_filter"]
                    .as_str()
                    .expect("shared ICMP upstream remote identity")
            })
            .collect::<HashSet<_>>();
        assert_eq!(
            upstream_local_identities.len(),
            1,
            "shared-flow ICMP workers must publish one upstream local identity: {stats}"
        );
        assert_eq!(
            upstream_remote_identities.len(),
            1,
            "shared-flow ICMP workers must publish one upstream remote identity: {stats}"
        );
    }
    assert!(
        flows
            .iter()
            .all(|flow| flow["locked"].as_bool() == Some(true)),
        "shared-flow did not expose the lock through every worker pair: {stats}"
    );
    let listener_policy = resolve_listener_socket_policy_with_protocol_intent(
        ProtocolPolicyIntent::Udp,
        socket2::Type::DGRAM,
        TimeoutAction::Exit,
        false,
        family,
        listener_worker_socket_policy(WORKER_PAIRS, false),
    );
    let expected_connected_owner_count = usize::from(
        listener_policy
            .listener_lifecycle
            .expect("shared listener lifecycle")
            .connects_after_lock(),
    );
    assert_eq!(
        flows
            .iter()
            .filter(|flow| flow["listener_connected"].as_bool() == Some(true))
            .count(),
        expected_connected_owner_count,
        "shared-state listener owner count differs from independently resolved lifecycle: {stats}"
    );
    let expected_key = client_addr.to_string();
    let keys = flow_keys(flows);
    assert_eq!(keys, HashSet::from([expected_key.as_str()]));
    for flow in flows {
        let outbound = flow["listener_flow_outbound"]
            .as_str()
            .expect("shared listener outbound tuple");
        assert!(
            outbound.ends_with(&format!(" -> {client_addr}")),
            "shared worker published the wrong client tuple: {outbound}"
        );
    }
    finish_worker_forwarder(session, "shared-flow forwarder");
}

fn run_single_flow_case(
    family: Domain,
    proto: SupportedProtocol,
    connection_scenario: WorkerConnectionScenario,
) {
    let (mut session, _upstream_echo) =
        launch_worker_forwarder_for_scenario(family, proto, "single-flow", connection_scenario);
    let mut candidates = make_flow_candidates(family, session.listen_addr);
    for candidate in &candidates {
        candidate
            .socket
            .send(&candidate.payload)
            .expect("send single-flow candidate");
    }

    let active = collect_candidate_replies(&mut candidates, WORKER_PAIRS, &session);
    assert_eq!(
        active.len(),
        WORKER_PAIRS,
        "single-flow should accept exactly one flow per worker pair\n{}",
        session.diagnostic_snapshot(60)
    );

    for index in &active {
        let candidate = &candidates[*index];
        candidate
            .socket
            .set_nonblocking(false)
            .expect("restore active client blocking mode");
        candidate
            .socket
            .set_read_timeout(Some(CLIENT_WAIT))
            .expect("restore active client timeout");
        candidate
            .socket
            .send(MULTI_WORKER_FOLLOWUP_PAYLOAD)
            .expect("send single-flow follow-up");
        let mut buf = [0u8; 2048];
        assert_recv_payload(
            &session,
            &candidate.socket,
            MULTI_WORKER_FOLLOWUP_PAYLOAD,
            &mut buf,
            &format!("single-flow {family:?} {}", proto.to_str()),
        );
    }

    let expected_packets = (WORKER_PAIRS * 2) as u64;
    let stats = expect_session_stats_matching(
        &mut session,
        HARNESS_EVENT_WAIT,
        "single-flow workers did not retain independent locks",
        |stats| {
            stats["locked_worker_pairs"].as_u64() == Some(WORKER_PAIRS as u64)
                && stats["c2u_pkts"].as_u64() == Some(expected_packets)
                && stats["u2c_pkts"].as_u64() == Some(expected_packets)
        },
    );
    let flows = strict_worker_flows(&stats);
    assert_worker_slots(flows);
    assert_eq!(flows.len(), WORKER_PAIRS);
    assert!(
        flows
            .iter()
            .all(|flow| flow["locked"].as_bool() == Some(true)),
        "single-flow did not lock every worker pair: {stats}"
    );
    assert_eq!(
        flow_keys(flows).len(),
        WORKER_PAIRS,
        "single-flow worker pairs must retain distinct flow state: {stats}"
    );
    let active_addrs = active
        .iter()
        .map(|index| candidates[*index].local_addr.to_string())
        .collect::<HashSet<_>>();
    assert_eq!(
        flow_keys(flows),
        active_addrs.iter().map(String::as_str).collect()
    );
    finish_worker_forwarder(session, "single-flow forwarder");
}

fn finish_worker_forwarder(mut session: ForwarderSession, context: &str) {
    if let Err(error) = session.terminate(Instant::now() + CHILD_CLEANUP_WAIT) {
        panic!(
            "failed to terminate and reap {context}: {error}\n{}",
            session.diagnostic_snapshot(80)
        );
    }
}

fn launch_worker_forwarder(
    family: Domain,
    proto: SupportedProtocol,
    worker_flow_mode: &str,
) -> (ForwarderSession, Option<UdpEchoServer>) {
    launch_worker_forwarder_for_scenario(
        family,
        proto,
        worker_flow_mode,
        WorkerConnectionScenario::ProductionPolicy,
    )
}

fn launch_worker_forwarder_for_scenario(
    family: Domain,
    proto: SupportedProtocol,
    worker_flow_mode: &str,
    connection_scenario: WorkerConnectionScenario,
) -> (ForwarderSession, Option<UdpEchoServer>) {
    launch_worker_forwarder_with_sync_and_scenario(
        family,
        proto,
        worker_flow_mode,
        None,
        connection_scenario,
    )
}

fn launch_worker_forwarder_with_sync(
    family: Domain,
    proto: SupportedProtocol,
    worker_flow_mode: &str,
    icmp_sync_pps: Option<u32>,
) -> (ForwarderSession, Option<UdpEchoServer>) {
    launch_worker_forwarder_with_sync_and_scenario(
        family,
        proto,
        worker_flow_mode,
        icmp_sync_pps,
        WorkerConnectionScenario::ProductionPolicy,
    )
}

fn launch_worker_forwarder_with_sync_and_scenario(
    family: Domain,
    proto: SupportedProtocol,
    worker_flow_mode: &str,
    icmp_sync_pps: Option<u32>,
    connection_scenario: WorkerConnectionScenario,
) -> (ForwarderSession, Option<UdpEchoServer>) {
    let peer_backed_icmp = (proto == SupportedProtocol::ICMP)
        .then(|| {
            env::var(LOSSY_ICMP_PEER_ENV).unwrap_or_else(|_| {
                panic!(
                    "peer-backed worker-mode ICMP evidence requires the harness-owned \
                     {LOSSY_ICMP_PEER_ENV}; kernel self-echo cannot publish a reserve"
                )
            })
        })
        .map(|address| {
            address
                .parse::<IpAddr>()
                .unwrap_or_else(|error| panic!("invalid {LOSSY_ICMP_PEER_ENV}: {error}"))
        });
    let (there, upstream_echo) = if proto == SupportedProtocol::ICMP {
        (
            default_test_icmp_upstream_arg(
                peer_backed_icmp.unwrap_or_else(|| localhost_addr(family, 0).ip()),
            ),
            None,
        )
    } else {
        let server = spawn_udp_multi_peer_echo_server(family).expect("spawn multi-peer UDP echo");
        (format!("UDP:{}", server.address()), Some(server))
    };
    let mut extra_args = vec![
        "--workers".to_string(),
        WORKER_PAIRS.to_string(),
        "--worker-flow-mode".to_string(),
        worker_flow_mode.to_string(),
    ];
    if peer_backed_icmp.is_some() && icmp_sync_pps.is_some() {
        let reserve = peer_reserve_plan();
        // This functional supersession case admits packets before startup's
        // complete reserve exists. Its explicit freshness window covers one
        // end-to-end publication gap for every sequential ready generation,
        // not just one candidate's handshake timer. Runtime expiry tests use
        // their own short windows; the independent release timing gate is
        // unchanged.
        let startup_retention = reserve
            .ready_publication_gap_max
            .checked_mul(u32::try_from(reserve.required_ready_sessions).expect("reserve count"))
            .expect("bounded initial reserve retention");
        assert!(startup_retention < MULTI_WORKER_ICMP_SYNC_CLIENT_WAIT);
        extra_args.extend([
            "--buffered-datagram-freshness-ms".to_string(),
            startup_retention.as_millis().to_string(),
        ]);
    }
    let session = launch_forwarder_with_extra_args(
        ForwarderConfig {
            debug_client_unconnected: connection_scenario.debug_client_unconnected(),
            debug_upstream_unconnected: false,
            // The harness peer publishes real negotiation ACKs but uses the
            // Linux ping-socket's reflected ICMP header ID, matching the
            // certified stress peer's explicit debug transport policy.
            debug_icmp_kernel_echo_self_handshake: proto == SupportedProtocol::ICMP,
            debug_force_raw_icmp_wildcard_upstream: false,
            here: udp_listen_arg(localhost_addr(family, 0)),
            there,
            here_source_id: None,
            here_reply_id: None,
            there_source_id: None,
            there_reply_id: None,
            timeout_action: "exit",
            timeout_secs: Some(MULTI_WORKER_TIMEOUT_SECS),
            max_payload: None,
            fast_stats: true,
            stats_interval_mins: None,
            icmp_sync_pps,
            debug_logs: &["drops", "handshake", "sockets"],
            diagnostic_label: Some("multi-worker forwarder"),
            icmp_handshake_timeout_secs: peer_backed_icmp
                .map(|_| MULTI_WORKER_PEER_HANDSHAKE_TIMEOUT.as_secs()),
        },
        &extra_args,
    );
    if peer_backed_icmp.is_some() {
        let arguments = session.command_arguments();
        assert!(
            arguments
                .windows(2)
                .any(|pair| pair == ["--icmp-handshake-timeout-secs", "1"]),
            "peer-backed worker evidence must derive its reserve from the certified one-second timeout: {arguments:?}"
        );
        assert!(
            !arguments
                .iter()
                .any(|argument| argument == "--icmp-session-pool-size"),
            "worker evidence must exercise automatic reserve derivation: {arguments:?}"
        );
    }
    (session, upstream_echo)
}

fn assert_certified_peer_reserve_ready(flows: &[serde_json::Value]) {
    for flow in flows {
        let target = flow["icmp_ready_session_target"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!("peer-backed ready-session target missing from flow: {flow}")
            });
        let ready = flow["icmp_transmit_ready_session_count"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!("peer-backed transmit-ready count missing from flow: {flow}")
            });
        let publications = flow["icmp_ready_session_publications"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!("peer-backed ready-session publications missing from flow: {flow}")
            });
        assert_eq!(
            target,
            peer_reserve_plan().default_ready_session_target() as u64,
            "ready target must match the full per-owner rate contract"
        );
        assert!(
            ready >= target,
            "synchronized data escaped before the complete transmit runway was ready: {flow}"
        );
        assert!(
            publications >= target,
            "ready-session evidence does not cover the derived runway: {flow}"
        );
        assert_eq!(
            flow["icmp_pool_empty_stalls"].as_u64(),
            Some(0),
            "peer-backed worker evidence drained its transmit reserve: {flow}"
        );
        assert_eq!(
            flow["icmp_unready_session_handoffs"].as_u64(),
            Some(0),
            "peer-backed worker evidence attempted an unready handoff: {flow}"
        );
    }
}

struct FlowCandidate {
    socket: UdpSocket,
    local_addr: SocketAddr,
    payload: Vec<u8>,
}

fn make_flow_candidates(family: Domain, destination: SocketAddr) -> Vec<FlowCandidate> {
    (0..FLOW_CANDIDATES)
        .map(|index| {
            let socket = bind_udp_client(family).expect("bind single-flow candidate");
            socket
                .connect(destination)
                .expect("connect single-flow candidate");
            socket
                .set_nonblocking(true)
                .expect("set single-flow candidate nonblocking");
            let local_addr = socket.local_addr().expect("candidate local address");
            let mut payload = MULTI_WORKER_CANDIDATE_PREFIX.to_vec();
            payload.extend_from_slice(index.to_string().as_bytes());
            FlowCandidate {
                socket,
                local_addr,
                payload,
            }
        })
        .collect()
}

fn collect_candidate_replies(
    candidates: &mut [FlowCandidate],
    expected: usize,
    session: &ForwarderSession,
) -> Vec<usize> {
    let deadline = Instant::now() + HARNESS_EVENT_WAIT;
    let mut active = Vec::new();
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline && active.len() < expected {
        for (index, candidate) in candidates.iter().enumerate() {
            if active.contains(&index) {
                continue;
            }
            match candidate.socket.recv(&mut buf) {
                Ok(n) => {
                    assert_eq!(
                        &buf[..n],
                        candidate.payload,
                        "candidate received another flow's payload\n{}",
                        session.diagnostic_snapshot(40)
                    );
                    active.push(index);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::ConnectionRefused
                    ) => {}
                Err(error) => panic!(
                    "receive single-flow candidate reply: {error}\n{}",
                    session.diagnostic_snapshot(40)
                ),
            }
        }
        thread::sleep(TEST_POLL_INTERVAL);
    }
    active
}

fn strict_worker_flows(stats: &serde_json::Value) -> &[serde_json::Value] {
    stats["worker_flows"]
        .as_array()
        .expect("stats worker_flows array")
}

fn assert_worker_slots(flows: &[serde_json::Value]) {
    let listener_slots = flows
        .iter()
        .map(|flow| {
            flow["listen_socket_evidence"]["socket_slot"]
                .as_u64()
                .expect("listener socket slot")
        })
        .collect::<HashSet<_>>();
    let upstream_slots = flows
        .iter()
        .map(|flow| {
            flow["upstream_socket_evidence"]["socket_slot"]
                .as_u64()
                .expect("upstream socket slot")
        })
        .collect::<HashSet<_>>();
    let expected = (0..WORKER_PAIRS as u64).collect::<HashSet<_>>();
    assert_eq!(listener_slots, expected);
    assert_eq!(upstream_slots, expected);
}

fn flow_keys(flows: &[serde_json::Value]) -> HashSet<&str> {
    flows
        .iter()
        .map(|flow| flow["flow_key"].as_str().expect("locked worker flow key"))
        .collect()
}
