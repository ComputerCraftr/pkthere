use crate::stress::icmp_certification::{assert_icmp_reserve_safety, icmp_load_burst_per_quantum};
use pkthere_test_support::authority_evidence::{
    require_complete_worker_authority_evidence, require_saturated_worker_authority_evidence,
};
use pkthere_test_support::forwarder::{
    ForwarderConfig, ForwarderSession, launch_forwarder, launch_forwarder_with_extra_args,
};
use pkthere_test_support::matrix::spawn_required_upstream_echo;
use pkthere_test_support::network::{
    bind_udp_client, default_test_icmp_upstream_arg, localhost_addr,
    spawn_udp_multi_peer_echo_server, udp_listen_arg,
};
use pkthere_test_support::runtime_asserts::{
    expect_session_stats_json, expect_session_stats_matching, final_session_stats_json,
};
use pkthere_test_support::timing::{
    DEFAULT_TEST_IDLE_TIMEOUT, DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT,
    DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT, DISTRIBUTED_ICMP_ROLLOVER_DURATION,
    DISTRIBUTED_ICMP_SEND_PAUSE, DISTRIBUTED_STRESS_DURATION, DISTRIBUTED_STRESS_IDLE_TIMEOUT,
    HARNESS_EVENT_WAIT, ICMP_AUTHORITY_STRESS_ABSOLUTE_DEADLINE, RETRY_RECEIVE_WAIT,
    STATS_OBSERVATION_WAIT, STRESS_DRAIN_WAIT, STRESS_FORWARDER_IDLE_TIMEOUT, STRESS_SEND_PAUSE,
    STRESS_STALL_KEEPALIVE_INTERVAL, STRESS_STALL_POLL_INTERVAL, STRESS_TEST_DURATION,
    TEST_RETRY_INTERVAL,
};
use pkthere_wire::SupportedProtocol;

use socket2::Domain;
use std::collections::HashSet;
use std::env;
use std::io;
use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

mod stress {
    use super::{LOSSY_ICMP_PEER_ENV, run_distributed_icmp_load};
    pub(super) mod icmp_certification;
}

const STRESS_SEND_BURST_PACKETS: u64 = 8;
const STRESS_MAX_IN_FLIGHT_PACKETS: u64 = 32;
const AUTHORITY_STRESS_DEBUG_LOGS: &[&str] = &["sockets", "handshake", "packet-dump"];
const DISTRIBUTED_STRESS_CANDIDATES: usize = 128;
const DISTRIBUTED_STRESS_MAX_LOAD_RATIO: u64 = 4;
const DISTRIBUTED_STRESS_WORKER_PAIRS: usize = 8;
const DISTRIBUTED_ICMP_SEQUENCE_SPACES: u64 = 3;
const DISTRIBUTED_ICMP_REQUIRED_HANDOFFS: u64 = DISTRIBUTED_ICMP_SEQUENCE_SPACES - 1;
const DISTRIBUTED_ICMP_MIN_USER_REPLIES_PER_WORKER: u64 = 1_024;
// This portable semantic owner deliberately exercises the shared non-certifying
// rate. The independent Linux-musl timing owner uses the same release contract.
const DISTRIBUTED_ICMP_MIN_AGGREGATE_PPS: u64 =
    pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 as u64;
const DISTRIBUTED_ICMP_REALTIME_PPS: Option<u32> =
    Some(pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1);
const LOSSY_ICMP_PEER_ENV: &str = "PKTHERE_LOSSY_ICMP_PEER_IPV4";
fn discover_distributed_candidates(
    session: &mut ForwarderSession,
    protocol_name: &str,
) -> (Vec<(UdpSocket, Vec<u8>)>, HashSet<usize>) {
    let candidates = (0..DISTRIBUTED_STRESS_CANDIDATES)
        .map(|index| {
            let socket = bind_udp_client(Domain::IPV4).expect("bind distributed client");
            socket
                .connect(session.listen_addr)
                .expect("connect distributed client");
            socket
                .set_nonblocking(true)
                .expect("set distributed client nonblocking");
            let payload =
                format!("distributed-{protocol_name}-authority-stress-{index}").into_bytes();
            socket.send(&payload).expect("send distribution candidate");
            (socket, payload)
        })
        .collect::<Vec<_>>();
    // The forwarding reply is deliberately cadence-gated and therefore is
    // not worker-selection evidence. Select the exact eight client sockets
    // named by the coherent runtime topology snapshot; the later load phase
    // independently requires every selected flow to forward its reply floor.
    let stats = expect_session_stats_matching(
        session,
        HARNESS_EVENT_WAIT,
        "distributed stress did not publish every locked worker flow",
        |stats| {
            stats["locked_worker_pairs"].as_u64() == Some(DISTRIBUTED_STRESS_WORKER_PAIRS as u64)
                && stats["worker_flows"]
                    .as_array()
                    .is_some_and(|flows| flows.len() == DISTRIBUTED_STRESS_WORKER_PAIRS)
        },
    );
    let locked_addresses = stats["worker_flows"]
        .as_array()
        .expect("distributed worker flow array")
        .iter()
        .map(|flow| {
            flow["flow_key"]
                .as_str()
                .expect("distributed worker flow key")
                .parse::<std::net::SocketAddr>()
                .expect("distributed worker flow socket address")
        })
        .collect::<HashSet<_>>();
    let active = candidates
        .iter()
        .enumerate()
        .filter_map(|(index, (socket, _))| {
            locked_addresses
                .contains(
                    &socket
                        .local_addr()
                        .expect("distributed client local address"),
                )
                .then_some(index)
        })
        .collect::<HashSet<_>>();
    assert_eq!(
        active.len(),
        DISTRIBUTED_STRESS_WORKER_PAIRS,
        "{protocol_name} topology snapshot did not identify every locked worker client\n{}",
        session.diagnostic_snapshot(80)
    );
    (candidates, active)
}

fn collect_distributed_worker_results(
    workers: Vec<thread::JoinHandle<io::Result<DistributedWorkerResult>>>,
    session: &ForwarderSession,
    protocol_name: &str,
) -> Vec<DistributedWorkerResult> {
    let mut total_replies = 0_u64;
    let mut loaded_flow_keys = HashSet::new();
    let mut counts = Vec::with_capacity(DISTRIBUTED_STRESS_WORKER_PAIRS);
    for worker in workers {
        let result = worker
            .join()
            .expect("distributed stress client thread panicked")
            .unwrap_or_else(|error| {
                panic!(
                    "distributed {protocol_name} stress client failed: {error}\n{}",
                    session.diagnostic_snapshot(120)
                )
            });
        let flow_key = &result.flow_key;
        let replies = result.replies;
        let required_replies = if protocol_name == SupportedProtocol::ICMP.to_str() {
            DISTRIBUTED_ICMP_MIN_USER_REPLIES_PER_WORKER
        } else {
            100
        };
        assert!(
            replies >= required_replies,
            "distributed {protocol_name} worker flow {flow_key} did not reach its per-flow load target: {replies} of {required_replies} replies"
        );
        assert!(
            loaded_flow_keys.insert(flow_key.clone()),
            "distributed stress selected one flow more than once"
        );
        counts.push(result);
        total_replies = total_replies.saturating_add(replies);
    }
    assert_eq!(loaded_flow_keys.len(), DISTRIBUTED_STRESS_WORKER_PAIRS);
    assert!(
        total_replies >= (DISTRIBUTED_STRESS_WORKER_PAIRS as u64) * 100,
        "distributed {protocol_name} stress forwarded too few replies: {total_replies}"
    );
    counts
}

struct DistributedLoad {
    workers: Vec<thread::JoinHandle<io::Result<DistributedWorkerResult>>>,
    progress: Vec<Arc<AtomicU64>>,
    stop: Arc<AtomicBool>,
}

struct DistributedWorkerResult {
    flow_key: String,
    replies: u64,
    socket: UdpSocket,
}

fn verify_distributed_load_balance_and_rate(
    protocol: SupportedProtocol,
    protocol_name: &str,
    worker_results: &[DistributedWorkerResult],
    elapsed: Duration,
) {
    let total_packets = worker_results
        .iter()
        .map(|result| u128::from(result.replies))
        .sum::<u128>();
    let aggregate_pps = total_packets
        .saturating_mul(1_000_000_000)
        .checked_div(elapsed.as_nanos().max(1))
        .unwrap_or(0);
    if protocol == SupportedProtocol::ICMP {
        assert!(
            aggregate_pps >= u128::from(DISTRIBUTED_ICMP_MIN_AGGREGATE_PPS),
            "distributed ICMP steady-state performance regressed: {total_packets} replies in {elapsed:?} is {aggregate_pps} pps, below the {DISTRIBUTED_ICMP_MIN_AGGREGATE_PPS} pps V1 floor"
        );
    }
    let min_packets = worker_results
        .iter()
        .map(|result| result.replies)
        .min()
        .expect("distributed stress requires worker packet counts");
    let max_packets = worker_results
        .iter()
        .map(|result| result.replies)
        .max()
        .expect("distributed stress requires worker packet counts");
    assert!(
        max_packets <= min_packets.saturating_mul(DISTRIBUTED_STRESS_MAX_LOAD_RATIO),
        "distributed {protocol_name} worker load exceeded the {DISTRIBUTED_STRESS_MAX_LOAD_RATIO}:1 sanity bound: {:?}",
        worker_results
            .iter()
            .map(|result| (&result.flow_key, result.replies))
            .collect::<Vec<_>>()
    );
}

fn spawn_distributed_load(
    candidates: Vec<(UdpSocket, Vec<u8>)>,
    active: &HashSet<usize>,
    protocol: SupportedProtocol,
    deadline: Instant,
) -> DistributedLoad {
    let stop = Arc::new(AtomicBool::new(false));
    let mut progress = Vec::with_capacity(DISTRIBUTED_STRESS_WORKER_PAIRS);
    let workers = candidates
        .into_iter()
        .enumerate()
        .filter(|(index, _)| active.contains(index))
        .map(|(_, (socket, payload))| {
            let worker_progress = Arc::new(AtomicU64::new(0));
            progress.push(Arc::clone(&worker_progress));
            let worker_stop = Arc::clone(&stop);
            thread::spawn(move || -> io::Result<DistributedWorkerResult> {
                let flow_key = socket.local_addr()?.to_string();
                if protocol == SupportedProtocol::ICMP {
                    return run_distributed_icmp_load(
                        socket,
                        DISTRIBUTED_ICMP_REALTIME_PPS.expect("semantic ICMP load contract"),
                        payload,
                        flow_key,
                        deadline,
                        worker_progress,
                        worker_stop,
                    );
                }
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(RETRY_RECEIVE_WAIT))?;
                let mut replies = 0_u64;
                let mut reply = [0_u8; 256];
                while Instant::now() < deadline {
                    socket.send(&payload)?;
                    match socket.recv(&mut reply) {
                        Ok(length) => {
                            if reply[..length] != payload {
                                return Err(io::Error::other(
                                    "distributed worker received another flow's payload",
                                ));
                            }
                            replies = replies.saturating_add(1);
                            worker_progress.store(replies, Ordering::Release);
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok(DistributedWorkerResult {
                    flow_key,
                    replies,
                    socket,
                })
            })
        })
        .collect();
    DistributedLoad {
        workers,
        progress,
        stop,
    }
}

fn stress_send_burst(sent: u64, received: u64, now: Instant, next_keepalive: Instant) -> u64 {
    let in_flight = sent.saturating_sub(received);
    let available = STRESS_MAX_IN_FLIGHT_PACKETS.saturating_sub(in_flight);
    if available == 0 {
        if now >= next_keepalive { 1 } else { 0 }
    } else {
        available.min(STRESS_SEND_BURST_PACKETS)
    }
}

#[test]
#[ignore = "long-running release stress owner; invoked exactly by native release-stress CI"]
#[doc = "pkthere-release|native-worker-pair-authority-stress|HOTPATH-DIRECTION-001|production-core|pkthere|--test|stress|stress-test|portable-native|true|native-base|native|stress_test_ipv4|-"]
fn stress_test_ipv4() {
    for &proto in pkthere_test_support::runtime_capability::enabled_forward_protocols() {
        stress_test_ipv4_case(proto);
    }
}

#[test]
#[ignore = "Alpine release-stress owner for sustained multi-socket UDP worker distribution"]
#[doc = "pkthere-release|alpine-multi-worker-udp-authority-stress|HOTPATH-DIRECTION-001|production-core|pkthere|--test|stress|stress-test|linux-musl-certification|true|alpine-musl|native|stress_multi_worker_distributed_udp_ipv4|-"]
fn stress_multi_worker_distributed_udp_ipv4() {
    stress_multi_worker_distributed_ipv4(SupportedProtocol::UDP);
}

#[test]
#[ignore = "Alpine release-stress owner for sustained multi-socket ICMP worker distribution"]
#[doc = "pkthere-release|alpine-multi-worker-icmp-authority-stress|HOTPATH-DIRECTION-001|production-core|pkthere|--test|stress|stress-test|linux-musl-certification|true|alpine-musl|native|stress_multi_worker_distributed_icmp_ipv4|icmp_peer_lossy_reserve"]
fn stress_multi_worker_distributed_icmp_ipv4() {
    stress_multi_worker_distributed_ipv4(SupportedProtocol::ICMP);
}

fn stress_multi_worker_distributed_ipv4(protocol: SupportedProtocol) {
    let distribution = pkthere_socket_policy::v1::listener_worker_socket_policy(
        DISTRIBUTED_STRESS_WORKER_PAIRS,
        true,
    );
    assert!(
        distribution.supports_requested_distribution(),
        "the explicitly selected distributed stress owner requires policy-authorized kernel flow affinity"
    );
    let lossy_icmp_peer = (protocol == SupportedProtocol::ICMP)
        .then(|| env::var(LOSSY_ICMP_PEER_ENV).ok())
        .flatten()
        .map(|address| {
            address
                .parse::<IpAddr>()
                .unwrap_or_else(|error| panic!("invalid {LOSSY_ICMP_PEER_ENV}: {error}"))
        });
    let (there, _upstream) = match protocol {
        SupportedProtocol::UDP => {
            let upstream =
                spawn_udp_multi_peer_echo_server(Domain::IPV4).expect("spawn distributed UDP echo");
            (format!("UDP:{}", upstream.address()), Some(upstream))
        }
        SupportedProtocol::ICMP => (
            default_test_icmp_upstream_arg(
                lossy_icmp_peer.unwrap_or_else(|| localhost_addr(Domain::IPV4, 0).ip()),
            ),
            None,
        ),
    };
    let protocol_name = protocol.to_str();
    let idle_timeout = if lossy_icmp_peer.is_some() {
        DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT
    } else {
        DISTRIBUTED_STRESS_IDLE_TIMEOUT
    };
    let extra_args = vec![
        "--workers".to_string(),
        DISTRIBUTED_STRESS_WORKER_PAIRS.to_string(),
        "--worker-flow-mode".to_string(),
        "single-flow".to_string(),
    ];
    let mut session = launch_forwarder_with_extra_args(
        ForwarderConfig {
            debug_client_unconnected: false,
            debug_upstream_unconnected: false,
            debug_icmp_kernel_echo_self_handshake: protocol == SupportedProtocol::ICMP,
            debug_force_raw_icmp_wildcard_upstream: false,
            here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
            there,
            here_source_id: None,
            here_reply_id: None,
            there_source_id: None,
            there_reply_id: None,
            timeout_action: "exit",
            timeout_secs: Some(idle_timeout.as_secs()),
            max_payload: None,
            fast_stats: true,
            stats_interval_mins: Some(1),
            icmp_sync_pps: (protocol == SupportedProtocol::ICMP)
                .then_some(DISTRIBUTED_ICMP_REALTIME_PPS)
                .flatten(),
            debug_logs: AUTHORITY_STRESS_DEBUG_LOGS,
            diagnostic_label: Some(match protocol {
                SupportedProtocol::UDP => "distributed UDP authority stress",
                SupportedProtocol::ICMP => "distributed ICMP authority stress",
            }),
            icmp_handshake_timeout_secs: lossy_icmp_peer
                .map(|_| DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT.as_secs()),
        },
        &extra_args,
    );

    let (candidates, active) = discover_distributed_candidates(&mut session, protocol_name);

    let stress_duration = if protocol == SupportedProtocol::ICMP {
        DISTRIBUTED_ICMP_ROLLOVER_DURATION
    } else {
        DISTRIBUTED_STRESS_DURATION
    };
    let load_started = Instant::now();
    let stress_deadline = load_started + stress_duration;
    let DistributedLoad {
        workers,
        progress: worker_progress,
        stop: stop_icmp_load,
    } = spawn_distributed_load(candidates, &active, protocol, stress_deadline);
    let _live_stats = expect_session_stats_matching(
        &mut session,
        idle_timeout,
        "distributed stress did not publish all live worker locks",
        |stats| {
            stats["locked_worker_pairs"].as_u64() == Some(DISTRIBUTED_STRESS_WORKER_PAIRS as u64)
        },
    );
    let live_icmp_stats = (protocol == SupportedProtocol::ICMP).then(|| {
        let stats =
            expect_session_stats_matching(
                &mut session,
                stress_deadline.saturating_duration_since(Instant::now()),
                "distributed ICMP stress omitted current lossy-rollover evidence",
                |stats| {
                    stats["worker_flows"].as_array().is_some_and(|flows| {
                        flows.len() == DISTRIBUTED_STRESS_WORKER_PAIRS
                            && flows.iter().all(|flow| {
                                flow["icmp_normal_session_handoffs"].as_u64().is_some_and(
                                    |handoffs| handoffs >= DISTRIBUTED_ICMP_REQUIRED_HANDOFFS,
                                )
                            })
                            && worker_progress.iter().all(|progress| {
                                progress.load(Ordering::Acquire)
                                    >= DISTRIBUTED_ICMP_MIN_USER_REPLIES_PER_WORKER
                            })
                    })
                },
            );
        stop_icmp_load.store(true, Ordering::Release);
        stats
    });
    // Keep every connected client socket alive until the forwarder has completed
    // its own idle shutdown. Closing a peer first can legitimately enqueue a
    // connected-UDP error and would turn harness teardown into serving-error
    // evidence for the application under test.
    let worker_results = collect_distributed_worker_results(workers, &session, protocol_name);
    let elapsed = load_started.elapsed();
    verify_distributed_load_balance_and_rate(protocol, protocol_name, &worker_results, elapsed);
    let stats = live_icmp_stats.unwrap_or_else(|| {
        expect_session_stats_json(
            &mut session,
            STATS_OBSERVATION_WAIT,
            "distributed stress omitted its final live-flow stats",
        )
    });

    session
        .wait_for_exit_success(idle_timeout + HARNESS_EVENT_WAIT)
        .expect("distributed stress forwarder exit");
    for result in worker_results.iter() {
        result
            .socket
            .local_addr()
            .expect("retained distributed client socket remains owned through forwarder exit");
    }
    let audit_output = session.output_snapshot();
    let authority = if protocol == SupportedProtocol::ICMP {
        require_complete_worker_authority_evidence(
            &audit_output.stderr_lossy(),
            DISTRIBUTED_STRESS_WORKER_PAIRS,
            DISTRIBUTED_STRESS_MAX_LOAD_RATIO,
        )
    } else {
        require_saturated_worker_authority_evidence(
            &audit_output.stderr_lossy(),
            DISTRIBUTED_STRESS_WORKER_PAIRS,
            DISTRIBUTED_STRESS_MAX_LOAD_RATIO,
        )
    };
    authority.unwrap_or_else(|error| {
        panic!(
            "distributed {protocol_name} authority evidence failed: {error}\n{}",
            session.diagnostic_snapshot(100)
        )
    });
    let flows = stats["worker_flows"]
        .as_array()
        .expect("distributed stress worker flow array");
    if protocol == SupportedProtocol::ICMP {
        let handshake_timeout = if lossy_icmp_peer.is_some() {
            DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT
        } else {
            DISTRIBUTED_STRESS_IDLE_TIMEOUT
        };
        let reserve_plan = pkthere_runtime_profile::IcmpSyncReserveRequestV1::new(
            DISTRIBUTED_ICMP_REALTIME_PPS
                .expect("ICMP authority stress has a synchronized benchmark"),
            handshake_timeout,
        )
        .plan()
        .expect("representable ICMP stress reserve");
        let required_ready_sessions = reserve_plan.required_ready_sessions as u64;
        for flow in flows {
            assert!(
                flow["icmp_normal_session_handoffs"]
                    .as_u64()
                    .is_some_and(|handoffs| handoffs >= DISTRIBUTED_ICMP_REQUIRED_HANDOFFS),
                "every ICMP worker must cross at least {DISTRIBUTED_ICMP_SEQUENCE_SPACES} complete sequence spaces: {flow}"
            );
            assert!(
                flow["icmp_ready_session_target"]
                    .as_u64()
                    .is_some_and(|target| target >= required_ready_sessions),
                "ICMP stress reserve must cover the shared per-owner rate and end-to-end ready-gap contract: {flow}"
            );
            // A full pool can legitimately publish nothing while this 1k
            // semantic owner consumes its namespace. The independent timing
            // owner, not this low-rate case, certifies replenishment timing.
            assert_icmp_reserve_safety(flow);
            if lossy_icmp_peer.is_some() {
                assert!(
                    flow["icmp_candidate_retry_attempts"]
                        .as_u64()
                        .is_some_and(|attempts| attempts > 0),
                    "every ICMP worker must retry a dropped negotiation: {flow}"
                );
                assert!(
                    flow["icmp_candidate_expirations"]
                        .as_u64()
                        .is_some_and(|expirations| expirations > 0),
                    "every ICMP worker must outlive an expired reserve candidate: {flow}"
                );
                assert!(
                    flow["icmp_candidate_negotiations_completed"]
                        .as_u64()
                        .is_some_and(|completed| completed >= DISTRIBUTED_ICMP_REQUIRED_HANDOFFS),
                    "every ICMP worker must replenish after lossy negotiation: {flow}"
                );
            }
        }
    }
    let listener_slots = flows
        .iter()
        .map(|flow| {
            flow["listen_socket_evidence"]["socket_slot"]
                .as_u64()
                .expect("distributed listener socket slot")
        })
        .collect::<HashSet<_>>();
    let upstream_slots = flows
        .iter()
        .map(|flow| {
            flow["upstream_socket_evidence"]["socket_slot"]
                .as_u64()
                .expect("distributed upstream socket slot")
        })
        .collect::<HashSet<_>>();
    let expected_slots = (0..DISTRIBUTED_STRESS_WORKER_PAIRS as u64).collect::<HashSet<_>>();
    assert_eq!(listener_slots, expected_slots);
    assert_eq!(upstream_slots, expected_slots);
    let published_flow_keys = flows
        .iter()
        .map(|flow| {
            flow["flow_key"]
                .as_str()
                .expect("distributed worker flow key")
        })
        .collect::<HashSet<_>>();
    assert_eq!(
        published_flow_keys,
        worker_results
            .iter()
            .map(|result| result.flow_key.as_str())
            .collect(),
        "every loaded client must map to one independently locked worker flow"
    );
    assert!(
        stats["invariant_failures"]
            .as_u64()
            .is_none_or(|value| value == 0),
        "distributed {protocol_name} authority stress recorded an invariant failure: {stats}"
    );
}

fn run_distributed_icmp_load(
    socket: std::net::UdpSocket,
    offered_pps: u32,
    payload: Vec<u8>,
    flow_key: String,
    deadline: Instant,
    progress: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> io::Result<DistributedWorkerResult> {
    let burst = icmp_load_burst_per_quantum(offered_pps)?;
    socket.set_nonblocking(true)?;
    let mut sent = 0_u64;
    let mut replies = 0_u64;
    let mut reply = [0_u8; 256];
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        for _ in 0..burst {
            match socket.send(&payload) {
                Ok(_) => sent = sent.saturating_add(1),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        loop {
            match socket.recv(&mut reply) {
                Ok(length) => {
                    if reply[..length] != payload {
                        return Err(io::Error::other(
                            "distributed worker received another flow's payload",
                        ));
                    }
                    replies = replies.saturating_add(1);
                    progress.store(replies, Ordering::Release);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        thread::sleep(DISTRIBUTED_ICMP_SEND_PAUSE);
    }
    if !stop.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "distributed ICMP flow did not reach the rollover evidence stop after {sent} sends"
            ),
        ));
    }
    Ok(DistributedWorkerResult {
        flow_key,
        replies,
        socket,
    })
}

fn stress_test_ipv4_case(proto: &str) {
    let client_sock = bind_udp_client(Domain::IPV4).expect("IPv4 loopback not available");

    let upstream = if proto.eq_ignore_ascii_case("udp") {
        let server = spawn_udp_multi_peer_echo_server(Domain::IPV4)
            .expect("spawn replacement-tolerant UDP stress echo server");
        let address = server.address();
        pkthere_test_support::matrix::UpstreamEchoV1::udp(format!("UDP:{address}"), address, server)
    } else {
        spawn_required_upstream_echo(Domain::IPV4, proto)
    };
    let there_arg = upstream.argument.clone();

    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: proto.eq_ignore_ascii_case("icmp"),
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
        there: there_arg,
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(STRESS_FORWARDER_IDLE_TIMEOUT.as_secs()),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: Some(1),
        icmp_sync_pps: None,
        debug_logs: AUTHORITY_STRESS_DEBUG_LOGS,
        diagnostic_label: None,
        icmp_handshake_timeout_secs: Some(STRESS_FORWARDER_IDLE_TIMEOUT.as_secs()),
    });

    client_sock
        .connect(session.listen_addr)
        .expect("connect to forwarder (IPv4)");

    let payload = vec![255u8; 1400];
    client_sock
        .send(&payload)
        .expect("send to forwarder (IPv4)");

    let is_icmp = proto.eq_ignore_ascii_case("icmp");
    let stress_started = Instant::now();
    let minimum_send_deadline = stress_started + STRESS_TEST_DURATION;
    let absolute_send_deadline = stress_started
        + if is_icmp {
            ICMP_AUTHORITY_STRESS_ABSOLUTE_DEADLINE
        } else {
            STRESS_TEST_DURATION
        };
    let receive_deadline = absolute_send_deadline + STRESS_DRAIN_WAIT;
    let mut sent = 1u64;
    let received = Arc::new(AtomicU64::new(0));
    let receive_stop = Arc::new(AtomicBool::new(false));
    let mut next_stall_keepalive = Instant::now() + STRESS_STALL_KEEPALIVE_INTERVAL;
    let mut next_rollover_observation = Instant::now() + TEST_RETRY_INTERVAL;
    let mut rollover_observed = false;

    let recv_sock = client_sock.try_clone().expect("clone recv socket");
    recv_sock
        .set_read_timeout(Some(RETRY_RECEIVE_WAIT))
        .expect("set bounded stress receive timeout");
    let receive_count = Arc::clone(&received);
    let receive_stop_signal = Arc::clone(&receive_stop);
    let recv_thr = thread::spawn(move || -> io::Result<()> {
        let mut buf = [0u8; 65535];
        while !receive_stop_signal.load(Ordering::Acquire) && Instant::now() < receive_deadline {
            match recv_sock.recv(&mut buf) {
                Ok(_) => {
                    receive_count.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    let kind = e.kind();
                    if kind == io::ErrorKind::WouldBlock || kind == io::ErrorKind::TimedOut {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    });

    let mut send_error = None;
    while Instant::now() < absolute_send_deadline {
        let now = Instant::now();
        if is_icmp && now >= next_rollover_observation {
            rollover_observed = final_session_stats_json(&session).is_some_and(|stats| {
                stats["worker_flows"]
                    .as_array()
                    .and_then(|flows| flows.first())
                    .is_some_and(|flow| {
                        flow["icmp_normal_session_handoffs"]
                            .as_u64()
                            .is_some_and(|handoffs| handoffs > 0)
                            && stats["c2u_pkts"].as_u64().is_some_and(|packets| {
                                packets
                                    >= u64::from(
                                        pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get(),
                                    )
                            })
                    })
            });
            next_rollover_observation = now + TEST_RETRY_INTERVAL;
        }
        if now >= minimum_send_deadline && (!is_icmp || rollover_observed) {
            break;
        }
        let burst = stress_send_burst(
            sent,
            received.load(Ordering::Relaxed),
            now,
            next_stall_keepalive,
        );
        if burst == 0 {
            thread::sleep(
                next_stall_keepalive
                    .saturating_duration_since(now)
                    .min(STRESS_STALL_POLL_INTERVAL),
            );
            continue;
        }
        for _ in 0..burst {
            if let Err(error) = client_sock.send(&payload) {
                send_error = Some(error);
                break;
            }
            sent += 1;
        }
        if send_error.is_some() {
            break;
        }
        next_stall_keepalive = now + STRESS_STALL_KEEPALIVE_INTERVAL;
        thread::sleep(STRESS_SEND_PAUSE);
    }

    thread::sleep(STRESS_DRAIN_WAIT);
    receive_stop.store(true, Ordering::Release);
    let receive_result = recv_thr.join().expect("join recv thread");
    if send_error.is_some() || receive_result.is_err() {
        panic!(
            "{proto} stress socket failure: send_error={send_error:?} receive_error={:?}\n{}",
            receive_result.err(),
            session.diagnostic_snapshot(80)
        );
    }
    let rcvd = received.load(Ordering::Relaxed);
    let rcvd_pct = if sent == 0 {
        0.0
    } else {
        (rcvd as f64) * 100.0 / (sent as f64)
    };

    let live_icmp_stats = proto.eq_ignore_ascii_case("icmp").then(|| {
        expect_session_stats_matching(
            &mut session,
            STATS_OBSERVATION_WAIT,
            "ICMP authority stress omitted live rollover evidence",
            |stats| {
                stats["worker_flows"]
                    .as_array()
                    .and_then(|flows| flows.first())
                    .and_then(|flow| flow["icmp_normal_session_handoffs"].as_u64())
                    .is_some_and(|handoffs| handoffs > 0)
            },
        )
    });

    let exit = session
        .terminate(Instant::now() + STRESS_FORWARDER_IDLE_TIMEOUT + HARNESS_EVENT_WAIT)
        .expect("stress forwarder graceful shutdown")
        .exit
        .clone();
    assert!(
        exit.code.is_some(),
        "stress forwarder did not handle graceful shutdown before forced termination: {}\n{}",
        exit,
        session.diagnostic_snapshot(40)
    );

    let stats = final_session_stats_json(&session).unwrap_or_else(|| {
        panic!(
            "stress forwarder omitted its final stats record\n{}",
            session.diagnostic_snapshot(40)
        )
    });
    let c2u_pkts = stats["c2u_pkts"].as_u64().unwrap();
    let u2c_pkts = stats["u2c_pkts"].as_u64().unwrap();
    let c2u_bytes = stats["c2u_bytes"].as_u64().unwrap();
    let u2c_bytes = stats["u2c_bytes"].as_u64().unwrap();
    assert_eq!(c2u_bytes, c2u_pkts * (payload.len() as u64));
    assert_eq!(u2c_bytes, u2c_pkts * (payload.len() as u64));
    let handoffs = live_icmp_stats
        .as_ref()
        .and_then(|stats| stats["worker_flows"].as_array())
        .and_then(|flows| flows.first())
        .and_then(|flow| flow["icmp_normal_session_handoffs"].as_u64())
        .unwrap_or(0);
    eprintln!(
        "{proto} stress summary: sent={sent} received={rcvd} c2u={c2u_pkts} u2c={u2c_pkts} handoffs={} negotiations={} retries={} expirations={} invariants={}",
        handoffs,
        stats["icmp_candidate_negotiations_completed"]
            .as_u64()
            .unwrap_or(0),
        stats["icmp_candidate_retry_attempts"].as_u64().unwrap_or(0),
        stats["icmp_candidate_expirations"].as_u64().unwrap_or(0),
        stats["invariant_failures"].as_u64().unwrap_or(0),
    );

    if proto.eq_ignore_ascii_case("icmp") {
        let usable_sequences = u64::from(pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get());
        assert!(
            c2u_pkts >= usable_sequences,
            "ICMP authority stress must cross at least one complete sequence space; c2u_pkts={c2u_pkts} stats={stats}"
        );
        assert!(
            handoffs > 0,
            "ICMP authority stress must complete a transmit-session handoff"
        );
    }

    assert!(
        u2c_pkts >= rcvd,
        "u2c_pkts too low: u2c_pkts={u2c_pkts} rcvd={rcvd} rcvd_pct={rcvd_pct:.2}% stats={}",
        stats
    );

    let min_pct = if proto.eq_ignore_ascii_case("icmp") {
        #[cfg(not(windows))]
        {
            15.0
        }
        #[cfg(windows)]
        {
            5.0
        }
    } else {
        60.0
    };
    let c2u_pct = if sent == 0 {
        0.0
    } else {
        (c2u_pkts as f64) * 100.0 / (sent as f64)
    };
    assert!(
        c2u_pct >= min_pct,
        "c2u_pkts too low: sent={sent} c2u_pkts={c2u_pkts} c2u_pct={c2u_pct:.2}% min={min_pct}% stats={}",
        stats
    );
    assert!(
        rcvd_pct >= min_pct,
        "rcvd ratio too low: sent={sent} rcvd={rcvd} rcvd_pct={rcvd_pct:.2}% min={min_pct}% stats={}",
        stats
    );
    upstream
        .shutdown(Instant::now() + HARNESS_EVENT_WAIT)
        .expect("stress echo owner remained healthy through descriptor replacement");
}

#[test]
fn stress_sender_keeps_an_active_flow_alive_after_a_dropped_reply() {
    let now = Instant::now();
    let sent = STRESS_MAX_IN_FLIGHT_PACKETS;
    let received = 0_u64;
    assert_eq!(
        stress_send_burst(sent, received, now, now + STRESS_STALL_KEEPALIVE_INTERVAL),
        0,
        "a saturated response window must remain throttled before its keepalive is due"
    );
    assert_eq!(
        stress_send_burst(sent, received, now, now),
        1,
        "a dropped reply must not permanently stop input and trigger an idle timeout"
    );
    assert!(
        STRESS_STALL_KEEPALIVE_INTERVAL < DEFAULT_TEST_IDLE_TIMEOUT,
        "the saturated-window keepalive must precede the stress forwarder's idle timeout"
    );
}
