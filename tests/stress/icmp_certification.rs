use super::{LOSSY_ICMP_PEER_ENV, run_distributed_icmp_load};
use pkthere_runtime_profile::{IcmpSyncReservePlanV1, IcmpSyncReserveRequestV1};
use pkthere_test_support::authority_evidence::{
    parse_correlated_icmp_timing_diagnostics, require_complete_icmp_realtime_evidence,
};
use pkthere_test_support::forwarder::{
    ForwarderConfig, ForwarderSession, launch_forwarder_with_extra_args,
};
use pkthere_test_support::network::{
    bind_udp_client, default_test_icmp_upstream_arg, localhost_addr, udp_listen_arg,
};
use pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
use pkthere_test_support::runtime_asserts::expect_session_stats_json;
use pkthere_test_support::timing::{
    DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT, DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT,
    DISTRIBUTED_ICMP_SEND_PAUSE, HARNESS_EVENT_WAIT, STATS_OBSERVATION_WAIT, STRESS_TEST_DURATION,
};
use socket2::Domain;
use std::env;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

pub(crate) fn icmp_load_burst_per_quantum(offered_pps: u32) -> io::Result<u64> {
    let packets_ns = u128::from(offered_pps) * DISTRIBUTED_ICMP_SEND_PAUSE.as_nanos();
    if packets_ns == 0 || !packets_ns.is_multiple_of(1_000_000_000) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP load contract is not representable by the harness time quantum",
        ));
    }
    u64::try_from(packets_ns / 1_000_000_000).map_err(io::Error::other)
}

pub(crate) fn assert_icmp_reserve_safety(flow: &serde_json::Value) {
    assert_eq!(
        flow["icmp_pool_empty_stalls"].as_u64(),
        Some(0),
        "ICMP stress drained a transmit reserve: {flow}"
    );
    assert_eq!(
        flow["icmp_unready_session_handoffs"].as_u64(),
        Some(0),
        "ICMP stress attempted a handoff without a ready generation: {flow}"
    );
}

fn assert_icmp_replenishment_contract(
    flow: &serde_json::Value,
    reserve_plan: IcmpSyncReservePlanV1,
) {
    assert_icmp_reserve_safety(flow);
    validate_icmp_ready_capacity(flow, reserve_plan).unwrap_or_else(|error| {
        panic!("usable synchronized reserve capacity failed: {error}: {flow}")
    });
    let longest_ready_gap_ns = flow["icmp_longest_ready_obligation_gap_ns"]
        .as_str()
        .expect("outstanding ready-publication obligation gap string")
        .parse::<u128>()
        .expect("outstanding ready-publication obligation gap integer");
    assert!(
        longest_ready_gap_ns <= reserve_plan.ready_publication_gap_max.as_nanos(),
        "ICMP stress exceeded its end-to-end ready-publication gap: {flow}"
    );
    let completed = flow["icmp_candidate_negotiations_completed"]
        .as_u64()
        .expect("completed reserve negotiations");
    let negotiation_ns = flow["icmp_candidate_negotiation_latency_ns_total"]
        .as_str()
        .expect("negotiation latency string")
        .parse::<u128>()
        .expect("negotiation latency integer");
    let replenishment_capacity = u128::from(completed)
        .checked_mul(u128::from(
            pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get(),
        ))
        .and_then(|capacity| capacity.checked_mul(1_000_000_000))
        .expect("replenishment capacity arithmetic");
    let certified_demand = u128::from(reserve_plan.requested_sequence_pps_per_session_owner)
        .checked_mul(negotiation_ns)
        .expect("certified replenishment demand arithmetic");
    assert!(
        replenishment_capacity > certified_demand,
        "sustained ready-session production did not exceed R/S: {flow}"
    );
}

fn validate_icmp_ready_capacity(
    flow: &serde_json::Value,
    reserve_plan: IcmpSyncReservePlanV1,
) -> Result<(), &'static str> {
    let expected_target = u64::try_from(reserve_plan.default_ready_session_target())
        .map_err(|_| "derived target cannot be represented")?;
    let observed_target = flow["icmp_ready_session_target"]
        .as_u64()
        .ok_or("missing exact ready target")?;
    let usable_ready = flow["icmp_transmit_ready_session_count"]
        .as_u64()
        .ok_or("missing usable transmit-ready count")?;
    if observed_target != expected_target {
        return Err("automatic target differs from the shared synchronized reserve plan");
    }
    if usable_ready < expected_target {
        return Err("acknowledged candidates have not filled the usable ready reserve");
    }
    if usable_ready > observed_target {
        return Err("usable ready count exceeds its configured target");
    }
    Ok(())
}

#[test]
fn offered_load_uses_each_shared_contract_without_a_udp_burst_override() {
    let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let burst = icmp_load_burst_per_quantum(rate).expect("representable load contract");
    assert_eq!(
        u128::from(burst) * 1_000_000_000,
        u128::from(rate) * DISTRIBUTED_ICMP_SEND_PAUSE.as_nanos(),
        "the harness must offer the exact contract rate, not the UDP stress burst",
    );
    assert_eq!(
        icmp_load_burst_per_quantum(0)
            .expect_err("zero load is invalid")
            .kind(),
        io::ErrorKind::InvalidInput,
    );
}

#[test]
fn usable_reserve_capacity_requires_the_shared_plan_and_actual_publication_count() {
    let plan = IcmpSyncReserveRequestV1::new(
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT,
    )
    .plan()
    .expect("shared synchronized reserve plan");
    let target = plan.default_ready_session_target();
    let valid = serde_json::json!({
        "icmp_ready_session_target": target,
        "icmp_transmit_ready_session_count": target,
        "icmp_candidate_negotiations_completed": target,
    });
    assert_eq!(validate_icmp_ready_capacity(&valid, plan), Ok(()));
    for (field, value, expected) in [
        (
            "icmp_ready_session_target",
            serde_json::json!(target + 1),
            "automatic target differs from the shared synchronized reserve plan",
        ),
        (
            "icmp_transmit_ready_session_count",
            serde_json::json!(target - 1),
            "acknowledged candidates have not filled the usable ready reserve",
        ),
        (
            "icmp_transmit_ready_session_count",
            serde_json::json!(target + 1),
            "usable ready count exceeds its configured target",
        ),
        (
            "icmp_transmit_ready_session_count",
            serde_json::Value::Null,
            "missing usable transmit-ready count",
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert_eq!(validate_icmp_ready_capacity(&invalid, plan), Err(expected));
    }
}

fn preserve_timing_output(session: &ForwarderSession) -> PathBuf {
    let output = session.output_snapshot();
    let evidence_dir = env::var_os("PKTHERE_ARTIFACT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".artifacts/release-audit"));
    std::fs::create_dir_all(&evidence_dir).expect("create timing evidence destination");
    let stderr_path = evidence_dir.join("single-owner-icmp-timing.stderr.log");
    std::fs::write(&stderr_path, output.stderr_lossy()).expect("preserve exact timing records");
    std::fs::write(
        evidence_dir.join("single-owner-icmp-timing.stdout.log"),
        output.stdout_lossy(),
    )
    .expect("preserve timing stats observations");
    stderr_path
}

#[test]
#[ignore = "Linux-musl release cadence owner; requires peer-backed reserve"]
#[doc = "pkthere-release|alpine-icmp-release-timing-certification|ICMP-TIMING-CERTIFICATION-001|production-core|pkthere|--test|stress|stress-test|linux-musl-certification|true|alpine-musl|native|stress::icmp_certification::certified_single_owner_icmp_timing_ipv4|icmp_peer_ready_reserve"]
fn certified_single_owner_icmp_timing_ipv4() {
    let peer = env::var(LOSSY_ICMP_PEER_ENV)
        .expect("certification requires its realized peer-backed reserve capability")
        .parse()
        .expect("peer address");
    let pps = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let mut session = launch_forwarder_with_extra_args(
        ForwarderConfig {
            debug_client_unconnected: false,
            debug_upstream_unconnected: false,
            debug_icmp_kernel_echo_self_handshake: true,
            debug_force_raw_icmp_wildcard_upstream: false,
            here: udp_listen_arg(localhost_addr(Domain::IPV4, 0)),
            there: default_test_icmp_upstream_arg(peer),
            here_source_id: None,
            here_reply_id: None,
            there_source_id: None,
            there_reply_id: None,
            timeout_action: "exit",
            timeout_secs: Some(DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT.as_secs()),
            max_payload: None,
            fast_stats: true,
            stats_interval_mins: Some(1),
            icmp_sync_pps: Some(pps),
            debug_logs: &["sockets", "handshake"],
            diagnostic_label: Some("release per-owner timing certification"),
            icmp_handshake_timeout_secs: Some(DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT.as_secs()),
        },
        &[
            "--workers".into(),
            "1".into(),
            "--worker-flow-mode".into(),
            "single-flow".into(),
        ],
    );
    let socket = bind_udp_client(Domain::IPV4).expect("certification client");
    socket.connect(session.listen_addr).expect("connect client");
    socket.set_nonblocking(true).expect("nonblocking client");
    let flow_key = socket.local_addr().expect("client address").to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let load = thread::spawn(move || {
        run_distributed_icmp_load(
            socket,
            pps,
            b"release-cadence-certification".to_vec(),
            flow_key,
            Instant::now() + STRESS_TEST_DURATION + HARNESS_EVENT_WAIT,
            Arc::new(AtomicU64::new(0)),
            worker_stop,
        )
    });
    thread::sleep(STRESS_TEST_DURATION);
    stop.store(true, Ordering::Release);
    let load_result = load.join();
    let stderr_path = preserve_timing_output(&session);
    let result = match load_result {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => panic!(
            "certification load failed: {error}; exact diagnostics: {}\n{}",
            stderr_path.display(),
            session.diagnostic_snapshot(100)
        ),
        Err(_) => panic!(
            "certification load actor panicked; exact diagnostics: {}\n{}",
            stderr_path.display(),
            session.diagnostic_snapshot(100)
        ),
    };
    if result.replies == 0 {
        panic!(
            "certification produced no user replies; exact diagnostics: {}\n{}",
            stderr_path.display(),
            session.diagnostic_snapshot(100)
        );
    }
    let stats =
        expect_session_stats_json(&mut session, STATS_OBSERVATION_WAIT, "certification stats");
    let exit =
        session.wait_for_exit_success(DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT + HARNESS_EVENT_WAIT);
    let output = session.output_snapshot();
    let stderr_path = preserve_timing_output(&session);
    let diagnostics =
        parse_correlated_icmp_timing_diagnostics(&output.stderr_lossy(), 1, u64::from(pps));
    eprintln!(
        "timing record reconciliation: {diagnostics:?}; raw records: {}",
        stderr_path.display()
    );
    exit.expect("certification process terminal");
    let records = require_complete_icmp_realtime_evidence(
        &output.stderr_lossy(),
        1,
        u64::from(pps),
    )
    .unwrap_or_else(|error| {
        panic!(
            "release timing certification failed at {pps} PPS: {error}\nExact records: {}\n{}",
            stderr_path.display(),
            session.diagnostic_snapshot(100)
        )
    });
    let required_slots = u64::from(pps) * STRESS_TEST_DURATION.as_secs();
    assert!(
        records[0].counts.on_time_submissions >= required_slots,
        "certification did not sustain the complete rate: {:?}",
        records[0]
    );
    let flow = &stats["worker_flows"][0];
    let reserve_plan = IcmpSyncReserveRequestV1::new(pps, DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT)
        .plan()
        .expect("certified reserve plan");
    assert_icmp_replenishment_contract(flow, reserve_plan);
    // Full namespace rollover belongs to the distributed lossy owner. At the
    // release cadence this short timing window cannot exhaust two generations.
    result
        .socket
        .local_addr()
        .expect("client retained through process terminal");
}
