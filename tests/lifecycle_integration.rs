#[cfg(unix)]
use pkthere_runtime_profile::GRACEFUL_TERMINATION_EXIT_CODE_V1;
#[cfg(unix)]
use pkthere_test_support::app_bin::find_app_bin;
use pkthere_test_support::fixtures::LIFECYCLE_PENDING_FOLLOWUP_PAYLOAD;
use pkthere_test_support::fixtures::{
    LIFECYCLE_ACCEPTED_PAYLOAD, LIFECYCLE_OVERSIZE_PAYLOAD, localhost_ip, udp_loopback_arg,
};
use pkthere_test_support::forwarder::{ForwarderConfig, ForwarderSession, launch_forwarder};
#[cfg(unix)]
use pkthere_test_support::managed_child::{ChildIdentity, ChildLimits, ManagedChild};
use pkthere_test_support::matrix::spawn_required_echo;
use pkthere_test_support::network::{bind_udp_client, render_icmp_arg};
use pkthere_test_support::packet_diagnostics::{
    DiagnosticKind, DiagnosticLogIndex, TraceKey, parse_diagnostic_line, trace_key,
};
use pkthere_test_support::raw_icmp::acquire_icmp_dgram_session_lock;
use pkthere_test_support::timing::{
    HARNESS_EVENT_WAIT, LIFECYCLE_NODE_TIMEOUT_SECS, RAW_ICMP_LOCK_WAIT,
};
use pkthere_test_support::timing::{
    LIFECYCLE_DEFERRED_HANDSHAKE_TIMEOUT_SECS, LIFECYCLE_HANDSHAKE_TIMEOUT_SECS,
};
#[cfg(unix)]
use pkthere_test_support::user_policy::apply_root_user_args;
use socket2::Domain;
use std::collections::HashMap;
#[cfg(unix)]
use std::process::Command;
use std::time::Instant;

#[cfg(unix)]
#[test]
fn unix_shutdown_signals_preserve_exit_status_and_complete_supervision() {
    // Assert the OS convention independently of the production status constants.
    for (signal, stats_interval) in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
        .into_iter()
        .flat_map(|signal| ["0", "1"].map(|interval| (signal, interval)))
    {
        let mut command = Command::new(find_app_bin().expect("application binary available"));
        command.args([
            "--here",
            "UDP:127.0.0.1:0",
            "--there",
            "UDP:127.0.0.1:9",
            "--stats-interval-mins",
            stats_interval,
        ]);
        apply_root_user_args(&mut command);
        let mut child = ManagedChild::spawn(
            &mut command,
            ChildIdentity::new(format!("graceful signal {signal}, stats {stats_interval}")),
            ChildLimits::default(),
        )
        .expect("spawn signal fixture");
        child
            .wait_for_output_snapshot(
                Instant::now() + HARNESS_EVENT_WAIT,
                "runtime serving before signal",
                |output| {
                    output.stdout_lossy().contains("runtime-serving")
                        || output.stderr_lossy().contains("runtime-serving")
                },
            )
            .expect("runtime reaches serving");
        child.send_unix_signal(signal).expect("send actual signal");
        let completed = child
            .wait_until(Instant::now() + HARNESS_EVENT_WAIT)
            .expect("signal shutdown completes without kill escalation");
        assert_eq!(
            completed.exit.signal, None,
            "must complete runtime supervision"
        );
        assert_eq!(
            completed.exit.code,
            Some(128 + signal),
            "stdout:\n{}\nstderr:\n{}",
            completed.output.stdout_lossy(),
            completed.output.stderr_lossy()
        );
        println!(
            "signal {signal}, stats interval {stats_interval}: graceful exit {}",
            128 + signal
        );
    }
}

fn assert_lifecycle_invariants(
    stderr: &str,
    expected_keys: &[TraceKey],
    check_cadence_or_ack: bool,
) {
    let index = DiagnosticLogIndex::parse("", stderr).expect("forwarder emitted valid diagnostics");
    let stages = index.trace_stages();
    let mut consumed_cadence = false;
    let mut consumed_session_control = false;

    for (key, packet_stages) in &stages {
        if packet_stages.disposition.is_empty() {
            continue;
        }
        assert!(
            !packet_stages.received.is_empty(),
            "terminal disposition references unknown received trace: {key:?}"
        );
    }

    for key in expected_keys {
        let packet_stages = stages
            .get(key)
            .unwrap_or_else(|| panic!("missing stages for key {:?}", key));

        assert_eq!(
            packet_stages.received.len(),
            1,
            "packet {key:?} must have exactly 1 received stage (got {})",
            packet_stages.received.len()
        );
        assert_eq!(
            packet_stages.disposition.len(),
            1,
            "packet {key:?} must have exactly 1 terminal disposition stage (got {})\nforwarder stderr:\n{stderr}",
            packet_stages.disposition.len(),
        );

        let received_sequence = packet_stages.received[0].sequence;
        let disposition_sequence = packet_stages.disposition[0].sequence;
        if key.direction == "c2u" {
            assert_eq!(
                packet_stages.admission.len(),
                1,
                "C2U packet {key:?} must have exactly 1 admission stage (got {})",
                packet_stages.admission.len()
            );
        } else {
            assert!(
                packet_stages.admission.len() <= 1,
                "U2C packet {key:?} must have at most 1 admission stage (got {})",
                packet_stages.admission.len()
            );
        }
        if let Some(admission) = packet_stages.admission.first() {
            assert!(
                received_sequence < admission.sequence,
                "received index ({received_sequence}) must precede admission index ({}) for {key:?}",
                admission.sequence
            );
            assert!(
                admission.sequence < disposition_sequence,
                "admission index ({}) must precede terminal disposition index ({disposition_sequence}) for {key:?}",
                admission.sequence
            );
        } else {
            assert!(
                received_sequence < disposition_sequence,
                "received index ({received_sequence}) must precede terminal disposition index ({disposition_sequence}) for {key:?}"
            );
        }

        if check_cadence_or_ack && let Some(admission_record) = packet_stages.admission.first() {
            let admission = &admission_record.value["admission"];
            let event_kind = admission.get("event_kind").and_then(|k| k.as_str());
            let disposition = packet_stages.disposition[0].value["disposition"]
                .as_str()
                .expect("disposition wire name");
            if event_kind == Some("cadence") {
                assert_eq!(
                    disposition, "consume-cadence",
                    "cadence event must terminate with consume-cadence"
                );
                consumed_cadence = true;
            } else if event_kind == Some("session-control") {
                assert!(
                    matches!(disposition, "consume-session-control" | "drop-duplicate"),
                    "session-control event must be consumed once or rejected as a duplicate, got {disposition}"
                );
                consumed_session_control |= disposition == "consume-session-control";
            }
        }
    }

    if check_cadence_or_ack {
        assert!(consumed_cadence, "expected one consumed cadence event");
        assert!(
            consumed_session_control,
            "expected one consumed session-control event"
        );
    }
}

fn wait_for_packet_dispositions(session: &mut ForwarderSession, expected: &[&str]) {
    let mut observed = vec![false; expected.len()];
    let mut lifecycle = HashMap::<TraceKey, u8>::new();
    session
        .wait_for_stderr_line(
            Instant::now() + HARNESS_EVENT_WAIT,
            "packet disposition diagnostics",
            |line| {
                let (kind, value) = parse_diagnostic_line(line).ok().flatten()?;
                if kind != DiagnosticKind::Packet {
                    return None;
                }
                let key = trace_key(&value)?;
                let stage = value["stage"].as_str()?;
                let stage_bit = match stage {
                    "received" => 0b001,
                    "admission" => 0b010,
                    "disposition" => 0b100,
                    _ => return None,
                };
                *lifecycle.entry(key).or_default() |= stage_bit;
                if stage == "disposition" {
                    let disposition = value["disposition"].as_str()?;
                    for (index, expected) in expected.iter().enumerate() {
                        if disposition == *expected {
                            observed[index] = true;
                        }
                    }
                }
                (observed.iter().all(|seen| *seen)
                    && lifecycle.iter().all(|(key, stages)| {
                        stages & 0b100 == 0
                            || *stages == 0b111
                            || (key.direction == "u2c" && *stages == 0b101)
                    }))
                .then_some(())
            },
        )
        .unwrap_or_else(|error| {
            let failure = serde_json::json!({
                "schema": 1,
                "event": "forwarder-wait",
                "expected": expected,
                "observed": observed,
                "error": error.to_string(),
            });
            panic!(
                "pkthere-test-failure {failure}\n{}",
                session.diagnostic_snapshot(80)
            )
        });
}

#[test]
fn lifecycle_forwarded_and_filtered() {
    let family = Domain::IPV4;
    let client = bind_udp_client(family).expect("client bind");
    let (up_addr, _upstream_echo) = spawn_required_echo(family);
    let there = format!("UDP:{up_addr}");

    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_loopback_arg(family, 0),
        there,
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(LIFECYCLE_NODE_TIMEOUT_SECS),
        max_payload: Some(10),
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &["packet-dump", "sockets", "drops"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });

    client.connect(session.listen_addr).expect("connect client");

    // Packet 1: 5 bytes (fits in max_payload=10) -> should be forwarded
    client
        .send(LIFECYCLE_ACCEPTED_PAYLOAD)
        .expect("send accepted lifecycle payload");

    // Packet 2: 20 bytes (exceeds max_payload=10) -> should be filtered
    client
        .send(LIFECYCLE_OVERSIZE_PAYLOAD)
        .expect("send oversized lifecycle payload");

    let mut echoed = [0_u8; 32];
    let echoed_length = client.recv(&mut echoed).expect("receive lifecycle echo");
    assert_eq!(&echoed[..echoed_length], LIFECYCLE_ACCEPTED_PAYLOAD);

    wait_for_packet_dispositions(&mut session, &["filtered", "forwarded"]);
    session
        .wait_for_output(
            Instant::now() + HARNESS_EVENT_WAIT,
            "complete U2C lifecycle trace",
            |output| {
                DiagnosticLogIndex::parse(&output.stdout_lossy(), &output.stderr_lossy())
                    .is_ok_and(|index| index.has_complete_accepted_forwarded_trace("u2c"))
            },
        )
        .expect("observe complete U2C lifecycle trace");

    let completed = session
        .terminate(Instant::now() + HARNESS_EVENT_WAIT)
        .expect("terminate lifecycle forwarder");
    let stderr = completed.output.stderr_lossy();
    let expected_keys = DiagnosticLogIndex::parse("", &stderr)
        .expect("valid diagnostics")
        .received_trace_keys();
    assert_lifecycle_invariants(&stderr, &expected_keys, false);
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation cadence reality"]
#[doc = "pkthere-release|native-icmp-lifecycle-cadence-semantic|ICMP-REALTIME-SLOT-001|capability-semantic|pkthere|--test|lifecycle_integration|lifecycle-integration-test|capability-runtime|true|native-base|native|lifecycle_cadence_consumed|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn lifecycle_cadence_consumed() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "lifecycle_cadence_consumed",
    )
    .expect("acquire RAW ICMP lock");
    let family = Domain::IPV4;
    let client = bind_udp_client(family).expect("client bind");
    let local_ip = localhost_ip(family);

    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: true,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_loopback_arg(family, 0),
        there: render_icmp_arg(local_ip, 0),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "exit",
        timeout_secs: Some(LIFECYCLE_NODE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: Some(
            pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        ),
        debug_logs: &["packet-dump", "sockets", "drops", "handshake"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: None,
    });

    client.connect(session.listen_addr).expect("connect client");
    client
        .send(LIFECYCLE_ACCEPTED_PAYLOAD)
        .expect("send lifecycle cadence payload");

    wait_for_packet_dispositions(
        &mut session,
        &["consume-cadence", "consume-session-control"],
    );

    let completed = session
        .terminate(Instant::now() + HARNESS_EVENT_WAIT)
        .expect("terminate lifecycle forwarder");
    let stderr = completed.output.stderr_lossy();
    #[cfg(unix)]
    assert_eq!(
        completed.exit.code,
        Some(GRACEFUL_TERMINATION_EXIT_CODE_V1),
        "cadence lifecycle requires graceful shutdown, got {}\nforwarder stderr:\n{stderr}",
        completed.exit,
    );
    let expected_keys = DiagnosticLogIndex::parse("", &stderr)
        .expect("valid diagnostics")
        .received_trace_keys();
    assert_lifecycle_invariants(&stderr, &expected_keys, true);
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation reserve reality"]
#[doc = "pkthere-release|native-icmp-pending-payload-semantic|SYNC-PAYLOAD-FRESHNESS-001|capability-semantic|pkthere|--test|lifecycle_integration|lifecycle-integration-test|capability-runtime|true|native-base|native|lifecycle_pending_payload_and_timeout|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn lifecycle_pending_payload_and_timeout() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "lifecycle_pending_payload_and_timeout",
    )
    .expect("acquire RAW ICMP lock");
    let family = Domain::IPV4;
    let client = bind_udp_client(family).expect("client bind");
    let local_ip = localhost_ip(family);

    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_loopback_arg(family, 0),
        there: render_icmp_arg(local_ip, 0),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "drop",
        timeout_secs: Some(LIFECYCLE_NODE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &["packet-dump", "sockets", "drops", "handshake"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: Some(LIFECYCLE_DEFERRED_HANDSHAKE_TIMEOUT_SECS),
    });

    client.connect(session.listen_addr).expect("connect client");
    client
        .send(LIFECYCLE_ACCEPTED_PAYLOAD)
        .expect("send first pending lifecycle payload");
    session
        .wait_for_stdout_line(
            Instant::now() + HARNESS_EVENT_WAIT,
            "first flow and worker publication",
            |line| {
                let (kind, value) = parse_diagnostic_line(line).ok().flatten()?;
                (kind == DiagnosticKind::Stats && value["locked"] == true).then_some(())
            },
        )
        .expect("first packet must complete flow and worker publication");
    client
        .send(LIFECYCLE_PENDING_FOLLOWUP_PAYLOAD)
        .expect("send follow-up pending lifecycle payload");

    wait_for_packet_dispositions(
        &mut session,
        &["drop-sync-replaced", "handshake-timeout-drop"],
    );

    let completed = session
        .terminate(Instant::now() + HARNESS_EVENT_WAIT)
        .expect("terminate lifecycle forwarder");
    let stderr = completed.output.stderr_lossy();
    let expected_keys = DiagnosticLogIndex::parse("", &stderr)
        .expect("valid diagnostics")
        .received_trace_keys();
    assert_lifecycle_invariants(&stderr, &expected_keys, false);
}

#[test]
#[ignore = "selected only after exact ICMP-DGRAM multi-generation reserve reality"]
#[doc = "pkthere-release|native-icmp-buffered-reset-semantic|SYNC-PAYLOAD-FRESHNESS-001|capability-semantic|pkthere|--test|lifecycle_integration|lifecycle-integration-test|capability-runtime|true|native-base|native|lifecycle_buffered_payload_reset|icmp_dgram_realized_echo_id,icmp_dgram_shared_fixed_id_reuse"]
fn lifecycle_buffered_payload_reset() {
    let _icmp_guard = acquire_icmp_dgram_session_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "lifecycle_buffered_payload_reset",
    )
    .expect("acquire RAW ICMP lock");
    let family = Domain::IPV4;
    let client = bind_udp_client(family).expect("client bind");
    let local_ip = localhost_ip(family);

    let mut session = launch_forwarder(ForwarderConfig {
        debug_client_unconnected: false,
        debug_upstream_unconnected: false,
        debug_icmp_kernel_echo_self_handshake: false,
        debug_force_raw_icmp_wildcard_upstream: false,
        here: udp_loopback_arg(family, 0),
        there: render_icmp_arg(local_ip, 0),
        here_source_id: None,
        here_reply_id: None,
        there_source_id: None,
        there_reply_id: None,
        timeout_action: "drop",
        timeout_secs: Some(LIFECYCLE_HANDSHAKE_TIMEOUT_SECS),
        max_payload: None,
        fast_stats: true,
        stats_interval_mins: None,
        icmp_sync_pps: None,
        debug_logs: &["packet-dump", "sockets", "drops", "handshake"],
        diagnostic_label: None,
        icmp_handshake_timeout_secs: Some(LIFECYCLE_DEFERRED_HANDSHAKE_TIMEOUT_SECS),
    });

    client.connect(session.listen_addr).expect("connect client");
    client
        .send(LIFECYCLE_ACCEPTED_PAYLOAD)
        .expect("send buffered lifecycle payload");

    wait_for_packet_dispositions(&mut session, &["handshake-reset-drop"]);

    assert!(
        session.is_running().expect("query forwarder status"),
        "forwarder process must still be running when reset drop occurred"
    );

    let completed = session
        .terminate(Instant::now() + HARNESS_EVENT_WAIT)
        .expect("terminate lifecycle forwarder");
    let stderr = completed.output.stderr_lossy();
    let expected_keys = DiagnosticLogIndex::parse("", &stderr)
        .expect("valid diagnostics")
        .received_trace_keys();
    assert_lifecycle_invariants(&stderr, &expected_keys, false);
}
