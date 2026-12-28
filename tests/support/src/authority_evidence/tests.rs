use super::{
    parse_correlated_icmp_timing_diagnostics, require_complete_icmp_realtime_evidence,
    require_complete_worker_authority_evidence, require_saturated_worker_authority_evidence,
};
use crate::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
use pkthere_runtime_profile::{
    ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1, ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1,
    ICMP_TIMING_RECORD_SCHEMA_V1, IcmpTimingOverrunStageV1, SYNC_SUBMISSION_WINDOW_V1,
};

const CLEAN_RECORDS: &str = concat!(
    "authority-worker-evidence worker=0 direction=ClientToUpstream ready=1 receive=9 admission=8 send=8 completion=8 packets=8 allocations=0 allocation_authority_mask=0x0 payload_copies=0 endpoint_normalizations=0 authority_acquisitions=32 shared_rmws=4 forbidden_authorities=0 forbidden_rmws=0 refcount_rmws=0 wait_cycles=2 invariant=none operation=None terminal=Completed violation=0 diagnostic_capture_copies=8 diagnostic_capture_bytes=256 diagnostic_losses=0 allocation_phase=none\n",
    "authority-worker-evidence worker=0 direction=UpstreamToClient ready=1 receive=8 admission=8 send=8 completion=8 packets=8 allocations=0 allocation_authority_mask=0x0 payload_copies=0 endpoint_normalizations=0 authority_acquisitions=31 shared_rmws=4 forbidden_authorities=0 forbidden_rmws=0 refcount_rmws=0 wait_cycles=2 invariant=none operation=None terminal=Completed violation=0 diagnostic_capture_copies=8 diagnostic_capture_bytes=256 diagnostic_losses=0 allocation_phase=none\n",
);

fn mutate_first_slot(evidence: &str, mutate: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut mutate = Some(mutate);
    let mut changed = String::new();
    for line in evidence.lines() {
        if let Some(payload) = line.strip_prefix("[DEBUG] icmp-slot-timing ")
            && let Some(mutate) = mutate.take()
        {
            let mut row = serde_json::from_str(payload).expect("fixture slot JSON");
            mutate(&mut row);
            changed.push_str(&format!("[DEBUG] icmp-slot-timing {row}\n"));
        } else {
            changed.push_str(line);
            changed.push('\n');
        }
    }
    changed
}

#[test]
fn accepts_complete_clean_worker_pair() {
    assert!(require_complete_worker_authority_evidence(CLEAN_RECORDS, 1, 4).is_ok());
}

#[test]
fn ordinary_authority_does_not_require_disabled_diagnostic_detail_or_saturation() {
    let without_detail = CLEAN_RECORDS
        .replace("diagnostic_capture_copies=8", "diagnostic_capture_copies=0")
        .replace("diagnostic_capture_bytes=256", "diagnostic_capture_bytes=0");
    assert!(require_complete_worker_authority_evidence(&without_detail, 1, 4).is_ok());
    assert!(require_saturated_worker_authority_evidence(&without_detail, 1, 4).is_err());
    assert!(require_saturated_worker_authority_evidence(CLEAN_RECORDS, 1, 4).is_err());
    let saturated = CLEAN_RECORDS.replace("diagnostic_losses=0", "diagnostic_losses=1");
    assert!(require_saturated_worker_authority_evidence(&saturated, 1, 4).is_ok());
}

#[test]
fn accepts_deferred_printer_prefix_but_rejects_embedded_lookalikes() {
    let deferred = CLEAN_RECORDS
        .lines()
        .map(|line| format!("[DEBUG] {line}\n"))
        .collect::<String>();
    assert!(require_complete_worker_authority_evidence(&deferred, 1, 4).is_ok());

    let lookalike = CLEAN_RECORDS
        .lines()
        .map(|line| format!("unowned-prefix {line}\n"))
        .collect::<String>();
    assert!(require_complete_worker_authority_evidence(&lookalike, 1, 4).is_err());
}

#[test]
fn rejects_missing_or_violating_worker_evidence() {
    assert!(require_complete_worker_authority_evidence("", 1, 4).is_err());
    let violating = CLEAN_RECORDS.replacen("refcount_rmws=0", "refcount_rmws=1", 1);
    assert!(require_complete_worker_authority_evidence(&violating, 1, 4).is_err());
    let violating_mask = CLEAN_RECORDS.replacen(
        "allocation_authority_mask=0x0",
        "allocation_authority_mask=0x1",
        1,
    );
    assert!(require_complete_worker_authority_evidence(&violating_mask, 1, 4).is_err());
    let unbounded_capture = CLEAN_RECORDS.replacen(
        "diagnostic_capture_bytes=256",
        "diagnostic_capture_bytes=20000",
        1,
    );
    assert!(require_complete_worker_authority_evidence(&unbounded_capture, 1, 4).is_err());
    let noncanonical_phase =
        CLEAN_RECORDS.replacen("allocation_phase=none", "allocation_phase=None", 1);
    assert!(require_complete_worker_authority_evidence(&noncanonical_phase, 1, 4).is_err());
}

#[test]
fn rejects_incomplete_pipeline_and_nonterminal_worker() {
    let no_admission = CLEAN_RECORDS.replacen("admission=8", "admission=0", 1);
    assert!(require_complete_worker_authority_evidence(&no_admission, 1, 4).is_err());
    let not_ready = CLEAN_RECORDS.replacen("ready=1", "ready=0", 1);
    assert!(require_complete_worker_authority_evidence(&not_ready, 1, 4).is_err());
    let failed = CLEAN_RECORDS.replacen("terminal=Completed", "terminal=Failed", 1);
    assert!(require_complete_worker_authority_evidence(&failed, 1, 4).is_err());
}

#[test]
fn preserves_exact_non_main_worker_violation_identity() {
    let violating = CLEAN_RECORDS
        .replacen("invariant=none", "invariant=HOTPATH-AUTH-001", 1)
        .replacen("operation=None", "operation=Some(Logging)", 1)
        .replacen("violation=0", "violation=71", 1);
    let error = require_complete_worker_authority_evidence(&violating, 1, 4)
        .expect_err("worker violation must fail final aggregation");
    assert!(error.contains("worker 0 ClientToUpstream"));
    assert!(error.contains("HOTPATH-AUTH-001"));
    assert!(error.contains("Some(Logging)"));
}

#[test]
fn icmp_realtime_evidence_requires_every_slot_to_be_on_time() {
    let requested_pps = u64::from(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1);
    let window_ns = u64::try_from(SYNC_SUBMISSION_WINDOW_V1.as_nanos())
        .expect("shared submission window fits observation");
    let mut clean = format!(
        "[DEBUG] icmp-realtime-evidence worker=0 direction=ClientToUpstream assigned_slots=20 on_time_submissions=20 preparation_misses=0 missed_before_service=0 busy_stage_misses=0 syscall_failures=0 maximum_lateness_ns=900 payload_replacements=2 payload_expirations=1 execution_domain_identity=1 configured_pps={requested_pps} worker_count=1 submission_jitter_ns={window_ns} slot_guard_ns=2000 bounded_packet_stage_ns=3000 kernel_identity=2 architecture_identity=3 clock_backend_identity=4 cpu_affinity_identity=5 scheduler_policy_identity=6 virtualization_identity=7 ownership_topology_identity=8 wait_strategy_identity=9 execution_domain_classified=1 backend_submission_misses=0 wake_late=0 revalidation_late=0 descriptor_acquire_late=0 timing_evidence_overflow=0\n"
    );
    let summary_only = clean.clone();
    assert!(require_complete_icmp_realtime_evidence(&summary_only, 1, requested_pps).is_err());
    // Synthetic observations test the parser only; they are never execution receipts.
    let period = 1_000_000_000_u64 / requested_pps;
    for slot in 1..=20_u64 {
        let deadline = slot * period;
        let row = serde_json::json!({"schema": ICMP_TIMING_RECORD_SCHEMA_V1, "owner": 0, "slot": slot,
            "slot_count": 1, "slot_stride": 1, "period_ns": period, "tuning_generation": 1,
            "deadline_ns": deadline, "window_end_ns": deadline + window_ns, "terminal_at_ns": deadline + 900, "stage_presence": 499,
            "stage_timestamps_ns": [deadline - 1000, deadline - 900, 0, 0, deadline - 800, deadline - 700,
                deadline - 600, deadline - 500, deadline + 900],
                "post_wait_presence": 15, "post_wait_timestamps_ns": [deadline - 450, deadline - 400, deadline - 350, deadline - 300],
                "primary": 0, "secondary": 0, "boundary": "userspace-syscall",
                "receive_overrun_count": 0,
                "receive_overrun_stage_ids": ([0_u8; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1]),
                "receive_overrun_events_ns": ([[0_u64; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1]),
                "lead_used_ns": [250_000, 62_500], "lead_before_ns": [250_000, 62_500], "lead_after_ns": [250_000, 62_500], "adaptation_reason": 0});
        clean.push_str(&format!("[DEBUG] icmp-slot-timing {row}\n"));
    }
    assert!(require_complete_icmp_realtime_evidence(&clean, 1, requested_pps).is_ok());
    let fabricated_absent = mutate_first_slot(&clean, |row| {
        row["post_wait_presence"] = 0.into();
    });
    assert!(
        parse_correlated_icmp_timing_diagnostics(&fabricated_absent, 1, requested_pps).is_err()
    );
    let reordered = mutate_first_slot(&clean, |row| {
        let deadline = row["deadline_ns"].as_u64().expect("deadline");
        row["post_wait_timestamps_ns"] = serde_json::json!([
            deadline - 300,
            deadline - 400,
            deadline - 200,
            deadline - 100
        ]);
    });
    assert!(parse_correlated_icmp_timing_diagnostics(&reordered, 1, requested_pps).is_err());
    let mut with_overrun = String::new();
    for line in clean.lines() {
        if let Some(payload) = line.strip_prefix("[DEBUG] icmp-slot-timing ") {
            let mut row: serde_json::Value = serde_json::from_str(payload).expect("fixture row");
            if row["slot"] == 1 {
                let deadline = row["deadline_ns"].as_u64().expect("slot deadline");
                row["secondary"] = ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1.into();
                row["receive_overrun_count"] = 1.into();
                row["receive_overrun_stage_ids"][0] =
                    (IcmpTimingOverrunStageV1::Parse as u8).into();
                row["receive_overrun_events_ns"][0] =
                    serde_json::json!([deadline - 2_000, deadline - 2_100]);
            }
            with_overrun.push_str(&format!("[DEBUG] icmp-slot-timing {row}\n"));
        } else {
            with_overrun.push_str(line);
            with_overrun.push('\n');
        }
    }
    assert!(
        parse_correlated_icmp_timing_diagnostics(&with_overrun, 1, requested_pps).is_err(),
        "a slot event cannot disappear from summary totals"
    );
    with_overrun = with_overrun.replace("busy_stage_misses=0", "busy_stage_misses=1");
    assert!(parse_correlated_icmp_timing_diagnostics(&with_overrun, 1, requested_pps).is_ok());
    assert!(
        require_complete_icmp_realtime_evidence(&with_overrun, 1, requested_pps).is_err(),
        "a correlated secondary overrun still blocks positive certification"
    );
    for changed_window in [window_ns - 1, window_ns + 1] {
        let mut changed = String::new();
        for line in clean.lines() {
            if let Some(payload) = line.strip_prefix("[DEBUG] icmp-slot-timing ") {
                let mut row: serde_json::Value =
                    serde_json::from_str(payload).expect("fixture row");
                row["window_end_ns"] =
                    (row["deadline_ns"].as_u64().expect("deadline") + changed_window).into();
                changed.push_str(&format!("[DEBUG] icmp-slot-timing {row}\n"));
            } else {
                changed.push_str(&line.replace(
                    &format!("submission_jitter_ns={window_ns}"),
                    &format!("submission_jitter_ns={changed_window}"),
                ));
                changed.push('\n');
            }
        }
        assert!(parse_correlated_icmp_timing_diagnostics(&changed, 1, requested_pps).is_ok());
        assert!(
            require_complete_icmp_realtime_evidence(&changed, 1, requested_pps).is_err(),
            "consistent diagnostic metadata cannot redefine the immutable release window"
        );
    }
    let unclassified = clean.replace(
        "execution_domain_classified=1",
        "execution_domain_classified=0",
    );
    assert!(parse_correlated_icmp_timing_diagnostics(&unclassified, 1, requested_pps).is_ok());
    assert!(require_complete_icmp_realtime_evidence(&unclassified, 1, requested_pps).is_err());
    for field in [
        "wake_late",
        "revalidation_late",
        "descriptor_acquire_late",
        "timing_evidence_overflow",
    ] {
        assert!(
            require_complete_icmp_realtime_evidence(
                &clean.replace(&format!("{field}=0"), &format!("{field}=1")),
                1,
                requested_pps
            )
            .is_err()
        );
        assert!(
            require_complete_icmp_realtime_evidence(
                &clean.replace(&format!(" {field}=0"), ""),
                1,
                requested_pps
            )
            .is_err()
        );
    }
    assert!(
        require_complete_icmp_realtime_evidence(
            &clean.replace("backend_submission_misses=0", "backend_submission_misses=1"),
            1,
            requested_pps,
        )
        .is_err()
    );
    assert!(
        require_complete_icmp_realtime_evidence(
            &clean.replace(" backend_submission_misses=0", ""),
            1,
            requested_pps,
        )
        .is_err()
    );
    assert!(
        require_complete_icmp_realtime_evidence(
            &clean.replace("preparation_misses=0", "preparation_misses=1"),
            1,
            requested_pps,
        )
        .is_err()
    );
    assert!(require_complete_icmp_realtime_evidence("", 1, requested_pps).is_err());
    assert!(require_complete_icmp_realtime_evidence("", 0, requested_pps).is_err());
    assert!(require_complete_icmp_realtime_evidence("", 0, 0).is_err());
    assert!(require_complete_icmp_realtime_evidence(&clean, 1, 0).is_err());
    assert!(require_complete_icmp_realtime_evidence(&clean, 1, requested_pps - 1).is_err());
}
