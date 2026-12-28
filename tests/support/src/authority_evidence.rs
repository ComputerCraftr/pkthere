use pkthere_runtime_profile::SYNC_SUBMISSION_WINDOW_V1;
use std::collections::BTreeMap;
mod timing;

const EVIDENCE_PREFIX: &str = "authority-worker-evidence ";
const DEFERRED_EVIDENCE_PREFIX: &str = "[DEBUG] authority-worker-evidence ";
const REALTIME_EVIDENCE_PREFIX: &str = "icmp-realtime-evidence ";
const DEFERRED_REALTIME_EVIDENCE_PREFIX: &str = "[DEBUG] icmp-realtime-evidence ";
const MAX_DIAGNOSTIC_CAPTURE_BYTES: u64 = 2_048;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuditDirection {
    ClientToUpstream,
    UpstreamToClient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiagnosticCaptureEvidence {
    pub copies: u64,
    pub bytes: u64,
    pub losses: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerAuthorityEvidence {
    pub worker: usize,
    pub direction: AuditDirection,
    pub ready: u64,
    pub receive: u64,
    pub admission: u64,
    pub send: u64,
    pub completion: u64,
    pub packets: u64,
    pub allocations: u64,
    pub allocation_authority_mask: u64,
    pub payload_copies: u64,
    pub endpoint_normalizations: u64,
    pub authority_acquisitions: u64,
    pub shared_rmws: u64,
    pub forbidden_authorities: u64,
    pub forbidden_rmws: u64,
    pub refcount_rmws: u64,
    pub wait_cycles: u64,
    pub invariant: String,
    pub operation: String,
    pub terminal: String,
    pub violation: u64,
    pub diagnostic_capture: DiagnosticCaptureEvidence,
    pub allocation_phase: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpRealtimeEvidence {
    pub worker: usize,
    pub counts: IcmpRealtimeCountsV1,
    pub timing: IcmpRealtimeTimingV1,
    pub execution_domain: IcmpExecutionDomainEvidenceV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpRealtimeCountsV1 {
    pub assigned_slots: u64,
    pub on_time_submissions: u64,
    pub preparation_misses: u64,
    pub wake_late: u64,
    pub revalidation_late: u64,
    pub descriptor_acquire_late: u64,
    pub timing_evidence_overflow: u64,
    pub backend_submission_misses: u64,
    pub missed_before_service: u64,
    pub busy_stage_misses: u64,
    pub syscall_failures: u64,
    pub payload_replacements: u64,
    pub payload_expirations: u64,
}

impl IcmpRealtimeCountsV1 {
    pub fn primary_total(&self) -> Option<u64> {
        [
            self.on_time_submissions,
            self.preparation_misses,
            self.wake_late,
            self.revalidation_late,
            self.descriptor_acquire_late,
            self.backend_submission_misses,
            self.missed_before_service,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpRealtimeTimingV1 {
    pub maximum_lateness_ns: u64,
    pub configured_pps: u64,
    pub worker_count: u64,
    pub submission_jitter_ns: u64,
    pub slot_guard_ns: u64,
    pub bounded_packet_stage_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpExecutionDomainEvidenceV1 {
    pub execution_domain_identity: u64,
    pub execution_domain_classified: u64,
    pub kernel_identity: u64,
    pub architecture_identity: u64,
    pub clock_backend_identity: u64,
    pub cpu_affinity_identity: u64,
    pub scheduler_policy_identity: u64,
    pub virtualization_identity: u64,
    pub ownership_topology_identity: u64,
    pub wait_strategy_identity: u64,
}

pub fn require_complete_icmp_realtime_evidence(
    stderr: &str,
    workers: usize,
    expected_pps: u64,
) -> Result<Vec<IcmpRealtimeEvidence>, String> {
    let records = correlated_realtime_records(stderr, workers, expected_pps)?;
    for record in records.values() {
        if record.counts.on_time_submissions != record.counts.assigned_slots
            || record.counts.preparation_misses != 0
            || record.counts.wake_late != 0
            || record.counts.revalidation_late != 0
            || record.counts.descriptor_acquire_late != 0
            || record.counts.backend_submission_misses != 0
            || record.counts.missed_before_service != 0
            || record.counts.busy_stage_misses != 0
            || record.counts.syscall_failures != 0
            || record.execution_domain.execution_domain_identity == 0
            || record.execution_domain.execution_domain_classified != 1
            || record.timing.slot_guard_ns == 0
            || record.timing.bounded_packet_stage_ns == 0
            || u128::from(record.timing.submission_jitter_ns)
                != SYNC_SUBMISSION_WINDOW_V1.as_nanos()
            || record.execution_domain.kernel_identity == 0
            || record.execution_domain.architecture_identity == 0
            || record.execution_domain.clock_backend_identity == 0
            || record.execution_domain.cpu_affinity_identity == 0
            || record.execution_domain.scheduler_policy_identity == 0
            || record.execution_domain.virtualization_identity == 0
            || record.execution_domain.ownership_topology_identity == 0
            || record.execution_domain.wait_strategy_identity == 0
            || u128::from(record.timing.maximum_lateness_ns) > SYNC_SUBMISSION_WINDOW_V1.as_nanos()
        {
            return Err(format!(
                "worker {} missed its requested ICMP schedule: {record:?}",
                record.worker
            ));
        }
    }
    Ok(records.into_values().collect())
}

/// Reconcile complete diagnostic records even when their run missed deadlines or
/// used an uncertified execution domain. This is not a timing acceptance gate:
/// callers must still use `require_complete_icmp_realtime_evidence` to certify.
pub fn parse_correlated_icmp_timing_diagnostics(
    stderr: &str,
    workers: usize,
    expected_pps: u64,
) -> Result<Vec<IcmpRealtimeEvidence>, String> {
    correlated_realtime_records(stderr, workers, expected_pps)
        .map(|records| records.into_values().collect())
}

fn correlated_realtime_records(
    stderr: &str,
    workers: usize,
    expected_pps: u64,
) -> Result<BTreeMap<usize, IcmpRealtimeEvidence>, String> {
    if workers == 0 || expected_pps == 0 {
        return Err("ICMP realtime evidence requires nonzero owners and rate".to_string());
    }
    let mut records = BTreeMap::new();
    for line in stderr.lines() {
        let Some(fields) = line
            .strip_prefix(REALTIME_EVIDENCE_PREFIX)
            .or_else(|| line.strip_prefix(DEFERRED_REALTIME_EVIDENCE_PREFIX))
        else {
            continue;
        };
        let record = parse_realtime_record(fields)?;
        if records.insert(record.worker, record).is_some() {
            return Err(format!(
                "duplicate ICMP realtime evidence for worker {}",
                record.worker
            ));
        }
    }
    if records.len() != workers || (0..workers).any(|worker| !records.contains_key(&worker)) {
        return Err(format!(
            "expected one ICMP realtime record for each of {workers} workers, found {:?}",
            records.keys().collect::<Vec<_>>()
        ));
    }
    for record in records.values() {
        if record.counts.assigned_slots == 0
            || record.counts.primary_total() != Some(record.counts.assigned_slots)
            || record.counts.timing_evidence_overflow != 0
            || record.timing.configured_pps != expected_pps
            || record.timing.worker_count != workers as u64
            || record.timing.submission_jitter_ns == 0
        {
            return Err(format!(
                "worker {} has incomplete ICMP timing diagnostics: {record:?}",
                record.worker
            ));
        }
    }
    timing::require_slot_records(stderr, &records)?;
    Ok(records)
}

pub fn require_complete_worker_authority_evidence(
    stderr: &str,
    worker_pairs: usize,
    maximum_load_ratio: u64,
) -> Result<Vec<WorkerAuthorityEvidence>, String> {
    let mut records = BTreeMap::new();
    for line in stderr.lines() {
        let Some(fields) = line
            .strip_prefix(EVIDENCE_PREFIX)
            .or_else(|| line.strip_prefix(DEFERRED_EVIDENCE_PREFIX))
        else {
            continue;
        };
        let record = parse_record(fields)?;
        let key = (record.worker, record.direction);
        if records.insert(key, record).is_some() {
            return Err(format!("duplicate authority evidence for {key:?}"));
        }
    }
    let expected_records = worker_pairs
        .checked_mul(2)
        .ok_or_else(|| "worker evidence count overflowed".to_string())?;
    if records.len() != expected_records {
        return Err(format!(
            "expected {expected_records} forwarding-worker records, found {}",
            records.len()
        ));
    }
    for worker in 0..worker_pairs {
        for direction in [
            AuditDirection::ClientToUpstream,
            AuditDirection::UpstreamToClient,
        ] {
            let record = records.get(&(worker, direction)).ok_or_else(|| {
                format!("missing authority evidence for worker {worker} {direction:?}")
            })?;
            validate_record(record)?;
        }
    }
    for direction in [
        AuditDirection::ClientToUpstream,
        AuditDirection::UpstreamToClient,
    ] {
        let mut counts = records
            .values()
            .filter(|record| record.direction == direction)
            .map(|record| record.completion);
        let first = counts
            .next()
            .ok_or_else(|| format!("missing {direction:?} completion evidence"))?;
        let (minimum, maximum) = counts.fold((first, first), |(minimum, maximum), count| {
            (minimum.min(count), maximum.max(count))
        });
        if maximum > minimum.saturating_mul(maximum_load_ratio) {
            return Err(format!(
                "{direction:?} worker completion load exceeded {maximum_load_ratio}:1: min={minimum}, max={maximum}"
            ));
        }
    }
    Ok(records.into_values().collect())
}

pub fn require_saturated_worker_authority_evidence(
    stderr: &str,
    worker_pairs: usize,
    maximum_load_ratio: u64,
) -> Result<Vec<WorkerAuthorityEvidence>, String> {
    let records =
        require_complete_worker_authority_evidence(stderr, worker_pairs, maximum_load_ratio)?;
    if let Some(record) = records.iter().find(|record| {
        record.diagnostic_capture.losses == 0 || record.diagnostic_capture.copies == 0
    }) {
        return Err(format!(
            "worker {} {:?} did not observe diagnostic queue saturation: {record:?}",
            record.worker, record.direction
        ));
    }
    Ok(records)
}

fn parse_record(fields: &str) -> Result<WorkerAuthorityEvidence, String> {
    let fields = parse_fields(fields)?;
    if fields.len() != 26 {
        return Err(format!(
            "authority evidence had {} fields instead of 26",
            fields.len()
        ));
    }
    Ok(WorkerAuthorityEvidence {
        worker: parse_number(&fields, "worker")?,
        direction: match required(&fields, "direction")? {
            "ClientToUpstream" => AuditDirection::ClientToUpstream,
            "UpstreamToClient" => AuditDirection::UpstreamToClient,
            value => return Err(format!("unknown authority evidence direction {value:?}")),
        },
        ready: parse_number(&fields, "ready")?,
        receive: parse_number(&fields, "receive")?,
        admission: parse_number(&fields, "admission")?,
        send: parse_number(&fields, "send")?,
        completion: parse_number(&fields, "completion")?,
        packets: parse_number(&fields, "packets")?,
        allocations: parse_number(&fields, "allocations")?,
        allocation_authority_mask: parse_hex_number(&fields, "allocation_authority_mask")?,
        payload_copies: parse_number(&fields, "payload_copies")?,
        endpoint_normalizations: parse_number(&fields, "endpoint_normalizations")?,
        authority_acquisitions: parse_number(&fields, "authority_acquisitions")?,
        shared_rmws: parse_number(&fields, "shared_rmws")?,
        forbidden_authorities: parse_number(&fields, "forbidden_authorities")?,
        forbidden_rmws: parse_number(&fields, "forbidden_rmws")?,
        refcount_rmws: parse_number(&fields, "refcount_rmws")?,
        wait_cycles: parse_number(&fields, "wait_cycles")?,
        invariant: required(&fields, "invariant")?.to_string(),
        operation: required(&fields, "operation")?.to_string(),
        terminal: required(&fields, "terminal")?.to_string(),
        violation: parse_number(&fields, "violation")?,
        diagnostic_capture: DiagnosticCaptureEvidence {
            copies: parse_number(&fields, "diagnostic_capture_copies")?,
            bytes: parse_number(&fields, "diagnostic_capture_bytes")?,
            losses: parse_number(&fields, "diagnostic_losses")?,
        },
        allocation_phase: required(&fields, "allocation_phase")?.to_string(),
    })
}

fn parse_realtime_record(fields: &str) -> Result<IcmpRealtimeEvidence, String> {
    let fields = parse_fields(fields)?;
    if fields.len() != 31 {
        return Err(format!(
            "ICMP realtime evidence had {} fields instead of 31",
            fields.len()
        ));
    }
    if required(&fields, "direction")? != "ClientToUpstream" {
        return Err("ICMP realtime evidence was not owned by a C2U worker".to_string());
    }
    Ok(IcmpRealtimeEvidence {
        worker: parse_number(&fields, "worker")?,
        counts: IcmpRealtimeCountsV1 {
            assigned_slots: parse_number(&fields, "assigned_slots")?,
            on_time_submissions: parse_number(&fields, "on_time_submissions")?,
            preparation_misses: parse_number(&fields, "preparation_misses")?,
            wake_late: parse_number(&fields, "wake_late")?,
            revalidation_late: parse_number(&fields, "revalidation_late")?,
            descriptor_acquire_late: parse_number(&fields, "descriptor_acquire_late")?,
            timing_evidence_overflow: parse_number(&fields, "timing_evidence_overflow")?,
            backend_submission_misses: parse_number(&fields, "backend_submission_misses")?,
            missed_before_service: parse_number(&fields, "missed_before_service")?,
            busy_stage_misses: parse_number(&fields, "busy_stage_misses")?,
            syscall_failures: parse_number(&fields, "syscall_failures")?,
            payload_replacements: parse_number(&fields, "payload_replacements")?,
            payload_expirations: parse_number(&fields, "payload_expirations")?,
        },
        timing: IcmpRealtimeTimingV1 {
            maximum_lateness_ns: parse_number(&fields, "maximum_lateness_ns")?,
            configured_pps: parse_number(&fields, "configured_pps")?,
            worker_count: parse_number(&fields, "worker_count")?,
            submission_jitter_ns: parse_number(&fields, "submission_jitter_ns")?,
            slot_guard_ns: parse_number(&fields, "slot_guard_ns")?,
            bounded_packet_stage_ns: parse_number(&fields, "bounded_packet_stage_ns")?,
        },
        execution_domain: IcmpExecutionDomainEvidenceV1 {
            execution_domain_identity: parse_number(&fields, "execution_domain_identity")?,
            execution_domain_classified: parse_number(&fields, "execution_domain_classified")?,
            kernel_identity: parse_number(&fields, "kernel_identity")?,
            architecture_identity: parse_number(&fields, "architecture_identity")?,
            clock_backend_identity: parse_number(&fields, "clock_backend_identity")?,
            cpu_affinity_identity: parse_number(&fields, "cpu_affinity_identity")?,
            scheduler_policy_identity: parse_number(&fields, "scheduler_policy_identity")?,
            virtualization_identity: parse_number(&fields, "virtualization_identity")?,
            ownership_topology_identity: parse_number(&fields, "ownership_topology_identity")?,
            wait_strategy_identity: parse_number(&fields, "wait_strategy_identity")?,
        },
    })
}

fn parse_fields(fields: &str) -> Result<BTreeMap<&str, &str>, String> {
    fields
        .split_ascii_whitespace()
        .map(|field| {
            field
                .split_once('=')
                .ok_or_else(|| format!("malformed authority evidence field {field:?}"))
        })
        .collect()
}

fn required<'a>(fields: &'a BTreeMap<&str, &str>, name: &str) -> Result<&'a str, String> {
    fields
        .get(name)
        .copied()
        .ok_or_else(|| format!("authority evidence omitted {name}"))
}

fn parse_number<T>(fields: &BTreeMap<&str, &str>, name: &str) -> Result<T, String>
where
    T: std::str::FromStr,
{
    required(fields, name)?
        .parse()
        .map_err(|_| format!("authority evidence {name} was not an integer"))
}

fn parse_hex_number(fields: &BTreeMap<&str, &str>, name: &str) -> Result<u64, String> {
    let value = required(fields, name)?;
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| format!("authority evidence {name} omitted its hexadecimal prefix"))?;
    u64::from_str_radix(digits, 16)
        .map_err(|_| format!("authority evidence {name} was not a hexadecimal integer"))
}

fn validate_record(record: &WorkerAuthorityEvidence) -> Result<(), String> {
    if record.ready != 1
        || record.receive == 0
        || record.admission == 0
        || record.send == 0
        || record.completion == 0
        || record.packets == 0
    {
        return Err(format!(
            "worker {} {:?} did not traverse every forwarding stage: {record:?}",
            record.worker, record.direction
        ));
    }
    if record.packets > record.completion
        || record.completion > record.send
        || record.admission > record.receive
    {
        return Err(format!(
            "worker {} {:?} published inconsistent pipeline counts: {record:?}",
            record.worker, record.direction
        ));
    }
    if record.allocations != 0
        || record.allocation_authority_mask != 0
        || record.payload_copies != 0
        || record.endpoint_normalizations != 0
        || record.forbidden_authorities != 0
        || record.forbidden_rmws != 0
        || record.refcount_rmws != 0
        || record.invariant != "none"
        || record.operation != "None"
        || record.terminal != "Completed"
        || record.violation != 0
        || record.allocation_phase != "none"
    {
        return Err(format!(
            "worker {} {:?} violated stable-path authority requirements: {record:?}",
            record.worker, record.direction
        ));
    }
    if (record.diagnostic_capture.copies == 0) != (record.diagnostic_capture.bytes == 0)
        || record.diagnostic_capture.bytes
            > record
                .diagnostic_capture
                .copies
                .saturating_mul(MAX_DIAGNOSTIC_CAPTURE_BYTES)
    {
        return Err(format!(
            "worker {} {:?} published inconsistent or unbounded diagnostic detail evidence: {record:?}",
            record.worker, record.direction
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
