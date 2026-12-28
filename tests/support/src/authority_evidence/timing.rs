//! Structural JSON timing observations, reconciled with the terminal summary.
//! No record is itself an authority to declare that a send occurred.
use super::IcmpRealtimeEvidence;
use pkthere_runtime_profile::{
    ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1, ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
    ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1, ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1,
    ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1, ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1,
    ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1, ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1,
    ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1, ICMP_TIMING_RECORD_SCHEMA_V1,
    IcmpTimingOverrunStageV1, IcmpTimingTuningProfileV1,
};
use serde_json::Value;
use std::collections::BTreeMap;

const PREFIX: &str = "icmp-slot-timing ";
const DEBUG_PREFIX: &str = "[DEBUG] icmp-slot-timing ";

#[derive(Default)]
struct OwnerRecords {
    next_slot: Option<u64>,
    next_deadline: Option<u64>,
    stride: u64,
    period_ns: u64,
    generation: u64,
    next_leads: Option<[u64; 2]>,
    counts: [u64; 7],
    maximum_lateness_ns: u64,
    receive_overrun_count: u64,
}

pub(super) fn require_slot_records(
    output: &str,
    summaries: &BTreeMap<usize, IcmpRealtimeEvidence>,
) -> Result<(), String> {
    let mut owners: BTreeMap<usize, OwnerRecords> = BTreeMap::new();
    for line in output.lines() {
        if line.contains("icmp-timing-evidence-invalid ") {
            return Err("timing collector reported invalid evidence".to_owned());
        }
        let Some(payload) = line
            .strip_prefix(PREFIX)
            .or_else(|| line.strip_prefix(DEBUG_PREFIX))
        else {
            continue;
        };
        let row: Value =
            serde_json::from_str(payload).map_err(|error| format!("invalid slot JSON: {error}"))?;
        let object = row.as_object().ok_or("slot record is not an object")?;
        let fields = [
            "schema",
            "owner",
            "slot",
            "slot_count",
            "slot_stride",
            "period_ns",
            "tuning_generation",
            "deadline_ns",
            "window_end_ns",
            "terminal_at_ns",
            "stage_presence",
            "stage_timestamps_ns",
            "post_wait_presence",
            "post_wait_timestamps_ns",
            "primary",
            "secondary",
            "receive_overrun_count",
            "receive_overrun_stage_ids",
            "receive_overrun_events_ns",
            "boundary",
            "lead_used_ns",
            "lead_before_ns",
            "lead_after_ns",
            "adaptation_reason",
        ];
        if object.len() != fields.len()
            || fields.iter().any(|field| !object.contains_key(*field))
            || number(&row, "schema")? != ICMP_TIMING_RECORD_SCHEMA_V1
            || row["boundary"] != "userspace-syscall"
        {
            return Err("slot evidence schema or boundary identity differs".to_owned());
        }
        let owner =
            usize::try_from(number(&row, "owner")?).map_err(|_| "slot owner is out of range")?;
        let summary = summaries
            .get(&owner)
            .ok_or("slot record has no terminal owner summary")?;
        let state = owners.entry(owner).or_default();
        consume_row(state, &row, summary)?;
    }
    if owners.len() != summaries.len() {
        return Err("missing correlated slot observations".to_owned());
    }
    for (owner, state) in owners {
        let summary = summaries.get(&owner).ok_or("slot owner disappeared")?;
        let counts = summary.counts;
        let expected = [
            counts.on_time_submissions,
            counts.preparation_misses,
            counts.wake_late,
            counts.revalidation_late,
            counts.descriptor_acquire_late,
            counts.backend_submission_misses,
            counts.missed_before_service,
        ];
        if state.counts != expected
            || state.maximum_lateness_ns != summary.timing.maximum_lateness_ns
            || state.receive_overrun_count != counts.busy_stage_misses
        {
            return Err(format!(
                "owner {owner} slot records disagree with primary/secondary totals or lateness"
            ));
        }
    }
    Ok(())
}

fn number(row: &Value, field: &str) -> Result<u64, String> {
    row[field]
        .as_u64()
        .ok_or_else(|| format!("slot field {field} is not an unsigned integer"))
}

fn consume_row(
    state: &mut OwnerRecords,
    row: &Value,
    summary: &IcmpRealtimeEvidence,
) -> Result<(), String> {
    let slot = number(row, "slot")?;
    let count = number(row, "slot_count")?;
    let stride = number(row, "slot_stride")?;
    let period = number(row, "period_ns")?;
    let generation = number(row, "tuning_generation")?;
    let deadline = number(row, "deadline_ns")?;
    let window_end = number(row, "window_end_ns")?;
    let terminal = number(row, "terminal_at_ns")?;
    let primary =
        usize::try_from(number(row, "primary")?).map_err(|_| "slot primary is out of range")?;
    let secondary = number(row, "secondary")?;
    let presence = number(row, "stage_presence")?;
    let stamps: [u64; 9] = serde_json::from_value(row["stage_timestamps_ns"].clone())
        .map_err(|_| "slot stage timestamps are not nine unsigned integers")?;
    validate_post_wait(row, secondary, count, window_end, terminal)?;
    validate_preparation_blocker(secondary, primary, count)?;
    let overruns = validate_receive_overruns(row, secondary, count, terminal)?;
    let [used, before, after] = validate_tuning(row, primary)?;
    if let Some(previous) = state.next_leads {
        let central = number(row, "adaptation_reason")? == 4;
        if (central && (before != previous || generation <= state.generation))
            || (!central && (used != previous || generation != state.generation))
        {
            return Err(
                "slot settings or generation changed without coherent boundary adoption".to_owned(),
            );
        }
    }
    if primary >= state.counts.len()
        || count == 0
        || stride == 0
        || period == 0
        || generation == 0
        || generation < state.generation
        || secondary > u64::from(u16::MAX)
        || presence > 511
        || window_end.checked_sub(deadline) != Some(summary.timing.submission_jitter_ns)
        || period != 1_000_000_000_u64 / summary.timing.configured_pps
    {
        return Err("slot timing dimensions, generation or primary identity is invalid".to_owned());
    }
    if let Some(next) = state.next_slot
        && (slot != next
            || state.next_deadline != Some(deadline)
            || stride != state.stride
            || period != state.period_ns)
    {
        return Err("duplicate, missing, reordered or retimed assigned slot".to_owned());
    }
    if count > 1 && (primary != 6 || presence != 0) {
        return Err("only unentered missed slots may use a compact range".to_owned());
    }
    for (index, stamp) in stamps.iter().enumerate() {
        if presence & (1 << index) == 0 && *stamp != 0 {
            return Err("unreached slot stage has a fabricated timestamp".to_owned());
        }
        if index != 2 && presence & (1 << index) != 0 && *stamp > terminal {
            return Err("slot stage occurs after its causal terminal".to_owned());
        }
    }
    for (start, end) in [(0, 1), (4, 5), (6, 7)] {
        if presence & (1 << end) != 0
            && (presence & (1 << start) == 0 || stamps[start] > stamps[end])
        {
            return Err("slot stage completed without an ordered start".to_owned());
        }
    }
    if primary == 0 {
        let required = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8);
        if presence & required != required
            || terminal != stamps[8]
            || !(deadline..=window_end).contains(&stamps[8])
            || stamps[1] > stamps[4]
            || stamps[5] > stamps[6]
            || stamps[7] > stamps[8]
        {
            return Err(
                "submitted slot lacks ordered causal stages inside its immutable window".to_owned(),
            );
        }
    } else if primary == 2 && presence & ((1 << 2) | (1 << 3)) != ((1 << 2) | (1 << 3)) {
        return Err("wake lateness lacks actual wait/resumption evidence".to_owned());
    }
    let advance = count.checked_mul(stride).ok_or("slot range overflows")?;
    let last_window = window_end
        .checked_add(
            (count - 1)
                .checked_mul(stride)
                .and_then(|distance| distance.checked_mul(period))
                .ok_or("missed range deadline overflows")?,
        )
        .ok_or("missed range window overflows")?;
    if count > 1 && terminal <= last_window {
        return Err("compact range includes a slot not yet missed at observation".to_owned());
    }
    state.next_slot = Some(
        slot.checked_add(advance)
            .ok_or("slot range endpoint overflows")?,
    );
    state.next_deadline = Some(
        deadline
            .checked_add(
                advance
                    .checked_mul(period)
                    .ok_or("deadline range overflows")?,
            )
            .ok_or("deadline endpoint overflows")?,
    );
    state.stride = stride;
    state.period_ns = period;
    state.generation = generation;
    state.next_leads = Some(after);
    state.counts[primary] = state.counts[primary]
        .checked_add(count)
        .ok_or("slot count overflows")?;
    state.receive_overrun_count = state
        .receive_overrun_count
        .checked_add(overruns)
        .ok_or("receive overrun count overflows")?;
    // Every category uses the same absolute deadline origin. For a skipped
    // range, the first slot has the largest lateness at its common observation.
    state.maximum_lateness_ns = state
        .maximum_lateness_ns
        .max(terminal.saturating_sub(deadline));
    Ok(())
}

fn validate_preparation_blocker(
    secondary: u64,
    primary: usize,
    slot_count: u64,
) -> Result<(), String> {
    let eligible = secondary & u64::from(ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1) != 0;
    let probed = secondary & u64::from(ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1) != 0;
    let blocker = secondary & u64::from(ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1);
    if (probed && !eligible)
        || (blocker != 0 && !probed)
        || (slot_count > 1 && (eligible || probed))
    {
        return Err("preparation eligibility, probe and blocker causality is invalid".to_owned());
    }
    if blocker != 0 && (blocker.count_ones() != 1 || slot_count != 1 || !matches!(primary, 1 | 6)) {
        return Err(
            "preparation blocker must be one exact cause on a singleton unprepared terminal"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_post_wait(
    row: &Value,
    secondary: u64,
    slot_count: u64,
    window_end: u64,
    terminal: u64,
) -> Result<(), String> {
    let presence = number(row, "post_wait_presence")?;
    let stamps: [u64; 4] = serde_json::from_value(row["post_wait_timestamps_ns"].clone())
        .map_err(|_| "post-wait timestamps are not four unsigned integers")?;
    if presence > 15 || (slot_count > 1 && presence != 0) {
        return Err("post-wait stage presence is invalid".to_owned());
    }
    for (index, stamp) in stamps.iter().enumerate() {
        let present = presence & (1 << index) != 0;
        if (!present && *stamp != 0) || (present && *stamp > terminal) {
            return Err("post-wait stage has fabricated or post-terminal evidence".to_owned());
        }
        if present && index != 0 && presence & (1 << (index - 1)) == 0 {
            return Err("post-wait stage lacks its causal predecessor".to_owned());
        }
    }
    for index in 1..stamps.len() {
        if presence & (1 << index) != 0 && stamps[index - 1] > stamps[index] {
            return Err("post-wait stages are not causally ordered".to_owned());
        }
    }
    let expected = if presence & 1 != 0 && stamps[0] > window_end {
        u64::from(ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1)
    } else if presence & 2 != 0 && stamps[1] > window_end {
        u64::from(ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1)
    } else if presence & 4 != 0 && stamps[2] > window_end {
        u64::from(ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1)
    } else if presence & 8 != 0 && stamps[3] > window_end {
        u64::from(ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1)
    } else {
        0
    };
    let mask = u64::from(
        ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1
            | ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1
            | ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1
            | ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
    );
    if secondary & mask != expected {
        return Err("post-wait lateness bit is not the first measured window crossing".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod post_wait_tests {
    use super::{validate_post_wait, validate_preparation_blocker};
    use pkthere_runtime_profile::{
        ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1, ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
        ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
        ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1,
        ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1,
        ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1, ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
        ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1,
    };

    #[test]
    fn first_actual_post_wait_window_crossing_selects_the_exact_secondary_bit() {
        let window_end = 100;
        let terminal = 200;
        for (stamps, bit) in [
            (
                [101, 102, 103, 104],
                ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1,
            ),
            (
                [99, 101, 102, 103],
                ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
            ),
            (
                [98, 99, 101, 102],
                ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
            ),
            (
                [97, 98, 99, 101],
                ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
            ),
        ] {
            let row = serde_json::json!({
                "post_wait_presence": 15,
                "post_wait_timestamps_ns": stamps,
            });
            assert!(validate_post_wait(&row, u64::from(bit), 1, window_end, terminal).is_ok());
            assert!(validate_post_wait(&row, 0, 1, window_end, terminal).is_err());
        }
    }

    #[test]
    fn preparation_blocker_is_exact_and_only_labels_an_unprepared_singleton() {
        let snapshot = u64::from(ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1);
        let runway = u64::from(ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1);
        let eligible = u64::from(ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1);
        let probed = u64::from(ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1);
        assert!(validate_preparation_blocker(eligible | probed | snapshot, 1, 1).is_ok());
        assert!(validate_preparation_blocker(eligible | probed | runway, 6, 1).is_ok());
        assert!(validate_preparation_blocker(eligible | probed | snapshot | runway, 6, 1).is_err());
        assert!(validate_preparation_blocker(eligible | snapshot, 6, 1).is_err());
        assert!(validate_preparation_blocker(probed, 6, 1).is_err());
        assert!(validate_preparation_blocker(eligible | probed | snapshot, 0, 1).is_err());
        assert!(validate_preparation_blocker(eligible | probed | snapshot, 6, 2).is_err());
    }
}

fn validate_receive_overruns(
    row: &Value,
    secondary: u64,
    slot_count: u64,
    terminal: u64,
) -> Result<u64, String> {
    let count = number(row, "receive_overrun_count")?;
    let stages: [u8; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1] =
        serde_json::from_value(row["receive_overrun_stage_ids"].clone())
            .map_err(|_| "receive overrun stages have an invalid fixed shape")?;
    let events: [[u64; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1] =
        serde_json::from_value(row["receive_overrun_events_ns"].clone())
            .map_err(|_| "receive overrun events have an invalid fixed shape")?;
    if count > events.len() as u64
        || (slot_count > 1 && count != 0)
        || (count != 0) != (secondary & u64::from(ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1) != 0)
    {
        return Err("receive overrun count, secondary cause or slot range is invalid".to_owned());
    }
    let mut previous_observation = 0;
    for (index, [observed, cutoff]) in events.into_iter().enumerate() {
        if (index as u64) < count {
            IcmpTimingOverrunStageV1::try_from(stages[index])
                .map_err(|_| "receive overrun has an unknown stage identity")?;
            if observed < cutoff || observed < previous_observation || observed > terminal {
                return Err("receive overrun lacks ordered causal boundary observations".to_owned());
            }
            previous_observation = observed;
        } else if stages[index] != 0 || [observed, cutoff] != [0, 0] {
            return Err("unreached receive overrun has fabricated evidence".to_owned());
        }
    }
    Ok(count)
}

fn validate_tuning(row: &Value, primary: usize) -> Result<[[u64; 2]; 3], String> {
    let mut pairs = [[0_u64; 2]; 3];
    let quantum = IcmpTimingTuningProfileV1::QUANTUM_NS;
    for (index, field) in ["lead_used_ns", "lead_before_ns", "lead_after_ns"]
        .into_iter()
        .enumerate()
    {
        let pair: [u64; 2] = serde_json::from_value(row[field].clone())
            .map_err(|_| "timing leads must be preparation/wake pairs")?;
        let valid = pair[0].is_multiple_of(quantum)
            && pair[1].is_multiple_of(quantum)
            && (u64::from(IcmpTimingTuningProfileV1::PREPARATION_MIN)
                ..=u64::from(IcmpTimingTuningProfileV1::PREPARATION_MAX))
                .contains(&(pair[0] / quantum))
            && (u64::from(IcmpTimingTuningProfileV1::WAKE_MIN)
                ..=u64::from(IcmpTimingTuningProfileV1::WAKE_MAX))
                .contains(&(pair[1] / quantum));
        if !valid {
            return Err("timing lead exceeds the shared tuning profile".to_owned());
        }
        pairs[index] = pair;
    }
    let [used, before, after] = pairs;
    let valid = match number(row, "adaptation_reason")? {
        0 => used == before && before == after,
        1 => {
            primary == 1
                && used == before
                && after[0] > before[0]
                && after[0]
                    == (before[0]
                        + quantum * u64::from(IcmpTimingTuningProfileV1::PREPARATION_INCREASE))
                    .min(quantum * u64::from(IcmpTimingTuningProfileV1::PREPARATION_MAX))
                && after[1] == before[1]
        }
        2 => {
            primary == 2
                && used == before
                && after[1] > before[1]
                && after[1]
                    == (before[1] + quantum * u64::from(IcmpTimingTuningProfileV1::WAKE_INCREASE))
                        .min(quantum * u64::from(IcmpTimingTuningProfileV1::WAKE_MAX))
                && after[0] == before[0]
        }
        3 => {
            primary == 0
                && used == before
                && ((after[0] + quantum == before[0] && after[1] == before[1])
                    || (after[1] + quantum == before[1] && after[0] == before[0]))
        }
        4 => used == after,
        _ => false,
    };
    if !valid {
        return Err("timing adaptation reason or actual slot settings disagree".to_owned());
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::{OwnerRecords, consume_row};
    use crate::authority_evidence::{
        IcmpExecutionDomainEvidenceV1, IcmpRealtimeCountsV1, IcmpRealtimeEvidence,
        IcmpRealtimeTimingV1,
    };
    use pkthere_runtime_profile::{
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1,
        ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1, ICMP_TIMING_RECORD_SCHEMA_V1,
        IcmpTimingOverrunStageV1, SYNC_SUBMISSION_WINDOW_V1,
    };
    use serde_json::{Value, json};

    fn fixture() -> (IcmpRealtimeEvidence, Value) {
        let summary = IcmpRealtimeEvidence {
            worker: 0,
            counts: IcmpRealtimeCountsV1 {
                assigned_slots: 0,
                on_time_submissions: 0,
                preparation_misses: 0,
                wake_late: 0,
                revalidation_late: 0,
                descriptor_acquire_late: 0,
                timing_evidence_overflow: 0,
                backend_submission_misses: 0,
                missed_before_service: 0,
                busy_stage_misses: 0,
                syscall_failures: 0,
                payload_replacements: 0,
                payload_expirations: 0,
            },
            timing: IcmpRealtimeTimingV1 {
                configured_pps: u64::from(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1),
                worker_count: 1,
                maximum_lateness_ns: 0,
                submission_jitter_ns: u64::try_from(SYNC_SUBMISSION_WINDOW_V1.as_nanos())
                    .expect("shared window fits observation"),
                slot_guard_ns: 1,
                bounded_packet_stage_ns: 1,
            },
            execution_domain: IcmpExecutionDomainEvidenceV1 {
                execution_domain_identity: 1,
                execution_domain_classified: 1,
                kernel_identity: 1,
                architecture_identity: 1,
                clock_backend_identity: 1,
                cpu_affinity_identity: 1,
                scheduler_policy_identity: 1,
                virtualization_identity: 1,
                ownership_topology_identity: 1,
                wait_strategy_identity: 1,
            },
        };
        let row = json!({"schema": ICMP_TIMING_RECORD_SCHEMA_V1, "owner": 0, "slot": 1, "slot_count": 1, "slot_stride": 1,
            "period_ns": 1_000_000, "tuning_generation": 1, "deadline_ns": 1_000_000,
            "window_end_ns": 1_250_000, "terminal_at_ns": 1_000_000, "stage_presence": 499,
            "stage_timestamps_ns": [750_000, 800_000, 0, 0, 999_000, 999_100, 999_200, 999_300, 1_000_000],
            "post_wait_presence": 15, "post_wait_timestamps_ns": [999_400, 999_500, 999_600, 999_700],
            "primary": 0, "secondary": 0, "boundary": "userspace-syscall",
            "receive_overrun_count": 0,
            "receive_overrun_stage_ids": ([0_u8; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1]),
            "receive_overrun_events_ns": ([[0_u64; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1]),
            "lead_used_ns": [250_000, 62_500], "lead_before_ns": [250_000, 62_500], "lead_after_ns": [250_000, 62_500], "adaptation_reason": 0});
        (summary, row)
    }

    #[test]
    fn receive_overruns_are_bounded_causal_and_not_primary_misses() {
        let (summary, mut row) = fixture();
        row["receive_overrun_count"] = json!(2);
        row["secondary"] = json!(ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1);
        row["receive_overrun_stage_ids"] = json!([
            IcmpTimingOverrunStageV1::Parse as u8,
            IcmpTimingOverrunStageV1::Dispatch as u8,
            0,
            0
        ]);
        row["receive_overrun_events_ns"] =
            json!([[998_000, 997_900], [998_100, 997_900], [0, 0], [0, 0]]);
        let mut state = OwnerRecords::default();
        consume_row(&mut state, &row, &summary).expect("two correlated secondary events");
        assert_eq!(state.receive_overrun_count, 2);
        assert_eq!(state.counts, [1, 0, 0, 0, 0, 0, 0]);
        for (field, value) in [
            ("secondary", json!(0)),
            ("receive_overrun_count", json!(5)),
            ("receive_overrun_count", json!(1)),
            ("receive_overrun_stage_ids", json!([0, 6, 0, 0])),
            ("receive_overrun_stage_ids", json!([4, 255, 0, 0])),
            ("receive_overrun_stage_ids", json!([4, 6, 5, 0])),
            ("slot_count", json!(2)),
            (
                "receive_overrun_events_ns",
                json!([[997_899, 997_900], [998_100, 997_900], [0, 0], [0, 0]]),
            ),
            (
                "receive_overrun_events_ns",
                json!([[998_100, 997_900], [998_000, 997_900], [0, 0], [0, 0]]),
            ),
            (
                "receive_overrun_events_ns",
                json!([[998_000, 997_900], [1_000_001, 997_900], [0, 0], [0, 0]]),
            ),
            ("receive_overrun_events_ns", json!([[998_000, 997_900]])),
        ] {
            let mut invalid = row.clone();
            invalid[field] = value;
            assert!(
                consume_row(&mut OwnerRecords::default(), &invalid, &summary).is_err(),
                "accepted invalid {field}"
            );
        }
    }

    #[test]
    fn timing_observations_reject_missing_stages_reordering_and_duplicate_slots() {
        let (summary, row) = fixture();
        let mut state = OwnerRecords::default();
        consume_row(&mut state, &row, &summary).expect("complete positive observation");
        assert!(consume_row(&mut state, &row, &summary).is_err());
        for (field, value) in [
            ("stage_presence", json!(0)),
            ("slot_count", json!(2)),
            ("primary", json!(2)),
            ("window_end_ns", json!(1_300_000)),
            ("tuning_generation", json!(0)),
            ("terminal_at_ns", json!(999_999)),
        ] {
            let mut invalid = row.clone();
            invalid[field] = value;
            assert!(
                consume_row(&mut OwnerRecords::default(), &invalid, &summary).is_err(),
                "accepted {field}"
            );
        }
    }

    #[test]
    fn compact_skips_expand_arithmetically_and_reject_overflow() {
        let (summary, mut row) = fixture();
        row["primary"] = json!(6);
        row["slot_count"] = json!(1_000_000);
        row["slot_stride"] = json!(3);
        row["stage_presence"] = json!(0);
        row["stage_timestamps_ns"] = serde_json::to_value([0_u64; 9]).expect("empty stages");
        row["post_wait_presence"] = json!(0);
        row["post_wait_timestamps_ns"] = serde_json::to_value([0_u64; 4]).expect("empty stages");
        row["terminal_at_ns"] = json!(3_000_000_000_000_u64);
        let mut state = OwnerRecords::default();
        consume_row(&mut state, &row, &summary).expect("compact range");
        assert_eq!(state.next_slot, Some(3_000_001));
        assert_eq!(state.counts[6], 1_000_000);
        assert_eq!(state.maximum_lateness_ns, 2_999_999_000_000);
        row["terminal_at_ns"] = json!(1_000_000);
        assert!(consume_row(&mut OwnerRecords::default(), &row, &summary).is_err());
        row["slot_count"] = json!(u64::MAX);
        assert!(consume_row(&mut OwnerRecords::default(), &row, &summary).is_err());
    }

    #[test]
    fn generation_adoption_is_explicit_even_when_lead_values_do_not_change() {
        let (summary, first) = fixture();
        let mut second = first.clone();
        second["slot"] = json!(2);
        for field in ["deadline_ns", "window_end_ns", "terminal_at_ns"] {
            second[field] = json!(second[field].as_u64().expect("time") + 1_000_000);
        }
        for stamp in second["stage_timestamps_ns"]
            .as_array_mut()
            .expect("stages")
        {
            let value = stamp.as_u64().expect("stage time");
            if value != 0 {
                *stamp = json!(value + 1_000_000);
            }
        }
        second["tuning_generation"] = json!(2);
        let mut state = OwnerRecords::default();
        consume_row(&mut state, &first, &summary).expect("initial slot");
        assert!(consume_row(&mut state, &second, &summary).is_err());
        second["adaptation_reason"] = json!(4);
        consume_row(&mut state, &second, &summary).expect("explicit equal-lead adoption");
        let mut invalid = first.clone();
        invalid["lead_after_ns"] = json!([234_375, 46_875]);
        invalid["adaptation_reason"] = json!(3);
        assert!(
            consume_row(&mut OwnerRecords::default(), &invalid, &summary).is_err(),
            "cannot decrease both leads under one adjustment"
        );
    }
}
