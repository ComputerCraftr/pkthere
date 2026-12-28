use crate::cli::RuntimeConfig;
use crate::deferred_observability::DiagnosticCodeV1::HandshakeTrace;
use crate::deferred_observability::DiagnosticDirectionV1::ClientToUpstream;
use crate::deferred_observability::DiagnosticDirectionV1::UpstreamToClient;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::publish_worker_record;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::{DroppedReplyIdHandshakeV1, ExpiredReplyIdHandshakeV1};

const ABSENT: u64 = u64::MAX;
const TIMEOUT: u64 = 5;
const RESET: u64 = 6;

pub(crate) fn log_handshake_timeout(
    cfg: &RuntimeConfig,
    worker_id: usize,
    expired: ExpiredReplyIdHandshakeV1,
) {
    if !cfg.debug_logs.handshake {
        return;
    }
    let mut record = handshake_record(worker_id, true, TIMEOUT);
    record.session = expired.instance;
    record.values[1] = u64::from(expired.expected_ack_destination_id);
    record.values[6] = u64::try_from(expired.buffered_len).unwrap_or(u64::MAX);
    record.values[7] = trace_packet(expired.buffered_trace);
    record.values[9] = 8;
    record.values[10] = expired.started_s;
    record.values[12] = trace_direction(expired.buffered_trace);
    publish(record);
}

pub(crate) fn log_handshake_reset(
    cfg: &RuntimeConfig,
    worker_id: usize,
    reason: &'static str,
    dropped: Option<DroppedReplyIdHandshakeV1>,
) {
    if !cfg.debug_logs.handshake {
        return;
    }
    let mut record = handshake_record(worker_id, true, RESET);
    record.values[9] = reset_reason_code(reason);
    if let Some(dropped) = dropped {
        record.session = dropped.instance;
        record.values[1] = u64::from(dropped.expected_ack_destination_id);
        record.values[6] = u64::try_from(dropped.buffered_len).unwrap_or(u64::MAX);
        record.values[7] = trace_packet(dropped.buffered_trace);
        record.values[12] = trace_direction(dropped.buffered_trace);
    }
    publish(record);
}

fn handshake_record(worker: usize, c2u: bool, transition: u64) -> DiagnosticRecordV1 {
    let direction = if c2u {
        ClientToUpstream
    } else {
        UpstreamToClient
    };
    let mut record = DiagnosticRecordV1::worker(Debug, HandshakeTrace, worker, direction);
    record.values[0] = transition;
    record.values[1] = ABSENT;
    record.values[7] = ABSENT;
    record.values[8] = ABSENT;
    record.values[12] = ABSENT;
    record.values[13] = ABSENT;
    record
}

fn publish(record: DiagnosticRecordV1) {
    publish_worker_record(record, None).discard_observational();
}

const fn trace_packet(trace: Option<PacketTraceId>) -> u64 {
    match trace {
        Some(trace) => trace.packet_id,
        None => ABSENT,
    }
}

fn trace_direction(trace: Option<PacketTraceId>) -> u64 {
    match trace {
        Some(trace) => {
            if trace.c2u {
                1
            } else {
                0
            }
        }
        None => ABSENT,
    }
}

fn reset_reason_code(reason: &str) -> u64 {
    match reason.as_bytes() {
        b"idle-timeout" => 9,
        b"handshake-timeout" => 10,
        _ => 11,
    }
}
