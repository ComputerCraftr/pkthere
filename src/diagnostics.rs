use crate::authority::AtomicProtocolId::DiagnosticCounter;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::tags::DiagnosticCounter as DiagnosticCounterTag;
use crate::runtime_support::publish_process_fatal;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const DIAGNOSTIC_SCHEMA: u64 = 3;

static DIAGNOSTIC_SEQUENCE: DiagnosticSequenceV1 = DiagnosticSequenceV1 {
    next: AuthorityAtomic::new_u64(1, DiagnosticCounter),
};

struct DiagnosticSequenceV1 {
    next: AuthorityAtomic<DiagnosticCounterTag, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for DiagnosticSequenceV1 {}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct PacketTraceId {
    pub(crate) worker_id: usize,
    pub(crate) c2u: bool,
    pub(crate) packet_id: u64,
}

#[inline]
pub(crate) fn stamp(mut value: Value) -> Value {
    let sequence =
        match DIAGNOSTIC_SEQUENCE
            .next
            .checked_add(1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(sequence) => sequence,
            Err(sequence) => {
                publish_process_fatal(format_args!("diagnostic sequence exhausted at {sequence}"));
                sequence
            }
        };
    value["diagnostic_schema"] = DIAGNOSTIC_SCHEMA.into();
    value["diagnostic_sequence"] = sequence.into();
    value
}

#[cfg(test)]
mod tests {
    #[test]
    fn stamps_schema_and_monotonic_sequence() {
        let first = super::stamp(serde_json::json!({}));
        let second = super::stamp(serde_json::json!({}));
        assert_eq!(first["diagnostic_schema"], 3);
        let first_sequence = first["diagnostic_sequence"]
            .as_u64()
            .expect("first diagnostic sequence is required");
        let second_sequence = second["diagnostic_sequence"]
            .as_u64()
            .expect("second diagnostic sequence is required");
        assert_eq!(
            second_sequence,
            first_sequence
                .checked_add(1)
                .expect("diagnostic test sequence must not overflow")
        );
    }
}
