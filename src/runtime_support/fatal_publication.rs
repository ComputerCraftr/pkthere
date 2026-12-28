use super::RuntimeFailure;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code_at;
#[cfg(not(test))]
use crate::authority::runtime_static_fatal_emergency_failure_code;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::publish_worker_reason;

#[track_caller]
pub(crate) fn publish_process_fatal(arguments: std::fmt::Arguments<'_>) {
    let caller = std::panic::Location::caller();
    let message_fingerprint = arguments
        .as_str()
        .map(static_failure_fingerprint)
        .unwrap_or(0);
    latch_runtime_fatal_emergency(
        caller.line(),
        low_fingerprint(static_failure_fingerprint(caller.file()) ^ message_fingerprint),
    );
}

#[track_caller]
pub(crate) fn publish_process_fatal_static(message: &'static str) {
    let fingerprint = static_failure_fingerprint(message);
    publish_worker_reason(Error, ProtocolState, [fingerprint, 0, 0, 0]).discard_observational();
    #[cfg(not(test))]
    latch_emergency_failure_code(runtime_static_fatal_emergency_failure_code(fingerprint));
    publish_process_fatal(format_args!("{message}"));
}

/// Publishes an already-bounded runtime failure without formatting it again
/// on the serving thread. The emergency identity remains the original
/// operation's source, rather than a caller-side wrapper that obscures the
/// failing lifecycle edge.
pub(crate) fn publish_process_runtime_failure(failure: RuntimeFailure) {
    publish_worker_reason(
        Error,
        ProtocolState,
        [
            static_failure_fingerprint(failure.source_file()),
            u64::from(failure.source_line()),
            0,
            0,
        ],
    )
    .discard_observational();
    #[cfg(not(test))]
    latch_runtime_fatal_emergency(
        failure.source_line(),
        low_fingerprint(static_failure_fingerprint(failure.source_file())),
    );
}

const fn low_fingerprint(value: u64) -> u16 {
    let bytes = value.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

pub(crate) const fn static_failure_fingerprint(message: &'static str) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let bytes = message.as_bytes();
    let mut hash = FNV_OFFSET_BASIS;
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
        index += 1;
    }
    hash
}

#[cfg(not(test))]
fn latch_runtime_fatal_emergency(source_line: u32, source_file: u16) {
    latch_emergency_failure_code(runtime_fatal_emergency_failure_code_at(
        2,
        source_line,
        source_file,
    ));
}

#[cfg(test)]
fn latch_runtime_fatal_emergency(source_line: u32, source_file: u16) {
    super::acknowledge_unavailable_target_input((source_line, source_file));
}
