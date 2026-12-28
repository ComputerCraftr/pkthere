use super::{
    ACQUISITIONS, ALLOCATION_VIOLATIONS, ALLOCATION_VIOLATIONS_BY_AUTHORITY, FAILED,
    FORBIDDEN_AUTHORITY_ACQUISITIONS, FORBIDDEN_REFCOUNT_RMWS, FORBIDDEN_SHARED_RMWS, HELD,
    OPERATION_COUNTS, OPERATIONS, PIPELINE_STAGES, PROTOCOL_RMWS, SHARED_RMWS, VIOLATION_CODE,
    VIOLATION_INVARIANT, VIOLATION_OPERATION, WAITS, WORKER_ADMISSIONS, WORKER_ALLOCATIONS,
    WORKER_DIAGNOSTIC_CAPTURE_BYTES, WORKER_DIAGNOSTIC_CAPTURE_COPIES, WORKER_DIAGNOSTIC_LOSSES,
    WORKER_ENDPOINT_NORMALIZATIONS, WORKER_ICMP_REALTIME, WORKER_IDENTITY, WORKER_PACKETS,
    WORKER_PAYLOAD_COPIES, WORKER_PHASE, WORKER_READY, mark_failed, mark_worker_violation,
};
use crate::authority::IcmpRealtimeAuditEvidenceV1;
use crate::authority::runtime_wait::finalize_current_thread;
use crate::authority::runtime_wait::initialize_current_thread;
use crate::authority::worker_audit::AuditTerminalReason;
use crate::authority::{
    AtomicProtocolId, AuditThreadRecord, AuthorityId, OperationId, WaitId, WorkerAuditIdentity,
    WorkerAuditInvariant, WorkerAuditPhase, WorkerObservabilityAuditV1,
};
use std::cell::Cell;

pub(in crate::authority) enum WorkerCounter {
    #[cfg(not(loom))]
    Allocation,
    #[cfg(test)]
    PayloadCopy,
    EndpointNormalization,
    ForbiddenAuthorityAcquisition,
    ForbiddenRefcountRmw,
    ForbiddenSharedRmw,
}

pub(in crate::authority) fn increment_worker_counter(counter: WorkerCounter) {
    if !WORKER_IDENTITY.with(|identity| identity.get().is_some()) {
        return;
    }
    match counter {
        #[cfg(not(loom))]
        WorkerCounter::Allocation => WORKER_ALLOCATIONS.with(increment_counter_cell),
        #[cfg(test)]
        WorkerCounter::PayloadCopy => WORKER_PAYLOAD_COPIES.with(increment_counter_cell),
        WorkerCounter::EndpointNormalization => {
            WORKER_ENDPOINT_NORMALIZATIONS.with(increment_counter_cell);
        }
        WorkerCounter::ForbiddenAuthorityAcquisition => {
            FORBIDDEN_AUTHORITY_ACQUISITIONS.with(increment_counter_cell);
        }
        WorkerCounter::ForbiddenRefcountRmw => FORBIDDEN_REFCOUNT_RMWS.with(increment_counter_cell),
        WorkerCounter::ForbiddenSharedRmw => FORBIDDEN_SHARED_RMWS.with(increment_counter_cell),
    }
}

fn increment_counter_cell(count: &Cell<u64>) {
    match count.get().checked_add(1) {
        Some(next) => count.set(next),
        None => mark_failed(),
    }
}

pub(crate) fn record_pipeline_stage(direction: bool, stage: usize) {
    if !WORKER_IDENTITY.with(|identity| identity.get().is_some()) {
        #[cfg(test)]
        return;
        #[cfg(not(test))]
        {
            mark_failed();
            return;
        }
    }
    let identity_matches = WORKER_IDENTITY.with(|identity| {
        identity.get().is_some_and(|identity| {
            matches!(
                (identity.direction, direction),
                (crate::authority::AuditDirection::ClientToUpstream, true)
                    | (crate::authority::AuditDirection::UpstreamToClient, false)
            )
        })
    });
    if !identity_matches {
        mark_worker_violation(WorkerAuditInvariant::PipelineParticipation, None);
        mark_failed();
        return;
    }
    PIPELINE_STAGES.with(|stages| {
        let mut values = stages.get();
        let Some(current) = values.get_mut(stage) else {
            mark_failed();
            return;
        };
        let Some(next) = current.checked_add(1) else {
            mark_failed();
            return;
        };
        *current = next;
        stages.set(values);
    });
}

pub(crate) fn record_worker_ready(identity: WorkerAuditIdentity) {
    if !WORKER_IDENTITY.with(|current| current.get().is_some()) {
        #[cfg(test)]
        return;
        #[cfg(not(test))]
        {
            mark_worker_violation(WorkerAuditInvariant::PipelineParticipation, None);
            mark_failed();
            return;
        }
    }
    if !WORKER_IDENTITY.with(|current| current.get() == Some(identity)) {
        mark_worker_violation(WorkerAuditInvariant::PipelineParticipation, None);
        mark_failed();
        return;
    }
    WORKER_READY.with(increment_counter_cell);
    WORKER_PHASE.with(|phase| phase.set(Some(WorkerAuditPhase::Serving)));
}

pub(crate) fn record_worker_phase(phase: WorkerAuditPhase) {
    if worker_is_serving() {
        WORKER_PHASE.with(|current| current.set(Some(phase)));
    }
}

enum DirectionalWorkerCounter {
    Admission,
    Packet,
}

fn record_directional_worker_counter(direction: bool, counter: DirectionalWorkerCounter) {
    if !WORKER_IDENTITY.with(|identity| identity.get().is_some()) {
        #[cfg(test)]
        return;
        #[cfg(not(test))]
        {
            mark_worker_violation(WorkerAuditInvariant::PipelineParticipation, None);
            mark_failed();
            return;
        }
    }
    let identity_matches = WORKER_IDENTITY.with(|identity| {
        identity.get().is_some_and(|identity| {
            matches!(
                (identity.direction, direction),
                (crate::authority::AuditDirection::ClientToUpstream, true)
                    | (crate::authority::AuditDirection::UpstreamToClient, false)
            )
        })
    });
    if !identity_matches {
        mark_worker_violation(WorkerAuditInvariant::PipelineParticipation, None);
        mark_failed();
        return;
    }
    match counter {
        DirectionalWorkerCounter::Admission => WORKER_ADMISSIONS.with(increment_counter_cell),
        DirectionalWorkerCounter::Packet => WORKER_PACKETS.with(increment_counter_cell),
    }
}

pub(crate) fn record_forwarded_packet(direction: bool) {
    record_directional_worker_counter(direction, DirectionalWorkerCounter::Packet);
}

pub(crate) fn record_packet_admission(direction: bool) {
    record_directional_worker_counter(direction, DirectionalWorkerCounter::Admission);
}

pub(crate) fn record_endpoint_normalization() {
    if worker_is_serving() {
        increment_worker_counter(WorkerCounter::EndpointNormalization);
        mark_worker_violation(
            WorkerAuditInvariant::EndpointNormalizationUnderAuthority,
            None,
        );
        mark_failed();
    }
}

#[cfg(test)]
pub(crate) fn record_payload_copy() {
    if worker_is_serving() {
        increment_worker_counter(WorkerCounter::PayloadCopy);
        mark_worker_violation(WorkerAuditInvariant::PayloadCopyUnderAuthority, None);
        mark_failed();
    }
}

pub(in crate::authority) fn worker_is_serving() -> bool {
    WORKER_IDENTITY.with(|identity| identity.get().is_some())
        && WORKER_READY.with(|ready| ready.get() == 1)
}

pub(in crate::authority) fn worker_phase_is(expected: WorkerAuditPhase) -> bool {
    WORKER_PHASE.with(|phase| phase.get() == Some(expected))
}

pub(in crate::authority) fn record_diagnostic_evidence(losses: u64, copies: u64, bytes: u64) {
    if !WORKER_IDENTITY.with(|identity| identity.get().is_some()) {
        mark_failed();
        return;
    }
    WORKER_DIAGNOSTIC_LOSSES.with(|current| current.set(losses));
    WORKER_DIAGNOSTIC_CAPTURE_COPIES.with(|current| current.set(copies));
    WORKER_DIAGNOSTIC_CAPTURE_BYTES.with(|current| current.set(bytes));
}

pub(in crate::authority) fn record_icmp_realtime_evidence(evidence: IcmpRealtimeAuditEvidenceV1) {
    if !WORKER_IDENTITY.with(|identity| identity.get().is_some()) {
        mark_failed();
        return;
    }
    WORKER_ICMP_REALTIME.with(|current| current.set(evidence));
}

pub(in crate::authority) fn begin_worker(identity: WorkerAuditIdentity) {
    FAILED.with(|current| current.set(false));
    ACQUISITIONS.with(|current| current.set([0; AuthorityId::COUNT]));
    SHARED_RMWS.with(|current| current.set([0; AuthorityId::COUNT]));
    PROTOCOL_RMWS.with(|current| current.set([0; AtomicProtocolId::COUNT]));
    WAITS.with(|current| current.set([0; WaitId::COUNT]));
    OPERATION_COUNTS.with(|current| current.set([0; OperationId::COUNT]));
    ALLOCATION_VIOLATIONS.with(|current| current.set(0));
    ALLOCATION_VIOLATIONS_BY_AUTHORITY.with(|current| current.set([0; AuthorityId::COUNT]));
    WORKER_READY.with(|current| current.set(0));
    WORKER_ADMISSIONS.with(|current| current.set(0));
    PIPELINE_STAGES.with(|current| current.set([0; 8]));
    WORKER_PACKETS.with(|current| current.set(0));
    WORKER_ALLOCATIONS.with(|current| current.set(0));
    WORKER_PAYLOAD_COPIES.with(|current| current.set(0));
    WORKER_ENDPOINT_NORMALIZATIONS.with(|current| current.set(0));
    WORKER_DIAGNOSTIC_CAPTURE_COPIES.with(|current| current.set(0));
    WORKER_DIAGNOSTIC_CAPTURE_BYTES.with(|current| current.set(0));
    WORKER_DIAGNOSTIC_LOSSES.with(|current| current.set(0));
    WORKER_ICMP_REALTIME.with(|current| current.set(Default::default()));
    WORKER_PHASE.with(|current| current.set(None));
    FORBIDDEN_REFCOUNT_RMWS.with(|current| current.set(0));
    FORBIDDEN_AUTHORITY_ACQUISITIONS.with(|current| current.set(0));
    FORBIDDEN_SHARED_RMWS.with(|current| current.set(0));
    VIOLATION_CODE.with(|current| current.set(0));
    VIOLATION_INVARIANT.with(|current| current.set(None));
    VIOLATION_OPERATION.with(|current| current.set(None));
    if !initialize_current_thread() {
        mark_failed();
    }
    let clean = HELD.with(|held| held.get().len == 0)
        && OPERATIONS.with(|operations| operations.get().len == 0)
        && WORKER_IDENTITY.with(|current| current.replace(Some(identity)).is_none());
    if !clean {
        mark_failed();
    }
}

fn seal_worker_with_internal_reason(
    terminal_reason: AuditTerminalReason,
) -> Result<AuditThreadRecord, &'static str> {
    if HELD.with(|held| held.get().len != 0)
        || OPERATIONS.with(|operations| operations.get().len != 0)
    {
        mark_failed();
    }
    let identity = WORKER_IDENTITY
        .with(|current| current.replace(None))
        .ok_or("worker audit thread was not registered")?;
    finalize_current_thread();
    Ok(AuditThreadRecord {
        identity,
        ready_count: WORKER_READY.with(Cell::get),
        admission_count: WORKER_ADMISSIONS.with(Cell::get),
        pipeline_stages: PIPELINE_STAGES.with(Cell::get),
        packet_count: WORKER_PACKETS.with(Cell::get),
        allocations: WORKER_ALLOCATIONS.with(Cell::get),
        payload_copies: WORKER_PAYLOAD_COPIES.with(Cell::get),
        endpoint_normalizations: WORKER_ENDPOINT_NORMALIZATIONS.with(Cell::get),
        observability: WorkerObservabilityAuditV1 {
            diagnostic_capture_copies: WORKER_DIAGNOSTIC_CAPTURE_COPIES.with(Cell::get),
            diagnostic_capture_bytes: WORKER_DIAGNOSTIC_CAPTURE_BYTES.with(Cell::get),
            diagnostic_losses: WORKER_DIAGNOSTIC_LOSSES.with(Cell::get),
            icmp_realtime: WORKER_ICMP_REALTIME.with(Cell::get),
        },
        authority_acquisitions: ACQUISITIONS.with(Cell::get),
        operation_counts: OPERATION_COUNTS.with(Cell::get),
        shared_rmws: SHARED_RMWS.with(Cell::get),
        protocol_rmws: PROTOCOL_RMWS.with(Cell::get),
        wait_counts: WAITS.with(Cell::get),
        forbidden_refcount_rmws: FORBIDDEN_REFCOUNT_RMWS.with(Cell::get),
        forbidden_authority_acquisitions: FORBIDDEN_AUTHORITY_ACQUISITIONS.with(Cell::get),
        forbidden_shared_rmws: FORBIDDEN_SHARED_RMWS.with(Cell::get),
        allocation_violations_by_authority: ALLOCATION_VIOLATIONS_BY_AUTHORITY.with(Cell::get),
        violation_code: VIOLATION_CODE.with(Cell::get),
        violation_invariant: VIOLATION_INVARIANT.with(Cell::get),
        violation_operation: VIOLATION_OPERATION.with(Cell::get),
        terminal_reason,
    })
}

pub(in crate::authority) fn seal_worker_completed() -> Result<AuditThreadRecord, &'static str> {
    seal_worker_with_internal_reason(AuditTerminalReason::Completed)
}

pub(in crate::authority) fn seal_worker_failed() -> Result<AuditThreadRecord, &'static str> {
    seal_worker_with_internal_reason(AuditTerminalReason::Failed)
}

pub(in crate::authority) fn seal_worker_panicked() -> Result<AuditThreadRecord, &'static str> {
    seal_worker_with_internal_reason(AuditTerminalReason::Panicked)
}
