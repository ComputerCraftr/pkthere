use crate::authority::WorkerAuditPhase;
use crate::authority::{
    ATOMIC_PROTOCOL_RECORDS, AtomicProtocolId, AuthorityError, AuthorityId, AuthorityInstance,
    BLOCKING_EDGES, COHOLD_RULES, InstanceKeyKind, InstancePolicy, MemoryOrdering,
    OPERATION_RECORDS, OperationId, RECORDS, SHARED_RMW_RECORDS, SharedRmwDisposition, WaitId,
    WorkerAuditIdentity, WorkerAuditInvariant,
};
#[cfg(all(feature = "authority-audit", not(test)))]
use crate::authority::{
    EMERGENCY_EXPECTED_INSTANCE_SHIFT, EMERGENCY_EXPECTED_SHIFT, EMERGENCY_INSTANCE_MASK,
    EMERGENCY_MISSING_ORDINAL, EMERGENCY_OBSERVED_INSTANCE_SHIFT, EMERGENCY_OBSERVED_SHIFT,
};
#[cfg(test)]
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::static_failure_fingerprint;
use std::cell::Cell;

const MAX_AUDIT_STACK_DEPTH: usize = 64;
#[cfg(all(feature = "authority-audit", not(test)))]
const RELEASE_MISMATCH_CODE: u64 = 1;
#[cfg(all(feature = "authority-audit", not(test)))]
const OPERATION_MISMATCH_CODE: u64 = 2;
const OPERATION_ENTRY_SERVING_BLOCKED: u64 = 254;
const OPERATION_ENTRY_UNKNOWN: u64 = 255;

// Compile the reviewed declarative facts once, with no lazy initialization or
// packet-path catalog scan. The exhaustive parity test keeps this projection
// subordinate to the existing protocol/authority catalog.
pub(super) const STABLE_RMW_MASKS: [u64; AtomicProtocolId::COUNT] = {
    assert!(AuthorityId::COUNT <= u64::BITS as usize);
    let mut masks = [0; AtomicProtocolId::COUNT];
    let mut index = 0;
    while index < SHARED_RMW_RECORDS.len() {
        let record = &SHARED_RMW_RECORDS[index];
        if record.stable_path && matches!(record.disposition, SharedRmwDisposition::Approved) {
            masks[record.protocol as usize] |= 1 << record.authority as usize;
        }
        index += 1;
    }
    masks
};

#[cfg(feature = "authority-audit")]
pub(crate) use crate::authority::runtime_wait::runtime_wait_cycles;
pub(crate) use crate::authority::runtime_wait::runtime_wait_snapshots;
pub(super) use crate::authority::runtime_wait::{
    MutexAuditState, begin_mutex_wait, begin_poll_wait, finish_mutex_wait, finish_poll_wait,
    mark_mutex_acquired, mark_mutex_released,
};

#[derive(Clone, Copy)]
struct FixedAuditStack<T: Copy> {
    entries: [Option<T>; MAX_AUDIT_STACK_DEPTH],
    len: usize,
}

impl<T: Copy> FixedAuditStack<T> {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_AUDIT_STACK_DEPTH],
            len: 0,
        }
    }

    fn push(&mut self, value: T) -> Result<(), AuthorityError> {
        let Some(slot) = self.entries.get_mut(self.len) else {
            mark_failed();
            return Err(AuthorityError::AuditViolation);
        };
        *slot = Some(value);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<T> {
        let index = self.len.checked_sub(1)?;
        self.len = index;
        self.entries.get_mut(index)?.take()
    }

    fn last(&self) -> Option<T> {
        self.len
            .checked_sub(1)
            .and_then(|index| self.entries.get(index))
            .copied()
            .flatten()
    }

    fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.entries[..self.len].iter().copied().flatten()
    }

    fn remove_at(&mut self, index: usize) -> bool {
        if index >= self.len {
            return false;
        }
        for source in (index + 1)..self.len {
            self.entries[source - 1] = self.entries[source];
        }
        self.len -= 1;
        self.entries[self.len] = None;
        true
    }
}

#[derive(Clone, Copy)]
struct HeldAuthority {
    instance: AuthorityInstance,
    acquisition_line: u32,
    acquisition_file: u64,
}

impl HeldAuthority {
    fn new(instance: AuthorityInstance, location: &'static std::panic::Location<'static>) -> Self {
        Self {
            instance,
            acquisition_line: location.line(),
            acquisition_file: static_failure_fingerprint(location.file()),
        }
    }
}

impl FixedAuditStack<HeldAuthority> {
    fn remove_instance(&mut self, instance: AuthorityInstance) -> bool {
        let Some(index) = self.iter().position(|held| held.instance == instance) else {
            return false;
        };
        self.remove_at(index)
    }
}

#[cfg(all(test, loom))]
macro_rules! authority_thread_local {
    ($($item:tt)*) => {
        loom::thread_local! { $($item)* }
    };
}

#[cfg(not(all(test, loom)))]
macro_rules! authority_thread_local {
    ($($item:tt)*) => {
        std::thread_local! { $($item)* }
    };
}

authority_thread_local! {
    static HELD: Cell<FixedAuditStack<HeldAuthority>> =
        Cell::new(FixedAuditStack::new());
    static OPERATIONS: Cell<FixedAuditStack<OperationId>> =
        Cell::new(FixedAuditStack::new());
    static FAILED: Cell<bool> = Cell::new(false);
    static ACQUISITIONS: Cell<[u64; AuthorityId::COUNT]> =
        Cell::new([0; AuthorityId::COUNT]);
    static SHARED_RMWS: Cell<[u64; AuthorityId::COUNT]> =
        Cell::new([0; AuthorityId::COUNT]);
    static PROTOCOL_RMWS: Cell<[u64; AtomicProtocolId::COUNT]> =
        Cell::new([0; AtomicProtocolId::COUNT]);
    static WAITS: Cell<[u64; WaitId::COUNT]> =
        Cell::new([0; WaitId::COUNT]);
    static OPERATION_COUNTS: Cell<[u64; OperationId::COUNT]> =
        Cell::new([0; OperationId::COUNT]);
    static ALLOCATION_VIOLATIONS: Cell<u64> = Cell::new(0);
    static ALLOCATION_VIOLATIONS_BY_AUTHORITY: Cell<[u64; AuthorityId::COUNT]> =
        Cell::new([0; AuthorityId::COUNT]);
    static WORKER_IDENTITY: Cell<Option<WorkerAuditIdentity>> = Cell::new(None);
    static WORKER_READY: Cell<u64> = Cell::new(0);
    static WORKER_ADMISSIONS: Cell<u64> = Cell::new(0);
    static PIPELINE_STAGES: Cell<[u64; 8]> = Cell::new([0; 8]);
    static WORKER_PACKETS: Cell<u64> = Cell::new(0);
    static WORKER_ALLOCATIONS: Cell<u64> = Cell::new(0);
    static WORKER_PAYLOAD_COPIES: Cell<u64> = Cell::new(0);
    static WORKER_ENDPOINT_NORMALIZATIONS: Cell<u64> = Cell::new(0);
    static WORKER_DIAGNOSTIC_CAPTURE_COPIES: Cell<u64> = Cell::new(0);
    static WORKER_DIAGNOSTIC_CAPTURE_BYTES: Cell<u64> = Cell::new(0);
    static WORKER_DIAGNOSTIC_LOSSES: Cell<u64> = Cell::new(0);
    static WORKER_ICMP_REALTIME: Cell<super::IcmpRealtimeAuditEvidenceV1> =
        Cell::new(super::IcmpRealtimeAuditEvidenceV1 {
            execution_domain_identity: 0,
            execution_domain_classified: 0,
            kernel_identity: 0,
            architecture_identity: 0,
            clock_backend_identity: 0,
            cpu_affinity_identity: 0,
            scheduler_policy_identity: 0,
            virtualization_identity: 0,
            ownership_topology_identity: 0,
            wait_strategy_identity: 0,
            configured_pps: 0,
            worker_count: 0,
            submission_jitter_ns: 0,
            slot_guard_ns: 0,
            bounded_packet_stage_ns: 0,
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
            maximum_lateness_ns: 0,
            payload_replacements: 0,
            payload_expirations: 0,
        });
    static WORKER_PHASE: Cell<Option<super::WorkerAuditPhase>> = Cell::new(None);
    static FORBIDDEN_REFCOUNT_RMWS: Cell<u64> = Cell::new(0);
    static FORBIDDEN_AUTHORITY_ACQUISITIONS: Cell<u64> = Cell::new(0);
    static FORBIDDEN_SHARED_RMWS: Cell<u64> = Cell::new(0);
    static VIOLATION_CODE: Cell<u64> = Cell::new(0);
    static VIOLATION_INVARIANT: Cell<Option<WorkerAuditInvariant>> = Cell::new(None);
    static VIOLATION_OPERATION: Cell<Option<OperationId>> = Cell::new(None);
}

fn mark_worker_violation(invariant: WorkerAuditInvariant, operation: Option<OperationId>) {
    VIOLATION_INVARIANT.with(|current| {
        if current.get().is_none() {
            current.set(Some(invariant));
            VIOLATION_OPERATION.with(|current| current.set(operation));
        }
    });
    if let Some(operation) = operation {
        VIOLATION_CODE.with(|current| {
            if current.get() == 0 {
                current.set(super::worker_operation_violation_code(invariant, operation));
            }
        });
    }
}

#[track_caller]
pub(super) fn mark_failed() {
    let caller_line = u64::from(std::panic::Location::caller().line());
    FAILED.with(|failed| failed.set(true));
    VIOLATION_CODE.with(|code| {
        if code.get() == 0 {
            code.set(caller_line);
        }
    });
    mark_worker_violation(WorkerAuditInvariant::AuditProtocol, None);
}

pub(super) fn runtime_held_authority_mask() -> u64 {
    HELD.with(|held| {
        held.get().iter().fold(0_u64, |mask, authority| {
            mask | (1_u64 << authority.instance.id as usize)
        })
    })
}

pub(super) fn runtime_active_operation_mask() -> u64 {
    OPERATIONS.with(|operations| {
        operations.get().iter().fold(0_u64, |mask, operation| {
            mask | (1_u64 << operation as usize)
        })
    })
}

pub(super) fn runtime_socket_io_instance() -> Option<AuthorityInstance> {
    HELD.with(|held| {
        held.get()
            .iter()
            .filter(|held| held.instance.id == AuthorityId::SocketIo)
            .last()
            .map(|held| held.instance)
    })
}

#[cold]
#[inline(never)]
fn mark_atomic_failed(
    authority: AuthorityId,
    protocol: AtomicProtocolId,
    ordering: MemoryOrdering,
) {
    const ATOMIC_FAILURE_CLASS: u64 = 1_u64 << 63;
    let code = ATOMIC_FAILURE_CLASS
        | ((authority as u64) << 16)
        | ((protocol as u64) << 8)
        | ordering as u64;
    FAILED.with(|failed| failed.set(true));
    VIOLATION_CODE.with(|current| {
        if current.get() == 0 {
            current.set(code);
        }
    });
}

#[cfg(not(loom))]
#[cold]
#[inline(never)]
fn mark_allocation_failed(authority: HeldAuthority) {
    const ALLOCATION_FAILURE_CLASS: u64 = 2_u64 << 62;
    let code = ALLOCATION_FAILURE_CLASS
        | ((authority.instance.id as u64) << 32)
        | u64::from(authority.acquisition_line);
    FAILED.with(|failed| failed.set(true));
    VIOLATION_CODE.with(|current| {
        if current.get() == 0 {
            current.set(code);
        }
    });
}

pub(super) fn acquire(
    instance: AuthorityInstance,
    location: &'static std::panic::Location<'static>,
) -> Result<(), AuthorityError> {
    validate_acquisition_at(instance, location.line())?;
    HELD.with(|held| {
        let mut stack = held.get();
        stack.push(HeldAuthority::new(instance, location))?;
        held.set(stack);
        Ok(())
    })?;
    ACQUISITIONS.with(|counts| {
        let mut values = counts.get();
        let Some(next) = values[instance.id as usize].checked_add(1) else {
            mark_failed();
            return;
        };
        values[instance.id as usize] = next;
        counts.set(values);
    });
    Ok(())
}

pub(super) fn validate_acquisition(instance: AuthorityInstance) -> Result<(), AuthorityError> {
    validate_acquisition_at(instance, 0)
}

fn validate_acquisition_at(
    instance: AuthorityInstance,
    requested_at: u32,
) -> Result<(), AuthorityError> {
    let operation_conflict = OPERATIONS.with(|operations| {
        operations.get().iter().find(|operation| {
            OPERATION_RECORDS
                .iter()
                .find(|record| record.id == *operation)
                .is_none_or(|record| !record.permitted_while_held.contains(&instance.id))
        })
    });
    if let Some(operation) = operation_conflict {
        increment_worker_counter(WorkerCounter::ForbiddenAuthorityAcquisition);
        mark_worker_violation(
            WorkerAuditInvariant::OperationUnderAuthority,
            Some(operation),
        );
        mark_failed();
        return Err(AuthorityError::OperationAcquisitionConflict {
            operation,
            requested: instance.id,
        });
    }
    let held_instances = HELD.with(|held| {
        let mut instances = [None; MAX_AUDIT_STACK_DEPTH];
        for (index, current) in held.get().iter().enumerate() {
            instances[index] = Some(current.instance);
        }
        instances
    });
    if let Some(held) = validate_instance_sequence(held_instances.into_iter().flatten(), instance)?
    {
        increment_worker_counter(WorkerCounter::ForbiddenAuthorityAcquisition);
        mark_worker_violation(WorkerAuditInvariant::OperationUnderAuthority, None);
        mark_failed();
        return Err(AuthorityError::AcquisitionConflict {
            held,
            held_at: HELD.with(|stack| {
                stack
                    .get()
                    .iter()
                    .find(|current| current.instance == held)
                    .map_or(0, |current| current.acquisition_line)
            }),
            requested: instance,
            requested_at,
        });
    }
    Ok(())
}

pub(super) fn validate_instance_sequence(
    held: impl IntoIterator<Item = AuthorityInstance>,
    requested: AuthorityInstance,
) -> Result<Option<AuthorityInstance>, AuthorityError> {
    Ok(held.into_iter().find(|current| {
        let cohold = COHOLD_RULES
            .iter()
            .any(|rule| rule.held == current.id && rule.acquired == requested.id);
        let edge = reachable(current.id, requested.id);
        let ordered_instance = instance_precedes(*current, requested);
        !(cohold && edge && ordered_instance)
    }))
}

#[track_caller]
pub(super) fn record_rmw(id: AuthorityId, protocol: AtomicProtocolId) {
    let stable_path_approved = STABLE_RMW_MASKS[protocol as usize] & (1 << id as usize) != 0;
    let hot_path_authority = RECORDS
        .get(id as usize)
        .filter(|record| record.id == id)
        .is_some_and(|record| record.hot_path);
    if worker_is_serving() && hot_path_authority && !stable_path_approved {
        let location = std::panic::Location::caller();
        const SHARED_RMW_FAILURE_CLASS: u64 = 1_u64 << 62;
        let violation_code = SHARED_RMW_FAILURE_CLASS
            | ((protocol as u64) << 40)
            | ((id as u64) << 32)
            | ((static_failure_fingerprint(location.file()) & u64::from(u16::MAX)) << 16)
            | (u64::from(location.line()) & u64::from(u16::MAX));
        VIOLATION_CODE.with(|current| {
            if current.get() == 0 {
                current.set(violation_code);
            }
        });
        increment_worker_counter(WorkerCounter::ForbiddenSharedRmw);
        mark_worker_violation(WorkerAuditInvariant::SharedRmwUnderAuthority, None);
        mark_failed();
        #[cfg(not(test))]
        {
            let code = encode_emergency_failure(
                super::EMERGENCY_SHARED_RMW_KIND,
                protocol as u64,
                id as u64,
            ) | ((u64::from(location.line()) & super::EMERGENCY_INSTANCE_MASK)
                << super::EMERGENCY_EXPECTED_INSTANCE_SHIFT)
                | ((static_failure_fingerprint(location.file()) & super::EMERGENCY_INSTANCE_MASK)
                    << super::EMERGENCY_OBSERVED_INSTANCE_SHIFT);
            latch_emergency_failure(code);
        }
    }
    SHARED_RMWS.with(|counts| {
        let mut values = counts.get();
        let Some(next) = values[id as usize].checked_add(1) else {
            mark_failed();
            return;
        };
        values[id as usize] = next;
        counts.set(values);
    });
    PROTOCOL_RMWS.with(|counts| {
        let mut values = counts.get();
        let Some(next) = values[protocol as usize].checked_add(1) else {
            mark_failed();
            return;
        };
        values[protocol as usize] = next;
        counts.set(values);
    });
}

pub(super) fn validate_atomic_access(
    authority: AuthorityId,
    protocol: AtomicProtocolId,
    ordering: std::sync::atomic::Ordering,
) {
    let ordering = match ordering {
        std::sync::atomic::Ordering::Relaxed => MemoryOrdering::Relaxed,
        std::sync::atomic::Ordering::Acquire => MemoryOrdering::Acquire,
        std::sync::atomic::Ordering::Release => MemoryOrdering::Release,
        std::sync::atomic::Ordering::AcqRel => MemoryOrdering::AcqRel,
        std::sync::atomic::Ordering::SeqCst => MemoryOrdering::SeqCst,
        _ => {
            mark_failed();
            return;
        }
    };
    let valid = ATOMIC_PROTOCOL_RECORDS
        .get(protocol as usize)
        .filter(|record| record.id == protocol)
        .is_some_and(|record| {
            record.allowed_authorities.contains(&authority)
                && record.allowed_orderings.contains(&ordering)
        });
    if !valid {
        mark_atomic_failed(authority, protocol, ordering);
    }
}

fn reachable(from: AuthorityId, to: AuthorityId) -> bool {
    let mut pending = [from; AuthorityId::COUNT];
    let mut pending_len = 1_usize;
    let mut visited = [false; AuthorityId::COUNT];
    visited[from as usize] = true;
    while pending_len != 0 {
        pending_len -= 1;
        let current = pending[pending_len];
        if current == to {
            return true;
        }
        for edge in BLOCKING_EDGES.iter().filter(|edge| edge.from == current) {
            if !visited[edge.to as usize] {
                visited[edge.to as usize] = true;
                pending[pending_len] = edge.to;
                pending_len += 1;
            }
        }
    }
    false
}

fn instance_precedes(current: AuthorityInstance, requested: AuthorityInstance) -> bool {
    if current.id != requested.id {
        return true;
    }
    let Some(record) = RECORDS.iter().find(|record| record.id == current.id) else {
        return false;
    };
    match record.instance_policy() {
        InstancePolicy::SingletonNonReentrant | InstancePolicy::AtMostOne => false,
        InstancePolicy::StrictAscending(key) => {
            ordered_instance_key(current, key) < ordered_instance_key(requested, key)
        }
    }
}

fn ordered_instance_key(instance: AuthorityInstance, key: InstanceKeyKind) -> [u64; 4] {
    let direction = u64::from(instance.direction);
    let kind = u64::from(instance.kind);
    match key {
        InstanceKeyKind::Flow => [instance.flow, direction, kind, instance.session],
        InstanceKeyKind::SocketSlot => [instance.flow, direction, kind, instance.session],
        InstanceKeyKind::Direction => [instance.flow, direction, kind, instance.session],
        InstanceKeyKind::Worker => [instance.session, direction, kind, instance.flow],
        InstanceKeyKind::Session => [instance.flow, direction, instance.session, kind],
        InstanceKeyKind::ReservationTicket => [instance.flow, instance.session, direction, kind],
    }
}

pub(super) fn release(instance: AuthorityInstance) {
    let (valid, observed, removed) = HELD.with(|held| {
        let mut stack = held.get();
        let result = if stack
            .last()
            .is_some_and(|current| current.instance == instance)
        {
            stack.pop();
            (true, None, true)
        } else {
            let observed = stack.last();
            // The production authority is being released even when its audit
            // order is invalid. Remove that exact audit entry while retaining
            // the fatal mismatch latch; otherwise a ghost entry masks the
            // original defect as an unrelated conflict on the next acquire.
            let removed = stack.remove_instance(instance);
            (false, observed, removed)
        };
        held.set(stack);
        result
    });
    if !valid {
        mark_failed();
        report_release_mismatch(instance, observed, removed);
    }
}

#[cfg(all(feature = "authority-audit", not(test)))]
fn report_release_mismatch(
    instance: AuthorityInstance,
    observed: Option<HeldAuthority>,
    removed: bool,
) {
    let observed_instance = observed.map(|authority| authority.instance);
    let code = encode_authority_failure(RELEASE_MISMATCH_CODE, instance, observed_instance);
    latch_emergency_failure(code);
    if !removed {
        // The exact authority was absent as well as out of order. Preserve
        // that stronger defect as bounded secondary emergency evidence.
        latch_emergency_failure(code);
    }
}

#[cfg(all(feature = "authority-audit", not(test)))]
const fn authority_instance_signature(instance: AuthorityInstance) -> u64 {
    (instance.flow
        ^ instance.session.rotate_left(17)
        ^ ((instance.direction as u64) << 8)
        ^ instance.kind as u64)
        & EMERGENCY_INSTANCE_MASK
}

#[cfg(all(feature = "authority-audit", not(test)))]
const fn encode_authority_failure(
    kind: u64,
    expected: AuthorityInstance,
    observed: Option<AuthorityInstance>,
) -> u64 {
    let observed_id = match observed {
        Some(instance) => instance.id as u64,
        None => EMERGENCY_MISSING_ORDINAL,
    };
    let observed_signature = match observed {
        Some(instance) => authority_instance_signature(instance),
        None => EMERGENCY_INSTANCE_MASK,
    };
    encode_emergency_failure(kind, expected.id as u64, observed_id)
        | (authority_instance_signature(expected) << EMERGENCY_EXPECTED_INSTANCE_SHIFT)
        | (observed_signature << EMERGENCY_OBSERVED_INSTANCE_SHIFT)
}

#[cfg(all(feature = "authority-audit", not(test)))]
const fn observed_operation_ordinal(observed: Option<OperationId>) -> u64 {
    match observed {
        Some(operation) => operation as u64,
        None => EMERGENCY_MISSING_ORDINAL,
    }
}

#[cfg(all(feature = "authority-audit", not(test)))]
fn report_operation_mismatch(expected: OperationId, observed: Option<OperationId>) {
    latch_emergency_failure(encode_emergency_failure(
        OPERATION_MISMATCH_CODE,
        expected as u64,
        observed_operation_ordinal(observed),
    ));
}

#[cfg(not(all(feature = "authority-audit", not(test))))]
fn report_operation_mismatch(expected: OperationId, observed: Option<OperationId>) {
    acknowledge_unavailable_target_input((expected, observed));
}

#[cfg(not(all(feature = "authority-audit", not(test))))]
fn report_release_mismatch(
    instance: AuthorityInstance,
    held: Option<HeldAuthority>,
    removed: bool,
) {
    acknowledge_unavailable_target_input((instance, held, removed));
}

#[track_caller]
pub(super) fn enter_operation(id: OperationId) -> Result<(), AuthorityError> {
    let location = std::panic::Location::caller();
    let Some(record) = OPERATION_RECORDS.iter().find(|record| record.id == id) else {
        mark_failed();
        report_operation_entry_failure(id, OPERATION_ENTRY_UNKNOWN, location);
        return Err(AuthorityError::AuditViolation);
    };
    let permitted_serving_wait = matches!(
        id,
        OperationId::AllowedIngressWait
            | OperationId::AllowedReadinessWait
            | OperationId::AllowedShutdownWait
    );
    let permitted_terminal_stats_flush = id == OperationId::StatsFlush
        && worker_recording::worker_phase_is(WorkerAuditPhase::StatsFinality);
    #[cfg(test)]
    let permitted_test_barrier = id == OperationId::PipelineBarrier;
    #[cfg(not(test))]
    let permitted_test_barrier = false;
    let explicitly_forbidden_serving = matches!(
        id,
        OperationId::MutexTryLock
            | OperationId::RefcountClone
            | OperationId::RefcountUpgrade
            | OperationId::RefcountDecrement
            | OperationId::RefcountFinalize
            | OperationId::Formatting
            | OperationId::Logging
            | OperationId::JsonSerialization
            | OperationId::DiagnosticDrain
            | OperationId::DiagnosticRender
            | OperationId::DiagnosticSinkWrite
    );
    if worker_is_serving()
        && (explicitly_forbidden_serving
            || (record.blocking
                && !permitted_serving_wait
                && !permitted_terminal_stats_flush
                && !permitted_test_barrier))
    {
        mark_worker_violation(
            if matches!(
                id,
                OperationId::Formatting
                    | OperationId::Logging
                    | OperationId::JsonSerialization
                    | OperationId::DiagnosticDrain
                    | OperationId::DiagnosticRender
                    | OperationId::DiagnosticSinkWrite
                    | OperationId::RefcountClone
                    | OperationId::RefcountUpgrade
                    | OperationId::RefcountDecrement
                    | OperationId::RefcountFinalize
            ) {
                if matches!(
                    id,
                    OperationId::RefcountClone
                        | OperationId::RefcountUpgrade
                        | OperationId::RefcountDecrement
                        | OperationId::RefcountFinalize
                ) {
                    increment_worker_counter(WorkerCounter::ForbiddenRefcountRmw);
                    WorkerAuditInvariant::RefcountUnderAuthority
                } else {
                    WorkerAuditInvariant::WorkerObservabilityIsolation
                }
            } else {
                WorkerAuditInvariant::OperationUnderAuthority
            },
            Some(id),
        );
        mark_failed();
        report_operation_entry_failure(id, OPERATION_ENTRY_SERVING_BLOCKED, location);
        return Err(AuthorityError::AuditViolation);
    }
    let conflicting = HELD.with(|held| {
        held.get()
            .iter()
            .find(|authority| !record.permitted_while_held.contains(&authority.instance.id))
            .map(|authority| {
                (
                    authority.instance.id,
                    authority.acquisition_line,
                    authority.acquisition_file,
                )
            })
    });
    if let Some((held, acquisition_line, acquisition_file)) = conflicting {
        let refcount_operation = matches!(
            id,
            OperationId::RefcountClone | OperationId::RefcountUpgrade
        );
        if refcount_operation {
            increment_worker_counter(WorkerCounter::ForbiddenRefcountRmw);
        }
        mark_worker_violation(
            if refcount_operation {
                WorkerAuditInvariant::RefcountUnderAuthority
            } else {
                WorkerAuditInvariant::OperationUnderAuthority
            },
            Some(id),
        );
        mark_failed();
        report_operation_conflict_failure(id, held, acquisition_line, acquisition_file);
        return Err(AuthorityError::OperationConflict {
            operation: id,
            held,
        });
    }
    if let Some(requirement) = super::OPERATION_REQUIREMENTS
        .iter()
        .find(|requirement| requirement.operation == id)
    {
        let required_held = HELD.with(|held| {
            held.get()
                .iter()
                .any(|authority| authority.instance.id == requirement.authority)
        });
        if !required_held {
            mark_failed();
            report_operation_entry_failure(id, requirement.authority as u64, location);
            return Err(AuthorityError::MissingOperationAuthority {
                operation: id,
                required: requirement.authority,
            });
        }
    }
    OPERATIONS.with(|operations| {
        let mut stack = operations.get();
        stack.push(id)?;
        operations.set(stack);
        Ok(())
    })?;
    OPERATION_COUNTS.with(|counts| {
        let mut values = counts.get();
        let Some(next) = values[id as usize].checked_add(1) else {
            mark_failed();
            return;
        };
        values[id as usize] = next;
        counts.set(values);
    });
    Ok(())
}

#[cfg(all(feature = "authority-audit", not(test)))]
fn report_operation_conflict_failure(
    operation: OperationId,
    held: AuthorityId,
    acquisition_line: u32,
    acquisition_file: u64,
) {
    let code = encode_emergency_failure(
        super::EMERGENCY_OPERATION_ENTRY_KIND,
        operation as u64,
        held as u64,
    ) | ((u64::from(acquisition_line) & super::EMERGENCY_INSTANCE_MASK)
        << super::EMERGENCY_EXPECTED_INSTANCE_SHIFT)
        | ((acquisition_file & super::EMERGENCY_INSTANCE_MASK)
            << super::EMERGENCY_OBSERVED_INSTANCE_SHIFT);
    latch_emergency_failure(code);
}

#[cfg(not(all(feature = "authority-audit", not(test))))]
fn report_operation_conflict_failure(
    operation: OperationId,
    authority: AuthorityId,
    line: u32,
    file: u64,
) {
    acknowledge_unavailable_target_input((operation, authority, line, file));
}

#[cfg(all(feature = "authority-audit", not(test)))]
fn report_operation_entry_failure(
    operation: OperationId,
    observed: u64,
    location: &'static std::panic::Location<'static>,
) {
    let code = encode_emergency_failure(
        super::EMERGENCY_OPERATION_ENTRY_KIND,
        operation as u64,
        observed,
    ) | ((u64::from(location.line()) & super::EMERGENCY_INSTANCE_MASK)
        << super::EMERGENCY_EXPECTED_INSTANCE_SHIFT)
        | ((static_failure_fingerprint(location.file()) & super::EMERGENCY_INSTANCE_MASK)
            << super::EMERGENCY_OBSERVED_INSTANCE_SHIFT);
    latch_emergency_failure(code);
}

#[cfg(not(all(feature = "authority-audit", not(test))))]
fn report_operation_entry_failure(
    operation: OperationId,
    observed: u64,
    location: &'static std::panic::Location<'static>,
) {
    acknowledge_unavailable_target_input((operation, observed, location));
}

pub(super) fn leave_operation(id: OperationId) {
    let observed = OPERATIONS.with(|operations| {
        let mut stack = operations.get();
        let observed = stack.pop();
        operations.set(stack);
        observed
    });
    let valid = observed.is_some_and(|held| held == id);
    if !valid {
        mark_failed();
        report_operation_mismatch(id, observed);
    }
}

#[cfg(loom)]
pub(crate) fn audit_allocator_boundary() {
    // Test-harness and panic-reporting allocations can occur after Loom has
    // torn down its scheduler. They are not part of a modeled protocol and
    // must not access Loom thread-local audit state outside `loom::model`.
}

#[cfg(not(loom))]
pub(crate) fn audit_allocator_boundary() {
    let Some(record) = OPERATION_RECORDS
        .iter()
        .find(|record| record.id == OperationId::Allocator)
    else {
        mark_failed();
        return;
    };
    let (conflicts, first_conflict) = HELD.with(|held| {
        let mut conflicts = [false; AuthorityId::COUNT];
        let mut first_conflict = None;
        for authority in held.get().iter() {
            if !record.permitted_while_held.contains(&authority.instance.id) {
                conflicts[authority.instance.id as usize] = true;
                if first_conflict.is_none() {
                    first_conflict = Some(authority);
                }
            }
        }
        (conflicts, first_conflict)
    });
    if worker_is_serving() {
        const WORKER_ALLOCATION_FAILURE_CLASS: u64 = 3_u64 << 62;
        let phase = WORKER_PHASE.with(|phase| phase.get().map_or(0, |phase| phase as u64));
        VIOLATION_CODE.with(|current| {
            if current.get() == 0 {
                current.set(WORKER_ALLOCATION_FAILURE_CLASS | phase);
            }
        });
        increment_worker_counter(WorkerCounter::Allocation);
        mark_worker_violation(
            WorkerAuditInvariant::AllocationUnderAuthority,
            Some(OperationId::Allocator),
        );
        mark_failed();
    }
    if let Some(first_conflict) = first_conflict {
        mark_allocation_failed(first_conflict);
        ALLOCATION_VIOLATIONS.with(|violations| {
            let Some(next) = violations.get().checked_add(1) else {
                mark_failed();
                return;
            };
            violations.set(next);
        });
        ALLOCATION_VIOLATIONS_BY_AUTHORITY.with(|counts| {
            let mut values = counts.get();
            for (index, conflict) in conflicts.into_iter().enumerate() {
                if conflict {
                    let Some(next) = values[index].checked_add(1) else {
                        mark_failed();
                        continue;
                    };
                    values[index] = next;
                }
            }
            counts.set(values);
        });
    }
    OPERATION_COUNTS.with(|counts| {
        let mut values = counts.get();
        let Some(next) = values[OperationId::Allocator as usize].checked_add(1) else {
            mark_failed();
            return;
        };
        values[OperationId::Allocator as usize] = next;
        counts.set(values);
    });
}

mod worker_recording;
#[cfg(test)]
pub(crate) use worker_recording::record_payload_copy;
pub(super) use worker_recording::{
    WorkerCounter, begin_worker, increment_worker_counter, record_diagnostic_evidence,
    record_icmp_realtime_evidence, seal_worker_completed, seal_worker_failed, seal_worker_panicked,
    worker_is_serving,
};
pub(crate) use worker_recording::{
    record_endpoint_normalization, record_forwarded_packet, record_packet_admission,
    record_pipeline_stage, record_worker_phase, record_worker_ready,
};

#[cfg(test)]
mod test_observations;
#[cfg(test)]
pub(in crate::authority) use test_observations::{
    acquisition_count, allocation_violation_count, allocation_violation_count_for_authority,
    failed, first_violation_code, is_held, operation_count, protocol_rmw_count, shared_rmw_count,
};

#[cfg(all(feature = "authority-audit", not(test)))]
fn latch_emergency_failure(code: u64) {
    super::latch_emergency_failure_code(code);
}

#[cfg(all(feature = "authority-audit", not(test)))]
const fn encode_emergency_failure(kind: u64, expected: u64, observed: u64) -> u64 {
    kind | (expected << EMERGENCY_EXPECTED_SHIFT) | (observed << EMERGENCY_OBSERVED_SHIFT)
}
