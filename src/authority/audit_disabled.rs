use super::{AtomicProtocolId, AuthorityError, AuthorityId, AuthorityInstance, OperationId};

#[inline(always)]
fn acknowledge_disabled<T>(value: T) {
    drop(value);
}

#[inline]
pub(super) fn acquire(
    instance: AuthorityInstance,
    location: &'static std::panic::Location<'static>,
) -> Result<(), AuthorityError> {
    validate_acquisition(instance)?;
    acknowledge_disabled(location);
    Ok(())
}

#[inline]
pub(super) fn validate_acquisition(instance: AuthorityInstance) -> Result<(), AuthorityError> {
    acknowledge_disabled((
        instance,
        super::RECORDS.iter().any(|record| record.id == instance.id),
    ));
    Ok(())
}

#[inline]
pub(super) fn release(instance: AuthorityInstance) {
    acknowledge_disabled(instance);
}

#[inline]
pub(super) fn enter_operation(operation: OperationId) -> Result<(), AuthorityError> {
    acknowledge_disabled((
        operation,
        super::OPERATION_RECORDS
            .iter()
            .any(|record| record.id == operation),
    ));
    Ok(())
}

#[inline]
pub(super) fn leave_operation(operation: OperationId) {
    acknowledge_disabled(operation);
}

#[inline]
pub(super) fn record_rmw(authority: AuthorityId, protocol: AtomicProtocolId) {
    acknowledge_disabled((authority, protocol));
}
pub(super) fn validate_atomic_access(
    authority: AuthorityId,
    protocol: AtomicProtocolId,
    ordering: std::sync::atomic::Ordering,
) {
    acknowledge_disabled((authority, protocol, ordering));
}
pub(super) fn record_diagnostic_evidence(losses: u64, copies: u64, bytes: u64) {
    acknowledge_disabled((losses, copies, bytes));
}

pub(super) fn record_icmp_realtime_evidence(evidence: super::IcmpRealtimeAuditEvidenceV1) {
    acknowledge_disabled(evidence);
}

#[inline]
pub(super) fn begin_poll_wait(operation: super::OperationId, line: u32) {
    acknowledge_disabled((operation, line));
}

#[inline]
pub(super) fn finish_poll_wait() {}
