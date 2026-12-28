use super::{
    ACQUISITIONS, ALLOCATION_VIOLATIONS, ALLOCATION_VIOLATIONS_BY_AUTHORITY, AuthorityId, FAILED,
    HELD, OPERATION_COUNTS, OperationId, PROTOCOL_RMWS, SHARED_RMWS, VIOLATION_CODE,
};
use crate::authority::AtomicProtocolId;
use std::cell::Cell;

#[cfg(test)]
pub(in crate::authority) fn failed() -> bool {
    FAILED.with(Cell::get)
}

#[cfg(test)]
pub(in crate::authority) fn first_violation_code() -> u64 {
    VIOLATION_CODE.with(Cell::get)
}

#[cfg(test)]
pub(in crate::authority) fn is_held(id: AuthorityId) -> bool {
    HELD.with(|held| {
        held.get()
            .iter()
            .any(|authority| authority.instance.id == id)
    })
}

#[cfg(test)]
pub(in crate::authority) fn acquisition_count(id: AuthorityId) -> u64 {
    ACQUISITIONS.with(|counts| counts.get()[id as usize])
}

#[cfg(test)]
pub(in crate::authority) fn shared_rmw_count(id: AuthorityId) -> u64 {
    SHARED_RMWS.with(|counts| counts.get()[id as usize])
}

#[cfg(test)]
pub(in crate::authority) fn protocol_rmw_count(id: AtomicProtocolId) -> u64 {
    PROTOCOL_RMWS.with(|counts| counts.get()[id as usize])
}

#[cfg(test)]
pub(in crate::authority) fn operation_count(id: OperationId) -> u64 {
    OPERATION_COUNTS.with(|counts| counts.get()[id as usize])
}

#[cfg(test)]
pub(in crate::authority) fn allocation_violation_count() -> u64 {
    ALLOCATION_VIOLATIONS.with(Cell::get)
}

#[cfg(test)]
pub(in crate::authority) fn allocation_violation_count_for_authority(id: AuthorityId) -> u64 {
    ALLOCATION_VIOLATIONS_BY_AUTHORITY.with(|counts| counts.get()[id as usize])
}
