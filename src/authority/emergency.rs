use super::EmergencyFailureLatch;
#[cfg(not(test))]
use crate::runtime_support::notify_emergency_failure;

pub(crate) const EMERGENCY_KIND_MASK: u64 = u8::MAX as u64;
pub(crate) const EMERGENCY_EXPECTED_SHIFT: u32 = 8;
pub(crate) const EMERGENCY_OBSERVED_SHIFT: u32 = 16;
pub(crate) const EMERGENCY_EXPECTED_INSTANCE_SHIFT: u32 = 24;
pub(crate) const EMERGENCY_OBSERVED_INSTANCE_SHIFT: u32 = 40;
pub(crate) const EMERGENCY_INSTANCE_MASK: u64 = u16::MAX as u64;
pub(crate) const EMERGENCY_MISSING_ORDINAL: u64 = u8::MAX as u64;
pub(crate) const EMERGENCY_FLOW_CLAIM_ABANDONED_KIND: u64 = 3;
pub(crate) const EMERGENCY_MANAGER_RESERVATION_KIND: u64 = 4;
pub(crate) const EMERGENCY_SOCKET_TOPOLOGY_KIND: u64 = 5;
pub(crate) const EMERGENCY_FLOW_TOPOLOGY_KIND: u64 = 6;
pub(crate) const EMERGENCY_GROUP_PUBLICATION_KIND: u64 = 7;
pub(crate) const EMERGENCY_CONTROL_SEND_KIND: u64 = 8;
pub(crate) const EMERGENCY_HANDSHAKE_KIND: u64 = 9;
pub(crate) const EMERGENCY_RECEIVER_CLAIM_KIND: u64 = 10;
pub(crate) const EMERGENCY_DESCRIPTOR_CACHE_KIND: u64 = 11;
pub(crate) const EMERGENCY_EPOCH_LANE_KIND: u64 = 12;
pub(crate) const EMERGENCY_STATS_KIND: u64 = 13;
pub(crate) const EMERGENCY_SEQUENCE_KIND: u64 = 14;
pub(crate) const EMERGENCY_RERESOLVE_KIND: u64 = 15;
pub(crate) const EMERGENCY_RUNTIME_FATAL_KIND: u64 = 18;
pub(crate) const EMERGENCY_OPERATION_ENTRY_KIND: u64 = 20;
pub(crate) const EMERGENCY_SHARED_RMW_KIND: u64 = 21;
#[cfg(not(test))]
pub(crate) const EMERGENCY_CONTROL_OBSERVATION_KIND: u64 = 22;
#[cfg(not(test))]
pub(crate) const EMERGENCY_REFCOUNT_KIND: u64 = 19;
#[cfg(not(test))]
const EMERGENCY_DEFERRED_OBSERVATION_KIND: u64 = 17;
#[cfg(all(feature = "authority-audit", not(test)))]
pub(crate) const EMERGENCY_AUDIT_SLOT_KIND: u64 = 16;

static EMERGENCY_FAILURE: EmergencyFailureLatch = EmergencyFailureLatch::new();

#[cfg(not(test))]
pub(crate) fn latch_emergency_failure_code(code: u64) {
    EMERGENCY_FAILURE.latch(code);
    #[cfg(not(test))]
    notify_emergency_failure();
}

pub(crate) fn load_emergency_failure_code() -> u64 {
    EMERGENCY_FAILURE.load().0
}

pub(crate) fn emergency_secondary_failure_count() -> u64 {
    EMERGENCY_FAILURE.load().1
}

pub(crate) const fn flow_claim_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_FLOW_CLAIM_ABANDONED_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn manager_reservation_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_MANAGER_RESERVATION_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn socket_topology_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_SOCKET_TOPOLOGY_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn flow_topology_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_FLOW_TOPOLOGY_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn group_publication_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_GROUP_PUBLICATION_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn control_send_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_CONTROL_SEND_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn control_observation_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_CONTROL_OBSERVATION_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn handshake_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_HANDSHAKE_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn receiver_claim_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_RECEIVER_CLAIM_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn socket_io_owner_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_DESCRIPTOR_CACHE_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn epoch_lane_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_EPOCH_LANE_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn stats_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_STATS_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn sequence_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_SEQUENCE_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn reresolve_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_RERESOLVE_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn runtime_fatal_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_RUNTIME_FATAL_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn refcount_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_REFCOUNT_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn runtime_fatal_emergency_failure_code_at(
    reason: u8,
    source_line: u32,
    source_file: u16,
) -> u64 {
    runtime_fatal_emergency_failure_code(reason)
        | ((source_line as u64) << EMERGENCY_OBSERVED_SHIFT)
        | ((source_file as u64) << EMERGENCY_OBSERVED_INSTANCE_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn runtime_static_fatal_emergency_failure_code(fingerprint: u64) -> u64 {
    const FINGERPRINT_MASK: u64 = (1_u64 << EMERGENCY_EXPECTED_INSTANCE_SHIFT) - 1;
    runtime_fatal_emergency_failure_code(2)
        | ((fingerprint & FINGERPRINT_MASK) << EMERGENCY_OBSERVED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn deferred_observation_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_DEFERRED_OBSERVATION_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}

#[cfg(not(test))]
pub(crate) const fn wake_publication_emergency_failure_code(reason: u8) -> u64 {
    deferred_observation_emergency_failure_code(reason)
}

#[cfg(all(feature = "authority-audit", not(test)))]
pub(crate) const fn audit_slot_emergency_failure_code(reason: u8) -> u64 {
    EMERGENCY_AUDIT_SLOT_KIND | ((reason as u64) << EMERGENCY_EXPECTED_SHIFT)
}
