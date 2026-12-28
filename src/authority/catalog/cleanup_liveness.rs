use crate::authority::{CleanupLivenessRecord, CleanupPath, InvariantId, LivenessRequirement};

const REQUIRED: LivenessRequirement = LivenessRequirement::Required;
const PROHIBITED: LivenessRequirement = LivenessRequirement::Prohibited;
const NOT_APPLICABLE: LivenessRequirement = LivenessRequirement::NotApplicable;

macro_rules! cleanup {
    ($invariant:ident, $path:ident, $usable:expr, $next:expr, $poisoned:expr, $admit:expr, $wake:expr) => {
        CleanupLivenessRecord {
            invariant: InvariantId::$invariant,
            path: CleanupPath::$path,
            protocol_remains_usable: $usable,
            next_legitimate_owner_can_progress: $next,
            protocol_remains_poisoned: $poisoned,
            new_normal_owner_admitted: $admit,
            waiters_can_wake_and_terminate: $wake,
        }
    };
}

pub(crate) const CLEANUP_LIVENESS_RECORDS: &[CleanupLivenessRecord] = &[
    cleanup!(
        FifoReservation,
        RecoverableCleanupLiveness,
        REQUIRED,
        REQUIRED,
        PROHIBITED,
        REQUIRED,
        REQUIRED
    ),
    cleanup!(
        FifoReservation,
        FatalShutdownLiveness,
        PROHIBITED,
        PROHIBITED,
        REQUIRED,
        PROHIBITED,
        REQUIRED
    ),
    cleanup!(
        FlowClaimOwnership,
        RecoverableCleanupLiveness,
        REQUIRED,
        REQUIRED,
        PROHIBITED,
        REQUIRED,
        NOT_APPLICABLE
    ),
    cleanup!(
        FlowClaimOwnership,
        FatalShutdownLiveness,
        PROHIBITED,
        PROHIBITED,
        REQUIRED,
        PROHIBITED,
        NOT_APPLICABLE
    ),
    cleanup!(
        FlowTopologyTypestate,
        RecoverableCleanupLiveness,
        REQUIRED,
        REQUIRED,
        PROHIBITED,
        REQUIRED,
        REQUIRED
    ),
    cleanup!(
        FlowTopologyTypestate,
        FatalShutdownLiveness,
        PROHIBITED,
        PROHIBITED,
        REQUIRED,
        PROHIBITED,
        REQUIRED
    ),
    cleanup!(
        SocketRetirementTypestate,
        RecoverableCleanupLiveness,
        NOT_APPLICABLE,
        NOT_APPLICABLE,
        PROHIBITED,
        PROHIBITED,
        REQUIRED
    ),
    cleanup!(
        SocketRetirementTypestate,
        FatalShutdownLiveness,
        PROHIBITED,
        PROHIBITED,
        REQUIRED,
        PROHIBITED,
        REQUIRED
    ),
];
