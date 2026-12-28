//! Process-wide shutdown, role outcome and absolute-deadline ownership facts.
use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity,
};

pub(super) const SHUTDOWN_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ShutdownPublicationV1,
        field: FieldIdentity::ShutdownState,
        source_field: "state",
        resource_type: TypeIdentity::ShutdownCause,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ShutdownPublicationV1,
        field: FieldIdentity::ShutdownFirstCause,
        source_field: "first_cause",
        resource_type: TypeIdentity::ShutdownCause,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ShutdownPublicationV1,
        field: FieldIdentity::ShutdownSecondaryFailures,
        source_field: "secondary_count",
        resource_type: TypeIdentity::ShutdownCause,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::ShutdownPublication),
];
pub(super) const SHUTDOWN_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ShutdownPublishFatal,
    FunctionIdentity::WorkerTerminationBegin,
    FunctionIdentity::WorkerTerminationComplete,
];
pub(super) const OUTCOME_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ThreadOutcomePublicationV1,
        field: FieldIdentity::ThreadOutcome,
        source_field: "outcome",
        resource_type: TypeIdentity::ThreadOutcomePublicationV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::ThreadOutcome),
];
pub(super) const DEADLINE_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::AtomicProtocol(
    AtomicProtocolId::ProcessShutdownDeadlineV1,
)];
pub(super) const DEADLINE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ProcessDeadlineArm,
    FunctionIdentity::ProcessDeadlineObserve,
    FunctionIdentity::ProcessDeadlineCompleteAfterRetirement,
];
