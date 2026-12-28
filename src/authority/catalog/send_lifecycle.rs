use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity,
};

pub(super) const SEND_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendCompletionV1,
        field: FieldIdentity::SendStates,
        source_field: "states",
        resource_type: TypeIdentity::SendCompletionV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendCompletionV1,
        field: FieldIdentity::SendAllocation,
        source_field: "allocation",
        resource_type: TypeIdentity::SendCompletionV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendCompletionV1,
        field: FieldIdentity::SendRetirement,
        source_field: "retirement",
        resource_type: TypeIdentity::SendCompletionV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendCompletionV1,
        field: FieldIdentity::DeferredControl,
        source_field: "deferred",
        resource_type: TypeIdentity::DeferredPeerControl,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::TransmitCompletion),
];
pub(super) const SEND_ACQUIRE: &[FunctionIdentity] =
    &[FunctionIdentity::SendReserve, FunctionIdentity::SendArm];
pub(super) const SEND_MUTATE: &[FunctionIdentity] = &[
    FunctionIdentity::SendObserveControl,
    FunctionIdentity::SendCompleteSuccess,
    FunctionIdentity::SendCompleteFailure,
    FunctionIdentity::SendRequestRetirement,
    FunctionIdentity::SendCompleteRetirement,
];
pub(super) const SEND_TERMINAL: &[FunctionIdentity] = &[
    FunctionIdentity::SendCompleteSuccess,
    FunctionIdentity::SendCompleteFailure,
    FunctionIdentity::SendCompleteRetirement,
];
