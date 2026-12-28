use crate::authority::{FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity};

pub(super) const RECEIVER_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationParticipantStateV1,
        field: FieldIdentity::ReceiverResource,
        source_field: "installed",
        resource_type: TypeIdentity::ReceiverWorkerResourceV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiverWorkerResourceV1,
        field: FieldIdentity::Receiver,
        source_field: "receiver",
        resource_type: TypeIdentity::ManagedReceiver,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiverWorkerResourceV1,
        field: FieldIdentity::ReceiverSocketIoOwner,
        source_field: "socket_io_owner",
        resource_type: TypeIdentity::WorkerSocketIoOwnerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationControlV1,
        field: FieldIdentity::ReceiverGeneration,
        source_field: "generation",
        resource_type: TypeIdentity::WorkerPublicationControlV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationTransactionV1,
        field: FieldIdentity::ReceiverPublicationControl,
        source_field: "control",
        resource_type: TypeIdentity::WorkerPublicationControlV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationParticipantStateV1,
        field: FieldIdentity::ReceiverOwner,
        source_field: "pending_response",
        resource_type: TypeIdentity::WorkerPublicationAckV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationExitV1,
        field: FieldIdentity::ReceiverStagedResource,
        source_field: "staged_resource",
        resource_type: TypeIdentity::ReceiverWorkerResourceV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationExitV1,
        field: FieldIdentity::ReceiverTerminalRetiredResource,
        source_field: "unacknowledged_retired_resource",
        resource_type: TypeIdentity::ReceiverWorkerResourceV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerPublicationRetirementV1,
        field: FieldIdentity::ReceiverEmergencyRetirement,
        source_field: "retirements",
        resource_type: TypeIdentity::WorkerPublicationExitV1,
    },
];

pub(super) const RECEIVER_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ReceiverClaim,
    FunctionIdentity::ReceiverPublishReplacement,
    FunctionIdentity::ReceiverTransferToOwner,
    FunctionIdentity::ReceiverOwnerExit,
];

pub(super) const ASSOCIATION_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::OwnedField {
    owner: TypeIdentity::AssociationStateCoreV1,
    field: FieldIdentity::AssociationPair,
    source_field: "state",
    resource_type: TypeIdentity::AssociationStateV1,
}];

pub(super) const SOCKET_RETIREMENT_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DescriptorRetirementV1,
        field: FieldIdentity::RetirementResource,
        source_field: "resource",
        resource_type: TypeIdentity::DescriptorOwner,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DescriptorRetirementV1,
        field: FieldIdentity::RetirementResource,
        source_field: "resource",
        resource_type: TypeIdentity::AssociationStateV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DescriptorRetirementV1,
        field: FieldIdentity::RetirementResource,
        source_field: "resource",
        resource_type: TypeIdentity::WorkerSocketIoOwnerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DescriptorRetirementV1,
        field: FieldIdentity::RetirementResource,
        source_field: "resource",
        resource_type: TypeIdentity::ManagerMetadata,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DescriptorRetirementV1,
        field: FieldIdentity::RetirementResource,
        source_field: "resource",
        resource_type: TypeIdentity::FlowVisibilityPermitV1,
    },
];

pub(super) const SOCKET_RETIREMENT_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::SocketRetireDescriptor,
    FunctionIdentity::SocketBindReplacement,
    FunctionIdentity::SocketPublishRetirement,
];
