use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity,
};

pub(super) const DIAGNOSTIC_SINK_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::StartupSinkTransactionV1,
        field: FieldIdentity::DiagnosticSinkOwnership,
        source_field: "transaction",
        resource_type: TypeIdentity::StartupSinkTransactionCoreV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::StartupSinkTransactionCoreV1,
        field: FieldIdentity::DiagnosticSinkBackend,
        source_field: "sink",
        resource_type: TypeIdentity::DiagnosticSinkBackendV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ActiveSinkTransactionCoreV1,
        field: FieldIdentity::DiagnosticSinkBackend,
        source_field: "sink",
        resource_type: TypeIdentity::DiagnosticSinkBackendV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticPrinterV1,
        field: FieldIdentity::DiagnosticSinkOwnership,
        source_field: "transaction",
        resource_type: TypeIdentity::ActiveSinkTransactionCoreV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::DiagnosticSinkLifecycleV1),
];

pub(super) const DIAGNOSTIC_SINK_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::DiagnosticSinkConstruct,
    FunctionIdentity::DiagnosticSinkPrepare,
    FunctionIdentity::DiagnosticSinkHandoff,
    FunctionIdentity::DiagnosticSinkDegrade,
    FunctionIdentity::DiagnosticSinkEmit,
    FunctionIdentity::DiagnosticSinkDrop,
];

pub(super) const DEFERRED_DIAGNOSTIC_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerDiagnosticProducerV1,
        field: FieldIdentity::DiagnosticQueueCore,
        source_field: "records",
        resource_type: TypeIdentity::DeferredSpscProducerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerDiagnosticProducerV1,
        field: FieldIdentity::DiagnosticFreeDetails,
        source_field: "details",
        resource_type: TypeIdentity::PacketDetailBlockV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerDiagnosticProducerV1,
        field: FieldIdentity::DiagnosticReturnedDetails,
        source_field: "returned_details",
        resource_type: TypeIdentity::DeferredSpscConsumerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::CancellableDiagnosticEnvelopeV1,
        field: FieldIdentity::DiagnosticQueuedDetail,
        source_field: "detail",
        resource_type: TypeIdentity::QueuedDiagnosticDetailV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticConsumerSlotV1,
        field: FieldIdentity::DiagnosticReturnedDetails,
        source_field: "returned_details",
        resource_type: TypeIdentity::DeferredSpscProducerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticConsumerSlotV1,
        field: FieldIdentity::DiagnosticQueueCore,
        source_field: "records",
        resource_type: TypeIdentity::DeferredSpscConsumerV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::DiagnosticPublicationV1),
];

pub(super) const DEFERRED_DIAGNOSTIC_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::DiagnosticTryPublish,
    FunctionIdentity::DiagnosticDrain,
    FunctionIdentity::DiagnosticDetailClaim,
    FunctionIdentity::DiagnosticDetailReturn,
];

pub(super) const DIAGNOSTIC_FINALITY_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticProducerSealV1,
        field: FieldIdentity::DiagnosticFinality,
        source_field: "finality",
        resource_type: TypeIdentity::DeferredProducerFinalityCoreV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticFinalizerV1,
        field: FieldIdentity::DiagnosticFinality,
        source_field: "finality",
        resource_type: TypeIdentity::DeferredProducerFinalityCoreV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::DiagnosticConsumerBootstrapV1,
        field: FieldIdentity::DiagnosticFinality,
        source_field: "finality",
        resource_type: TypeIdentity::DeferredProducerFinalityCoreV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::DiagnosticFinalityV1),
];

pub(super) const DIAGNOSTIC_FINALITY_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::DiagnosticProducerSeal,
    FunctionIdentity::DiagnosticFinalizationRequest,
    FunctionIdentity::DiagnosticFinalDrain,
];
