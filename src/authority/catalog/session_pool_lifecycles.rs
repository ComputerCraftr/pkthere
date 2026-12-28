use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity,
};

pub(super) const RECEIVE_REPLAY_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiveReplayCoreV1,
        field: FieldIdentity::ReplayOwner,
        source_field: "owner",
        resource_type: TypeIdentity::FlowRuntimeStateV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiveReplayCoreV1,
        field: FieldIdentity::ReplaySession,
        source_field: "session",
        resource_type: TypeIdentity::ReceiveSession,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiveReplayCoreV1,
        field: FieldIdentity::ReplayFrontier,
        source_field: "frontier",
        resource_type: TypeIdentity::ReceiveReplayCoreV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReceiveReplayCoreV1,
        field: FieldIdentity::ReplayWords,
        source_field: "words",
        resource_type: TypeIdentity::ReceiveReplayCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::ReplayDrainPermitV1,
        resource_type: TypeIdentity::FlowTopologyV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::ReceiveReplay),
];

pub(super) const RECEIVE_REPLAY_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ReplayBind,
    FunctionIdentity::ReplayAdmit,
    FunctionIdentity::ReplayRetire,
];

pub(super) const SESSION_POOL_TX_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionActivationEpoch,
        source_field: "activation_epoch",
        resource_type: TypeIdentity::ActivationEpochV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionTxActive,
        source_field: "active",
        resource_type: TypeIdentity::TxActiveSessionV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionControl,
        source_field: "control",
        resource_type: TypeIdentity::SessionControlState,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionPool,
        source_field: "pool",
        resource_type: TypeIdentity::UpstreamSessionPool,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionRecovery,
        source_field: "recovery",
        resource_type: TypeIdentity::UpstreamRecoveryState,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionMetrics,
        source_field: "metrics",
        resource_type: TypeIdentity::SessionPoolMetrics,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolTxLifecycleV1,
        field: FieldIdentity::SessionDepletionClaim,
        source_field: "depletion_claim",
        resource_type: TypeIdentity::TxDepletionClaimV1,
    },
];

pub(super) const SESSION_POOL_TX_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::SessionPoolTxAcquire,
    FunctionIdentity::SessionPoolTxMaintain,
    FunctionIdentity::SessionPoolTxObserveControl,
    FunctionIdentity::SessionPoolTxRollover,
    FunctionIdentity::SessionPoolTxDeplete,
];

pub(super) const SESSION_POOL_RX_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionActivationEpoch,
        source_field: "activation_epoch",
        resource_type: TypeIdentity::ActivationEpochV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionRxActive,
        source_field: "active",
        resource_type: TypeIdentity::RxActiveSessionV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionPendingClientLock,
        source_field: "pending_icmp_client_lock",
        resource_type: TypeIdentity::TimedPendingIcmpClientLock,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionPool,
        source_field: "pool",
        resource_type: TypeIdentity::ClientSessionPool,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionMetrics,
        source_field: "metrics",
        resource_type: TypeIdentity::SessionPoolMetrics,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionPoolRxLifecycleV1,
        field: FieldIdentity::SessionResetRecovery,
        source_field: "reset_recovery",
        resource_type: TypeIdentity::ResetRecoveryState,
    },
];

pub(super) const SESSION_POOL_RX_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::SessionPoolRxAcquire,
    FunctionIdentity::SessionPoolRxAdmit,
    FunctionIdentity::SessionPoolRxAcknowledge,
    FunctionIdentity::SessionPoolRxPromote,
];

pub(super) const SESSION_ACTIVATION_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionActivationPublicationV1,
        field: FieldIdentity::SessionActivationPreparedTopology,
        source_field: "prepared",
        resource_type: TypeIdentity::PreparedClientFlowTopology,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionActivationPublicationV1,
        field: FieldIdentity::SessionActivationTxToken,
        source_field: "tx",
        resource_type: TypeIdentity::PreparedActivationV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SessionActivationPublicationV1,
        field: FieldIdentity::SessionActivationRxToken,
        source_field: "rx",
        resource_type: TypeIdentity::PreparedActivationV1,
    },
];

pub(super) const SESSION_ACTIVATION_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::SessionActivationConstruct,
    FunctionIdentity::SessionActivationStageTx,
    FunctionIdentity::SessionActivationStageRx,
    FunctionIdentity::SessionActivationCommitTx,
    FunctionIdentity::SessionActivationCommitRx,
    FunctionIdentity::SessionActivationPublish,
    FunctionIdentity::SessionActivationAbandon,
];
