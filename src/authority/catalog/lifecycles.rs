use crate::authority::catalog::diagnostic_lifecycle::{
    DEFERRED_DIAGNOSTIC_METHODS, DEFERRED_DIAGNOSTIC_RESOURCES, DIAGNOSTIC_FINALITY_METHODS,
    DIAGNOSTIC_FINALITY_RESOURCES, DIAGNOSTIC_SINK_METHODS, DIAGNOSTIC_SINK_RESOURCES,
};
use crate::authority::catalog::handshake_lifecycles::{
    CONTROL_SEND_METHODS, CONTROL_SEND_RESOURCES, HANDSHAKE_METHODS, HANDSHAKE_RESOURCES,
};
use crate::authority::catalog::lifecycle_contracts;
use crate::authority::catalog::lifecycle_contracts::{OBSERVATION_METHODS, OBSERVATION_RESOURCES};
use crate::authority::catalog::lifecycle_group::{
    GROUP_ACQUIRE, GROUP_MUTATE, GROUP_RESOURCES, GROUP_TERMINAL,
};
use crate::authority::catalog::process_lifecycles::{
    DEADLINE_METHODS, DEADLINE_RESOURCES, OUTCOME_RESOURCES, SHUTDOWN_METHODS, SHUTDOWN_RESOURCES,
};
use crate::authority::catalog::send_lifecycle::{
    SEND_ACQUIRE, SEND_MUTATE, SEND_RESOURCES, SEND_TERMINAL,
};
use crate::authority::catalog::session_pool_lifecycles::{
    RECEIVE_REPLAY_METHODS, RECEIVE_REPLAY_RESOURCES, SESSION_ACTIVATION_METHODS,
    SESSION_ACTIVATION_RESOURCES, SESSION_POOL_RX_METHODS, SESSION_POOL_RX_RESOURCES,
    SESSION_POOL_TX_METHODS, SESSION_POOL_TX_RESOURCES,
};
use crate::authority::catalog::socket_lifecycles::{
    ASSOCIATION_RESOURCES, RECEIVER_METHODS, RECEIVER_RESOURCES, SOCKET_RETIREMENT_METHODS,
    SOCKET_RETIREMENT_RESOURCES,
};
use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, InvariantId, LifecycleOwnershipRecord,
    ResourceIdentity, TypeIdentity,
};
const RECOVERY_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::AwaitingRecoveryRecognitionV1,
        field: FieldIdentity::RecoveryPayload,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ScheduledRecoveryRetryV1,
        field: FieldIdentity::RecoveryPayload,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::RecoverySendLeaseV1,
        field: FieldIdentity::RecoveryPayload,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::CompletedRecoverySendV1,
        field: FieldIdentity::RecoveryPayload,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::RecoveryPayloadSendTaskV1,
        resource_type: TypeIdentity::OwnedPayload,
    },
];
const RECOVERY_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::RecoveryNew,
    FunctionIdentity::RecoveryBeginAttempt,
    FunctionIdentity::RecoveryCompleteSend,
    FunctionIdentity::RecoveryResolveAttempt,
    FunctionIdentity::RecoveryObserveRecognition,
];
const STATS_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::ClaimedStatsProducerV1,
        resource_type: TypeIdentity::StatsProducerV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::ClaimedStatsProducerV1,
        resource_type: TypeIdentity::StatsPublicationLifecycleV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::DeferredSpscCoreOwnerV1,
        resource_type: TypeIdentity::DeferredSpscCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::OrderedLatencyProducerV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::OrderedLatencyConsumerV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsSealingTransactionV1,
        resource_type: TypeIdentity::DeferredSpscProducerV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsSealingTransactionV1,
        resource_type: TypeIdentity::StatsFinalityV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::StatsReceiveFrontier),
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::StatsWakeCoalescing),
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsReceiveReservationV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsReceivedPacketV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
];
const STATS_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::StatsNew,
    FunctionIdentity::StatsClaim,
    FunctionIdentity::StatsBeginSealing,
    FunctionIdentity::StatsQueuePublication,
    FunctionIdentity::StatsFinishSealing,
    FunctionIdentity::StatsAcceptNext,
    FunctionIdentity::StatsAcknowledge,
    FunctionIdentity::StatsAbandon,
    FunctionIdentity::StatsFinalPublicationExecute,
    FunctionIdentity::StatsReserveReceive,
    FunctionIdentity::StatsPublishReceived,
    FunctionIdentity::StatsCompleteReceive,
    FunctionIdentity::StatsExcludeReceive,
    FunctionIdentity::StatsReadFrontier,
    FunctionIdentity::StatsPopComplete,
];
const STATS_FRONTIER_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::StatsReceiveFrontier),
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsReceiveReservationV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::StatsReceivedPacketV1,
        resource_type: TypeIdentity::OrderedLatencyCoreV1,
    },
];
const STATS_FRONTIER_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::StatsReserveReceive,
    FunctionIdentity::StatsPublishReceived,
    FunctionIdentity::StatsCompleteReceive,
    FunctionIdentity::StatsExcludeReceive,
    FunctionIdentity::StatsReadFrontier,
    FunctionIdentity::StatsPopComplete,
];
const STATS_WAKE_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::AtomicProtocol(
    AtomicProtocolId::StatsWakeCoalescing,
)];
const STATS_WAKE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::StatsQueuePublication,
    FunctionIdentity::StatsAcceptNext,
];
const CONTROL_WAKE_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::AtomicProtocol(
    AtomicProtocolId::ControlWakeCoalescing,
)];
const CONTROL_WAKE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ControlWakePublish,
    FunctionIdentity::ControlWakeBeginDrain,
    FunctionIdentity::ControlWakeRecheck,
    FunctionIdentity::ControlWakeClose,
];
const FLOW_GATE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::FlowTopologyV1,
        field: FieldIdentity::GateState,
        source_field: "gate",
        resource_type: TypeIdentity::FlowTopologyV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::FlowTopologyV1,
        field: FieldIdentity::GateLanes,
        source_field: "reader_lanes",
        resource_type: TypeIdentity::FlowTopologyV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::FlowGateSnapshot),
];
const MAINTENANCE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::MaintenanceDeadline),
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::MaintenanceRepairOwnership),
];
const SOCKET_GATE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ManagedSocketInnerV1,
        field: FieldIdentity::GateState,
        source_field: "io_gate",
        resource_type: TypeIdentity::ManagedSocketInnerV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ManagedSocketInnerV1,
        field: FieldIdentity::GateLanes,
        source_field: "worker_io_lanes",
        resource_type: TypeIdentity::ManagedSocketInnerV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::SocketGateAssociation),
];
const RESERVATION_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::FifoReservationV1,
        field: FieldIdentity::ReservationTickets,
        source_field: "tickets",
        resource_type: TypeIdentity::FifoReservationV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::ReservationOwnership),
];
const WORKER_SOCKET_IO_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::WorkerSocketIoOwnership),
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::WorkerSocketIoOwnerV1,
        field: FieldIdentity::WorkerSocketIoResource,
        source_field: "socket",
        resource_type: TypeIdentity::DescriptorOwner,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::WorkerSocketIoOwnerV1,
        resource_type: TypeIdentity::DescriptorOwner,
    },
];

const WORKER_SOCKET_IO_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::WorkerSocketIoPrepare,
    FunctionIdentity::WorkerSocketIoRetire,
    FunctionIdentity::SocketIoAcquire,
];
const RECEIVE_BUFFER_RETURN_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::OwnedField {
    owner: TypeIdentity::ReceiveBufferLocalReturnsV1,
    field: FieldIdentity::ReceiveBufferReturnedOwners,
    source_field: "buffers",
    resource_type: TypeIdentity::ReceiveBufferOwnerV1,
}];
const RECEIVE_BUFFER_RETURN_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ReceiveBufferBegin,
    FunctionIdentity::ReceiveBufferReturnLocal,
    FunctionIdentity::ReceiveBufferDrainLocal,
    FunctionIdentity::ReceiveBufferRetire,
];
const RERESOLVE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReresolvePublicationV1,
        field: FieldIdentity::ReresolveResource,
        source_field: "resource",
        resource_type: TypeIdentity::PreparedReresolveGroupV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReresolvePublicationV1,
        field: FieldIdentity::ReresolveResource,
        source_field: "resource",
        resource_type: TypeIdentity::FlowVisibilityPermitV1,
    },
];
const RERESOLVE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ReresolvePublishManager,
    FunctionIdentity::ReresolvePublishFlow,
];
const FLOW_CLAIM_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::FlowClaimLeaseArenaV1,
        field: FieldIdentity::FlowClaimOwnership,
        source_field: "ownership",
        resource_type: TypeIdentity::FlowClaimOwnershipV1,
    },
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::FlowClaimV1,
        resource_type: TypeIdentity::FlowClaimLeaseArenaV1,
    },
];
const FLOW_CLAIM_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::FlowClaimReserve,
    FunctionIdentity::FlowClaimPrepareManager,
    FunctionIdentity::FlowClaimEnterManager,
    FunctionIdentity::FlowClaimFinishManagerSuccess,
    FunctionIdentity::FlowClaimFinishManagerFailure,
    FunctionIdentity::FlowClaimCancelBeforeManager,
    FunctionIdentity::FlowClaimReleaseAfterManager,
    FunctionIdentity::FlowClaimReleaseActive,
    FunctionIdentity::FlowClaimAbandon,
];
const FLOW_CLAIM_RUNTIME_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::FlowClaimReserve,
    FunctionIdentity::FlowClaimPrepareManager,
    FunctionIdentity::FlowClaimEnterManager,
    FunctionIdentity::FlowClaimFinishManagerSuccess,
    FunctionIdentity::FlowClaimFinishManagerFailure,
    FunctionIdentity::FlowClaimCancelBeforeManager,
    FunctionIdentity::FlowClaimReleaseAfterManager,
    FunctionIdentity::FlowClaimReleaseActive,
    FunctionIdentity::FlowClaimAbandon,
    FunctionIdentity::FlowClaimEstablishClientFlow,
];
const AUDIT_SLOT_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::AuditSlotPublicationV1,
        field: FieldIdentity::AuditSlotState,
        source_field: "state",
        resource_type: TypeIdentity::AuditSlotPublicationV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::AuditSlotPublicationV1,
        field: FieldIdentity::AuditSlotPayload,
        source_field: "payload",
        resource_type: TypeIdentity::AuditSlotPublicationV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::AuditSlotPublication),
];
const AUDIT_SLOT_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::AuditSlotRegister,
    FunctionIdentity::AuditSlotBegin,
    FunctionIdentity::AuditSlotSeal,
    FunctionIdentity::AuditSlotAbandon,
];
const SINGLE_CONSUMER_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::OwnedField {
    owner: TypeIdentity::SingleConsumerTransferV1,
    field: FieldIdentity::SingleConsumerValue,
    source_field: "value",
    resource_type: TypeIdentity::SingleConsumerTransferV1,
}];
const FLOW_TOPOLOGY_TYPESTATE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::ExclusiveLease {
        lease: TypeIdentity::ReservedTopologyTransactionV1,
        resource_type: TypeIdentity::FlowTopologyV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::FlowGateSnapshot),
];
const FLOW_TOPOLOGY_TYPESTATE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::FlowTopologyApplySockets,
    FunctionIdentity::FlowTopologyPrepareManager,
    FunctionIdentity::FlowTopologyCommitSession,
    FunctionIdentity::FlowTopologyPublish,
];
const RELAY_REPLY_RESOURCES: &[ResourceIdentity] = &[ResourceIdentity::AtomicProtocol(
    AtomicProtocolId::RelayReplyCorrelation,
)];
const RELAY_REPLY_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::RelayReplyReserve,
    FunctionIdentity::RelayReplyPublish,
    FunctionIdentity::RelayReplyConsume,
    FunctionIdentity::RelayReplyBackendTerminal,
    FunctionIdentity::RelayReplyReclaim,
];
const RELAY_REPLY_TERMINAL: &[FunctionIdentity] = &[
    FunctionIdentity::RelayReplyConsume,
    FunctionIdentity::RelayReplyBackendTerminal,
    FunctionIdentity::RelayReplyReclaim,
];

macro_rules! lifecycle {
    ($invariant:ident, $owner:ident, $resources:expr, $acquire:expr, $mutate:expr, $terminal:expr, $runtime:expr, $loom:expr) => {
        LifecycleOwnershipRecord {
            invariant: InvariantId::$invariant,
            owner: TypeIdentity::$owner,
            resource_owners: &[TypeIdentity::$owner],
            resources: $resources,
            aliases: lifecycle_contracts::aliases(),
            acquisition_methods: $acquire,
            mutation_methods: $mutate,
            terminal_methods: $terminal,
            irreversible_points: lifecycle_contracts::irreversible_points(InvariantId::$invariant),
            success_dispositions: $terminal,
            failure_dispositions: $terminal,
            drop_disposition: lifecycle_contracts::drop_disposition(InvariantId::$invariant),
            runtime_entry_points: $runtime,
            loom_entry_points: $loom,
        }
    };
}

macro_rules! lifecycle_family {
    ($invariant:ident, $owner:ident, [$($resource_owner:ident),+ $(,)?], $resources:expr, $acquire:expr, $mutate:expr, $terminal:expr, $runtime:expr, $loom:expr) => {
        LifecycleOwnershipRecord {
            invariant: InvariantId::$invariant,
            owner: TypeIdentity::$owner,
            resource_owners: &[$(TypeIdentity::$resource_owner),+],
            resources: $resources,
            aliases: lifecycle_contracts::aliases(),
            acquisition_methods: $acquire,
            mutation_methods: $mutate,
            terminal_methods: $terminal,
            irreversible_points: lifecycle_contracts::irreversible_points(InvariantId::$invariant),
            success_dispositions: $terminal,
            failure_dispositions: $terminal,
            drop_disposition: lifecycle_contracts::drop_disposition(InvariantId::$invariant),
            runtime_entry_points: $runtime,
            loom_entry_points: $loom,
        }
    };
}

pub(crate) const LIFECYCLE_OWNERSHIP_RECORDS: &[LifecycleOwnershipRecord] = &[
    lifecycle!(
        ReadyPublicationFinality,
        ReadyPublicationFinalityCoreV1,
        &[ResourceIdentity::AtomicProtocol(
            AtomicProtocolId::ReadyPublicationFinality
        )],
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyCandidateStartClaim
        ],
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyPublicationFinalityRead,
            FunctionIdentity::ReadyCandidateStartClaim,
            FunctionIdentity::ReadyCandidateStartRelease
        ],
        &[
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyCandidateStartRelease
        ],
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyPublicationFinalityRead,
            FunctionIdentity::ReadyCandidateStartClaim,
            FunctionIdentity::ReadyCandidateStartRelease
        ],
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyPublicationFinalityRead,
            FunctionIdentity::ReadyCandidateStartClaim,
            FunctionIdentity::ReadyCandidateStartRelease
        ]
    ),
    lifecycle!(
        IcmpTimingPublication,
        WorkerFlowSharedV1,
        &[ResourceIdentity::AtomicProtocol(
            AtomicProtocolId::IcmpTimingPublication
        )],
        &[FunctionIdentity::IcmpTimingAcquire],
        &[FunctionIdentity::IcmpTimingPublish],
        &[FunctionIdentity::IcmpTimingPublish],
        &[
            FunctionIdentity::IcmpTimingPublish,
            FunctionIdentity::IcmpTimingAcquire
        ],
        &[
            FunctionIdentity::IcmpTimingPublish,
            FunctionIdentity::IcmpTimingAcquire
        ]
    ),
    lifecycle_family!(
        SessionPoolTxLifecycle,
        SessionPoolTxLifecycleV1,
        [
            SessionPoolTxLifecycleV1,
            TxSessionRolloverV1,
            TxSessionDepletionV1
        ],
        SESSION_POOL_TX_RESOURCES,
        &[FunctionIdentity::SessionPoolTxAcquire],
        SESSION_POOL_TX_METHODS,
        &[
            FunctionIdentity::SessionPoolTxRollover,
            FunctionIdentity::SessionPoolTxDeplete
        ],
        SESSION_POOL_TX_METHODS,
        SESSION_POOL_TX_METHODS
    ),
    lifecycle_family!(
        SessionPoolRxLifecycle,
        SessionPoolRxLifecycleV1,
        [SessionPoolRxLifecycleV1, RxSessionPromotionV1],
        SESSION_POOL_RX_RESOURCES,
        &[FunctionIdentity::SessionPoolRxAcquire],
        SESSION_POOL_RX_METHODS,
        &[FunctionIdentity::SessionPoolRxPromote],
        SESSION_POOL_RX_METHODS,
        SESSION_POOL_RX_METHODS
    ),
    lifecycle!(
        SessionActivationPublication,
        SessionActivationPublicationV1,
        SESSION_ACTIVATION_RESOURCES,
        &[FunctionIdentity::SessionActivationConstruct],
        SESSION_ACTIVATION_METHODS,
        &[
            FunctionIdentity::SessionActivationPublish,
            FunctionIdentity::SessionActivationAbandon
        ],
        SESSION_ACTIVATION_METHODS,
        SESSION_ACTIVATION_METHODS
    ),
    lifecycle_family!(
        OutputSinkExclusive,
        StartupSinkTransactionV1,
        [
            StartupSinkTransactionV1,
            PrinterBootstrapV1,
            SupervisorReadinessV1,
            StartupSinkTransactionCoreV1,
            PrinterSinkBootstrapCoreV1,
            SinkDegradationCapabilityV1,
            ActiveSinkTransactionCoreV1,
            DiagnosticPrinterV1,
            DiagnosticSinkBackendV1
        ],
        DIAGNOSTIC_SINK_RESOURCES,
        &[FunctionIdentity::DiagnosticSinkConstruct],
        DIAGNOSTIC_SINK_METHODS,
        &[
            FunctionIdentity::DiagnosticSinkDegrade,
            FunctionIdentity::DiagnosticSinkDrop
        ],
        DIAGNOSTIC_SINK_METHODS,
        DIAGNOSTIC_SINK_METHODS
    ),
    lifecycle!(
        SendCompletion,
        SendCompletionV1,
        SEND_RESOURCES,
        SEND_ACQUIRE,
        SEND_MUTATE,
        SEND_TERMINAL,
        SEND_MUTATE,
        SEND_MUTATE
    ),
    lifecycle!(
        RelayReplyCorrelation,
        RelayReplyCoreV1,
        RELAY_REPLY_RESOURCES,
        &[
            FunctionIdentity::RelayReplyReserve,
            FunctionIdentity::RelayReplyPublish
        ],
        RELAY_REPLY_METHODS,
        RELAY_REPLY_TERMINAL,
        RELAY_REPLY_METHODS,
        RELAY_REPLY_METHODS
    ),
    lifecycle_family!(
        ReceiveReplay,
        ReceiveReplayCoreV1,
        [ReceiveReplayCoreV1, ReplayDrainPermitV1],
        RECEIVE_REPLAY_RESOURCES,
        &[FunctionIdentity::ReplayBind],
        RECEIVE_REPLAY_METHODS,
        &[FunctionIdentity::ReplayRetire],
        RECEIVE_REPLAY_METHODS,
        RECEIVE_REPLAY_METHODS
    ),
    lifecycle_family!(
        GroupPublication,
        SocketGroupEstablishmentTransactionV1,
        [
            SocketGroupEstablishmentTransactionV1,
            SocketGroupClearTransactionV1,
            SocketGroupEstablishmentV1,
            SocketGroupClearV1
        ],
        GROUP_RESOURCES,
        GROUP_ACQUIRE,
        GROUP_MUTATE,
        GROUP_TERMINAL,
        GROUP_MUTATE,
        GROUP_MUTATE
    ),
    lifecycle_family!(
        ReceiverTransfer,
        WorkerPublicationControlV1,
        [
            WorkerPublicationControlV1,
            WorkerPublicationTransactionV1,
            WorkerPublicationParticipantV1,
            WorkerPublicationParticipantStateV1,
            WorkerPublicationAckV1,
            WorkerPublicationExitV1,
            WorkerPublicationRetirementV1,
            ReceiverWorkerResourceV1
        ],
        RECEIVER_RESOURCES,
        &[FunctionIdentity::ReceiverClaim],
        RECEIVER_METHODS,
        &[FunctionIdentity::ReceiverOwnerExit],
        RECEIVER_METHODS,
        RECEIVER_METHODS
    ),
    lifecycle_family!(
        ControlObservation,
        ControlObservationV1,
        [
            ControlObservationV1,
            PollingControlObservationV1,
            ReceivedControlObservationV1,
            ControlObservationGuardV1,
            PollingObservationCoreV1,
            ReceivedObservationCoreV1,
            ObservedObservationCoreV1,
            ClearedObservationCoreV1
        ],
        OBSERVATION_RESOURCES,
        &[FunctionIdentity::ObservationBegin],
        OBSERVATION_METHODS,
        &[FunctionIdentity::ObservationClearUnrelated],
        OBSERVATION_METHODS,
        OBSERVATION_METHODS
    ),
    lifecycle_family!(
        HandshakeCompletion,
        CommittingHandshakeV1,
        [
            CommittingHandshakeV1,
            ManagerPublishedHandshakeV1,
            RetryableHandshakeV1,
            SendingHandshakeV1,
            HandshakeActivationLeaseV1,
            HandshakeCommitAuthorityV1,
            ReplyPayloadSendTaskV1
        ],
        HANDSHAKE_RESOURCES,
        &[FunctionIdentity::HandshakeNew],
        HANDSHAKE_METHODS,
        &[
            FunctionIdentity::HandshakeSendSucceeded,
            FunctionIdentity::HandshakeSendFailed,
            FunctionIdentity::HandshakeRollback
        ],
        HANDSHAKE_METHODS,
        HANDSHAKE_METHODS
    ),
    lifecycle_family!(
        ControlSendTransaction,
        PreparedReplyIdControlSendV1,
        [
            PreparedReplyIdControlSendV1,
            ReplyIdControlCompletionAuthorityV1,
            ReplyIdControlSendCompletionV1
        ],
        CONTROL_SEND_RESOURCES,
        &[FunctionIdentity::ControlSendLease],
        CONTROL_SEND_METHODS,
        &[
            FunctionIdentity::ControlSendResolve,
            FunctionIdentity::ControlSendCancel,
            FunctionIdentity::ControlSendExecute
        ],
        CONTROL_SEND_METHODS,
        CONTROL_SEND_METHODS
    ),
    lifecycle_family!(
        RecoveryPayload,
        RecoveryPayloadCustodyV1,
        [
            RecoveryPayloadCustodyV1,
            AwaitingRecoveryRecognitionV1,
            ScheduledRecoveryRetryV1,
            RecoverySendLeaseV1,
            CompletedRecoverySendV1,
            RecoveryPayloadSendTaskV1
        ],
        RECOVERY_RESOURCES,
        &[FunctionIdentity::RecoveryNew],
        RECOVERY_METHODS,
        &[FunctionIdentity::RecoveryCompleteSend],
        RECOVERY_METHODS,
        RECOVERY_METHODS
    ),
    lifecycle_family!(
        StatsFinality,
        StatsSealingTransactionV1,
        [
            StatsSealingTransactionV1,
            StatsFinalPublicationV1,
            ClaimedStatsProducerV1,
            StatsProducerV1,
            DeferredSpscCoreOwnerV1,
            OrderedLatencyProducerV1,
            OrderedLatencyConsumerV1,
            OrderedLatencyCoreV1,
            StatsReceiveReservationV1,
            StatsReceivedPacketV1,
            ReceiveFrontierReservationV1,
            ReceivedFrontierPacketV1,
            OrderedLatencyMergeV1
        ],
        STATS_RESOURCES,
        &[FunctionIdentity::StatsClaim],
        STATS_METHODS,
        &[
            FunctionIdentity::StatsFinishSealing,
            FunctionIdentity::StatsAbandon,
            FunctionIdentity::StatsFinalPublicationExecute
        ],
        STATS_METHODS,
        STATS_METHODS
    ),
    lifecycle_family!(
        StatsReceiveFrontier,
        OrderedLatencyCoreV1,
        [
            OrderedLatencyCoreV1,
            StatsReceiveReservationV1,
            StatsReceivedPacketV1
        ],
        STATS_FRONTIER_RESOURCES,
        &[FunctionIdentity::StatsReserveReceive],
        STATS_FRONTIER_METHODS,
        &[
            FunctionIdentity::StatsCompleteReceive,
            FunctionIdentity::StatsExcludeReceive,
            FunctionIdentity::StatsPopComplete
        ],
        STATS_FRONTIER_METHODS,
        STATS_FRONTIER_METHODS
    ),
    lifecycle!(
        StatsWakeCoalescing,
        StatsProducerV1,
        STATS_WAKE_RESOURCES,
        &[FunctionIdentity::StatsQueuePublication],
        STATS_WAKE_METHODS,
        &[FunctionIdentity::StatsAcceptNext],
        STATS_WAKE_METHODS,
        STATS_WAKE_METHODS
    ),
    lifecycle!(
        ShutdownPublication,
        ShutdownPublicationV1,
        SHUTDOWN_RESOURCES,
        &[FunctionIdentity::ShutdownPublishFatal],
        SHUTDOWN_METHODS,
        &[FunctionIdentity::WorkerTerminationComplete],
        SHUTDOWN_METHODS,
        SHUTDOWN_METHODS
    ),
    lifecycle!(
        ProcessShutdownDeadlineV1,
        ProcessShutdownDeadlineCoreV1,
        DEADLINE_RESOURCES,
        &[FunctionIdentity::ProcessDeadlineArm],
        DEADLINE_METHODS,
        &[
            FunctionIdentity::ProcessDeadlineCompleteAfterRetirement,
            FunctionIdentity::ProcessDeadlineObserve
        ],
        DEADLINE_METHODS,
        DEADLINE_METHODS
    ),
    lifecycle!(
        ThreadOutcomePublication,
        ThreadOutcomePublicationV1,
        OUTCOME_RESOURCES,
        &[FunctionIdentity::WorkerTerminationBegin],
        &[
            FunctionIdentity::WorkerTerminationBegin,
            FunctionIdentity::WorkerTerminationComplete
        ],
        &[FunctionIdentity::WorkerTerminationComplete],
        &[FunctionIdentity::WorkerTerminationBegin],
        &[
            FunctionIdentity::WorkerTerminationBegin,
            FunctionIdentity::WorkerTerminationComplete
        ]
    ),
    lifecycle_family!(
        FlowReaderDrain,
        FlowTopologyV1,
        [FlowTopologyV1, FlowGateAtomicV1],
        FLOW_GATE_RESOURCES,
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire
        ],
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire,
            FunctionIdentity::FlowReaderRelease
        ],
        &[FunctionIdentity::FlowCloseAndDrain],
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire,
            FunctionIdentity::FlowReaderRelease
        ],
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire,
            FunctionIdentity::FlowReaderRelease
        ]
    ),
    lifecycle_family!(
        MaintenancePublication,
        FlowRuntimeStateV1,
        [FlowRuntimeStateV1, WorkerFlowSharedV1],
        MAINTENANCE_RESOURCES,
        &[FunctionIdentity::MaintenancePublish],
        &[FunctionIdentity::MaintenancePublish],
        &[FunctionIdentity::MaintenancePublish],
        &[
            FunctionIdentity::MaintenancePublish,
            FunctionIdentity::MaintenanceRead
        ],
        &[
            FunctionIdentity::MaintenancePublish,
            FunctionIdentity::MaintenanceRead
        ]
    ),
    lifecycle!(
        SocketIoDrain,
        ManagedSocketInnerV1,
        SOCKET_GATE_RESOURCES,
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire
        ],
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire,
            FunctionIdentity::SocketIoRelease
        ],
        &[FunctionIdentity::SocketCloseAndDrain],
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire,
            FunctionIdentity::SocketIoRelease
        ],
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire,
            FunctionIdentity::SocketIoRelease
        ]
    ),
    lifecycle_family!(
        FlowClaimOwnership,
        FlowClaimV1,
        [FlowClaimV1, FlowClaimTableV1, FlowClaimLeaseArenaV1],
        FLOW_CLAIM_RESOURCES,
        &[FunctionIdentity::FlowClaimReserve],
        FLOW_CLAIM_METHODS,
        &[
            FunctionIdentity::FlowClaimReleaseAfterManager,
            FunctionIdentity::FlowClaimReleaseActive,
            FunctionIdentity::FlowClaimAbandon
        ],
        FLOW_CLAIM_RUNTIME_METHODS,
        FLOW_CLAIM_METHODS
    ),
    lifecycle!(
        AuditSlotPublication,
        AuditSlotPublicationV1,
        AUDIT_SLOT_RESOURCES,
        &[FunctionIdentity::AuditSlotRegister],
        AUDIT_SLOT_METHODS,
        &[
            FunctionIdentity::AuditSlotSeal,
            FunctionIdentity::AuditSlotAbandon
        ],
        AUDIT_SLOT_METHODS,
        AUDIT_SLOT_METHODS
    ),
    lifecycle!(
        SingleConsumerTransfer,
        SingleConsumerTransferV1,
        SINGLE_CONSUMER_RESOURCES,
        &[FunctionIdentity::SingleConsumerTransfer],
        &[FunctionIdentity::SingleConsumerTransfer],
        &[FunctionIdentity::SingleConsumerTransfer],
        &[FunctionIdentity::SingleConsumerTransfer],
        &[FunctionIdentity::SingleConsumerTransfer]
    ),
    lifecycle!(
        AssociationStateCohesion,
        AssociationStateCoreV1,
        ASSOCIATION_RESOURCES,
        &[FunctionIdentity::AssociationPublish],
        &[FunctionIdentity::AssociationPublish],
        &[FunctionIdentity::AssociationPublish],
        &[FunctionIdentity::AssociationPublish],
        &[FunctionIdentity::AssociationPublish]
    ),
    lifecycle_family!(
        FlowTopologyTypestate,
        ReservedTopologyTransactionV1,
        [
            ReservedTopologyTransactionV1,
            FlowTopologyV1,
            FlowGateAtomicV1
        ],
        FLOW_TOPOLOGY_TYPESTATE_RESOURCES,
        &[FunctionIdentity::FlowTopologyApplySockets],
        FLOW_TOPOLOGY_TYPESTATE_METHODS,
        &[FunctionIdentity::FlowTopologyPublish],
        FLOW_TOPOLOGY_TYPESTATE_METHODS,
        FLOW_TOPOLOGY_TYPESTATE_METHODS
    ),
    lifecycle!(
        SocketRetirementTypestate,
        DescriptorRetirementV1,
        SOCKET_RETIREMENT_RESOURCES,
        &[FunctionIdentity::SocketRetireDescriptor],
        SOCKET_RETIREMENT_METHODS,
        &[FunctionIdentity::SocketPublishRetirement],
        SOCKET_RETIREMENT_METHODS,
        SOCKET_RETIREMENT_METHODS
    ),
    lifecycle_family!(
        DeferredDiagnosticPublication,
        WorkerDiagnosticProducerV1,
        [
            DiagnosticRuntimeV1,
            DeferredSpscCoreV1,
            WorkerDiagnosticProducerV1,
            CancellableDiagnosticEnvelopeV1,
            QueuedDiagnosticDetailV1,
            DiagnosticConsumerSlotV1
        ],
        DEFERRED_DIAGNOSTIC_RESOURCES,
        &[FunctionIdentity::DiagnosticTryPublish],
        DEFERRED_DIAGNOSTIC_METHODS,
        &[
            FunctionIdentity::DiagnosticDrain,
            FunctionIdentity::DiagnosticDetailReturn
        ],
        DEFERRED_DIAGNOSTIC_METHODS,
        DEFERRED_DIAGNOSTIC_METHODS
    ),
    lifecycle_family!(
        DiagnosticShutdownFinality,
        SupervisorDiagnosticsV1,
        [
            SupervisorDiagnosticsV1,
            DiagnosticFinalizerV1,
            WorkerDiagnosticProducerV1,
            DiagnosticProducerSealV1,
            DiagnosticConsumerBootstrapV1,
            DeferredProducerFinalityCoreV1
        ],
        DIAGNOSTIC_FINALITY_RESOURCES,
        &[FunctionIdentity::DiagnosticProducerSeal],
        DIAGNOSTIC_FINALITY_METHODS,
        &[FunctionIdentity::DiagnosticFinalDrain],
        DIAGNOSTIC_FINALITY_METHODS,
        DIAGNOSTIC_FINALITY_METHODS
    ),
    lifecycle!(
        FifoReservation,
        FifoReservationV1,
        RESERVATION_RESOURCES,
        &[FunctionIdentity::ReservationAllocate],
        &[
            FunctionIdentity::ReservationCancel,
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ],
        &[
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ],
        &[
            FunctionIdentity::ReservationAllocate,
            FunctionIdentity::ReservationCancel,
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ],
        &[
            FunctionIdentity::ReservationAllocate,
            FunctionIdentity::ReservationCancel,
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ]
    ),
    lifecycle!(
        WorkerSocketIoOwnership,
        WorkerSocketIoOwnerV1,
        WORKER_SOCKET_IO_RESOURCES,
        &[FunctionIdentity::WorkerSocketIoPrepare],
        WORKER_SOCKET_IO_METHODS,
        &[FunctionIdentity::WorkerSocketIoRetire],
        WORKER_SOCKET_IO_METHODS,
        WORKER_SOCKET_IO_METHODS
    ),
    lifecycle!(
        ReresolvePublication,
        ReresolvePublicationV1,
        RERESOLVE_RESOURCES,
        &[FunctionIdentity::ReresolveNew],
        RERESOLVE_METHODS,
        &[FunctionIdentity::ReresolvePublishFlow],
        RERESOLVE_METHODS,
        RERESOLVE_METHODS
    ),
    lifecycle_family!(
        RuntimeReadiness,
        RuntimeReadinessCoreV1,
        [RuntimeReadinessCoreV1, ReadyWorkerV1],
        lifecycle_contracts::RUNTIME_READINESS_RESOURCES,
        &[FunctionIdentity::ReadinessConstruct],
        lifecycle_contracts::RUNTIME_READINESS_METHODS,
        &[
            FunctionIdentity::ReadinessServe,
            FunctionIdentity::ReadinessFail
        ],
        lifecycle_contracts::RUNTIME_READINESS_METHODS,
        lifecycle_contracts::RUNTIME_READINESS_METHODS
    ),
    lifecycle!(
        ControlWake,
        PendingWakeCoreV1,
        CONTROL_WAKE_RESOURCES,
        &[FunctionIdentity::ControlWakePublish],
        CONTROL_WAKE_METHODS,
        &[FunctionIdentity::ControlWakeBeginDrain],
        CONTROL_WAKE_METHODS,
        CONTROL_WAKE_METHODS
    ),
    lifecycle!(
        ReceiveBufferReturnOwnership,
        ReceiveBufferLocalReturnsV1,
        RECEIVE_BUFFER_RETURN_RESOURCES,
        &[FunctionIdentity::ReceiveBufferBegin],
        RECEIVE_BUFFER_RETURN_METHODS,
        &[FunctionIdentity::ReceiveBufferRetire],
        RECEIVE_BUFFER_RETURN_METHODS,
        RECEIVE_BUFFER_RETURN_METHODS
    ),
];
