use crate::authority::{
    AtomicProtocolId, FieldIdentity, FunctionIdentity, InvariantId, LifecycleDropDisposition,
    LifecycleResourceAlias, ResourceIdentity, TypeIdentity,
};

pub(super) const OBSERVATION_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ControlObservationV1,
        field: FieldIdentity::ObservationState,
        source_field: "state",
        resource_type: TypeIdentity::ControlObservationV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ControlObservationV1,
        field: FieldIdentity::ObservationBinding,
        source_field: "binding",
        resource_type: TypeIdentity::ControlObservationV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::ControlObservation),
];
pub(super) const OBSERVATION_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ObservationBegin,
    FunctionIdentity::ObservationReceiveSucceeded,
    FunctionIdentity::ObservationPublishExact,
    FunctionIdentity::ObservationBlocksExact,
    FunctionIdentity::ObservationClearUnrelated,
];

pub(super) const RUNTIME_READINESS_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::RuntimeReadinessCoreV1,
        field: FieldIdentity::RuntimeLifecycle,
        source_field: "lifecycle",
        resource_type: TypeIdentity::RuntimeReadinessCoreV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::RuntimeReadinessCoreV1,
        field: FieldIdentity::WorkerReadinessSlots,
        source_field: "workers",
        resource_type: TypeIdentity::WorkerReadinessSlotV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReadyWorkerV1,
        field: FieldIdentity::InitializedWorkerResourcesV1,
        source_field: "resources",
        resource_type: TypeIdentity::InitializedWorkerResourcesV1,
    },
    ResourceIdentity::AtomicProtocol(AtomicProtocolId::RuntimeReadinessV1),
];

pub(super) const RUNTIME_READINESS_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ReadinessConstruct,
    FunctionIdentity::ReadinessWorkersSpawned,
    FunctionIdentity::ReadinessActivate,
    FunctionIdentity::ReadinessPublish,
    FunctionIdentity::ReadinessAwait,
    FunctionIdentity::ReadinessServe,
    FunctionIdentity::ReadinessFail,
];
pub(super) const fn aliases() -> &'static [LifecycleResourceAlias] {
    &[]
}

pub(super) const fn irreversible_points(invariant: InvariantId) -> &'static [FunctionIdentity] {
    match invariant {
        InvariantId::SendCompletion => &[
            FunctionIdentity::SendCompleteSuccess,
            FunctionIdentity::SendCompleteFailure,
            FunctionIdentity::SendCompleteRetirement,
        ],
        InvariantId::RelayReplyCorrelation => &[
            FunctionIdentity::RelayReplyConsume,
            FunctionIdentity::RelayReplyBackendTerminal,
            FunctionIdentity::RelayReplyReclaim,
        ],
        InvariantId::ReceiveReplay => &[FunctionIdentity::ReplayAdmit],
        InvariantId::GroupPublication => &[FunctionIdentity::GroupSessionCommitted],
        InvariantId::ReceiverTransfer => &[
            FunctionIdentity::ReceiverPublishReplacement,
            FunctionIdentity::ReceiverTransferToOwner,
            FunctionIdentity::ReceiverOwnerExit,
        ],
        InvariantId::ControlObservation => &[FunctionIdentity::ObservationPublishExact],
        InvariantId::HandshakeCompletion => &[FunctionIdentity::HandshakeManagerSessionCommit],
        InvariantId::ControlSendTransaction => &[FunctionIdentity::ControlSendExecute],
        InvariantId::RecoveryPayload => &[FunctionIdentity::RecoveryCompleteSend],
        InvariantId::StatsFinality => &[
            FunctionIdentity::StatsQueuePublication,
            FunctionIdentity::StatsFinalPublicationExecute,
        ],
        InvariantId::StatsReceiveFrontier => &[
            FunctionIdentity::StatsPublishReceived,
            FunctionIdentity::StatsCompleteReceive,
            FunctionIdentity::StatsPopComplete,
        ],
        InvariantId::StatsWakeCoalescing => &[FunctionIdentity::StatsQueuePublication],
        InvariantId::ShutdownPublication => &[FunctionIdentity::ShutdownPublishFatal],
        InvariantId::ProcessShutdownDeadlineV1 => &[
            FunctionIdentity::ProcessDeadlineArm,
            FunctionIdentity::ProcessDeadlineCompleteAfterRetirement,
        ],
        InvariantId::ThreadOutcomePublication => &[FunctionIdentity::WorkerTerminationComplete],
        InvariantId::FlowReaderDrain => &[FunctionIdentity::FlowCloseAndDrain],
        InvariantId::SocketIoDrain => &[FunctionIdentity::SocketCloseAndDrain],
        InvariantId::FifoReservation => &[FunctionIdentity::ReservationRelease],
        InvariantId::ReadyPublicationFinality => {
            &[FunctionIdentity::ReadyPublicationFinalityPublish]
        }
        InvariantId::WorkerSocketIoOwnership => &[FunctionIdentity::WorkerSocketIoRetire],
        InvariantId::ReresolvePublication => &[FunctionIdentity::ReresolvePublishManager],
        InvariantId::MaintenancePublication => &[FunctionIdentity::MaintenancePublish],
        InvariantId::IcmpTimingPublication => &[FunctionIdentity::IcmpTimingPublish],
        InvariantId::FlowClaimOwnership => &[FunctionIdentity::FlowClaimEnterManager],
        InvariantId::AuditSlotPublication => &[FunctionIdentity::AuditSlotSeal],
        InvariantId::SingleConsumerTransfer => &[FunctionIdentity::SingleConsumerTransfer],
        InvariantId::AssociationStateCohesion => &[FunctionIdentity::AssociationPublish],
        InvariantId::FlowTopologyTypestate => &[FunctionIdentity::FlowTopologyCommitSession],
        InvariantId::SocketRetirementTypestate => &[FunctionIdentity::SocketRetireDescriptor],
        InvariantId::RuntimeReadiness => &[FunctionIdentity::ReadinessPublish],
        InvariantId::DeferredDiagnosticPublication => &[FunctionIdentity::DiagnosticTryPublish],
        InvariantId::DiagnosticShutdownFinality => {
            &[FunctionIdentity::DiagnosticFinalizationRequest]
        }
        InvariantId::OutputSinkExclusive => &[
            FunctionIdentity::DiagnosticSinkPrepare,
            FunctionIdentity::DiagnosticSinkHandoff,
            FunctionIdentity::DiagnosticSinkDegrade,
            FunctionIdentity::DiagnosticSinkDrop,
        ],
        InvariantId::SessionPoolTxLifecycle => &[FunctionIdentity::SessionPoolTxRollover],
        InvariantId::SessionPoolRxLifecycle => &[FunctionIdentity::SessionPoolRxPromote],
        InvariantId::SessionActivationPublication => &[FunctionIdentity::SessionActivationCommitTx],
        InvariantId::ControlWake => &[FunctionIdentity::ControlWakePublish],
        InvariantId::ReceiveBufferReturnOwnership => &[FunctionIdentity::ReceiveBufferRetire],
    }
}

pub(super) const fn drop_disposition(invariant: InvariantId) -> LifecycleDropDisposition {
    match invariant {
        InvariantId::MaintenancePublication
        | InvariantId::ProcessShutdownDeadlineV1
        | InvariantId::IcmpTimingPublication
        | InvariantId::StatsWakeCoalescing
        | InvariantId::ControlWake
        | InvariantId::SingleConsumerTransfer
        | InvariantId::AssociationStateCohesion => LifecycleDropDisposition::NoOwnedDrop,
        InvariantId::ControlObservation | InvariantId::RuntimeReadiness => {
            LifecycleDropDisposition::InertAfterExplicitTerminal
        }
        InvariantId::OutputSinkExclusive | InvariantId::DiagnosticShutdownFinality => {
            LifecycleDropDisposition::ObservationalDegradation
        }
        InvariantId::SessionPoolTxLifecycle
        | InvariantId::SessionPoolRxLifecycle
        | InvariantId::StatsReceiveFrontier => {
            LifecycleDropDisposition::RecoverableCancellationBeforeIrreversible
        }
        InvariantId::SessionActivationPublication => {
            LifecycleDropDisposition::EmergencyFatalLatchIfArmed
        }
        InvariantId::FifoReservation
        | InvariantId::FlowClaimOwnership
        | InvariantId::FlowTopologyTypestate => {
            LifecycleDropDisposition::RecoverableCancellationBeforeIrreversible
        }
        _ => LifecycleDropDisposition::EmergencyFatalLatchIfArmed,
    }
}
