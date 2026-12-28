//! Frozen semantic operation boundary for the first release.
//!
//! Only product operations and ownership-bearing lifecycle boundaries are
//! versioned. Packet parsing, socket primitives, counters, and other reusable
//! implementation pieces remain unversioned.

use crate::authority::{InvariantId, LIFECYCLE_OWNERSHIP_RECORDS};
macro_rules! contract {
    ($operation:ident, $identity:ident, $ownership:ident, $concurrency:ident,
     $transition:ident, $external:ident, $success:ident, $recoverable:ident,
     $fatal:ident, $cancellation:ident, $shutdown:ident, $performance:ident,
     [$primary:ident $(, $invariant:ident)* $(,)?]) => {
        ApiOperationContractV1 {
            operation: ApiOperationV1::$operation,
            inputs: inputs_for(ApiOperationV1::$operation),
            identity: IdentityRuleV1::$identity,
            precondition: precondition_for(ApiOperationV1::$operation),
            ownership: OwnershipRuleV1::$ownership,
            concurrency: ConcurrencyRuleV1::$concurrency,
            transition: TransitionRuleV1::$transition,
            external_operation: ExternalOperationV1::$external,
            success: SuccessDispositionV1::$success,
            recoverable: RecoverableDispositionV1::$recoverable,
            fatal: FatalDispositionV1::$fatal,
            cancellation: CancellationDispositionV1::$cancellation,
            shutdown: ShutdownDispositionV1::$shutdown,
            performance: PerformanceRuleV1::$performance,
            primary_invariant: InvariantId::$primary,
            invariants: &[InvariantId::$primary $(, InvariantId::$invariant)*],
        }
    };
}

macro_rules! define_api_contracts {
    ($(contract!($operation:ident, $($contract:tt)*)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        #[repr(u8)]
        pub(crate) enum ApiOperationV1 {
            $($operation),+
        }

        impl ApiOperationV1 {
            const COUNT: usize = [$(stringify!($operation)),+].len();
        }

        pub(crate) const API_V1_CONTRACTS: &[ApiOperationContractV1] = &[
            $(contract!($operation, $($contract)*)),+
        ];
    };
}

define_api_contracts! {
    contract!(
        WorkerStartup,
        WorkerRole,
        WorkerBootstrapTokenV1,
        OneWorkerIdentity,
        ConstructedToServing,
        None,
        Serving,
        ResourceRetainedUnpublished,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        PublishFatalBeforeTermination,
        ColdPathBounded,
        [
            RuntimeReadiness,
            AuditSlotPublication,
            WorkerSocketIoOwnership,
            DeferredDiagnosticPublication,
            OutputSinkExclusive
        ]
    ),
    contract!(
        WorkerShutdown,
        WorkerRole,
        ShutdownPublisherCapability,
        OneWorkerIdentity,
        RunningToTerminal,
        None,
        ShutdownPublished,
        NotApplicable,
        PoisonAndPublishFirstCause,
        NotApplicable,
        WakeAndTerminate,
        ColdPathBounded,
        [
            ThreadOutcomePublication,
            StatsFinality,
            StatsReceiveFrontier,
            StatsWakeCoalescing,
            AuditSlotPublication,
            DeferredDiagnosticPublication
        ]
    ),
    contract!(
        RuntimeShutdown,
        ShutdownOwnerAndCause,
        ShutdownPublisherCapability,
        FirstFatalCauseWins,
        RunningToTerminal,
        None,
        ShutdownPublished,
        NotApplicable,
        PoisonAndPublishFirstCause,
        NotApplicable,
        WakeAndTerminate,
        AtomicPublicationOnly,
        [
            ShutdownPublication,
            ProcessShutdownDeadlineV1,
            ControlWake,
            DiagnosticShutdownFinality,
            OutputSinkExclusive
        ]
    ),
    contract!(
        UdpClientToUpstream,
        FlowDirectionAndEpoch,
        StableForwardTransaction,
        OppositeDirectionsIndependent,
        ReceiveAdmitForward,
        BoundedPollReceiveSend,
        PacketForwarded,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        StablePacketZeroAllocationCopyNormalization,
        [FlowReaderDrain, SocketIoDrain, ReceiveBufferReturnOwnership]
    ),
    contract!(
        UdpUpstreamToClient,
        FlowDirectionAndEpoch,
        StableForwardTransaction,
        OppositeDirectionsIndependent,
        ReceiveAdmitForward,
        BoundedPollReceiveSend,
        PacketForwarded,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        StablePacketZeroAllocationCopyNormalization,
        [FlowReaderDrain, SocketIoDrain, ReceiveBufferReturnOwnership]
    ),
    contract!(
        IcmpClientToUpstream,
        SessionSequenceAndEndpoints,
        StableForwardTransaction,
        OppositeDirectionsIndependent,
        ReceiveAdmitForward,
        BoundedPollReceiveSend,
        PacketForwarded,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        DirectionLocalProtocolOnly,
        [
            FlowReaderDrain,
            SocketIoDrain,
            SendCompletion,
            RelayReplyCorrelation,
            ControlObservation,
            SessionPoolTxLifecycle,
            IcmpTimingPublication,
            ReceiveBufferReturnOwnership
        ]
    ),
    contract!(
        IcmpUpstreamToClient,
        SessionSequenceAndEndpoints,
        StableForwardTransaction,
        OppositeDirectionsIndependent,
        ReceiveAdmitForward,
        BoundedPollReceiveSend,
        PacketForwarded,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        DirectionLocalProtocolOnly,
        [
            FlowReaderDrain,
            SocketIoDrain,
            SendCompletion,
            RelayReplyCorrelation,
            ControlObservation,
            SessionPoolRxLifecycle,
            ReceiveReplay,
            ReceiveBufferReturnOwnership
        ]
    ),
    contract!(
        HandshakeStart,
        HandshakeTransactionKey,
        HandshakeTransaction,
        SameSessionLinearized,
        PreparedHandshakeToTerminal,
        NonblockingSend,
        ControlApplied,
        RetryWithoutMutation,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        ColdPathBounded,
        [HandshakeCompletion, SessionPoolTxLifecycle]
    ),
    contract!(
        HandshakeAck,
        HandshakeTransactionKey,
        HandshakeTransaction,
        FifoExclusiveWriter,
        PreparedHandshakeToTerminal,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        CompleteBoundedOwnedOperation,
        ColdPathBounded,
        [
            HandshakeCompletion,
            FlowTopologyTypestate,
            SessionPoolTxLifecycle,
            SessionActivationPublication,
            ReadyPublicationFinality
        ]
    ),
    contract!(
        HandshakeRetry,
        HandshakeTransactionKey,
        HandshakeTransaction,
        SameSessionLinearized,
        PreparedHandshakeToTerminal,
        NonblockingSend,
        ControlApplied,
        RetryWithoutMutation,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        ColdPathBounded,
        [RecoveryPayload, HandshakeCompletion]
    ),
    contract!(
        HandshakeTimeout,
        HandshakeTransactionKey,
        HandshakeTransaction,
        FifoExclusiveWriter,
        PreparedHandshakeToTerminal,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        WakeAndTerminate,
        ColdPathBounded,
        [HandshakeCompletion, MaintenancePublication]
    ),
    contract!(
        StableSend,
        SessionSequenceAndEndpoints,
        StableForwardTransaction,
        OppositeDirectionsIndependent,
        StablePermitToSendDisposition,
        NonblockingSend,
        PacketForwarded,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        StablePacketZeroAllocationCopyNormalization,
        [SendCompletion, FlowReaderDrain, SocketIoDrain]
    ),
    contract!(
        ControlSend,
        SessionSequenceAndEndpoints,
        ControlTransaction,
        SameSessionLinearized,
        ControlOwnershipToDisposition,
        NonblockingSend,
        ControlApplied,
        RetryWithoutMutation,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        DirectionLocalProtocolOnly,
        [ControlSendTransaction]
    ),
    contract!(
        ControlReceive,
        HandshakeTransactionKey,
        ControlTransaction,
        SameSessionLinearized,
        ControlOwnershipToDisposition,
        None,
        ControlApplied,
        PacketRejected,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        CompleteBoundedOwnedOperation,
        DirectionLocalProtocolOnly,
        [ControlObservation, SendCompletion]
    ),
    contract!(
        ResetOrRekey,
        FlowDirectionAndEpoch,
        FlowWriterTransaction,
        FifoExclusiveWriter,
        StableTopologyToFreshEpoch,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        WakeAndTerminate,
        ColdPathBounded,
        [
            FlowTopologyTypestate,
            SendCompletion,
            SessionPoolTxLifecycle,
            SessionPoolRxLifecycle,
            SessionActivationPublication
        ]
    ),
    contract!(
        StaleAssociation,
        SocketEvidenceAndGeneration,
        SocketPublicationTransaction,
        FifoExclusiveWriter,
        StableTopologyToFreshEpoch,
        SocketAssociationChange,
        FreshEpochPublished,
        RetryWithoutMutation,
        RetireAndPublishFirstCause,
        ReopenAtFreshEpoch,
        WakeAndTerminate,
        ColdPathBounded,
        [
            ReresolvePublication,
            ControlSendTransaction,
            AssociationStateCohesion
        ]
    ),
    contract!(
        SocketReplacement,
        SocketEvidenceAndGeneration,
        SocketPublicationTransaction,
        AllOldOrAllNewPublication,
        UnpublishedSocketToPublished,
        SocketCreationOrReplacement,
        ResourcePublished,
        ResourceRetainedUnpublished,
        RetireAndPublishFirstCause,
        ReleaseOwnedResources,
        WakeAndTerminate,
        ColdPathBounded,
        [
            GroupPublication,
            SocketRetirementTypestate,
            ReceiverTransfer
        ]
    ),
    contract!(
        DescriptorRetirement,
        SocketEvidenceAndGeneration,
        DescriptorRetirementTransaction,
        AllOldOrAllNewPublication,
        OwnedDescriptorToRetired,
        DescriptorClose,
        ResourceRetired,
        NotApplicable,
        RetireAndPublishFirstCause,
        RemainTerminal,
        WakeAndTerminate,
        ColdPathBounded,
        [WorkerSocketIoOwnership, SocketRetirementTypestate]
    ),
    contract!(
        FlowCreation,
        FlowDirectionAndEpoch,
        FlowWriterTransaction,
        FifoExclusiveWriter,
        UnclaimedFlowToReleased,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReleaseOwnedResources,
        WakeAndTerminate,
        ColdPathBounded,
        [FlowClaimOwnership, FifoReservation, FlowTopologyTypestate]
    ),
    contract!(
        FlowClear,
        FlowDirectionAndEpoch,
        FlowWriterTransaction,
        FifoExclusiveWriter,
        StableTopologyToFreshEpoch,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        WakeAndTerminate,
        ColdPathBounded,
        [
            FlowReaderDrain,
            FlowTopologyTypestate,
            FlowClaimOwnership,
            SessionPoolTxLifecycle,
            SessionPoolRxLifecycle,
            SessionActivationPublication
        ]
    ),
    contract!(
        IdleExpiration,
        FlowDirectionAndEpoch,
        FlowWriterTransaction,
        FifoExclusiveWriter,
        StableTopologyToFreshEpoch,
        None,
        FreshEpochPublished,
        TransactionCancelledFreshEpoch,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        WakeAndTerminate,
        ColdPathBounded,
        [MaintenancePublication, FlowReaderDrain]
    ),
    contract!(
        ReceiverReplacement,
        SocketEvidenceAndGeneration,
        SocketPublicationTransaction,
        AllOldOrAllNewPublication,
        UnpublishedSocketToPublished,
        None,
        ResourcePublished,
        ResourceRetainedUnpublished,
        RetireAndPublishFirstCause,
        ReleaseOwnedResources,
        WakeAndTerminate,
        ColdPathBounded,
        [ReceiverTransfer, SingleConsumerTransfer]
    ),
    contract!(
        RecoverableSyscallFailure,
        SocketEvidenceAndGeneration,
        StableForwardTransaction,
        FifoExclusiveWriter,
        StableTopologyToFreshEpoch,
        SocketAssociationChange,
        FreshEpochPublished,
        RetryWithoutMutation,
        PoisonAndPublishFirstCause,
        ReopenAtFreshEpoch,
        CompleteBoundedOwnedOperation,
        ColdPathBounded,
        [ControlSendTransaction]
    ),
    contract!(
        TerminalSyscallFailure,
        SocketEvidenceAndGeneration,
        ShutdownPublisherCapability,
        FirstFatalCauseWins,
        RunningToTerminal,
        SocketAssociationChange,
        ShutdownPublished,
        NotApplicable,
        RetireAndPublishFirstCause,
        RemainTerminal,
        WakeAndTerminate,
        AtomicPublicationOnly,
        [ShutdownPublication, SocketRetirementTypestate]
    ),
    contract!(
        FatalInvariantFailure,
        ShutdownOwnerAndCause,
        ShutdownPublisherCapability,
        FirstFatalCauseWins,
        RunningToTerminal,
        None,
        ShutdownPublished,
        NotApplicable,
        PoisonAndPublishFirstCause,
        RemainTerminal,
        PublishFatalBeforeTermination,
        AtomicPublicationOnly,
        [ShutdownPublication, ProcessShutdownDeadlineV1]
    ),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdentityRuleV1 {
    WorkerRole,
    FlowDirectionAndEpoch,
    SessionSequenceAndEndpoints,
    HandshakeTransactionKey,
    SocketEvidenceAndGeneration,
    ShutdownOwnerAndCause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum InputRuleV1 {
    WorkerResources,
    PacketAndObservedEndpoint,
    HandshakeControlAndOwnedPayload,
    StablePayloadAndPermit,
    ControlFrameAndTransactionKey,
    FlowAndTopologyEvidence,
    VerifiedSocketResource,
    OwnedDescriptorResource,
    ClassifiedFailure,
    ShutdownCause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnershipRuleV1 {
    WorkerBootstrapTokenV1,
    StableForwardTransaction,
    HandshakeTransaction,
    ControlTransaction,
    FlowWriterTransaction,
    SocketPublicationTransaction,
    DescriptorRetirementTransaction,
    ShutdownPublisherCapability,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum PreconditionRuleV1 {
    WorkerResourcesInitialized,
    CurrentFlowEpoch,
    CurrentSessionAndSocketGeneration,
    ExactHandshakeTransaction,
    VerifiedUnpublishedSocket,
    OwnedDescriptor,
    ShutdownRunningOrFirstCause,
    ClassifiedSyscallFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConcurrencyRuleV1 {
    OneWorkerIdentity,
    OppositeDirectionsIndependent,
    SameSessionLinearized,
    FifoExclusiveWriter,
    AllOldOrAllNewPublication,
    FirstFatalCauseWins,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransitionRuleV1 {
    ConstructedToServing,
    RunningToTerminal,
    ReceiveAdmitForward,
    PreparedHandshakeToTerminal,
    StablePermitToSendDisposition,
    ControlOwnershipToDisposition,
    StableTopologyToFreshEpoch,
    UnpublishedSocketToPublished,
    OwnedDescriptorToRetired,
    UnclaimedFlowToReleased,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExternalOperationV1 {
    None,
    BoundedPollReceiveSend,
    NonblockingSend,
    SocketAssociationChange,
    SocketCreationOrReplacement,
    DescriptorClose,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SuccessDispositionV1 {
    Serving,
    PacketForwarded,
    ControlApplied,
    FreshEpochPublished,
    ResourcePublished,
    ResourceRetired,
    ShutdownPublished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoverableDispositionV1 {
    RetryWithoutMutation,
    PacketRejected,
    TransactionCancelledFreshEpoch,
    ResourceRetainedUnpublished,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FatalDispositionV1 {
    PoisonAndPublishFirstCause,
    RetireAndPublishFirstCause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CancellationDispositionV1 {
    ReleaseOwnedResources,
    ReopenAtFreshEpoch,
    RemainTerminal,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ShutdownDispositionV1 {
    WakeAndTerminate,
    CompleteBoundedOwnedOperation,
    PublishFatalBeforeTermination,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PerformanceRuleV1 {
    ColdPathBounded,
    StablePacketZeroAllocationCopyNormalization,
    DirectionLocalProtocolOnly,
    AtomicPublicationOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApiOperationContractV1 {
    pub(crate) operation: ApiOperationV1,
    pub(crate) inputs: InputRuleV1,
    pub(crate) identity: IdentityRuleV1,
    pub(crate) precondition: PreconditionRuleV1,
    pub(crate) ownership: OwnershipRuleV1,
    pub(crate) concurrency: ConcurrencyRuleV1,
    pub(crate) transition: TransitionRuleV1,
    pub(crate) external_operation: ExternalOperationV1,
    pub(crate) success: SuccessDispositionV1,
    pub(crate) recoverable: RecoverableDispositionV1,
    pub(crate) fatal: FatalDispositionV1,
    pub(crate) cancellation: CancellationDispositionV1,
    pub(crate) shutdown: ShutdownDispositionV1,
    pub(crate) performance: PerformanceRuleV1,
    pub(crate) primary_invariant: InvariantId,
    pub(crate) invariants: &'static [InvariantId],
}

const fn inputs_for(operation: ApiOperationV1) -> InputRuleV1 {
    match operation {
        ApiOperationV1::WorkerStartup | ApiOperationV1::WorkerShutdown => {
            InputRuleV1::WorkerResources
        }
        ApiOperationV1::RuntimeShutdown | ApiOperationV1::FatalInvariantFailure => {
            InputRuleV1::ShutdownCause
        }
        ApiOperationV1::UdpClientToUpstream
        | ApiOperationV1::UdpUpstreamToClient
        | ApiOperationV1::IcmpClientToUpstream
        | ApiOperationV1::IcmpUpstreamToClient => InputRuleV1::PacketAndObservedEndpoint,
        ApiOperationV1::HandshakeStart
        | ApiOperationV1::HandshakeAck
        | ApiOperationV1::HandshakeRetry
        | ApiOperationV1::HandshakeTimeout => InputRuleV1::HandshakeControlAndOwnedPayload,
        ApiOperationV1::StableSend => InputRuleV1::StablePayloadAndPermit,
        ApiOperationV1::ControlSend | ApiOperationV1::ControlReceive => {
            InputRuleV1::ControlFrameAndTransactionKey
        }
        ApiOperationV1::ResetOrRekey
        | ApiOperationV1::StaleAssociation
        | ApiOperationV1::FlowCreation
        | ApiOperationV1::FlowClear
        | ApiOperationV1::IdleExpiration => InputRuleV1::FlowAndTopologyEvidence,
        ApiOperationV1::SocketReplacement | ApiOperationV1::ReceiverReplacement => {
            InputRuleV1::VerifiedSocketResource
        }
        ApiOperationV1::DescriptorRetirement => InputRuleV1::OwnedDescriptorResource,
        ApiOperationV1::RecoverableSyscallFailure | ApiOperationV1::TerminalSyscallFailure => {
            InputRuleV1::ClassifiedFailure
        }
    }
}

const fn precondition_for(operation: ApiOperationV1) -> PreconditionRuleV1 {
    match operation {
        ApiOperationV1::WorkerStartup | ApiOperationV1::WorkerShutdown => {
            PreconditionRuleV1::WorkerResourcesInitialized
        }
        ApiOperationV1::RuntimeShutdown | ApiOperationV1::FatalInvariantFailure => {
            PreconditionRuleV1::ShutdownRunningOrFirstCause
        }
        ApiOperationV1::UdpClientToUpstream
        | ApiOperationV1::UdpUpstreamToClient
        | ApiOperationV1::FlowCreation
        | ApiOperationV1::FlowClear
        | ApiOperationV1::IdleExpiration => PreconditionRuleV1::CurrentFlowEpoch,
        ApiOperationV1::IcmpClientToUpstream
        | ApiOperationV1::IcmpUpstreamToClient
        | ApiOperationV1::StableSend
        | ApiOperationV1::ControlSend
        | ApiOperationV1::ControlReceive
        | ApiOperationV1::ResetOrRekey => PreconditionRuleV1::CurrentSessionAndSocketGeneration,
        ApiOperationV1::HandshakeStart
        | ApiOperationV1::HandshakeAck
        | ApiOperationV1::HandshakeRetry
        | ApiOperationV1::HandshakeTimeout => PreconditionRuleV1::ExactHandshakeTransaction,
        ApiOperationV1::SocketReplacement | ApiOperationV1::ReceiverReplacement => {
            PreconditionRuleV1::VerifiedUnpublishedSocket
        }
        ApiOperationV1::DescriptorRetirement => PreconditionRuleV1::OwnedDescriptor,
        ApiOperationV1::StaleAssociation
        | ApiOperationV1::RecoverableSyscallFailure
        | ApiOperationV1::TerminalSyscallFailure => PreconditionRuleV1::ClassifiedSyscallFailure,
    }
}

pub(crate) fn validate_api_v1_contracts() -> Result<(), &'static str> {
    let mut boundary_types = std::collections::BTreeSet::new();
    for lifecycle in LIFECYCLE_OWNERSHIP_RECORDS {
        boundary_types.insert(lifecycle.owner);
        boundary_types.extend(lifecycle.resource_owners.iter().copied());
    }
    if API_V1_CONTRACTS.len() != ApiOperationV1::COUNT {
        return Err("v1 operation catalog has the wrong size");
    }
    let mut seen_operations = [false; ApiOperationV1::COUNT];
    for contract in API_V1_CONTRACTS {
        let seen = &mut seen_operations[contract.operation as usize];
        if std::mem::replace(seen, true) {
            return Err("v1 operation lacks exactly one frozen contract");
        }
    }
    if seen_operations.into_iter().any(|seen| !seen) {
        return Err("v1 operation lacks exactly one frozen contract");
    }
    for contract in API_V1_CONTRACTS {
        if contract.invariants.is_empty() {
            return Err("v1 operation has no production authority path");
        }
        if contract.invariants.first() != Some(&contract.primary_invariant) {
            return Err("v1 operation primary lifecycle is not its authoritative first path");
        }
        for invariant in contract.invariants {
            if !LIFECYCLE_OWNERSHIP_RECORDS
                .iter()
                .any(|lifecycle| lifecycle.invariant == *invariant)
            {
                return Err("v1 operation references an unowned lifecycle");
            }
        }
    }
    for lifecycle in LIFECYCLE_OWNERSHIP_RECORDS {
        if !boundary_types.contains(&lifecycle.owner) {
            return Err("production lifecycle owner is outside the v1 boundary catalog");
        }
        if lifecycle
            .resource_owners
            .iter()
            .any(|owner| !boundary_types.contains(owner))
        {
            return Err("production lifecycle resource owner is outside the v1 boundary catalog");
        }
        if !API_V1_CONTRACTS
            .iter()
            .any(|contract| contract.invariants.contains(&lifecycle.invariant))
        {
            return Err("production lifecycle is outside the v1 specification");
        }
    }
    Ok(())
}
