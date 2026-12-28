use crate::authority::{
    AtomicProtocolId, AuthorityId, EffectSet, FunctionIdentity, InvariantId, OperationId,
    OperationRecord, OperationRequirement, RmwSemanticValidity, SharedRmwDisposition, SharedRmwId,
    SharedRmwRecord,
};

const PACKET_IO_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowRead,
    AuthorityId::SocketIo,
    AuthorityId::ProtocolTransmit,
    AuthorityId::ProtocolReceive,
];

const POLL_AUTHORITIES: &[AuthorityId] = &[AuthorityId::FlowRead, AuthorityId::SocketIo];

const CONTROL_DEADLINE_INVALIDATION_AUTHORITIES: &[AuthorityId] =
    &[AuthorityId::FlowRead, AuthorityId::ControlObservation];

const TOPOLOGY_DRAIN_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
    AuthorityId::WaitCoordination,
];

const SOCKET_TRANSITION_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
];

const SOCKET_INSPECTION_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
    AuthorityId::SocketAssociation,
    AuthorityId::SocketIo,
];

const WAIT_RETAINED_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
    AuthorityId::SocketAssociation,
];

const DESCRIPTOR_RETIREMENT_TRANSFER_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
];

const FAILURE_REPORTING_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowClaimV1,
    AuthorityId::FlowRead,
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::ManagerState,
    AuthorityId::SocketTopology,
    AuthorityId::SocketAssociation,
    AuthorityId::SocketDescriptor,
    AuthorityId::SocketIo,
    AuthorityId::ControlObservation,
    AuthorityId::ProtocolTransmit,
    AuthorityId::ProtocolReceive,
    AuthorityId::ResetBudget,
    AuthorityId::SessionControl,
    AuthorityId::SessionPoolTxV1,
    AuthorityId::SessionPoolRxV1,
    AuthorityId::Activity,
    AuthorityId::Maintenance,
    AuthorityId::WakeGeneration,
    AuthorityId::ReceiverClaimV1,
    AuthorityId::WaitCoordination,
    AuthorityId::RuntimeSupervisorV1,
    AuthorityId::StatsPublication,
    AuthorityId::IdentityAllocation,
    AuthorityId::DiagnosticCounter,
    AuthorityId::Diagnostic,
];

const NO_AUTHORITIES: &[AuthorityId] = &[];
const REFCOUNT_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::ManagerState,
    AuthorityId::SocketTopology,
];
const REFCOUNT_FINALIZE_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowReservation,
    AuthorityId::FlowWrite,
    AuthorityId::ManagerTransaction,
    AuthorityId::SocketTopology,
];
const IO_EFFECTS: EffectSet = EffectSet::MAY_PERFORM_IO;
const BLOCKING_IO_EFFECTS: EffectSet = EffectSet::MAY_PERFORM_IO
    .union(EffectSet::MAY_BLOCK)
    .union(EffectSet::MAY_WAIT);
const WAIT_EFFECTS: EffectSet = EffectSet::MAY_BLOCK.union(EffectSet::MAY_WAIT);

pub(crate) const OPERATION_RECORDS: &[OperationRecord] = &[
    OperationRecord {
        id: OperationId::SocketCreate,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketBind,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketConnect,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketDisconnect,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketPeerInspection,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_INSPECTION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketLocalInspection,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_INSPECTION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketConfigure,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketCaptureEnable,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::AllowedIngressWait,
        blocking: true,
        effects: BLOCKING_IO_EFFECTS,
        permitted_while_held: POLL_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::AllowedReadinessWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::AllowedShutdownWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketSend,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketReceive,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::WakeSocketSend,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::WakeSocketReceive,
        blocking: false,
        effects: IO_EFFECTS,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::TopologyDrain,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: TOPOLOGY_DRAIN_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SleepWithRunnableWork,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::MutexLock,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::MutexTryLock,
        blocking: false,
        effects: EffectSet::MAY_LOCK,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::CondvarWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: WAIT_RETAINED_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ConditionNotify,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SupervisorHintSend,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ChannelSend,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ChannelTrySend,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ChannelReceive,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ChannelTryReceive,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DescriptorRetirementTryPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DescriptorRetirementTryReceive,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: DESCRIPTOR_RETIREMENT_TRANSFER_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::Allocator,
        blocking: true,
        effects: EffectSet::MAY_ALLOCATE.union(EffectSet::MAY_BLOCK),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::Formatting,
        blocking: true,
        effects: EffectSet::MAY_FORMAT
            .union(EffectSet::MAY_ALLOCATE)
            .union(EffectSet::MAY_BLOCK)
            .union(EffectSet::MAY_INVOKE_CALLBACK),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::Logging,
        blocking: true,
        effects: EffectSet::MAY_LOG
            .union(EffectSet::MAY_FORMAT)
            .union(EffectSet::MAY_BLOCK)
            .union(EffectSet::MAY_INVOKE_CALLBACK),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::JsonSerialization,
        blocking: true,
        effects: EffectSet::MAY_FORMAT
            .union(EffectSet::MAY_ALLOCATE)
            .union(EffectSet::MAY_BLOCK)
            .union(EffectSet::MAY_INVOKE_CALLBACK),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::FatalPublication,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::RefcountFinalize,
        blocking: false,
        effects: EffectSet::MAY_FINALIZE_REFCOUNT,
        permitted_while_held: REFCOUNT_FINALIZE_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::SocketDescriptorClose,
        blocking: true,
        effects: EffectSet::MAY_PERFORM_IO.union(EffectSet::MAY_BLOCK),
        permitted_while_held: SOCKET_TRANSITION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ThreadJoin,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ControlWakeHint,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: CONTROL_DEADLINE_INVALIDATION_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ControlWakeWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsWakeHint,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsDeadlineWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticWakeHint,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticDeadlineWait,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsFlush,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsQueueTryPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsQueueDrain,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::MaintenanceHintTryPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: FAILURE_REPORTING_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticCapturePrefix,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticTryPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticReadinessPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticDrain,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticDetailReturn,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticDetailReclaim,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticLossCounter,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticRender,
        blocking: true,
        effects: EffectSet::MAY_FORMAT
            .union(EffectSet::MAY_ALLOCATE)
            .union(EffectSet::MAY_BLOCK)
            .union(EffectSet::MAY_INVOKE_CALLBACK),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::DiagnosticSinkWrite,
        blocking: true,
        effects: BLOCKING_IO_EFFECTS.union(EffectSet::MAY_LOG),
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::StatsOutputTryPublish,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::ProcessImmediateExit,
        blocking: false,
        effects: EffectSet::MAY_PERFORM_IO,
        permitted_while_held: NO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::PipelineCheckpoint,
        blocking: false,
        effects: EffectSet::NONE,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::PipelineBarrier,
        blocking: true,
        effects: WAIT_EFFECTS,
        permitted_while_held: PACKET_IO_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::RefcountClone,
        blocking: false,
        effects: EffectSet::MAY_CLONE_REFCOUNT,
        permitted_while_held: REFCOUNT_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::RefcountUpgrade,
        blocking: false,
        effects: EffectSet::MAY_CLONE_REFCOUNT,
        permitted_while_held: REFCOUNT_AUTHORITIES,
    },
    OperationRecord {
        id: OperationId::RefcountDecrement,
        blocking: false,
        effects: EffectSet::MAY_FINALIZE_REFCOUNT,
        permitted_while_held: REFCOUNT_FINALIZE_AUTHORITIES,
    },
];

pub(crate) const OPERATION_REQUIREMENTS: &[OperationRequirement] = &[
    OperationRequirement {
        operation: OperationId::AllowedIngressWait,
        authority: AuthorityId::SocketIo,
    },
    OperationRequirement {
        operation: OperationId::SocketSend,
        authority: AuthorityId::SocketIo,
    },
    OperationRequirement {
        operation: OperationId::SocketReceive,
        authority: AuthorityId::SocketIo,
    },
];

/// Shared read-modify-write operations are default-forbidden on stable packet
/// paths. This catalog records the narrow exceptions and the operations that
/// structural tests must prove absent.
pub(crate) const SHARED_RMW_RECORDS: &[SharedRmwRecord] = &[
    SharedRmwRecord {
        id: SharedRmwId::FlowLanePublication,
        protocol: AtomicProtocolId::FlowGateSnapshot,
        authority: AuthorityId::FlowRead,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one lane-local Acquire/Release ownership CAS on flow-lane entry and exit; worker lanes never contend with one another",
        linearization: Some(FunctionIdentity::FlowReaderAcquire),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::FlowReaderRelease,
        )),
        semantic_invariant: InvariantId::FlowReaderDrain,
    },
    SharedRmwRecord {
        id: SharedRmwId::SocketLanePublication,
        protocol: AtomicProtocolId::SocketGateAssociation,
        authority: AuthorityId::SocketIo,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one lane-local Acquire/Release ownership CAS on socket-lane entry and exit; worker lanes never contend with one another",
        linearization: Some(FunctionIdentity::SocketIoAcquire),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::SocketIoRelease,
        )),
        semantic_invariant: InvariantId::SocketIoDrain,
    },
    SharedRmwRecord {
        id: SharedRmwId::ControlObservationLanePublication,
        protocol: AtomicProtocolId::ControlObservation,
        authority: AuthorityId::ControlObservation,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one single-writer directional observation lane owns begin/publish/clear CAS transitions; maintenance readers never write the lane",
        linearization: Some(FunctionIdentity::ObservationBegin),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::ObservationClearUnrelated,
        )),
        semantic_invariant: InvariantId::ControlObservation,
    },
    SharedRmwRecord {
        id: SharedRmwId::ManagedSocketLifetimePin,
        protocol: AtomicProtocolId::WorkerSocketIoOwnership,
        authority: AuthorityId::SocketDescriptor,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Forbidden,
        structural_contract: "I/O leases borrow worker-owned generation caches and retain no per-packet Arc pin",
        linearization: None,
        validity: None,
        semantic_invariant: InvariantId::WorkerSocketIoOwnership,
    },
    SharedRmwRecord {
        id: SharedRmwId::DescriptorReferenceCount,
        protocol: AtomicProtocolId::WorkerSocketIoOwnership,
        authority: AuthorityId::SocketDescriptor,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Forbidden,
        structural_contract: "worker-owned generation cache borrows the descriptor without upgrade or clone",
        linearization: None,
        validity: None,
        semantic_invariant: InvariantId::WorkerSocketIoOwnership,
    },
    SharedRmwRecord {
        id: SharedRmwId::TransmitSequenceAllocation,
        protocol: AtomicProtocolId::TransmitCompletion,
        authority: AuthorityId::ProtocolTransmit,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one direction-local allocation-status CAS per ICMP transmit sequence",
        linearization: Some(FunctionIdentity::SendReserve),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::SendCompleteRetirement,
        )),
        semantic_invariant: InvariantId::SendCompletion,
    },
    SharedRmwRecord {
        id: SharedRmwId::SameSessionReplayAdmission,
        protocol: AtomicProtocolId::ReceiveReplay,
        authority: AuthorityId::ProtocolReceive,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "same-session AcqRel frontier and tagged-word CAS operations linearize replay admission; different session instances share no replay word",
        linearization: Some(FunctionIdentity::ReplayAdmit),
        validity: Some(RmwSemanticValidity::Until(FunctionIdentity::ReplayRetire)),
        semantic_invariant: InvariantId::ReceiveReplay,
    },
    SharedRmwRecord {
        id: SharedRmwId::TransmitSessionBindingOwnership,
        protocol: AtomicProtocolId::TransmitSessionBinding,
        authority: AuthorityId::ProtocolTransmit,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one exact-session generational lease is retained by the armed send through completion; it prevents delayed controls from aliasing storage after physical-session reuse",
        linearization: Some(FunctionIdentity::SendBindingAcquire),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::SendBindingRebind,
        )),
        semantic_invariant: InvariantId::SendCompletion,
    },
    SharedRmwRecord {
        id: SharedRmwId::RelayReplyCorrelation,
        protocol: AtomicProtocolId::RelayReplyCorrelation,
        authority: AuthorityId::ProtocolTransmit,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one direction-local bounded correlation-slot CAS protocol binds sealed origin evidence to an exact downstream session/sequence identity, or to the single serialized transport permit; ABA generations prevent occupied modulo overwrite and response/backend races have one terminal winner",
        linearization: Some(FunctionIdentity::RelayReplyReserve),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::RelayReplyBackendTerminal,
        )),
        semantic_invariant: InvariantId::RelayReplyCorrelation,
    },
    SharedRmwRecord {
        id: SharedRmwId::ActivityGenerationAdvance,
        protocol: AtomicProtocolId::ActivityPublication,
        authority: AuthorityId::Activity,
        directional: false,
        stable_path: false,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "the control-plane timeout transaction advances the activity generation once after closing and draining flow admission; serving workers never perform this RMW",
        linearization: Some(FunctionIdentity::ActivityGenerationAdvance),
        validity: Some(RmwSemanticValidity::OwnerLifetime),
        semantic_invariant: InvariantId::FlowReaderDrain,
    },
    SharedRmwRecord {
        id: SharedRmwId::StatsFrontierReservation,
        protocol: AtomicProtocolId::StatsReceiveFrontier,
        authority: AuthorityId::StatsPublication,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "one successful producer-local slot reservation CAS announces a possible receive-order predecessor before nonblocking receive; at most one failed CAS may observe the consumer's monotonic certification bit, every attempt is counted as protocol RMW traffic, and producers never share a slot",
        linearization: Some(FunctionIdentity::StatsReserveReceive),
        validity: Some(RmwSemanticValidity::Until(
            FunctionIdentity::StatsPopComplete,
        )),
        semantic_invariant: InvariantId::StatsReceiveFrontier,
    },
    SharedRmwRecord {
        id: SharedRmwId::StatsFrontierCertification,
        protocol: AtomicProtocolId::StatsReceiveFrontier,
        authority: AuthorityId::StatsPublication,
        directional: true,
        stable_path: true,
        disposition: SharedRmwDisposition::Approved,
        structural_contract: "an idle lane uses a fresh same-lane fetch_or and a pre-RMW monotonic sample; only a candidate strictly older than that sample may reuse the certificate, otherwise the lane is recertified before emission",
        linearization: Some(FunctionIdentity::StatsReadFrontier),
        validity: Some(RmwSemanticValidity::CandidatesStrictlyBeforeCertification),
        semantic_invariant: InvariantId::StatsReceiveFrontier,
    },
];
