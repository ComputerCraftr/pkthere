mod catalog;
pub(crate) use catalog::{
    ATOMIC_PROTOCOL_RECORDS, AtomicProtocolId, BLOCKING_CONTRACTS, BLOCKING_EDGES,
    CLEANUP_LIVENESS_RECORDS, COHOLD_RULES, LIFECYCLE_OWNERSHIP_RECORDS, OPERATION_RECORDS,
    OPERATION_REQUIREMENTS, SHARED_RMW_RECORDS, TERMINAL_DISPOSITION_RECORDS,
    WAIT_PROTOCOL_RECORDS, WAIT_RECORDS,
};
pub(crate) use tags::{AuthorityId, RECORDS};
mod error;
pub(crate) use error::{AuthorityError, AuthorityInstance, AuthorityTryLockError};
mod field_identity;
pub(crate) use field_identity::FieldIdentity;
mod identities;
pub(crate) use identities::{InvariantId, TypeIdentity};

/// Compiler-enforced binding between a physical synchronization owner and its
/// reviewed atomic protocol. Catalog rows that use this trait name the exact
/// Rust type path instead of relying on a coincidentally matching basename.
pub(crate) trait ExactAtomicProtocolOwnerV1 {
    const PROTOCOL_ID: AtomicProtocolId;
    const TYPE_IDENTITY: TypeIdentity;
}
mod atomic_protocol {
    use super::{AtomicProtocolId, AuthorityId};

    pub(super) const fn atomic_protocol_for_authority(id: AuthorityId) -> AtomicProtocolId {
        match id {
            AuthorityId::FlowRead | AuthorityId::FlowWrite => AtomicProtocolId::FlowGateSnapshot,
            AuthorityId::FlowReservation | AuthorityId::ManagerTransaction => {
                AtomicProtocolId::ReservationOwnership
            }
            AuthorityId::ReadyPublicationFinality => AtomicProtocolId::ReadyPublicationFinality,
            AuthorityId::FlowClaimV1 => AtomicProtocolId::FlowClaimOwnership,
            AuthorityId::ManagerState => AtomicProtocolId::ManagerPublication,
            AuthorityId::SocketTopology
            | AuthorityId::SocketAssociation
            | AuthorityId::SocketIo => AtomicProtocolId::SocketGateAssociation,
            AuthorityId::SocketDescriptor => AtomicProtocolId::WorkerSocketIoOwnership,
            AuthorityId::ControlObservation => AtomicProtocolId::ControlObservation,
            AuthorityId::ResetBudget
            | AuthorityId::SessionControl
            | AuthorityId::SessionPoolTxV1
            | AuthorityId::SessionPoolRxV1 => AtomicProtocolId::ControlPlaneStateOwnership,
            AuthorityId::ProtocolTransmit => AtomicProtocolId::TransmitCompletion,
            AuthorityId::ProtocolReceive => AtomicProtocolId::ReceiveReplay,
            AuthorityId::IdentityAllocation => AtomicProtocolId::IdentityGeneration,
            AuthorityId::Activity => AtomicProtocolId::ActivityPublication,
            AuthorityId::Maintenance => AtomicProtocolId::MaintenanceDeadline,
            AuthorityId::WakeGeneration | AuthorityId::WaitCoordination => {
                AtomicProtocolId::WakeCoalescing
            }
            AuthorityId::ReceiverClaimV1 => AtomicProtocolId::ReceiverGeneration,
            AuthorityId::RuntimeSupervisorV1 => AtomicProtocolId::ShutdownPublication,
            AuthorityId::StatsPublication => AtomicProtocolId::StatsFinality,
            AuthorityId::DiagnosticCounter | AuthorityId::Diagnostic => {
                AtomicProtocolId::DiagnosticCounter
            }
        }
    }
}
use atomic_protocol::atomic_protocol_for_authority;
mod emergency;
#[cfg(all(feature = "authority-audit", not(test)))]
pub(crate) use emergency::audit_slot_emergency_failure_code;
pub(crate) use emergency::{
    EMERGENCY_CONTROL_SEND_KIND, EMERGENCY_DESCRIPTOR_CACHE_KIND, EMERGENCY_EPOCH_LANE_KIND,
    EMERGENCY_EXPECTED_INSTANCE_SHIFT, EMERGENCY_EXPECTED_SHIFT,
    EMERGENCY_FLOW_CLAIM_ABANDONED_KIND, EMERGENCY_FLOW_TOPOLOGY_KIND,
    EMERGENCY_GROUP_PUBLICATION_KIND, EMERGENCY_HANDSHAKE_KIND, EMERGENCY_INSTANCE_MASK,
    EMERGENCY_KIND_MASK, EMERGENCY_MANAGER_RESERVATION_KIND, EMERGENCY_MISSING_ORDINAL,
    EMERGENCY_OBSERVED_INSTANCE_SHIFT, EMERGENCY_OBSERVED_SHIFT, EMERGENCY_OPERATION_ENTRY_KIND,
    EMERGENCY_RECEIVER_CLAIM_KIND, EMERGENCY_RERESOLVE_KIND, EMERGENCY_RUNTIME_FATAL_KIND,
    EMERGENCY_SEQUENCE_KIND, EMERGENCY_SHARED_RMW_KIND, EMERGENCY_SOCKET_TOPOLOGY_KIND,
    EMERGENCY_STATS_KIND, emergency_secondary_failure_count, flow_claim_emergency_failure_code,
    load_emergency_failure_code,
};
#[cfg(not(test))]
pub(crate) use emergency::{
    control_observation_emergency_failure_code, control_send_emergency_failure_code,
    deferred_observation_emergency_failure_code, epoch_lane_emergency_failure_code,
    flow_topology_emergency_failure_code, group_publication_emergency_failure_code,
    handshake_emergency_failure_code, latch_emergency_failure_code,
    manager_reservation_emergency_failure_code, receiver_claim_emergency_failure_code,
    refcount_emergency_failure_code, reresolve_emergency_failure_code,
    runtime_fatal_emergency_failure_code, runtime_fatal_emergency_failure_code_at,
    runtime_static_fatal_emergency_failure_code, sequence_emergency_failure_code,
    socket_io_owner_emergency_failure_code, socket_topology_emergency_failure_code,
    stats_emergency_failure_code, wake_publication_emergency_failure_code,
};
mod catalog_validation;
mod cleanup_liveness {
    use super::InvariantId;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum CleanupPath {
        RecoverableCleanupLiveness,
        FatalShutdownLiveness,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum LivenessRequirement {
        Required,
        Prohibited,
        NotApplicable,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct CleanupLivenessRecord {
        pub(crate) invariant: InvariantId,
        pub(crate) path: CleanupPath,
        pub(crate) protocol_remains_usable: LivenessRequirement,
        pub(crate) next_legitimate_owner_can_progress: LivenessRequirement,
        pub(crate) protocol_remains_poisoned: LivenessRequirement,
        pub(crate) new_normal_owner_admitted: LivenessRequirement,
        pub(crate) waiters_can_wake_and_terminate: LivenessRequirement,
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod mutex_loom;
mod scopes;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod single_consumer_loom {
    use super::SingleConsumerTransferV1;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::thread;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    #[doc = "pkthere-evidence|single-consumer-bootstrap|SINGLE-CONSUMER-TRANSFER-001|production-core|loom|authority::single_consumer_loom::single_consumer_bootstrap_moves_payload_to_exactly_one_runtime_owner"]
    fn single_consumer_bootstrap_moves_payload_to_exactly_one_runtime_owner() {
        loom::model(|| {
            let consumed = Arc::new(AtomicUsize::new(0));
            let token = SingleConsumerTransferV1::new(Arc::clone(&consumed));
            let owner = thread::spawn(move || {
                token.transfer().fetch_add(1, Ordering::AcqRel);
            });
            owner.join().expect("single consumer owner");
            assert_eq!(consumed.load(Ordering::Acquire), 1);
        });
    }

    #[test]
    #[should_panic(expected = "weakened bootstrap retained a second payload owner")]
    #[doc = "pkthere-evidence|single-consumer-bootstrap-clone-weakened|SINGLE-CONSUMER-TRANSFER-001|negative-control|loom|authority::single_consumer_loom::weakened_single_consumer_bootstrap_retains_caller_payload_clone"]
    fn weakened_single_consumer_bootstrap_retains_caller_payload_clone() {
        loom::model(|| {
            let payload = Arc::new(());
            let retained = Arc::clone(&payload);
            let token = SingleConsumerTransferV1::new(payload);
            let owner = thread::spawn(move || token.transfer());
            let runtime_owner = owner.join().expect("runtime owner");
            assert_eq!(
                Arc::strong_count(&runtime_owner),
                1,
                "weakened bootstrap retained a second payload owner"
            );
            drop(retained);
        });
    }

    #[test]
    #[doc = "pkthere-evidence|single-consumer-bootstrap-unwind|SINGLE-CONSUMER-TRANSFER-001|production-core|loom|authority::single_consumer_loom::single_consumer_bootstrap_worker_unwind_drops_untransferred_payload_once"]
    fn single_consumer_bootstrap_worker_unwind_drops_untransferred_payload_once() {
        loom::model(|| {
            let payload = Arc::new(());
            let observed = Arc::clone(&payload);
            let token = SingleConsumerTransferV1::new(payload);
            let owner = thread::spawn(move || {
                catch_unwind(AssertUnwindSafe(|| {
                    let _owned = token;
                    panic!("injected bootstrap-owner unwind");
                }))
            });
            assert!(owner.join().expect("bootstrap unwind actor").is_err());
            assert_eq!(Arc::strong_count(&observed), 1);
        });
    }
}
mod synchronization;
pub(crate) use synchronization::{
    ReviewedSynchronizationBorrowV1, ReviewedSynchronizationOwnerV1, SealedConsumingTransactionV1,
    assert_reviewed_synchronization_borrow_v1, assert_sealed_consuming_transaction_v1,
};
mod thread_owned;
mod validation;
mod worker_audit;
#[cfg(any(test, feature = "authority-audit"))]
mod worker_audit_core;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod worker_audit_core_loom;

pub(crate) use cleanup_liveness::{CleanupLivenessRecord, CleanupPath, LivenessRequirement};
pub(crate) use scopes::AuditedPollWait;
pub(crate) use scopes::{
    AuditedOperationScope, AuthorityScope, SingleConsumerTransferV1, clone_shared_owner,
    shared_owner_allocation_bytes_v1,
};
#[cfg(test)]
pub(crate) use scopes::{
    reset_scope_abandonments_for_test, scope_abandonments_for_test, upgrade_shared_owner,
};
pub(crate) use synchronization::{
    AuthorityAtomic, AuthorityOnceLock, ControlPlaneCellGuardV1, ControlPlaneCellV1,
    EmergencyFailureLatch, audited_operation,
};
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use synchronization::{AuthorityMutex, AuthorityMutexGuard};
#[cfg(all(test, loom))]
pub(crate) use synchronization::{
    ModeledAuthorityContextV1, load_modeled_copy_cell, modeled_operation, store_modeled_copy_cell,
};
pub(crate) use thread_owned::{IdentityGenerationV1, ThreadOwned};
#[cfg(test)]
pub(crate) use validation::{
    acquisition_count_for_test, allocation_violation_count_for_authority_for_test,
    allocation_violation_count_for_test, audit_failed_for_test,
    first_audit_violation_code_for_test, is_held_for_test, operation_count_for_test,
    protocol_rmw_count_for_test, shared_rmw_count_for_test,
};
pub(crate) use validation::{emergency_failure_code, emergency_failure_report, validate_catalog};
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::AuditThreadRecord;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::WorkerAuditAggregationError;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::WorkerAuditFailureReasonV1;
#[cfg(test)]
pub(crate) use worker_audit::WorkerAuditValidationError;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::WorkerObservabilityAuditV1;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::worker_operation_violation_code;
pub(crate) use worker_audit::{
    AuditDirection, IcmpRealtimeAuditEvidenceV1, RunningAuditWorker, WorkerAuditIdentity,
    WorkerAuditRegistry,
};
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use worker_audit::{WorkerAuditInvariant, WorkerAuditPhase};

#[cfg(any(test, feature = "authority-audit"))]
mod audit_enabled;
#[cfg(any(test, feature = "authority-audit"))]
mod runtime_wait;
#[cfg(test)]
mod runtime_wait_tests;
#[cfg(any(test, feature = "authority-audit"))]
use audit_enabled as audit;
#[cfg(test)]
pub(crate) use audit_enabled::record_payload_copy;
#[cfg(feature = "authority-audit")]
pub(crate) use audit_enabled::runtime_wait_cycles;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use audit_enabled::runtime_wait_snapshots;
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) use audit_enabled::{
    audit_allocator_boundary, record_endpoint_normalization, record_forwarded_packet,
    record_packet_admission, record_pipeline_stage, record_worker_phase, record_worker_ready,
};
#[cfg(not(any(test, feature = "authority-audit")))]
mod audit_disabled;
#[cfg(not(any(test, feature = "authority-audit")))]
use audit_disabled as audit;

pub(crate) fn record_diagnostic_evidence(losses: u64, copies: u64, bytes: u64) {
    audit::record_diagnostic_evidence(losses, copies, bytes);
}

pub(crate) fn record_icmp_realtime_evidence(evidence: IcmpRealtimeAuditEvidenceV1) {
    audit::record_icmp_realtime_evidence(evidence);
}

macro_rules! define_indexed_identity {
    ($(#[$attribute:meta])* $visibility:vis enum $name:ident { $($variant:ident),+ $(,)? }) => {
        $(#[$attribute])*
        $visibility enum $name {
            $($variant),+
        }

        impl $name {
            const ALL: [Self; [$(stringify!($variant)),+].len()] = [$(Self::$variant),+];
            const COUNT: usize = Self::ALL.len();

            const fn from_index(index: usize) -> Option<Self> {
                if index < Self::COUNT {
                    Some(Self::ALL[index])
                } else {
                    None
                }
            }
        }
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthorityDomain {
    Flow,
    Manager,
    Socket,
    Protocol,
    Runtime,
    Stats,
    Diagnostic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnershipModel {
    Lane,
    FifoReservation,
    Mutex,
    Counter,
    SingleWriter,
    UniqueClaim,
}

#[cfg(any(test, feature = "authority-audit"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstancePolicy {
    SingletonNonReentrant,
    AtMostOne,
    StrictAscending(InstanceKeyKind),
}

#[cfg(any(test, feature = "authority-audit"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstanceKeyKind {
    Flow,
    SocketSlot,
    Direction,
    Worker,
    Session,
    ReservationTicket,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AuthorityRecord {
    pub(crate) id: AuthorityId,
    pub(crate) domain: AuthorityDomain,
    pub(crate) blocking: bool,
    pub(crate) hot_path: bool,
    pub(crate) directional: bool,
    pub(crate) owner: OwnershipModel,
    pub(crate) instance_rule: &'static str,
    pub(crate) invalidation: &'static str,
    pub(crate) publication: &'static str,
}

impl AuthorityRecord {
    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) const fn instance_policy(self) -> InstancePolicy {
        match self.id {
            AuthorityId::FlowRead | AuthorityId::FlowWrite => {
                InstancePolicy::StrictAscending(InstanceKeyKind::Flow)
            }
            AuthorityId::FlowReservation | AuthorityId::ManagerTransaction => {
                InstancePolicy::StrictAscending(InstanceKeyKind::ReservationTicket)
            }
            AuthorityId::ManagerState
            | AuthorityId::SocketTopology
            | AuthorityId::SocketAssociation
            | AuthorityId::SocketDescriptor
            | AuthorityId::SocketIo
            | AuthorityId::ReceiverClaimV1 => {
                InstancePolicy::StrictAscending(InstanceKeyKind::SocketSlot)
            }
            AuthorityId::ControlObservation
            | AuthorityId::Activity
            | AuthorityId::WakeGeneration => {
                InstancePolicy::StrictAscending(InstanceKeyKind::Direction)
            }
            AuthorityId::ProtocolTransmit
            | AuthorityId::ProtocolReceive
            | AuthorityId::SessionControl
            | AuthorityId::SessionPoolTxV1
            | AuthorityId::SessionPoolRxV1 => {
                InstancePolicy::StrictAscending(InstanceKeyKind::Session)
            }
            AuthorityId::StatsPublication => {
                InstancePolicy::StrictAscending(InstanceKeyKind::Worker)
            }
            AuthorityId::ResetBudget => InstancePolicy::AtMostOne,
            AuthorityId::FlowClaimV1
            | AuthorityId::ReadyPublicationFinality
            | AuthorityId::Maintenance
            | AuthorityId::WaitCoordination
            | AuthorityId::RuntimeSupervisorV1
            | AuthorityId::IdentityAllocation
            | AuthorityId::DiagnosticCounter
            | AuthorityId::Diagnostic => InstancePolicy::SingletonNonReentrant,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum FunctionIdentity {
    SendReserve,
    SendArm,
    SendObserveControl,
    SendCompleteSuccess,
    SendCompleteFailure,
    SendRequestRetirement,
    SendCompleteRetirement,
    SendBindingAcquire,
    SendBindingRelease,
    SendBindingRebind,
    RelayReplyReserve,
    RelayReplyPublish,
    RelayReplyConsume,
    RelayReplyBackendTerminal,
    RelayReplyReclaim,
    GroupNew,
    GroupSocketTransitionsApplied,
    GroupManagerStatePrepared,
    GroupSessionCommitted,
    GroupPublishCommitted,
    GroupAbandonFatal,
    ReceiverClaim,
    ReceiverPublishReplacement,
    ReceiverTransferToOwner,
    ReceiverOwnerExit,
    ObservationBegin,
    ObservationReceiveSucceeded,
    ObservationPublishExact,
    ObservationBlocksExact,
    ObservationClearUnrelated,
    HandshakeNew,
    HandshakeManagerSessionCommit,
    HandshakeActivationSend,
    HandshakeSendSucceeded,
    HandshakeSendFailed,
    HandshakeRollback,
    ControlSendLease,
    ControlSendRecordSequence,
    ControlSendResolve,
    ControlSendCancel,
    ControlSendExecute,
    RecoveryNew,
    RecoveryBeginAttempt,
    RecoveryCompleteSend,
    RecoveryResolveAttempt,
    RecoveryObserveRecognition,
    CandidateReplyComplete,
    SyncPayloadComplete,
    WakePublicationResolve,
    OutboundDataResolve,
    StatsNew,
    StatsClaim,
    StatsBeginSealing,
    StatsQueuePublication,
    StatsFinishSealing,
    StatsAcceptNext,
    StatsAcknowledge,
    StatsAbandon,
    StatsFinalPublicationExecute,
    StatsReserveReceive,
    StatsPublishReceived,
    StatsCompleteReceive,
    StatsExcludeReceive,
    StatsReadFrontier,
    StatsPopComplete,
    ShutdownPublishFatal,
    ProcessDeadlineArm,
    ProcessDeadlineObserve,
    ProcessDeadlineCompleteAfterRetirement,
    WorkerTerminationBegin,
    WorkerTerminationComplete,
    FlowCloseAndDrain,
    FlowReaderAcquire,
    FlowReaderRelease,
    FlowSnapshotPublish,
    FlowSnapshotRead,
    ActivityGenerationAdvance,
    SocketCloseAndDrain,
    SocketIoAcquire,
    SocketIoRelease,
    ReservationAllocate,
    ReservationCancel,
    ReservationRelease,
    ReservationDrop,
    WorkerSocketIoPrepare,
    WorkerSocketIoRetire,
    ReceiveBufferBegin,
    ReceiveBufferReturnLocal,
    ReceiveBufferDrainLocal,
    ReceiveBufferRetire,
    ReresolveNew,
    ReresolvePublishManager,
    ReresolvePublishFlow,
    SupervisorEnforceDeadline,
    ReplayBind,
    ReplayAdmit,
    ReplayRetire,
    MaintenancePublish,
    MaintenanceRead,
    IcmpTimingPublish,
    IcmpTimingAcquire,
    IdentityAllocate,
    IdentityRead,
    DiagnosticIncrement,
    DiagnosticRead,
    PrinterReadinessPublish,
    PrinterReadinessAwait,
    RuntimeStopPublish,
    RuntimeStopRead,
    FlowClaimReserve,
    FlowClaimPrepareManager,
    FlowClaimEnterManager,
    FlowClaimFinishManagerSuccess,
    FlowClaimFinishManagerFailure,
    FlowClaimCancelBeforeManager,
    FlowClaimReleaseAfterManager,
    FlowClaimReleaseActive,
    FlowClaimAbandon,
    FlowClaimEstablishClientFlow,
    AuditSlotRegister,
    AuditSlotBegin,
    AuditSlotSeal,
    AuditSlotAbandon,
    SingleConsumerTransfer,
    AssociationPublish,
    FlowTopologyApplySockets,
    FlowTopologyPrepareManager,
    FlowTopologyCommitSession,
    FlowTopologyPublish,
    SocketRetireDescriptor,
    SocketBindReplacement,
    SocketPublishRetirement,
    ReadinessConstruct,
    ReadinessWorkersSpawned,
    ReadinessActivate,
    ReadinessPublish,
    ReadinessAwait,
    ReadinessServe,
    ReadinessFail,
    FlowReservationFinishRecoverable,
    ReadyPublicationFinalityClaim,
    ReadyPublicationFinalityPublish,
    ReadyPublicationFinalityRead,
    ReadyCandidateStartClaim,
    ReadyCandidateStartRelease,
    DiagnosticTryPublish,
    DiagnosticDrain,
    DiagnosticDetailClaim,
    DiagnosticDetailReturn,
    DiagnosticProducerSeal,
    DiagnosticFinalizationRequest,
    DiagnosticFinalDrain,
    DiagnosticSinkPrepare,
    DiagnosticSinkDegrade,
    DiagnosticSinkConstruct,
    DiagnosticSinkHandoff,
    DiagnosticSinkEmit,
    DiagnosticSinkDrop,
    SessionPoolTxAcquire,
    SessionPoolTxMaintain,
    SessionPoolTxObserveControl,
    SessionPoolTxRollover,
    SessionPoolTxDeplete,
    SessionPoolRxAcquire,
    SessionPoolRxAdmit,
    SessionPoolRxAcknowledge,
    SessionPoolRxPromote,
    SessionActivationConstruct,
    SessionActivationStageTx,
    SessionActivationStageRx,
    SessionActivationCommitTx,
    SessionActivationCommitRx,
    SessionActivationPublish,
    SessionActivationAbandon,
    ControlWakePublish,
    ControlWakeBeginDrain,
    ControlWakeRecheck,
    ControlWakeClose,
    ControlPlaneStateClaim,
    ControlPlaneStateRelease,
    RuntimeWaitAuditRead,
    RuntimeWaitAuditWrite,
    EmergencyFailureLatchPublish,
    EmergencyFailureLatchRead,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum ResourceIdentity {
    OwnedField {
        owner: TypeIdentity,
        field: FieldIdentity,
        source_field: &'static str,
        resource_type: TypeIdentity,
    },
    ExclusiveLease {
        lease: TypeIdentity,
        resource_type: TypeIdentity,
    },
    AtomicProtocol(AtomicProtocolId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleOwnershipRecord {
    pub(crate) invariant: InvariantId,
    pub(crate) owner: TypeIdentity,
    /// Concrete physical owners, including consuming-transfer typestates.
    pub(crate) resource_owners: &'static [TypeIdentity],
    pub(crate) resources: &'static [ResourceIdentity],
    pub(crate) aliases: &'static [LifecycleResourceAlias],
    pub(crate) acquisition_methods: &'static [FunctionIdentity],
    pub(crate) mutation_methods: &'static [FunctionIdentity],
    pub(crate) terminal_methods: &'static [FunctionIdentity],
    pub(crate) irreversible_points: &'static [FunctionIdentity],
    pub(crate) success_dispositions: &'static [FunctionIdentity],
    pub(crate) failure_dispositions: &'static [FunctionIdentity],
    pub(crate) drop_disposition: LifecycleDropDisposition,
    pub(crate) runtime_entry_points: &'static [FunctionIdentity],
    pub(crate) loom_entry_points: &'static [FunctionIdentity],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleResourceAlias {
    pub(crate) resource_owner: TypeIdentity,
    pub(crate) resource_field: FieldIdentity,
    pub(crate) alias_owner: TypeIdentity,
    pub(crate) alias_field: FieldIdentity,
    pub(crate) alias_source_field: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleDropDisposition {
    NoOwnedDrop,
    InertAfterExplicitTerminal,
    RecoverableCancellationBeforeIrreversible,
    EmergencyFatalLatchIfArmed,
    ObservationalDegradation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockingEdge {
    pub(crate) from: AuthorityId,
    pub(crate) to: AuthorityId,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CoholdRule {
    pub(crate) held: AuthorityId,
    pub(crate) acquired: AuthorityId,
}
define_indexed_identity! {
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    #[repr(u8)]
    pub(crate) enum WaitId {
        FlowReadersDrain,
        FifoReservation,
        SupervisorTerminal,
        StatsFinalMarkers,
        RuntimeStartup,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WaitRecord {
    pub(crate) id: WaitId,
    pub(crate) retained: Option<AuthorityId>,
    pub(crate) bounded: bool,
    pub(crate) shutdown_wake: bool,
    pub(crate) waker: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WaitProtocolRecord {
    pub(crate) wait: WaitId,
    pub(crate) owner: TypeIdentity,
    pub(crate) predicate_read: FunctionIdentity,
    pub(crate) waiter_registration: FunctionIdentity,
    pub(crate) post_registration_recheck: FunctionIdentity,
    pub(crate) notification: FunctionIdentity,
    pub(crate) cancellation: FunctionIdentity,
    pub(crate) teardown: FunctionIdentity,
    pub(crate) loom_invariant: InvariantId,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtomicRole {
    DiagnosticOnly,
    MonotonicCounter,
    Publication,
    LifecycleState,
    GenerationOrVersion,
    OwnershipClaim,
    WakeCoalescing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MemoryOrdering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AtomicTransition {
    pub(crate) from: &'static str,
    pub(crate) to: &'static str,
    pub(crate) linearization: FunctionIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AtomicProtocolRecord {
    pub(crate) id: AtomicProtocolId,
    pub(crate) owner: TypeIdentity,
    pub(crate) allowed_authorities: &'static [AuthorityId],
    pub(crate) role: AtomicRole,
    pub(crate) state_encoding: &'static str,
    pub(crate) allowed_writers: &'static [FunctionIdentity],
    pub(crate) allowed_readers: &'static [FunctionIdentity],
    pub(crate) allowed_transitions: &'static [AtomicTransition],
    pub(crate) allowed_orderings: &'static [MemoryOrdering],
    pub(crate) linearization_points: &'static [FunctionIdentity],
    pub(crate) loom_invariants: &'static [InvariantId],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EffectSet(u32);

impl EffectSet {
    pub(crate) const NONE: Self = Self(0);
    pub(crate) const MAY_LOCK: Self = Self(1 << 0);
    pub(crate) const MAY_BLOCK: Self = Self(1 << 1);
    pub(crate) const MAY_WAIT: Self = Self(1 << 2);
    pub(crate) const MAY_ALLOCATE: Self = Self(1 << 3);
    pub(crate) const MAY_FORMAT: Self = Self(1 << 4);
    pub(crate) const MAY_LOG: Self = Self(1 << 5);
    pub(crate) const MAY_INVOKE_CALLBACK: Self = Self(1 << 6);
    pub(crate) const MAY_PERFORM_IO: Self = Self(1 << 7);
    pub(crate) const MAY_DROP_UNBOUNDED: Self = Self(1 << 8);
    pub(crate) const MAY_PANIC: Self = Self(1 << 9);
    pub(crate) const MAY_RUN_UNBOUNDED: Self = Self(1 << 10);
    pub(crate) const MAY_CLONE_REFCOUNT: Self = Self(1 << 11);
    pub(crate) const MAY_FINALIZE_REFCOUNT: Self = Self(1 << 12);
    pub(crate) const ALL: Self = Self::MAY_LOCK
        .union(Self::MAY_BLOCK)
        .union(Self::MAY_WAIT)
        .union(Self::MAY_ALLOCATE)
        .union(Self::MAY_FORMAT)
        .union(Self::MAY_LOG)
        .union(Self::MAY_INVOKE_CALLBACK)
        .union(Self::MAY_PERFORM_IO)
        .union(Self::MAY_DROP_UNBOUNDED)
        .union(Self::MAY_PANIC)
        .union(Self::MAY_RUN_UNBOUNDED)
        .union(Self::MAY_CLONE_REFCOUNT)
        .union(Self::MAY_FINALIZE_REFCOUNT);

    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}
define_indexed_identity! {
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum OperationId {
    SocketCreate,
    SocketBind,
    SocketConnect,
    SocketDisconnect,
    SocketPeerInspection,
    SocketLocalInspection,
    SocketConfigure,
    SocketCaptureEnable,
    AllowedIngressWait,
    AllowedReadinessWait,
    AllowedShutdownWait,
    SocketSend,
    SocketReceive,
    WakeSocketSend,
    WakeSocketReceive,
    TopologyDrain,
    SleepWithRunnableWork,
    MutexLock,
    MutexTryLock,
    CondvarWait,
    ConditionNotify,
    SupervisorHintSend,
    ChannelSend,
    ChannelTrySend,
    ChannelReceive,
    ChannelTryReceive,
    DescriptorRetirementTryPublish,
    DescriptorRetirementTryReceive,
    Allocator,
    Formatting,
    Logging,
    JsonSerialization,
    FatalPublication,
    RefcountFinalize,
    SocketDescriptorClose,
    ThreadJoin,
    ControlWakeHint,
    ControlWakeWait,
    StatsWakeHint,
    StatsDeadlineWait,
    DiagnosticWakeHint,
    DiagnosticDeadlineWait,
    StatsFlush,
    StatsQueueTryPublish,
    StatsQueueDrain,
    MaintenanceHintTryPublish,
    DiagnosticCapturePrefix,
    DiagnosticTryPublish,
    DiagnosticReadinessPublish,
    DiagnosticDrain,
    DiagnosticDetailReturn,
    DiagnosticDetailReclaim,
    DiagnosticLossCounter,
    DiagnosticRender,
    DiagnosticSinkWrite,
    StatsOutputTryPublish,
    ProcessImmediateExit,
    PipelineCheckpoint,
    PipelineBarrier,
    RefcountClone,
    RefcountUpgrade,
    RefcountDecrement,
}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationRecord {
    pub(crate) id: OperationId,
    pub(crate) blocking: bool,
    pub(crate) effects: EffectSet,
    pub(crate) permitted_while_held: &'static [AuthorityId],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlockingClass {
    Nonblocking,
    BoundedByDeadline,
    KernelBoundedFallback,
    PotentiallyUninterruptible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WatchdogOwner {
    RuntimeSupervisorV1,
    ParentProcess,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InterruptMechanism {
    NoneRequired,
    WakeDescriptor,
    PersistentThreadWake,
    ConditionVariableNotification,
    ProcessTermination,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalResponse {
    ReturnTypedTimeout,
    FatalGateClosed,
    FatalProcessExit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EvidenceSource {
    ProductionCoreLoom(InvariantId),
    DeterministicRegression(InvariantId),
    PlatformReality,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockingContract {
    pub(crate) operation: OperationId,
    pub(crate) blocking_class: BlockingClass,
    pub(crate) deadline_owner: TypeIdentity,
    pub(crate) watchdog_owner: WatchdogOwner,
    pub(crate) interrupt_mechanism: InterruptMechanism,
    pub(crate) terminal_response: TerminalResponse,
    pub(crate) evidence_source: EvidenceSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationRequirement {
    pub(crate) operation: OperationId,
    pub(crate) authority: AuthorityId,
}

define_indexed_identity! {
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum SharedRmwId {
    FlowLanePublication,
    SocketLanePublication,
    ControlObservationLanePublication,
    ManagedSocketLifetimePin,
    DescriptorReferenceCount,
    TransmitSequenceAllocation,
    SameSessionReplayAdmission,
    TransmitSessionBindingOwnership,
    RelayReplyCorrelation,
    ActivityGenerationAdvance,
    StatsFrontierReservation,
    StatsFrontierCertification,
}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SharedRmwDisposition {
    Approved,
    Forbidden,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RmwSemanticValidity {
    Until(FunctionIdentity),
    OwnerLifetime,
    CandidatesStrictlyBeforeCertification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SharedRmwRecord {
    pub(crate) id: SharedRmwId,
    pub(crate) protocol: AtomicProtocolId,
    pub(crate) authority: AuthorityId,
    pub(crate) directional: bool,
    pub(crate) stable_path: bool,
    pub(crate) disposition: SharedRmwDisposition,
    pub(crate) structural_contract: &'static str,
    pub(crate) linearization: Option<FunctionIdentity>,
    pub(crate) validity: Option<RmwSemanticValidity>,
    pub(crate) semantic_invariant: InvariantId,
}
pub(crate) trait AuthoritySpec: tags::Sealed + 'static {
    const RECORD: AuthorityRecord;
    const ATOMIC_PROTOCOL: AtomicProtocolId;
}

pub(crate) mod tags;

#[cfg(all(test, not(miri)))]
mod tests;
