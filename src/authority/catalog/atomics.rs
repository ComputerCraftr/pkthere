use crate::authority::catalog::atomic_relay_transitions::{
    RELAY_REPLY_TRANSITIONS, SESSION_BINDING_TRANSITIONS,
};
use crate::authority::catalog::atomic_transitions::{
    ACTIVITY_TRANSITIONS, CONTROL_PLANE_STATE_TRANSITIONS, CONTROL_WAKE_TRANSITIONS,
    DIAGNOSTIC_FINALITY_TRANSITIONS, DIAGNOSTIC_PUBLICATION_TRANSITIONS,
    DIAGNOSTIC_SINK_TRANSITIONS, FLOW_CLAIM_TRANSITIONS, FLOW_TRANSITIONS, ICMP_TIMING_TRANSITIONS,
    MAINTENANCE_REPAIR_TRANSITIONS, PROCESS_DEADLINE_TRANSITIONS, RESERVATION_TRANSITIONS,
    RUNTIME_READINESS_TRANSITIONS, SOCKET_TRANSITIONS, STATS_RECEIVE_FRONTIER_TRANSITIONS,
    STATS_TRANSITIONS, STATS_WAKE_TRANSITIONS, WORKER_SOCKET_IO_TRANSITIONS,
};
use crate::authority::{
    AtomicProtocolRecord, AtomicRole, AtomicTransition, AuthorityId, FunctionIdentity, InvariantId,
    MemoryOrdering, TypeIdentity,
};

const LOAD_STORE_ORDERINGS: &[MemoryOrdering] = &[
    MemoryOrdering::Relaxed,
    MemoryOrdering::Acquire,
    MemoryOrdering::Release,
];
const CAS_ORDERINGS: &[MemoryOrdering] = &[
    MemoryOrdering::Relaxed,
    MemoryOrdering::Acquire,
    MemoryOrdering::Release,
    MemoryOrdering::AcqRel,
];
const AUDIT_SLOT_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "unclaimed",
        to: "registered after identity installation",
        linearization: FunctionIdentity::AuditSlotRegister,
    },
    AtomicTransition {
        from: "registered",
        to: "running",
        linearization: FunctionIdentity::AuditSlotBegin,
    },
    AtomicTransition {
        from: "running",
        to: "terminal after record installation",
        linearization: FunctionIdentity::AuditSlotSeal,
    },
    AtomicTransition {
        from: "registered",
        to: "abandoned",
        linearization: FunctionIdentity::AuditSlotAbandon,
    },
];

const SEND_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "vacant",
        to: "reserved",
        linearization: FunctionIdentity::SendReserve,
    },
    AtomicTransition {
        from: "reserved",
        to: "in_flight",
        linearization: FunctionIdentity::SendArm,
    },
    AtomicTransition {
        from: "in_flight",
        to: "sent_or_failed",
        linearization: FunctionIdentity::SendCompleteSuccess,
    },
    AtomicTransition {
        from: "active_or_exhausted",
        to: "superseded_or_retired",
        linearization: FunctionIdentity::SendRequestRetirement,
    },
];

const RECEIVER_TRANSITIONS: &[AtomicTransition] = &[AtomicTransition {
    from: "generation(n)",
    to: "generation(n+1)",
    linearization: FunctionIdentity::ReceiverPublishReplacement,
}];

const OBSERVATION_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "empty",
        to: "polling(generation)",
        linearization: FunctionIdentity::ObservationBegin,
    },
    AtomicTransition {
        from: "polling(generation)",
        to: "observed(generation, exact binding, receive tick)",
        linearization: FunctionIdentity::ObservationPublishExact,
    },
    AtomicTransition {
        from: "polling_or_observed(generation)",
        to: "empty",
        linearization: FunctionIdentity::ObservationClearUnrelated,
    },
];

const SHUTDOWN_TRANSITIONS: &[AtomicTransition] = &[AtomicTransition {
    from: "running_or_graceful",
    to: "fatal_published",
    linearization: FunctionIdentity::ShutdownPublishFatal,
}];

const READY_PUBLICATION_FINALITY_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "available",
        to: "claimed until consumer-visible ready evidence is complete",
        linearization: FunctionIdentity::ReadyPublicationFinalityClaim,
    },
    AtomicTransition {
        from: "claimed",
        to: "available after exact ready observation publication",
        linearization: FunctionIdentity::ReadyPublicationFinalityPublish,
    },
    AtomicTransition {
        from: "available",
        to: "claimed while one candidate start resolves its reserve permit",
        linearization: FunctionIdentity::ReadyCandidateStartClaim,
    },
    AtomicTransition {
        from: "candidate-start claimed",
        to: "available after the candidate-start mutation terminalizes",
        linearization: FunctionIdentity::ReadyCandidateStartRelease,
    },
];

macro_rules! protocol {
    ($id:ident, exact($owner:path), $authorities:expr, $role:ident, $encoding:literal, $writers:expr, $readers:expr, $transitions:expr, $orderings:expr, $linearization:expr, $invariants:expr) => {
        AtomicProtocolRecord {
            id: AtomicProtocolId::$id,
            owner: {
                const {
                    assert!(
                        <$owner as crate::authority::ExactAtomicProtocolOwnerV1>::PROTOCOL_ID as u8
                            == AtomicProtocolId::$id as u8
                    );
                }
                <$owner as crate::authority::ExactAtomicProtocolOwnerV1>::TYPE_IDENTITY
            },
            allowed_authorities: $authorities,
            role: AtomicRole::$role,
            state_encoding: $encoding,
            allowed_writers: $writers,
            allowed_readers: $readers,
            allowed_transitions: $transitions,
            allowed_orderings: $orderings,
            linearization_points: $linearization,
            loom_invariants: $invariants,
        }
    };
    ($id:ident, $owner:ident, $authorities:expr, $role:ident, $encoding:literal, $writers:expr, $readers:expr, $transitions:expr, $orderings:expr, $linearization:expr, $invariants:expr) => {
        AtomicProtocolRecord {
            id: AtomicProtocolId::$id,
            owner: TypeIdentity::$owner,
            allowed_authorities: $authorities,
            role: AtomicRole::$role,
            state_encoding: $encoding,
            allowed_writers: $writers,
            allowed_readers: $readers,
            allowed_transitions: $transitions,
            allowed_orderings: $orderings,
            linearization_points: $linearization,
            loom_invariants: $invariants,
        }
    };
}

macro_rules! define_atomic_protocols {
    ($(protocol!($id:ident, $($contract:tt)*)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        #[repr(u8)]
        pub(crate) enum AtomicProtocolId {
            $($id),+
        }

        impl AtomicProtocolId {
            pub(crate) const COUNT: usize = [$(stringify!($id)),+].len();
        }

        pub(crate) const ATOMIC_PROTOCOL_RECORDS: &[AtomicProtocolRecord] = &[
            $(protocol!($id, $($contract)*)),+
        ];
    };
}

define_atomic_protocols! {
    protocol!(
        ControlPlaneStateOwnership,
        ControlPlaneCellV1,
        &[
            AuthorityId::ResetBudget,
            AuthorityId::SessionControl,
            AuthorityId::SessionPoolTxV1,
            AuthorityId::SessionPoolRxV1
        ],
        OwnershipClaim,
        "vacant or exclusively claimed; one CAS and no waiting or retry loop",
        &[
            FunctionIdentity::ControlPlaneStateClaim,
            FunctionIdentity::ControlPlaneStateRelease
        ],
        &[FunctionIdentity::ControlPlaneStateClaim],
        CONTROL_PLANE_STATE_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ControlPlaneStateClaim,
            FunctionIdentity::ControlPlaneStateRelease
        ],
        &[
            InvariantId::SessionPoolTxLifecycle,
            InvariantId::SessionPoolRxLifecycle
        ]
    ),
    protocol!(
        FlowGateSnapshot,
        FlowGateAtomicV1,
        &[AuthorityId::FlowRead, AuthorityId::FlowWrite],
        Publication,
        "CAS-owned open/closing/closed generation plus per-lane active/idle generation acknowledgement",
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire,
            FunctionIdentity::FlowReaderRelease
        ],
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire
        ],
        FLOW_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::FlowReaderAcquire,
            FunctionIdentity::FlowReaderRelease
        ],
        &[InvariantId::FlowReaderDrain]
    ),
    protocol!(
        ReservationOwnership,
        FifoReservationV1,
        &[
            AuthorityId::FlowReservation,
            AuthorityId::FlowWrite,
            AuthorityId::ManagerTransaction
        ],
        OwnershipClaim,
        "next, serving, owner tickets, cancellation states, corruption, and wake generation",
        &[
            FunctionIdentity::ReservationAllocate,
            FunctionIdentity::ReservationCancel,
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ],
        &[
            FunctionIdentity::ReservationAllocate,
            FunctionIdentity::ReservationRelease
        ],
        RESERVATION_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ReservationAllocate,
            FunctionIdentity::ReservationCancel,
            FunctionIdentity::ReservationRelease,
            FunctionIdentity::ReservationDrop
        ],
        &[InvariantId::FifoReservation]
    ),
    protocol!(
        ReadyPublicationFinality,
        exact(crate::flow_state::ReadyPublicationFinalityCoreV1),
        &[AuthorityId::ReadyPublicationFinality],
        OwnershipClaim,
        "false=available; true=one exact ready publication remains unfinished",
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyCandidateStartClaim,
            FunctionIdentity::ReadyCandidateStartRelease
        ],
        &[FunctionIdentity::ReadyPublicationFinalityRead],
        READY_PUBLICATION_FINALITY_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ReadyPublicationFinalityClaim,
            FunctionIdentity::ReadyPublicationFinalityPublish,
            FunctionIdentity::ReadyPublicationFinalityRead,
            FunctionIdentity::ReadyCandidateStartClaim,
            FunctionIdentity::ReadyCandidateStartRelease
        ],
        &[InvariantId::ReadyPublicationFinality]
    ),
    protocol!(
        FlowClaimOwnership,
        FlowClaimOwnershipV1,
        &[AuthorityId::FlowClaimV1],
        OwnershipClaim,
        "vacant or continuously owned generation-bound reserved/pre-manager/manager-active/post-manager/active/abandoned ownership",
        &[
            FunctionIdentity::FlowClaimReserve,
            FunctionIdentity::FlowClaimPrepareManager,
            FunctionIdentity::FlowClaimEnterManager,
            FunctionIdentity::FlowClaimFinishManagerSuccess,
            FunctionIdentity::FlowClaimFinishManagerFailure,
            FunctionIdentity::FlowClaimCancelBeforeManager,
            FunctionIdentity::FlowClaimReleaseAfterManager,
            FunctionIdentity::FlowClaimReleaseActive,
            FunctionIdentity::FlowClaimAbandon
        ],
        &[
            FunctionIdentity::FlowClaimReleaseAfterManager,
            FunctionIdentity::FlowClaimReleaseActive,
            FunctionIdentity::FlowClaimAbandon
        ],
        FLOW_CLAIM_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::FlowClaimReserve,
            FunctionIdentity::FlowClaimPrepareManager,
            FunctionIdentity::FlowClaimEnterManager,
            FunctionIdentity::FlowClaimFinishManagerSuccess,
            FunctionIdentity::FlowClaimFinishManagerFailure,
            FunctionIdentity::FlowClaimCancelBeforeManager,
            FunctionIdentity::FlowClaimReleaseAfterManager,
            FunctionIdentity::FlowClaimReleaseActive,
            FunctionIdentity::FlowClaimAbandon
        ],
        &[InvariantId::FlowClaimOwnership]
    ),
    protocol!(
        ManagerPublication,
        VersionClock,
        &[AuthorityId::ManagerState],
        GenerationOrVersion,
        "checked monotonic manager topology version",
        &[
            FunctionIdentity::GroupManagerStatePrepared,
            FunctionIdentity::GroupPublishCommitted
        ],
        &[FunctionIdentity::GroupPublishCommitted],
        &[],
        CAS_ORDERINGS,
        &[FunctionIdentity::GroupPublishCommitted],
        &[]
    ),
    protocol!(
        SocketGateAssociation,
        ManagedSocketInnerV1,
        &[
            AuthorityId::SocketTopology,
            AuthorityId::SocketAssociation,
            AuthorityId::SocketIo
        ],
        Publication,
        "CAS-owned open/closing/closed topology generation plus per-lane active/idle generation acknowledgement",
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire,
            FunctionIdentity::SocketIoRelease
        ],
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire
        ],
        SOCKET_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::SocketCloseAndDrain,
            FunctionIdentity::SocketIoAcquire,
            FunctionIdentity::SocketIoRelease
        ],
        &[InvariantId::SocketIoDrain]
    ),
    protocol!(
        WorkerSocketIoOwnership,
        WorkerSocketIoOwnerV1,
        &[AuthorityId::SocketDescriptor],
        OwnershipClaim,
        "one physical socket owner per worker/socket lane",
        &[
            FunctionIdentity::WorkerSocketIoPrepare,
            FunctionIdentity::WorkerSocketIoRetire
        ],
        &[FunctionIdentity::SocketIoAcquire],
        WORKER_SOCKET_IO_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::WorkerSocketIoPrepare,
            FunctionIdentity::WorkerSocketIoRetire
        ],
        &[InvariantId::WorkerSocketIoOwnership]
    ),
    protocol!(
        ReceiverGeneration,
        WorkerPublicationControlV1,
        &[AuthorityId::ReceiverClaimV1],
        GenerationOrVersion,
        "SPSC resource publication and consuming physical-resource acknowledgement",
        &[
            FunctionIdentity::ReceiverPublishReplacement,
            FunctionIdentity::ReceiverOwnerExit
        ],
        &[
            FunctionIdentity::ReceiverClaim,
            FunctionIdentity::ReceiverTransferToOwner
        ],
        RECEIVER_TRANSITIONS,
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::ReceiverPublishReplacement],
        &[InvariantId::ReceiverTransfer]
    ),
    protocol!(
        TransmitSessionBinding,
        SessionBindingCoreV1,
        &[AuthorityId::ProtocolTransmit, AuthorityId::SessionPoolTxV1],
        OwnershipClaim,
        "CAS-owned session generation, closed bit, and exact-session control reader count",
        &[
            FunctionIdentity::SendBindingAcquire,
            FunctionIdentity::SendBindingRelease,
            FunctionIdentity::SendBindingRebind
        ],
        &[
            FunctionIdentity::SendBindingAcquire,
            FunctionIdentity::SendBindingRebind
        ],
        SESSION_BINDING_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::SendBindingAcquire,
            FunctionIdentity::SendBindingRelease,
            FunctionIdentity::SendBindingRebind
        ],
        &[InvariantId::SendCompletion]
    ),
    protocol!(
        TransmitCompletion,
        SendCompletionV1,
        &[AuthorityId::ProtocolTransmit, AuthorityId::SessionPoolTxV1],
        LifecycleState,
        "sequence-indexed completion and retirement state",
        &[
            FunctionIdentity::SendReserve,
            FunctionIdentity::SendArm,
            FunctionIdentity::SendObserveControl,
            FunctionIdentity::SendCompleteSuccess,
            FunctionIdentity::SendCompleteFailure,
            FunctionIdentity::SendRequestRetirement,
            FunctionIdentity::SendCompleteRetirement
        ],
        &[
            FunctionIdentity::SendReserve,
            FunctionIdentity::SendObserveControl,
            FunctionIdentity::SendCompleteRetirement
        ],
        SEND_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::SendReserve,
            FunctionIdentity::SendArm,
            FunctionIdentity::SendObserveControl,
            FunctionIdentity::SendCompleteSuccess,
            FunctionIdentity::SendCompleteFailure,
            FunctionIdentity::SendRequestRetirement
        ],
        &[InvariantId::SendCompletion]
    ),
    protocol!(
        RelayReplyCorrelation,
        RelayReplyCoreV1,
        &[AuthorityId::ProtocolTransmit],
        LifecycleState,
        "bounded keyed or single-flight transport correlation slot with ABA generation and exact sealed origin/downstream identities",
        &[
            FunctionIdentity::RelayReplyReserve,
            FunctionIdentity::RelayReplyPublish,
            FunctionIdentity::RelayReplyConsume,
            FunctionIdentity::RelayReplyBackendTerminal,
            FunctionIdentity::RelayReplyReclaim
        ],
        &[
            FunctionIdentity::RelayReplyReserve,
            FunctionIdentity::RelayReplyConsume,
            FunctionIdentity::RelayReplyBackendTerminal,
            FunctionIdentity::RelayReplyReclaim
        ],
        RELAY_REPLY_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::RelayReplyReserve,
            FunctionIdentity::RelayReplyPublish,
            FunctionIdentity::RelayReplyConsume,
            FunctionIdentity::RelayReplyBackendTerminal,
            FunctionIdentity::RelayReplyReclaim
        ],
        &[InvariantId::RelayReplyCorrelation]
    ),
    protocol!(
        ReceiveReplay,
        ReceiveReplayCoreV1,
        &[
            AuthorityId::ProtocolReceive,
            AuthorityId::SessionControl,
            AuthorityId::SessionPoolRxV1
        ],
        LifecycleState,
        "physically independent per-receive-session tagged replay ring and monotonic frontier",
        &[
            FunctionIdentity::ReplayBind,
            FunctionIdentity::ReplayAdmit,
            FunctionIdentity::ReplayRetire
        ],
        &[FunctionIdentity::ReplayAdmit],
        &[],
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ReplayBind,
            FunctionIdentity::ReplayAdmit,
            FunctionIdentity::ReplayRetire
        ],
        &[InvariantId::ReceiveReplay]
    ),
    protocol!(
        ControlObservation,
        ControlObservationV1,
        &[AuthorityId::ControlObservation],
        Publication,
        "empty/polling/observed generation and exact binding",
        &[
            FunctionIdentity::ObservationBegin,
            FunctionIdentity::ObservationReceiveSucceeded,
            FunctionIdentity::ObservationPublishExact,
            FunctionIdentity::ObservationClearUnrelated
        ],
        &[FunctionIdentity::ObservationBlocksExact],
        OBSERVATION_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ObservationBegin,
            FunctionIdentity::ObservationReceiveSucceeded,
            FunctionIdentity::ObservationPublishExact,
            FunctionIdentity::ObservationClearUnrelated
        ],
        &[InvariantId::ControlObservation]
    ),
    protocol!(
        ActivityPublication,
        ActivityLane,
        &[AuthorityId::Activity],
        Publication,
        "single-writer sequence plus flow epoch and tick",
        &[
            FunctionIdentity::FlowReaderRelease,
            FunctionIdentity::ActivityGenerationAdvance
        ],
        &[FunctionIdentity::FlowCloseAndDrain],
        ACTIVITY_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::FlowReaderRelease,
            FunctionIdentity::ActivityGenerationAdvance
        ],
        &[InvariantId::FlowReaderDrain]
    ),
    protocol!(
        IcmpTimingPublication,
        WorkerFlowSharedV1,
        &[AuthorityId::SessionControl],
        Publication,
        "one word generation<<11 | wake<<6 | preparation; serialized control writer; strictly newer generation invalidates the previous settings; generation wrap rejected before publication; slot-boundary readers only",
        &[FunctionIdentity::IcmpTimingPublish],
        &[FunctionIdentity::IcmpTimingAcquire],
        ICMP_TIMING_TRANSITIONS,
        &[MemoryOrdering::Acquire, MemoryOrdering::Release],
        &[FunctionIdentity::IcmpTimingPublish],
        &[InvariantId::IcmpTimingPublication]
    ),
    protocol!(
        MaintenanceDeadline,
        WorkerFlowSharedV1,
        &[AuthorityId::Maintenance],
        Publication,
        "maintenance epoch and absolute deadline",
        &[FunctionIdentity::MaintenancePublish],
        &[FunctionIdentity::MaintenanceRead],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::MaintenancePublish],
        &[InvariantId::MaintenancePublication]
    ),
    protocol!(
        MaintenanceDeadlineIndex,
        DeadlineUpdateSharedV1,
        &[AuthorityId::Maintenance],
        Publication,
        "generation-tagged dirty-flow deadline index",
        &[FunctionIdentity::MaintenancePublish],
        &[FunctionIdentity::MaintenanceRead],
        &[],
        CAS_ORDERINGS,
        &[FunctionIdentity::MaintenancePublish],
        &[InvariantId::MaintenancePublication]
    ),
    protocol!(
        MaintenanceRepairOwnership,
        FlowRuntimeStateV1,
        &[AuthorityId::Maintenance],
        OwnershipClaim,
        "unowned or unique repair owner",
        &[FunctionIdentity::MaintenancePublish],
        &[FunctionIdentity::MaintenanceRead],
        MAINTENANCE_REPAIR_TRANSITIONS,
        CAS_ORDERINGS,
        &[FunctionIdentity::MaintenancePublish],
        &[InvariantId::MaintenancePublication]
    ),
    protocol!(
        WakeCoalescing,
        FlowTopologyV1,
        &[
            AuthorityId::WakeGeneration,
            AuthorityId::WaitCoordination,
            AuthorityId::RuntimeSupervisorV1,
            AuthorityId::FlowWrite,
            AuthorityId::SocketTopology,
            AuthorityId::StatsPublication
        ],
        WakeCoalescing,
        "pending bit and checked wake generation",
        &[
            FunctionIdentity::FlowReaderRelease,
            FunctionIdentity::SocketIoRelease
        ],
        &[
            FunctionIdentity::FlowCloseAndDrain,
            FunctionIdentity::SocketCloseAndDrain
        ],
        &[],
        CAS_ORDERINGS,
        &[
            FunctionIdentity::FlowReaderRelease,
            FunctionIdentity::SocketIoRelease
        ],
        &[InvariantId::FlowReaderDrain, InvariantId::SocketIoDrain]
    ),
    protocol!(
        ControlWakeCoalescing,
        PendingWakeCoreV1,
        &[AuthorityId::WakeGeneration],
        WakeCoalescing,
        "idempotent Release-store pending publication with capacity-one OS wake coalescing plus a monotonic Release-close observed with Acquire before and after sleeping",
        &[
            FunctionIdentity::ControlWakePublish,
            FunctionIdentity::ControlWakeBeginDrain,
            FunctionIdentity::ControlWakeClose
        ],
        &[FunctionIdentity::ControlWakeRecheck],
        CONTROL_WAKE_TRANSITIONS,
        LOAD_STORE_ORDERINGS,
        &[
            FunctionIdentity::ControlWakePublish,
            FunctionIdentity::ControlWakeBeginDrain,
            FunctionIdentity::ControlWakeRecheck,
            FunctionIdentity::ControlWakeClose
        ],
        &[InvariantId::ControlWake]
    ),
    protocol!(
        ShutdownPublication,
        ShutdownPublicationV1,
        &[AuthorityId::RuntimeSupervisorV1],
        Publication,
        "running/graceful/fatal owner with one central first cause and monotonic secondary evidence",
        &[
            FunctionIdentity::ShutdownPublishFatal,
            FunctionIdentity::WorkerTerminationBegin
        ],
        &[FunctionIdentity::SupervisorEnforceDeadline],
        SHUTDOWN_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ShutdownPublishFatal,
            FunctionIdentity::WorkerTerminationBegin
        ],
        &[InvariantId::ShutdownPublication]
    ),
    protocol!(
        ProcessShutdownDeadlineV1,
        ProcessShutdownDeadlineCoreV1,
        &[AuthorityId::RuntimeSupervisorV1],
        LifecycleState,
        "first publisher CAS fixes process-lifetime deadline; release completion follows explicit retirement; no rearm",
        &[FunctionIdentity::ProcessDeadlineArm, FunctionIdentity::ProcessDeadlineCompleteAfterRetirement],
        &[FunctionIdentity::ProcessDeadlineObserve],
        PROCESS_DEADLINE_TRANSITIONS,
        CAS_ORDERINGS,
        &[FunctionIdentity::ProcessDeadlineArm, FunctionIdentity::ProcessDeadlineCompleteAfterRetirement, FunctionIdentity::ProcessDeadlineObserve],
        &[InvariantId::ProcessShutdownDeadlineV1]
    ),
    protocol!(
        ThreadOutcome,
        ThreadOutcomePublicationV1,
        &[AuthorityId::RuntimeSupervisorV1],
        LifecycleState,
        "empty/cause-ready/terminal-ready",
        &[
            FunctionIdentity::WorkerTerminationBegin,
            FunctionIdentity::WorkerTerminationComplete
        ],
        &[FunctionIdentity::SupervisorEnforceDeadline],
        &[],
        CAS_ORDERINGS,
        &[
            FunctionIdentity::WorkerTerminationBegin,
            FunctionIdentity::WorkerTerminationComplete
        ],
        &[InvariantId::ThreadOutcomePublication]
    ),
    protocol!(
        AuditSlotPublication,
        AuditSlotPublicationV1,
        &[AuthorityId::RuntimeSupervisorV1],
        LifecycleState,
        "unclaimed/registered/running/terminal/abandoned with payload-before-state publication",
        &[
            FunctionIdentity::AuditSlotRegister,
            FunctionIdentity::AuditSlotBegin,
            FunctionIdentity::AuditSlotSeal,
            FunctionIdentity::AuditSlotAbandon
        ],
        &[FunctionIdentity::AuditSlotSeal],
        AUDIT_SLOT_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::AuditSlotRegister,
            FunctionIdentity::AuditSlotBegin,
            FunctionIdentity::AuditSlotSeal,
            FunctionIdentity::AuditSlotAbandon
        ],
        &[InvariantId::AuditSlotPublication]
    ),
    protocol!(
        StatsFinality,
        StatsFinalityV1,
        &[AuthorityId::StatsPublication],
        LifecycleState,
        "producer lifecycle, FIFO marker and notification generation",
        &[
            FunctionIdentity::StatsClaim,
            FunctionIdentity::StatsBeginSealing,
            FunctionIdentity::StatsQueuePublication,
            FunctionIdentity::StatsFinishSealing,
            FunctionIdentity::StatsAbandon
        ],
        &[
            FunctionIdentity::StatsAcceptNext,
            FunctionIdentity::StatsAcknowledge
        ],
        STATS_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::StatsBeginSealing,
            FunctionIdentity::StatsQueuePublication,
            FunctionIdentity::StatsAcknowledge
        ],
        &[InvariantId::StatsFinality]
    ),
    protocol!(
        StatsReceiveFrontier,
        OrderedLatencyCoreV1,
        &[AuthorityId::StatsPublication],
        Publication,
        "packed ABA sequence plus free/reserved/received/complete/excluded state; one successful producer-local reservation CAS with at most one certification-race failure; an idle certification records a pre-RMW monotonic point and may authorize only candidates that strictly predate that point",
        &[
            FunctionIdentity::StatsReadFrontier,
            FunctionIdentity::StatsReserveReceive,
            FunctionIdentity::StatsPublishReceived,
            FunctionIdentity::StatsCompleteReceive,
            FunctionIdentity::StatsExcludeReceive,
            FunctionIdentity::StatsPopComplete
        ],
        &[FunctionIdentity::StatsReadFrontier],
        STATS_RECEIVE_FRONTIER_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::StatsReadFrontier,
            FunctionIdentity::StatsReserveReceive,
            FunctionIdentity::StatsPublishReceived,
            FunctionIdentity::StatsCompleteReceive,
            FunctionIdentity::StatsExcludeReceive,
            FunctionIdentity::StatsPopComplete
        ],
        &[InvariantId::StatsReceiveFrontier]
    ),
    protocol!(
        StatsWakeCoalescing,
        StatsProducerV1,
        &[AuthorityId::StatsPublication],
        WakeCoalescing,
        "single-producer Release pending store plus persistent thread wake token; durable SPSC/frontier state is authoritative",
        &[
            FunctionIdentity::StatsQueuePublication,
            FunctionIdentity::StatsAcceptNext
        ],
        &[FunctionIdentity::StatsAcceptNext],
        STATS_WAKE_TRANSITIONS,
        LOAD_STORE_ORDERINGS,
        &[
            FunctionIdentity::StatsQueuePublication,
            FunctionIdentity::StatsAcceptNext
        ],
        &[InvariantId::StatsWakeCoalescing]
    ),
    protocol!(
        DiagnosticWakeCoalescingV1,
        SpscWakeCoreV1,
        &[AuthorityId::Diagnostic],
        WakeCoalescing,
        "Release-published persistent wake token; durable diagnostic SPSC and finality state remain authoritative",
        &[
            FunctionIdentity::DiagnosticTryPublish,
            FunctionIdentity::DiagnosticProducerSeal,
            FunctionIdentity::DiagnosticFinalizationRequest
        ],
        &[FunctionIdentity::DiagnosticDrain],
        &[],
        LOAD_STORE_ORDERINGS,
        &[
            FunctionIdentity::DiagnosticTryPublish,
            FunctionIdentity::DiagnosticDrain
        ],
        &[
            InvariantId::DeferredDiagnosticPublication,
            InvariantId::DiagnosticShutdownFinality
        ]
    ),
    protocol!(
        PrinterReadinessPublicationV1,
        PrinterReadinessSharedV1,
        &[AuthorityId::Diagnostic],
        Publication,
        "one-shot Release publication observed with Acquire before supervisor startup continues",
        &[FunctionIdentity::PrinterReadinessPublish],
        &[FunctionIdentity::PrinterReadinessAwait],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::PrinterReadinessPublish],
        &[InvariantId::OutputSinkExclusive]
    ),
    protocol!(
        RuntimeStopPublicationV1,
        exact(crate::runtime_support::RuntimeStopCoreV1),
        &[AuthorityId::RuntimeSupervisorV1],
        Publication,
        "monotonic Release-published stop request observed by worker-local narrow capabilities",
        &[FunctionIdentity::RuntimeStopPublish],
        &[FunctionIdentity::RuntimeStopRead],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::RuntimeStopPublish],
        &[InvariantId::ShutdownPublication]
    ),
    protocol!(
        FlowSnapshotPublication,
        FlowSnapshotPublicationV1,
        &[AuthorityId::FlowRead, AuthorityId::FlowWrite],
        Publication,
        "packed (generation, immutable slot) identity",
        &[FunctionIdentity::FlowSnapshotPublish],
        &[FunctionIdentity::FlowSnapshotRead],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::FlowSnapshotPublish],
        &[InvariantId::FlowReaderDrain]
    ),
    protocol!(
        IdentityGeneration,
        IdentityGenerationV1,
        &[
            AuthorityId::IdentityAllocation,
            AuthorityId::ResetBudget,
            AuthorityId::RuntimeSupervisorV1
        ],
        MonotonicCounter,
        "checked nonzero identity",
        &[FunctionIdentity::IdentityAllocate],
        &[FunctionIdentity::IdentityRead],
        &[],
        CAS_ORDERINGS,
        &[FunctionIdentity::IdentityAllocate],
        &[]
    ),
    protocol!(
        DiagnosticCounter,
        DiagnosticSequenceV1,
        &[AuthorityId::DiagnosticCounter, AuthorityId::Diagnostic],
        DiagnosticOnly,
        "monotonic diagnostic sequence counter",
        &[FunctionIdentity::DiagnosticIncrement],
        &[FunctionIdentity::DiagnosticRead],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::DiagnosticIncrement],
        &[]
    ),
    protocol!(
        RuntimeReadinessV1,
        RuntimeReadinessCoreV1,
        &[AuthorityId::RuntimeSupervisorV1],
        LifecycleState,
        "expected/ready/failed worker slots and constructed/workers-spawned/all-ready/serving runtime phase",
        &[
            FunctionIdentity::ReadinessWorkersSpawned,
            FunctionIdentity::ReadinessActivate,
            FunctionIdentity::ReadinessPublish,
            FunctionIdentity::ReadinessFail,
            FunctionIdentity::ReadinessAwait,
            FunctionIdentity::ReadinessServe
        ],
        &[
            FunctionIdentity::ReadinessWorkersSpawned,
            FunctionIdentity::ReadinessAwait,
            FunctionIdentity::ReadinessServe
        ],
        RUNTIME_READINESS_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::ReadinessWorkersSpawned,
            FunctionIdentity::ReadinessActivate,
            FunctionIdentity::ReadinessPublish,
            FunctionIdentity::ReadinessAwait,
            FunctionIdentity::ReadinessServe,
            FunctionIdentity::ReadinessFail
        ],
        &[InvariantId::RuntimeReadiness]
    ),
    protocol!(
        DiagnosticPublicationV1,
        DeferredSpscCoreV1,
        &[AuthorityId::Diagnostic],
        LifecycleState,
        "unique SPSC endpoints, Release head/tail publication, immediate full/empty return, and detail lease disposition",
        &[
            FunctionIdentity::DiagnosticTryPublish,
            FunctionIdentity::DiagnosticDrain,
            FunctionIdentity::DiagnosticDetailClaim,
            FunctionIdentity::DiagnosticDetailReturn
        ],
        &[
            FunctionIdentity::DiagnosticTryPublish,
            FunctionIdentity::DiagnosticDrain
        ],
        DIAGNOSTIC_PUBLICATION_TRANSITIONS,
        LOAD_STORE_ORDERINGS,
        &[
            FunctionIdentity::DiagnosticTryPublish,
            FunctionIdentity::DiagnosticDrain,
            FunctionIdentity::DiagnosticDetailClaim,
            FunctionIdentity::DiagnosticDetailReturn
        ],
        &[InvariantId::DeferredDiagnosticPublication]
    ),
    protocol!(
        DiagnosticFinalityV1,
        DeferredProducerFinalityCoreV1,
        &[AuthorityId::Diagnostic],
        LifecycleState,
        "registered producer count, one finalization request, and final-drain readiness in one CAS-owned state word",
        &[
            FunctionIdentity::DiagnosticProducerSeal,
            FunctionIdentity::DiagnosticFinalizationRequest
        ],
        &[FunctionIdentity::DiagnosticFinalDrain],
        DIAGNOSTIC_FINALITY_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::DiagnosticProducerSeal,
            FunctionIdentity::DiagnosticFinalizationRequest,
            FunctionIdentity::DiagnosticFinalDrain
        ],
        &[InvariantId::DiagnosticShutdownFinality]
    ),
    protocol!(
        DiagnosticSinkLifecycleV1,
        StartupSinkTransactionCoreV1,
        &[AuthorityId::Diagnostic],
        LifecycleState,
        "startup, active, or irreversibly degraded sink ownership",
        &[
            FunctionIdentity::DiagnosticSinkHandoff,
            FunctionIdentity::DiagnosticSinkDegrade
        ],
        &[FunctionIdentity::DiagnosticSinkEmit],
        DIAGNOSTIC_SINK_TRANSITIONS,
        CAS_ORDERINGS,
        &[
            FunctionIdentity::DiagnosticSinkHandoff,
            FunctionIdentity::DiagnosticSinkDegrade
        ],
        &[InvariantId::OutputSinkExclusive]
    ),
    protocol!(
        DiagnosticOutputFailure,
        StdoutFailureLatchV1,
        &[AuthorityId::DiagnosticCounter],
        DiagnosticOnly,
        "monotonic stdout failure latch",
        &[FunctionIdentity::DiagnosticSinkDegrade],
        &[FunctionIdentity::DiagnosticSinkEmit],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::DiagnosticSinkDegrade],
        &[InvariantId::OutputSinkExclusive]
    ),
    protocol!(
        StartupOutputLifecycle,
        StartupOutputGateV1,
        &[AuthorityId::Diagnostic],
        LifecycleState,
        "startup direct-output gate closes permanently at sink handoff",
        &[FunctionIdentity::DiagnosticSinkHandoff],
        &[FunctionIdentity::DiagnosticSinkEmit],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::DiagnosticSinkHandoff],
        &[InvariantId::OutputSinkExclusive]
    ),
    protocol!(
        RuntimeWaitAudit,
        RuntimeWaitAuditAtomicV1,
        &[AuthorityId::WaitCoordination],
        DiagnosticOnly,
        "audit-only runtime wait graph counters and snapshots",
        &[FunctionIdentity::RuntimeWaitAuditWrite],
        &[FunctionIdentity::RuntimeWaitAuditRead],
        &[],
        LOAD_STORE_ORDERINGS,
        &[FunctionIdentity::RuntimeWaitAuditWrite],
        &[]
    ),
    protocol!(
        EmergencyFailureLatch,
        EmergencyFailureLatch,
        &[AuthorityId::RuntimeSupervisorV1],
        Publication,
        "preallocated monotonic first-failure code and bounded secondary evidence",
        &[FunctionIdentity::EmergencyFailureLatchPublish],
        &[FunctionIdentity::EmergencyFailureLatchRead],
        &[],
        CAS_ORDERINGS,
        &[FunctionIdentity::EmergencyFailureLatchPublish],
        &[InvariantId::ShutdownPublication]
    ),
}
