use crate::authority::{AtomicTransition, FunctionIdentity};

pub(super) const PROCESS_DEADLINE_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "dormant",
        to: "first publisher armed, before shutdown visibility",
        linearization: FunctionIdentity::ProcessDeadlineArm,
    },
    AtomicTransition {
        from: "armed; repeated publication cannot extend origin",
        to: "all correctness roles and runtime resources retired",
        linearization: FunctionIdentity::ProcessDeadlineCompleteAfterRetirement,
    },
];

pub(super) const RESERVATION_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "queued(ticket)",
        to: "owned(ticket)",
        linearization: FunctionIdentity::ReservationAllocate,
    },
    AtomicTransition {
        from: "owned(ticket)",
        to: "released(ticket)",
        linearization: FunctionIdentity::ReservationRelease,
    },
    AtomicTransition {
        from: "queued(ticket)",
        to: "cancelled(ticket)",
        linearization: FunctionIdentity::ReservationCancel,
    },
    AtomicTransition {
        from: "owned(ticket)",
        to: "poisoned without serving a successor",
        linearization: FunctionIdentity::ReservationDrop,
    },
];

pub(super) const ICMP_TIMING_TRANSITIONS: &[AtomicTransition] = &[AtomicTransition {
    from: "coherent generation g, preparation p, wake w",
    to: "coherent generation g+1, validated preparation p', wake w' via one release store; one acquire load cannot tear the settings",
    linearization: FunctionIdentity::IcmpTimingPublish,
}];

pub(super) const ACTIVITY_TRANSITIONS: &[AtomicTransition] = &[AtomicTransition {
    from: "activity generation",
    to: "next activity generation",
    linearization: FunctionIdentity::ActivityGenerationAdvance,
}];

pub(super) const FLOW_CLAIM_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "vacant",
        to: "reserved(generation)",
        linearization: FunctionIdentity::FlowClaimReserve,
    },
    AtomicTransition {
        from: "reserved(generation)",
        to: "pre-manager(generation)",
        linearization: FunctionIdentity::FlowClaimPrepareManager,
    },
    AtomicTransition {
        from: "pre-manager(generation)",
        to: "manager-active(generation)",
        linearization: FunctionIdentity::FlowClaimEnterManager,
    },
    AtomicTransition {
        from: "manager-active(generation)",
        to: "active(generation)",
        linearization: FunctionIdentity::FlowClaimFinishManagerSuccess,
    },
    AtomicTransition {
        from: "manager-active(generation)",
        to: "post-manager(generation)",
        linearization: FunctionIdentity::FlowClaimFinishManagerFailure,
    },
    AtomicTransition {
        from: "reserved(generation)",
        to: "vacant",
        linearization: FunctionIdentity::FlowClaimCancelBeforeManager,
    },
    AtomicTransition {
        from: "post-manager(generation)",
        to: "vacant",
        linearization: FunctionIdentity::FlowClaimReleaseAfterManager,
    },
    AtomicTransition {
        from: "active(generation)",
        to: "vacant",
        linearization: FunctionIdentity::FlowClaimReleaseActive,
    },
    AtomicTransition {
        from: "owned(generation)",
        to: "abandoned(generation)",
        linearization: FunctionIdentity::FlowClaimAbandon,
    },
];

pub(super) const RUNTIME_READINESS_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "runtime constructed",
        to: "workers spawned",
        linearization: FunctionIdentity::ReadinessWorkersSpawned,
    },
    AtomicTransition {
        from: "expected worker",
        to: "ready worker",
        linearization: FunctionIdentity::ReadinessPublish,
    },
    AtomicTransition {
        from: "expected worker",
        to: "failed before ready",
        linearization: FunctionIdentity::ReadinessFail,
    },
    AtomicTransition {
        from: "workers spawned",
        to: "all workers ready",
        linearization: FunctionIdentity::ReadinessAwait,
    },
    AtomicTransition {
        from: "workers ready",
        to: "runtime serving",
        linearization: FunctionIdentity::ReadinessServe,
    },
];

pub(super) const DIAGNOSTIC_PUBLICATION_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "producer-owned slot",
        to: "Release-published head",
        linearization: FunctionIdentity::DiagnosticTryPublish,
    },
    AtomicTransition {
        from: "Acquire-observed head",
        to: "Release-published tail",
        linearization: FunctionIdentity::DiagnosticDrain,
    },
    AtomicTransition {
        from: "free detail",
        to: "producer/queue/consumer owned detail",
        linearization: FunctionIdentity::DiagnosticDetailClaim,
    },
    AtomicTransition {
        from: "consumer owned detail",
        to: "returned detail",
        linearization: FunctionIdentity::DiagnosticDetailReturn,
    },
];

pub(super) const DIAGNOSTIC_FINALITY_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "N registered diagnostic producers",
        to: "N - 1 sealed producers",
        linearization: FunctionIdentity::DiagnosticProducerSeal,
    },
    AtomicTransition {
        from: "running",
        to: "finalization requested",
        linearization: FunctionIdentity::DiagnosticFinalizationRequest,
    },
    AtomicTransition {
        from: "running with zero producers",
        to: "final drain ready",
        linearization: FunctionIdentity::DiagnosticFinalizationRequest,
    },
    AtomicTransition {
        from: "finalization requested with one producer",
        to: "final drain ready",
        linearization: FunctionIdentity::DiagnosticProducerSeal,
    },
];

pub(super) const DIAGNOSTIC_SINK_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "startup sink owned",
        to: "diagnostic sink active",
        linearization: FunctionIdentity::DiagnosticSinkHandoff,
    },
    AtomicTransition {
        from: "startup or active",
        to: "sink degraded",
        linearization: FunctionIdentity::DiagnosticSinkDegrade,
    },
];

pub(super) const FLOW_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "open(generation)",
        to: "closing(generation + 1)",
        linearization: FunctionIdentity::FlowCloseAndDrain,
    },
    AtomicTransition {
        from: "idle(generation)",
        to: "active(generation)",
        linearization: FunctionIdentity::FlowReaderAcquire,
    },
    AtomicTransition {
        from: "active(generation)",
        to: "idle(generation or generation + 1)",
        linearization: FunctionIdentity::FlowReaderRelease,
    },
    AtomicTransition {
        from: "idle(generation)",
        to: "idle(generation + 1) writer acknowledgement",
        linearization: FunctionIdentity::FlowCloseAndDrain,
    },
    AtomicTransition {
        from: "closing(generation)",
        to: "closed(generation) after every lane acknowledgement",
        linearization: FunctionIdentity::FlowCloseAndDrain,
    },
];

pub(super) const SOCKET_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "open(generation)",
        to: "closing(generation + 1)",
        linearization: FunctionIdentity::SocketCloseAndDrain,
    },
    AtomicTransition {
        from: "idle(generation)",
        to: "active(generation)",
        linearization: FunctionIdentity::SocketIoAcquire,
    },
    AtomicTransition {
        from: "active(generation)",
        to: "idle(generation or generation + 1)",
        linearization: FunctionIdentity::SocketIoRelease,
    },
    AtomicTransition {
        from: "idle(generation)",
        to: "idle(generation + 1) writer acknowledgement",
        linearization: FunctionIdentity::SocketCloseAndDrain,
    },
    AtomicTransition {
        from: "closing(generation)",
        to: "closed(generation) after every lane acknowledgement",
        linearization: FunctionIdentity::SocketCloseAndDrain,
    },
];

pub(super) const STATS_TRANSITIONS: &[AtomicTransition] = &[AtomicTransition {
    from: "running",
    to: "sealing_or_abandoned",
    linearization: FunctionIdentity::StatsBeginSealing,
}];

pub(super) const STATS_RECEIVE_FRONTIER_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "free/reserved/received/complete/excluded",
        to: "same base state with consumer-certification bit",
        linearization: FunctionIdentity::StatsReadFrontier,
    },
    AtomicTransition {
        from: "free(generation)",
        to: "reserved(generation)",
        linearization: FunctionIdentity::StatsReserveReceive,
    },
    AtomicTransition {
        from: "reserved(generation)",
        to: "received(generation, timestamp)",
        linearization: FunctionIdentity::StatsPublishReceived,
    },
    AtomicTransition {
        from: "received(generation, timestamp)",
        to: "complete(generation, latency)",
        linearization: FunctionIdentity::StatsCompleteReceive,
    },
    AtomicTransition {
        from: "reserved_or_received(generation)",
        to: "excluded(generation)",
        linearization: FunctionIdentity::StatsExcludeReceive,
    },
    AtomicTransition {
        from: "complete_or_excluded(generation)",
        to: "free(next_generation)",
        linearization: FunctionIdentity::StatsPopComplete,
    },
];

pub(super) const STATS_WAKE_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "clear",
        to: "pending",
        linearization: FunctionIdentity::StatsQueuePublication,
    },
    AtomicTransition {
        from: "pending or clear",
        to: "clear before draining every durable stats source",
        linearization: FunctionIdentity::StatsAcceptNext,
    },
];

pub(super) const CONTROL_WAKE_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "clear",
        to: "pending",
        linearization: FunctionIdentity::ControlWakePublish,
    },
    AtomicTransition {
        from: "pending or clear",
        to: "clear before durable-source drain",
        linearization: FunctionIdentity::ControlWakeBeginDrain,
    },
    AtomicTransition {
        from: "producer open",
        to: "producer permanently closed before consumer wake",
        linearization: FunctionIdentity::ControlWakeClose,
    },
];

pub(super) const CONTROL_PLANE_STATE_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "vacant",
        to: "exclusively claimed",
        linearization: FunctionIdentity::ControlPlaneStateClaim,
    },
    AtomicTransition {
        from: "exclusively claimed",
        to: "vacant with mutations published",
        linearization: FunctionIdentity::ControlPlaneStateRelease,
    },
];

pub(super) const WORKER_SOCKET_IO_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "unowned lane",
        to: "prepared physical socket owner",
        linearization: FunctionIdentity::WorkerSocketIoPrepare,
    },
    AtomicTransition {
        from: "returned physical socket owner",
        to: "retired on the control plane",
        linearization: FunctionIdentity::WorkerSocketIoRetire,
    },
];

pub(super) const MAINTENANCE_REPAIR_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "unowned",
        to: "repair-owned",
        linearization: FunctionIdentity::MaintenancePublish,
    },
    AtomicTransition {
        from: "repair-owned",
        to: "unowned after epoch/deadline publication",
        linearization: FunctionIdentity::MaintenancePublish,
    },
];
