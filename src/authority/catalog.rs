//! Static synchronization-authority catalogs.
use super::{
    AuthorityId, BlockingEdge, CoholdRule, FunctionIdentity, InvariantId, TypeIdentity, WaitId,
    WaitProtocolRecord, WaitRecord,
};

mod operations;
pub(crate) use operations::{OPERATION_RECORDS, OPERATION_REQUIREMENTS, SHARED_RMW_RECORDS};
mod atomics;
pub(crate) use atomics::{ATOMIC_PROTOCOL_RECORDS, AtomicProtocolId};
mod atomic_relay_transitions;
mod atomic_transitions;
mod blocking;
pub(crate) use blocking::BLOCKING_CONTRACTS;
mod lifecycles;
pub(crate) use lifecycles::LIFECYCLE_OWNERSHIP_RECORDS;
mod cleanup_liveness;
mod handshake_lifecycles;
mod lifecycle_contracts;
mod process_lifecycles;
mod lifecycle_group {
    use crate::authority::{FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity};

    pub(super) const GROUP_RESOURCES: &[ResourceIdentity] = &[
        ResourceIdentity::OwnedField {
            owner: TypeIdentity::SocketGroupEstablishmentTransactionV1,
            field: FieldIdentity::GroupPublicationResource,
            source_field: "resource",
            resource_type: TypeIdentity::SocketGroupEstablishmentV1,
        },
        ResourceIdentity::OwnedField {
            owner: TypeIdentity::SocketGroupClearTransactionV1,
            field: FieldIdentity::GroupPublicationResource,
            source_field: "resource",
            resource_type: TypeIdentity::SocketGroupClearV1,
        },
    ];
    pub(super) const GROUP_ACQUIRE: &[FunctionIdentity] = &[FunctionIdentity::GroupNew];
    pub(super) const GROUP_MUTATE: &[FunctionIdentity] = &[
        FunctionIdentity::GroupSocketTransitionsApplied,
        FunctionIdentity::GroupManagerStatePrepared,
        FunctionIdentity::GroupSessionCommitted,
        FunctionIdentity::GroupPublishCommitted,
        FunctionIdentity::GroupAbandonFatal,
    ];
    pub(super) const GROUP_TERMINAL: &[FunctionIdentity] = &[
        FunctionIdentity::GroupPublishCommitted,
        FunctionIdentity::GroupAbandonFatal,
    ];
}
mod send_lifecycle;
mod session_pool_lifecycles;
mod socket_lifecycles;
pub(crate) use cleanup_liveness::CLEANUP_LIVENESS_RECORDS;
mod dispositions;
pub(crate) use dispositions::TERMINAL_DISPOSITION_RECORDS;
mod diagnostic_lifecycle;
pub(crate) const BLOCKING_EDGES: &[BlockingEdge] = &[
    BlockingEdge {
        from: AuthorityId::FlowRead,
        to: AuthorityId::SocketIo,
    },
    BlockingEdge {
        from: AuthorityId::SocketIo,
        to: AuthorityId::ProtocolTransmit,
    },
    BlockingEdge {
        from: AuthorityId::SocketIo,
        to: AuthorityId::ProtocolReceive,
    },
    BlockingEdge {
        from: AuthorityId::SocketIo,
        to: AuthorityId::SessionPoolTxV1,
    },
    BlockingEdge {
        from: AuthorityId::ProtocolTransmit,
        to: AuthorityId::SessionControl,
    },
    BlockingEdge {
        from: AuthorityId::SessionControl,
        to: AuthorityId::ProtocolReceive,
    },
    BlockingEdge {
        from: AuthorityId::SessionControl,
        to: AuthorityId::Maintenance,
    },
    BlockingEdge {
        from: AuthorityId::ResetBudget,
        to: AuthorityId::SessionControl,
    },
    BlockingEdge {
        from: AuthorityId::FlowReservation,
        to: AuthorityId::FlowWrite,
    },
    BlockingEdge {
        from: AuthorityId::FlowReservation,
        to: AuthorityId::FlowClaimV1,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::FlowClaimV1,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::SessionPoolTxV1,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::SessionPoolRxV1,
    },
    BlockingEdge {
        from: AuthorityId::FlowReservation,
        to: AuthorityId::WaitCoordination,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::ManagerTransaction,
    },
    BlockingEdge {
        from: AuthorityId::ManagerTransaction,
        to: AuthorityId::ManagerState,
    },
    BlockingEdge {
        from: AuthorityId::ManagerTransaction,
        to: AuthorityId::SocketTopology,
    },
    BlockingEdge {
        from: AuthorityId::ManagerTransaction,
        to: AuthorityId::SocketAssociation,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::SocketAssociation,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::SocketDescriptor,
    },
    BlockingEdge {
        from: AuthorityId::SocketAssociation,
        to: AuthorityId::SocketDescriptor,
    },
    BlockingEdge {
        from: AuthorityId::SocketAssociation,
        to: AuthorityId::WaitCoordination,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::SocketIo,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::ProtocolTransmit,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::ManagerState,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::Maintenance,
    },
    BlockingEdge {
        from: AuthorityId::ManagerTransaction,
        to: AuthorityId::WaitCoordination,
    },
    BlockingEdge {
        from: AuthorityId::SocketTopology,
        to: AuthorityId::WaitCoordination,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::WaitCoordination,
    },
    BlockingEdge {
        from: AuthorityId::FlowWrite,
        to: AuthorityId::Maintenance,
    },
];

/// Co-holds are default-deny. Reverse pairs must be listed independently.
pub(crate) const COHOLD_RULES: &[CoholdRule] = &[
    CoholdRule {
        held: AuthorityId::FlowRead,
        acquired: AuthorityId::SocketIo,
    },
    CoholdRule {
        held: AuthorityId::FlowRead,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::FlowRead,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::FlowRead,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::FlowRead,
        acquired: AuthorityId::SessionPoolTxV1,
    },
    CoholdRule {
        held: AuthorityId::SocketIo,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::SocketIo,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::SocketIo,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::SocketIo,
        acquired: AuthorityId::SessionPoolTxV1,
    },
    CoholdRule {
        held: AuthorityId::ProtocolTransmit,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::SessionControl,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::SessionControl,
        acquired: AuthorityId::Maintenance,
    },
    CoholdRule {
        held: AuthorityId::ResetBudget,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::SessionControl,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::ProtocolReceive,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::FlowWrite,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::FlowClaimV1,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::FlowClaimV1,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SessionPoolTxV1,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SessionPoolRxV1,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SessionPoolTxV1,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SessionPoolRxV1,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::ManagerTransaction,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::ManagerState,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SocketTopology,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SocketAssociation,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SocketDescriptor,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SocketIo,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::ReceiverClaimV1,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::WaitCoordination,
    },
    CoholdRule {
        held: AuthorityId::FlowReservation,
        acquired: AuthorityId::Maintenance,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::ManagerTransaction,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::ManagerState,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SocketTopology,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SocketAssociation,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SocketDescriptor,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SocketIo,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::ReceiverClaimV1,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::WaitCoordination,
    },
    CoholdRule {
        held: AuthorityId::FlowWrite,
        acquired: AuthorityId::Maintenance,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::ManagerState,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::ManagerTransaction,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::SocketTopology,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::SocketAssociation,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::SocketDescriptor,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::SocketIo,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::ReceiverClaimV1,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::WaitCoordination,
    },
    CoholdRule {
        held: AuthorityId::ManagerTransaction,
        acquired: AuthorityId::Maintenance,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::SocketAssociation,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::SocketDescriptor,
    },
    CoholdRule {
        held: AuthorityId::SocketAssociation,
        acquired: AuthorityId::SocketDescriptor,
    },
    CoholdRule {
        held: AuthorityId::SocketAssociation,
        acquired: AuthorityId::SocketAssociation,
    },
    CoholdRule {
        held: AuthorityId::SocketAssociation,
        acquired: AuthorityId::WaitCoordination,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::WaitCoordination,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::SocketIo,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::SocketTopology,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::ProtocolTransmit,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::ManagerState,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::SessionControl,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::ProtocolReceive,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::ReceiverClaimV1,
    },
    CoholdRule {
        held: AuthorityId::SocketTopology,
        acquired: AuthorityId::Maintenance,
    },
    CoholdRule {
        held: AuthorityId::ManagerState,
        acquired: AuthorityId::ManagerState,
    },
];
macro_rules! wait_record {
    ($id:ident, $retained:expr, $waker:expr) => {
        WaitRecord {
            id: WaitId::$id,
            retained: $retained,
            bounded: true,
            shutdown_wake: true,
            waker: $waker,
        }
    };
}

pub(crate) const WAIT_RECORDS: &[WaitRecord] = &[
    wait_record!(
        FlowReadersDrain,
        Some(AuthorityId::FlowWrite),
        "flow reader release"
    ),
    wait_record!(
        FifoReservation,
        None,
        "reservation commit, rollback, or cancellation"
    ),
    wait_record!(SupervisorTerminal, None, "thread terminal outcome"),
    wait_record!(StatsFinalMarkers, None, "producer FIFO marker"),
    wait_record!(
        RuntimeStartup,
        None,
        "worker readiness publication or startup failure"
    ),
];
pub(crate) const WAIT_PROTOCOL_RECORDS: &[WaitProtocolRecord] = &[
    WaitProtocolRecord {
        wait: WaitId::FlowReadersDrain,
        owner: TypeIdentity::FlowTopologyV1,
        predicate_read: FunctionIdentity::FlowCloseAndDrain,
        waiter_registration: FunctionIdentity::FlowCloseAndDrain,
        post_registration_recheck: FunctionIdentity::FlowCloseAndDrain,
        notification: FunctionIdentity::FlowReaderRelease,
        cancellation: FunctionIdentity::FlowCloseAndDrain,
        teardown: FunctionIdentity::FlowCloseAndDrain,
        loom_invariant: InvariantId::FlowReaderDrain,
    },
    WaitProtocolRecord {
        wait: WaitId::FifoReservation,
        owner: TypeIdentity::FifoReservationV1,
        predicate_read: FunctionIdentity::ReservationAllocate,
        waiter_registration: FunctionIdentity::ReservationAllocate,
        post_registration_recheck: FunctionIdentity::ReservationAllocate,
        notification: FunctionIdentity::ReservationRelease,
        cancellation: FunctionIdentity::ReservationCancel,
        teardown: FunctionIdentity::ReservationDrop,
        loom_invariant: InvariantId::FifoReservation,
    },
    WaitProtocolRecord {
        wait: WaitId::SupervisorTerminal,
        owner: TypeIdentity::ThreadSupervisorV1,
        predicate_read: FunctionIdentity::WorkerTerminationComplete,
        waiter_registration: FunctionIdentity::SupervisorEnforceDeadline,
        post_registration_recheck: FunctionIdentity::SupervisorEnforceDeadline,
        notification: FunctionIdentity::WorkerTerminationComplete,
        cancellation: FunctionIdentity::ShutdownPublishFatal,
        teardown: FunctionIdentity::SupervisorEnforceDeadline,
        loom_invariant: InvariantId::ThreadOutcomePublication,
    },
    WaitProtocolRecord {
        wait: WaitId::StatsFinalMarkers,
        owner: TypeIdentity::StatsFinalityV1,
        predicate_read: FunctionIdentity::StatsAcknowledge,
        waiter_registration: FunctionIdentity::StatsBeginSealing,
        post_registration_recheck: FunctionIdentity::StatsAcceptNext,
        notification: FunctionIdentity::StatsQueuePublication,
        cancellation: FunctionIdentity::StatsAbandon,
        teardown: FunctionIdentity::StatsFinishSealing,
        loom_invariant: InvariantId::StatsFinality,
    },
    WaitProtocolRecord {
        wait: WaitId::RuntimeStartup,
        owner: TypeIdentity::RuntimeReadinessV1,
        predicate_read: FunctionIdentity::ReadinessAwait,
        waiter_registration: FunctionIdentity::ReadinessAwait,
        post_registration_recheck: FunctionIdentity::ReadinessAwait,
        notification: FunctionIdentity::ReadinessPublish,
        cancellation: FunctionIdentity::ReadinessFail,
        teardown: FunctionIdentity::ReadinessServe,
        loom_invariant: InvariantId::RuntimeReadiness,
    },
];
