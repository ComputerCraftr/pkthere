use super::{
    AuditedOperationScope, AuthorityId, AuthorityInstance, AuthorityMutex, AuthorityOnceLock,
    AuthorityScope, OperationId, acquisition_count_for_test, allocation_violation_count_for_test,
    audit, operation_count_for_test, shared_rmw_count_for_test, tags, validate_catalog,
};
use crate::allocation_test_support::count_allocations;
use crate::authority::AtomicProtocolId;
use crate::authority::AuditDirection;
use crate::authority::AuthorityAtomic;
use crate::authority::WorkerAuditRegistry;
use crate::authority::scopes::reset_scope_abandonments_for_test;
use crate::authority::synchronization::reset_authority_mutex_abandonments_for_test;
use crate::authority::worker_audit::RegisteredAuditWorker;
use crate::authority::worker_audit::RunningAuditWorker;
use crate::authority::{
    ATOMIC_PROTOCOL_RECORDS, RECORDS, SHARED_RMW_RECORDS, SharedRmwDisposition,
};
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowTopologyV1;
use crate::net::managed_socket::ManagedSocket;
use crate::net::managed_socket::PreparedWorkerSocketIoOwnerV1;
use std::panic::catch_unwind;

use std::sync::atomic::{AtomicU64, Ordering};

mod worker_observability;
mod worker_record_validation;

#[test]
fn authority_catalog_is_complete_and_acyclic() {
    assert_eq!(validate_catalog(), Ok(()));
}

#[test]
fn constant_time_packet_audit_projection_matches_every_reviewed_fact() {
    for (index, authority) in RECORDS.iter().enumerate() {
        assert_eq!(authority.id as usize, index, "authority ordinal projection");
        for (index, protocol) in ATOMIC_PROTOCOL_RECORDS.iter().enumerate() {
            assert_eq!(protocol.id as usize, index, "protocol ordinal projection");
            let expected = SHARED_RMW_RECORDS.iter().any(|record| {
                record.authority == authority.id
                    && record.protocol == protocol.id
                    && record.stable_path
                    && record.disposition == SharedRmwDisposition::Approved
            });
            let actual = audit::STABLE_RMW_MASKS[index] & (1 << authority.id as usize) != 0;
            assert_eq!(actual, expected, "{:?}/{:?}", authority.id, protocol.id);
        }
    }
}

#[test]
fn audit_counts_wrapper_acquisitions_and_shared_rmws() {
    let acquisitions = acquisition_count_for_test(AuthorityId::Diagnostic);
    let rmws = shared_rmw_count_for_test(AuthorityId::Diagnostic);
    let counter_rmws = shared_rmw_count_for_test(AuthorityId::DiagnosticCounter);
    let mutex = AuthorityMutex::<tags::Diagnostic, _>::new(
        (),
        AuthorityInstance::singleton(AuthorityId::Diagnostic),
    );
    mutex
        .lock()
        .expect("diagnostic authority")
        .terminal_release();
    let counter = AuthorityAtomic::<tags::DiagnosticCounter, AtomicU64>::new_u64(
        0,
        AtomicProtocolId::DiagnosticCounter,
    );
    assert_eq!(
        counter.checked_add(1, Ordering::Relaxed, Ordering::Relaxed),
        Ok(0)
    );
    assert_eq!(
        acquisition_count_for_test(AuthorityId::Diagnostic),
        acquisitions + 1
    );
    assert_eq!(shared_rmw_count_for_test(AuthorityId::Diagnostic), rmws);
    assert_eq!(
        shared_rmw_count_for_test(AuthorityId::DiagnosticCounter),
        counter_rmws + 1
    );
}

#[test]
fn control_plane_rmw_is_not_misclassified_as_a_serving_worker_violation() {
    let generation = AuthorityAtomic::<tags::Activity, AtomicU64>::new_u64(
        0,
        AtomicProtocolId::ActivityPublication,
    );
    assert_eq!(
        generation.checked_add(1, Ordering::AcqRel, Ordering::Acquire),
        Ok(0)
    );
    assert!(
        !audit::failed(),
        "control-plane publication must not inherit serving-worker RMW restrictions"
    );
}

#[test]
fn once_publication_records_only_explicit_initialization_attempts() {
    let before = shared_rmw_count_for_test(AuthorityId::DiagnosticCounter);
    let publication = AuthorityOnceLock::<tags::DiagnosticCounter, u64>::new();
    assert!(publication.set(17).is_ok());
    assert_eq!(publication.get(), Some(&17));
    assert_eq!(publication.set(23), Err(23));
    assert_eq!(
        shared_rmw_count_for_test(AuthorityId::DiagnosticCounter),
        before + 2
    );
}

#[test]
fn stable_flow_and_worker_socket_lanes_use_only_lane_local_ownership_rmws() {
    let flow_rmws = shared_rmw_count_for_test(AuthorityId::FlowRead);
    let coordinator = FlowTopologyV1::with_reader_lanes(1);
    coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("claim the production flow reader lane")
        .release();
    assert_eq!(
        shared_rmw_count_for_test(AuthorityId::FlowRead),
        flow_rmws + 2,
        "a flow read lease must perform only its lane-local claim and release CAS operations"
    );

    let raw = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .expect("create worker-lane socket");
    raw.bind(&socket2::SockAddr::from(std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        0,
    ))))
    .expect("bind worker-lane socket");
    let local = raw
        .local_addr()
        .expect("worker-lane local address")
        .as_socket()
        .expect("worker-lane socket address");
    let socket = ManagedSocket::from_unconnected(
        raw,
        pkthere_socket_policy::v1::PeerVerification::RequirePeerAddr,
        local,
    )
    .expect("construct production managed socket");
    socket
        .configure_worker_io_lanes(1)
        .expect("configure one production worker lane");
    socket
        .bind_authority_identity(pkthere_socket_policy::v1::SocketRole::Listener, 0, 1, false)
        .expect("bind production socket authority identity");
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare the worker-owned descriptor capability")
        .activate();
    socket_io_owner
        .acquire_send_lease()
        .expect("activate the worker-owned descriptor capability")
        .release();
    let socket_rmws = shared_rmw_count_for_test(AuthorityId::SocketIo);
    socket_io_owner
        .acquire_send_lease()
        .expect("claim production worker send lane")
        .release();
    assert_eq!(
        shared_rmw_count_for_test(AuthorityId::SocketIo),
        socket_rmws + 2,
        "a socket I/O lease must perform only its lane-local claim and release CAS operations"
    );
}

#[test]
fn audit_rejects_same_instance_reacquisition() {
    let mutex = AuthorityMutex::<tags::WaitCoordination, _>::new(
        (),
        AuthorityInstance::singleton(AuthorityId::WaitCoordination),
    );
    let first = mutex.lock().expect("first authority");
    assert!(mutex.lock().is_err());
    assert!(audit::failed());
    first.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-synchronization-authoritymutexguard-drop|drop"]
fn authority_mutex_armed_drop_uses_test_local_abandonment_evidence() {
    std::thread::spawn(|| {
        reset_authority_mutex_abandonments_for_test();
        let mutex = AuthorityMutex::<tags::Diagnostic, _>::new(
            (),
            AuthorityInstance::singleton(AuthorityId::Diagnostic),
        );
        let guard: super::AuthorityMutexGuard<'_, tags::Diagnostic, ()> =
            mutex.lock().expect("claim authority mutex");
        let ((), allocations) = count_allocations(|| drop(guard));
        assert_eq!(allocations, 0);
        assert_eq!(
            super::synchronization::authority_mutex_abandonments_for_test(),
            1
        );
    })
    .join()
    .expect("join authority-mutex abandonment actor");
}

#[test]
fn test_try_lock_validates_before_touching_the_raw_mutex() {
    std::thread::spawn(|| {
        let mutex = AuthorityMutex::<tags::WaitCoordination, _>::new(
            (),
            AuthorityInstance::singleton(AuthorityId::WaitCoordination),
        );
        let first = mutex.lock().expect("first authority");
        assert!(matches!(
            mutex.try_lock(),
            Err(super::AuthorityTryLockError::Authority(_))
        ));
        assert!(
            audit::failed(),
            "the test-only probe must not bypass the authority stack"
        );
        first.terminal_release();
    })
    .join()
    .expect("join pre-lock validation test");
}

#[test]
fn diagnostic_reinitialization_validates_before_touching_the_raw_mutex() {
    let protocol = AuthorityScope::<tags::ProtocolTransmit>::enter(AuthorityInstance {
        id: AuthorityId::ProtocolTransmit,
        flow: 41,
        direction: 0,
        kind: 0,
        session: 9,
    })
    .expect("protocol authority");
    let diagnostic = AuthorityMutex::<tags::Diagnostic, _>::new(
        7_u8,
        AuthorityInstance {
            id: AuthorityId::Diagnostic,
            flow: 41,
            direction: 0,
            kind: 0,
            session: 0,
        },
    );
    assert!(matches!(
        diagnostic.try_lock_reinitializing_default(),
        Err(super::AuthorityTryLockError::Authority(
            super::AuthorityError::AcquisitionConflict { .. }
        ))
    ));
    protocol.terminal_release();
}

trait HiddenOperationBoundary {
    fn invoke(&self) -> Result<(), super::AuthorityError>;
}

struct HiddenSocketSend;

impl HiddenOperationBoundary for HiddenSocketSend {
    fn invoke(&self) -> Result<(), super::AuthorityError> {
        hidden_helper_a()
    }
}

fn hidden_helper_a() -> Result<(), super::AuthorityError> {
    hidden_helper_b()
}

fn hidden_helper_b() -> Result<(), super::AuthorityError> {
    AuditedOperationScope::enter(OperationId::SocketSend)
        .map(AuditedOperationScope::terminal_release)
}

fn socket_io_scope() -> super::AuthorityScope<tags::SocketIo> {
    AuthorityScope::<tags::SocketIo>::enter(AuthorityInstance {
        id: AuthorityId::SocketIo,
        flow: 41,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("socket I/O authority")
}

#[test]
fn transitive_trait_helper_cannot_hide_a_forbidden_operation() {
    let manager = AuthorityMutex::<tags::ManagerState, _>::new(
        (),
        AuthorityInstance::singleton(AuthorityId::ManagerState),
    );
    let manager_guard = manager.lock().expect("manager authority");
    assert_eq!(
        HiddenSocketSend.invoke(),
        Err(super::AuthorityError::OperationConflict {
            operation: OperationId::SocketSend,
            held: AuthorityId::ManagerState,
        })
    );
    manager_guard.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|authority-logging-reservation-negative-smoke|AUTHORITY-NEGATIVE-SMOKE-001|negative-control|native|authority::tests::negative_smoke_logging_is_rejected_under_flow_and_manager_authorities"]
fn negative_smoke_logging_is_rejected_under_flow_and_manager_authorities() {
    let flow_read = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
        id: AuthorityId::FlowRead,
        flow: 73,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("flow read authority");
    assert_eq!(
        AuditedOperationScope::enter(OperationId::Logging).map(drop),
        Err(super::AuthorityError::OperationConflict {
            operation: OperationId::Logging,
            held: AuthorityId::FlowRead,
        })
    );
    flow_read.terminal_release();

    let flow_reservation = AuthorityScope::<tags::FlowReservation>::enter(
        AuthorityInstance::singleton(AuthorityId::FlowReservation),
    )
    .expect("flow reservation authority");
    assert_eq!(
        AuditedOperationScope::enter(OperationId::Logging).map(drop),
        Err(super::AuthorityError::OperationConflict {
            operation: OperationId::Logging,
            held: AuthorityId::FlowReservation,
        })
    );
    flow_reservation.terminal_release();

    let manager = AuthorityScope::<tags::ManagerTransaction>::enter(AuthorityInstance::singleton(
        AuthorityId::ManagerTransaction,
    ))
    .expect("manager transaction authority");
    assert_eq!(
        AuditedOperationScope::enter(OperationId::Logging).map(drop),
        Err(super::AuthorityError::OperationConflict {
            operation: OperationId::Logging,
            held: AuthorityId::ManagerTransaction,
        })
    );
    manager.terminal_release();
    assert!(audit::failed());
}

#[test]
fn logging_operation_scope_ends_before_flow_authority_acquisition() {
    let logging = AuditedOperationScope::enter(OperationId::Logging)
        .expect("logging operation may start without a held authority");
    logging.terminal_release();
    let flow_read = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
        id: AuthorityId::FlowRead,
        flow: 74,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("logging operation must end before the next flow authority");
    flow_read.terminal_release();
}

#[test]
fn packet_operation_requires_socket_io_authority() {
    assert_eq!(
        hidden_helper_a(),
        Err(super::AuthorityError::MissingOperationAuthority {
            operation: OperationId::SocketSend,
            required: AuthorityId::SocketIo,
        })
    );
}

#[test]
fn implicit_allocator_scope_rejects_an_authoritative_guard() {
    let mutex = AuthorityMutex::<tags::WaitCoordination, _>::new(
        (),
        AuthorityInstance::singleton(AuthorityId::WaitCoordination),
    );
    let guard = mutex.lock().expect("coordination guard");
    assert!(AuditedOperationScope::enter(OperationId::Allocator).is_err());
    guard.terminal_release();
}

#[test]
fn actual_allocator_boundary_observes_held_authority() {
    std::thread::spawn(|| {
        let before = allocation_violation_count_for_test();
        let mutex = AuthorityMutex::<tags::WaitCoordination, _>::new(
            (),
            AuthorityInstance::singleton(AuthorityId::WaitCoordination),
        );
        let guard = mutex.lock().expect("coordination guard");
        let allocated = Box::new(std::hint::black_box(7_u64));
        std::hint::black_box(&allocated);
        assert!(audit::failed());
        assert_eq!(allocation_violation_count_for_test(), before + 1);
        guard.terminal_release();
    })
    .join()
    .expect("allocator audit thread");
}

#[test]
fn operation_scopes_are_counted_at_the_transitive_boundary() {
    let before = operation_count_for_test(OperationId::SocketSend);
    let socket_io = socket_io_scope();
    hidden_helper_a().expect("socket operation with I/O authority");
    socket_io.terminal_release();
    assert_eq!(
        operation_count_for_test(OperationId::SocketSend),
        before + 1
    );
}

#[test]
fn wake_socket_operations_do_not_claim_packet_io_authority() {
    let send_before = operation_count_for_test(OperationId::WakeSocketSend);
    let receive_before = operation_count_for_test(OperationId::WakeSocketReceive);
    AuditedOperationScope::enter(OperationId::WakeSocketSend)
        .expect("wake send is not packet I/O")
        .terminal_release();
    AuditedOperationScope::enter(OperationId::WakeSocketReceive)
        .expect("wake receive is not packet I/O")
        .terminal_release();
    assert_eq!(
        operation_count_for_test(OperationId::WakeSocketSend),
        send_before + 1
    );
    assert_eq!(
        operation_count_for_test(OperationId::WakeSocketReceive),
        receive_before + 1
    );
}

#[test]
fn audited_operation_scopes_require_lifo_release() {
    std::thread::spawn(|| {
        let mut outer = std::mem::ManuallyDrop::new(
            AuditedOperationScope::enter(OperationId::Formatting).expect("outer operation"),
        );
        let inner =
            AuditedOperationScope::enter(OperationId::JsonSerialization).expect("inner operation");
        // SAFETY: this deliberately violates the audited LIFO protocol in an
        // isolated test thread. ManuallyDrop prevents a second outer drop.
        let outer = unsafe { std::mem::ManuallyDrop::take(&mut outer) };
        outer.terminal_release();
        assert!(
            audit::failed(),
            "out-of-order operation release must fail audit"
        );
        inner.terminal_release();
    })
    .join()
    .expect("join operation-order audit thread");
}

#[test]
fn out_of_order_authority_release_does_not_leave_a_ghost_owner() {
    std::thread::spawn(|| {
        let flow_instance = AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 93,
            direction: 0,
            kind: 0,
            session: 0,
        };
        let mut flow = std::mem::ManuallyDrop::new(
            AuthorityScope::<tags::FlowRead>::enter(flow_instance).expect("flow authority"),
        );
        let socket = AuthorityScope::<tags::SocketIo>::enter(AuthorityInstance {
            id: AuthorityId::SocketIo,
            flow: 93,
            direction: 0,
            kind: 0,
            session: 0,
        })
        .expect("socket authority");
        // SAFETY: this intentionally exercises the audit-only non-LIFO release
        // path. ManuallyDrop prevents a second release of the flow authority.
        let flow = unsafe { std::mem::ManuallyDrop::take(&mut flow) };
        flow.terminal_release();
        assert!(
            audit::failed(),
            "the release-order violation must be retained"
        );
        socket.terminal_release();

        let manager = AuthorityScope::<tags::ManagerTransaction>::enter(
            AuthorityInstance::singleton(AuthorityId::ManagerTransaction),
        )
        .expect("a physically released flow authority must not remain as a ghost owner");
        manager.terminal_release();
    })
    .join()
    .expect("join authority release audit thread");
}

#[test]
fn canonical_send_order_accepts_flow_socket_protocol_and_rejects_inversion() {
    let flow = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
        id: AuthorityId::FlowRead,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("flow authority");
    let socket = AuthorityScope::<tags::SocketIo>::enter(AuthorityInstance {
        id: AuthorityId::SocketIo,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("socket authority after flow");
    let protocol = AuthorityScope::<tags::ProtocolTransmit>::enter(AuthorityInstance {
        id: AuthorityId::ProtocolTransmit,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 11,
    })
    .expect("protocol authority after socket");
    protocol.terminal_release();
    socket.terminal_release();
    flow.terminal_release();

    let protocol = AuthorityScope::<tags::ProtocolTransmit>::enter(AuthorityInstance {
        id: AuthorityId::ProtocolTransmit,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 11,
    })
    .expect("standalone protocol authority");
    assert!(
        AuthorityScope::<tags::SocketIo>::enter(AuthorityInstance {
            id: AuthorityId::SocketIo,
            flow: 7,
            direction: 0,
            kind: 0,
            session: 0,
        })
        .is_err()
    );
    protocol.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|authority-order-negative-smoke|AUTHORITY-NEGATIVE-SMOKE-001|negative-control|native|authority::tests::negative_smoke_reversed_send_order_is_rejected_by_authority_graph"]
fn negative_smoke_reversed_send_order_is_rejected_by_authority_graph() {
    let protocol_instance = AuthorityInstance {
        id: AuthorityId::ProtocolTransmit,
        flow: 71,
        direction: 0,
        kind: 0,
        session: 19,
    };
    let protocol = AuthorityScope::<tags::ProtocolTransmit>::enter(protocol_instance)
        .expect("standalone protocol authority");
    let socket_instance = AuthorityInstance {
        id: AuthorityId::SocketIo,
        flow: 71,
        direction: 0,
        kind: 0,
        session: 0,
    };
    assert!(matches!(
        AuthorityScope::<tags::SocketIo>::enter(socket_instance),
        Err(super::AuthorityError::AcquisitionConflict { held, requested, .. })
            if held == protocol_instance && requested == socket_instance
    ));
    assert!(
        audit::failed(),
        "reversed socket-after-protocol acquisition must trip the audit failure latch"
    );
    protocol.terminal_release();
}

#[test]
fn one_thread_cannot_cohold_two_directional_protocol_instances() {
    let first = AuthorityScope::<tags::ProtocolTransmit>::enter(AuthorityInstance {
        id: AuthorityId::ProtocolTransmit,
        flow: 9,
        direction: 0,
        kind: 0,
        session: 3,
    })
    .expect("first protocol instance");
    assert!(
        AuthorityScope::<tags::ProtocolTransmit>::enter(AuthorityInstance {
            id: AuthorityId::ProtocolTransmit,
            flow: 9,
            direction: 1,
            kind: 0,
            session: 4,
        })
        .is_err()
    );
    first.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|authority-unwind-abandonment|AUTH-UNWIND-001|production-core|native|authority::tests::unwind_retains_the_exact_audit_instance_and_excludes_successor"]
fn unwind_retains_the_exact_audit_instance_and_excludes_successor() {
    std::thread::spawn(|| {
        reset_scope_abandonments_for_test();
        let instance = AuthorityInstance {
            id: AuthorityId::ProtocolTransmit,
            flow: 12,
            direction: 0,
            kind: 0,
            session: 6,
        };
        let outcome = catch_unwind(|| {
            let _scope = AuthorityScope::<tags::ProtocolTransmit>::enter(instance)
                .expect("protocol authority");
            panic!("exercise audited unwind cleanup");
        });
        assert!(outcome.is_err());
        assert_eq!(super::scopes::scope_abandonments_for_test(), [1, 0, 0]);
        assert!(AuthorityScope::<tags::ProtocolTransmit>::enter(instance).is_err());
    })
    .join()
    .expect("audit unwind thread");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-scopes-authorityscope-drop|drop"]
fn armed_authority_scope_drop_allocates_nothing_and_retains_authority() {
    std::thread::spawn(|| {
        reset_scope_abandonments_for_test();
        let instance = AuthorityInstance {
            id: AuthorityId::ProtocolTransmit,
            flow: 13,
            direction: 0,
            kind: 0,
            session: 7,
        };
        let scope: AuthorityScope<tags::ProtocolTransmit> =
            AuthorityScope::enter(instance).expect("protocol authority");
        let ((), allocations) = count_allocations(|| {
            drop(scope);
        });
        assert_eq!(allocations, 0);
        assert_eq!(super::scopes::scope_abandonments_for_test(), [1, 0, 0]);
        assert!(AuthorityScope::<tags::ProtocolTransmit>::enter(instance).is_err());
    })
    .join()
    .expect("join scope allocation actor");
}

#[test]
#[doc = "pkthere-evidence|operation-scope-abandonment|AUTH-UNWIND-001|production-core|native|authority::tests::armed_operation_and_poll_wait_drops_publish_only_fixed_local_evidence"]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-scopes-auditedoperationscope-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-scopes-auditedpollwait-drop|drop"]
fn armed_operation_and_poll_wait_drops_publish_only_fixed_local_evidence() {
    std::thread::spawn(|| {
        reset_scope_abandonments_for_test();

        let operation: AuditedOperationScope =
            AuditedOperationScope::enter(OperationId::DiagnosticRender)
                .expect("enter diagnostic operation");
        let ((), operation_allocations) = count_allocations(|| drop(operation));
        assert_eq!(operation_allocations, 0);
        assert_eq!(super::scopes::scope_abandonments_for_test(), [0, 0, 1]);

        let poll_operation = AuditedOperationScope::enter(OperationId::AllowedShutdownWait)
            .expect("enter shutdown poll operation");
        let poll_wait: super::AuditedPollWait = poll_operation.begin_poll_wait();
        let ((), poll_allocations) = count_allocations(|| drop(poll_wait));
        assert_eq!(poll_allocations, 0);
        assert_eq!(
            super::scopes::scope_abandonments_for_test(),
            [0, 1, 1],
            "the poll guard retains its operation token and emits only its fixed abandonment kind"
        );
    })
    .join()
    .expect("join scope-abandonment actor");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-worker-audit-registeredauditworker-drop|drop"]
fn registered_audit_worker_armed_drop_allocates_nothing_and_retains_slot() {
    std::thread::spawn(|| {
        let registry = WorkerAuditRegistry::new(1).expect("worker audit registry");
        let identity = super::WorkerAuditIdentity {
            worker: 71,
            direction: AuditDirection::ClientToUpstream,
        };
        let registered: RegisteredAuditWorker = registry
            .register(0, identity)
            .expect("register audit owner");
        let ((), allocations) = count_allocations(|| drop(registered));
        assert_eq!(allocations, 0);
        assert!(matches!(
            registry.records(),
            Err("registered worker audit slot was abandoned before terminal publication")
        ));
    })
    .join()
    .expect("join registered-audit allocation actor");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-authority-worker-audit-runningauditworker-drop|drop"]
fn running_audit_worker_armed_drop_allocates_nothing_and_retains_slot() {
    std::thread::spawn(|| {
        let registry = WorkerAuditRegistry::new(1).expect("worker audit registry");
        let identity = super::WorkerAuditIdentity {
            worker: 72,
            direction: AuditDirection::UpstreamToClient,
        };
        let running: RunningAuditWorker = registry
            .register(0, identity)
            .expect("register audit owner")
            .begin()
            .expect("begin audit owner");
        let ((), allocations) = count_allocations(|| drop(running));
        assert_eq!(allocations, 0);
        assert!(matches!(
            registry.records(),
            Err("registered worker audit slot was abandoned before terminal publication")
        ));
    })
    .join()
    .expect("join running-audit allocation actor");
}
