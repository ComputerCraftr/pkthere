use crate::allocation_test_support::count_allocations;
use crate::authority::record_diagnostic_evidence;
use crate::authority::tests::worker_record_validation::{
    record_complete_worker, validate_worker_records,
};
use crate::authority::{
    AuditDirection, AuditedOperationScope, AuthorityError, AuthorityId, AuthorityInstance,
    AuthorityMutex, AuthorityScope, OperationId, WorkerAuditAggregationError,
    WorkerAuditFailureReasonV1, WorkerAuditIdentity, WorkerAuditInvariant, WorkerAuditRegistry,
    WorkerAuditValidationError, audit, tags,
};
use std::sync::Arc;

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|terminal-audit-planned-record-storage|RUNTIME-WORKSPACE-PLAN-001|production-core|native|authority::tests::worker_observability::terminal_audit_aggregation_never_grows_or_allocates_auxiliary_storage"]
#[doc = "pkthere-allocation-supplement|terminal-audit-planned-record-storage"]
fn terminal_audit_aggregation_never_grows_or_allocates_auxiliary_storage() {
    let registry = WorkerAuditRegistry::new(2).expect("worker audit registry");
    let expected = [
        WorkerAuditIdentity {
            worker: 2,
            direction: AuditDirection::ClientToUpstream,
        },
        WorkerAuditIdentity {
            worker: 2,
            direction: AuditDirection::UpstreamToClient,
        },
    ];
    for (slot, identity) in expected.iter().copied().enumerate() {
        let registration = registry
            .register(slot, identity)
            .expect("registered worker");
        std::thread::spawn(move || {
            let worker = registration.begin().expect("worker begins");
            record_complete_worker(identity);
            worker
                .seal_completed_for_test()
                .expect("terminal audit publication");
        })
        .join()
        .expect("terminal worker");
    }
    let mut records = Vec::with_capacity(expected.len());
    let pointer = records.as_ptr();
    let (result, allocations) =
        count_allocations(|| registry.aggregate_into(&expected, &mut records));
    assert_eq!(allocations, 0);
    assert_eq!(result, Ok(()));
    assert_eq!(records.len(), expected.len());
    assert_eq!(records.as_ptr(), pointer);
    assert_eq!(records.capacity(), expected.len());

    let (result, allocations) =
        count_allocations(|| registry.aggregate_into(&expected, &mut records));
    assert_eq!(allocations, 0);
    assert_eq!(
        result,
        Err(WorkerAuditAggregationError::Registry(
            "worker audit aggregation destination is not empty"
        ))
    );
    records.clear();
    let duplicate = [expected[0], expected[0]];
    let (result, allocations) =
        count_allocations(|| registry.aggregate_into(&duplicate, &mut records));
    assert_eq!(allocations, 0);
    assert_eq!(
        result,
        Err(WorkerAuditAggregationError::DuplicateExpectedIdentity(
            expected[0]
        ))
    );

    let mut unavailable = Vec::new();
    let (result, allocations) =
        count_allocations(|| registry.aggregate_into(&expected, &mut unavailable));
    assert_eq!(allocations, 0);
    assert_eq!(unavailable.capacity(), 0);
    assert_eq!(
        result,
        Err(WorkerAuditAggregationError::Registry(
            "planned worker audit record storage is exhausted"
        ))
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-idle-wait-policy|WORKER-IDLE-WAIT-001|production-core|native|authority::tests::worker_observability::serving_worker_allows_readiness_wait_but_rejects_runnable_work_sleep"]
fn serving_worker_allows_readiness_wait_but_rejects_runnable_work_sleep() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 8,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let readiness = AuditedOperationScope::enter(OperationId::AllowedReadinessWait)
            .expect("idle readiness wait without packet authority");
        readiness.begin_poll_wait().terminal_release();
        assert_eq!(
            AuditedOperationScope::enter(OperationId::SleepWithRunnableWork).map(drop),
            Err(AuthorityError::AuditViolation)
        );
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = validate_worker_records(&registry).unwrap_err();
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::OperationUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::SleepWithRunnableWork));
}

#[test]
fn non_main_icmp_worker_rejects_real_mutex_lock_during_serving() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 9,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let mutex = AuthorityMutex::<tags::Maintenance, ()>::new(
            (),
            AuthorityInstance {
                id: AuthorityId::Maintenance,
                flow: 9,
                direction: 1,
                kind: 0,
                session: 1,
            },
        );
        assert_eq!(mutex.lock().map(drop), Err(AuthorityError::AuditViolation));
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = registry.aggregate(&[identity]).unwrap_err();
    let WorkerAuditAggregationError::Worker {
        identity: reported,
        error,
    } = error
    else {
        panic!("wrong worker audit failure: {error:?}");
    };
    assert_eq!(reported, identity);
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::OperationUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::MutexLock));
}

#[test]
fn non_main_icmp_worker_rejects_real_mutex_try_lock_during_serving() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 10,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let mutex = AuthorityMutex::<tags::Maintenance, ()>::new(
            (),
            AuthorityInstance {
                id: AuthorityId::Maintenance,
                flow: 10,
                direction: 1,
                kind: 0,
                session: 1,
            },
        );
        assert_eq!(
            mutex.try_lock().map(drop),
            Err(crate::authority::AuthorityTryLockError::Authority(
                AuthorityError::AuditViolation,
            ))
        );
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = registry.aggregate(&[identity]).unwrap_err();
    let WorkerAuditAggregationError::Worker {
        identity: reported,
        error,
    } = error
    else {
        panic!("wrong worker audit failure: {error:?}");
    };
    assert_eq!(reported, identity);
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::OperationUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::MutexTryLock));
}

#[test]
fn abandoned_registered_or_running_worker_fails_terminal_aggregation() {
    let identity = WorkerAuditIdentity {
        worker: 11,
        direction: AuditDirection::ClientToUpstream,
    };
    let registered = WorkerAuditRegistry::new(1).expect("registered audit registry");
    drop(registered.register(0, identity).expect("register worker"));
    assert_eq!(
        registered.records(),
        Err("registered worker audit slot was abandoned before terminal publication")
    );

    let running = WorkerAuditRegistry::new(1).expect("running audit registry");
    let worker = running
        .register(0, identity)
        .expect("register worker")
        .begin()
        .expect("begin worker");
    drop(worker);
    assert_eq!(
        running.records(),
        Err("registered worker audit slot was abandoned before terminal publication")
    );
}

#[test]
fn non_main_icmp_worker_violation_reaches_final_aggregation_with_exact_identity() {
    assert!(!audit::failed(), "main test thread must start clean");
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 3,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let flow = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 3,
            direction: 1,
            kind: 0,
            session: 91,
        })
        .expect("ICMP flow read authority");
        assert!(AuditedOperationScope::enter(OperationId::Logging).is_err());
        flow.terminal_release();
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("ICMP audit worker");

    assert!(
        !audit::failed(),
        "worker failure must not contaminate main TLS"
    );
    let wrong_identity = WorkerAuditIdentity {
        worker: 4,
        direction: AuditDirection::UpstreamToClient,
    };
    assert_eq!(
        registry.aggregate(&[wrong_identity]),
        Err(crate::authority::WorkerAuditAggregationError::MissingExpectedIdentity(wrong_identity))
    );
    let error = registry
        .aggregate(&[identity])
        .expect_err("worker violation must reach final aggregation");
    assert_eq!(
        error,
        crate::authority::WorkerAuditAggregationError::Worker {
            identity,
            error: WorkerAuditValidationError {
                invariant: WorkerAuditInvariant::WorkerObservabilityIsolation,
                operation: Some(OperationId::Logging),
                allocation_phase: None,
                violation_code: crate::authority::worker_operation_violation_code(
                    WorkerAuditInvariant::WorkerObservabilityIsolation,
                    OperationId::Logging,
                ),
                reason: WorkerAuditFailureReasonV1::AuthorityViolation,
                participation_counts: [1; 6],
            },
        }
    );
}

#[test]
fn non_main_icmp_worker_formatting_is_attributed_exactly() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 5,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        assert!(matches!(
            AuditedOperationScope::enter(OperationId::Formatting),
            Err(crate::authority::AuthorityError::AuditViolation)
        ));
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("ICMP audit worker");

    assert_eq!(
        registry.aggregate(&[identity]),
        Err(crate::authority::WorkerAuditAggregationError::Worker {
            identity,
            error: WorkerAuditValidationError {
                invariant: WorkerAuditInvariant::WorkerObservabilityIsolation,
                operation: Some(OperationId::Formatting),
                allocation_phase: None,
                violation_code: crate::authority::worker_operation_violation_code(
                    WorkerAuditInvariant::WorkerObservabilityIsolation,
                    OperationId::Formatting,
                ),
                reason: WorkerAuditFailureReasonV1::AuthorityViolation,
                participation_counts: [1; 6],
            },
        })
    );
}

#[test]
fn diagnostic_capture_is_bounded_by_receives_not_only_forwarded_packets() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 6,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        audit::record_pipeline_stage(true, 2);
        record_diagnostic_evidence(0, 2, 2 * 2_048);
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("ICMP audit worker");

    registry
        .aggregate(&[identity])
        .expect("a received but non-forwarded packet may still have bounded capture evidence");
}

#[test]
fn generated_control_sends_do_not_require_synthetic_receive_admissions() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 7,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        audit::record_pipeline_stage(true, 6);
        audit::record_pipeline_stage(true, 7);
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("ICMP audit worker");

    registry
        .aggregate(&[identity])
        .expect("a negotiation control send is generated without another ingress admission");
}

#[test]
fn ready_idle_worker_can_publish_clean_terminal_evidence() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 8,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        audit::record_worker_ready(identity);
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("idle audit worker");

    registry
        .aggregate(&[identity])
        .expect("ordinary runtime audit accepts a ready worker with no traffic");
}
