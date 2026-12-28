use crate::authority::{
    AtomicProtocolId, AuditDirection, AuditedOperationScope, AuthorityAtomic, AuthorityError,
    AuthorityId, AuthorityInstance, AuthorityScope, OperationId, WorkerAuditAggregationError,
    WorkerAuditFailureReasonV1, WorkerAuditIdentity, WorkerAuditInvariant, WorkerAuditRegistry,
    WorkerAuditValidationError, audit, tags,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn record_complete_worker(identity: WorkerAuditIdentity) {
    let c2u = identity.direction == AuditDirection::ClientToUpstream;
    audit::record_worker_ready(identity);
    audit::record_packet_admission(c2u);
    for stage in [2, 3, 6, 7] {
        audit::record_pipeline_stage(c2u, stage);
    }
    audit::record_forwarded_packet(c2u);
}

pub(super) fn validate_worker_records(
    registry: &WorkerAuditRegistry,
) -> Result<(), WorkerAuditValidationError> {
    registry
        .records()
        .expect("worker records must reach terminal publication")
        .iter()
        .try_for_each(|record| record.validate())
}

#[test]
fn participation_failures_preserve_exact_inequality_and_terminal_counts() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 3,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("exact worker");
    std::thread::spawn(move || {
        let worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        worker.seal_completed_for_test().expect("exact terminal");
    })
    .join()
    .expect("actual worker record");
    let baseline = registry.records().expect("completed records")[0];
    baseline.validate().expect("valid baseline");
    let cases = [
        (
            WorkerAuditFailureReasonV1::ReadinessCount,
            [2, 1, 1, 1, 1, 1],
        ),
        (
            WorkerAuditFailureReasonV1::ForwardedExceedsCompleted,
            [1, 1, 1, 1, 1, 2],
        ),
        (
            WorkerAuditFailureReasonV1::CompletedExceedsSend,
            [1, 1, 1, 1, 2, 1],
        ),
        (
            WorkerAuditFailureReasonV1::AdmissionExceedsReceive,
            [1, 1, 2, 1, 1, 1],
        ),
    ];
    for (reason, counts) in cases {
        let mut observation = baseline;
        observation.ready_count = counts[0];
        observation.pipeline_stages[2] = counts[1];
        observation.admission_count = counts[2];
        observation.pipeline_stages[6] = counts[3];
        observation.pipeline_stages[7] = counts[4];
        observation.packet_count = counts[5];
        let error = observation
            .validate()
            .expect_err("each violated predicate must fail");
        assert_eq!(error.invariant, WorkerAuditInvariant::PipelineParticipation);
        assert_eq!(error.reason, reason);
        assert_eq!(error.participation_counts, counts);
        assert_eq!(
            WorkerAuditFailureReasonV1::from_wire(reason as u64),
            Some(reason)
        );
        assert!(error.to_string().contains(reason.description()));
    }
}

#[test]
fn every_registered_worker_seals_an_exact_directional_record() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 4,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let records = registry.records().expect("terminal worker records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].identity, identity);
    assert_eq!(records[0].receive_stage_count(), 1);
    assert_eq!(records[0].send_stage_count(), 1);
    assert_eq!(records[0].completed_packet_count(), 1);
    assert_eq!(records[0].forbidden_authority_acquisition_count(), 0);
    assert_eq!(records[0].forbidden_shared_rmw_count(), 0);
}

#[test]
fn non_main_worker_allocation_under_packet_authority_fails_aggregation() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 2,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let authority = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 2,
            direction: 0,
            kind: 0,
            session: 0,
        })
        .expect("flow read authority");
        let allocated = Vec::<u8>::with_capacity(16);
        drop(allocated);
        authority.terminal_release();
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    assert_eq!(
        validate_worker_records(&registry).unwrap_err().invariant,
        WorkerAuditInvariant::AllocationUnderAuthority
    );
}

#[test]
fn non_main_worker_rejects_uncataloged_atomic_ordering() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 5,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let counter = AuthorityAtomic::<tags::DiagnosticCounter, AtomicU64>::new_u64(
            0,
            AtomicProtocolId::DiagnosticCounter,
        );
        assert_eq!(
            counter.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst),
            Ok(0)
        );
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    assert_eq!(
        validate_worker_records(&registry).unwrap_err().invariant,
        WorkerAuditInvariant::AuditProtocol
    );
}

#[test]
fn non_main_worker_rejects_atomic_protocol_from_another_authority() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 7,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let counter = AuthorityAtomic::<tags::DiagnosticCounter, AtomicU64>::new_u64(
            0,
            AtomicProtocolId::ShutdownPublication,
        );
        assert_eq!(counter.load(Ordering::Acquire), 0);
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    assert_eq!(
        validate_worker_records(&registry).unwrap_err().invariant,
        WorkerAuditInvariant::AuditProtocol
    );
}

#[test]
fn non_main_worker_payload_copy_under_packet_authority_fails_aggregation() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 6,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let authority = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 6,
            direction: 0,
            kind: 0,
            session: 0,
        })
        .expect("flow read authority");
        audit::record_payload_copy();
        authority.terminal_release();
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    assert_eq!(
        validate_worker_records(&registry).unwrap_err().invariant,
        WorkerAuditInvariant::PayloadCopyUnderAuthority
    );
}

#[test]
fn non_main_worker_refcount_upgrade_under_packet_authority_fails_exactly() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 7,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let authority = AuthorityScope::<tags::FlowRead>::enter(AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 7,
            direction: 1,
            kind: 0,
            session: 0,
        })
        .expect("flow read authority");
        assert_eq!(
            AuditedOperationScope::enter(OperationId::RefcountUpgrade).map(drop),
            Err(AuthorityError::AuditViolation)
        );
        authority.terminal_release();
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = validate_worker_records(&registry).unwrap_err();
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::RefcountUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::RefcountUpgrade));
}

#[test]
fn non_main_serving_worker_rejects_refcount_even_without_packet_authority() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 10,
        direction: AuditDirection::ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        assert_eq!(
            AuditedOperationScope::enter(OperationId::RefcountClone).map(drop),
            Err(AuthorityError::AuditViolation)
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
        WorkerAuditInvariant::RefcountUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::RefcountClone));
}

#[test]
fn non_main_serving_worker_rejects_refcount_decrement_even_without_packet_authority() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 12,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        assert_eq!(
            AuditedOperationScope::enter(OperationId::RefcountDecrement).map(drop),
            Err(AuthorityError::AuditViolation)
        );
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = validate_worker_records(&registry).unwrap_err();
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::RefcountUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::RefcountDecrement));
}

#[test]
fn non_main_serving_worker_rejects_refcount_under_session_control() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 7,
        direction: AuditDirection::UpstreamToClient,
    };
    let registration = registry.register(0, identity).expect("register worker");
    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        record_complete_worker(identity);
        let authority = AuthorityScope::<tags::SessionControl>::enter(
            AuthorityInstance::singleton(AuthorityId::SessionControl),
        )
        .expect("session-control authority");
        assert_eq!(
            AuditedOperationScope::enter(OperationId::RefcountClone).map(drop),
            Err(AuthorityError::AuditViolation)
        );
        authority.terminal_release();
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");
    let error = validate_worker_records(&registry).unwrap_err();
    assert_eq!(
        error.invariant,
        WorkerAuditInvariant::RefcountUnderAuthority
    );
    assert_eq!(error.operation, Some(OperationId::RefcountClone));
}
