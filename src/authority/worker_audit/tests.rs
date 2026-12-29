use super::{
    AuditDirection, AuditSlotPayload, AuditWorkerPayload, AuditWorkerPayloadStore,
    WorkerAuditIdentity, WorkerAuditRegistry,
};
use crate::authority::{AuthorityId, AuthorityInstance, AuthorityMutex, audit};
use std::sync::{Arc, Barrier};
use std::thread;

fn registered(identity: WorkerAuditIdentity) -> AuditWorkerPayloadStore {
    let instance = AuthorityInstance::singleton(AuthorityId::RuntimeSupervisor);
    let payload = AuditWorkerPayloadStore(AuthorityMutex::new(
        AuditWorkerPayload {
            identity: None,
            record: None,
        },
        instance,
    ));
    payload.install_identity(identity).expect("register worker");
    payload
}

#[test]
fn rejected_second_record_cannot_replace_the_first() {
    let identity = WorkerAuditIdentity {
        worker: 4,
        direction: AuditDirection::UpstreamToClient,
    };
    let payload = registered(identity);
    audit::begin_worker(identity);
    let record = audit::seal_worker().expect("first record");
    payload
        .install_record(record)
        .expect("publish first record");
    let mut replacement = record;
    replacement.violation_code = 1;
    assert_eq!(
        payload.install_record(replacement),
        Err("worker audit record was published twice")
    );
    assert_eq!(payload.terminal_record(), Ok(Some(record)));
}

#[test]
fn foreign_worker_or_direction_cannot_fill_registered_slot() {
    let identity = WorkerAuditIdentity {
        worker: 3,
        direction: AuditDirection::ClientToUpstream,
    };
    let payload = registered(identity);
    for foreign in [
        WorkerAuditIdentity {
            worker: 4,
            ..identity
        },
        WorkerAuditIdentity {
            direction: AuditDirection::UpstreamToClient,
            ..identity
        },
    ] {
        audit::begin_worker(foreign);
        let record = audit::seal_worker().expect("foreign record");
        assert_eq!(
            payload.install_record(record),
            Err("worker audit record identity mismatch")
        );
        assert_eq!(payload.terminal_record(), Ok(None));
    }
    audit::begin_worker(identity);
    let record = audit::seal_worker().expect("registered record");
    payload
        .install_record(record)
        .expect("slot remained usable");
    assert_eq!(payload.terminal_record(), Ok(Some(record)));
}

#[test]
fn racing_audit_seals_preserve_only_the_winning_payload() {
    let registry = Arc::new(WorkerAuditRegistry::new(1).expect("registry"));
    let identity = WorkerAuditIdentity {
        worker: 3,
        direction: AuditDirection::ClientToUpstream,
    };
    registry.register(0, identity).expect("register");
    let barrier = Arc::new(Barrier::new(2));
    let publishers = [1, 2].map(|count| {
        let registry = Arc::clone(&registry);
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            if count == 1 {
                registry.begin(0, identity).expect("begin");
            } else {
                // Inject a competing producer without claiming the slot twice.
                audit::begin_worker(identity);
            }
            for _ in 0..count {
                audit::record_pipeline_stage(true, 2);
            }
            barrier.wait();
            (count, registry.seal(0))
        })
    });
    let results = publishers.map(|publisher| publisher.join().expect("publisher"));
    let winner = match results {
        [(count, Ok(())), (_, Err(_))] | [(_, Err(_)), (count, Ok(()))] => count,
        other => panic!("expected exactly one publishing owner, got {other:?}"),
    };
    let records = registry.records().expect("terminal registry");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].identity, identity);
    assert_eq!(records[0].receive_stage_count(), winner);
}
