use crate::allocation_test_support::count_allocations;
use crate::cli::SupportedProtocol::UDP;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::recovery_payload::test_support::retained_completion;
use crate::control_plane::recovery_payload::test_support::retained_retention;
use crate::control_plane::recovery_payload::test_support::retained_task;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::RecoveryInitialSendCompletionV1;
use crate::flow_state::activate_upstream_session;
use crate::net::framing_shim::SessionId;
use crate::net::payload::PayloadEvent;
use std::sync::Arc;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-recovery-payload-boundrecoverycompletionpublication-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-recovery-payload-boundrecoverypayloadsendtask-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-recovery-payload-boundrecoveryretentionpublication-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-hot-control-plane-recovery-payload-boundrecoverypayloadsendtask-cancel-before-submission|invoke"]
fn armed_bound_recovery_completion_drop_is_allocation_free_and_retains_exact_request() {
    super::reset_recovery_completion_publication_abandonments_v1();
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
    let mut worker = bootstrap
        .take_client_worker(0)
        .expect("recovery worker endpoint");
    let probe = Arc::new(());
    let task_probe = Arc::new(());
    let retention_probe = Arc::new(());
    let bound: super::BoundRecoveryCompletionPublicationV1<'_> =
        retained_completion(&mut worker, Arc::clone(&probe));
    assert!(
        bound
            .request
            .as_ref()
            .is_some_and(|request| request.retention_probe.is_some())
    );

    let ((), allocations) = count_allocations(|| drop(bound));
    let task: super::BoundRecoveryPayloadSendTaskV1<'_> =
        retained_task(&mut worker, Arc::clone(&task_probe));
    let ((), task_allocations) = count_allocations(|| drop(task));
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 41);
    let session = SessionId::new(41).expect("test session");
    let now = std::time::Instant::now();
    let event = PayloadEvent::user_payload_plain(UDP, b"cancel-recovery");
    let retention = state.retain_first_upstream_recovery_payload(
        &event,
        None,
        (now, now + std::time::Duration::from_secs(10)),
        RecoveryInitialSendCompletionV1::scripted_failed(session, 7),
    );
    assert!(retention.owns_recovery());
    let task = state
        .take_due_upstream_recovery_payload_send_at_for_test(
            now + std::time::Duration::from_secs(1),
        )
        .expect("recovery task state remains coherent")
        .expect("retained recovery task is immediately due");
    let cancellation_task = super::BoundRecoveryPayloadSendTaskV1 {
        worker: Some(&mut worker),
        task: Some(std::mem::ManuallyDrop::new(task)),
        retention_probe: None,
    };
    let (cancelled, cancellation_allocations) =
        count_allocations(|| cancellation_task.cancel_before_submission().terminalize());
    cancelled.expect("publish exact cancellation completion");
    let retention: super::BoundRecoveryRetentionPublicationV1<'_> =
        retained_retention(worker.retention_mut(), Arc::clone(&retention_probe));
    assert!(
        retention
            .request
            .as_ref()
            .is_some_and(|request| request.retention_probe.is_some())
    );
    let ((), retention_allocations) = count_allocations(|| drop(retention));

    assert_eq!(allocations, 0);
    assert_eq!(task_allocations, 0);
    assert_eq!(cancellation_allocations, 0);
    assert_eq!(retention_allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
    assert_eq!(Arc::strong_count(&task_probe), 2);
    assert_eq!(Arc::strong_count(&retention_probe), 2);
    assert_eq!(super::recovery_completion_publication_abandonments_v1(), 3);
}

#[test]
#[doc = "pkthere-miri|Recovery payload ManuallyDrop terminals transfer each retained request exactly once|pkthere|--bin|pkthere|control_plane::recovery_payload::allocation_tests::recovery_publication_terminals_transfer_each_retained_request_once"]
fn recovery_publication_terminals_transfer_each_retained_request_once() {
    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
    let mut worker = bootstrap
        .take_client_worker(0)
        .expect("recovery worker endpoint");
    let mut control = bootstrap
        .take_control_plane()
        .expect("recovery control endpoint");

    let completion_probe = Arc::new(());
    retained_completion(&mut worker, Arc::clone(&completion_probe))
        .terminalize()
        .expect("publish exact completion request");
    let completion = control.lanes[0]
        .completions
        .try_pop()
        .expect("completion lane remains valid")
        .expect("one exact completion request");
    assert_eq!(Arc::strong_count(&completion_probe), 2);
    drop(completion);
    assert_eq!(Arc::strong_count(&completion_probe), 1);

    let retention_probe = Arc::new(());
    let result =
        retained_retention(worker.retention_mut(), Arc::clone(&retention_probe)).terminalize();
    assert!(matches!(
        result,
        super::RecoveryRetentionPublicationV1::Published
    ));
    let retention = control.lanes[0]
        .retention
        .try_pop()
        .expect("retention lane remains valid")
        .expect("one exact retention request");
    assert_eq!(Arc::strong_count(&retention_probe), 2);
    drop(retention);
    assert_eq!(Arc::strong_count(&retention_probe), 1);

    let super::WorkerRecoveryPayloadV1 {
        retention,
        tasks,
        completions,
        wake: worker_wake,
    } = worker;
    retention.retention.terminal_release();
    tasks.close();
    completions.terminal_release();
    drop(worker_wake);
    let lane = control
        .lanes
        .into_vec()
        .pop()
        .expect("one recovery control lane");
    lane.retention.close();
    lane.tasks.terminal_release();
    lane.completions.close();
    drop(wake);
    drop(wake_consumer);
}

#[test]
#[doc = "pkthere-allocation-supplement|recovery-publication-rejection-v1"]
fn full_recovery_publication_lanes_retain_rejected_owners_without_allocation() {
    super::reset_recovery_completion_publication_abandonments_v1();
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
    let mut worker = bootstrap
        .take_client_worker(0)
        .expect("recovery worker endpoint");

    retained_completion(&mut worker, Arc::new(()))
        .terminalize()
        .expect("fill completion lane");
    let completion_probe = Arc::new(());
    let (completion_result, completion_allocations) = count_allocations(|| {
        retained_completion(&mut worker, Arc::clone(&completion_probe)).terminalize()
    });
    assert!(completion_result.is_err());
    assert_eq!(completion_allocations, 0);
    assert_eq!(Arc::strong_count(&completion_probe), 2);

    assert!(matches!(
        super::test_support::retained_retention(worker.retention_mut(), Arc::new(())).terminalize(),
        super::RecoveryRetentionPublicationV1::Published
    ));
    let retention_probe = Arc::new(());
    let (retention_result, retention_allocations) = count_allocations(|| {
        retained_retention(worker.retention_mut(), Arc::clone(&retention_probe)).terminalize()
    });
    assert!(matches!(
        retention_result,
        super::RecoveryRetentionPublicationV1::Rejected
    ));
    assert_eq!(retention_allocations, 0);
    assert_eq!(Arc::strong_count(&retention_probe), 2);
    assert_eq!(super::recovery_completion_publication_abandonments_v1(), 2);
}
