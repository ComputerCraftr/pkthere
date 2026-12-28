#[cfg(not(loom))]
use super::BoundReplyPayloadCompletionV1;
use super::BoundReplyPayloadTaskV1;
#[cfg(loom)]
use super::ReplyPayloadBackendSourceV1;
use crate::allocation_test_support::count_allocations;
use crate::control_plane::ModeledControlReplyPayloadsV1;
use crate::control_plane::PendingControlWakeConsumerV1;
use crate::control_plane::WorkerReplyPayloadV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::reply_payload_lanes_v1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::reply_payload_task_for_test as reply_payload_task;
#[cfg(loom)]
use crate::worker_support::ModeledSyncSocketBackendV1;

#[cfg(not(loom))]
static ABANDONMENT_TEST_LOCK_V1: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(not(loom))]
fn worker_reply_payload() -> WorkerReplyPayloadV1 {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut lanes =
        reply_payload_lanes_v1(1, &wake).expect("reply-payload lanes must be preallocated");
    lanes.take_worker(0).expect("worker lane owner")
}

#[cfg(not(loom))]
fn reply_payload_normal_owners() -> (
    WorkerReplyPayloadV1,
    ModeledControlReplyPayloadsV1,
    PendingControlWakeConsumerV1,
) {
    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut lanes =
        reply_payload_lanes_v1(1, &wake).expect("reply-payload lanes must be preallocated");
    let worker = lanes.take_worker(0).expect("worker lane owner");
    let control = lanes
        .take_control_plane()
        .expect("control reply-payload owner");
    (worker, control, wake_consumer)
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
fn reply_payload_model_owners() -> (WorkerReplyPayloadV1, ModeledControlReplyPayloadsV1) {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut lanes =
        reply_payload_lanes_v1(1, &wake).expect("reply-payload lanes must be preallocated");
    let worker = lanes.take_worker(0).expect("worker lane owner");
    let control = lanes
        .take_control_plane()
        .expect("control reply-payload owner");
    (worker, control)
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-handshake-payload-boundreplypayloadtask-drop|drop"]
fn armed_bound_reply_payload_task_drop_is_fixed_and_allocation_free() {
    let _test_lock = ABANDONMENT_TEST_LOCK_V1
        .lock()
        .expect("reply-payload abandonment test lock");
    super::reset_reply_payload_abandonments_v1();
    let flow = FlowRuntimeStateV1::new();
    let task = reply_payload_task(&flow, 91_001);
    let mut publisher = worker_reply_payload();
    let bound: BoundReplyPayloadTaskV1<'_> =
        BoundReplyPayloadTaskV1::bind_lane_task(&mut publisher, task);

    let ((), allocations) = count_allocations(|| drop(bound));

    assert_eq!(allocations, 0);
    assert_eq!(super::reply_payload_abandonments_v1(), [1, 0]);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-handshake-payload-boundreplypayloadcompletion-drop|drop"]
fn armed_bound_reply_payload_completion_drop_is_fixed_and_allocation_free() {
    let _test_lock = ABANDONMENT_TEST_LOCK_V1
        .lock()
        .expect("reply-payload abandonment test lock");
    super::reset_reply_payload_abandonments_v1();
    let flow = FlowRuntimeStateV1::new();
    let task = reply_payload_task(&flow, 91_002);
    let mut publisher = worker_reply_payload();
    let bound: BoundReplyPayloadCompletionV1<'_> =
        BoundReplyPayloadTaskV1::bind_lane_task(&mut publisher, task)
            .bind_failed_completion_for_test();

    let ((), allocations) = count_allocations(|| drop(bound));

    assert_eq!(allocations, 0);
    assert_eq!(super::reply_payload_abandonments_v1(), [0, 1]);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|reply-payload-bound-normal-terminal-v1"]
#[doc = "pkthere-miri|Reply-payload completion ManuallyDrop custody transfers the exact task and sealed backend result once through its zero-argument terminal|pkthere|--bin|pkthere|net::flow_state::send_transaction_core::handshake_payload::allocation_tests::bound_reply_payload_normal_terminal_is_allocation_free_and_exact"]
fn bound_reply_payload_normal_terminal_is_allocation_free_and_exact() {
    let _test_lock = ABANDONMENT_TEST_LOCK_V1
        .lock()
        .expect("reply-payload abandonment test lock");
    super::reset_reply_payload_abandonments_v1();
    let flow = FlowRuntimeStateV1::new();
    let task = reply_payload_task(&flow, 91_003);
    let (mut publisher, control, wake_consumer) = reply_payload_normal_owners();
    let bound = BoundReplyPayloadTaskV1::bind_lane_task(&mut publisher, task)
        .bind_submitted_completion_for_test();

    let (result, allocations) = count_allocations(|| bound.terminalize());

    assert_eq!(allocations, 0);
    assert!(result.is_ok());
    publisher.finish_for_model();
    let completed = control
        .take_one_completion_and_finish_for_model()
        .expect("exact bound completion");
    let (resolution, recovery) = completed
        .terminalize_control_plane()
        .expect("complete exact reply payload");
    assert!(recovery.is_none());
    resolution
        .into_terminal_payload()
        .expect("submitted reply returns the exact packet owner")
        .finish();
    drop(wake_consumer);
    assert_eq!(super::reply_payload_abandonments_v1(), [0, 0]);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|rejected-recovery-reply-retention-v1"]
fn controlled_rejected_recovery_completion_keeps_retryable_reply_owner() {
    let _test_lock = ABANDONMENT_TEST_LOCK_V1.lock().unwrap();
    super::reset_reply_payload_abandonments_v1();
    let flow = FlowRuntimeStateV1::new();
    let task = reply_payload_task(&flow, 91_006);
    let (mut publisher, control, wake_consumer) = reply_payload_normal_owners();
    // This is a controlled initial state for the reply terminal core. The
    // proxy/publication rejection itself needs separate integration coverage.
    let bound = BoundReplyPayloadCompletionV1 {
        owner: Some(std::mem::ManuallyDrop::new(
            BoundReplyPayloadTaskV1::bind_lane_task(&mut publisher, task),
        )),
        completion: Some(std::mem::ManuallyDrop::new(
            super::ReplyPayloadSendCompletionV1 {
                terminal: super::ReplyPayloadSendTerminalV1::TransferredToRecovery,
            },
        )),
    };
    let (result, allocations) = count_allocations(|| bound.terminalize_recovery_rejection());
    assert_eq!(allocations, 0);
    result.expect("rejected recovery must publish one reply completion");
    publisher.finish_for_model();
    let completed = control
        .take_one_completion_and_finish_for_model()
        .expect("reply completion");
    let (resolution, recovery) = completed
        .terminalize_control_plane()
        .expect("resolve exact task");
    assert_eq!(
        resolution.disposition(),
        crate::flow_state::ReplyPayloadDisposition::FailedRetryable
    );
    assert!(resolution.into_terminal_payload().is_none());
    assert!(recovery.is_none());
    if let Some(reset) = flow.reset() {
        reset.confirm();
    }
    drop(wake_consumer);
    assert_eq!(super::reply_payload_abandonments_v1(), [0, 0]);
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|reply-payload-bound-terminal|WORKER-PACKET-FINALITY-001|production-core|loom|net::flow_state::send_transaction_core::handshake_payload::allocation_tests::production_reply_payload_completion_consumes_its_bound_task_once"]
fn production_reply_payload_completion_consumes_its_bound_task_once() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let flow = FlowRuntimeStateV1::new();
                let task = reply_payload_task(&flow, 91_004);
                let (mut publisher, control) = reply_payload_model_owners();
                let mut backend = ModeledSyncSocketBackendV1::new();
                let (send, close) = backend.into_owners();
                close.close();
                let bound = send
                    .bind_send()
                    .execute()
                    .bind_reply_payload_task(BoundReplyPayloadTaskV1::bind_lane_task(
                        &mut publisher,
                        task,
                    ))
                    .completion;
                assert!(bound.terminalize().is_ok());
                publisher.finish_for_model();
                let completed = control
                    .take_one_completion_and_finish_for_model()
                    .expect("exact bound completion");
                let (resolution, recovery) = completed
                    .terminalize_control_plane()
                    .expect("complete exact reply payload");
                drop((resolution, recovery));
            })
            .expect("spawn reply-payload terminal actor")
            .join()
            .expect("join reply-payload terminal actor");
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "weakened caller fabricated reply-payload submission")]
#[doc = "pkthere-evidence|reply-payload-caller-result-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|net::flow_state::send_transaction_core::handshake_payload::allocation_tests::weakened_caller_provided_reply_result_can_terminalize_without_backend_evidence"]
fn weakened_caller_provided_reply_result_can_terminalize_without_backend_evidence() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let flow = FlowRuntimeStateV1::new();
                let task = reply_payload_task(&flow, 91_005);
                let result = super::resolve_reply_payload_for_test(task, true);
                if result.is_ok() {
                    panic!("weakened caller fabricated reply-payload submission");
                }
            })
            .expect("spawn weakened reply-result actor")
            .join()
            .unwrap_or_else(|_| panic!("weakened caller fabricated reply-payload submission"));
    });
}
