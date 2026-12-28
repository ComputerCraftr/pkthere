use super::{
    CommittingHandshakeV1, ConsumedHandshakeRollbackResolutionV1,
    ConsumedHandshakeSendResolutionV1, HandshakeActivationLeaseV1,
    HandshakeRetryPreparationResolutionV1, HandshakeRetryPreparationV1,
    HandshakeRollbackResolutionV1, HandshakeSendResolutionV1, HandshakeTerminalCauseV1,
    ManagerPublishedHandshakeV1, PreparedHandshakeRetryV1, RetryableHandshakeV1,
    SendingHandshakeV1, TerminalHandshakeSendV1, TerminalizedHandshakeV1,
    handshake_resolution_abandonments_v1, manager_identity_for_test,
    reset_handshake_resolution_abandonments_v1, retained_ref,
};
use crate::allocation_test_support::count_allocations;
use crate::flow_state::HandshakeAsyncCauseOwnerV1::Reset;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::worker_support::ReplyPayloadSendCompletionV1;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn committing(payload: Arc<()>) -> CommittingHandshakeV1<Arc<()>> {
    CommittingHandshakeV1::new(37, payload, Instant::now() + Duration::from_secs(4))
}

fn retryable(payload: Arc<()>) -> RetryableHandshakeV1<Arc<()>> {
    let (published, activation) = committing(payload).manager_published();
    published
        .defer_to_worker(activation)
        .expect("the production transition minted matching publication authority")
}

fn control() -> ControlSendV1 {
    let now = Instant::now();
    ControlSendV1::new(37, now, now + Duration::from_secs(4))
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-committinghandshake-drop|drop"]
fn committing_handshake_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let owner: CommittingHandshakeV1<Arc<()>> = committing(Arc::clone(&probe));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-handshakeactivationlease-drop|drop"]
fn activation_lease_armed_drop_is_allocation_free_and_retains_publication_authority() {
    let probe = Arc::new(());
    let (published, activation): (
        ManagerPublishedHandshakeV1<Arc<()>>,
        HandshakeActivationLeaseV1,
    ) = committing(Arc::clone(&probe)).manager_published();
    let ((), allocations) = count_allocations(|| drop(activation));
    assert_eq!(allocations, 0);
    assert_eq!(manager_identity_for_test(&published), 37);
    assert!(Arc::ptr_eq(published.payload(), &probe));
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-managerpublishedhandshake-drop|drop"]
fn manager_published_handshake_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let (owner, activation): (
        ManagerPublishedHandshakeV1<Arc<()>>,
        HandshakeActivationLeaseV1,
    ) = committing(Arc::clone(&probe)).manager_published();
    activation.abandon_fatally();
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-retryablehandshake-drop|drop"]
fn retryable_handshake_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let owner: RetryableHandshakeV1<Arc<()>> = retryable(Arc::clone(&probe));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-sendinghandshake-drop|drop"]
fn sending_handshake_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let owner: SendingHandshakeV1<Arc<()>> = retryable(Arc::clone(&probe)).begin_send();
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-handshakeretrypreparation-drop|drop"]
fn retry_preparation_armed_drop_is_allocation_free_and_retains_both_owners() {
    let probe = Arc::new(());
    let owner: HandshakeRetryPreparationV1<Arc<()>> =
        retryable(Arc::clone(&probe)).bind_control(control());
    assert!(
        retained_ref(&owner.control, "test preparation lost control storage")
            .reserved_bitmap_words_for_test()
            > 0,
    );
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-preparedhandshakeretry-drop|drop"]
fn prepared_retry_armed_drop_is_allocation_free_and_retains_both_owners() {
    let probe = Arc::new(());
    let HandshakeRetryPreparationResolutionV1::Prepared(owner):
        HandshakeRetryPreparationResolutionV1<Arc<()>> = retryable(Arc::clone(&probe))
        .bind_control(control())
        .prepare()
    else {
        panic!("fresh production control storage did not prepare one retry");
    };
    let owner: PreparedHandshakeRetryV1<Arc<()>> = owner;
    assert!(
        retained_ref(&owner.control, "test prepared retry lost control storage")
            .reserved_bitmap_words_for_test()
            > 0,
    );
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-handshakerollbackresolution-drop|drop"]
fn rollback_resolution_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let owner: HandshakeRollbackResolutionV1<Arc<()>> =
        committing(Arc::clone(&probe)).resolve_cancellation(Reset);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-terminalizedhandshake-drop|drop"]
fn terminalized_handshake_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let ConsumedHandshakeRollbackResolutionV1::Terminal(owner):
        ConsumedHandshakeRollbackResolutionV1<Arc<()>> = committing(Arc::clone(&probe))
        .resolve_cancellation(Reset)
        .consume()
    else {
        panic!("bound cancellation did not produce terminal payload custody");
    };
    let owner: TerminalizedHandshakeV1<Arc<()>> = owner;
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-handshakesendresolution-drop|drop"]
fn send_resolution_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let owner: HandshakeSendResolutionV1<Arc<()>> = retryable(Arc::clone(&probe))
        .begin_send()
        .resolve(ReplyPayloadSendCompletionV1::modeled_failed_for_state_test());
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-handshake-commit-core-terminalhandshakesend-drop|drop"]
fn terminal_send_armed_drop_is_allocation_free_and_retains_payload() {
    let probe = Arc::new(());
    let ConsumedHandshakeSendResolutionV1::Terminal(owner): ConsumedHandshakeSendResolutionV1<
        Arc<()>,
    > = retryable(Arc::clone(&probe))
        .begin_send()
        .resolve(ReplyPayloadSendCompletionV1::modeled_sent_for_state_test())
        .consume()
    else {
        panic!("submitted send did not produce terminal payload custody");
    };
    let owner: TerminalHandshakeSendV1<Arc<()>> = owner;
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&probe), 2);
}

#[test]
#[doc = "pkthere-miri|Handshake ManuallyDrop typestates transfer exact payload custody|pkthere|--bin|pkthere|net::flow_state::send_transaction_core::handshake_core::allocation_tests::handshake_typestates_extract_each_retained_owner_exactly_once"]
fn handshake_typestates_extract_each_retained_owner_exactly_once() {
    reset_handshake_resolution_abandonments_v1();
    let retry_probe = Arc::new(());
    let HandshakeRetryPreparationResolutionV1::Prepared(prepared) =
        retryable(Arc::clone(&retry_probe))
            .bind_control(control())
            .prepare()
    else {
        panic!("fresh control storage did not prepare the exact retry owner");
    };
    let (payload, control) = prepared.into_pending_parts();
    assert!(Arc::ptr_eq(&payload, &retry_probe));
    drop(payload);
    drop(control);
    assert_eq!(Arc::strong_count(&retry_probe), 1);

    let send_probe = Arc::new(());
    let ConsumedHandshakeSendResolutionV1::Terminal(terminal) = retryable(Arc::clone(&send_probe))
        .begin_send()
        .resolve(ReplyPayloadSendCompletionV1::modeled_sent_for_state_test())
        .consume()
    else {
        panic!("successful send did not own terminal payload custody");
    };
    drop(terminal.into_payload());
    assert_eq!(Arc::strong_count(&send_probe), 1);

    let rollback_probe = Arc::new(());
    let ConsumedHandshakeRollbackResolutionV1::Terminal(terminal) =
        committing(Arc::clone(&rollback_probe))
            .resolve_cancellation(Reset)
            .consume()
    else {
        panic!("reset cancellation did not own terminal payload custody");
    };
    let (payload, cause) = terminal.into_parts();
    assert_eq!(cause, HandshakeTerminalCauseV1::Reset);
    drop(payload);
    assert_eq!(Arc::strong_count(&rollback_probe), 1);
    assert_eq!(
        handshake_resolution_abandonments_v1(),
        [0, 0],
        "normal consuming send/rollback transitions must not report abandonment"
    );
}
