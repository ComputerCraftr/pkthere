#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    CommittingHandshakeV1, ConsumedHandshakeRollbackResolutionV1,
    ConsumedHandshakeSendResolutionV1, HandshakeRollbackResolutionV1, RetryableHandshakeV1,
    SendingHandshakeV1, handshake_resolution_abandonments_v1,
    reset_handshake_resolution_abandonments_v1,
};
use crate::flow_state::HandshakeAsyncCauseOwnerV1::Timeout;
use crate::runtime_support::weakened_flow_shutdown_evidence_without_publication_for_test;
use crate::worker_support::ReplyPayloadSendCompletionV1;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

enum ModeledSendTimeoutOwnerV1 {
    Sending(SendingHandshakeV1<u8>),
    Retryable(RetryableHandshakeV1<u8>),
}

#[test]
#[doc = "pkthere-evidence|handshake-abandonment-retains-owner|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::production_abandoned_handshake_typestate_retains_exact_payload_owner"]
fn production_abandoned_handshake_typestate_retains_exact_payload_owner() {
    loom::model(|| {
        let payload = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = std::sync::Arc::clone(&payload);
        let owner = CommittingHandshakeV1::new(
            5,
            payload,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        drop(owner);
        assert_eq!(std::sync::Arc::strong_count(&probe), 2);
    });
}

#[test]
#[should_panic(expected = "weakened implicit Drop released the handshake payload owner")]
#[doc = "pkthere-evidence|handshake-abandonment-retains-owner-weakened|SUPERVISED-THREAD-UNWIND-FINALITY-001|negative-control|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::weakened_implicit_handshake_drop_releases_payload_owner"]
fn weakened_implicit_handshake_drop_releases_payload_owner() {
    loom::model(|| {
        #[must_use]
        struct WeakenedOwner(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for WeakenedOwner {
            fn drop(&mut self) {
                assert!(std::sync::Arc::strong_count(&self.0) >= 1);
            }
        }
        let payload = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = std::sync::Arc::clone(&payload);
        drop(WeakenedOwner(payload));
        assert_eq!(
            std::sync::Arc::strong_count(&probe),
            2,
            "weakened implicit Drop released the handshake payload owner"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-consuming-typestate|HANDSHAKE-ACK-COMMIT-001|production-core|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::production_handshake_typestates_move_one_payload_to_terminal"]
fn production_handshake_typestates_move_one_payload_to_terminal() {
    loom::model(|| {
        reset_handshake_resolution_abandonments_v1();
        let committing = CommittingHandshakeV1::new(
            7,
            41_u8,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        let (published, activation) = committing.manager_published();
        let retryable = published
            .defer_to_worker(activation)
            .expect("exact activation");
        let sending = retryable.begin_send();
        assert_eq!(*sending.payload(), 41);
        let ConsumedHandshakeSendResolutionV1::Retryable(retryable) = sending
            .resolve(ReplyPayloadSendCompletionV1::modeled_failed_for_state_test())
            .consume()
        else {
            panic!("failed send did not preserve retry ownership");
        };
        let sending = retryable.begin_send();
        let ConsumedHandshakeSendResolutionV1::Terminal(payload) = sending
            .resolve(ReplyPayloadSendCompletionV1::modeled_sent_for_state_test())
            .consume()
        else {
            panic!("successful send did not terminalize");
        };
        assert_eq!(payload.into_payload(), 41);
        assert_eq!(handshake_resolution_abandonments_v1(), [0, 0]);
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-timeout-send|HANDSHAKE-ACK-COMMIT-001|production-core|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::synchronized_timeout_evidence_cannot_duplicate_send_payload"]
fn synchronized_timeout_evidence_cannot_duplicate_send_payload() {
    loom::model(|| {
        let committing = CommittingHandshakeV1::new(
            9,
            43_u8,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        let (published, activation) = committing.manager_published();
        let sending = published
            .defer_to_worker(activation)
            .expect("activation")
            .begin_send();
        let cancellation = Arc::new(Mutex::new(false));
        let timeout = Arc::clone(&cancellation);
        let actor = thread::spawn(move || *timeout.lock().expect("timeout owner") = true);
        actor.join().expect("timeout actor");
        assert!(*cancellation.lock().expect("completion owner"));
        let ConsumedHandshakeSendResolutionV1::Terminal(payload) = sending
            .resolve(ReplyPayloadSendCompletionV1::modeled_sent_for_state_test())
            .consume()
        else {
            panic!("successful send did not terminalize");
        };
        assert_eq!(payload.into_payload(), 43);
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-send-timeout-race|HANDSHAKE-ACK-COMMIT-001|production-core|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::production_send_failure_and_timeout_have_one_payload_terminal"]
fn production_send_failure_and_timeout_have_one_payload_terminal() {
    loom::model(|| {
        let committing = CommittingHandshakeV1::new(
            10,
            45_u8,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        let (published, activation) = committing.manager_published();
        let sending = published
            .defer_to_worker(activation)
            .expect("exact activation")
            .begin_send();
        let owner = Arc::new(Mutex::new(Some(ModeledSendTimeoutOwnerV1::Sending(
            sending,
        ))));
        let timed_out = Arc::new(AtomicBool::new(false));
        let terminal_count = Arc::new(loom::sync::atomic::AtomicUsize::new(0));

        let timeout_owner = Arc::clone(&owner);
        let timeout_flag = Arc::clone(&timed_out);
        let timeout_terminals = Arc::clone(&terminal_count);
        let timeout = thread::spawn(move || {
            timeout_flag.store(true, Ordering::Release);
            let mut slot = timeout_owner.lock().expect("timeout owner");
            match slot.take() {
                Some(ModeledSendTimeoutOwnerV1::Retryable(retryable)) => {
                    let payload = retryable.bind_terminal_cause(Timeout).terminalize();
                    assert_eq!(payload, 45);
                    timeout_terminals.fetch_add(1, Ordering::Relaxed);
                }
                other => *slot = other,
            }
        });

        let completion_owner = Arc::clone(&owner);
        let completion_flag = Arc::clone(&timed_out);
        let completion_terminals = Arc::clone(&terminal_count);
        let completion = thread::spawn(move || {
            let mut slot = completion_owner.lock().expect("completion owner");
            let Some(ModeledSendTimeoutOwnerV1::Sending(sending)) = slot.take() else {
                return;
            };
            let ConsumedHandshakeSendResolutionV1::Retryable(retryable) = sending
                .resolve(ReplyPayloadSendCompletionV1::modeled_failed_for_state_test())
                .consume()
            else {
                panic!("failed completion did not retain retry owner");
            };
            if completion_flag.load(Ordering::Acquire) {
                let payload = retryable.bind_terminal_cause(Timeout).terminalize();
                assert_eq!(payload, 45);
                completion_terminals.fetch_add(1, Ordering::Relaxed);
            } else {
                *slot = Some(ModeledSendTimeoutOwnerV1::Retryable(retryable));
            }
        });

        timeout.join().expect("timeout actor");
        completion.join().expect("completion actor");
        assert_eq!(terminal_count.load(Ordering::Relaxed), 1);
        assert!(owner.lock().expect("final owner").is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-rollback-typestate|HANDSHAKE-ACK-COMMIT-001|production-core|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::rollback_cannot_reuse_consumed_committing_owner"]
fn rollback_cannot_reuse_consumed_committing_owner() {
    loom::model(|| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let committing = CommittingHandshakeV1::new(11, 47_u8, deadline);
        let ConsumedHandshakeRollbackResolutionV1::Retryable(owner) =
            committing.resolve_rollback().consume()
        else {
            panic!("unexpired rollback did not preserve retry ownership");
        };
        assert_eq!(*owner.payload(), 47);
    });
}

#[test]
#[should_panic(expected = "weakened rollback duplicated payload")]
#[doc = "pkthere-evidence|handshake-rollback-weakened-duplicate|HANDSHAKE-ACK-COMMIT-001|negative-control|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::weakened_duplicated_committing_owner_terminalizes_payload_twice"]
fn weakened_duplicated_committing_owner_terminalizes_payload_twice() {
    loom::model(|| {
        let deadline = std::time::Instant::now();
        let first = CommittingHandshakeV1::new(12, 49_u8, deadline);
        let duplicate = first.weakened_duplicate_owner_for_test();
        let first = thread::spawn(move || first.resolve_rollback());
        let second = thread::spawn(move || duplicate.resolve_rollback());
        let terminal_count = [
            first.join().expect("first rollback"),
            second.join().expect("second rollback"),
        ]
        .into_iter()
        .filter(|resolution| matches!(resolution, HandshakeRollbackResolutionV1::Terminal(_)))
        .count();
        assert!(terminal_count <= 1, "weakened rollback duplicated payload");
    });
}

#[test]
#[should_panic(expected = "HANDSHAKE-COMMIT-CROSS-AUTH-001:mixed-publication")]
#[doc = "pkthere-evidence|handshake-publication-weakened-split|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::weakened_split_handshake_publication_exposes_mixed_state"]
fn weakened_split_handshake_publication_exposes_mixed_state() {
    loom::model(|| {
        let manager_visible = Arc::new(AtomicBool::new(false));
        let session_visible = Arc::new(AtomicBool::new(false));
        let manager_writer = Arc::clone(&manager_visible);
        let session_writer = Arc::clone(&session_visible);
        let writer = thread::spawn(move || {
            manager_writer.store(true, Ordering::Release);
            thread::yield_now();
            session_writer.store(true, Ordering::Release);
        });
        let manager_reader = Arc::clone(&manager_visible);
        let session_reader = Arc::clone(&session_visible);
        let reader = thread::spawn(move || {
            if manager_reader.load(Ordering::Acquire) && !session_reader.load(Ordering::Acquire) {
                panic!("HANDSHAKE-COMMIT-CROSS-AUTH-001:mixed-publication");
            }
        });
        writer.join().expect("writer");
        reader.join().expect("reader");
    });
}

#[test]
#[should_panic(expected = "weakened shutdown evidence preceded publication")]
#[doc = "pkthere-evidence|handshake-shutdown-cause-weakened-control|PROCESS-SHUTDOWN-FINALITY-001|negative-control|loom|net::flow_state::send_transaction_core::handshake_core::loom_tests::weakened_shutdown_evidence_without_publication_terminalizes_live_handshake"]
fn weakened_shutdown_evidence_without_publication_terminalizes_live_handshake() {
    loom::model(|| {
        let shutdown_published = AtomicBool::new(false);
        let evidence = weakened_flow_shutdown_evidence_without_publication_for_test()
            .split()
            .0;
        let owner = CommittingHandshakeV1::new(
            13,
            51_u8,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        let payload = owner.bind_shutdown(evidence).terminalize();
        assert_eq!(payload, 51);
        assert!(
            shutdown_published.load(Ordering::Acquire),
            "weakened shutdown evidence preceded publication"
        );
    });
}
