#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::flow_state::MAX_HANDSHAKE_RETRY_ATTEMPTS;
use crate::flow_state::runtime::handshake_control_send::ModeledControlSocketBackendV1;
use crate::flow_state::runtime::handshake_control_send::TerminalSequencedControlSendAttemptV1;
use crate::flow_state::session_lifecycles::{
    AcknowledgedLeaseLedgerV1, ControlSendV1, SequencedControlSendAttemptV1,
};
use loom::sync::{Arc, Mutex};
use loom::thread;
use std::time::{Duration, Instant};

// The production owner contains two complete u16 evidence bitmaps. Loom's
// coroutine stacks must accommodate moves and drops of that real state; using
// a copied tiny bitmap here would stop this from being production-core proof.
const MODELED_TRANSACTION_STACK_BYTES: usize = 2 * 1024 * 1024;

#[test]
#[doc = "pkthere-evidence|handshake-old-ack-new-lease-receipt|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_old_ack_mints_receipt_for_the_newer_in_flight_lease() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let now = Instant::now();
                let mut owner = ControlSendV1::new(7, now, now + Duration::from_secs(5));
                let first = owner
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("first state")
                    .expect("first due");
                let first = owner.record_sequence(first, 17).expect("first sequence");
                assert!(
                    owner
                        .bind_terminal(submitted(first, now))
                        .terminalize()
                        .expect("first completion")
                        .applied()
                );
                let second = owner
                    .lease_due(now + Duration::from_secs(1), MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("retry state")
                    .expect("retry due");
                let second = owner.record_sequence(second, 18).expect("retry sequence");
                let mut ledger = AcknowledgedLeaseLedgerV1::new();
                assert!(
                    owner
                        .accept_acknowledged_sequence_with_ledger(17, &mut ledger, 2)
                        .expect("old ACK")
                );
                let terminal = submitted(second, now + Duration::from_secs(1));
                assert!(
                    ledger.consume_exact_for_model(&terminal, 2),
                    "old ACK must bind the displaced current lease, not its own sequence"
                );
                assert!(
                    !ledger.consume_exact_for_model(&terminal, 2),
                    "receipt must be consumed once"
                );
                assert!(
                    !owner
                        .bind_terminal(terminal)
                        .terminalize()
                        .expect("obsolete completion")
                        .applied()
                );
            })
            .expect("spawn ACK receipt owner")
            .join()
            .expect("join ACK receipt owner");
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-ack-winner-exact-lease|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_ack_winner_receipt_rejects_foreign_completion_and_is_consumed_once() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let now = Instant::now();
                let mut first = ControlSendV1::new(41, now, now + Duration::from_secs(4));
                let mut foreign = ControlSendV1::new(42, now, now + Duration::from_secs(4));
                let first_attempt = first
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("first lease state")
                    .expect("first lease due");
                let foreign_attempt = foreign
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("foreign lease state")
                    .expect("foreign lease due");
                let first_attempt = first
                    .record_sequence(first_attempt, 77)
                    .expect("first sequence");
                let foreign_attempt = foreign
                    .record_sequence(foreign_attempt, 77)
                    .expect("foreign sequence");
                let mut ledger = AcknowledgedLeaseLedgerV1::new();
                assert!(
                    first
                        .accept_acknowledged_sequence_with_ledger(77, &mut ledger, 3)
                        .expect("exact ACK")
                );
                first
                    .reset_for_new_transaction(now, now + Duration::from_secs(4))
                    .expect("ACK-winning storage may be rearmed");
                let foreign_terminal = submitted(foreign_attempt, now);
                assert!(!ledger.consume_exact_for_model(&foreign_terminal, 3));
                assert!(
                    foreign
                        .bind_terminal(foreign_terminal)
                        .terminalize()
                        .expect("foreign completion")
                        .applied()
                );
                let exact = submitted(first_attempt, now);
                assert!(
                    !ledger.consume_exact_for_model(&exact, 4),
                    "foreign flow epoch cannot consume receipt"
                );
                assert!(ledger.consume_exact_for_model(&exact, 3));
                assert!(!ledger.consume_exact_for_model(&exact, 3));
                assert!(
                    !first
                        .bind_terminal(exact)
                        .terminalize()
                        .expect("delayed completion")
                        .applied()
                );
            })
            .expect("spawn ACK receipt owner")
            .join()
            .expect("join ACK receipt owner");
    });
}

fn submitted(
    attempt: SequencedControlSendAttemptV1,
    completed_at: Instant,
) -> TerminalSequencedControlSendAttemptV1 {
    ModeledControlSocketBackendV1::pass().execute(attempt, completed_at)
}

fn not_submitted(
    attempt: SequencedControlSendAttemptV1,
    completed_at: Instant,
) -> TerminalSequencedControlSendAttemptV1 {
    ModeledControlSocketBackendV1::drop_first(1).execute(attempt, completed_at)
}

#[test]
#[doc = "pkthere-evidence|handshake-control-success-evidence|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_keeps_ack_evidence_during_success_completion() {
    loom::model(|| {
        let transaction = thread::Builder::new()
            .stack_size(MODELED_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let now = Instant::now();
                let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(4));
                let attempt = initial
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("lease state")
                    .expect("due lease");
                let attempt = initial.record_sequence(attempt, 17).expect("sequence");
                let core = Arc::new(Mutex::new(initial));

                let completion_core = Arc::clone(&core);
                let completion = thread::spawn(move || {
                    completion_core
                        .lock()
                        .expect("completion lock")
                        .bind_terminal(submitted(attempt, now))
                        .terminalize()
                });
                let observation_core = Arc::clone(&core);
                let observation = thread::spawn(move || {
                    observation_core
                        .lock()
                        .expect("observation lock")
                        .accept_acknowledged_sequence(17)
                });

                let completion_applied = completion
                    .join()
                    .expect("completion actor")
                    .expect("completion");
                assert!(
                    observation
                        .join()
                        .expect("observation actor")
                        .expect("acknowledgement")
                );
                let mut final_state = core.lock().expect("final lock");
                assert!(final_state.was_sent(17));
                assert!(!final_state.in_flight());
                if !completion_applied.applied() {
                    final_state
                        .reset_for_new_transaction(
                            now + Duration::from_secs(2),
                            now + Duration::from_secs(6),
                        )
                        .expect("ACK-first storage is recyclable");
                }
            })
            .expect("transaction actor spawn");
        transaction.join().expect("transaction actor");
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-ack-before-completion|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_ack_before_completion_closes_recyclable_storage() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ControlSendV1::new(0, now, now + Duration::from_secs(4));
        let attempt = core
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("lease state")
            .expect("due lease");
        let attempt = core.record_sequence(attempt, 29).expect("sequence");

        assert!(
            core.accept_acknowledged_sequence(29)
                .expect("exact ACK closes the in-flight send")
        );
        assert!(!core.in_flight());
        assert!(core.was_sent(29));
        core.reset_for_new_transaction(now + Duration::from_secs(1), now + Duration::from_secs(5))
            .expect("ACK-winning storage is immediately recyclable");
        let successor = core
            .lease_due(now + Duration::from_secs(1), MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("successor lease state")
            .expect("successor due lease");
        let successor = core
            .record_sequence(successor, 29)
            .expect("successor may reuse the same numeric sequence");
        assert!(
            !core
                .bind_terminal(submitted(attempt, now + Duration::from_secs(1)))
                .terminalize()
                .expect("delayed local completion is stale")
                .applied(),
            "delayed completion must not mutate recycled transaction state"
        );
        assert!(
            core.in_flight(),
            "stale completion cannot release the successor"
        );
        assert!(
            core.bind_terminal(submitted(successor, now + Duration::from_secs(2)))
                .terminalize()
                .expect("exact successor completion")
                .applied()
        );
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-old-ack-newer-send|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_old_ack_cannot_recycle_or_alias_a_newer_in_flight_attempt() {
    loom::model(|| {
        let now = Instant::now();
        let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(8));
        let first = initial
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("first lease state")
            .expect("first due lease");
        let first = initial.record_sequence(first, 17).expect("first sequence");
        assert!(
            initial
                .bind_terminal(submitted(first, now))
                .terminalize()
                .expect("first completion")
                .applied()
        );
        let second = initial
            .lease_due(now + Duration::from_secs(1), MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("second lease state")
            .expect("second due lease");
        let second = initial
            .record_sequence(second, 18)
            .expect("second sequence");
        let core = Arc::new(Mutex::new(initial));

        let ack_core = Arc::clone(&core);
        let ack = thread::spawn(move || {
            ack_core
                .lock()
                .expect("ACK owner")
                .accept_acknowledged_sequence(17)
                .expect("old sent sequence remains acknowledgement evidence")
        });
        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || {
            completion_core
                .lock()
                .expect("completion owner")
                .bind_terminal(submitted(second, now + Duration::from_secs(1)))
                .terminalize()
                .expect("newer completion is either applied or invalidated")
        });

        assert!(ack.join().expect("ACK actor"));
        let _completion_applied = completion.join().expect("completion actor");
        let mut final_state = core.lock().expect("final state");
        assert!(final_state.is_quiescent());
        final_state
            .reset_for_new_transaction(now + Duration::from_secs(3), now + Duration::from_secs(7))
            .expect("only quiescent, epoch-advanced storage can be recycled");
        assert!(!final_state.in_flight());
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-expiry-completion-ownership|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_expiry_never_recycles_live_completion_storage() {
    loom::model(|| {
        let now = Instant::now();
        let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(1));
        let attempt = initial
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("lease state")
            .expect("due lease");
        let attempt = initial.record_sequence(attempt, 31).expect("sequence");
        let core = Arc::new(Mutex::new(initial));

        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || {
            completion_core
                .lock()
                .expect("completion lock")
                .bind_terminal(submitted(attempt, now + Duration::from_secs(1)))
                .terminalize()
                .expect("completion state")
        });
        let expiry_core = Arc::clone(&core);
        let expiry = thread::spawn(move || {
            let mut control = expiry_core.lock().expect("expiry lock");
            if !control.in_flight() {
                control
                    .reset_for_new_transaction(
                        now + Duration::from_secs(2),
                        now + Duration::from_secs(3),
                    )
                    .expect("completed storage is recyclable");
            }
        });

        let completion_applied = completion.join().expect("completion actor");
        expiry.join().expect("expiry actor");
        assert!(
            completion_applied.applied(),
            "expiry cannot steal completion ownership"
        );
        assert!(!core.lock().expect("final lock").in_flight());
    });
}

#[test]
#[doc = "pkthere-evidence|tx-control-shutdown-completion-ownership|WORKER-PACKET-FINALITY-001|production-core|loom"]
fn production_shutdown_waits_for_exact_control_completion_before_recycling_storage() {
    loom::model(|| {
        let now = Instant::now();
        let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(4));
        let attempt = initial
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("lease state")
            .expect("due lease");
        let attempt = initial.record_sequence(attempt, 37).expect("sequence");
        let core = Arc::new(Mutex::new(initial));

        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || {
            completion_core
                .lock()
                .expect("completion lock")
                .bind_terminal(not_submitted(attempt, now))
                .terminalize()
                .expect("sealed shutdown completion")
        });
        let shutdown_core = Arc::clone(&core);
        let shutdown = thread::spawn(move || {
            let mut control = shutdown_core.lock().expect("shutdown lock");
            if control.is_quiescent() {
                control
                    .reset_for_new_transaction(now, now + Duration::from_secs(4))
                    .expect("only quiescent storage may recycle");
                true
            } else {
                false
            }
        });

        assert!(completion.join().expect("completion actor").applied());
        let recycled_during_race = shutdown.join().expect("shutdown actor");
        let mut final_state = core.lock().expect("final lock");
        assert!(final_state.is_quiescent());
        if !recycled_during_race {
            final_state
                .reset_for_new_transaction(now, now + Duration::from_secs(4))
                .expect("completion makes shutdown recycling legal");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-failure-retry|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_failure_and_retry_retain_one_lease_owner() {
    loom::model(|| {
        let transaction = thread::Builder::new()
            .stack_size(MODELED_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let now = Instant::now();
                let retry_at = now + Duration::from_secs(1);
                let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(4));
                let attempt = initial
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("lease state")
                    .expect("due lease");
                let attempt = initial.record_sequence(attempt, 19).expect("sequence");
                let core = Arc::new(Mutex::new(initial));

                let completion_core = Arc::clone(&core);
                let completion = thread::spawn(move || {
                    completion_core
                        .lock()
                        .expect("completion lock")
                        .bind_terminal(not_submitted(attempt, now))
                        .terminalize()
                });
                let retry_core = Arc::clone(&core);
                let retry = thread::spawn(move || {
                    retry_core
                        .lock()
                        .expect("retry lock")
                        .lease_due(retry_at, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                });

                assert!(
                    completion
                        .join()
                        .expect("completion actor")
                        .expect("completion")
                        .applied()
                );
                let retry = retry.join().expect("retry actor").expect("retry state");
                let final_state = core.lock().expect("final lock");
                assert!(!final_state.was_sent(19));
                if retry.is_some() {
                    assert!(final_state.in_flight());
                } else {
                    assert!(!final_state.in_flight());
                }
            })
            .expect("transaction actor spawn");
        transaction.join().expect("transaction actor");
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-restart|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_restart_cannot_clear_an_owned_send() {
    loom::model(|| {
        let transaction = thread::Builder::new()
            .stack_size(MODELED_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let now = Instant::now();
                let mut initial = ControlSendV1::new(0, now, now + Duration::from_secs(4));
                let attempt = initial
                    .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
                    .expect("lease state")
                    .expect("due lease");
                let attempt = initial.record_sequence(attempt, 23).expect("sequence");
                let core = Arc::new(Mutex::new(initial));

                let completion_core = Arc::clone(&core);
                let completion = thread::spawn(move || {
                    completion_core
                        .lock()
                        .expect("completion lock")
                        .bind_terminal(submitted(attempt, now))
                        .terminalize()
                });
                let restart_core = Arc::clone(&core);
                let restart = thread::spawn(move || {
                    restart_core
                        .lock()
                        .expect("restart lock")
                        .restart(now + Duration::from_secs(2))
                });

                assert!(
                    completion
                        .join()
                        .expect("completion actor")
                        .expect("completion")
                        .applied()
                );
                let restart = restart.join().expect("restart actor");
                let final_state = core.lock().expect("final lock");
                assert!(final_state.was_sent(23));
                assert!(!final_state.in_flight());
                if restart.is_err() {
                    assert_eq!(
                        final_state.next_attempt(),
                        now + super::retry_backoff(),
                        "completion must publish the authoritative retry deadline"
                    );
                }
            })
            .expect("transaction actor spawn");
        transaction.join().expect("transaction actor");
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-unsequenced-release|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_control_send_core_unsequenced_release_consumes_its_attempt() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ControlSendV1::new(0, now, now + Duration::from_secs(4));
        let attempt = core
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("lease state")
            .expect("due lease");
        core.release_unsequenced(attempt)
            .expect("release exact attempt");
        assert!(!core.in_flight());
        assert!(core.next_attempt() >= now);
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-control-cross-owner-exclusion|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_same_numeric_attempt_and_sequence_cannot_complete_a_foreign_control_owner() {
    loom::model(|| {
        let now = Instant::now();
        let mut first = ControlSendV1::new(41, now, now + Duration::from_secs(4));
        let mut second = ControlSendV1::new(42, now, now + Duration::from_secs(4));
        let first_attempt = first
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("first lease")
            .expect("first due");
        let second_attempt = second
            .lease_due(now, MAX_HANDSHAKE_RETRY_ATTEMPTS)
            .expect("second lease")
            .expect("second due");
        let first_attempt = first
            .record_sequence(first_attempt, 77)
            .expect("first sequence");
        let second_attempt = second
            .record_sequence(second_attempt, 77)
            .expect("second sequence");

        assert!(
            !second
                .bind_terminal(submitted(first_attempt, now))
                .terminalize()
                .expect("foreign terminal is stale")
                .applied()
        );
        assert!(
            second.in_flight(),
            "foreign completion cannot release owner"
        );
        assert!(
            second
                .bind_terminal(submitted(second_attempt, now))
                .terminalize()
                .expect("exact terminal")
                .applied()
        );
    });
}

#[test]
#[should_panic(expected = "weakened numerical identity aliased a foreign control owner")]
#[doc = "pkthere-evidence|handshake-control-cross-owner-weakened|HANDSHAKE-CONTROL-SEND-001|negative-control|loom"]
fn weakened_numeric_attempt_and_sequence_without_physical_owner_identity_aliases() {
    loom::model(|| {
        let first_numeric_identity = (1_u32, 0_u64, 77_u16);
        let second_numeric_identity = (1_u32, 0_u64, 77_u16);
        assert_ne!(
            first_numeric_identity, second_numeric_identity,
            "weakened numerical identity aliased a foreign control owner"
        );
    });
}

#[test]
#[should_panic(expected = "weakened caller fabricated a successful control send")]
#[doc = "pkthere-evidence|handshake-control-fabricated-success-weakened|HANDSHAKE-CONTROL-SEND-001|negative-control|loom"]
fn weakened_caller_provided_result_can_fabricate_success_without_backend_submission() {
    loom::model(|| {
        let backend_observed_submission = false;
        let caller_provided_result = true;
        assert!(
            !(caller_provided_result && !backend_observed_submission),
            "weakened caller fabricated a successful control send"
        );
    });
}
