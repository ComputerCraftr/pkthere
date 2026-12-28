//! Actual completion terminal history, including cancelled holes and reuse.
use super::DataSequenceEvidenceState;
use super::send_completion::{ArmSendDisposition, SendCompletionError, SendCompletionEvidence};
use super::send_completion_loom_support::{LoomCompletionCore, TestControl};
use super::sequence_error::validate_request_terminal;
use loom::sync::Arc;
use loom::thread;

fn admitted(core: &LoomCompletionCore, sequence: u16) -> bool {
    let evidence = match core.evidence(sequence).expect("completion evidence") {
        SendCompletionEvidence::Sent => DataSequenceEvidenceState::Sent,
        SendCompletionEvidence::InFlight => DataSequenceEvidenceState::InFlight,
        SendCompletionEvidence::Unknown => DataSequenceEvidenceState::Unknown,
    };
    validate_request_terminal(evidence).is_ok()
}

fn cancelled_hole(use_watermark: bool) {
    loom::model(move || {
        let core = Arc::new(LoomCompletionCore::new(4, 2));
        let hole = core.reserve_next().expect("cancelled request slot");
        core.cancel_unexposed_reservation(hole)
            .expect("cancel exact slot");
        let sent = core.reserve_next().expect("next request slot");
        assert!(matches!(core.arm_send(sent), Ok(ArmSendDisposition::Armed)));
        let publisher = Arc::clone(&core);
        let completed = thread::spawn(move || {
            publisher
                .complete_send_success(sent)
                .expect("backend completion");
        });
        let allowed = if use_watermark {
            hole <= sent
        } else {
            admitted(&core, hole)
        };
        completed.join().expect("completion actor");
        assert!(!allowed, "cancelled request hole cannot authorize a reply");
        assert!(admitted(&core, sent));
        assert!(!admitted(&core, hole));
    });
}

#[test]
#[doc = "pkthere-evidence|request-terminal-cancelled-hole|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::request_submission_loom::cancelled_hole_stays_rejected_across_success_publication"]
fn cancelled_hole_stays_rejected_across_success_publication() {
    cancelled_hole(false);
}

#[test]
#[should_panic(expected = "cancelled request hole cannot authorize a reply")]
#[doc = "pkthere-evidence|request-terminal-watermark-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::icmp_sequence::request_submission_loom::weakened_latest_sequence_authorizes_cancelled_request"]
fn weakened_latest_sequence_authorizes_cancelled_request() {
    cancelled_hole(true);
}

#[test]
#[doc = "pkthere-evidence|request-terminal-retired-numeric-incarnation|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::request_submission_loom::retired_request_success_cannot_authorize_the_next_numeric_incarnation"]
fn retired_request_success_cannot_authorize_the_next_numeric_incarnation() {
    loom::model(|| {
        let core = Arc::new(LoomCompletionCore::new(2, 1));
        let sequence = core.reserve_next().expect("first request");
        assert!(matches!(
            core.arm_send(sequence),
            Ok(ArmSendDisposition::Armed)
        ));
        let publisher = Arc::clone(&core);
        let completed = thread::spawn(move || {
            publisher
                .complete_send_success(sequence)
                .expect("completion versus retirement");
        });
        core.request_retired().expect("retirement begins");
        completed.join().expect("completion actor");
        core.complete_retirement().expect("retirement finality");
        assert!(!admitted(&core, sequence));
        core.reset_retired()
            .expect("exclusive retired incarnation reset");
        let reused = core.reserve_next().expect("new incarnation request");
        assert_eq!(reused, sequence);
        assert!(!admitted(&core, reused));
        assert!(matches!(
            core.arm_send(reused),
            Ok(ArmSendDisposition::Armed)
        ));
        assert!(!admitted(&core, reused));
        core.complete_send_failure(reused)
            .expect("failed replacement request");
        assert!(!admitted(&core, reused));
    });
}

fn evidence_during_physical_reuse(first_succeeded: bool, weakened: bool) {
    let model = loom::model::Builder::new();
    model.check(move || {
        let core = Arc::new(LoomCompletionCore::new(4, 1));
        let original = core.reserve_next().expect("original slot");
        assert!(matches!(
            core.arm_send(original),
            Ok(ArmSendDisposition::Armed)
        ));
        let held_lookup = core
            .begin_evidence_read(original)
            .expect("exact physical lookup");
        let publisher = Arc::clone(&core);
        let completed = thread::spawn(move || {
            if first_succeeded {
                publisher.complete_send_success(original).unwrap();
            } else {
                publisher.complete_send_failure(original).unwrap();
            }
            let successor = publisher.reserve_next().expect("reuse physical slot");
            assert_ne!(successor, original);
            assert!(matches!(
                publisher.arm_send(successor),
                Ok(ArmSendDisposition::Armed)
            ));
            if first_succeeded {
                publisher.complete_send_failure(successor).unwrap();
            } else {
                publisher.complete_send_success(successor).unwrap();
            }
            successor
        });
        let concurrent = core.evidence(original);
        let successor = completed
            .join()
            .expect("publisher terminalized before assertion");
        // Force the observed legal runtime schedule: lookup, terminal
        // publication and physical reuse, then observation of that lookup.
        // Both controls consume the same actual-core read permit.
        let observation = if weakened {
            held_lookup.weakened_observe_without_ownership_validation()
        } else {
            held_lookup.observe()
        };
        assert!(concurrent.is_ok());
        assert!(
            observation.is_ok(),
            "physical completion reuse became invalid causal evidence"
        );
        if !first_succeeded {
            assert_ne!(
                observation.unwrap(),
                SendCompletionEvidence::Sent,
                "successor physical slot authorized the failed original request"
            );
        }
        assert_eq!(admitted(&core, original), first_succeeded);
        assert_eq!(admitted(&core, successor), !first_succeeded);
    });
}

#[test]
#[doc = "pkthere-evidence|request-evidence-physical-reuse|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::request_submission_loom::reply_evidence_survives_completion_and_physical_slot_reuse"]
fn reply_evidence_survives_completion_and_physical_slot_reuse() {
    for first_succeeded in [false, true] {
        evidence_during_physical_reuse(first_succeeded, false);
    }
}

#[test]
#[should_panic(expected = "physical completion reuse became invalid causal evidence")]
#[doc = "pkthere-evidence|request-evidence-unpinned-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::request_submission_loom::weakened_unpinned_lookup_decodes_released_owner_as_invalid_state"]
fn weakened_unpinned_lookup_decodes_released_owner_as_invalid_state() {
    evidence_during_physical_reuse(true, true);
}

fn evidence_during_retirement_and_numeric_reuse(succeeded: bool, weakened: bool) {
    loom::model(move || {
        let core = Arc::new(LoomCompletionCore::new(2, 1));
        let original = core.reserve_next().expect("original sequence");
        core.arm_send(original).expect("arm original");
        let held_read = core
            .begin_evidence_read(original)
            .expect("exact arena read");
        let publisher = Arc::clone(&core);
        let completion = thread::spawn(move || {
            if succeeded {
                publisher
                    .complete_send_success(original)
                    .expect("actual success");
            } else {
                publisher
                    .complete_send_failure(original)
                    .expect("actual failure");
            }
            publisher.request_retired().expect("actual retirement");
            publisher
                .complete_retirement()
                .expect("retirement finality");
            // Physical completion has released its slot, but the read still
            // owns the generation of the sequence-tagged terminal history.
            assert_eq!(
                publisher.reset_retired(),
                Err(SendCompletionError::OwnershipLost)
            );
        });
        let concurrent = core.evidence(original);
        completion.join().expect("completion and retirement actor");
        assert!(
            concurrent.is_ok(),
            "retirement produced invalid physical evidence"
        );
        if weakened {
            core.weakened_reset_without_completion_reader_exclusion()
                .expect("weaken only the actual reset gate");
            let replacement = core.reserve_next().expect("reuse numeric sequence");
            assert_eq!(replacement, original);
            core.arm_send(replacement).expect("arm replacement");
            core.complete_send_success(replacement)
                .expect("replacement success");
        }
        let observed = held_read.observe().expect("consume exact held read");
        assert_eq!(
            observed,
            SendCompletionEvidence::Unknown,
            "retired completion lookup crossed a numeric generation"
        );
        core.reset_retired()
            .expect("normal observation releases generation");
        let replacement = core.reserve_next().expect("normal numeric reuse");
        assert_eq!(replacement, original);
        assert!(!admitted(&core, replacement));
        core.cancel_unexposed_reservation(replacement)
            .expect("cancel replacement");
    });
}

#[test]
#[doc = "pkthere-evidence|completion-read-retirement-numeric-reuse|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::request_submission_loom::completion_read_retains_exact_history_across_retirement_and_numeric_reuse"]
fn completion_read_retains_exact_history_across_retirement_and_numeric_reuse() {
    for succeeded in [false, true] {
        evidence_during_retirement_and_numeric_reuse(succeeded, false);
    }
}

#[test]
#[should_panic(expected = "retired completion lookup crossed a numeric generation")]
#[doc = "pkthere-evidence|completion-read-reset-exclusion-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::request_submission_loom::weakened_reset_reuses_terminal_history_while_exact_read_is_live"]
fn weakened_reset_reuses_terminal_history_while_exact_read_is_live() {
    evidence_during_retirement_and_numeric_reuse(false, true);
}

#[test]
#[doc = "pkthere-evidence|completion-control-physical-phase-aba|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::request_submission_loom::delayed_control_phase_cas_cannot_modify_a_reused_physical_slot"]
fn delayed_control_phase_cas_cannot_modify_a_reused_physical_slot() {
    control_phase_during_physical_reuse(false);
}

#[test]
#[should_panic(expected = "delayed control phase CAS corrupted physical successor")]
#[doc = "pkthere-evidence|completion-control-split-phase-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::request_submission_loom::weakened_separate_owner_check_allows_control_phase_reuse"]
fn weakened_separate_owner_check_allows_control_phase_reuse() {
    control_phase_during_physical_reuse(true);
}

fn control_phase_during_physical_reuse(weakened: bool) {
    loom::model(move || {
        let mut core = LoomCompletionCore::new(4, 1);
        if weakened {
            core.states.weaken_owner_phase_comparison();
        }
        let core = Arc::new(core);
        let original = core.reserve_next().expect("original sequence");
        core.arm_send(original).expect("arm original");
        let observer_core = Arc::clone(&core);
        let observer = thread::spawn(move || {
            observer_core.observe_peer_control(
                original,
                TestControl {
                    identity: 7,
                    observed: 1,
                },
            )
        });
        let original_completion = core.complete_send_success(original);
        let successor = core.reserve_next().expect("reuse terminal physical slot");
        assert_ne!(successor, original);
        core.arm_send(successor).expect("arm physical successor");
        let successor_completion = core.complete_send_success(successor);
        let observation = observer.join().expect("delayed control actor");
        assert!(
            original_completion.is_ok(),
            "original completion failed: {original_completion:?}"
        );
        assert!(
            observation.is_ok(),
            "delayed control lost exact ownership: {observation:?}"
        );
        assert!(
            successor_completion.is_ok(),
            "delayed control phase CAS corrupted physical successor: {successor_completion:?}"
        );
    });
}
