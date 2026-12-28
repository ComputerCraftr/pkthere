//! The production registration/close core, with exact lost-wake and reuse controls.
use super::completion_reply_wait::{CompletionReplyWaitV1, ReplyWaitRegistrationV1};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use loom::thread;

fn register_and_terminal(close_before_publication: bool) {
    loom::model(move || {
        let core = Arc::new(CompletionReplyWaitV1::<AtomicU32>::new());
        core.initialize_claimed(7);
        let terminal = Arc::new(AtomicBool::new(false));
        let notified = Arc::new(AtomicBool::new(false));
        let producer = (
            Arc::clone(&core),
            Arc::clone(&terminal),
            Arc::clone(&notified),
        );
        let completion = thread::spawn(move || {
            if !close_before_publication {
                producer.1.store(true, Ordering::Release);
            }
            let target = producer.0.close_after_terminal(7);
            if close_before_publication {
                producer.1.store(true, Ordering::Release);
            }
            if target == Some(1) {
                producer.2.store(true, Ordering::Release);
            }
        });
        let registered = core.register(7, 1);
        let observed_terminal = terminal.load(Ordering::Acquire);
        completion.join().expect("request terminal actor");
        if matches!(registered, ReplyWaitRegistrationV1::RecheckTerminal) {
            assert!(
                observed_terminal,
                "closed reply registration must observe durable terminal"
            );
        }
        assert!(
            observed_terminal || notified.load(Ordering::Acquire),
            "retained reply must receive terminal wake"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|reply-registration-terminal-wake|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::completion_reply_wait_loom::reply_registration_races_exact_durable_terminal_without_lost_wake"]
fn reply_registration_races_exact_durable_terminal_without_lost_wake() {
    register_and_terminal(false);
}

#[test]
#[should_panic(expected = "closed reply registration must observe durable terminal")]
#[doc = "pkthere-evidence|reply-registration-early-close-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::icmp_sequence::completion_reply_wait_loom::weakened_early_close_strands_reply_before_completion"]
fn weakened_early_close_strands_reply_before_completion() {
    register_and_terminal(true);
}

#[test]
#[doc = "pkthere-evidence|reply-registration-reused-slot-identity|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::completion_reply_wait_loom::old_sequence_registration_cannot_steal_reused_physical_slot_wake"]
fn old_sequence_registration_cannot_steal_reused_physical_slot_wake() {
    loom::model(|| {
        let core = Arc::new(CompletionReplyWaitV1::<AtomicU32>::new());
        core.initialize_claimed(0);
        assert!(matches!(
            core.register(0, 1),
            ReplyWaitRegistrationV1::Registered
        ));
        assert_eq!(core.close_after_terminal(0), Some(1));
        core.initialize_claimed(2);
        let late = Arc::clone(&core);
        let delayed = thread::spawn(move || {
            assert!(matches!(
                late.register(0, 1),
                ReplyWaitRegistrationV1::RecheckTerminal
            ));
            assert_eq!(late.close_after_terminal(0), None);
        });
        assert!(matches!(
            core.register(2, 3),
            ReplyWaitRegistrationV1::Registered
        ));
        delayed.join().expect("stale registration");
        assert_eq!(core.close_after_terminal(2), Some(3));
    });
}

#[test]
#[doc = "pkthere-evidence|reply-registration-single-packet-owner|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::completion_reply_wait_loom::competing_reply_workers_leave_one_registered_packet_owner"]
fn competing_reply_workers_leave_one_registered_packet_owner() {
    loom::model(|| {
        let core = Arc::new(CompletionReplyWaitV1::<AtomicU32>::new());
        core.initialize_claimed(3);
        let first = Arc::clone(&core);
        let contender = thread::spawn(move || {
            matches!(first.register(3, 1), ReplyWaitRegistrationV1::Registered)
        });
        let second = matches!(core.register(3, 2), ReplyWaitRegistrationV1::Registered);
        let first = contender.join().expect("duplicate contender");
        assert_eq!(usize::from(first) + usize::from(second), 1);
        assert_eq!(
            core.close_after_terminal(3),
            Some(if first { 1 } else { 2 })
        );
    });
}
