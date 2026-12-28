use super::{BoxedSendCompletionStates, ObservedControlCompletionV1, TransmitCompletionWindowV1};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::send_completion::{
    CompletionDisposition, CompletionSlotClaimV1, ControlObservation, DeferredControl,
    DeferredSlotId, DeferredUpdate, OwnedArmSendDispositionV1, RetirementProgress,
    SendCompletionError, SendCompletionStore, SendCompletionStoreFactory,
};
use crate::net::icmp_sequence::send_completion_loom_support::{LoomStore, TestControl};
use crate::net::icmp_sequence::session_binding::{
    SessionBindingAcquireRequestV1, SessionBindingAtomicV1, SessionBindingErrorV1,
};
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use loom::sync::{Arc, Mutex, mpsc};
use loom::thread;

impl SessionBindingAtomicV1 for AtomicU64 {
    fn new(value: u64) -> Self {
        Self::new(value)
    }
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }
    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

/// Delay the real store call after the observer has loaded the physical phase,
/// but before it claims a deferred slot and attempts its owner+phase CAS.
/// All store operations and their outcomes are the existing LoomStore core.
struct PausedStore {
    actual: LoomStore,
    pause: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl SendCompletionStoreFactory for PausedStore {
    fn new_store(capacity: usize) -> Self {
        Self {
            actual: LoomStore::new_store(capacity),
            pause: Mutex::new(None),
        }
    }
}

impl SendCompletionStore<TestControl> for PausedStore {
    type Claimed<'a> = <LoomStore as SendCompletionStore<TestControl>>::Claimed<'a>;

    fn is_empty(&self) -> bool {
        self.actual.is_empty()
    }

    fn claim(
        &self,
        control: DeferredControl<TestControl>,
    ) -> Result<CompletionSlotClaimV1<Self::Claimed<'_>>, SendCompletionError> {
        let pause = self.pause.lock().unwrap().take();
        if let Some((arrived, resume)) = pause {
            arrived.send(()).unwrap();
            resume.recv().unwrap();
        }
        self.actual.claim(control)
    }

    fn update(
        &self,
        slot: DeferredSlotId,
        control: DeferredControl<TestControl>,
    ) -> Result<DeferredUpdate, SendCompletionError> {
        self.actual.update(slot, control)
    }

    fn take(
        &self,
        slot: DeferredSlotId,
        sequence: u16,
    ) -> Result<TestControl, SendCompletionError> {
        self.actual.take(slot, sequence)
    }
}

type Window = TransmitCompletionWindowV1<AtomicU32, AtomicU64, PausedStore, TestControl>;

fn recreated_physical_arena_rejects_captured_binding(exact: bool) {
    let original = Arc::new(Window::new_unbound(BoxedSendCompletionStates::new(2, 1), 1));
    let replacement = Arc::new(Window::new_unbound(BoxedSendCompletionStates::new(2, 1), 1));
    let session = SessionId::new(19).unwrap();
    original.bind(session).unwrap();
    replacement.bind(session).unwrap();
    let binding = original.binding().acquire().unwrap();
    let captured = binding.incarnation();
    binding.terminal_release();
    let reader = thread::spawn(move || {
        if exact && !super::received_activation::same_physical_arena_v1(1, 2) {
            return false;
        }
        let Some(binding) = replacement.bind_captured_incarnation(&captured) else {
            return false;
        };
        binding.terminal_release();
        true
    });
    assert!(
        !reader.join().unwrap(),
        "recreated physical arena accepted old activation"
    );
}

#[test]
#[doc = "pkthere-evidence|activation-physical-arena-incarnation|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::recreated_arena_is_not_a_binding_successor"]
fn recreated_arena_is_not_a_binding_successor() {
    loom::model(|| recreated_physical_arena_rejects_captured_binding(true));
}

#[test]
#[should_panic(expected = "recreated physical arena accepted old activation")]
#[doc = "pkthere-evidence|activation-physical-arena-incarnation-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::weakened_recreated_arena_accepts_old_binding"]
fn weakened_recreated_arena_accepts_old_binding() {
    loom::model(|| recreated_physical_arena_rejects_captured_binding(false));
}

fn queued_incarnation_against_rebind(retain_incarnation: bool, deferred_send: bool) {
    let window = Arc::new(Window::new_unbound(BoxedSendCompletionStates::new(2, 1), 1));
    let session = SessionId::new(19).unwrap();
    window.bind(session).unwrap();
    let original_binding = window.binding().acquire().unwrap();
    let OwnedArmSendDispositionV1::Armed(original) = window.reserve_slot().unwrap().arm().unwrap()
    else {
        panic!("original must arm");
    };
    let control = TestControl {
        identity: 7,
        observed: 1,
    };
    let (incarnation, completed_control) = if deferred_send {
        assert!(matches!(
            window
                .bind_control(session, 0, control)
                .unwrap()
                .observe_completion()
                .unwrap(),
            ObservedControlCompletionV1::Deferred
        ));
        let CompletionDisposition::Apply(completed) = original.complete_success_for_test().unwrap()
        else {
            panic!("actual send terminal must consume the deferred control");
        };
        // Same production binding-token operation used by the armed terminal;
        // no reconstructed session scalar or replacement-generation read.
        (original_binding.incarnation(), completed)
    } else {
        assert_eq!(
            original.complete_success_for_test().unwrap(),
            CompletionDisposition::None
        );
        let observation = window.bind_control(session, 0, control).unwrap();
        let incarnation = observation.binding.as_ref().unwrap().incarnation();
        let ObservedControlCompletionV1::Completed(completed) =
            observation.observe_completion().unwrap()
        else {
            panic!("actual original completion must produce queued evidence");
        };
        assert!(completed.sent);
        (incarnation, completed.control)
    };
    original_binding.terminal_release();
    let (resume_tx, resume_rx) = mpsc::channel();
    let target = Arc::clone(&window);
    let consumer = thread::spawn(move || {
        resume_rx.recv().unwrap();
        let binding = if retain_incarnation {
            target.bind_captured_incarnation(&incarnation)
        } else {
            // Exact weak control removes only the captured-incarnation check;
            // it still acquires and explicitly releases the current admission.
            SessionBindingAcquireRequestV1 {
                core: target.binding(),
            }
            .acquire()
            .ok()
        };
        let Some(binding) = binding else {
            return false;
        };
        let outcome = target
            .bind_control(session, 0, completed_control)
            .unwrap()
            .execute()
            .unwrap();
        binding.terminal_release();
        assert_eq!(outcome, ControlObservation::Deferred);
        true
    });
    window.begin_rebind(session).unwrap().commit().unwrap();
    let reserved = window.reserve_slot().unwrap();
    assert_eq!(reserved.sequence(), 0);
    let OwnedArmSendDispositionV1::Armed(successor) = reserved.arm().unwrap() else {
        panic!("successor must arm");
    };
    resume_tx.send(()).unwrap();
    let admitted = consumer.join().unwrap();
    let disposition = successor.complete_success_for_test().unwrap();
    assert_eq!(
        disposition,
        if admitted {
            CompletionDisposition::Apply(control)
        } else {
            CompletionDisposition::None
        }
    );
    assert_eq!(
        window.request_retired().unwrap(),
        RetirementProgress::Complete
    );
    assert!(
        !admitted,
        "queued completion crossed its captured incarnation"
    );
}

#[test]
// Same physical window only: captured incarnation is revalidated after rebinding.
#[doc = "pkthere-evidence|transmit-completion-queued-incarnation-reacquire|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::queued_completion_reacquisition_rejects_same_id_successor"]
fn queued_completion_reacquisition_rejects_same_id_successor() {
    loom::model(|| queued_incarnation_against_rebind(true, false));
}

#[test]
#[should_panic(expected = "queued completion crossed its captured incarnation")]
#[doc = "pkthere-evidence|transmit-completion-queued-incarnation-reacquire-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::weakened_queued_completion_reacquisition_applies_old_control_to_successor"]
fn weakened_queued_completion_reacquisition_applies_old_control_to_successor() {
    loom::model(|| queued_incarnation_against_rebind(false, false));
}

#[test]
#[doc = "pkthere-evidence|transmit-completion-deferred-incarnation-reacquire|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::deferred_send_completion_reacquisition_rejects_same_id_successor"]
fn deferred_send_completion_reacquisition_rejects_same_id_successor() {
    loom::model(|| queued_incarnation_against_rebind(true, true));
}

#[test]
#[should_panic(expected = "queued completion crossed its captured incarnation")]
#[doc = "pkthere-evidence|transmit-completion-deferred-incarnation-reacquire-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::weakened_deferred_send_completion_applies_old_control_to_successor"]
fn weakened_deferred_send_completion_applies_old_control_to_successor() {
    loom::model(|| queued_incarnation_against_rebind(false, true));
}

fn delayed_observer_against_rebind(retain_binding: bool, activation_policy: bool) {
    let window = Arc::new(Window::new_unbound(BoxedSendCompletionStates::new(2, 1), 1));
    let session = SessionId::new(17).unwrap();
    window.bind(session).unwrap();
    let original = window.reserve_slot().unwrap();
    assert_eq!(original.sequence(), 0);
    let OwnedArmSendDispositionV1::Armed(original) = original.arm().unwrap() else {
        panic!("fresh original completion must arm");
    };
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    *window.completion.deferred.pause.lock().unwrap() = Some((arrived_tx, resume_rx));
    let observer_window = Arc::clone(&window);
    let observer = thread::spawn(move || {
        let control = TestControl {
            identity: 1,
            observed: 1,
        };
        let mut observation = observer_window.bind_control(session, 0, control).unwrap();
        if !retain_binding {
            // Exact negative: only the incarnation exclusion is removed. The
            // actual observer, completion, retirement, reset and CAS are unchanged.
            observation.binding.take().unwrap().terminal_release();
        }
        if activation_policy {
            match observation.observe_completion().unwrap() {
                ObservedControlCompletionV1::Deferred => ControlObservation::Deferred,
                ObservedControlCompletionV1::Rejected => ControlObservation::Stale,
                ObservedControlCompletionV1::Completed(evidence) => {
                    assert!(
                        evidence.sent,
                        "Apply must retain actual successful completion evidence"
                    );
                    ControlObservation::Apply(evidence.control)
                }
            }
        } else {
            observation.execute().unwrap()
        }
    });
    arrived_rx.recv().unwrap();
    assert_eq!(
        original.complete_success_for_test().unwrap(),
        CompletionDisposition::None
    );

    // Repeating the ID is deliberately legal. Numerical equality cannot replace
    // the retained incarnation lease when sequence zero is allocated again.
    let rebound_while_observing = match window.begin_rebind(session) {
        Ok(rebind) => {
            rebind.commit().unwrap();
            true
        }
        Err(SessionBindingErrorV1::Busy) => false,
        Err(error) => panic!("unexpected rebind failure: {error:?}"),
    };
    let replacement = if rebound_while_observing {
        let reserved = window.reserve_slot().unwrap();
        assert_eq!(reserved.sequence(), 0);
        let OwnedArmSendDispositionV1::Armed(armed) = reserved.arm().unwrap() else {
            panic!("replacement completion must arm");
        };
        Some(armed)
    } else {
        None
    };
    resume_tx.send(()).unwrap();
    let observation = observer.join().unwrap();
    let replacement_result = if let Some(replacement) = replacement {
        replacement.complete_success_for_test().unwrap()
    } else {
        assert!(matches!(observation, ControlObservation::Apply(_)));
        window.begin_rebind(session).unwrap().commit().unwrap();
        let reserved = window.reserve_slot().unwrap();
        assert_eq!(reserved.sequence(), 0);
        let OwnedArmSendDispositionV1::Armed(armed) = reserved.arm().unwrap() else {
            panic!("replacement after normal observation must arm");
        };
        armed.complete_success_for_test().unwrap()
    };
    assert_eq!(
        window.request_retired().unwrap(),
        RetirementProgress::Complete
    );
    assert!(window.completion.deferred.is_empty());
    assert!(window.completion.deferred.pause.lock().unwrap().is_none());
    drop(window);

    // The weakened execution reaches real replacement-control application;
    // assert only after both actual completions and retirement have finished.
    if rebound_while_observing {
        assert_eq!(observation, ControlObservation::Deferred);
        assert_eq!(
            replacement_result,
            CompletionDisposition::Apply(TestControl {
                identity: 1,
                observed: 1
            })
        );
    }
    assert!(
        !rebound_while_observing && replacement_result == CompletionDisposition::None,
        "delayed control crossed a completion incarnation"
    );
}

#[test]
#[doc = "pkthere-evidence|transmit-completion-incarnation-exclusion|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::exact_bound_control_excludes_reset_and_numerical_reuse"]
fn exact_bound_control_excludes_reset_and_numerical_reuse() {
    loom::model(|| delayed_observer_against_rebind(true, false));
}

#[test]
#[should_panic(expected = "delayed control crossed a completion incarnation")]
#[doc = "pkthere-evidence|transmit-completion-incarnation-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::weakened_binding_allows_delayed_control_into_reused_sequence"]
fn weakened_binding_allows_delayed_control_into_reused_sequence() {
    loom::model(|| delayed_observer_against_rebind(false, false));
}

#[test]
// Completion evidence is retained through the bound observer, not a full route commit.
#[doc = "pkthere-evidence|transmit-completion-activation-incarnation-retained|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::bound_activation_policy_preserves_completion_evidence_through_reset"]
fn bound_activation_policy_preserves_completion_evidence_through_reset() {
    loom::model(|| delayed_observer_against_rebind(true, true));
}

#[test]
#[should_panic(expected = "delayed control crossed a completion incarnation")]
#[doc = "pkthere-evidence|transmit-completion-activation-incarnation-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::weakened_activation_binding_applies_old_control_to_successor"]
fn weakened_activation_binding_applies_old_control_to_successor() {
    loom::model(|| delayed_observer_against_rebind(false, true));
}

#[test]
#[doc = "pkthere-evidence|transmit-completion-expected-session-boundary|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::transmit_completion_window::incarnation_loom::stale_before_binding_rejects_changed_session_but_repeated_id_is_not_unique"]
fn stale_before_binding_rejects_changed_session_but_repeated_id_is_not_unique() {
    loom::model(|| {
        let window = Window::new_unbound(BoxedSendCompletionStates::new(2, 1), 1);
        let old = SessionId::new(17).unwrap();
        let next = SessionId::new(18).unwrap();
        let control = TestControl {
            identity: 1,
            observed: 1,
        };
        window.bind(old).unwrap();
        window.begin_rebind(next).unwrap().commit().unwrap();
        assert!(window.bind_control(old, 0, control).is_err());
        // A packet delayed before lease acquisition has no older generation
        // attached to it. Repeating its ID passes the existing identity policy.
        window.begin_rebind(old).unwrap().commit().unwrap();
        assert_eq!(
            window
                .bind_control(old, 0, control)
                .unwrap()
                .execute()
                .unwrap(),
            ControlObservation::Stale
        );
        assert_eq!(
            window.request_retired().unwrap(),
            RetirementProgress::Complete
        );
    });
}
