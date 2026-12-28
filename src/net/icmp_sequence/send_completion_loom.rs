#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::atomic_core::loom_backend::LoomAtomicU64;
use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
use crate::net::icmp_sequence::send_completion::{
    ArmSendDisposition, ClaimedCompletionSlotV1, CompletionDisposition, CompletionSlotClaimV1,
    ControlObservation, DeferredControl, OwnedArmSendDispositionV1, RetirementProgress,
    SendCompletionError, SendCompletionState, SendCompletionStore, SendCompletionV1,
};
use crate::net::icmp_sequence::send_completion_permits::BoundArmedSendCompletionV1;
use crate::net::icmp_sequence::session_binding::{SessionBindingCoreV1, SessionBindingErrorV1};
use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use loom::sync::mpsc;
use loom::sync::{Arc, Mutex};
use loom::thread;

const FOCUSED_MAX_BRANCHES: usize = 200_000;
const FOCUSED_PREEMPTIONS: usize = 2;

fn successful_backend_completion() -> super::OutboundDataSendCompletionV1 {
    OutboundDataSendCompletionV1::modeled_sent()
}

use crate::net::icmp_sequence::send_completion_loom_support::{
    LoomCompletionCore, LoomStore, TestControl, count_completion, count_observation, reserve_send,
};

#[test]
#[doc = "pkthere-evidence|send-completion-deferred-abandonment-retention|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_deferred_claim_abandonment_retains_exact_owner_and_blocks_successor"]
fn production_deferred_claim_abandonment_retains_exact_owner_and_blocks_successor() {
    deep_builder(1).check(|| {
        let core = LoomCompletionCore::new(2, 1);
        let first = core
            .deferred
            .claim(DeferredControl {
                sequence: 0,
                control: TestControl {
                    identity: 1,
                    observed: 1,
                },
            })
            .unwrap();
        let CompletionSlotClaimV1::Claimed(first) = first else {
            panic!("fresh deferred slot was not uniquely claimed");
        };
        drop(first);

        assert!(matches!(
            core.deferred
                .claim(DeferredControl {
                    sequence: 0,
                    control: TestControl {
                        identity: 1,
                        observed: 2,
                    },
                })
                .unwrap(),
            CompletionSlotClaimV1::ExistingOwner
        ));
        assert!(matches!(
            core.deferred.claim(DeferredControl {
                sequence: 1,
                control: TestControl {
                    identity: 2,
                    observed: 1,
                },
            }),
            Err(SendCompletionError::DeferredStoreFull)
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-deferred-explicit-cancel|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_deferred_explicit_cancel_admits_one_successor"]
fn production_deferred_explicit_cancel_admits_one_successor() {
    deep_builder(1).check(|| {
        let core = LoomCompletionCore::new(2, 1);
        let claim = core
            .deferred
            .claim(DeferredControl {
                sequence: 0,
                control: TestControl {
                    identity: 1,
                    observed: 1,
                },
            })
            .unwrap();
        let CompletionSlotClaimV1::Claimed(claim) = claim else {
            panic!("fresh deferred slot was not uniquely claimed");
        };
        claim.cancel().unwrap();
        assert!(matches!(
            core.deferred
                .claim(DeferredControl {
                    sequence: 1,
                    control: TestControl {
                        identity: 2,
                        observed: 1,
                    },
                })
                .unwrap(),
            CompletionSlotClaimV1::Claimed(_)
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-bounded-ring-race|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_modulo_reuse_waits_for_physical_terminal_ownership"]
fn production_core_modulo_reuse_waits_for_physical_terminal_ownership() {
    deep_builder(2).check(|| {
        let core = Arc::new(LoomCompletionCore::new(2, 1));
        let reserved = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let completion_core = Arc::clone(&core);
        let completion_reserved = Arc::clone(&reserved);
        let completion_release = Arc::clone(&release);
        let completion = thread::spawn(move || {
            let permit = completion_core.reserve_slot().expect("reserve exact slot");
            assert_eq!(permit.sequence(), 0);
            let OwnedArmSendDispositionV1::Armed(permit) =
                permit.arm().expect("arm exact reserved slot")
            else {
                panic!("fresh completion core retired before arming");
            };
            completion_reserved.store(true, Ordering::Release);
            while !completion_release.load(Ordering::Acquire) {
                thread::yield_now();
            }
            BoundArmedSendCompletionV1 {
                armed: permit,
                completion: successful_backend_completion(),
            }
            .terminalize()
            .expect("consume exact backend completion")
        });
        let reservation_core = Arc::clone(&core);
        let reservation_reserved = Arc::clone(&reserved);
        let reservation_release = Arc::clone(&release);
        let reservation = thread::spawn(move || {
            while !reservation_reserved.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let result = reservation_core.reserve_slot().map(|permit| {
                let sequence = permit.sequence();
                permit.cancel().expect("cancel post-completion reservation");
                sequence
            });
            reservation_release.store(true, Ordering::Release);
            result
        });
        assert_eq!(completion.join().unwrap(), CompletionDisposition::None);
        let sequence = match reservation.join().unwrap() {
            Ok(sequence) => sequence,
            Err(SendCompletionError::PhysicalCapacityExhausted) => {
                let permit = core.reserve_slot().unwrap();
                let sequence = permit.sequence();
                permit.cancel().unwrap();
                sequence
            }
            Err(error) => panic!("unexpected bounded-ring result: {error:?}"),
        };
        assert_eq!(sequence, 1);
        assert_eq!(core.allocated().unwrap(), 2);
    });
}

#[test]
#[should_panic(expected = "weakened occupied modulo slot was overwritten")]
#[doc = "pkthere-evidence|send-completion-no-overwrite-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::send_completion_loom::weakened_occupied_slot_retention_recreates_numeric_reuse_aba"]
fn weakened_occupied_slot_retention_recreates_numeric_reuse_aba() {
    focused_builder(1, FOCUSED_PREEMPTIONS).check(|| {
        let core = LoomCompletionCore::new(2, 1);
        let first = core.reserve_slot().expect("reserve first numeric sequence");
        let OwnedArmSendDispositionV1::Armed(first) = first.arm().expect("arm first sequence")
        else {
            panic!("fresh core retired before first arm");
        };
        core.weaken_forget_occupied_slot_for_loom(0)
            .expect("apply exact no-overwrite weakening");
        let second = core
            .reserve_slot()
            .expect("weakening permits modulo-slot overwrite");
        assert_eq!(second.sequence(), 1);
        second.cancel().expect("cancel overwritten successor");
        assert!(
            super::send_completion_permits::BoundArmedSendCompletionV1 {
                armed: first,
                completion: successful_backend_completion(),
            }
            .terminalize()
            .is_ok(),
            "weakened occupied modulo slot was overwritten"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|tx-sequence-single-attempt-contention|ICMP-TX-SEQUENCE-CONTENTION-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_realtime_reservation_contention_has_one_owner_and_one_immediate_miss"]
fn production_realtime_reservation_contention_has_one_owner_and_one_immediate_miss() {
    deep_builder(2).check(|| {
        let core = Arc::new(LoomCompletionCore::new(2, 1));
        let first_core = Arc::clone(&core);
        let first = thread::spawn(move || first_core.reserve_next());
        let second_core = Arc::clone(&core);
        let second = thread::spawn(move || second_core.reserve_next());
        let outcomes = [first.join().expect("first"), second.join().expect("second")];
        assert_eq!(
            outcomes.iter().filter(|outcome| outcome == &&Ok(0)).count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| {
                    outcome == &&Err(SendCompletionError::PhysicalCapacityExhausted)
                })
                .count(),
            1
        );
        core.cancel_unexposed_reservation(0)
            .expect("release unique winner");
        assert_eq!(core.reserve_next().expect("next bounded attempt"), 1);
        core.cancel_unexposed_reservation(1)
            .expect("release next sequence");
    });
}

fn focused_builder(actors: usize, preemptions: usize) -> loom::model::Builder {
    let mut model = loom::model::Builder::new();
    model.max_threads = actors + 1;
    model.preemption_bound = Some(preemptions);
    model.max_branches = FOCUSED_MAX_BRANCHES;
    eprintln!(
        "loom-model actors={actors} preemption_bound={preemptions} \
         permutation_limit=exhaustive-within-bound duration=unbounded \
         max_branches={FOCUSED_MAX_BRANCHES}"
    );
    model
}

fn deep_builder(actors: usize) -> loom::model::Builder {
    let mut model = loom::model::Builder::new();
    model.max_threads = actors + 1;
    model.max_branches = FOCUSED_MAX_BRANCHES;
    eprintln!(
        "loom-model actors={actors} preemption_bound=uncapped \
         permutation_limit=exhaustive duration=unbounded \
         max_branches={FOCUSED_MAX_BRANCHES}"
    );
    model
}

fn model_completion(sent: bool) {
    let model = deep_builder(2);
    model.check(move || {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        reserve_send(&core, 0).unwrap();
        assert_eq!(
            core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 3,
                },
            )
            .unwrap(),
            ControlObservation::Deferred
        );
        let applied = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));

        let control_core = Arc::clone(&core);
        let control_applied = Arc::clone(&applied);
        let control_rejected = Arc::clone(&rejected);
        let control = thread::spawn(move || {
            let observation = control_core
                .observe_peer_control(
                    0,
                    TestControl {
                        identity: 7,
                        observed: 2,
                    },
                )
                .unwrap();
            count_observation(observation, &control_applied, &control_rejected);
            observation
        });

        let completion_core = Arc::clone(&core);
        let completion_applied = Arc::clone(&applied);
        let completion_rejected = Arc::clone(&rejected);
        let completion = thread::spawn(move || {
            let disposition = if sent {
                completion_core.complete_send_success(0)
            } else {
                completion_core.complete_send_failure(0)
            }
            .unwrap();
            count_completion(disposition, &completion_applied, &completion_rejected);
        });

        let observation = control.join().unwrap();
        completion.join().unwrap();
        let applied = applied.load(Ordering::Relaxed);
        let rejected = rejected.load(Ordering::Relaxed);
        assert!(applied <= 1);
        assert!(rejected <= 1);
        assert!(applied + rejected <= 1);
        if observation == ControlObservation::Deferred {
            assert_eq!(applied + rejected, 1);
        }
        assert!(!matches!(
            core.state_for_test(0).unwrap(),
            SendCompletionState::InFlightDeferred
                | SendCompletionState::RetirementPendingDeferred
                | SendCompletionState::ApplyingSuccessByCompletion
                | SendCompletionState::RejectingFailureByCompletion
                | SendCompletionState::ApplyingByControl
                | SendCompletionState::RejectingByControl
        ));
    });
}

fn model_completion_retirement(sent: bool) {
    deep_builder(2).check(move || {
        let core = Arc::new(LoomCompletionCore::new(1, 1));
        reserve_send(&core, 0).unwrap();
        assert_eq!(
            core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 3,
                },
            )
            .unwrap(),
            ControlObservation::Deferred
        );
        assert_eq!(
            core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 2,
                },
            )
            .unwrap(),
            ControlObservation::Deferred
        );
        let applied = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let completion_core = Arc::clone(&core);
        let completion_applied = Arc::clone(&applied);
        let completion_rejected = Arc::clone(&rejected);
        let completion = thread::spawn(move || {
            let disposition = if sent {
                completion_core.complete_send_success(0)
            } else {
                completion_core.complete_send_failure(0)
            }
            .unwrap();
            count_completion(disposition, &completion_applied, &completion_rejected);
        });
        let retirement_core = Arc::clone(&core);
        let retirement = thread::spawn(move || retirement_core.request_retired());
        completion.join().unwrap();
        assert!(matches!(
            retirement.join().unwrap(),
            Ok(RetirementProgress::Complete | RetirementProgress::Draining)
        ));
        assert_eq!(
            core.complete_retirement().unwrap(),
            RetirementProgress::Complete
        );
        let applied = applied.load(Ordering::Relaxed);
        let rejected = rejected.load(Ordering::Relaxed);
        assert!(applied <= 1);
        assert!(rejected <= 1);
        assert_eq!(applied + rejected, 1);
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-success|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_success_disposes_every_accepted_control_once"]
fn production_core_success_disposes_every_accepted_control_once() {
    model_completion(true);
}

#[test]
#[doc = "pkthere-evidence|send-completion-failure|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_failure_rejects_every_deferred_control_once"]
fn production_core_failure_rejects_every_deferred_control_once() {
    model_completion(false);
}

#[test]
#[doc = "pkthere-evidence|send-completion-success-retirement|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_retirement_cannot_strand_or_double_apply_control"]
fn production_core_retirement_cannot_strand_or_double_apply_control() {
    model_completion_retirement(true);
}

#[test]
#[doc = "pkthere-evidence|send-completion-failure-retirement|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_failed_send_retirement_rejects_control_once"]
fn production_core_failed_send_retirement_rejects_control_once() {
    model_completion_retirement(false);
}

#[test]
#[doc = "pkthere-evidence|send-completion-duplicate-control|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_duplicate_control_retains_one_disposition_owner"]
fn production_core_duplicate_control_retains_one_disposition_owner() {
    deep_builder(2).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        reserve_send(&core, 0).unwrap();
        assert_eq!(
            core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 3,
                },
            )
            .unwrap(),
            ControlObservation::Deferred
        );
        let first_core = Arc::clone(&core);
        let first = thread::spawn(move || {
            first_core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 2,
                },
            )
        });
        let second_core = Arc::clone(&core);
        let second = thread::spawn(move || {
            second_core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 1,
                },
            )
        });
        let first = first.join().unwrap().unwrap();
        let second = second.join().unwrap().unwrap();
        assert!(matches!(
            first,
            ControlObservation::Deferred | ControlObservation::Conflict
        ));
        assert!(matches!(
            second,
            ControlObservation::Deferred | ControlObservation::Conflict
        ));
        assert!(
            matches!(first, ControlObservation::Deferred)
                || matches!(second, ControlObservation::Deferred)
        );
        let expected_observed = [(first, 2), (second, 1), (ControlObservation::Deferred, 3)]
            .into_iter()
            .filter_map(|(observation, observed)| {
                (observation == ControlObservation::Deferred).then_some(observed)
            })
            .min()
            .expect("the initially accepted control remains disposition-owned");
        assert_eq!(
            core.complete_send_success(0).unwrap(),
            CompletionDisposition::Apply(TestControl {
                identity: 7,
                observed: expected_observed,
            })
        );
        assert_eq!(
            core.state_for_test(0).unwrap(),
            SendCompletionState::ConsumedSent
        );
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-reservation-retirement-bounded|SEND-COMPLETION-CORE-001|bounded-model|loom|net::flow_state::icmp_sequence::send_completion_loom::bounded_core_reservation_cannot_cross_retirement"]
fn bounded_core_reservation_cannot_cross_retirement() {
    focused_builder(2, FOCUSED_PREEMPTIONS).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        let reserve_core = Arc::clone(&core);
        let reserve = thread::spawn(move || reserve_send(&reserve_core, 0));
        let retire_core = Arc::clone(&core);
        let retire = thread::spawn(move || retire_core.request_retired());
        let reserved = reserve.join().unwrap();
        let retired = retire.join().unwrap();
        if reserved.is_ok() {
            assert_eq!(
                core.complete_send_success(0).unwrap(),
                CompletionDisposition::None
            );
        }
        assert!(
            matches!(
                retired,
                Ok(RetirementProgress::Complete | RetirementProgress::Draining)
            ),
            "retirement outcome: {retired:?}"
        );
        let final_retirement = core.complete_retirement().unwrap();
        assert_eq!(
            final_retirement,
            RetirementProgress::Complete,
            "physical slots: {:?}",
            core.physical_slots_for_test()
        );
        assert!(
            matches!(reserved, Err(SendCompletionError::Retired) | Ok(())),
            "reservation outcome: {reserved:?}"
        );
        let terminal = core.state_for_test(0).unwrap();
        if reserved.is_ok() {
            assert_eq!(terminal, SendCompletionState::Retired);
        } else {
            assert!(matches!(
                terminal,
                SendCompletionState::Vacant | SendCompletionState::Retired
            ));
        }
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-reservation-retirement-deep|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_reservation_cannot_cross_retirement"]
fn production_core_reservation_cannot_cross_retirement() {
    deep_builder(1).check(|| {
        for reservation_wins in [false, true] {
            let core = LoomCompletionCore::new(1, 1);
            if reservation_wins {
                reserve_send(&core, 0).unwrap();
                assert!(matches!(
                    core.request_retired().unwrap(),
                    RetirementProgress::Complete | RetirementProgress::Draining
                ));
                assert_eq!(
                    core.complete_send_success(0).unwrap(),
                    CompletionDisposition::None
                );
            } else {
                assert_eq!(
                    core.request_retired().unwrap(),
                    RetirementProgress::Complete
                );
                assert_eq!(reserve_send(&core, 0), Err(SendCompletionError::Retired));
            }
            assert_eq!(
                core.complete_retirement().unwrap(),
                RetirementProgress::Complete
            );
            assert!(matches!(
                core.state_for_test(0).unwrap(),
                SendCompletionState::Vacant | SendCompletionState::Retired
            ));
        }
    });
}

#[test]
#[doc = "pkthere-evidence|send-arm-control-retirement-bounded|SEND-COMPLETION-CORE-001|bounded-model|loom|net::flow_state::icmp_sequence::send_completion_loom::bounded_core_arm_control_and_retirement_dispose_every_accepted_control"]
fn bounded_core_arm_control_and_retirement_dispose_every_accepted_control() {
    focused_builder(3, FOCUSED_PREEMPTIONS).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        assert_eq!(core.reserve_next().unwrap(), 0);
        let applied = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));

        let arm_core = Arc::clone(&core);
        let arm = thread::spawn(move || arm_core.arm_send(0));
        let control_core = Arc::clone(&core);
        let control_applied = Arc::clone(&applied);
        let control_rejected = Arc::clone(&rejected);
        let control = thread::spawn(move || {
            let observation = control_core
                .observe_peer_control(
                    0,
                    TestControl {
                        identity: 9,
                        observed: 1,
                    },
                )
                .unwrap();
            count_observation(observation, &control_applied, &control_rejected);
            observation
        });
        let retirement_core = Arc::clone(&core);
        let retirement = thread::spawn(move || retirement_core.request_retired());

        let arm = arm.join().unwrap();
        match arm {
            Ok(ArmSendDisposition::Armed) => {
                let disposition = core.complete_send_failure(0).unwrap();
                count_completion(disposition, &applied, &rejected);
            }
            Ok(ArmSendDisposition::Retired(disposition)) => {
                count_completion(disposition, &applied, &rejected);
            }
            Err(SendCompletionError::Retired) => {}
            Err(error) => panic!("unexpected arm failure: {error:?}"),
        }
        let observation = control.join().unwrap();
        assert!(matches!(
            retirement.join().unwrap(),
            Ok(RetirementProgress::Complete | RetirementProgress::Draining)
        ));
        let final_retirement = core.complete_retirement().unwrap();
        assert_eq!(
            final_retirement,
            RetirementProgress::Complete,
            "physical slots: {:?}",
            core.physical_slots_for_test()
        );
        let applied = applied.load(Ordering::Relaxed);
        let rejected = rejected.load(Ordering::Relaxed);
        assert!(applied <= 1);
        assert!(rejected <= 1);
        assert!(applied + rejected <= 1);
        if observation == ControlObservation::Deferred {
            assert_eq!(applied + rejected, 1);
        }
    });
}

#[test]
#[doc = "pkthere-evidence|send-arm-control-retirement-deep|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_arm_control_and_retirement_dispose_every_accepted_control"]
fn production_core_arm_control_and_retirement_dispose_every_accepted_control() {
    deep_builder(1).check(|| {
        for retirement_wins in [false, true] {
            let core = LoomCompletionCore::new(1, 1);
            assert_eq!(core.reserve_next().unwrap(), 0);
            if retirement_wins {
                assert!(matches!(
                    core.request_retired().unwrap(),
                    RetirementProgress::Complete | RetirementProgress::Draining
                ));
                assert!(matches!(
                    core.arm_send(0),
                    Ok(ArmSendDisposition::Retired(_)) | Err(SendCompletionError::Retired)
                ));
            } else {
                assert!(matches!(
                    core.arm_send(0).unwrap(),
                    ArmSendDisposition::Armed
                ));
                assert_eq!(
                    core.observe_peer_control(
                        0,
                        TestControl {
                            identity: 9,
                            observed: 1,
                        },
                    )
                    .unwrap(),
                    ControlObservation::Deferred
                );
                assert!(matches!(
                    core.complete_send_failure(0).unwrap(),
                    CompletionDisposition::Reject(TestControl { identity: 9, .. })
                ));
                assert!(matches!(
                    core.request_retired().unwrap(),
                    RetirementProgress::Complete | RetirementProgress::Draining
                ));
            }
            assert_eq!(
                core.complete_retirement().unwrap(),
                RetirementProgress::Complete
            );
        }
    });
}

#[test]
#[doc = "pkthere-evidence|send-reservation-abandonment|SEND-RESERVATION-CLEANUP-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_abandoned_reservation_and_retirement_have_one_terminal_owner"]
fn production_core_abandoned_reservation_and_retirement_have_one_terminal_owner() {
    deep_builder(2).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        let sequence = core.reserve_next().unwrap();
        assert_eq!(sequence, 0);
        let cancel_core = Arc::clone(&core);
        let cancel = thread::spawn(move || cancel_core.cancel_unexposed_reservation(0));
        let retirement_core = Arc::clone(&core);
        let retirement = thread::spawn(move || retirement_core.request_retired());
        assert_eq!(cancel.join().unwrap().unwrap(), CompletionDisposition::None);
        let retired = retirement.join().unwrap();
        assert!(matches!(
            retired,
            Ok(RetirementProgress::Complete | RetirementProgress::Draining)
        ));
        let final_retirement = core.complete_retirement().unwrap();
        assert_eq!(
            final_retirement,
            RetirementProgress::Complete,
            "physical slots: {:?}",
            core.physical_slots_for_test()
        );
        assert_eq!(
            core.state_for_test(0).unwrap(),
            SendCompletionState::Retired
        );
        core.reset_retired().unwrap();
        assert_eq!(core.reserve_next().unwrap(), 0);
        assert_eq!(
            core.state_for_test(0).unwrap(),
            SendCompletionState::Reserved
        );
        core.cancel_unexposed_reservation(0).unwrap();
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-terminal-retirement|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_completion_and_retirement_have_one_terminal_owner"]
fn production_core_completion_and_retirement_have_one_terminal_owner() {
    deep_builder(2).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        reserve_send(&core, 0).unwrap();
        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || completion_core.complete_send_success(0).unwrap());
        let retirement_core = Arc::clone(&core);
        let retirement = thread::spawn(move || retirement_core.request_retired());
        assert_eq!(completion.join().unwrap(), CompletionDisposition::None);
        let retired = retirement.join().unwrap();
        assert!(matches!(
            retired,
            Ok(RetirementProgress::Complete | RetirementProgress::Draining)
        ));
        assert_eq!(
            core.complete_retirement().unwrap(),
            RetirementProgress::Complete
        );
        assert_eq!(
            core.state_for_test(0).unwrap(),
            SendCompletionState::Retired
        );
    });
}

#[test]
#[doc = "pkthere-evidence|session-binding-numeric-sequence-reuse|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_completion_and_binding_order_delayed_completion_before_same_numeric_sequence_reuse"]
fn production_completion_and_binding_order_delayed_completion_before_same_numeric_sequence_reuse() {
    deep_builder(2).check(|| {
        let binding = Arc::new(SessionBindingCoreV1::<LoomAtomicU64>::new_unbound());
        binding.install_initial().unwrap();
        let completion = Arc::new(LoomCompletionCore::new(1, 1));
        reserve_send(&completion, 0).unwrap();

        let old_binding = Arc::clone(&binding);
        let old_completion = Arc::clone(&completion);
        let (old_claimed_tx, old_claimed_rx) = mpsc::channel();
        let (writer_checked_tx, writer_checked_rx) = mpsc::channel();
        let (old_completed_tx, old_completed_rx) = mpsc::channel();
        let completer = thread::spawn(move || {
            let old_lease = old_binding.acquire().unwrap();
            old_claimed_tx.send(()).unwrap();
            writer_checked_rx.recv().unwrap();
            assert_eq!(
                old_completion.complete_send_success(0).unwrap(),
                CompletionDisposition::None
            );
            old_lease.terminal_release();
            old_completed_tx.send(()).unwrap();
        });

        let next_binding = Arc::clone(&binding);
        let next_completion = Arc::clone(&completion);
        let reuser = thread::spawn(move || {
            old_claimed_rx.recv().unwrap();
            assert_eq!(
                next_binding.begin_rebind().err(),
                Some(SessionBindingErrorV1::Busy),
                "the old completion lease must exclude physical-session reuse"
            );
            writer_checked_tx.send(()).unwrap();
            old_completed_rx.recv().unwrap();
            let rebind = next_binding.begin_rebind().unwrap();
            assert!(matches!(
                next_completion.request_retired().unwrap(),
                RetirementProgress::Complete | RetirementProgress::Draining
            ));
            assert_eq!(
                next_completion.complete_retirement().unwrap(),
                RetirementProgress::Complete
            );
            next_completion.reset_retired().unwrap();
            rebind.commit().unwrap();
            assert_eq!(next_completion.reserve_next().unwrap(), 0);
            next_completion.cancel_unexposed_reservation(0).unwrap();
        });

        completer.join().unwrap();
        reuser.join().unwrap();
        assert_eq!(binding.generation_for_test(), Ok(2));
        assert_eq!(completion.allocated().unwrap(), 1);
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-conflicting-control|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_conflicting_controls_have_one_deferred_owner"]
fn production_core_conflicting_controls_have_one_deferred_owner() {
    deep_builder(2).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(1, 1));
        reserve_send(&core, 0).unwrap();
        assert_eq!(
            core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 3,
                },
            )
            .unwrap(),
            ControlObservation::Deferred
        );
        let first_core = Arc::clone(&core);
        let first = thread::spawn(move || {
            first_core.observe_peer_control(
                0,
                TestControl {
                    identity: 7,
                    observed: 2,
                },
            )
        });
        let second_core = Arc::clone(&core);
        let second = thread::spawn(move || {
            second_core.observe_peer_control(
                0,
                TestControl {
                    identity: 8,
                    observed: 1,
                },
            )
        });
        let first = first.join().unwrap().unwrap();
        let second = second.join().unwrap().unwrap();
        assert!(matches!(
            first,
            ControlObservation::Deferred | ControlObservation::Conflict
        ));
        assert!(matches!(
            second,
            ControlObservation::Deferred | ControlObservation::Conflict
        ));
        let applied = core.complete_send_success(0).unwrap();
        assert!(matches!(
            applied,
            CompletionDisposition::Apply(TestControl { identity: 7, .. })
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|send-completion-two-sequence-slot|SEND-DEFERRED-SLOTS-001|production-core|loom|net::flow_state::icmp_sequence::send_completion_loom::production_core_two_sequences_have_independent_deferred_slots"]
fn production_core_two_sequences_have_independent_deferred_slots() {
    deep_builder(2).check(|| {
        let core = Arc::new(SendCompletionV1::<
            AtomicU32,
            AtomicU64,
            LoomStore,
            TestControl,
        >::new(2, 2));
        reserve_send(&core, 0).unwrap();
        reserve_send(&core, 1).unwrap();
        let first_core = Arc::clone(&core);
        let first = thread::spawn(move || {
            first_core
                .observe_peer_control(
                    0,
                    TestControl {
                        identity: 7,
                        observed: 2,
                    },
                )
                .unwrap()
        });
        let second_core = Arc::clone(&core);
        let second = thread::spawn(move || {
            second_core
                .observe_peer_control(
                    1,
                    TestControl {
                        identity: 8,
                        observed: 1,
                    },
                )
                .unwrap()
        });
        let first = first.join().unwrap();
        let second = second.join().unwrap();
        assert_eq!(first, ControlObservation::Deferred);
        assert_eq!(second, ControlObservation::Deferred);
        assert_ne!(
            core.deferred_slot_for_test(0).unwrap(),
            core.deferred_slot_for_test(1).unwrap(),
            "distinct sequences must never share deferred-control ownership"
        );
        let first_completion = core.complete_send_success(0).unwrap();
        let second_completion = core.complete_send_success(1).unwrap();
        assert_eq!(
            usize::from(matches!(first_completion, CompletionDisposition::Apply(_)))
                + usize::from(matches!(second_completion, CompletionDisposition::Apply(_))),
            2
        );
    });
}

#[test]
#[should_panic(expected = "weakened split ownership stranded a control")]
#[doc = "pkthere-evidence|send-completion-weakened-stranding|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::flow_state::icmp_sequence::send_completion_loom::weakened_split_pending_check_recreates_the_stranded_control"]
fn weakened_split_pending_check_recreates_the_stranded_control() {
    focused_builder(2, FOCUSED_PREEMPTIONS).check(|| {
        let in_flight = Arc::new(AtomicU32::new(1));
        let pending = Arc::new(AtomicU32::new(0));
        let slot = Arc::new(Mutex::new(false));
        let completion_pending = Arc::clone(&pending);
        let completion_slot = Arc::clone(&slot);
        let completion = thread::spawn(move || {
            if completion_pending.load(Ordering::Acquire) != 0 {
                *completion_slot.lock().unwrap() = false;
            }
        });
        let control_in_flight = Arc::clone(&in_flight);
        let control_pending = Arc::clone(&pending);
        let control_slot = Arc::clone(&slot);
        let control = thread::spawn(move || {
            if control_in_flight.load(Ordering::Acquire) == 1 {
                *control_slot.lock().unwrap() = true;
                control_pending.store(1, Ordering::Release);
            }
        });
        completion.join().unwrap();
        control.join().unwrap();
        assert!(
            !*slot.lock().unwrap(),
            "weakened split ownership stranded a control"
        );
    });
}
