#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::flow_state::SessionActivationSequenceEvidenceV1;
use crate::flow_state::tests::FlowOwnershipIdV1;
use crate::flow_state::tests::FlowRuntimeStateV1;
use crate::flow_state::tests::SessionId;
use crate::flow_state::tests::recovery_core::AvailableRecoveryPayloadAttemptV1;
use crate::flow_state::tests::recovery_core::AvailableRecoveryPayloadV1;
use crate::flow_state::tests::recovery_core::CompletedRecoverySendV1;
use crate::flow_state::tests::recovery_core::RecoveryExpiryTransitionV1;
use crate::flow_state::tests::recovery_core::RecoveryRecognitionTransitionV1;
use crate::flow_state::tests::recovery_core::RecoverySendCompletionTransitionV1;
use crate::flow_state::tests::recovery_core::RecoveryShutdownTransitionV1;
use crate::flow_state::tests::recovery_core::test_support::bind_restart_modeled_at;
use crate::flow_state::tests::recovery_core::test_support::weakened_rebind_slot;
use crate::flow_state::tests::recovery_core::{
    BoundRecoveryCustodySlotV1, RecoveryExpiryEvidenceV1, RecoveryInitialSendCompletionV1,
    RecoveryPayloadCustodyV1, RecoveryResetTransitionV1, RecoverySendLeaseV1,
};
use crate::flow_state::{RecoveryPayloadSendKeyV1, RecoveryPayloadSendTokenV1};
use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::SessionKey;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::claim_prepared_outbound_session;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::icmp_sequence::outbound_data_reservation;
use crate::runtime_support::RecoveryShutdownEvidenceV1;
use crate::runtime_support::modeled_recovery_shutdown_evidence_after_publication_for_test;
use crate::worker_support::ModeledInitialRecoveryBackendV1;
use crate::worker_support::ModeledRecoverySocketBackendV1;
use crate::worker_support::StableProtocolReservationV1;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

const RECOVERY_MODEL_STACK_BYTES: usize = 4 * 1024 * 1024;

fn token() -> RecoveryPayloadSendTokenV1 {
    RecoveryPayloadSendTokenV1 {
        key: RecoveryPayloadSendKeyV1 {
            flow_owner: FlowOwnershipIdV1::modeled_for_test(71),
            session: SessionId::new(7).expect("session"),
            attempt: 1,
        },
    }
}

fn shutdown_evidence() -> RecoveryShutdownEvidenceV1 {
    modeled_recovery_shutdown_evidence_after_publication_for_test()
}

fn sending_core() -> (RecoveryPayloadCustodyV1<u8>, RecoverySendLeaseV1<u8>) {
    sending_core_for(FlowOwnershipIdV1::modeled_for_test(71))
}

fn sending_core_for(
    flow_owner: super::FlowOwnershipIdV1,
) -> (RecoveryPayloadCustodyV1<u8>, RecoverySendLeaseV1<u8>) {
    sending_core_for_deadline(
        flow_owner,
        std::time::Instant::now() + std::time::Duration::from_secs(1),
    )
}

fn sending_core_for_deadline(
    flow_owner: super::FlowOwnershipIdV1,
    absolute_deadline: std::time::Instant,
) -> (RecoveryPayloadCustodyV1<u8>, RecoverySendLeaseV1<u8>) {
    sending_core_for_session_deadline(flow_owner, token().key.session, absolute_deadline)
}

fn sending_core_for_session_deadline(
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
    absolute_deadline: std::time::Instant,
) -> (RecoveryPayloadCustodyV1<u8>, RecoverySendLeaseV1<u8>) {
    let completion = RecoveryInitialSendCompletionV1::scripted_failed(session, 1);
    let (_, _, core) = RecoveryPayloadCustodyV1::new_after_initial_send(
        flow_owner,
        41,
        absolute_deadline,
        completion,
    );
    let now = core.retry_deadline().expect("failed send retry deadline");
    let mut slot = Some(core);
    let lease = BoundRecoveryCustodySlotV1::bind(&mut slot)
        .expect("bind exact custody slot")
        .sample_due_at_for_test(now)
        .expect("lease ownership")
        .expect("due lease");
    assert_eq!(lease.key().session, session);
    assert_eq!(lease.key().attempt, token().key.attempt);
    assert_eq!(lease.key().flow_owner, flow_owner);
    (slot.take().expect("installed in-flight owner"), lease)
}

fn scripted_sending_core_for_session(
    flow_owner: super::FlowOwnershipIdV1,
    session: SessionId,
) -> (RecoveryPayloadCustodyV1<u8>, RecoverySendLeaseV1<u8>) {
    let (_, _, core) = RecoveryPayloadCustodyV1::new_after_initial_send(
        flow_owner,
        41,
        std::time::Instant::now() + std::time::Duration::from_secs(1),
        RecoveryInitialSendCompletionV1::scripted_failed(session, 1),
    );
    let due = core.retry_deadline().expect("scripted retry deadline");
    let mut slot = Some(core);
    let lease = BoundRecoveryCustodySlotV1::bind(&mut slot)
        .expect("bind scripted exact custody slot")
        .sample_due_at_for_test(due)
        .expect("scripted lease ownership")
        .expect("scripted due lease");
    (slot.take().expect("scripted in-flight owner"), lease)
}

fn actual_initial_failed_send(session: SessionId) -> RecoveryInitialSendCompletionV1 {
    actual_initial_send(session, ModeledInitialRecoveryBackendV1::failed())
}

fn actual_initial_send(
    session: SessionId,
    backend: ModeledInitialRecoveryBackendV1,
) -> RecoveryInitialSendCompletionV1 {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
    install_outbound_request_session(&arena, session)
        .expect("install modeled recovery session through production arena");
    let capability = arena.worker_capability();
    let prepared = claim_prepared_outbound_session(&capability, session)
        .expect("claim production outbound recovery session");
    let protocol = StableProtocolReservationV1::acquire_protocol(outbound_data_reservation(
        Some(prepared),
        true,
        true,
    ))
    .expect("reserve production recovery-bearing data protocol");
    let completion = backend
        .execute(protocol)
        .expect("modeled backend consumes production sequence transaction");
    capability.retire_control_plane();
    completion
}

fn initial_backend_failure_requires_retry(weakened: bool) {
    loom::model(move || {
        let scheduled = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let backend = if weakened {
                    ModeledInitialRecoveryBackendV1::weakened_failed_as_sent()
                } else {
                    ModeledInitialRecoveryBackendV1::failed()
                };
                let completion = actual_initial_send(token().key.session, backend);
                let (_, _, core) = RecoveryPayloadCustodyV1::new_after_initial_send(
                    token().key.flow_owner,
                    41_u8,
                    std::time::Instant::now() + std::time::Duration::from_secs(1),
                    completion,
                );
                let scheduled = core.retry_deadline().is_some();
                match core.finish_for_shutdown(shutdown_evidence()) {
                    RecoveryShutdownTransitionV1::Finished(payload) => {
                        assert_eq!(payload.finish(), 41);
                    }
                    RecoveryShutdownTransitionV1::AwaitingSendCompletion(_) => {
                        panic!("terminal initial backend left an in-flight send");
                    }
                }
                scheduled
            })
            .expect("initial backend actor")
            .join()
            .expect("initial backend finality");
        assert!(
            scheduled,
            "failed actual initial backend was relabelled as sent"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|initial-backend-causal-retry|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::initial_failed_backend_mints_retry_from_actual_completion"]
fn initial_failed_backend_mints_retry_from_actual_completion() {
    initial_backend_failure_requires_retry(false);
}

#[test]
#[should_panic(expected = "failed actual initial backend was relabelled as sent")]
#[doc = "pkthere-evidence|initial-backend-relabel-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_initial_backend_relabels_failure_as_sent"]
fn weakened_initial_backend_relabels_failure_as_sent() {
    initial_backend_failure_requires_retry(true);
}

fn available_payload(
    flow_owner: super::FlowOwnershipIdV1,
    absolute_deadline: std::time::Instant,
) -> AvailableRecoveryPayloadV1<u8> {
    let completion = RecoveryInitialSendCompletionV1::scripted_failed(token().key.session, 1);
    let (_, _, core) = RecoveryPayloadCustodyV1::new_after_initial_send(
        flow_owner,
        41,
        absolute_deadline,
        completion,
    );
    let AvailableRecoveryPayloadAttemptV1::Claimed(payload) = core.claim_available_payload() else {
        panic!("failed initial send must leave available retry payload")
    };
    payload
}

fn actual_recognition(session: SessionId) -> SessionActivationSequenceEvidenceV1 {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
    install_outbound_request_session(&arena, session)
        .expect("install modeled recognition session through production arena");
    let capability = arena.worker_capability();
    let prepared = claim_prepared_outbound_session(&capability, session)
        .expect("claim production outbound recognition session");
    let protocol = StableProtocolReservationV1::acquire_protocol(outbound_data_reservation(
        Some(prepared),
        true,
        true,
    ))
    .expect("reserve production recognition-bearing data protocol");
    let completion = ModeledInitialRecoveryBackendV1::sent()
        .execute(protocol)
        .expect("modeled backend consumes production sent sequence transaction");
    let (_, sequence) = completion.identity();
    let key =
        SessionKey::initial(session).expect("modeled recognition uses an initial session key");
    let activated = SessionActivated::new(key, sequence);
    let evidence = SessionActivationSequenceEvidenceV1::from_sequence_for_test(
        &capability,
        activated,
        std::time::Instant::now(),
    );
    capability.retire_control_plane();
    evidence
}

fn backend_sent<Payload>(
    lease: RecoverySendLeaseV1<Payload>,
    sequence: u16,
) -> CompletedRecoverySendV1<Payload> {
    ModeledRecoverySocketBackendV1::pass_from(sequence)
        .execute(lease)
        .expect("modeled socket terminal remains bound to its exact recovery lease")
}

fn backend_failed<Payload>(
    lease: RecoverySendLeaseV1<Payload>,
) -> CompletedRecoverySendV1<Payload> {
    ModeledRecoverySocketBackendV1::drop_first(1)
        .execute(lease)
        .expect("modeled socket failure remains bound to its exact recovery lease")
}

fn apply_shutdown<Payload>(
    transition: RecoveryShutdownTransitionV1<Payload>,
    slot: &mut Option<RecoveryPayloadCustodyV1<Payload>>,
) -> bool {
    match transition {
        RecoveryShutdownTransitionV1::Finished(_payload) => {
            *slot = None;
            true
        }
        RecoveryShutdownTransitionV1::AwaitingSendCompletion(core) => {
            *slot = Some(core);
            false
        }
    }
}

fn apply_recognition<Payload>(
    transition: RecoveryRecognitionTransitionV1<Payload>,
    slot: &mut Option<RecoveryPayloadCustodyV1<Payload>>,
) -> bool {
    match transition {
        RecoveryRecognitionTransitionV1::Finished(_payload) => {
            *slot = None;
            true
        }
        RecoveryRecognitionTransitionV1::Retained(core) => {
            *slot = Some(core);
            false
        }
    }
}

fn apply_completion<Payload>(
    transition: RecoverySendCompletionTransitionV1<Payload>,
    slot: &mut Option<RecoveryPayloadCustodyV1<Payload>>,
) -> (bool, bool, Option<ResetRequired>) {
    match transition {
        RecoverySendCompletionTransitionV1::Finished {
            payload: _payload,
            pending_reset,
            shutdown_requested,
        } => {
            *slot = None;
            (true, shutdown_requested, pending_reset)
        }
        RecoverySendCompletionTransitionV1::Retained {
            core,
            pending_reset,
        } => {
            *slot = Some(core);
            (false, false, pending_reset)
        }
    }
}

#[test]
#[doc = "pkthere-evidence|recovery-send-lifecycle|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_core_timeout_and_completion_have_one_terminal_owner"]
fn production_recovery_core_timeout_and_completion_have_one_terminal_owner() {
    loom::model(|| {
        let (initial, lease) = sending_core();
        let core = Arc::new(Mutex::new(Some(initial)));
        let timeout_core = Arc::clone(&core);
        let timeout = thread::spawn(move || {
            let mut slot = timeout_core.lock().expect("timeout lock");
            let transition = slot
                .take()
                .expect("exact timeout owner")
                .finish_for_shutdown(shutdown_evidence());
            !apply_shutdown(transition, &mut slot)
        });
        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || {
            let mut slot = completion_core.lock().expect("completion lock");
            let transition = slot
                .take()
                .expect("exact completion owner")
                .complete_send(backend_sent(lease, 9))
                .expect("sealed completion");
            apply_completion(transition, &mut slot)
        });
        let timeout_awaited = timeout.join().expect("timeout actor");
        let completion = completion.join().expect("completion actor");
        if timeout_awaited {
            assert!(completion.1);
            assert!(completion.0);
        } else {
            assert!(!completion.1);
            assert!(!completion.0);
        }
        assert!(core.lock().expect("terminal lock").is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-recognition-completion|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_core_recognition_and_send_completion_do_not_lose_ownership"]
fn production_recovery_core_recognition_and_send_completion_do_not_lose_ownership() {
    loom::model(|| {
        let (initial, lease) = sending_core();
        let core = Arc::new(Mutex::new(Some(initial)));
        let recognition_core = Arc::clone(&core);
        let recognition = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let mut slot = recognition_core.lock().expect("recognition lock");
                let transition = slot
                    .take()
                    .expect("exact recognition owner")
                    .observe_sequence_activation_for_test(actual_recognition(token().key.session))
                    .expect("sealed recognition");
                apply_recognition(transition, &mut slot)
            })
            .expect("recognition actor spawn");
        let completion_core = Arc::clone(&core);
        let completion = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let mut slot = completion_core.lock().expect("completion lock");
                let transition = slot
                    .take()
                    .expect("exact completion owner")
                    .complete_send(backend_sent(lease, 9))
                    .expect("sealed completion");
                apply_completion(transition, &mut slot)
            })
            .expect("completion actor spawn");
        let recognition = recognition.join().expect("recognition actor");
        let completion = completion.join().expect("completion actor");
        if recognition {
            assert!(!completion.0);
        } else {
            assert!(completion.0);
        }
        assert!(core.lock().expect("terminal lock").is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-recognition-send-shutdown-race|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_typestates_have_one_terminal_owner_across_recognition_send_and_shutdown"]
fn production_recovery_typestates_have_one_terminal_owner_across_recognition_send_and_shutdown() {
    loom::model(|| {
        let (initial, lease) = sending_core();
        let core = Arc::new(Mutex::new(Some(initial)));
        let terminals = Arc::new(AtomicUsize::new(0));

        let recognition_core = Arc::clone(&core);
        let recognition_terminals = Arc::clone(&terminals);
        let recognition = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let mut slot = recognition_core.lock().expect("recognition lock");
                let Some(owner) = slot.take() else {
                    return;
                };
                let transition = owner
                    .observe_sequence_activation_for_test(actual_recognition(token().key.session))
                    .expect("sealed recognition");
                if apply_recognition(transition, &mut slot) {
                    recognition_terminals.fetch_add(1, Ordering::Relaxed);
                }
            })
            .expect("recognition actor spawn");

        let shutdown_core = Arc::clone(&core);
        let shutdown_terminals = Arc::clone(&terminals);
        let shutdown = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let mut slot = shutdown_core.lock().expect("shutdown lock");
                let Some(owner) = slot.take() else {
                    return;
                };
                let transition = owner.finish_for_shutdown(shutdown_evidence());
                if apply_shutdown(transition, &mut slot) {
                    shutdown_terminals.fetch_add(1, Ordering::Relaxed);
                }
            })
            .expect("shutdown actor spawn");

        let completion_core = Arc::clone(&core);
        let completion_terminals = Arc::clone(&terminals);
        let completion = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(move || {
                let mut slot = completion_core.lock().expect("completion lock");
                let Some(owner) = slot.take() else {
                    return;
                };
                let transition = owner
                    .complete_send(backend_sent(lease, 9))
                    .expect("sealed completion");
                if apply_completion(transition, &mut slot).0 {
                    completion_terminals.fetch_add(1, Ordering::Relaxed);
                }
            })
            .expect("completion actor spawn");

        recognition.join().expect("recognition actor");
        shutdown.join().expect("shutdown actor");
        completion.join().expect("completion actor");
        assert_eq!(terminals.load(Ordering::Relaxed), 1);
        assert!(core.lock().expect("final owner lock").is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-deferred-reset|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_core_deferred_reset_is_returned_exactly_once"]
fn production_recovery_core_deferred_reset_is_returned_exactly_once() {
    loom::model(|| {
        let (initial, lease) = sending_core();
        let core = Arc::new(Mutex::new(Some(initial)));
        let reset = ResetRequired::new(
            token().key.session,
            9,
            None,
            std::num::NonZeroU64::new(3).expect("challenge"),
        );
        let reset_core = Arc::clone(&core);
        let defer = thread::spawn(move || {
            let mut slot = reset_core.lock().expect("reset lock");
            let transition = slot.take().expect("exact reset owner").defer_reset(reset);
            let deferred = matches!(transition, RecoveryResetTransitionV1::Deferred(_));
            *slot = Some(match transition {
                RecoveryResetTransitionV1::Deferred(core)
                | RecoveryResetTransitionV1::Rejected(core) => core,
            });
            deferred
        });
        let completion_core = Arc::clone(&core);
        let completion = thread::spawn(move || {
            let mut slot = completion_core.lock().expect("completion lock");
            let transition = slot
                .take()
                .expect("exact completion owner")
                .complete_send(backend_failed(lease))
                .expect("sealed completion");
            apply_completion(transition, &mut slot)
        });
        let deferred = defer.join().expect("reset actor");
        let completion = completion.join().expect("completion actor");
        if deferred {
            assert_eq!(completion.2, Some(reset));
        } else {
            assert_eq!(completion.2, None);
        }
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-custody-nonce|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_flow_nonce_rejects_wrong_custody_with_equal_session_attempt"]
fn production_flow_nonce_rejects_wrong_custody_with_equal_session_attempt() {
    loom::model(|| {
        let (_owner_a, lease_a) = sending_core_for(FlowOwnershipIdV1::modeled_for_test(71));
        let (owner_b, _lease_b) = sending_core_for(FlowOwnershipIdV1::modeled_for_test(72));
        let completed_a = backend_sent(lease_a, 9);
        assert!(owner_b.complete_send(completed_a).is_err());
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-session-identity|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_session_identity_rejects_wrong_custody_with_equal_flow_attempt"]
fn production_session_identity_rejects_wrong_custody_with_equal_flow_attempt() {
    loom::model(|| {
        let flow = FlowOwnershipIdV1::modeled_for_test(73);
        let session_a = SessionId::new(31).expect("first session");
        let session_b = SessionId::new(32).expect("second session");
        let (_owner_a, lease_a) = scripted_sending_core_for_session(flow, session_a);
        let (owner_b, _lease_b) = scripted_sending_core_for_session(flow, session_b);
        assert!(owner_b.complete_send(backend_sent(lease_a, 9)).is_err());
    });
}

#[test]
#[should_panic(expected = "weakened due transaction installed into foreign storage")]
#[doc = "pkthere-evidence|recovery-due-storage-binding-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_due_transaction_can_install_into_foreign_storage_only_after_rebinding_its_carried_slot"]
fn weakened_due_transaction_can_install_into_foreign_storage_only_after_rebinding_its_carried_slot()
{
    loom::model(|| {
        let flow = FlowOwnershipIdV1::modeled_for_test(75);
        let completion = RecoveryInitialSendCompletionV1::scripted_failed(token().key.session, 1);
        let (_, _, core) = RecoveryPayloadCustodyV1::new_after_initial_send(
            flow,
            41_u8,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            completion,
        );
        let due = core.retry_deadline().expect("retry deadline");
        let mut exact_slot = Some(core);
        let mut foreign_slot = None;
        let bound = BoundRecoveryCustodySlotV1::bind(&mut exact_slot).expect("bind exact slot");
        let _lease = weakened_rebind_slot(bound, &mut foreign_slot)
            .sample_due_at_for_test(due)
            .expect("weakened due")
            .expect("due lease");
        assert!(
            exact_slot.is_some(),
            "weakened due transaction installed into foreign storage"
        );
    });
}

#[test]
#[should_panic(expected = "weakened recovery session identity crossed custody")]
#[doc = "pkthere-evidence|recovery-session-identity-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_session_check_allows_equal_flow_attempt_to_cross_custody"]
fn weakened_session_check_allows_equal_flow_attempt_to_cross_custody() {
    loom::model(|| {
        let flow = FlowOwnershipIdV1::modeled_for_test(74);
        let session_a = SessionId::new(33).expect("first session");
        let session_b = SessionId::new(34).expect("second session");
        let (_owner_a, lease_a) = scripted_sending_core_for_session(flow, session_a);
        let (owner_b, _lease_b) = scripted_sending_core_for_session(flow, session_b);
        let accepted = owner_b
            .weakened_complete_foreign_session_for_test(backend_sent(lease_a, 9))
            .is_ok();
        assert!(
            !accepted,
            "weakened recovery session identity crossed custody"
        );
    });
}

#[test]
#[should_panic(expected = "weakened recovery owner duplicated")]
#[doc = "pkthere-evidence|recovery-owner-weakened-control|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_recovery_owner_without_consuming_transition_can_terminalize_twice"]
fn weakened_recovery_owner_without_consuming_transition_can_terminalize_twice() {
    loom::model(|| {
        let terminalizations = thread::Builder::new()
            .stack_size(RECOVERY_MODEL_STACK_BYTES)
            .spawn(|| {
                let (_, _, owner) = RecoveryPayloadCustodyV1::new_after_initial_send(
                    token().key.flow_owner,
                    41_u8,
                    std::time::Instant::now() + std::time::Duration::from_secs(1),
                    actual_initial_failed_send(token().key.session),
                );
                // This is the single weakened fact: the exact production
                // owner is duplicated. Production has no Clone/extraction
                // surface for it.
                let duplicate = owner.weakened_duplicate_owner_for_test();
                [
                    owner.finish_for_shutdown(shutdown_evidence()),
                    duplicate.finish_for_shutdown(shutdown_evidence()),
                ]
                .into_iter()
                .map(|transition| match transition {
                    RecoveryShutdownTransitionV1::Finished(payload) => {
                        usize::from(payload.finish() == 41)
                    }
                    RecoveryShutdownTransitionV1::AwaitingSendCompletion(_) => 0,
                })
                .sum::<usize>()
            })
            .expect("weakened duplicate actor spawn")
            .join()
            .expect("weakened duplicate actor");
        assert!(terminalizations <= 1, "weakened recovery owner duplicated");
    });
}

#[test]
#[should_panic(expected = "weakened recovery completion crossed lease identity")]
#[doc = "pkthere-evidence|recovery-lease-pairing-weakened-control|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_completion_without_exact_lease_identity_crosses_transactions"]
fn weakened_completion_without_exact_lease_identity_crosses_transactions() {
    loom::model(|| {
        let (core, lease) = sending_core();
        let foreign = RecoveryPayloadSendKeyV1 {
            flow_owner: FlowOwnershipIdV1::modeled_for_test(72),
            session: SessionId::new(8).expect("foreign session"),
            attempt: 1,
        };
        let completed = lease.weakened_resolve_without_identity_check_for_test(
            ModeledRecoverySocketBackendV1::weakened_terminal_for_foreign_token(foreign, Some(9)),
        );
        let accepted = core.complete_send(completed).is_ok();
        assert!(
            !accepted,
            "weakened recovery completion crossed lease identity"
        );
    });
}

#[test]
#[should_panic(expected = "weakened recovery custody accepted a foreign flow nonce")]
#[doc = "pkthere-evidence|recovery-custody-nonce-weakened-control|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_flow_nonce_check_allows_wrong_custody_pairing_with_equal_session_attempt"]
fn weakened_flow_nonce_check_allows_wrong_custody_pairing_with_equal_session_attempt() {
    loom::model(|| {
        let (_owner_a, lease_a) = sending_core_for(FlowOwnershipIdV1::modeled_for_test(71));
        let (owner_b, _lease_b) = sending_core_for(FlowOwnershipIdV1::modeled_for_test(72));
        let completed_a = backend_sent(lease_a, 9);
        let accepted = owner_b
            .weakened_complete_foreign_custody_for_test(completed_a)
            .is_ok();
        assert!(
            !accepted,
            "weakened recovery custody accepted a foreign flow nonce"
        );
    });
}

#[test]
#[should_panic(expected = "fabricated recognition bypassed packet-bound sequence evidence")]
#[doc = "pkthere-evidence|recovery-recognition-evidence-weakened-control|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_fabricated_recognition_without_sequence_evidence_is_rejected"]
fn weakened_fabricated_recognition_without_sequence_evidence_is_rejected() {
    loom::model(|| {
        let (owner, _lease) = sending_core();
        let transition = owner
            .weakened_observe_session_without_sequence_evidence_for_test(token().key.session)
            .expect("weakened recognition has matching scalar identity");
        assert!(
            !matches!(
                transition,
                super::recovery_core::RecoveryRecognitionTransitionV1::Retained(_)
            ),
            "fabricated recognition bypassed packet-bound sequence evidence"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-expiry-bound-clock|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_expiry_evidence_is_exact_before_at_and_after_bound_deadline"]
fn production_recovery_expiry_evidence_is_exact_before_at_and_after_bound_deadline() {
    loom::model(|| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let (before, _before_lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(81), deadline);
        assert!(matches!(
            before.sample_expiry_at_for_test(deadline - std::time::Duration::from_nanos(1)),
            super::recovery_core::RecoveryExpiryTransitionV1::Retained(_)
        ));

        let (at, _at_lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(82), deadline);
        assert!(matches!(
            at.sample_expiry_at_for_test(deadline),
            super::recovery_core::RecoveryExpiryTransitionV1::Terminal(
                super::recovery_core::RecoveryShutdownTransitionV1::AwaitingSendCompletion(_)
            )
        ));

        let (after, _after_lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(83), deadline);
        assert!(matches!(
            after.sample_expiry_at_for_test(deadline + std::time::Duration::from_nanos(1)),
            super::recovery_core::RecoveryExpiryTransitionV1::Terminal(_)
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-expiry-send-race|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_expiry_and_send_completion_have_one_terminal_owner"]
fn production_recovery_expiry_and_send_completion_have_one_terminal_owner() {
    loom::model(|| {
        let deadline = std::time::Instant::now();
        let (initial, lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(84), deadline);
        let core = Arc::new(Mutex::new(Some(initial)));
        let terminals = Arc::new(AtomicUsize::new(0));
        let expiry_core = Arc::clone(&core);
        let expiry_terminals = Arc::clone(&terminals);
        let expiry_actor = thread::spawn(move || {
            let mut slot = expiry_core.lock().expect("expiry owner");
            let transition = match slot
                .take()
                .expect("exact expiry owner")
                .sample_expiry_at_for_test(deadline)
            {
                RecoveryExpiryTransitionV1::Retained(core) => {
                    *slot = Some(core);
                    return;
                }
                RecoveryExpiryTransitionV1::Terminal(transition) => transition,
            };
            if apply_shutdown(transition, &mut slot) {
                expiry_terminals.fetch_add(1, Ordering::Relaxed);
            }
        });
        let completion_core = Arc::clone(&core);
        let completion_terminals = Arc::clone(&terminals);
        let completion_actor = thread::spawn(move || {
            let mut slot = completion_core.lock().expect("completion owner");
            let transition = slot
                .take()
                .expect("exact completion owner")
                .complete_send(backend_sent(lease, 9))
                .expect("bound backend completion");
            if apply_completion(transition, &mut slot).0 {
                completion_terminals.fetch_add(1, Ordering::Relaxed);
            }
        });
        expiry_actor.join().expect("expiry actor");
        completion_actor.join().expect("completion actor");
        assert_eq!(terminals.load(Ordering::Relaxed), 1);
        assert!(core.lock().expect("terminal owner").is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-expiry-deadline-identity|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_expiry_rejects_swapped_bound_deadline"]
fn production_recovery_expiry_rejects_swapped_bound_deadline() {
    loom::model(|| {
        let first_deadline = std::time::Instant::now();
        let second_deadline = first_deadline + std::time::Duration::from_secs(1);
        let (first, _first_lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(85), first_deadline);
        let (second, _second_lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(85), second_deadline);
        assert!(matches!(
            first.sample_expiry_at_for_test(first_deadline),
            super::recovery_core::RecoveryExpiryTransitionV1::Terminal(_)
        ));
        assert!(matches!(
            second.sample_expiry_at_for_test(first_deadline),
            super::recovery_core::RecoveryExpiryTransitionV1::Retained(_)
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-expiry-session-identity|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_expiry_rejects_swapped_bound_session"]
fn production_recovery_expiry_rejects_swapped_bound_session() {
    loom::model(|| {
        let deadline = std::time::Instant::now();
        let first_session = SessionId::new(21).expect("first session");
        let second_session = SessionId::new(22).expect("second session");
        let flow_owner = FlowOwnershipIdV1::modeled_for_test(86);
        let (first, _first_lease) =
            sending_core_for_session_deadline(flow_owner, first_session, deadline);
        let (second, _second_lease) =
            sending_core_for_session_deadline(flow_owner, second_session, deadline);
        assert!(matches!(
            first.sample_expiry_at_for_test(deadline),
            super::recovery_core::RecoveryExpiryTransitionV1::Terminal(_)
        ));
        assert!(matches!(
            second.sample_expiry_at_for_test(deadline),
            super::recovery_core::RecoveryExpiryTransitionV1::Terminal(_)
        ));
    });
}

#[test]
#[should_panic(expected = "caller-selected recovery expiry was accepted")]
#[doc = "pkthere-evidence|recovery-expiry-caller-time-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_caller_selected_recovery_expiry_bypasses_bound_clock"]
fn weakened_caller_selected_recovery_expiry_bypasses_bound_clock() {
    loom::model(|| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let (owner, _lease) =
            sending_core_for_deadline(FlowOwnershipIdV1::modeled_for_test(87), deadline);
        let fabricated = RecoveryExpiryEvidenceV1::weakened_from_caller_time_for_test(
            FlowOwnershipIdV1::modeled_for_test(87),
            token().key.session,
            deadline,
            deadline,
        );
        assert!(
            owner.finish_for_expiry(fabricated).is_err(),
            "caller-selected recovery expiry was accepted"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|recovery-restart-bound-session|RECOVERY-SEND-CORE-001|production-core|loom|net::flow_state::tests::recovery_core_loom::production_recovery_restart_permit_binds_selected_ready_session_and_scheduler_time"]
fn production_recovery_restart_permit_binds_selected_ready_session_and_scheduler_time() {
    loom::model(|| {
        let now = std::time::Instant::now();
        let payload = available_payload(
            FlowOwnershipIdV1::modeled_for_test(88),
            now + std::time::Duration::from_secs(10),
        );
        let selected = SessionId::new(17).expect("selected session");
        let ready = super::ReadySession {
            session_key: SessionKey::initial(selected).expect("selected key"),
        };
        let mut slot = None;
        let installed = bind_restart_modeled_at(payload, ready, &mut slot, now).commit_modeled();
        assert_eq!(installed, selected);
        let lease = BoundRecoveryCustodySlotV1::bind(&mut slot)
            .expect("bound restart installed exact custody")
            .sample_due_at_for_test(now)
            .expect("bound restart is due at its scheduler sample")
            .expect("bound restart did not use its scheduler sample");
        assert_eq!(lease.key().session, selected);
    });
}

#[test]
#[should_panic(expected = "swapped recovery restart session was accepted")]
#[doc = "pkthere-evidence|recovery-restart-session-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_recovery_restart_permit_allows_selected_session_swap"]
fn weakened_recovery_restart_permit_allows_selected_session_swap() {
    loom::model(|| {
        let now = std::time::Instant::now();
        let payload = available_payload(
            FlowOwnershipIdV1::modeled_for_test(89),
            now + std::time::Duration::from_secs(10),
        );
        let selected = SessionId::new(18).expect("selected session");
        let foreign = SessionId::new(19).expect("foreign session");
        let ready = super::ReadySession {
            session_key: SessionKey::initial(selected).expect("selected key"),
        };
        let foreign_ready = super::ReadySession {
            session_key: SessionKey::initial(foreign).expect("foreign key"),
        };
        let mut slot = None;
        bind_restart_modeled_at(payload, ready, &mut slot, now)
            .weakened_replace_ready_for_test(foreign_ready)
            .commit_modeled();
        let lease = BoundRecoveryCustodySlotV1::bind(&mut slot)
            .expect("weakened restart installed custody")
            .sample_due_at_for_test(now)
            .expect("weakened restart")
            .expect("weakened restart was not due");
        assert_ne!(
            lease.key().session,
            foreign,
            "swapped recovery restart session was accepted"
        );
    });
}

#[test]
#[should_panic(expected = "weakened restart installed into foreign storage")]
#[doc = "pkthere-evidence|recovery-restart-storage-binding-weakened|RECOVERY-SEND-CORE-001|negative-control|loom|net::flow_state::tests::recovery_core_loom::weakened_restart_can_install_into_foreign_storage_only_after_rebinding_its_carried_slot"]
fn weakened_restart_can_install_into_foreign_storage_only_after_rebinding_its_carried_slot() {
    loom::model(|| {
        let now = std::time::Instant::now();
        let payload = available_payload(
            FlowOwnershipIdV1::modeled_for_test(90),
            now + std::time::Duration::from_secs(10),
        );
        let selected = SessionId::new(20).expect("selected session");
        let ready = super::ReadySession {
            session_key: SessionKey::initial(selected).expect("selected key"),
        };
        let mut exact_slot = None;
        let mut foreign_slot = None;
        bind_restart_modeled_at(payload, ready, &mut exact_slot, now)
            .weakened_rebind_modeled_slot_for_test(&mut foreign_slot)
            .commit_modeled();
        assert!(
            exact_slot.is_some(),
            "weakened restart installed into foreign storage"
        );
    });
}
