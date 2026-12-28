#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::diagnostics::PacketTraceId;
use crate::flow_state::tests::ControlTransactionKeyV1;
use crate::flow_state::tests::FlowMutationError;
use crate::flow_state::tests::FlowReaderLane;
use crate::flow_state::tests::FlowRuntimeStateV1;
use crate::flow_state::tests::test_support::pending_client_lock;
use crate::flow_state::tests::test_support::pending_client_lock_with_session;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::SessionKey;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::activate_receive_session;
use crate::net::payload::IcmpPayloadMeta;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;
use std::time::Instant;

const MODELED_RX_OWNER_STACK_BYTES: usize = 7 * 1024 * 1024;

fn locked_rx_flow() -> (
    super::FlowRuntimeStateV1,
    IcmpSequenceArenaOwnerV1,
    super::PendingIcmpClientLock,
) {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
    let initial = pending_client_lock();
    let initial_session = initial.session_id().expect("modeled initial Rx session");
    state
        .set_pending_icmp_client_lock(
            initial,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
        )
        .expect("stage modeled initial Rx session");
    state
        .reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish modeled initial Rx session");
    let replay_transition = state.reserve_client_flow();
    let worker_sequences = sequences.worker_shared();
    activate_receive_session(&replay_transition, &worker_sequences, initial_session);
    replay_transition
        .cancel_unpublished()
        .expect("release modeled initial replay writer");
    (state, sequences, initial)
}

fn execute_candidate_admission(
    state: &super::FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    candidate: super::PendingIcmpClientLock,
) -> Result<(), super::FlowMutationError<super::PendingIcmpClientLockMismatch>> {
    execute_candidate_admission_with_send(
        state,
        sequences,
        candidate,
        ScriptedCandidateAckSendHarnessV1::drop_send(),
    )
}

fn execute_candidate_admission_with_send(
    state: &super::FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    candidate: super::PendingIcmpClientLock,
    send: ScriptedCandidateAckSendHarnessV1,
) -> Result<(), super::FlowMutationError<super::PendingIcmpClientLockMismatch>> {
    let worker_sequences = sequences.worker_shared();
    let observed_at = Instant::now();
    let inbound = candidate
        .listener_flow
        .inbound
        .expect("modeled candidate inbound tuple");
    let control = candidate
        .full_observed_control()
        .expect("modeled candidate control");
    let icmp = IcmpPayloadMeta::new_control(inbound.src.id(), inbound.dst.id(), 7, control);
    let observation = super::publish_control_observation_fixture_v1(
        state,
        0,
        true,
        observed_at,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            Some(candidate.flow_key),
            icmp,
        )),
    )
    .expect("publish candidate observation")
    .expect("candidate requires an observation")
    .into_rx_candidate(candidate)
    .expect("bind exact candidate observation");
    let outcome = observation
        .into_owned(
            candidate,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 2,
            },
        )
        .map_err(FlowMutationError::Operation)?
        .execute_control_plane(state, &worker_sequences)?;
    let completion =
        outcome
            .reply_owner
            .complete_control_plane(state, &worker_sequences, send.execute())?;
    assert!(matches!(
        completion,
        super::RxCandidateCompletionV1::Complete
    ));
    Ok(())
}

fn prelock_rx_flow() -> (
    super::FlowRuntimeStateV1,
    IcmpSequenceArenaOwnerV1,
    super::PendingIcmpClientLock,
) {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
    let anchor = pending_client_lock();
    state
        .set_pending_icmp_client_lock(
            anchor,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
        )
        .expect("stage ordinal-zero pre-lock anchor");
    (state, sequences, anchor)
}

fn promotable_candidate(
    state: &super::FlowRuntimeStateV1,
    session: SessionId,
) -> Option<super::RxPromotableCandidateV1> {
    let read = state.try_topology_read(FlowReaderLane::new(0)).ok()?;
    let candidate = match state.admission_snapshot_with_read(&read) {
        Ok(snapshot) => snapshot
            .for_packet(Some(session))
            .into_rx_promotable_candidate(),
        Err(_) => None,
    };
    read.release();
    candidate
}

fn flow_with_promotable_rx() -> (
    super::FlowRuntimeStateV1,
    IcmpSequenceArenaOwnerV1,
    SessionId,
) {
    let (state, sequences, initial) = locked_rx_flow();
    let candidate_session = SessionId::new(29).expect("modeled candidate session");
    let candidate =
        pending_client_lock_with_session(initial, SessionKey::for_tests_with(candidate_session, 1));
    state
        .set_pending_icmp_client_lock(
            candidate,
            PacketTraceId {
                worker_id: 1,
                c2u: true,
                packet_id: 2,
            },
            1,
        )
        .expect("install modeled receive candidate");
    state
        .admit_and_ack_client_candidate_for_test(&sequences, candidate, Instant::now())
        .expect("mark modeled receive candidate promotable");
    (state, sequences, candidate_session)
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-prelock-reserve-publication|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_prelock_anchor_admits_and_ack_completes_same_generation_receive_reserve"]
fn production_prelock_anchor_admits_and_ack_completes_same_generation_receive_reserve() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, anchor) = prelock_rx_flow();
                let anchor_key = anchor.session_key.expect("ordinal-zero anchor key");
                assert_eq!(anchor_key.ordinal(), 0);
                let baseline_negotiating = state.session_pool_snapshot().pool.negotiating;

                for (ordinal, session_id) in [(1, 29), (2, 31), (3, 33)] {
                    let session = SessionId::new(session_id).expect("modeled reserve session");
                    let key = SessionKey::new(anchor_key.pool_generation(), ordinal, session)
                        .expect("same-generation receive reserve key");
                    let candidate = pending_client_lock_with_session(anchor, key);
                    execute_candidate_admission_with_send(
                        &state,
                        &sequences,
                        candidate,
                        ScriptedCandidateAckSendHarnessV1::pass(),
                    )
                    .expect("pre-lock reserve admission and ACK completion");

                    let admission = state.admission_snapshot();
                    assert!(!admission.locked, "reserve ACK cannot activate the flow");
                    assert_eq!(admission.pending_icmp_client_lock, Some(anchor));
                    assert_eq!(admission.client_receive_session_id, None);
                    let pool = state.session_pool_snapshot();
                    assert_eq!(pool.pool.ready, usize::try_from(ordinal).unwrap());
                    assert_eq!(
                        pool.pool.negotiating, baseline_negotiating,
                        "a completed receive ACK must add no negotiating owner",
                    );
                    let (retired, candidate, receive_len) =
                        state.rx_candidate_fixture_snapshot_v1(key);
                    assert!(!retired);
                    assert!(
                        candidate.is_some_and(|(negotiating, _)| !negotiating),
                        "the exact receive candidate must be ACK-complete",
                    );
                    assert_eq!(receive_len, usize::try_from(ordinal).unwrap());
                }

                assert_eq!(
                    sequences.tracked_receive_session_count_for_tests(),
                    3,
                    "only the compact reserve registrations belong to this modeled arena",
                );
            })
            .expect("spawn pre-lock receive-reserve production core")
            .join()
            .expect("pre-lock receive-reserve production core");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-prelock-foreign-generation-rejection|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_prelock_anchor_rejects_foreign_generation_without_pool_or_anchor_mutation"]
fn production_prelock_anchor_rejects_foreign_generation_without_pool_or_anchor_mutation() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, anchor) = prelock_rx_flow();
                let anchor_key = anchor.session_key.expect("ordinal-zero anchor key");
                let baseline = state.session_pool_snapshot().pool;
                let foreign_generation = anchor_key
                    .pool_generation()
                    .checked_add(1)
                    .expect("modeled foreign generation");
                let foreign_key = SessionKey::new(
                    foreign_generation,
                    1,
                    SessionId::new(41).expect("modeled foreign-generation session"),
                )
                .expect("foreign-generation reserve key");
                let foreign = pending_client_lock_with_session(anchor, foreign_key);

                assert!(
                    execute_candidate_admission_with_send(
                        &state,
                        &sequences,
                        foreign,
                        crate::worker_support::ScriptedCandidateAckSendHarnessV1::pass(),
                    )
                    .is_err(),
                    "foreign-generation evidence must not borrow the pre-lock anchor",
                );
                let admission = state.admission_snapshot();
                assert!(!admission.locked);
                assert_eq!(admission.pending_icmp_client_lock, Some(anchor));
                assert_eq!(admission.client_receive_session_id, None);
                let pool = state.session_pool_snapshot();
                assert_eq!(pool.pool.ready, baseline.ready);
                assert_eq!(pool.pool.negotiating, baseline.negotiating);
                assert_eq!(
                    state.rx_candidate_fixture_snapshot_v1(foreign_key),
                    (false, None, 0),
                );
                assert_eq!(sequences.tracked_receive_session_count_for_tests(), 0);
            })
            .expect("spawn foreign-generation pre-lock rejection core")
            .join()
            .expect("foreign-generation pre-lock rejection core");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-admission-reset|SESSION-POOL-RX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_control_owner_orders_rx_candidate_admission_and_reset_without_stale_pool_ownership"]
fn production_control_owner_orders_rx_candidate_admission_and_reset_without_stale_pool_ownership() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, initial) = locked_rx_flow();
                let candidate = pending_client_lock_with_session(
                    initial,
                    SessionKey::for_tests_with(
                        SessionId::new(29).expect("modeled candidate session"),
                        1,
                    ),
                );
                let first_event = Arc::new(AtomicU64::new(0));
                let admission_order = Arc::clone(&first_event);
                let admission_arrival = thread::spawn(move || {
                    admission_order
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let reset_order = Arc::clone(&first_event);
                let reset_arrival = thread::spawn(move || {
                    reset_order
                        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let admission_won = admission_arrival.join().unwrap();
                let reset_won = reset_arrival.join().unwrap();
                assert_ne!(
                    admission_won, reset_won,
                    "exactly one lifecycle event must arrive first"
                );
                let admission = if first_event.load(Ordering::Acquire) == 1 {
                    let result = execute_candidate_admission(&state, &sequences, candidate);
                    if let Some(dropped) =
                        super::reset_client_flow_for_test(state.reserve_client_flow())
                    {
                        dropped.confirm();
                    }
                    result
                } else {
                    if let Some(dropped) =
                        super::reset_client_flow_for_test(state.reserve_client_flow())
                    {
                        dropped.confirm();
                    }
                    execute_candidate_admission(&state, &sequences, candidate)
                };
                assert!(
                    admission.is_ok()
                        || matches!(
                            admission,
                            Err(super::FlowMutationError::Authority(_)
                                | super::FlowMutationError::Operation(
                                    super::PendingIcmpClientLockMismatch
                                ))
                        ),
                    "reset race must return a typed admission terminal"
                );
                let snapshot = state.admission_snapshot();
                assert!(!snapshot.locked);
                assert_eq!(snapshot.client_receive_session_id, None);
                assert_eq!(state.session_pool_snapshot().pool.ready, 0);
            })
            .expect("spawn Rx admission/reset composition")
            .join()
            .expect("Rx admission/reset composition");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-admission-replay-rollback|SESSION-POOL-RX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_rx_candidate_rejection_rolls_back_exact_replay_registration"]
fn production_rx_candidate_rejection_rolls_back_exact_replay_registration() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, initial) = locked_rx_flow();
                let initial_session = initial.session_id().expect("initial Rx session");
                let stale = pending_client_lock_with_session(
                    initial,
                    SessionKey::for_tests_with(
                        SessionId::new(31).expect("modeled stale session"),
                        0,
                    ),
                );
                assert!(execute_candidate_admission(&state, &sequences, stale).is_err());
                assert_eq!(sequences.tracked_receive_session_count_for_tests(), 1);
                assert_eq!(
                    sequences.receive_session_id_for_tests(),
                    Some(initial_session)
                );
                assert_eq!(state.session_pool_snapshot().pool.ready, 0);
            })
            .expect("spawn rejected Rx admission owner")
            .join()
            .expect("rejected Rx admission owner");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-promotion|SESSION-POOL-RX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_rx_promotion_consumes_one_promotable_candidate_exactly_once"]
fn production_rx_promotion_consumes_one_promotable_candidate_exactly_once() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, candidate_session) = flow_with_promotable_rx();
                let state = Arc::new(state);
                let sequences = Arc::new(sequences);
                let first_owner = Arc::clone(&state);
                let first_sequences = Arc::clone(&sequences);
                let first = thread::Builder::new()
                    .stack_size(MODELED_RX_OWNER_STACK_BYTES)
                    .spawn(move || {
                        let first_worker_sequences = first_sequences.worker_shared();
                        let Some(candidate) = promotable_candidate(&first_owner, candidate_session)
                        else {
                            return Ok(false);
                        };
                        candidate
                            .execute_control_plane(&first_owner, &first_worker_sequences)
                            .map(|promoted| promoted.is_some())
                    })
                    .expect("spawn first receive-promotion contender");
                let second_owner = Arc::clone(&state);
                let second_sequences = Arc::clone(&sequences);
                let second = thread::Builder::new()
                    .stack_size(MODELED_RX_OWNER_STACK_BYTES)
                    .spawn(move || {
                        let second_worker_sequences = second_sequences.worker_shared();
                        let Some(candidate) =
                            promotable_candidate(&second_owner, candidate_session)
                        else {
                            return Ok(false);
                        };
                        candidate
                            .execute_control_plane(&second_owner, &second_worker_sequences)
                            .map(|promoted| promoted.is_some())
                    })
                    .expect("spawn second receive-promotion contender");
                let first = first.join().unwrap().unwrap();
                let second = second.join().unwrap().unwrap();
                assert!(first ^ second, "exactly one promotion owns the candidate");
                assert_eq!(
                    state.admission_snapshot().client_receive_session_id,
                    Some(candidate_session),
                );
                assert_eq!(
                    super::client_receive_session_id_for_test(&state),
                    sequences.receive_session_id_for_tests(),
                );
            })
            .expect("spawn full receive-promotion transaction actor")
            .join()
            .expect("full receive-promotion transaction actor");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-reset|SESSION-POOL-RX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::session_pool_rx_loom::production_control_owner_orders_rx_promotion_and_reset_without_stale_candidate_resurrection"]
fn production_control_owner_orders_rx_promotion_and_reset_without_stale_candidate_resurrection() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RX_OWNER_STACK_BYTES)
            .spawn(|| {
                let (state, sequences, candidate_session) = flow_with_promotable_rx();
                let candidate = promotable_candidate(&state, candidate_session)
                    .expect("mint exact promotable candidate before event ordering");
                let worker_sequences = sequences.worker_shared();
                let first_event = Arc::new(AtomicU64::new(0));
                let promotion_order = Arc::clone(&first_event);
                let promotion_arrival = thread::spawn(move || {
                    promotion_order
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let reset_order = Arc::clone(&first_event);
                let reset_arrival = thread::spawn(move || {
                    reset_order
                        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let promotion_won = promotion_arrival.join().unwrap();
                let reset_won = reset_arrival.join().unwrap();
                assert_ne!(
                    promotion_won, reset_won,
                    "exactly one lifecycle event must arrive first"
                );
                if first_event.load(Ordering::Acquire) == 1 {
                    assert!(
                        candidate
                            .execute_control_plane(&state, &worker_sequences)
                            .is_ok(),
                        "promotion-first transaction must complete"
                    );
                    if let Some(dropped) =
                        super::reset_client_flow_for_test(state.reserve_client_flow())
                    {
                        dropped.confirm();
                    }
                } else {
                    if let Some(dropped) =
                        super::reset_client_flow_for_test(state.reserve_client_flow())
                    {
                        dropped.confirm();
                    }
                    assert!(
                        candidate
                            .execute_control_plane(&state, &worker_sequences)
                            .is_err(),
                        "a pre-reset promotion token must become stale after reset"
                    );
                }
                let snapshot = state.admission_snapshot();
                assert!(!snapshot.locked);
                assert_eq!(snapshot.client_receive_session_id, None);
                assert_eq!(super::client_receive_session_id_for_test(&state), None);
            })
            .expect("spawn full receive-promotion reset composition")
            .join()
            .expect("full receive-promotion reset composition");
    });
}
