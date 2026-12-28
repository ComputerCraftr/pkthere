#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    FlowRuntimeStateV1, MODELED_SEQUENCE_OWNER_STACK_BYTES, execute_modeled_rollover,
    execute_modeled_rollover_while_retained, execute_modeled_tx_maintenance, session,
};
use crate::authority::ModeledAuthorityContextV1;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::flow_state::FlowMutationError;
use crate::flow_state::PreparedBufferedTxRolloverRequestV1;
use crate::flow_state::PreparedTxSessionIdentityV1;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::SessionKey;
use crate::flow_state::TxBufferedRolloverCompletionV1;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::handshake::BoundHandshakeControlSendCoreV1;
use crate::flow_state::handshake::BoundReplyIdControlSequenceRecordV1;
use crate::flow_state::handshake::HandshakeControlSequenceAttemptV1;
use crate::flow_state::handshake::lease_due_handshake_control;
use crate::flow_state::handshake::record_handshake_control_sequence;
use crate::flow_state::runtime::handshake_control_send::ModeledControlSocketBackendV1;
use crate::flow_state::session_authority::stage_reserve_candidate_for_test;
use crate::flow_state::test_support::activate_upstream_session;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::ReserveControlSendPreparationV1::Installed;
use crate::net::icmp_sequence::allocator_exhaustion_in_for_loom;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|reserve-ack-winning-completion-exact-owner|HANDSHAKE-CONTROL-SEND-001|production-core|loom"]
fn production_ack_winner_terminalizes_exact_late_reserve_completion() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                let now = Instant::now();
                let deadline = now + Duration::from_secs(3);
                let key = SessionKey::fresh_initial().expect("candidate key");
                {
                    let mut owner = state.session_pool_tx.try_lock().expect("stage candidate");
                    let control = owner
                        .pool
                        .take_control_send(now, deadline)
                        .expect("control storage");
                    assert!(
                        stage_reserve_candidate_for_test(&mut owner.pool, 2002, key, now, control)
                            .is_ok()
                    );
                    owner.terminal_release();
                }
                let (arena, _rx) =
                    IcmpSequenceArenaOwnerV1::new_bounded_for_model(&state).into_directional();
                let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
                let Installed(evidence) = lifecycle
                    .bind_reserve_control_send_preparation(&arena, key.session_id())
                    .prepare()
                else {
                    panic!("candidate sequence window unavailable");
                };
                state
                    .install_reserve_sequence_window(evidence)
                    .expect("install sequence window");
                let lease = lease_due_handshake_control(&state.session_pool_tx, now)
                    .expect("lease candidate")
                    .expect("candidate due");
                let lease =
                    ReplyIdControlCompletionAuthorityV1::mint(&state).bind_unsequenced(lease);
                let sequenced =
                    match record_handshake_control_sequence(lease, 17).expect("record sequence") {
                        HandshakeControlSequenceAttemptV1::Resolved(
                            BoundReplyIdControlSequenceRecordV1::Recorded(sequenced),
                        ) => sequenced.into_parts().1,
                        _ => panic!("missing sequenced lease"),
                    };
                let mut owner = state.session_pool_tx.try_lock().expect("accept exact ACK");
                let crate::flow_state::SessionPoolTxLifecycleV1 {
                    pool,
                    acknowledged_leases,
                    ..
                } = &mut *owner;
                let candidate = &mut pool
                    .upstream_reserve_handshake
                    .as_mut()
                    .expect("live candidate")
                    .candidate;
                assert!(
                    candidate
                        .control
                        .accept_acknowledged_sequence_with_ledger(17, acknowledged_leases, 0)
                        .expect("ACK transition")
                );
                let mut backend = ModeledControlSocketBackendV1::pass();
                let transaction = backend.execute_lease(sequenced, now);
                let completed =
                    BoundHandshakeControlSendCoreV1::bind_for_model(&mut owner, transaction)
                        .terminalize()
                        .expect("terminalize exact completion");
                assert!(matches!(
                    completed.into_parts().0,
                    super::super::ReplyIdControlSendCompletion::AcknowledgedLeaseSuperseded
                ));
                owner.terminal_release();
            })
            .expect("spawn ACK completion owner")
            .join()
            .expect("join ACK completion owner");
    });
}

/// Modeled counterpart of the production buffered-rollover transaction.  It
/// owns the exact sequence arena and prepared identity while retaining the
/// state authority it will execute against; execution accepts no caller input.
#[must_use = "the bound modeled depletion transaction must execute"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundModeledDepletionV1<'state> {
    state: &'state FlowRuntimeStateV1,
    identity: PreparedTxSessionIdentityV1,
    sequences: std::mem::ManuallyDrop<IcmpSequenceArenaOwnerV1>,
}

impl<'state> BoundModeledDepletionV1<'state> {
    fn bind(state: &'state FlowRuntimeStateV1, identity: PreparedTxSessionIdentityV1) -> Self {
        Self {
            state,
            identity,
            sequences: std::mem::ManuallyDrop::new(IcmpSequenceArenaOwnerV1::new()),
        }
    }

    fn execute(
        self,
    ) -> Result<TxBufferedRolloverCompletionV1, FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let Self {
            state,
            identity,
            sequences,
        } = self;
        let sequences = std::mem::ManuallyDrop::into_inner(sequences);
        let mut capability = sequences.worker_capability();
        let required = allocator_exhaustion_in_for_loom(&sequences, &mut capability, session(17));
        let exhaustion = match capability.own_tx_exhaustion_for_control(required) {
            Ok(exhaustion) => exhaustion,
            Err(_) => fatal_invariant_or_shutdown_static(
                "modeled exhaustion did not bind to its control-plane request",
            ),
        };
        let request = PreparedBufferedTxRolloverRequestV1::new(
            exhaustion,
            identity,
            ExpectedUpstreamAckDestinationV1::for_test(2002),
            ControlPacketProxyV1::from_received_packet(None, Instant::now()),
        )?;
        let cfg = test_config(Default);
        request
            .bind_execution(state, state.reserve_client_flow(), &capability, &cfg)
            .execute()
    }
}

#[inline(never)]
fn lossy_retry_state() -> Arc<FlowRuntimeStateV1> {
    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1))
}

#[inline(never)]
fn lossy_retry_transport(
    state: &FlowRuntimeStateV1,
    started_at: Instant,
) -> Box<ScriptedControlSendHarnessV1> {
    let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(state);
    Box::new(
        ScriptedControlSendHarnessV1::at_with_sequence_arena_for_model(sequences, started_at, 2),
    )
}

#[test]
#[doc = "pkthere-evidence|bound-tx-identity-permit-exact-owner|ATOMIC-RMW-HOTPATH-001|production-core|loom"]
fn production_bound_rollover_transaction_rejects_wrong_identity_owner() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 17);
                let wrong_owner = PreparedTxSessionIdentityV1::prepared_for_test(
                    session(18),
                    SessionKey::for_tests_with(session(41), 0),
                );
                assert!(
                    BoundModeledDepletionV1::bind(&state, wrong_owner)
                        .execute()
                        .is_err()
                );
            })
            .expect("spawn bound rollover owner")
            .join()
            .expect("bound rollover owner");
    });
}

#[test]
#[doc = "pkthere-evidence|tx-depletion-normal-terminal|SESSION-POOL-API-CLOSURE-001|production-core|loom"]
fn production_depletion_rekey_consumes_claim_retires_sequence_and_releases_flow_writer() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 17);
                let identity = PreparedTxSessionIdentityV1::prepared_for_test(
                    session(17),
                    SessionKey::for_tests_with(session(41), 0),
                );
                assert!(matches!(
                    BoundModeledDepletionV1::bind(&state, identity).execute(),
                    Ok(super::super::TxBufferedRolloverCompletionV1::AwaitingHandshake(_))
                ));
                let owner = lock_authority_or_shutdown(
                    &state.session_pool_tx,
                    "inspect completed depletion claim",
                );
                assert!(!owner.has_depletion_claim_for_test());
                owner.terminal_release();
                let transaction = state
                    .try_reserve_client_flow()
                    .expect("normal depletion terminal releases the exact flow writer");
                transaction
                    .cancel_unpublished()
                    .expect("release post-depletion inspection writer");
            })
            .expect("spawn normal depletion terminal owner")
            .join()
            .expect("normal depletion terminal owner");
    });
}

#[test]
#[should_panic(expected = "weakened duplicate identity permit authorized two bound rollovers")]
#[doc = "pkthere-evidence|bound-tx-identity-duplicate-weakened|ATOMIC-RMW-HOTPATH-001|negative-control|loom"]
fn weakened_duplicate_identity_permit_authorizes_two_bound_rollover_transactions() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let identity = PreparedTxSessionIdentityV1::prepared_for_test(
                    session(17),
                    SessionKey::for_tests_with(session(41), 0),
                );
                let duplicate = identity.weakened_duplicate_for_test();
                let first = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                let second = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&first, 17);
                activate_upstream_session(&second, 17);
                let first = BoundModeledDepletionV1::bind(&first, identity)
                    .execute()
                    .is_ok();
                let second = BoundModeledDepletionV1::bind(&second, duplicate)
                    .execute()
                    .is_ok();
                assert!(
                    !(first && second),
                    "weakened duplicate identity permit authorized two bound rollovers"
                );
            })
            .expect("spawn weakened bound rollover owners")
            .join()
            .expect("weakened bound rollover owners");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-single-depletion-owner|SESSION-POOL-API-CLOSURE-001|production-core|loom"]
fn production_tx_pool_depletion_grants_exactly_one_packet_owner() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                activate_upstream_session(&state, 17);
                let retained = Arc::new(AtomicBool::new(false));
                let release = Arc::new(AtomicBool::new(false));
                let first_state = Arc::clone(&state);
                let first_retained = Arc::clone(&retained);
                let first_release = Arc::clone(&release);
                let first = thread::Builder::new()
                    .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
                    .spawn(move || {
                        let sequences = IcmpSequenceArenaOwnerV1::new();
                        execute_modeled_rollover_while_retained(
                            &first_state,
                            &sequences,
                            session(17),
                            &first_retained,
                            &first_release,
                        )
                        .unwrap()
                    })
                    .expect("spawn first depletion owner");
                let second_state = Arc::clone(&state);
                let second_retained = Arc::clone(&retained);
                let second_release = Arc::clone(&release);
                let second = thread::Builder::new()
                    .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
                    .spawn(move || {
                        while !second_retained.load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        let sequences = IcmpSequenceArenaOwnerV1::new();
                        let result =
                            execute_modeled_rollover(&second_state, &sequences, session(17))
                                .unwrap();
                        second_release.store(true, Ordering::Release);
                        result
                    })
                    .expect("spawn second depletion owner");
                let first = first.join().unwrap();
                let second = second.join().unwrap();
                assert!(
                    (first[1] && second[2]) || (first[2] && second[1]),
                    "competing depletion dispositions were {first:?} and {second:?}"
                );
                let retry_sequences = IcmpSequenceArenaOwnerV1::new();
                let retry = execute_modeled_rollover(&state, &retry_sequences, session(17))
                    .expect("retained depletion claim remains coherent");
                assert!(
                    retry[2],
                    "armed depletion abandonment must exclude every successor packet owner"
                );
            })
            .expect("spawn competing depletion composition")
            .join()
            .expect("competing depletion composition");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-lossy-control-retry|SESSION-POOL-LOSSY-ROLLOVER-001|production-core|loom"]
fn production_tx_pool_retries_loss_without_replacing_active_data_session() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = lossy_retry_state();
                activate_upstream_session(&state, 17);
                let started_at = Instant::now();
                let mut transport = lossy_retry_transport(&state, started_at);
                execute_modeled_tx_maintenance(
                    &state,
                    started_at,
                    started_at + Duration::from_secs(30),
                    &mut transport,
                )
                .expect("stage reserve negotiation before modeled loss");
                let observer_state = Arc::clone(&state);
                let observer = thread::Builder::new()
                    .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
                    .spawn(move || {
                        thread::yield_now();
                        observer_state.upstream_session_id()
                    })
                    .expect("spawn active-session observer");
                for attempt in 0..3 {
                    transport
                        .advance(
                            pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::retry_backoff(
                            ),
                        )
                        .expect("advance sealed modeled control clock");
                    let scripted_attempt = transport
                        .execute_due(&state)
                        .expect("production control-send transaction remains coherent");
                    assert!(
                        matches!(
                            scripted_attempt,
                            crate::worker_support::ScriptedControlAttemptV1::Sent(_)
                        ),
                        "lossy retry attempt {attempt} lost its unique control-send owner"
                    );
                    let Sent(exchange) = scripted_attempt else {
                        unreachable!()
                    };
                    assert_eq!(state.upstream_session_id(), Some(session(17)));
                    if attempt < 2 {
                        assert_eq!(
                            exchange.completion(),
                            super::super::ReplyIdControlSendCompletion::RetryScheduled
                        );
                        drop(exchange);
                    } else {
                        let TxHandshakeAckExecutionV1::Observed(observed) = exchange
                            .observe_peer_response()
                            .expect("final valid reserve response retains exact observation")
                        else {
                            panic!("final reserve response was not admitted")
                        };
                        assert!(matches!(
                            observed.into_parts().0,
                            super::super::ReplyIdHandshakeAck::ReserveReady { .. }
                        ));
                    }
                }
                assert_eq!(observer.join().unwrap(), Some(session(17)));
                let snapshot = state.session_pool_snapshot();
                assert_eq!(snapshot.pool.ready, 1);
                assert_eq!(snapshot.metrics.candidate_retry_attempts, 3);
            })
            .expect("spawn lossy Tx lifecycle owner")
            .join()
            .expect("lossy Tx lifecycle owner");
    });
}

#[test]
#[should_panic(expected = "weakened lossy rollover published an unacknowledged reserve")]
#[doc = "pkthere-evidence|session-pool-lossy-publication-weakened|SESSION-POOL-LOSSY-ROLLOVER-001|negative-control|loom"]
fn weakened_loss_model_observes_response_before_peer_ack() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = lossy_retry_state();
                activate_upstream_session(&state, 17);
                let started_at = Instant::now();
                let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&state);
                let mut transport = Box::new(
                    ScriptedControlSendHarnessV1::at_with_sequence_arena_for_model(
                        sequences, started_at, 0,
                    ),
                );
                execute_modeled_tx_maintenance(
                    &state,
                    started_at,
                    started_at + Duration::from_secs(30),
                    &mut transport,
                )
                .unwrap();
                transport
                    .advance(
                        pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::retry_backoff(),
                    )
                    .unwrap();
                let Sent(exchange) = transport.execute_due(&state).unwrap() else {
                    panic!("weakened loss attempt did not reach production send core")
                };
                let ack_execution = exchange
                    .observe_peer_response()
                    .expect("weakened model fabricates the missing peer ACK");
                assert!(matches!(
                    ack_execution,
                    TxHandshakeAckExecutionV1::Observed(_)
                ));
                assert_eq!(
                    state.session_pool_snapshot().pool.ready,
                    0,
                    "weakened lossy rollover published an unacknowledged reserve"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-control-retirement-aba|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom"]
fn production_invalidated_control_storage_cannot_receive_a_stale_completion_after_reuse() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let now = Instant::now();
                let deadline = now + Duration::from_secs(3);
                let candidate_key = SessionKey::fresh_initial().expect("candidate key");
                {
                    let mut owner = state.session_pool_tx.try_lock().expect("stage candidate");
                    let control = owner
                        .pool
                        .take_control_send(now, deadline)
                        .expect("claim control storage");
                    assert!(
                        stage_reserve_candidate_for_test(
                            &mut owner.pool,
                            2002,
                            candidate_key,
                            now,
                            control,
                        )
                        .is_ok(),
                        "stage unique reserve candidate"
                    );
                    owner.terminal_release();
                }
                let (sequence_arena, _receive_sequence_arena) =
                    IcmpSequenceArenaOwnerV1::new_bounded_for_model(&state).into_directional();
                let mut sequence_lifecycle = IcmpSequenceTxLifecycleV1::new();
                let Installed(sequence_evidence) = sequence_lifecycle
                    .bind_reserve_control_send_preparation(
                        &sequence_arena,
                        candidate_key.session_id(),
                    )
                    .prepare()
                else {
                    panic!("candidate physical sequence window was unavailable");
                };
                state
                    .install_reserve_sequence_window(sequence_evidence)
                    .expect("install the exact candidate sequence window");
                let lease = lease_due_handshake_control(&state.session_pool_tx, now)
                    .expect("lease candidate control")
                    .expect("candidate is due");
                let lease =
                    ReplyIdControlCompletionAuthorityV1::mint(&state).bind_unsequenced(lease);
                let sequenced =
                    match record_handshake_control_sequence(lease, 17).expect("record sequence") {
                        HandshakeControlSequenceAttemptV1::Resolved(
                            BoundReplyIdControlSequenceRecordV1::Recorded(sequenced),
                        ) => sequenced,
                        _ => panic!("candidate sequence did not acquire its physical control cell"),
                    }
                    .into_parts()
                    .1;

                // Hold the real CAS-backed Tx lifecycle owner while the completion
                // actor attempts the same production acquisition path. This closes the
                // former synthetic ordering model: contention, release, stale-lease
                // classification, and successor mutation all use explicit modeled
                // authority contexts.
                let (held_tx, held_rx) = loom::sync::mpsc::channel();
                let (checked_tx, checked_rx) = loom::sync::mpsc::channel();
                let (released_tx, released_rx) = loom::sync::mpsc::channel();
                let reset_state = Arc::clone(&state);
                let reset = thread::spawn(move || {
                    let context = ModeledAuthorityContextV1::new();
                    let successor_key = SessionKey::fresh_initial().expect("successor key");
                    let mut owner = reset_state
                        .session_pool_tx
                        .try_lock_modeled(&context)
                        .expect("reset actor owns the real Tx lifecycle cell");
                    held_tx.send(()).expect("announce held Tx lifecycle");
                    checked_rx
                        .recv()
                        .expect("completion actor observed contention");
                    let invalidated = owner.invalidate_control_leases();
                    owner
                        .pool
                        .retire_controls_after_lease_invalidation(&invalidated);
                    let control = owner
                        .pool
                        .take_control_send(now, deadline)
                        .expect("rearm invalidated storage");
                    assert!(
                        stage_reserve_candidate_for_test(
                            &mut owner.pool,
                            2002,
                            successor_key,
                            now,
                            control,
                        )
                        .is_ok(),
                        "stage unique successor candidate"
                    );
                    owner.terminal_release();
                    released_tx
                        .send(())
                        .expect("announce released Tx lifecycle");
                    successor_key
                });
                let completion_state = Arc::clone(&state);
                let completion = thread::spawn(move || {
                    held_rx.recv().expect("reset actor owns Tx lifecycle");
                    let context = ModeledAuthorityContextV1::new();
                    assert!(matches!(
                        completion_state.session_pool_tx.try_lock_modeled(&context),
                        Err(crate::authority::AuthorityTryLockError::WouldBlock)
                    ));
                    checked_tx.send(()).expect("release reset actor");
                    released_rx
                        .recv()
                        .expect("reset actor released Tx lifecycle");
                    let mut owner = completion_state
                        .session_pool_tx
                        .try_lock_modeled(&context)
                        .expect("completion actor acquires released Tx lifecycle");
                    let mut producer = ModeledControlSocketBackendV1::pass();
                    let transaction = producer.execute_lease(sequenced, now);
                    let completion =
                        BoundHandshakeControlSendCoreV1::bind_for_model(&mut owner, transaction)
                            .terminalize()
                            .expect("completion classification");
                    owner.terminal_release();
                    completion.into_parts().0
                });
                let successor_key = reset.join().expect("reset actor");
                let completion = completion.join().expect("completion actor");
                assert!(matches!(
                    completion,
                    super::super::ReplyIdControlSendCompletion::RetryScheduled
                        | super::super::ReplyIdControlSendCompletion::ResetWon
                ));
                let context = ModeledAuthorityContextV1::new();
                let owner = state
                    .session_pool_tx
                    .try_lock_modeled(&context)
                    .expect("inspect successor through modeled authority");
                let successor = owner
                    .pool
                    .upstream_reserve_handshake
                    .as_ref()
                    .map(|owner| &owner.candidate)
                    .filter(|candidate| candidate.session_key == successor_key)
                    .expect("successor remains installed");
                assert!(!successor.control.in_flight());
                owner.terminal_release();
            })
            .expect("spawn control retirement ABA owner")
            .join()
            .expect("control retirement ABA owner");
    });
}

#[test]
#[should_panic(expected = "weakened split depletion claim admitted two payload owners")]
#[doc = "pkthere-evidence|session-pool-weakened-split-depletion-owner|SESSION-POOL-API-CLOSURE-001|negative-control|loom"]
fn weakened_split_depletion_claim_admits_two_packet_owners() {
    loom::model(|| {
        let claimed = Arc::new(AtomicU64::new(0));
        let accepted = Arc::new(AtomicU64::new(0));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let claimed = Arc::clone(&claimed);
            let accepted = Arc::clone(&accepted);
            workers.push(thread::spawn(move || {
                if claimed.load(Ordering::Acquire) == 0 {
                    thread::yield_now();
                    claimed.store(1, Ordering::Release);
                    accepted.fetch_add(1, Ordering::AcqRel);
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(
            accepted.load(Ordering::Acquire) <= 1,
            "weakened split depletion claim admitted two payload owners"
        );
    });
}
