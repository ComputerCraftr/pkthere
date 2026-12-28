#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::FlowRuntimeStateV1;
use crate::authority::AuthorityTryLockError::Authority;
use crate::authority::AuthorityTryLockError::WouldBlock;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol::ICMP;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::TxPoolMaintenanceInstallationOutcomeV1::Installed;
use crate::flow_state::ReplyIdHandshakeAck;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::TxPoolMaintenanceAttemptV1;
use crate::flow_state::session_authority::stage_reserve_candidate_for_test;
use crate::flow_state::session_authority::weakened_overwrite_live_reserve_candidate_for_model;
use crate::flow_state::test_support::activate_upstream_session;
use crate::flow_state::test_support::send_due_control_at;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::SessionKey;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::allocator_exhaustion_in_for_loom;
use crate::net::icmp_sequence::allocator_exhaustion_pair_for_loom;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use crate::worker_support::test_support::unused_manager;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;
use std::time::{Duration, Instant};

#[path = "session_pool_lifecycle_loom/depletion.rs"]
mod depletion;
#[path = "session_pool_lifecycle_loom/reserve_race_support.rs"]
mod reserve_race_support;
#[path = "session_pool_lifecycle_loom/rollover_reset.rs"]
mod rollover_reset;
#[path = "session_pool_lifecycle_loom/support.rs"]
mod support;
use ReserveRaceEventV1::{AckB, Expiry, LateAckA};
use reserve_race_support::{
    ReserveRaceEventV1, execute_reserve_race_event, prepare_reserve_ack_expiry_race,
};
use support::{
    MODELED_GROUP_TRANSACTION_STACK_BYTES, MODELED_SEQUENCE_OWNER_STACK_BYTES,
    execute_modeled_rollover, execute_modeled_rollover_evidence,
    execute_modeled_rollover_while_retained, execute_modeled_tx_maintenance, flow_with_ready_tx,
    rollover_observation, session,
};

pub(super) fn execute_modeled_session_reset(state: &FlowRuntimeStateV1) {
    support::execute_modeled_session_reset(state);
}

fn bound_sequence_owners_for_model() -> IcmpSequenceControlOwnersV1 {
    IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("modeled bound Tx-maintenance sequence owners")
}

#[path = "session_pool_lifecycle_loom/topology_contention.rs"]
mod topology_contention;

#[path = "session_pool_lifecycle_loom/session_activation_visibility.rs"]
mod session_activation_visibility;

#[test]
#[doc = "pkthere-evidence|reserve-after-primary-publication-loom|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_reserve_starts_after_primary_publication_before_payload_terminal"]
fn production_reserve_starts_after_primary_publication_before_payload_terminal() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
                let event = PayloadEvent::user_payload_plain(
                    ICMP,
                    b"publication-complete-payload-retry-live",
                );
                let payload = BufferedPayload::from_event(&event, None);
                state
                    .begin_upstream_reply_id_handshake(2002, 17, 1, payload)
                    .assert_started_for_test();
                let exchange = send_due_control_at(&state, Instant::now());
                let sequence = exchange.sequence();
                let ReplyIdHandshakeAck::Matched { token, .. } =
                    state.ack_upstream_reply_id_handshake(2002, 17, sequence, None)
                else {
                    panic!("primary ACK must consume its exact publication owner")
                };
                let payload = state
                    .commit_upstream_reply_id_handshake(token)
                    .expect("primary publication receipt must commit");
                assert_eq!(
                    crate::worker_support::test_support::resolve_reply_payload_for_test(
                        payload, false,
                    ),
                    super::ReplyPayloadDisposition::FailedRetryable
                );

                let now = Instant::now();
                let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
                assert_eq!(
                    execute_modeled_tx_maintenance(
                        &state,
                        now,
                        now + Duration::from_secs(1),
                        &mut transport,
                    )
                    .expect("publication-complete primary permits reserve maintenance"),
                    1
                );
                let owner = state
                    .session_pool_tx
                    .try_lock()
                    .expect("inspect publication-complete primary and reserve owners");
                assert!(matches!(
                    owner.control.upstream_reply_id_handshake,
                    super::ReplyIdHandshake::AckedRetryable { .. }
                ));
                assert!(owner.pool.has_live_reserve_candidate());
                owner.terminal_release();
            })
            .expect("spawn publication/reserve composition owner")
            .join()
            .expect("publication/reserve composition owner");
    });
}

#[test]
#[doc = "pkthere-evidence|tx-maintenance-bound-transaction-loom|LIFECYCLE-API-SURFACE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_bound_tx_maintenance_consumes_exact_sequence_owner_and_serializes_reserve_publication"]
fn production_bound_tx_maintenance_consumes_exact_sequence_owner_and_serializes_reserve_publication()
 {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1);
                activate_upstream_session(&state, 17);
                let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("bind modeled Tx-maintenance peer")
                    .local_addr()
                    .expect("modeled Tx-maintenance peer address");
                let manager = unused_manager(peer);
                let cfg = test_config(Default);
                let mut owners = bound_sequence_owners_for_model();

                let TxPoolMaintenanceAttemptV1::Completed(first) = owners
                    .reserve_tx_maintenance(0, &state, &manager, &cfg)
                    .expect("bind the exact sequence owner to first maintenance")
                    .execute()
                    .expect("execute first bound maintenance")
                else {
                    panic!("first bound maintenance unexpectedly contended");
                };
                assert!(
                    super::handshake::lease_due_handshake_control(
                        &state.session_pool_tx,
                        std::time::Instant::now(),
                    )
                    .expect("inspect staged reserve candidate")
                    .is_none(),
                    "candidate mutation cannot outrun physical sequence-window installation",
                );
                let Installed {
                    candidate_added,
                    packet_retired,
                } = first
                    .install()
                    .expect("consume the first bound sequence-owner installation")
                else {
                    panic!("fresh completion window unexpectedly remained pending");
                };
                assert_eq!(candidate_added, 1);
                assert!(!packet_retired);

                let TxPoolMaintenanceAttemptV1::Completed(second) = owners
                    .reserve_tx_maintenance(0, &state, &manager, &cfg)
                    .expect("rebind the returned exact sequence owner")
                    .execute()
                    .expect("execute second bound maintenance")
                else {
                    panic!("second bound maintenance unexpectedly contended");
                };
                let Installed {
                    candidate_added,
                    packet_retired,
                } = second
                    .install()
                    .expect("consume the second bound sequence-owner installation")
                else {
                    panic!("installed live candidate unexpectedly lost its completion window");
                };
                assert_eq!(candidate_added, 0);
                assert!(!packet_retired);
                let snapshot = state.session_pool_snapshot();
                assert_eq!(snapshot.pool.negotiating, 1);
                assert_eq!(snapshot.pool.ready, 0);
            })
            .expect("spawn bound Tx-maintenance transaction owner")
            .join()
            .expect("bound Tx-maintenance transaction owner");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-tx-observation-expiry|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_tx_reserve_ack_and_expiry_have_one_terminal_owner"]
fn production_tx_reserve_ack_and_expiry_have_one_terminal_owner() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 17);
                let start = Instant::now();
                let deadline = start + Duration::from_millis(10);
                let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, start, 0);
                execute_modeled_tx_maintenance(&state, start, deadline, &mut transport)
                    .expect("stage production reserve negotiation");
                let Sent(exchange) = transport.execute_due(&state).unwrap() else {
                    panic!("modeled reserve send did not reach syscall completion");
                };
                let first_event = Arc::new(AtomicU64::new(0));
                let ack_order = Arc::clone(&first_event);
                let ack_arrival = thread::spawn(move || {
                    ack_order
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let expiry_order = Arc::clone(&first_event);
                let expiry_arrival = thread::spawn(move || {
                    expiry_order
                        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let ack_won = ack_arrival.join().unwrap();
                let expiry_won = expiry_arrival.join().unwrap();
                assert_ne!(ack_won, expiry_won, "exactly one event must arrive first");
                let expiry_at = deadline + Duration::from_secs(1);
                if first_event.load(Ordering::Acquire) == 1 {
                    let TxHandshakeAckExecutionV1::Observed(observed) =
                        exchange.observe_peer_response().unwrap()
                    else {
                        panic!("pre-expiry ACK must be observed");
                    };
                    let observed_parts = observed.into_parts();
                    assert!(
                        matches!(
                            observed_parts.0,
                            super::ReplyIdHandshakeAck::ReserveReady { .. }
                        ),
                        "pre-expiry ACK was classified as {:?}",
                        observed_parts.0
                    );
                    transport
                        .advance(expiry_at.saturating_duration_since(start))
                        .expect("advance the sealed control clock to expiry");
                    execute_modeled_tx_maintenance(
                        &state,
                        expiry_at,
                        expiry_at + Duration::from_secs(1),
                        &mut transport,
                    )
                    .expect("post-ACK expiry maintenance remains coherent");
                } else {
                    transport
                        .advance(expiry_at.saturating_duration_since(start))
                        .expect("advance the sealed control clock to expiry");
                    execute_modeled_tx_maintenance(
                        &state,
                        expiry_at,
                        expiry_at + Duration::from_secs(1),
                        &mut transport,
                    )
                    .expect("pre-ACK expiry maintenance remains coherent");
                    match exchange.observe_peer_response().unwrap() {
                        TxHandshakeAckExecutionV1::Observed(observed) => {
                            let observed_parts = observed.into_parts();
                            assert!(
                                matches!(observed_parts.0, super::ReplyIdHandshakeAck::Ignored(_)),
                                "post-expiry ACK was classified as {:?}",
                                observed_parts.0
                            );
                        }
                        TxHandshakeAckExecutionV1::NotAck => {}
                    }
                }
                let snapshot = state.session_pool_snapshot();
                assert_eq!(snapshot.pool.active, 2);
                assert_eq!(
                    snapshot.pool.upstream_transmit_session_id,
                    Some(session(17))
                );
                assert!(snapshot.pool.ready <= 1);
                assert!(snapshot.pool.negotiating <= 1);
            })
            .expect("spawn full Tx observation actor")
            .join()
            .expect("full Tx observation actor");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-primary-reserve-mutual-exclusion|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_primary_rekey_and_reserve_ack_never_overlap_publication_owners"]
fn production_primary_rekey_and_reserve_ack_never_overlap_publication_owners() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
                activate_upstream_session(&state, 17);
                let now = Instant::now();
                let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, now, 0);
                assert_eq!(
                    execute_modeled_tx_maintenance(
                        &state,
                        now,
                        now + Duration::from_secs(1),
                        &mut transport,
                    )
                    .expect("stage reserve candidate"),
                    1
                );
                let Sent(exchange) = transport
                    .execute_due(&state)
                    .expect("send reserve candidate")
                else {
                    panic!("reserve candidate was not sent")
                };
                let reserve_sequence = exchange.sequence();
                let reserve_key = {
                    let owner = state
                        .session_pool_tx
                        .try_lock()
                        .expect("inspect reserve candidate");
                    let key = owner
                        .pool
                        .upstream_reserve_handshake
                        .as_ref()
                        .expect("reserve candidate remains live")
                        .candidate
                        .session_key;
                    owner.terminal_release();
                    key
                };
                assert_eq!(reserve_key.session_id(), exchange.session_id());
                drop(exchange);
                drop(transport);
                let ack_state = Arc::clone(&state);
                let ack = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let mut owner = match ack_state.session_pool_tx.try_lock() {
                            Ok(owner) => owner,
                            Err(WouldBlock) => {
                                return None;
                            }
                            Err(Authority(error)) => {
                                panic!("reserve ACK authority failed: {error}")
                            }
                        };
                        let acknowledgement = owner.acknowledge_handshake_control(
                            2002,
                            reserve_key,
                            reserve_sequence,
                            None,
                            now,
                            None,
                        );
                        owner.terminal_release();
                        Some(acknowledgement)
                    })
                    .expect("spawn reserve ACK actor");

                let rekey_state = Arc::clone(&state);
                let rekey = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let owner = match rekey_state.session_pool_tx.try_lock() {
                            Ok(owner) => owner,
                            Err(WouldBlock) => {
                                return None;
                            }
                            Err(Authority(error)) => {
                                panic!("primary rekey admission authority failed: {error}")
                            }
                        };
                        let admission = owner.authorize_primary_rekey_admission();
                        owner.terminal_release();
                        Some(admission)
                    })
                    .expect("spawn primary rekey actor");

                if let Some(ack) = ack.join().expect("reserve ACK actor") {
                    assert!(matches!(
                        ack,
                        super::ReplyIdHandshakeAck::ReserveReady { .. }
                    ));
                }
                if let Some(rekey) = rekey.join().expect("primary rekey actor") {
                    match rekey {
                        Ok(()) | Err(super::ReplyIdHandshakeInvariantError) => {}
                    }
                }
                let owner = state.session_pool_tx.try_lock().expect("inspect Tx owner");
                let primary_publication_live = matches!(
                    owner.control.upstream_reply_id_handshake,
                    super::ReplyIdHandshake::Pending { .. }
                        | super::ReplyIdHandshake::Committing { .. }
                        | super::ReplyIdHandshake::ManagerPublished { .. }
                );
                assert!(
                    !(primary_publication_live && owner.pool.has_live_reserve_candidate()),
                    "primary and reserve publication owners overlapped"
                );
                owner.terminal_release();
            })
            .expect("spawn primary/reserve composition owner")
            .join()
            .expect("primary/reserve composition owner");
    });
}

#[test]
#[should_panic(expected = "weakened primary admission ignored the live reserve owner")]
#[doc = "pkthere-evidence|session-pool-primary-reserve-mutual-exclusion-weakened|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::weakened_primary_rekey_admission_ignores_live_reserve_owner"]
fn weakened_primary_rekey_admission_ignores_live_reserve_owner() {
    loom::model(|| {
        let mut owner = SessionPoolTxLifecycleV1::new(2);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let key = SessionKey::fresh_initial().expect("reserve candidate key");
        let control = owner
            .pool
            .take_control_send(now, deadline)
            .expect("reserve control owner");
        stage_reserve_candidate_for_test(&mut owner.pool, 2002, key, now, control)
            .unwrap_or_else(|_| panic!("stage live reserve candidate"));
        assert!(
            super::session_authority::weakened_primary_rekey_admission_for_model().is_err(),
            "weakened primary admission ignored the live reserve owner"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-unique-reserve-ack-race-bounded|SESSION-POOL-TX-LIFECYCLE-001|bounded-model|loom|net::flow_state::session_pool_lifecycle_loom::bounded_unique_reserve_candidate_orders_ack_a_ack_b_and_expiry_without_duplicate_publication"]
fn bounded_unique_reserve_candidate_orders_ack_a_ack_b_and_expiry_without_duplicate_publication() {
    let mut model = loom::model::Builder::new();
    model.max_branches = 100_000;
    model.preemption_bound = Some(2);
    model.check(|| {
        thread::Builder::new()
            .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
                activate_upstream_session(&state, 17);
                let start = Instant::now();
                let deadline_a = start + Duration::from_millis(10);
                let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, start, 0);
                assert_eq!(
                    execute_modeled_tx_maintenance(&state, start, deadline_a, &mut transport)
                        .expect("stage candidate A"),
                    1
                );
                assert_eq!(
                    execute_modeled_tx_maintenance(&state, start, deadline_a, &mut transport)
                        .expect("a live A permit excludes a second candidate"),
                    0
                );
                let Sent(exchange_a) = transport.execute_due(&state).expect("send candidate A")
                else {
                    panic!("candidate A did not reach send completion")
                };
                let sequence_a = exchange_a.sequence();
                let key_a = {
                    let owner = state
                        .session_pool_tx
                        .try_lock()
                        .expect("inspect candidate A");
                    let key = owner
                        .pool
                        .upstream_reserve_handshake
                        .as_ref()
                        .expect("candidate A remains live")
                        .candidate
                        .session_key;
                    owner.terminal_release();
                    key
                };
                assert_eq!(key_a.session_id(), exchange_a.session_id());
                let TxHandshakeAckExecutionV1::Observed(ack_a) =
                    exchange_a.observe_peer_response().expect("consume ACK A")
                else {
                    panic!("ACK A was not observed")
                };
                assert!(matches!(
                    ack_a.into_parts().0,
                    super::ReplyIdHandshakeAck::ReserveReady { .. }
                ));

                let deadline_b = start + Duration::from_millis(20);
                let expiry_at = deadline_b + Duration::from_millis(1);
                assert_eq!(
                    execute_modeled_tx_maintenance(&state, start, deadline_b, &mut transport)
                        .expect("the returned A permit stages candidate B"),
                    1
                );
                let Sent(exchange_b) = transport.execute_due(&state).expect("send candidate B")
                else {
                    panic!("candidate B did not reach send completion")
                };
                let sequence_b = exchange_b.sequence();
                let session_b = exchange_b.session_id();
                drop(exchange_b);
                let key_b = {
                    let owner = state
                        .session_pool_tx
                        .try_lock()
                        .expect("inspect candidate B");
                    let key = owner
                        .pool
                        .upstream_reserve_handshake
                        .as_ref()
                        .expect("candidate B remains live")
                        .candidate
                        .session_key;
                    owner.terminal_release();
                    key
                };
                assert_eq!(key_b.session_id(), session_b);
                drop(transport);
                let ack_b_state = Arc::clone(&state);
                let ack_b = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let mut owner = match ack_b_state.session_pool_tx.try_lock() {
                            Ok(owner) => owner,
                            Err(WouldBlock) => {
                                return None;
                            }
                            Err(Authority(error)) => {
                                panic!("candidate B authority failed: {error}")
                            }
                        };
                        let acknowledgement = owner.acknowledge_handshake_control(
                            2002, key_b, sequence_b, None, start, None,
                        );
                        owner.terminal_release();
                        Some(acknowledgement)
                    })
                    .expect("spawn ACK B actor");
                let late_a_state = Arc::clone(&state);
                let late_a = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let mut owner = match late_a_state.session_pool_tx.try_lock() {
                            Ok(owner) => owner,
                            Err(WouldBlock) => {
                                return None;
                            }
                            Err(Authority(error)) => {
                                panic!("late candidate A authority failed: {error}")
                            }
                        };
                        let acknowledgement = owner.acknowledge_handshake_control(
                            2002, key_a, sequence_a, None, start, None,
                        );
                        owner.terminal_release();
                        Some(acknowledgement)
                    })
                    .expect("spawn late ACK A actor");
                let expiry_state = Arc::clone(&state);
                let expiry = thread::Builder::new()
                    .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                    .spawn(move || {
                        let mut owner = match expiry_state.session_pool_tx.try_lock() {
                            Ok(owner) => owner,
                            Err(WouldBlock) => {
                                return None;
                            }
                            Err(Authority(error)) => {
                                panic!("expiry authority failed: {error}")
                            }
                        };
                        let maintenance = owner.maintain(
                            2002,
                            expiry_at,
                            expiry_at + Duration::from_secs(1),
                            expiry_state.flow_epoch(),
                            None,
                            &expiry_state.control_observations,
                        );
                        owner.terminal_release();
                        Some(maintenance)
                    })
                    .expect("spawn expiry actor");
                if let Some(late_a) = late_a.join().expect("late ACK A actor") {
                    assert!(matches!(late_a, super::ReplyIdHandshakeAck::Ignored(_)));
                }
                if let Some(ack_b) = ack_b.join().expect("ACK B actor") {
                    assert!(matches!(
                        ack_b,
                        super::ReplyIdHandshakeAck::ReserveReady { .. }
                            | super::ReplyIdHandshakeAck::Ignored(_)
                    ));
                }
                if let Some(expiry) = expiry.join().expect("expiry actor") {
                    let expiry = expiry.expect("expire or replenish B under the unique permit");
                    if let Some(payload) = expiry.terminal_payload {
                        payload.finish_terminal();
                    }
                    drop(expiry.outcome);
                }
                let snapshot = state.session_pool_snapshot();
                assert!(snapshot.pool.negotiating <= 1);
                assert!(snapshot.pool.ready <= 2);
            })
            .expect("spawn unique reserve-candidate composition")
            .join()
            .expect("unique reserve-candidate composition");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-unique-reserve-ack-race-deep|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_unique_reserve_candidate_core_checks_every_ack_and_expiry_order_uncapped"]
fn production_unique_reserve_candidate_core_checks_every_ack_and_expiry_order_uncapped() {
    for order in [
        [AckB, LateAckA, Expiry],
        [AckB, Expiry, LateAckA],
        [LateAckA, AckB, Expiry],
        [LateAckA, Expiry, AckB],
        [Expiry, AckB, LateAckA],
        [Expiry, LateAckA, AckB],
    ] {
        loom::model(move || {
            thread::Builder::new()
                .stack_size(MODELED_GROUP_TRANSACTION_STACK_BYTES)
                .spawn(move || {
                    let prepared = prepare_reserve_ack_expiry_race();
                    for event in order {
                        execute_reserve_race_event(&prepared, event);
                    }
                    let snapshot = prepared.state.session_pool_snapshot();
                    assert!(snapshot.pool.negotiating <= 1);
                    assert!(snapshot.pool.ready <= 2);
                })
                .expect("spawn uncapped reserve uniqueness core")
                .join()
                .expect("uncapped reserve uniqueness core");
        });
    }
}

#[test]
#[should_panic(expected = "weakened reserve core overwrote an occupied candidate owner")]
#[doc = "pkthere-evidence|session-pool-weakened-reserve-overwrite|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::weakened_reserve_core_overwrites_an_occupied_candidate_owner"]
fn weakened_reserve_core_overwrites_an_occupied_candidate_owner() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let mut owner = SessionPoolTxLifecycleV1::new(2);
                let now = Instant::now();
                let deadline = now + Duration::from_secs(1);
                let first_key = SessionKey::fresh_initial().expect("first candidate key");
                let second_key = SessionKey::fresh_initial().expect("second candidate key");
                let first_control = owner
                    .pool
                    .take_control_send(now, deadline)
                    .expect("first control owner");
                let second_control = owner
                    .pool
                    .take_control_send(now, deadline)
                    .expect("second control owner");
                stage_reserve_candidate_for_test(
                    &mut owner.pool,
                    2002,
                    first_key,
                    now,
                    first_control,
                )
                .unwrap_or_else(|_| panic!("stage exact first candidate"));
                let overwritten = weakened_overwrite_live_reserve_candidate_for_model(
                    &mut owner.pool,
                    2002,
                    second_key,
                    now,
                    second_control,
                )
                .expect("remove only the occupied-slot rejection");
                assert_ne!(
                    overwritten,
                    first_key.session_id(),
                    "weakened reserve core overwrote an occupied candidate owner"
                );
            })
            .expect("spawn weakened reserve core")
            .join()
            .expect("weakened reserve core");
    });
}

#[test]
#[should_panic(expected = "weakened released observation lost pre-deadline ACK to expiry")]
#[doc = "pkthere-evidence|session-pool-weakened-observation-expiry|SESSION-POOL-TX-LIFECYCLE-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::weakened_released_observation_loses_predeadline_ack_to_expiry"]
fn weakened_released_observation_loses_predeadline_ack_to_expiry() {
    loom::model(|| {
        let observation_active = Arc::new(AtomicBool::new(true));
        let negotiation_active = Arc::new(AtomicBool::new(true));
        let validation_complete = Arc::new(AtomicBool::new(false));

        let ack_observation = Arc::clone(&observation_active);
        let ack_negotiation = Arc::clone(&negotiation_active);
        let ack_validated = Arc::clone(&validation_complete);
        let ack = thread::spawn(move || {
            // The weakened implementation releases the receive observation
            // after validation instead of moving it into the mutation token.
            ack_observation.store(false, Ordering::Release);
            ack_validated.store(true, Ordering::Release);
            thread::yield_now();
            ack_negotiation.swap(false, Ordering::AcqRel)
        });

        let expiry_observation = Arc::clone(&observation_active);
        let expiry_negotiation = Arc::clone(&negotiation_active);
        let expiry_validated = Arc::clone(&validation_complete);
        let expiry = thread::spawn(move || {
            while !expiry_validated.load(Ordering::Acquire) {
                thread::yield_now();
            }
            if !expiry_observation.load(Ordering::Acquire) {
                expiry_negotiation.store(false, Ordering::Release);
            }
        });

        let accepted = ack.join().unwrap();
        expiry.join().unwrap();
        assert!(
            accepted,
            "weakened released observation lost pre-deadline ACK to expiry"
        );
    });
}

#[test]
#[should_panic(expected = "weakened split activation exposed mixed directional IDs")]
#[doc = "pkthere-evidence|session-activation-weakened-split|SESSION-POOL-GROUP-PUBLICATION-001|negative-control|loom|net::flow_state::session_pool_lifecycle_loom::weakened_split_session_activation_exposes_mixed_directional_ids"]
fn weakened_split_session_activation_exposes_mixed_directional_ids() {
    loom::model(|| {
        let tx = Arc::new(AtomicU64::new(17));
        let rx = Arc::new(AtomicU64::new(29));
        let visible = Arc::new(AtomicU64::new(1));
        let writer_tx = Arc::clone(&tx);
        let writer_rx = Arc::clone(&rx);
        let writer_visible = Arc::clone(&visible);
        let writer = thread::spawn(move || {
            writer_tx.store(0, Ordering::Release);
            writer_visible.store(2, Ordering::Release);
            thread::yield_now();
            writer_rx.store(0, Ordering::Release);
        });
        let reader_tx = Arc::clone(&tx);
        let reader_rx = Arc::clone(&rx);
        let reader_visible = Arc::clone(&visible);
        let reader = thread::spawn(move || {
            reader_visible.load(Ordering::Acquire) == 2
                && (reader_tx.load(Ordering::Acquire) != 0
                    || reader_rx.load(Ordering::Acquire) != 0)
        });
        writer.join().expect("split activation writer");
        let mixed = reader.join().expect("split activation reader");
        assert!(
            !mixed,
            "weakened split activation exposed mixed directional IDs"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-concurrent-exhaustion|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_tx_pool_control_owner_consumes_concurrent_exhaustion_evidence_without_duplicate_ready_ownership"]
fn production_tx_pool_control_owner_consumes_concurrent_exhaustion_evidence_without_duplicate_ready_ownership()
 {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let modeled = flow_with_ready_tx();
                let state = modeled.state;
                let cfg = test_config(
                    Default,
                );
                let first_exhaustion = modeled
                    .first_cache
                    .own_tx_exhaustion(modeled.first_exhaustion)
                    .expect("bind first worker exhaustion to the physical owner");
                let first = state
                    .begin_tx_session_rollover(state.reserve_client_flow(), first_exhaustion, &cfg)
                    .execute()
                    .map(|execution| rollover_observation(&execution))
                    .unwrap();
                let second_exhaustion = modeled
                    .second_cache
                    .own_tx_exhaustion(modeled.second_exhaustion)
                    .expect("bind second worker exhaustion to the physical owner");
                let second = state
                    .begin_tx_session_rollover(state.reserve_client_flow(), second_exhaustion, &cfg)
                    .execute()
                    .map(|execution| rollover_observation(&execution))
                    .unwrap();
                assert!(first[0], "first exhaustion must activate the ready session");
                assert!(
                    second[0] || second[3],
                    "second exhaustion must revalidate the active session or be superseded, got {second:?}"
                );
                assert_eq!(state.upstream_session_id(), Some(modeled.ready));
                let snapshot = state.session_pool_snapshot();
                assert_eq!(snapshot.metrics.normal_handoffs, 1);
                assert_eq!(snapshot.pool.ready, 0);
            })
            .expect("spawn concurrent rollover composition")
            .join()
            .expect("concurrent rollover composition");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-depletion|SESSION-POOL-LOSSY-ROLLOVER-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_tx_pool_depletion_never_retires_or_replaces_the_active_session"]
fn production_tx_pool_depletion_never_retires_or_replaces_the_active_session() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                activate_upstream_session(&state, 17);
                let sequences = IcmpSequenceArenaOwnerV1::new();
                let result = execute_modeled_rollover(&state, &sequences, session(17)).unwrap();
                assert!(result[1], "depletion retained the exact packet owner");
                assert_eq!(state.upstream_session_id(), Some(session(17)));
                let snapshot = state.session_pool_snapshot();
                assert_eq!(snapshot.metrics.pool_empty_stalls, 1);
                assert_eq!(snapshot.pool.draining, 0);
            })
            .expect("spawn depletion lifecycle owner")
            .join()
            .expect("depletion lifecycle owner");
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-late-ready-ack|SESSION-POOL-LOSSY-ROLLOVER-001|production-core|loom|net::flow_state::session_pool_lifecycle_loom::production_tx_exhaustion_racing_late_ready_ack_preserves_exact_ownership"]
fn production_tx_exhaustion_racing_late_ready_ack_preserves_exact_ownership() {
    loom::model(|| {
        let model = thread::Builder::new()
            .stack_size(MODELED_SEQUENCE_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
                let ((exhaustion_cache, required), _) =
                    allocator_exhaustion_pair_for_loom(&sequences, session(17));
                activate_upstream_session(&state, 17);
                let maintenance_at = Instant::now();
                let mut ack_transport =
                    ScriptedControlSendHarnessV1::at_with_sequence_arena_for_model(
                        sequences,
                        maintenance_at,
                        0,
                    );
                execute_modeled_tx_maintenance(
                    &state,
                    maintenance_at,
                    maintenance_at + Duration::from_secs(3),
                    &mut ack_transport,
                )
                .expect("stage exact reserve negotiation");
                let Sent(exchange) = ack_transport
                    .execute_due(&state)
                    .expect("complete allocator-owned reserve send through production owner")
                else {
                    panic!("modeled reserve send did not reach its syscall completion");
                };
                let candidate_session = exchange.session_id();
                let first_event = Arc::new(AtomicU64::new(0));
                let ack_order = Arc::clone(&first_event);
                let ack_arrival = thread::spawn(move || {
                    ack_order
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let exhaustion_order = Arc::clone(&first_event);
                let exhaustion_arrival = thread::spawn(move || {
                    exhaustion_order
                        .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                });
                let ack_won = ack_arrival.join().unwrap();
                let exhaustion_won = exhaustion_arrival.join().unwrap();
                assert_ne!(
                    ack_won, exhaustion_won,
                    "exactly one event must arrive first"
                );
                let ack_first = first_event.load(Ordering::Acquire) == 1;
                let result = if ack_first {
                    let TxHandshakeAckExecutionV1::Observed(observation) = exchange
                        .observe_peer_response()
                        .expect("ACK-first observation retains exact receive evidence")
                    else {
                        panic!("ACK-first observation was not admitted");
                    };
                    assert!(matches!(
                        observation.into_parts().0,
                        super::ReplyIdHandshakeAck::ReserveReady { .. }
                    ));
                    execute_modeled_rollover_evidence(&state, exhaustion_cache, required).unwrap()
                } else {
                    let result =
                        execute_modeled_rollover_evidence(&state, exhaustion_cache, required)
                            .unwrap();
                    let TxHandshakeAckExecutionV1::Observed(observation) = exchange
                        .observe_peer_response()
                        .expect("late ACK retains exact receive evidence")
                    else {
                        panic!("late ACK was not admitted");
                    };
                    assert!(matches!(
                        observation.into_parts().0,
                        super::ReplyIdHandshakeAck::ReserveReady { .. }
                    ));
                    result
                };
                assert!(
                    state.upstream_session_id().is_some(),
                    "reserve ACK cannot clear the active session"
                );
                let snapshot = state.session_pool_snapshot();
                if ack_first {
                    assert!(
                        result[0],
                        "ACK-first rollover must activate the ready session"
                    );
                    assert_eq!(state.upstream_session_id(), Some(candidate_session));
                    assert_eq!(snapshot.pool.ready, 0);
                } else {
                    assert!(result[1], "exhaustion-first rollover must own depletion");
                    assert_eq!(state.upstream_session_id(), Some(session(17)));
                    assert_eq!(snapshot.pool.ready, 1);
                }
            })
            .expect("spawn session-pool composition model");
        model.join().expect("join session-pool composition model");
    });
}
