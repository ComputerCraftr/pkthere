use super::{promote_ready_with_replay, recover_upstream_session};
use crate::cli::SupportedProtocol;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::ReplyIdHandshakeAck;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::test_support::activate_fresh_upstream_session;
use crate::flow_state::test_support::activate_upstream_session;
use crate::flow_state::tests::{pending_client_lock, reserve_data_send};
use crate::flow_state::{FlowRuntimeStateV1, ReplyIdHandshakeBegin, UpstreamSessionRecovery};
use crate::net::framing_shim::{
    PoolGeneration, ResetRequired, SessionActivated, SessionId, SessionKey,
};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::claim_prepared_outbound_session;
use crate::net::payload::PayloadEvent;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::ScriptedRecoveryPayloadSendHarnessV1;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-allocation-supplement|skip-rejected-active-reserve-v1"]
fn reset_required_skips_rejected_active_session_with_same_generation_reserve() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    let rejected = activate_fresh_upstream_session(&state);
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let maintenance_now = std::time::Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(maintenance_now, 0);
    let mut ready = Vec::new();
    for _ in 0..2 {
        assert_eq!(
            state
                .begin_tx_pool_maintenance_for_model(
                    2002,
                    maintenance_now,
                    maintenance_now + std::time::Duration::from_secs(3),
                )
                .execute(&mut transport)
                .expect("create the next same-generation reserve"),
            1,
        );
        assert_eq!(state.session_pool_snapshot().pool.negotiating, 1);
        let Sent(exchange) = transport
            .execute_due(&state)
            .expect("control-plane reserve scan remains coherent")
        else {
            panic!("sequential reserve did not reach its send attempt");
        };
        let candidate_session_id = exchange.session_id();
        assert_ne!(
            candidate_session_id, rejected,
            "reserve allocation must not reuse the active session identity"
        );
        assert!(
            !ready.contains(&candidate_session_id),
            "sequential reserve publications must own distinct session identities"
        );
        let Observed(observation) = exchange
            .observe_peer_response()
            .expect("scripted reserve ACK retains exact receive evidence")
        else {
            panic!("scripted reserve response was not an ACK");
        };
        assert!(matches!(
            observation.into_parts().0,
            ReplyIdHandshakeAck::ReserveReady { .. }
        ));
        ready.push(candidate_session_id);
    }
    assert_eq!(ready.len(), 2);

    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"owned");
    let now = Instant::now();
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (now, now + Duration::from_secs(1)),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_sent(rejected, 7),
            )
            .owns_recovery()
    );
    let mut sequence_cache = sequences.worker_capability();
    assert_eq!(
        reserve_data_send(&sequences, &mut sequence_cache, rejected, 7).complete_success(),
        None
    );
    let reset_generation = state
        .session_pool_snapshot()
        .pool
        .upstream_transmit_session_key
        .map(SessionKey::generation);
    let in_flight = reserve_data_send(&sequences, &mut sequence_cache, rejected, 8);
    let reset = ResetRequired::new(
        rejected,
        7,
        reset_generation,
        NonZeroU64::new(55).expect("challenge"),
    );

    let first_recovery = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                recover_upstream_session(
                    &state,
                    &sequences,
                    reset,
                    2002,
                    now,
                    now + Duration::from_secs(2),
                    2,
                )
            })
            .join()
            .expect("recovery worker completes")
    })
    .expect("same-generation recovery");
    assert_eq!(
        in_flight.complete_success(),
        None,
        "superseded-session completion remains valid after fallback"
    );
    assert!(
        matches!(
            &first_recovery,
            UpstreamSessionRecovery::Recovered {
                handshake: ReplyIdHandshakeBegin::Ignored,
                ..
            }
        ),
        "retirement supersedes new allocations while the existing Arc-backed lease remains valid"
    );
    assert!(claim_prepared_outbound_session(&sequence_cache, rejected).is_err());
    assert_eq!(state.upstream_session_id(), Some(ready[0]));
    assert_eq!(state.session_pool_snapshot().pool.ready, 1);
    assert_eq!(state.session_pool_snapshot().metrics.normal_handoffs, 1);
    assert!(
        matches!(
            crate::worker_support::ScriptedControlSendHarnessV1::at(now, 0)
                .execute_due(&state)
                .expect("fallback control scan remains coherent"),
            crate::worker_support::ScriptedControlAttemptV1::NotDue
        ),
        "same-generation fallback must not start a replacement generation"
    );
    let retry = state
        .take_due_upstream_recovery_payload_send_at_for_test(now)
        .expect("recovery state remains coherent")
        .expect("owned payload follows the selected reserve");
    assert_eq!(retry.key().session(), ready[0]);
    let fallback_send = reserve_data_send(&sequences, &mut sequence_cache, ready[0], 8);
    assert_eq!(fallback_send.complete_success(), None);
    let completion = ScriptedRecoveryPayloadSendHarnessV1::pass()
        .execute(&state, retry)
        .expect("complete fallback payload send");
    assert!(
        !completion.packet_retired(),
        "a successful fallback send retains packet ownership until exact activation recognition"
    );
    let second_reset = ResetRequired::new(
        ready[0],
        8,
        state
            .session_pool_snapshot()
            .pool
            .upstream_transmit_session_key
            .map(SessionKey::generation),
        NonZeroU64::new(56).expect("second challenge"),
    );
    assert!(matches!(
        recover_upstream_session(
            &state,
            &sequences,
            second_reset,
            2002,
            now,
            now + Duration::from_secs(2),
            2,
        )
        .expect("second same-generation recovery"),
        UpstreamSessionRecovery::Recovered {
            handshake: ReplyIdHandshakeBegin::Ignored,
            ..
        }
    ));
    assert!(claim_prepared_outbound_session(&sequence_cache, ready[0]).is_err());
    assert_eq!(state.upstream_session_id(), Some(ready[1]));
    assert_eq!(state.session_pool_snapshot().pool.ready, 0);
    assert_eq!(state.session_pool_snapshot().metrics.normal_handoffs, 2);
}

#[test]
#[doc = "pkthere-allocation-supplement|forged-reset-session-stability-v1"]
fn forged_reset_for_an_unsent_data_sequence_cannot_mutate_the_session() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 41);
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let session = SessionId::new(41).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained");
    let now = Instant::now();
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (now, now + Duration::from_secs(1)),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_sent(session, 7),
            )
            .owns_recovery()
    );
    let forged = ResetRequired::new(
        session,
        7,
        Some(PoolGeneration::new(1).expect("receiver generation")),
        NonZeroU64::new(55).expect("challenge"),
    );
    assert!(
        recover_upstream_session(
            &state,
            &sequences,
            forged,
            2002,
            now,
            now + Duration::from_secs(1),
            1,
        )
        .is_err()
    );
    assert_eq!(state.upstream_session_id(), Some(session));
    assert_eq!(
        state
            .session_pool_snapshot()
            .reset_recovery
            .reset_responses_accepted,
        0
    );
}

#[test]
fn failed_first_session_send_retries_with_fresh_sequences_and_one_payload_owner() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 43);
    let session = SessionId::new(43).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retry-me");
    let now = Instant::now();
    let mut transport = ScriptedRecoveryPayloadSendHarnessV1::drop_first(1);
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (now, now + Duration::from_secs(5)),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_failed(session, 7),
            )
            .owns_recovery()
    );
    let first = state
        .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(1))
        .expect("recovery state remains coherent")
        .expect("first retry lease");
    assert_eq!(first.key().session(), session);
    assert_eq!(
        transport
            .execute(&state, first)
            .expect("return retry ownership")
            .pending_reset_for_test(),
        None
    );

    let second = state
        .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(3))
        .expect("recovery state remains coherent")
        .expect("second retry lease");
    assert_eq!(
        transport
            .execute(&state, second)
            .expect("complete retry")
            .pending_reset_for_test(),
        None
    );
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let mut sequence = sequences.worker_capability();
    assert_eq!(
        reserve_data_send(&sequences, &mut sequence, session, 9).complete_success(),
        None
    );
    assert!(
        state
            .observe_upstream_session_activated(
                crate::flow_state::SessionActivationSequenceEvidenceV1::from_sequence_for_test(
                    &sequence,
                    SessionActivated::new(
                        SessionKey::initial(session).expect("active session key"),
                        9,
                    ),
                    now + Duration::from_secs(3),
                ),
                &sequence,
            )
            .expect("production recognition transition")
    );
    assert!(
        state
            .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(4))
            .expect("recognition leaves coherent recovery state")
            .is_none(),
        "production recognition must consume completed recovery ownership"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-first-payload-retry-v1"]
fn reset_during_first_payload_retry_defers_recovery_until_ownership_returns() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 45);
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let session = SessionId::new(45).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"race-recovery");
    let now = Instant::now();
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (now, now + Duration::from_secs(5)),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_failed(session, 7),
            )
            .owns_recovery()
    );
    let attempt = state
        .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(1))
        .expect("recovery state remains coherent")
        .expect("retry lease");
    let mut sequence_cache = sequences.worker_capability();
    let reset_generation = state
        .session_pool_snapshot()
        .pool
        .upstream_transmit_session_key
        .map(SessionKey::generation);
    let in_flight = reserve_data_send(&sequences, &mut sequence_cache, session, 8);
    let reset = ResetRequired::new(
        session,
        8,
        reset_generation,
        NonZeroU64::new(57).expect("challenge"),
    );
    assert!(matches!(
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    recover_upstream_session(
                        &state,
                        &sequences,
                        reset,
                        2002,
                        now,
                        now + Duration::from_secs(2),
                        2,
                    )
                })
                .join()
                .expect("deferred recovery worker completes")
        }),
        Ok(UpstreamSessionRecovery::Deferred)
    ));
    assert!(matches!(
        in_flight.complete_success(),
        Some(super::DeferredPeerControl::ResetRequired {
            control,
            observed_at,
        }) if control == reset && observed_at == now
    ));
    let completion = ScriptedRecoveryPayloadSendHarnessV1::pass()
        .execute(&state, attempt)
        .expect("return ownership after reset race");
    assert_eq!(completion.pending_reset_for_test(), None);
    assert!(!completion.timeout_requested_for_test());
    assert!(matches!(
        recover_upstream_session(
            &state,
            &sequences,
            reset,
            2002,
            now + Duration::from_secs(1),
            now + Duration::from_secs(2),
            2,
        ),
        Ok(UpstreamSessionRecovery::Recovered {
            handshake: ReplyIdHandshakeBegin::Started {
                buffered_len: 0,
                ..
            },
            ..
        })
    ));
}

#[test]
fn receive_candidate_promotes_by_session_id_and_drains_previous_session_absolutely() {
    let state = FlowRuntimeStateV1::new();
    let first = pending_client_lock();
    let first_session = first.session_id().expect("first session");
    state
        .set_pending_icmp_client_lock(
            first,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
        )
        .expect("install first receive session");
    state
        .reserve_client_flow()
        .publish_locked(first.flow_key)
        .expect("publish first flow");

    let second_session = SessionId::new(99).expect("second session");
    let second = super::pending_with_session(first, SessionKey::for_tests_with(second_session, 1));
    state
        .set_pending_icmp_client_lock(
            second,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 2,
            },
            7,
        )
        .expect("install reserve receive candidate");
    let second_sequences = state.prepared_client_sequence_state_for_candidate_fixture();
    state
        .admit_and_ack_client_candidate_for_test(&second_sequences, second, Instant::now())
        .expect("mark reserve ACK sent");
    assert!(
        state
            .client_session_admission(Instant::now())
            .contains(second_session)
    );

    // Keep the live assertion comfortably inside the drain interval even
    // when the full suite runs under a heavily instrumented scheduler. The
    // later observation still evaluates beyond this exact absolute deadline
    // without sleeping, so this does not weaken expiry coverage.
    // The candidate fixture owns a three-second absolute deadline. Promotion
    // must retain that exact deadline rather than replacing it with a new
    // relative interval, so inspect beyond the fixture deadline without
    // sleeping.
    let drain_until = Instant::now() + Duration::from_secs(4);
    assert_eq!(
        promote_ready_with_replay(&state, second_session, &second_sequences),
        Ok(true)
    );
    let draining = state.client_session_admission(Instant::now());
    assert!(
        draining.contains(first_session) && draining.is_draining(first_session),
        "previous active session remains in the bounded drain set"
    );
    assert!(
        !state
            .client_session_admission(drain_until + Duration::from_millis(1))
            .contains(first_session),
        "drain expiry is absolute and is not refreshed by admission"
    );
    assert_eq!(
        state
            .session_pool_snapshot()
            .metrics
            .stale_session_evictions,
        1
    );
}
