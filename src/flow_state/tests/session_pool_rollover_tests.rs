use crate::allocation_test_support::count_allocations;
#[cfg(miri)]
use crate::cli::IcmpReplyIdRequest::Default;
use crate::flow_state::reset_client_flow_for_test;
use crate::flow_state::tests::SessionKey;
use crate::flow_state::tests::TxHandshakeAckExecutionV1;
use crate::flow_state::tests::handshake::retry_backoff;
use crate::flow_state::tests::session_authority::TxSessionDepletionV1;
use crate::flow_state::tests::session_authority::TxSessionRolloverExecutionV1;
use crate::flow_state::tests::session_pool_tests::{
    execute_tx_rollover_for_test, exhaust_installed_sequence_space,
};
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::flow_state::tests::{FlowRuntimeStateV1, ReplyIdHandshakeAck};
#[cfg(miri)]
use crate::flow_state::{
    PreparedBufferedTxRolloverRequestV1, PreparedTxSessionIdentityV1,
    TxBufferedRolloverCompletionV1,
};
use crate::net::framing_shim::ICMP_TUNNEL_SHIM_MAX_LEN;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeAck;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeNegotiate;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvanceAck;
use crate::net::framing_shim::IcmpTunnelControl::Negotiate;
use crate::net::framing_shim::IcmpTunnelControl::NegotiateAck;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::encode_icmp_control_prefix_with_source;
use crate::net::framing_shim::parse_icmp_control;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
#[cfg(any(loom, miri))]
use crate::net::icmp_sequence::allocator_exhaustion_in_for_loom;
use crate::net::icmp_sequence::{publish_outbound_request_seq, reserve_outbound_request_seq};
#[cfg(miri)]
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::lock_authority_or_shutdown;
#[cfg(miri)]
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
#[cfg(miri)]
use crate::worker_support::admission_test_support::test_config;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(not(miri))]
use pkthere_test_support::lossy_icmp_peer::{LossyIcmpFaultV1, LossyIcmpPeerV1};

#[cfg(not(miri))]
fn encode_control(control: IcmpTunnelControl) -> Vec<u8> {
    let response = match control {
        Negotiate(negotiation) => NegotiateAck(
            ReplyIdNegotiation::acknowledge_key(negotiation.reply_id(), negotiation.session_key())
                .expect("nonzero wire reply ID"),
        ),
        ChallengeNegotiate(challenge) => ChallengeAck(challenge),
        GenerationAdvance(advance) => GenerationAdvanceAck(advance),
        other => other,
    };
    let mut scratch = [0_u8; ICMP_TUNNEL_SHIM_MAX_LEN];
    encode_icmp_control_prefix_with_source(response, 2002, 2002, &mut scratch)
        .expect("encode real control wire")
        .to_vec()
}

#[cfg(not(miri))]
fn parse_control(wire: &[u8]) -> IcmpTunnelControl {
    parse_icmp_control(wire[0], &wire[1..])
        .expect("parse real control wire")
        .expect("wire contains session control")
}

#[cfg(not(miri))]
#[test]
#[doc = "pkthere-evidence|session-pool-real-wire-fault-script-native|SESSION-POOL-FAULT-PEER-001|production-core|native|net::flow_state::tests::session_pool_rollover_tests::lossy_icmp_peer_applies_bounded_faults_to_real_control_wire"]
fn lossy_icmp_peer_applies_bounded_faults_to_real_control_wire() {
    let negotiation = ReplyIdNegotiation::negotiate_with_key(
        2002,
        SessionKey::with_fresh_generation(SessionId::new(71).unwrap()).unwrap(),
    )
    .unwrap();
    let control = Negotiate(negotiation);
    let mut peer = LossyIcmpPeerV1::new([
        LossyIcmpFaultV1::DropFirstN(2),
        LossyIcmpFaultV1::DelayUntilReleased,
        LossyIcmpFaultV1::DuplicateNext,
        LossyIcmpFaultV1::ReorderNextPair,
        LossyIcmpFaultV1::Pass,
    ]);
    assert!(peer.exchange_wire(encode_control(control)).is_empty());
    assert!(peer.exchange_wire(encode_control(control)).is_empty());
    assert!(peer.exchange_wire(encode_control(control)).is_empty());
    assert!(peer.release_delayed_wire().is_some());
    assert_eq!(peer.exchange_wire(encode_control(control)).len(), 2);
    assert!(peer.exchange_wire(encode_control(control)).is_empty());
    assert_eq!(peer.exchange_wire(encode_control(control)).len(), 2);
    let passed = peer.exchange_wire(encode_control(control));
    assert_eq!(passed.len(), 1);
    assert!(matches!(
        parse_control(&passed[0]),
        crate::net::framing_shim::IcmpTunnelControl::NegotiateAck(_)
    ));
}

fn maintain_candidates(
    state: &FlowRuntimeStateV1,
    now: Instant,
    transport: &mut ScriptedControlSendHarnessV1,
) {
    state
        .begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(120))
        .execute(transport)
        .expect("rollover maintenance remains coherent");
}

#[cfg(not(miri))]
#[test]
#[doc = "pkthere-evidence|session-pool-lossy-six-space-rollover-native|SESSION-POOL-LOSSY-ROLLOVER-001|production-core|native|net::flow_state::tests::session_pool_rollover_tests::six_sequence_spaces_roll_over_while_repeated_negotiations_are_lost"]
fn six_sequence_spaces_roll_over_while_repeated_negotiations_are_lost() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    let mut active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let start = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, start, 0);
    let mut forwarded_during_loss = 0_u64;

    for rollover in 0..6_u64 {
        transport.drop_next(2);
        maintain_candidates(
            &state,
            start + Duration::from_secs(rollover * 200),
            &mut transport,
        );
        let mut ready = false;
        let mut candidate_sequence = None;
        for _ in 0..12 {
            {
                let (sequences, capability) = transport.sequence_owners();
                let data = reserve_outbound_request_seq(sequences, capability, active)
                    .expect("stable data remains live while negotiation is lossy");
                publish_outbound_request_seq(&data);
                data.cancel_normal();
                forwarded_during_loss = forwarded_during_loss.saturating_add(1);
            }
            if let Sent(exchange) = transport
                .execute_due(&state)
                .expect("closed control-plane send")
            {
                let sequence = exchange.sequence();
                if let Ok(TxHandshakeAckExecutionV1::Observed(observed)) =
                    exchange.observe_peer_response()
                    && matches!(
                        observed.into_parts().0,
                        ReplyIdHandshakeAck::ReserveReady { .. }
                    )
                {
                    candidate_sequence = Some(sequence);
                    ready = true;
                    break;
                }
            }
            transport
                .advance(retry_backoff())
                .expect("advance lossy transport clock");
        }
        assert!(
            ready,
            "lossy negotiation did not replenish rollover {rollover}"
        );
        let previous = active;
        let (exhaustion, sent) = {
            let (sequences, capability) = transport.sequence_owners();
            exhaust_installed_sequence_space(sequences, capability, active)
        };
        assert!(
            sent > 0,
            "rollover {rollover} must carry user data before exhaustion"
        );
        assert!(
            candidate_sequence.is_some(),
            "rollover {rollover} must consume a real control sequence before exhaustion"
        );
        let activated = {
            let (_, capability) = transport.sequence_owners();
            execute_tx_rollover_for_test(&state, capability, exhaustion)
                .expect("closed rollover transaction")
                .is_activated()
        };
        assert!(activated);
        active = state
            .upstream_session_id()
            .expect("ready session avoids a normal-path gap");
        assert_ne!(active, previous);
        transport
            .advance(Duration::from_secs(200))
            .expect("advance to next rollover window");
    }

    assert!(forwarded_during_loss >= 18);
    let metrics = state.session_pool_snapshot().metrics;
    assert_eq!(metrics.normal_handoffs, 6);
    assert_eq!(metrics.sequence_spaces_consumed, 6);
    assert!(metrics.ready_publications >= 6);
    assert!(metrics.longest_ready_publication_gap_ns > 0);
    assert_eq!(metrics.pool_empty_stalls, 0);
    assert_eq!(metrics.unready_handoffs, 0);
    assert!(metrics.candidate_retry_attempts >= 12);
}

#[test]
fn concurrent_pool_depletion_grants_one_runtime_rekey_owner() {
    let state = FlowRuntimeStateV1::with_ready_session_target(1);
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let barrier = Arc::new(Barrier::new(2));
    let retained = Arc::new(Barrier::new(2));
    let outcomes = thread::scope(|scope| {
        let run = |barrier: Arc<Barrier>, retained: Arc<Barrier>| {
            let state = &state;
            scope.spawn(move || {
                let sequences = IcmpSequenceArenaOwnerV1::new();
                let mut capability = sequences.worker_capability();
                let (exhaustion, _) =
                    exhaust_installed_sequence_space(&sequences, &mut capability, active);
                barrier.wait();
                let outcome = execute_tx_rollover_for_test(state, &mut capability, exhaustion)
                    .expect("typed depletion disposition");
                let flags = (
                    outcome.is_depleted(),
                    outcome.is_depletion_owned_by_another_packet(),
                );
                retained.wait();
                drop(outcome);
                flags
            })
        };
        let first = run(Arc::clone(&barrier), Arc::clone(&retained));
        let second = run(barrier, retained);
        (
            first.join().expect("first depletion worker"),
            second.join().expect("second depletion worker"),
        )
    });
    assert!(matches!(
        outcomes,
        ((true, false), (false, true)) | ((false, true), (true, false))
    ));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-rollover-txsessiondepletion-drop|drop"]
fn depleted_owner_abandonment_retains_claim_and_sequence_without_allocation() {
    std::thread::spawn(|| {
        let state = FlowRuntimeStateV1::with_ready_session_target(1);
        let active = SessionId::new(17).expect("active session");
        activate_upstream_session(&state, active.get());
        let sequences = std::mem::ManuallyDrop::new(IcmpSequenceArenaOwnerV1::new());
        let liveness = sequences.liveness_probe_for_test();
        let mut capability = sequences.worker_capability();
        let (exhaustion, _) = exhaust_installed_sequence_space(&sequences, &mut capability, active);
        let outcome = execute_tx_rollover_for_test(&state, &mut capability, exhaustion)
            .expect("claim depleted rollover owner");
        let depletion: TxSessionDepletionV1<'_, '_, '_> = match outcome {
            TxSessionRolloverExecutionV1::Depleted(depletion) => depletion,
            _ => panic!("rollover did not produce the exact depletion owner"),
        };

        let ((), allocations) = count_allocations(|| drop(depletion));
        assert_eq!(allocations, 0, "depletion Drop allocated");
        assert_eq!(state.upstream_session_id(), Some(active));
        assert_eq!(
            liveness.arenas_are_live(),
            [true, true],
            "depletion Drop released the exact sequence arenas"
        );
        let claim_owner = lock_authority_or_shutdown(
            &state.session_pool_tx,
            "retained depletion allocation evidence",
        );
        assert!(
            claim_owner.has_depletion_claim_for_test(),
            "depletion Drop released its exact installed claim"
        );
        claim_owner.terminal_release();
    })
    .join()
    .expect("depletion abandonment allocation evidence");
}

#[test]
fn paired_activation_reset_never_coholds_directional_pool_authorities() {
    std::thread::spawn(|| {
        assert!(!crate::authority::audit_failed_for_test());
        let state = FlowRuntimeStateV1::with_ready_session_target(2);
        let transaction = state.reserve_client_flow();
        if let Some(dropped) = reset_client_flow_for_test(transaction) {
            dropped.confirm();
        }
        assert!(
            !crate::authority::audit_failed_for_test(),
            "paired activation violated authority audit; first causal code={:#018x}",
            crate::authority::first_audit_violation_code_for_test()
        );
    })
    .join()
    .expect("paired activation authority probe");
}

#[cfg(miri)]
#[test]
#[doc = "pkthere-miri|Depleted rollover token teardown|pkthere|--bin|pkthere|net::flow_state::tests::session_pool_rollover_tests::depleted_rollover_token_drop_preserves_the_active_session_owner"]
fn depleted_rollover_token_drop_preserves_the_active_session_owner() {
    let state = FlowRuntimeStateV1::for_single_owner_test();
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&state);
    let mut capability = sequences.worker_capability();
    let exhaustion = allocator_exhaustion_in_for_loom(&sequences, &mut capability, active);
    let terminal = execute_tx_rollover_for_test(&state, &mut capability, exhaustion)
        .expect("depleted rollover terminal owner");
    assert!(terminal.is_depleted());
    drop(terminal);
    assert_eq!(state.upstream_session_id(), Some(active));
    capability.retire_control_plane();
}

#[cfg(miri)]
#[test]
#[doc = "pkthere-miri|Depleted rollover normal terminal consumes its exact claim flow writer sequence owner and control proxy without leaks|pkthere|--bin|pkthere|net::flow_state::tests::session_pool_rollover_tests::depleted_rollover_normal_terminal_releases_every_exact_owner"]
fn depleted_rollover_normal_terminal_releases_every_exact_owner() {
    let state = FlowRuntimeStateV1::for_single_owner_test();
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&state);
    let mut capability = sequences.worker_capability();
    let required = allocator_exhaustion_in_for_loom(&sequences, &mut capability, active);
    let exhaustion = capability
        .own_tx_exhaustion_for_control(required)
        .expect("bind exact control-plane exhaustion");
    let replacement = SessionId::new(41).expect("replacement session");
    let identity = PreparedTxSessionIdentityV1::prepared_for_test(
        active,
        SessionKey::for_tests_with(replacement, 0),
    );
    let request = PreparedBufferedTxRolloverRequestV1::new(
        exhaustion,
        identity,
        ExpectedUpstreamAckDestinationV1::for_miri_rollover_model(2002),
        ControlPacketProxyV1::from_received_packet(None, std::time::Instant::now()),
    )
    .expect("bind exact buffered rollover request");
    let cfg = test_config(Default);
    assert!(matches!(
        request
            .bind_execution(&state, state.reserve_client_flow(), &capability, &cfg)
            .execute(),
        Ok(TxBufferedRolloverCompletionV1::AwaitingHandshake(_))
    ));
    let owner =
        lock_authority_or_shutdown(&state.session_pool_tx, "inspect Miri depletion terminal");
    assert!(!owner.has_depletion_claim_for_test());
    owner.terminal_release();
    capability.retire_control_plane();
}
