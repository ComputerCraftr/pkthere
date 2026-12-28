use super::{
    FlowRuntimeStateV1, ReplyIdControlSendCompletion, ReplyIdHandshakeAck, SessionPoolStateSnapshot,
};
use crate::cli::IcmpReplyIdRequest::Default;
use crate::flow_state::tests::FlowMutationError;
use crate::flow_state::tests::TxHandshakeAckExecutionV1;
use crate::flow_state::tests::handshake::retry_backoff;
use crate::flow_state::tests::session_authority::TxSessionRolloverExecutionV1;
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, publish_outbound_request_seq, reserve_outbound_request_seq,
};
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlExchangeV1;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|icmp-sync-transmit-runway-gate|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::tests::session_pool_tests::synchronized_runway_uses_only_exact_transmit_ready_generations"]
fn synchronized_runway_uses_only_exact_transmit_ready_generations() {
    let receive_only = SessionPoolStateSnapshot {
        transmit_ready: 1,
        ready: 18,
        target: 4,
        ..SessionPoolStateSnapshot::default()
    };
    assert!(!receive_only.synchronized_transmit_runway_ready());

    let active_plus_three = SessionPoolStateSnapshot {
        upstream_transmit_session_id: SessionId::new(7),
        transmit_ready: 3,
        ready: 3,
        target: 4,
        ..SessionPoolStateSnapshot::default()
    };
    assert!(!active_plus_three.synchronized_transmit_runway_ready());

    let exact_transmit_owner = SessionPoolStateSnapshot {
        upstream_transmit_session_id: SessionId::new(7),
        transmit_ready: 4,
        ready: 4,
        target: 4,
        ..SessionPoolStateSnapshot::default()
    };
    assert!(exact_transmit_owner.synchronized_transmit_runway_ready());
}

pub(super) fn observe_scripted_ack(exchange: ScriptedControlExchangeV1<'_>) -> ReplyIdHandshakeAck {
    let TxHandshakeAckExecutionV1::Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted peer response retains exact receive evidence")
    else {
        panic!("scripted peer response was not an ACK");
    };
    observation.into_parts().0
}

pub(super) fn exhaust_installed_sequence_space(
    sequences: &IcmpSequenceArenaOwnerV1,
    capability: &mut WorkerIcmpSequenceCapabilityV1,
    session: SessionId,
) -> (RekeyRequired, u64) {
    let mut sent = 0_u64;
    loop {
        match reserve_outbound_request_seq(sequences, capability, session) {
            Ok(reservation) => {
                publish_outbound_request_seq(&reservation);
                sent = sent.saturating_add(1);
                reservation.cancel_normal();
            }
            Err(exhaustion) => return (exhaustion, sent),
        }
    }
}

pub(super) fn execute_tx_rollover_for_test<'state, 'sequence>(
    state: &'state FlowRuntimeStateV1,
    sequence_capability: &'sequence mut WorkerIcmpSequenceCapabilityV1,
    exhaustion: RekeyRequired,
) -> Result<
    TxSessionRolloverExecutionV1<'state, 'sequence, 'sequence>,
    super::FlowMutationError<super::ReplyIdHandshakeInvariantError>,
> {
    let transaction = state.reserve_client_flow();
    let cfg = test_config(Default);
    let exhaustion = sequence_capability
        .own_tx_exhaustion(exhaustion)
        .map_err(|_| FlowMutationError::Operation(super::ReplyIdHandshakeInvariantError))?;
    state
        .begin_tx_session_rollover(transaction, exhaustion, &cfg)
        .execute()
}

fn maintain_reserve_candidates(
    state: &FlowRuntimeStateV1,
    now: Instant,
    transport: &mut ScriptedControlSendHarnessV1,
) {
    state
        .begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(30))
        .execute(transport)
        .expect("create reserve candidates");
}

#[test]
fn reserve_negotiation_loss_never_interrupts_the_active_data_session() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 3);
    maintain_reserve_candidates(&state, now, &mut transport);

    let sequences = IcmpSequenceArenaOwnerV1::new();
    let mut data_capability = sequences.worker_capability();
    for attempt in 0..3 {
        let Sent(exchange) = transport
            .execute_due(&state)
            .expect("control-plane send transaction")
        else {
            panic!("reserve send {attempt} was unexpectedly not due");
        };
        assert_eq!(
            exchange.completion(),
            ReplyIdControlSendCompletion::RetryScheduled
        );
        let data = reserve_outbound_request_seq(&sequences, &mut data_capability, active)
            .expect("active user data remains sendable during control loss");
        data.cancel_normal();
        assert_eq!(state.upstream_session_id(), Some(active));
        transport
            .advance(retry_backoff())
            .expect("advance bounded fault clock");
    }
}

#[test]
fn successful_retry_after_loss_publishes_one_ready_reserve_session() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    activate_upstream_session(&state, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 2);
    maintain_reserve_candidates(&state, now, &mut transport);

    for _ in 0..2 {
        let Sent(exchange) = transport.execute_due(&state).expect("dropped reserve send") else {
            panic!("dropped reserve send was not due");
        };
        assert_eq!(
            exchange.completion(),
            ReplyIdControlSendCompletion::RetryScheduled
        );
        transport
            .advance(retry_backoff())
            .expect("advance retry clock");
    }

    let Sent(exchange) = transport
        .execute_due(&state)
        .expect("successful reserve send")
    else {
        panic!("successful reserve send was not due");
    };
    assert!(matches!(
        observe_scripted_ack(exchange),
        ReplyIdHandshakeAck::ReserveReady { .. }
    ));
    let snapshot = state.session_pool_snapshot();
    assert_eq!(snapshot.pool.active, 2);
    assert_eq!(snapshot.pool.ready, 1);
    assert_eq!(
        snapshot.pool.ready_session_ids.usable_sequence_capacity(),
        Some(u64::from(
            pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get()
        )),
        "compact ready capacity must not require an active completion window",
    );
}

#[test]
#[doc = "pkthere-evidence|icmp-runway-handoff-admission-native|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::tests::session_pool_tests::published_startup_runway_survives_handoff_but_not_flow_reset"]
fn published_startup_runway_survives_handoff_but_not_flow_reset() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, now, 0);
    for ready in 0..4 {
        assert!(
            !state
                .session_pool_snapshot()
                .pool
                .synchronized_transmit_runway_ready()
        );
        maintain_reserve_candidates(&state, now, &mut transport);
        let Sent(exchange) = transport.execute_due(&state).expect("reserve send") else {
            panic!("ready generation {ready} was not due");
        };
        assert!(matches!(
            observe_scripted_ack(exchange),
            ReplyIdHandshakeAck::ReserveReady { .. }
        ));
        transport.advance(retry_backoff()).expect("next candidate");
    }
    assert!(
        state
            .session_pool_snapshot()
            .pool
            .synchronized_transmit_runway_ready()
    );
    let (exhaustion, _) = {
        let (sequences, capability) = transport.sequence_owners();
        exhaust_installed_sequence_space(sequences, capability, active)
    };
    let (_, capability) = transport.sequence_owners();
    assert!(
        execute_tx_rollover_for_test(&state, capability, exhaustion)
            .expect("consume one ready generation")
            .is_activated()
    );
    let snapshot = state.session_pool_snapshot();
    assert_eq!(snapshot.pool.transmit_ready, 3);
    assert!(
        snapshot.pool.synchronized_transmit_runway_ready(),
        "normal handoff must not restart the full-pool startup gate"
    );
    assert!(crate::flow_state::reset_client_flow_for_test(state.reserve_client_flow()).is_none());
    assert!(
        !state
            .session_pool_snapshot()
            .pool
            .synchronized_transmit_runway_ready(),
        "a new flow must publish its own complete runway"
    );
}

#[test]
fn control_plane_send_scan_hides_caller_ordered_sequence_and_terminal_state() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    activate_upstream_session(&state, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    maintain_reserve_candidates(&state, now, &mut transport);

    let in_flight = transport
        .reserve_due(&state)
        .expect("control-plane scan")
        .expect("one due task");
    let sequence = in_flight.sequence();
    let exchange = in_flight
        .complete(&mut transport)
        .expect("socket-owned completion");
    assert_eq!(exchange.sequence(), sequence);
    assert!(matches!(
        observe_scripted_ack(exchange),
        ReplyIdHandshakeAck::ReserveReady { .. }
    ));
}
