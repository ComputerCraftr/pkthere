#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::FlowRuntimeStateV1;
use crate::flow_state::SessionKey;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::test_support::activate_upstream_session;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use loom::sync::Arc;
use std::time::{Duration, Instant};

#[must_use]
pub(super) struct PreparedReserveRaceV1 {
    pub(super) state: Arc<FlowRuntimeStateV1>,
    pub(super) start: Instant,
    expiry_at: Instant,
    key_a: SessionKey,
    sequence_a: u16,
    key_b: SessionKey,
    sequence_b: u16,
}

pub(super) fn prepare_reserve_ack_expiry_race() -> PreparedReserveRaceV1 {
    let state = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
    activate_upstream_session(&state, 17);
    let start = Instant::now();
    let deadline_a = start + Duration::from_millis(10);
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, start, 0);
    assert_eq!(
        super::execute_modeled_tx_maintenance(&state, start, deadline_a, &mut transport)
            .expect("stage candidate A"),
        1
    );
    assert_eq!(
        super::execute_modeled_tx_maintenance(&state, start, deadline_a, &mut transport)
            .expect("a live A permit excludes a second candidate"),
        0
    );
    let Sent(exchange_a) = transport.execute_due(&state).expect("send candidate A") else {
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
        super::super::ReplyIdHandshakeAck::ReserveReady { .. }
    ));

    let deadline_b = start + Duration::from_millis(20);
    let expiry_at = deadline_b + Duration::from_millis(1);
    assert_eq!(
        super::execute_modeled_tx_maintenance(&state, start, deadline_b, &mut transport)
            .expect("the returned A permit stages candidate B"),
        1
    );
    let Sent(exchange_b) = transport.execute_due(&state).expect("send candidate B") else {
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
    PreparedReserveRaceV1 {
        state,
        start,
        expiry_at,
        key_a,
        sequence_a,
        key_b,
        sequence_b,
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReserveRaceEventV1 {
    AckB,
    LateAckA,
    Expiry,
}

pub(super) fn execute_reserve_race_event(
    prepared: &PreparedReserveRaceV1,
    event: ReserveRaceEventV1,
) {
    let mut owner = prepared
        .state
        .session_pool_tx
        .try_lock()
        .expect("sequential deep event owns the Tx lifecycle");
    match event {
        ReserveRaceEventV1::AckB => {
            let acknowledgement = owner.acknowledge_handshake_control(
                2002,
                prepared.key_b,
                prepared.sequence_b,
                None,
                prepared.start,
                None,
            );
            assert!(matches!(
                acknowledgement,
                super::super::ReplyIdHandshakeAck::ReserveReady { .. }
                    | super::super::ReplyIdHandshakeAck::Ignored(_)
            ));
        }
        ReserveRaceEventV1::LateAckA => {
            let acknowledgement = owner.acknowledge_handshake_control(
                2002,
                prepared.key_a,
                prepared.sequence_a,
                None,
                prepared.start,
                None,
            );
            assert!(matches!(
                acknowledgement,
                super::super::ReplyIdHandshakeAck::Ignored(_)
            ));
        }
        ReserveRaceEventV1::Expiry => {
            let maintenance = owner.maintain(
                2002,
                prepared.expiry_at,
                prepared.expiry_at + Duration::from_secs(1),
                prepared.state.flow_epoch(),
                None,
                &prepared.state.control_observations,
            );
            owner.terminal_release();
            let maintenance = maintenance.expect("expire or replenish under the unique permit");
            if let Some(payload) = maintenance.terminal_payload {
                payload.finish_terminal();
            }
            drop(maintenance.outcome);
            return;
        }
    }
    owner.terminal_release();
}
