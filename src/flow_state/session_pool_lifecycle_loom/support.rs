#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    AtomicBool, Duration, FlowRuntimeStateV1, Instant, Ordering, SessionId,
    allocator_exhaustion_in_for_loom, thread,
};
use crate::cli::IcmpReplyIdRequest::Default;
use crate::flow_state::FlowMutationError;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::session_authority::TxSessionRolloverExecutionV1;
use crate::flow_state::test_support::activate_upstream_session;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::allocator_exhaustion_pair_for_loom;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;

pub(super) const MODELED_GROUP_TRANSACTION_STACK_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MODELED_SEQUENCE_OWNER_STACK_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn session(value: u64) -> SessionId {
    SessionId::new(value).expect("nonzero modeled session")
}

pub(super) fn execute_modeled_tx_maintenance(
    state: &FlowRuntimeStateV1,
    now: Instant,
    deadline: Instant,
    transport: &mut ScriptedControlSendHarnessV1,
) -> Result<usize, std::io::Error> {
    state
        .begin_tx_pool_maintenance_for_model(2002, now, deadline)
        .execute(transport)
}

pub(super) fn rollover_observation(
    execution: &TxSessionRolloverExecutionV1<'_, '_, '_>,
) -> [bool; 4] {
    [
        execution.is_activated(),
        execution.is_depleted(),
        execution.is_depletion_owned_by_another_packet(),
        execution.is_superseded(),
    ]
}

#[must_use]
pub(super) struct ModeledReadyTxV1 {
    pub(super) state: FlowRuntimeStateV1,
    pub(super) ready: SessionId,
    pub(super) first_cache: WorkerIcmpSequenceCapabilityV1,
    pub(super) first_exhaustion: RekeyRequired,
    pub(super) second_cache: WorkerIcmpSequenceCapabilityV1,
    pub(super) second_exhaustion: RekeyRequired,
}

pub(super) fn flow_with_ready_tx() -> ModeledReadyTxV1 {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
    let active = session(17);
    let ((first_cache, first_exhaustion), (second_cache, second_exhaustion)) =
        allocator_exhaustion_pair_for_loom(&sequences, active);
    activate_upstream_session(&state, 17);
    let maintenance_at = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_with_sequence_arena_for_model(
        sequences,
        maintenance_at,
        0,
    );
    execute_modeled_tx_maintenance(
        &state,
        maintenance_at,
        maintenance_at + Duration::from_secs(3),
        &mut transport,
    )
    .expect("stage production reserve negotiation");
    let Sent(exchange) = transport
        .execute_due(&state)
        .expect("publish production reserve sequence evidence")
    else {
        panic!("reserve negotiation did not reach send completion");
    };
    let ready = exchange.session_id();
    let TxHandshakeAckExecutionV1::Observed(observed) = exchange
        .observe_peer_response()
        .expect("consume exact reserve acknowledgement")
    else {
        panic!("reserve acknowledgement was not admitted");
    };
    assert!(matches!(
        observed.into_parts().0,
        super::super::ReplyIdHandshakeAck::ReserveReady { .. }
    ));
    ModeledReadyTxV1 {
        state,
        ready,
        first_cache,
        first_exhaustion,
        second_cache,
        second_exhaustion,
    }
}

pub(super) fn execute_modeled_rollover(
    state: &FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    exhausted: SessionId,
) -> Result<[bool; 4], FlowMutationError<ReplyIdHandshakeInvariantError>> {
    let mut cache = sequences.worker_capability();
    let exhaustion = allocator_exhaustion_in_for_loom(sequences, &mut cache, exhausted);
    let exhaustion = cache
        .own_tx_exhaustion(exhaustion)
        .expect("bind allocator exhaustion to its production owner");
    let cfg = test_config(Default);
    state
        .begin_tx_session_rollover(state.reserve_client_flow(), exhaustion, &cfg)
        .execute()
        .map(|execution| rollover_observation(&execution))
}

pub(super) fn execute_modeled_rollover_evidence(
    state: &FlowRuntimeStateV1,
    cache: WorkerIcmpSequenceCapabilityV1,
    required: RekeyRequired,
) -> Result<[bool; 4], FlowMutationError<ReplyIdHandshakeInvariantError>> {
    let exhaustion = cache
        .own_tx_exhaustion(required)
        .expect("bind allocator exhaustion to its physical sequence owner");
    let cfg = test_config(Default);
    state
        .begin_tx_session_rollover(state.reserve_client_flow(), exhaustion, &cfg)
        .execute()
        .map(|execution| rollover_observation(&execution))
}

pub(super) fn execute_modeled_rollover_while_retained(
    state: &FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    exhausted: SessionId,
    retained: &AtomicBool,
    release: &AtomicBool,
) -> Result<[bool; 4], FlowMutationError<ReplyIdHandshakeInvariantError>> {
    let mut cache = sequences.worker_capability();
    let exhaustion = allocator_exhaustion_in_for_loom(sequences, &mut cache, exhausted);
    let exhaustion = cache
        .own_tx_exhaustion(exhaustion)
        .expect("bind retained allocator exhaustion to its production owner");
    let cfg = test_config(Default);
    let execution = state
        .begin_tx_session_rollover(state.reserve_client_flow(), exhaustion, &cfg)
        .execute()?;
    let observation = rollover_observation(&execution);
    retained.store(true, Ordering::Release);
    while !release.load(Ordering::Acquire) {
        thread::yield_now();
    }
    drop(execution);
    Ok(observation)
}

pub(super) fn execute_modeled_session_reset(state: &FlowRuntimeStateV1) {
    let mut transaction = state.reserve_client_flow();
    let topology = transaction
        .reserve_topology()
        .expect("close modeled topology")
        .socket_transitions_applied()
        .expect("record modeled socket phase")
        .manager_state_prepared()
        .expect("record modeled manager phase");
    let (committed, dropped) = topology
        .commit_reset()
        .expect("commit modeled directional reset");
    committed
        .stage_for_worker_publication()
        .expect("stage one modeled flow epoch");
    transaction
        .into_staged_worker_publication()
        .expect("seal modeled worker publication")
        .complete_after_worker_ack()
        .expect("release modeled flow writer");
    assert!(
        dropped.is_none(),
        "modeled reset had no active reply-ID handshake"
    );
}
