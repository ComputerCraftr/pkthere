use crate::diagnostics::PacketTraceId;
use crate::flow_state::pending_client_lock;
use crate::flow_state::publish_control_observation_fixture_v1;
use crate::flow_state::{ControlTransactionKeyV1, FlowRuntimeStateV1};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::payload::IcmpPayloadMeta;
use std::time::Instant;

#[test]
fn successful_candidate_admission_releases_the_exact_flow_owner() {
    let state = FlowRuntimeStateV1::new();
    let pending = pending_client_lock();
    state
        .set_pending_icmp_client_lock(
            pending,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
        )
        .expect("admit candidate through the production transaction");
    state
        .try_reserve_client_flow()
        .expect("candidate transaction must release its exact flow owner")
        .cancel_unpublished()
        .expect("release successor flow owner");
}

#[test]
fn candidate_observation_remains_owned_then_rejects_stale_after_real_flow_contention() {
    let state = FlowRuntimeStateV1::new();
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
    let pending = pending_client_lock();
    let inbound = pending
        .listener_flow
        .inbound
        .expect("candidate fixture has an inbound flow");
    let control = pending
        .full_observed_control()
        .expect("candidate fixture has a control");
    let observed_at = Instant::now();
    let key = ControlTransactionKeyV1::new(
        state.flow_epoch(),
        true,
        Some(pending.flow_key),
        IcmpPayloadMeta::new_control(inbound.src.id(), inbound.dst.id(), 7, control),
    );
    let observation =
        publish_control_observation_fixture_v1(&state, 0, true, observed_at, Some(key))
            .expect("publish exact candidate observation")
            .expect("candidate observation must be retained")
            .into_rx_candidate(pending)
            .expect("bind candidate control")
            .into_owned(
                pending,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 1,
                },
            )
            .expect("move exact candidate observation to the control plane");

    let owner = state.reserve_client_flow();
    let attempt = observation
        .try_execute_control_plane(&state, &sequences.worker_shared())
        .expect("contention is not a protocol failure");
    let retained = match attempt {
        Ok(_) => panic!("the concurrent owner must retain the exact observation"),
        Err(retained) => retained,
    };
    owner
        .cancel_unpublished()
        .expect("release the competing flow owner");

    let result = retained.try_execute_control_plane(&state, &sequences.worker_shared());
    assert!(
        matches!(
            result,
            Err(super::super::FlowMutationError::Operation(
                super::super::PendingIcmpClientLockMismatch
            ))
        ),
        "the competing publication advances the epoch, so retry rejects stale evidence without a fatal authority error"
    );
}
