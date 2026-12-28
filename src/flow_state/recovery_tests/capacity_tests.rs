use super::{FlowRuntimeStateV1, pending_client_lock};
use crate::diagnostics::PacketTraceId;
use crate::flow_state::MAX_RECEIVE_SESSION_CANDIDATES;
use crate::flow_state::test_support::activate_upstream_session;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::SessionKey;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::ScriptedControlSendHarnessV1;
use std::time::Instant;

#[test]
#[doc = "pkthere-evidence|prelock-receive-reserve-admission|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::recovery_tests::capacity_tests::prelock_initial_candidate_anchors_same_generation_receive_reserves"]
fn prelock_initial_candidate_anchors_same_generation_receive_reserves() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    let initial = pending_client_lock();
    let observed_at = Instant::now();
    state
        .set_pending_icmp_client_lock_at(
            initial,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
            observed_at,
        )
        .expect("install pre-lock ordinal-zero candidate");
    let sequences = state.prepared_client_sequence_state_for_candidate_fixture();
    let reserve = super::pending_with_session(
        initial,
        SessionKey::for_tests_with(SessionId::new(101).expect("reserve session ID"), 1),
    );
    let admitted = state
        .begin_rx_candidate_for_test(
            &sequences,
            reserve,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 2,
            },
            1,
            observed_at,
        )
        .expect("same-flow, same-generation reserve admission before flow lock");
    assert_eq!(
        admitted.status,
        crate::flow_state::PendingIcmpClientLockSet::Started
    );
    state
        .complete_candidate_reply_for_test(
            &sequences,
            admitted,
            ScriptedCandidateAckSendHarnessV1::pass(),
        )
        .expect("publish pre-lock receive reserve after its exact ACK send");

    assert_eq!(state.session_pool_snapshot().pool.ready, 1);
    assert_eq!(
        crate::flow_state::pending_icmp_client_lock_for_test(&state),
        Some(initial),
        "reserve admission must not consume or replace the ordinal-zero flow-lock candidate"
    );
}

#[test]
fn prelock_initial_candidate_rejects_a_foreign_generation_reserve() {
    let state = FlowRuntimeStateV1::with_ready_session_target(4);
    let initial = pending_client_lock();
    let observed_at = Instant::now();
    state
        .set_pending_icmp_client_lock_at(
            initial,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
            observed_at,
        )
        .expect("install pre-lock ordinal-zero candidate");
    let sequences = state.prepared_client_sequence_state_for_candidate_fixture();
    let foreign = super::pending_with_session(
        initial,
        SessionKey::new(
            2,
            1,
            SessionId::new(102).expect("foreign reserve session ID"),
        )
        .expect("foreign generation key"),
    );

    assert!(
        state
            .begin_rx_candidate_for_test(
                &sequences,
                foreign,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 2,
                },
                1,
                observed_at,
            )
            .is_err()
    );
    assert_eq!(state.session_pool_snapshot().pool.ready, 0);
}

#[test]
fn receive_candidate_capacity_uses_retirement_headroom_not_the_ready_pool_default() {
    let state = FlowRuntimeStateV1::with_ready_session_target(1);
    let first = pending_client_lock();
    let observed_at = Instant::now();
    state
        .set_pending_icmp_client_lock_at(
            first,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
            observed_at,
        )
        .expect("install initial receive session");
    state
        .reserve_client_flow()
        .publish_locked(first.flow_key)
        .expect("publish first flow");
    let sequences = state.prepared_client_sequence_state_for_candidate_fixture();

    for offset in 0..MAX_RECEIVE_SESSION_CANDIDATES {
        let session_id = SessionId::new(100 + offset as u64).expect("candidate ID");
        let candidate = super::pending_with_session(
            first,
            SessionKey::for_tests_with(
                session_id,
                u32::try_from(offset + 1).expect("candidate ordinal fits u32"),
            ),
        );
        let admitted = state
            .begin_rx_candidate_for_test(
                &sequences,
                candidate,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 2 + offset as u64,
                },
                offset as u16,
                observed_at,
            )
            .expect("protocol-wide receive candidate capacity");
        assert_eq!(
            admitted.status,
            crate::flow_state::PendingIcmpClientLockSet::Started
        );
        state
            .complete_candidate_reply_for_test(
                &sequences,
                admitted,
                ScriptedCandidateAckSendHarnessV1::pass(),
            )
            .expect("candidate becomes eligible for bounded oldest-ready eviction");
    }

    let overflow = super::pending_with_session(
        first,
        SessionKey::for_tests_with(
            SessionId::new(10_000).expect("overflow candidate ID"),
            u32::try_from(MAX_RECEIVE_SESSION_CANDIDATES + 1)
                .expect("overflow candidate ordinal fits u32"),
        ),
    );
    let overflow_admission = state
        .begin_rx_candidate_for_test(
            &sequences,
            overflow,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 100,
            },
            0,
            observed_at,
        )
        .expect("headroom-bounded eviction admits the newest candidate");
    assert_eq!(
        overflow_admission.status,
        crate::flow_state::PendingIcmpClientLockSet::Started,
    );
}

#[test]
fn reset_clears_active_ready_negotiating_and_draining_sessions() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    assert_eq!(
        state
            .session_pool_snapshot()
            .pool
            .transmit_activation_generation,
        0
    );
    let active = SessionId::new(17).expect("active session");
    activate_upstream_session(&state, active.get());
    {
        let maintenance_now = std::time::Instant::now();
        let mut control_transport = ScriptedControlSendHarnessV1::at(maintenance_now, 0);
        state
            .begin_tx_pool_maintenance_for_model(
                2002,
                maintenance_now,
                maintenance_now + std::time::Duration::from_secs(3),
            )
            .execute(&mut control_transport)
    }
    .expect("create reserve candidates");
    let before_reset = state.session_pool_snapshot();
    assert_eq!(before_reset.pool.transmit_activation_generation, 1);
    assert_eq!(
        before_reset.pool.negotiating, 1,
        "the Tx pool represents exactly one in-flight reserve candidate",
    );

    state.reset();
    let mut reset_snapshot = state.session_pool_snapshot();
    assert!(reset_snapshot.metrics.measurement_elapsed_ns > 0);
    reset_snapshot.metrics.measurement_elapsed_ns = 0;
    assert_eq!(
        reset_snapshot,
        crate::flow_state::SessionPoolSnapshot {
            pool: crate::flow_state::SessionPoolStateSnapshot {
                // One committed activation created the active owner; the
                // consuming reset advances it once while clearing resources.
                transmit_activation_generation: before_reset
                    .pool
                    .transmit_activation_generation
                    .checked_add(1)
                    .expect("one reset generation remains representable"),
                target: 2,
                ..crate::flow_state::SessionPoolStateSnapshot::default()
            },
            ..crate::flow_state::SessionPoolSnapshot::default()
        }
    );
}
