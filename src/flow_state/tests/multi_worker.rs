use super::{pending_client_lock, reserve_data_send};
use crate::allocation_test_support::count_allocations;
use crate::cli::SupportedProtocol;
use crate::cli::WorkerFlowMode::SingleFlow;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::ControlTransactionKeyV1;
use crate::flow_state::FlowMutationError;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::PendingIcmpClientLockMismatch;
use crate::flow_state::RecoveryPayloadSendTaskV1;
use crate::flow_state::RxCandidateReplyOwnerV1;
use crate::flow_state::publish_control_observation_fixture_v1;
use crate::flow_state::test_support::activate_upstream_session;
use crate::net::framing_shim::IcmpTunnelControl::SessionActivated as SessionActivatedControl;
use crate::net::framing_shim::{SessionActivated, SessionId, SessionKey};
use crate::net::icmp_sequence::{IcmpSequenceArenaOwnerV1, activate_receive_session_for_test};
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::PayloadEvent;
use crate::runtime_support::FailureClass::RetryableContention;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::ScriptedRecoveryPayloadSendHarnessV1;
use std::time::{Duration, Instant};

fn promote_ready_with_replay(
    state: &FlowRuntimeStateV1,
    session_id: SessionId,
    sequence_state: &IcmpSequenceArenaOwnerV1,
) -> Result<bool, PendingIcmpClientLockMismatch> {
    let candidate = published_packet_snapshot(state, Some(session_id))?
        .into_rx_promotable_candidate()
        .ok_or(PendingIcmpClientLockMismatch)?;
    let worker_sequences = sequence_state.worker_shared();
    match candidate.execute_control_plane(state, &worker_sequences) {
        Ok(promoted) => Ok(promoted.is_some()),
        Err(FlowMutationError::Operation(error)) => Err(error),
        Err(FlowMutationError::Authority(error)) if error.class() == RetryableContention => {
            Err(PendingIcmpClientLockMismatch)
        }
        Err(FlowMutationError::Authority(error)) => {
            panic!("test ready-session promotion lost flow authority: {error}")
        }
    }
}

fn published_packet_snapshot(
    state: &FlowRuntimeStateV1,
    session_id: Option<SessionId>,
) -> Result<PacketFlowSnapshot, PendingIcmpClientLockMismatch> {
    let lane = session_id
        .map(|session| usize::try_from(session.get() % 16).expect("test flow lane"))
        .unwrap_or_default();
    let permit = state
        .try_topology_read(FlowReaderLane::new(lane))
        .map_err(|_| PendingIcmpClientLockMismatch)?;
    let snapshot = state
        .admission_snapshot_with_read(&permit)
        .map(|snapshot| snapshot.for_packet(session_id))
        .map_err(|_| PendingIcmpClientLockMismatch);
    permit.release();
    snapshot
}

#[test]
fn admission_snapshot_never_mixes_pending_and_active_flow_state() {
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
            1,
        )
        .expect("install pending flow");

    let pending_snapshot = state.admission_snapshot();
    assert!(!pending_snapshot.locked);
    assert_eq!(pending_snapshot.client_flow, None);
    assert_eq!(pending_snapshot.pending_icmp_client_lock, Some(pending));
    assert_eq!(pending_snapshot.client_receive_session_id, None);

    state
        .reserve_client_flow()
        .publish_locked(pending.flow_key)
        .expect("publish pending flow");
    let active_snapshot = state.admission_snapshot();
    assert!(active_snapshot.locked);
    assert_eq!(active_snapshot.client_flow, Some(pending.flow_key));
    assert_eq!(active_snapshot.pending_icmp_client_lock, None);
    assert_eq!(
        active_snapshot.client_receive_session_id,
        pending.session_id()
    );
}

fn active_receive_state_with_candidate(
    candidate_session: SessionId,
) -> (
    FlowRuntimeStateV1,
    IcmpSequenceArenaOwnerV1,
    PendingIcmpClientLock,
) {
    let state = FlowRuntimeStateV1::new();
    let sequence_state = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
    let initial = pending_client_lock();
    let initial_session = initial.session_id().expect("initial session");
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
        .expect("install initial session");
    state
        .reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish initial flow");
    activate_receive_session_for_test(&sequence_state, initial_session);
    let candidate_key = SessionKey::for_tests_with(candidate_session, 1);
    let candidate = super::pending_client_lock_with_session(initial, candidate_key);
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
        .expect("install reserve candidate");
    (state, sequence_state, candidate)
}

#[test]
fn receive_promotion_evidence_is_issued_only_for_the_exact_candidate_snapshot() {
    let candidate_session = SessionId::new(103).expect("candidate session");
    let (state, sequences, candidate) = active_receive_state_with_candidate(candidate_session);
    state
        .admit_and_ack_client_candidate_for_test(&sequences, candidate, Instant::now())
        .expect("mark exact candidate promotable");

    let snapshot = state.admission_snapshot();
    assert!(
        published_packet_snapshot(&state, Some(candidate_session))
            .expect("read candidate publication")
            .into_rx_promotable_candidate()
            .is_some(),
        "the immutable candidate classification must issue promotion evidence",
    );
    assert!(
        published_packet_snapshot(&state, snapshot.client_receive_session_id)
            .expect("read active publication")
            .into_rx_promotable_candidate()
            .is_none(),
        "an already-active session cannot manufacture candidate evidence",
    );
    assert!(
        published_packet_snapshot(&state, SessionId::new(107))
            .expect("read unknown-session publication")
            .into_rx_promotable_candidate()
            .is_none(),
        "an unknown session cannot manufacture candidate evidence",
    );
}

fn begin_candidate_ack_for_test(
    state: &FlowRuntimeStateV1,
    sequence_state: &IcmpSequenceArenaOwnerV1,
    candidate: PendingIcmpClientLock,
    packet_id: u64,
) -> RxCandidateReplyOwnerV1 {
    let observed_at = Instant::now();
    state
        .begin_rx_candidate_for_test(
            sequence_state,
            candidate,
            PacketTraceId {
                worker_id: 1,
                c2u: true,
                packet_id,
            },
            u16::try_from(packet_id).expect("ACK sequence"),
            observed_at,
        )
        .expect("admit candidate ACK receive")
        .reply_owner
}

fn complete_candidate_ack_for_test(
    state: &FlowRuntimeStateV1,
    sequence_state: &IcmpSequenceArenaOwnerV1,
    owner: RxCandidateReplyOwnerV1,
    completion: ScriptedCandidateAckSendHarnessV1,
) {
    let completion = owner
        .complete_control_plane(state, &sequence_state.worker_shared(), completion.execute())
        .expect("candidate ACK completion");
    assert!(matches!(
        completion,
        super::super::RxCandidateCompletionV1::Complete
    ));
}

#[test]
fn first_data_may_promote_while_the_ack_syscall_is_still_in_flight() {
    let candidate_session = SessionId::new(111).expect("candidate session");
    let (state, sequence_state, candidate) = active_receive_state_with_candidate(candidate_session);
    let ack_attempt = begin_candidate_ack_for_test(&state, &sequence_state, candidate, 3);

    assert_eq!(
        promote_ready_with_replay(&state, candidate_session, &sequence_state),
        Ok(true),
        "peer data proves that an ACK reached it before the local syscall returned"
    );
    complete_candidate_ack_for_test(
        &state,
        &sequence_state,
        ack_attempt,
        ScriptedCandidateAckSendHarnessV1::drop_send(),
    );
    assert_eq!(
        crate::flow_state::client_receive_session_id_for_test(&state),
        sequence_state.receive_session_id_for_tests()
    );
}

#[test]
fn one_successful_duplicate_ack_prevents_another_worker_from_rolling_back_readiness() {
    let candidate_session = SessionId::new(113).expect("candidate session");
    let (state, sequence_state, candidate) = active_receive_state_with_candidate(candidate_session);
    let first = begin_candidate_ack_for_test(&state, &sequence_state, candidate, 3);
    let second = begin_candidate_ack_for_test(&state, &sequence_state, candidate, 4);

    complete_candidate_ack_for_test(
        &state,
        &sequence_state,
        second,
        ScriptedCandidateAckSendHarnessV1::pass(),
    );
    complete_candidate_ack_for_test(
        &state,
        &sequence_state,
        first,
        ScriptedCandidateAckSendHarnessV1::drop_send(),
    );
    assert_eq!(
        promote_ready_with_replay(&state, candidate_session, &sequence_state),
        Ok(true)
    );
}

#[test]
fn reset_during_recovery_send_waits_for_payload_ownership_to_return() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 47);
    let session = SessionId::new(47).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"timeout-race");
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
    assert_eq!(state.reset(), None);
    let completion = ScriptedRecoveryPayloadSendHarnessV1::pass()
        .execute(&state, attempt)
        .expect("return ownership after timeout");
    assert!(completion.timeout_requested_for_test());
    assert_eq!(completion.pending_reset_for_test(), None);
    assert!(
        !state
            .observe_upstream_session_activated(
                crate::flow_state::SessionActivationSequenceEvidenceV1::from_sequence_for_test(
                    &IcmpSequenceArenaOwnerV1::new().worker_capability(),
                    SessionActivated::new(
                        SessionKey::initial(session).expect("retired session key"),
                        8,
                    ),
                    now + Duration::from_secs(1),
                ),
                &IcmpSequenceArenaOwnerV1::new().worker_capability(),
            )
            .expect("production recognition transition remains coherent after reset")
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-runtime-recovery-recoverypayloadsendtask-drop|drop"]
fn armed_recovery_payload_task_drop_is_fixed_and_retains_the_exact_custody_lease() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 48);
    let session = SessionId::new(48).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"armed-recovery");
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
    let owner: RecoveryPayloadSendTaskV1 = state
        .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(1))
        .expect("recovery state remains coherent")
        .expect("retry lease");

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(state.reset(), None, "armed Drop retained custody in flight");
}

#[test]
fn maintenance_timeout_cannot_destroy_an_in_flight_recovery_lease() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 49);
    let session = SessionId::new(49).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"maintenance-race");
    let now = Instant::now();
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (now, now + Duration::from_secs(1)),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_failed(session, 7),
            )
            .owns_recovery()
    );
    let attempt = state
        .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_millis(20))
        .expect("recovery state remains coherent")
        .expect("lease retry");

    let mut control_transport = ScriptedControlSendHarnessV1::at(now, 0);
    state
        .begin_tx_pool_maintenance_for_model(
            2002,
            now + Duration::from_secs(2),
            now + Duration::from_secs(3),
        )
        .execute(&mut control_transport)
        .expect("run maintenance after recovery deadline");
    let completion = ScriptedRecoveryPayloadSendHarnessV1::pass()
        .execute(&state, attempt)
        .expect("leased worker retains ownership until completion");
    assert!(completion.timeout_requested_for_test());
}

#[test]
fn pre_deadline_activation_observation_survives_concurrent_maintenance() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 51);
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let session = SessionId::new(51).expect("active session");
    let key = state
        .session_pool_snapshot()
        .pool
        .upstream_transmit_session_key
        .expect("active key");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"activation-race");
    let observed_at = Instant::now();
    let deadline = observed_at + Duration::from_secs(1);
    assert!(
        state
            .retain_first_upstream_recovery_payload(
                &event,
                None,
                (observed_at, deadline),
                crate::flow_state::RecoveryInitialSendCompletionV1::scripted_sent(session, 7),
            )
            .owns_recovery()
    );
    let mut sequence_cache = sequences.worker_capability();
    assert_eq!(
        reserve_data_send(&sequences, &mut sequence_cache, session, 7).complete_success(),
        None
    );
    let observation = publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        observed_at,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            IcmpPayloadMeta::new_control(
                1,
                1,
                7,
                SessionActivatedControl(SessionActivated::new(key, 7)),
            ),
        )),
    )
    .expect("announce exact activation control")
    .expect("activation needs a control observation");
    let mut control_transport = ScriptedControlSendHarnessV1::at(deadline, 0);
    state
        .begin_tx_pool_maintenance_for_model(
            2002,
            deadline + Duration::from_secs(1),
            deadline + Duration::from_secs(2),
        )
        .execute(&mut control_transport)
        .expect("maintenance cannot reclaim observed activation state");
    assert_eq!(
        state.observe_upstream_session_activated(
            crate::flow_state::SessionActivationSequenceEvidenceV1::from_sequence_for_test(
                &sequence_cache,
                SessionActivated::new(key, 7),
                observed_at,
            ),
            &sequence_cache,
        ),
        Ok(true)
    );
    observation
        .release_unhandled()
        .expect("release activation observation");
}

#[test]
fn separate_flow_observation_uses_direction_lane_not_global_worker_id() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 4);
    let c2u_lane = FlowReaderLane::for_worker(4, SingleFlow);
    let u2c_lane = FlowReaderLane::for_worker(5, SingleFlow);

    assert_eq!(c2u_lane.index(), 0);
    assert_eq!(u2c_lane.index(), 1);

    let session = SessionId::new(909).expect("observation session");
    let meta = IcmpPayloadMeta::new(1, 1, 0, session, None);
    let c2u = publish_control_observation_fixture_v1(
        &state,
        c2u_lane.index(),
        true,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            None,
            meta,
        )),
    )
    .expect("third pair C2U uses its flow-local direction lane")
    .expect("C2U observation guard");
    let u2c = publish_control_observation_fixture_v1(
        &state,
        u2c_lane.index(),
        false,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            meta,
        )),
    )
    .expect("third pair U2C uses its flow-local direction lane")
    .expect("U2C observation guard");

    assert_eq!(state.control_observation_count_for_tests(), 2);
    c2u.release_unhandled().expect("release C2U observation");
    u2c.release_unhandled().expect("release U2C observation");
    assert_eq!(state.control_observation_count_for_tests(), 0);
}
