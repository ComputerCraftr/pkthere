#[cfg(not(any(loom, miri)))]
use crate::allocation_test_support::count_allocations;
use crate::allocation_test_support::count_payload_copies;
use crate::cli::SupportedProtocol;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::PendingClientControl;
use crate::flow_state::PreparedTxSessionIdentityV1;
use crate::flow_state::RecoveryInitialSendCompletionV1;
use crate::flow_state::ResetChallengeIssue;
use crate::flow_state::ResetResponseBudget;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::test_support::activate_upstream_session;
use crate::flow_state::tests::{pending_client_lock, reserve_data_send};
use crate::flow_state::{
    DeferredPeerControl, FlowMutationError, FlowRuntimeStateV1, PendingIcmpClientLock,
    ReplyIdHandshakeAck, ReplyIdHandshakeBegin, ReplyIdHandshakeInvariantError, ResetChallenge,
    UpstreamRecoveryRequest, UpstreamSessionRecovery,
};
use crate::net::framing_shim::ICMP_TUNNEL_EXPLICIT_RESET_REQUIRED_LEN;
use crate::net::framing_shim::{
    PoolGeneration, RejectedFrameEvidence, ResetRequired, SessionId, SessionKey,
};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::payload::PayloadEvent;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::ScriptedControlSendHarnessV1;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

fn pending_with_session(
    mut pending: PendingIcmpClientLock,
    session_key: SessionKey,
) -> PendingIcmpClientLock {
    let reply_id = pending
        .listener_flow
        .inbound
        .map_or(1, |flow| flow.src.id());
    pending.session_key = Some(session_key);
    pending.observed_control = Some(PendingClientControl::Negotiate { reply_id });
    pending.reset_challenge = 0;
    pending.reset_evidence = None;
    pending
}

fn pending_with_challenge(
    mut pending: PendingIcmpClientLock,
    session_key: SessionKey,
    challenge: ResetChallenge,
) -> PendingIcmpClientLock {
    let reply_id = pending
        .listener_flow
        .inbound
        .map_or(1, |flow| flow.src.id());
    pending.session_key = Some(session_key);
    pending.observed_control = Some(PendingClientControl::ChallengeNegotiate {
        reply_id,
        receiver_generation: challenge.receiver_generation,
    });
    pending.reset_challenge = challenge.challenge.get();
    pending.reset_evidence = Some(challenge.context);
    pending
}

fn recover_upstream_session(
    state: &FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    reset: ResetRequired,
    expected_ack_destination_id: u16,
    now: Instant,
    absolute_deadline: Instant,
    started_s: u64,
) -> Result<UpstreamSessionRecovery, ReplyIdHandshakeInvariantError> {
    let sequence_capability = sequences.worker_capability();
    let transition = state.reserve_client_flow();
    let operation = UpstreamRecoveryRequest::new(
        &sequence_capability,
        reset,
        expected_ack_destination_id,
        now,
        absolute_deadline,
        started_s,
        PreparedTxSessionIdentityV1::prepared_for_test(
            reset.rejected_session(),
            SessionKey::for_tests_with(SessionId::new(800).expect("replacement session"), 0),
        ),
    )
    .expect("test recovery identity is bound")
    .bind_execution(transition);
    #[cfg(not(any(loom, miri)))]
    let result = {
        let (result, allocations) = count_allocations(|| operation.execute());
        assert_eq!(
            allocations, 0,
            "bound recovery cannot allocate while its gate is closed"
        );
        result
    };
    #[cfg(any(loom, miri))]
    let result = operation.execute();
    match result {
        Ok(recovery) => Ok(recovery),
        Err(FlowMutationError::Operation(error)) => Err(error),
        Err(FlowMutationError::Authority(_)) => Err(ReplyIdHandshakeInvariantError),
    }
}

fn promote_ready_with_replay(
    state: &FlowRuntimeStateV1,
    session_id: SessionId,
    sequence_state: &IcmpSequenceArenaOwnerV1,
) -> Result<bool, super::PendingIcmpClientLockMismatch> {
    let read = state
        .try_topology_read(FlowReaderLane::new(0))
        .map_err(|_| super::PendingIcmpClientLockMismatch)?;
    let candidate = match state.admission_snapshot_with_read(&read) {
        Ok(snapshot) => snapshot
            .for_packet(Some(session_id))
            .into_rx_promotable_candidate(),
        Err(_) => None,
    };
    read.release();
    let candidate = candidate.ok_or(super::PendingIcmpClientLockMismatch)?;
    let worker_sequences = sequence_state.worker_shared();
    match candidate.execute_control_plane(state, &worker_sequences) {
        Ok(promoted) => Ok(promoted.is_some()),
        Err(FlowMutationError::Operation(error)) => Err(error),
        Err(FlowMutationError::Authority(error)) => {
            panic!("test ready-session promotion lost flow authority: {error}")
        }
    }
}

#[test]
fn stateless_receiver_restart_challenge_is_bounded_and_consumed_by_recovery_negotiation() {
    let state = FlowRuntimeStateV1::new();
    let peer = pending_client_lock();
    let rejected = RejectedFrameEvidence::Data {
        session: SessionId::new(77).expect("rejected session"),
        sequence: 12,
    };
    let now = Instant::now();
    let ResetChallengeIssue::Created(challenge) = state
        .issue_client_reset_challenge(peer.flow_key, rejected, now, now + Duration::from_secs(1))
        .expect("create stateless reset challenge")
    else {
        panic!("unlocked receiver creates a stateless challenge");
    };
    assert_eq!(
        state
            .issue_client_reset_challenge(
                peer.flow_key,
                rejected,
                now,
                now + Duration::from_secs(1),
            )
            .expect("reuse stateless reset challenge"),
        super::ResetChallengeIssue::Reused(challenge)
    );

    let recovery = pending_with_challenge(
        peer,
        SessionKey::new(2, 0, SessionId::new(78).expect("replacement session"))
            .expect("replacement key"),
        challenge,
    );
    assert_eq!(
        state
            .set_pending_icmp_client_lock_at(
                recovery,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 1,
                },
                13,
                now,
            )
            .expect("challenge-authorized recovery negotiation"),
        super::PendingIcmpClientLockSet::Started
    );
    assert!(
        state
            .session_pool_rx
            .lock()
            .unwrap()
            .reset_recovery
            .stateless_client_reset_challenges
            .is_empty(),
        "consumed stateless challenges cannot authorize a second generation"
    );
}

#[test]
fn stateless_receiver_restart_challenge_table_never_exceeds_protocol_capacity() {
    let state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    for index in 0..=super::MAX_STATELESS_RESET_CHALLENGES {
        let endpoint_id = u16::try_from(index + 1).expect("test endpoint ID");
        let peer_flow = ClientFlowKey::Icmp(LogicalEndpoint::from_v4(
            std::net::Ipv4Addr::LOCALHOST,
            endpoint_id,
        ));
        let rejected = RejectedFrameEvidence::Data {
            session: SessionId::new(u64::try_from(index + 1).expect("test session ID"))
                .expect("nonzero test session"),
            sequence: endpoint_id,
        };
        assert!(matches!(
            state
                .issue_client_reset_challenge(
                    peer_flow,
                    rejected,
                    now,
                    now + Duration::from_secs(1),
                )
                .expect("create bounded stateless challenge"),
            super::ResetChallengeIssue::Created(_)
        ));
    }
    assert_eq!(
        state
            .session_pool_rx
            .lock()
            .unwrap()
            .reset_recovery
            .stateless_client_reset_challenges
            .len(),
        super::MAX_STATELESS_RESET_CHALLENGES
    );
}

#[test]
fn conflicting_generation_challenge_is_reused_and_consumed_once() {
    let state = FlowRuntimeStateV1::new();
    let initial = pending_client_lock();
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

    let rejected_session = SessionId::new(99).expect("rejected session");
    let rejected_generation = PoolGeneration::new(2).expect("rejected generation");
    let rejected_key =
        SessionKey::new(rejected_generation.get(), 0, rejected_session).expect("rejected key");
    let rejected = RejectedFrameEvidence::Negotiate {
        candidate: rejected_key,
        sequence: 7,
    };
    let now = Instant::now();
    let first = state
        .issue_client_reset_challenge(
            initial.flow_key,
            rejected,
            now,
            now + Duration::from_secs(1),
        )
        .expect("create reset challenge");
    let ResetChallengeIssue::Created(challenge) = first else {
        panic!("first conflict creates a challenge");
    };
    assert_eq!(
        state
            .issue_client_reset_challenge(
                initial.flow_key,
                rejected,
                now,
                now + Duration::from_secs(1),
            )
            .expect("reuse reset challenge"),
        super::ResetChallengeIssue::Reused(challenge)
    );

    let replacement_session = SessionId::new(100).expect("replacement session");
    let replacement = pending_with_challenge(
        initial,
        SessionKey::new(3, 0, replacement_session).expect("replacement key"),
        challenge,
    );
    assert_eq!(
        state
            .set_pending_icmp_client_lock_at(
                replacement,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 2,
                },
                0,
                now,
            )
            .expect("challenge-authorized replacement"),
        super::PendingIcmpClientLockSet::Started
    );
    assert_eq!(
        state
            .set_pending_icmp_client_lock_at(
                replacement,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 3,
                },
                0,
                now,
            )
            .expect("known staged replacement is idempotent"),
        super::PendingIcmpClientLockSet::Reused
    );
    let snapshot = state.session_pool_snapshot();
    assert_eq!(snapshot.reset_recovery.reset_challenges_created, 1);
    assert_eq!(snapshot.reset_recovery.reset_challenges_reused, 1);
    assert_eq!(snapshot.reset_recovery.reset_challenges_consumed, 1);
    assert_eq!(
        crate::flow_state::client_receive_session_id_for_test(&state),
        initial.session_id()
    );
    let replacement_sequences = state.prepared_client_sequence_state_for_candidate_fixture();
    state
        .admit_and_ack_client_candidate_for_test(&replacement_sequences, replacement, now)
        .expect("mark replacement ACK sent");
    assert_eq!(
        promote_ready_with_replay(&state, replacement_session, &replacement_sequences),
        Ok(true)
    );
    assert_eq!(
        crate::flow_state::client_receive_session_id_for_test(&state),
        Some(replacement_session),
        "the old generation remains active until first valid replacement data"
    );
}

#[test]
fn reset_response_budget_is_independently_packet_and_byte_bounded() {
    let now = Instant::now();
    let mut global = ResetResponseBudget::global();
    let mut peer = ResetResponseBudget::new_at(now);
    let response_bytes = u32::try_from(ICMP_TUNNEL_EXPLICIT_RESET_REQUIRED_LEN)
        .expect("reset-required length fits u32");
    assert!(super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        now,
        response_bytes,
    ));
    assert!(super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        now,
        response_bytes,
    ));
    assert!(!super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        now,
        response_bytes,
    ));
    let refilled = now + Duration::from_secs(1);
    assert!(super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        refilled,
        128,
    ));
    assert!(!super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        refilled,
        453,
    ));
}

#[test]
fn reset_response_budget_reservation_is_all_or_nothing() {
    let now = Instant::now();
    let mut global = ResetResponseBudget::with_limits(2, 0, 128, 0);
    let mut peer = ResetResponseBudget::with_limits(0, 0, 128, 0);

    assert!(!super::ResetResponseBudget::reserve_with(
        &mut global,
        &mut peer,
        now,
        64
    ));
    assert_eq!(global.packet_tokens, 2);
    assert_eq!(global.byte_tokens, 128);
    assert_eq!(peer.packet_tokens, 0);
    assert_eq!(peer.byte_tokens, 128);
}

#[test]
fn reset_response_budget_contention_suppresses_without_waiting() {
    let state = FlowRuntimeStateV1::new();
    let peer_flow = pending_client_lock().flow_key;
    let now = Instant::now();
    let session_entered = std::sync::Barrier::new(2);
    let session_release = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker_state = &state;
        let worker_entered = &session_entered;
        let worker_release = &session_release;
        scope.spawn(move || {
            let _session_guard = worker_state
                .sessions
                .lock()
                .expect("hold session authority");
            worker_entered.wait();
            worker_release.wait();
        });
        session_entered.wait();
        assert!(!state.reserve_client_reset_response(peer_flow, now, 64));
        session_release.wait();
    });

    let budget_entered = std::sync::Barrier::new(2);
    let budget_release = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker_entered = &budget_entered;
        let worker_release = &budget_release;
        scope.spawn(move || {
            let _global_guard = super::global_reset_response_budget()
                .lock()
                .expect("hold global reset budget");
            worker_entered.wait();
            worker_release.wait();
        });
        budget_entered.wait();
        assert!(!state.reserve_client_reset_response(peer_flow, now, 64));
        budget_release.wait();
    });
}

#[test]
fn reset_response_budget_retains_subsecond_refill_remainder() {
    let mut budget = ResetResponseBudget::with_limits(1, 1, 64, 64);
    let origin = budget.last_refill;

    assert!(budget.reserve(origin, 1));
    assert!(budget.reserve(origin + Duration::from_millis(1_100), 1));
    assert!(
        budget.reserve(origin + Duration::from_millis(2_001), 1),
        "whole-token publication must retain the unused 100 ms refill remainder"
    );
}

#[test]
fn reset_challenge_rng_failures_are_typed_and_zero_is_rejected() {
    let failure =
        super::fresh_nonzero_challenge_from_test_result(Err("injected failure".to_owned()))
            .expect_err("RNG failure must not create a challenge");
    assert!(failure.to_string().contains("injected failure"));

    let zero = super::fresh_nonzero_challenge_from_test_result(Ok([0; 8]))
        .expect_err("zero challenge must be rejected");
    assert!(zero.to_string().contains("produced zero"));
}

#[test]
fn reset_challenge_expiry_is_absolute_and_allows_a_fresh_challenge() {
    let state = FlowRuntimeStateV1::new();
    let initial = pending_client_lock();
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
        .expect("install client flow");
    state
        .reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish initial flow");
    let rejected = SessionId::new(99).expect("rejected session");
    let rejected = RejectedFrameEvidence::Data {
        session: rejected,
        sequence: 9,
    };
    let now = Instant::now();
    let first = state
        .issue_client_reset_challenge(
            initial.flow_key,
            rejected,
            now,
            now + Duration::from_millis(1),
        )
        .expect("first challenge");
    assert!(matches!(first, super::ResetChallengeIssue::Created(_)));
    let second = state
        .issue_client_reset_challenge(
            initial.flow_key,
            rejected,
            now + Duration::from_millis(1),
            now + Duration::from_secs(1),
        )
        .expect("expired challenge replacement");
    assert!(matches!(second, super::ResetChallengeIssue::Created(_)));
    assert_eq!(
        state
            .session_pool_snapshot()
            .reset_recovery
            .reset_challenges_expired,
        1
    );
}

#[test]
fn sparse_candidate_expiry_does_not_retire_a_lower_ready_ordinal() {
    let state = FlowRuntimeStateV1::with_handshake_timeout_for_test(Duration::from_secs(1));
    let now = Instant::now();
    let initial = pending_client_lock();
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
        .expect("install initial client flow");
    state
        .reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish initial flow");
    let generation = PoolGeneration::new(1).expect("test generation");
    let lower = SessionKey::new(
        generation.get(),
        7,
        SessionId::new(70).expect("lower session"),
    )
    .expect("lower key");
    let expired = SessionKey::new(
        generation.get(),
        8,
        SessionId::new(80).expect("expired session"),
    )
    .expect("expired key");
    let sequences = state.prepared_client_sequence_state_for_candidate_fixture();
    let lower_candidate = pending_with_session(initial, lower);
    let lower_admission = state
        .begin_rx_candidate_for_test(
            &sequences,
            lower_candidate,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 2,
            },
            0,
            now,
        )
        .expect("admit lower candidate");
    state
        .complete_candidate_reply_for_test(
            &sequences,
            lower_admission,
            ScriptedCandidateAckSendHarnessV1::pass(),
        )
        .expect("lower candidate ACK succeeds");
    let expired_candidate = pending_with_session(initial, expired);
    let expired_admission = state
        .begin_rx_candidate_for_test(
            &sequences,
            expired_candidate,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 3,
            },
            0,
            now - Duration::from_secs(1) + Duration::from_nanos(1),
        )
        .expect("admit immediately expiring candidate");
    state
        .complete_candidate_reply_for_test(
            &sequences,
            expired_admission,
            ScriptedCandidateAckSendHarnessV1::drop_send(),
        )
        .expect("modeled ACK loss remains coherent");

    state.client_session_admission(now + Duration::from_nanos(2));
    let lower_snapshot = state.rx_candidate_fixture_snapshot_v1(lower);
    let expired_snapshot = state.rx_candidate_fixture_snapshot_v1(expired);
    assert!(!lower_snapshot.0);
    assert!(expired_snapshot.0);
    assert_eq!(lower_snapshot.2, 1);
    assert!(
        lower_snapshot
            .1
            .is_some_and(|(negotiating, _)| !negotiating)
    );
}

#[test]
fn duplicate_candidate_negotiation_does_not_refresh_its_absolute_deadline() {
    let state = FlowRuntimeStateV1::with_handshake_timeout_for_test(Duration::from_secs(1));
    let initial = pending_client_lock();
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
        .expect("install client flow");
    state
        .reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish initial flow");

    let candidate = pending_with_session(
        initial,
        SessionKey::for_tests_with(SessionId::new(99).expect("candidate session"), 1),
    );
    let now = Instant::now();
    let first_deadline = now + Duration::from_secs(1);
    assert_eq!(
        state
            .set_pending_icmp_client_lock_at(
                candidate,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 2,
                },
                0,
                now,
            )
            .expect("install candidate"),
        super::PendingIcmpClientLockSet::Started
    );
    assert_eq!(
        state
            .set_pending_icmp_client_lock_at(
                candidate,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 3,
                },
                0,
                now,
            )
            .expect("duplicate candidate"),
        super::PendingIcmpClientLockSet::Reused
    );
    let candidate_snapshot = state
        .rx_candidate_fixture_snapshot_v1(candidate.session_key.expect("candidate session key"));
    assert!(
        candidate_snapshot
            .1
            .is_some_and(|(negotiating, _)| negotiating)
    );
    assert_eq!(
        candidate_snapshot.1.map(|(_, deadline)| deadline),
        Some(first_deadline)
    );
}

#[test]
fn draining_overflow_evicts_the_earliest_absolute_expiry() {
    let now = Instant::now();
    let mut draining = std::collections::VecDeque::new();
    let earliest =
        SessionKey::new(1, 1, SessionId::new(1).expect("earliest session")).expect("earliest key");
    assert!(!super::push_draining_session(
        &mut draining,
        earliest,
        now + Duration::from_secs(1)
    ));
    for ordinal in 2..=super::MAX_DRAINING_SESSIONS as u32 {
        let key = SessionKey::new(
            1,
            ordinal,
            SessionId::new(u64::from(ordinal)).expect("draining session"),
        )
        .expect("draining key");
        assert!(!super::push_draining_session(
            &mut draining,
            key,
            now + Duration::from_secs(100)
        ));
    }
    let replacement = SessionKey::new(
        1,
        super::MAX_DRAINING_SESSIONS as u32 + 1,
        SessionId::new(super::MAX_DRAINING_SESSIONS as u64 + 1).expect("replacement session"),
    )
    .expect("replacement key");
    assert!(super::push_draining_session(
        &mut draining,
        replacement,
        now + Duration::from_secs(50)
    ));
    assert_eq!(draining.len(), super::MAX_DRAINING_SESSIONS);
    assert!(
        draining
            .iter()
            .all(|session| session.session_key != earliest)
    );
    assert!(
        draining
            .iter()
            .any(|session| session.session_key == replacement)
    );
}

#[test]
#[doc = "pkthere-evidence|recovery-control-proxy-affinity|PACKET-THREAD-AFFINITY-001|production-core|native|net::flow_state::recovery_tests::reset_required_uses_zero_byte_control_proxy_without_echoing_worker_packet"]
#[doc = "pkthere-allocation-supplement|recovery-control-proxy-no-growth-v1"]
fn reset_required_uses_zero_byte_control_proxy_without_echoing_worker_packet() {
    let state = FlowRuntimeStateV1::new();
    activate_upstream_session(&state, 41);
    let sequences = IcmpSequenceArenaOwnerV1::new();
    let session = SessionId::new(41).expect("active session");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"recover-me");
    let now = Instant::now();
    let (retention, payload_copies) = count_payload_copies(|| {
        state.retain_first_upstream_recovery_payload(
            &event,
            None,
            (now, now + Duration::from_secs(1)),
            RecoveryInitialSendCompletionV1::scripted_sent(session, 7),
        )
    });
    assert!(retention.owns_recovery());
    assert_eq!(payload_copies, 1);
    let mut sequence_cache = sequences.worker_capability();
    assert_eq!(
        reserve_data_send(&sequences, &mut sequence_cache, session, 7).complete_success(),
        None
    );
    let reset = ResetRequired::new(
        session,
        7,
        Some(PoolGeneration::new(1).expect("receiver generation")),
        NonZeroU64::new(55).expect("challenge"),
    );
    let (recovery, recovery_copies) = count_payload_copies(|| {
        recover_upstream_session(
            &state,
            &sequences,
            reset,
            2002,
            now,
            now + Duration::from_secs(2),
            2,
        )
    });
    assert_eq!(recovery_copies, 0);
    let UpstreamSessionRecovery::Recovered {
        handshake,
        sequence_publication,
        ..
    } = recovery.expect("generation recovery")
    else {
        panic!("generation recovery did not start a replacement handshake");
    };
    assert!(matches!(
        handshake,
        ReplyIdHandshakeBegin::Started {
            buffered_len: 0,
            ..
        }
    ));
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    transport
        .install_recovery_control_session(
            sequence_publication.expect("replacement control-session publication"),
        )
        .expect("install replacement control-session storage");
    let task = transport
        .reserve_due(&state)
        .expect("recovery control scan")
        .expect("recovery negotiation task");
    assert!(matches!(
        task.control(),
        crate::net::framing_shim::IcmpTunnelControl::ChallengeNegotiate(challenge)
            if challenge.challenge().get() == 55
    ));
    assert_ne!(task.session_id(), session);
    let exchange = task
        .complete(&mut transport)
        .expect("complete recovery control task");
    assert_eq!(
        exchange.completion(),
        crate::flow_state::ReplyIdControlSendCompletion::RetryScheduled
    );
    let Observed(observation) = exchange
        .observe_peer_response()
        .expect("recovery response retains exact receive evidence")
    else {
        panic!("recovery response was not an ACK");
    };
    assert!(matches!(
        observation.into_parts().0,
        ReplyIdHandshakeAck::Matched { .. }
    ));
}

#[path = "recovery_tests/capacity_tests.rs"]
mod capacity_tests;
#[path = "recovery_tests/session_fallback.rs"]
mod session_fallback;
