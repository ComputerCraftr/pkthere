use crate::allocation_test_support::count_allocations;
use crate::flow_state::handshake::commit_core::CommittingHandshakeV1;
use crate::flow_state::runtime::bind_worker_publication_for_test;
use crate::flow_state::runtime::defer_post_manager_handshake_for_test;
use crate::flow_state::runtime::handshake_control_send::ModeledControlSocketBackendV1;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::flow_state::test_support::send_due_control_at;
use crate::flow_state::{
    ControlObservationGuardV1, ControlTransactionKeyV1, FlowMutationError, FlowReaderLane,
    FlowRuntimeStateV1, HandshakeRollbackOutcome, PendingIcmpClientLockSet,
    PollingControlObservationV1, ProductionRelayReplyCoreV1, ReceivedControlObservationV1,
    ReplyIdControlSendCompletion, ReplyIdHandshakeAck, ReplyIdHandshakeAckIgnored,
    ReplyIdHandshakeBegin, ReplyIdHandshakeCommitTokenV1, ReplyIdHandshakeInvariantError,
    ReplyIdHandshakeTransitionError, SessionPoolStateSnapshot, TxHandshakeAckExecutionV1,
    handshake, observations, publish_control_observation_fixture_v1, relay_reply,
    session_authority, test_support,
};
use crate::test_timing::SOCKET_IO_TEST_WAIT;

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::{
    DeferredPeerControl, DroppedReplyIdHandshakeV1, ExpiredReplyIdHandshakeV1,
    FlowAdmissionSnapshot, FlowOwnershipIdV1, MAX_HANDSHAKE_RETRY_ATTEMPTS, PacketFlowSnapshot,
    PendingIcmpClientLock, PendingIcmpClientLockMismatch, PreparedBufferedTxRolloverRequestV1,
    PreparedTxSessionIdentityV1, ReadySession, ReplyPayloadDisposition, ReplyPayloadSendTaskV1,
    RxCandidateCompletionV1, RxPromotableCandidateV1, TxBufferedRolloverCompletionV1,
    client_receive_session_id_for_test, expire_reply_id_handshake_for_test, observation_core,
    recovery_core, reset_client_flow_for_test, runtime, session_lifecycles,
    session_pool_lifecycle_loom, snapshot_publication,
};

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod control_observation_transaction_loom;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod observation_core_loom;
mod observation_tests;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod receive_candidate_ack_loom;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod recovery_core_loom;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod relay_reply_loom;
mod relay_reply_tests;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod session_pool_direction_loom;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod session_pool_lifecycle_loom_activation_models;
mod session_pool_rollover_tests;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod session_pool_rx_loom;
mod session_pool_tests;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod snapshot_publication_loom;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
mod watchdog_negative_loom;
use crate::cli::SupportedProtocol;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::ArmedOutboundDataSequenceV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::claim_prepared_outbound_session;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::icmp_sequence::publish_outbound_request_seq;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::StableProtocolReservationV1;
use std::net::Ipv4Addr;
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub(super) use crate::flow_state::test_support::{
    pending_client_lock, pending_client_lock_with_session,
};

mod layout_support;
mod multi_worker;
mod rekey_tests;

#[test]
fn published_session_diagnostics_do_not_contend_with_the_tx_owner() {
    let state = Arc::new(FlowRuntimeStateV1::with_ready_session_target(2));
    let tx_owner = state
        .session_pool_tx
        .try_lock()
        .expect("claim control-plane Tx owner for contention regression");
    let observer = Arc::clone(&state);
    let observed = std::thread::spawn(move || {
        let permit = observer
            .try_diagnostic_topology_read()
            .expect("diagnostic reader remains independent of Tx ownership");
        let observed = observer
            .admission_snapshot_with_read(&permit)
            .map(|snapshot| snapshot.session_pool.pool.ready);
        permit.release();
        observed
    })
    .join()
    .expect("diagnostic observation thread must not panic")
    .expect("published diagnostic snapshot remains readable");
    assert_eq!(observed, 0);
    tx_owner.terminal_release();
}

#[test]
fn flow_tx_owner_normal_terminal_release_admits_exact_successor() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    let owner = state
        .session_pool_tx
        .try_lock()
        .expect("claim initial flow Tx owner");
    owner.terminal_release();

    let successor = state
        .session_pool_tx
        .try_lock()
        .expect("normal consuming release admits successor");
    successor.terminal_release();
}

#[test]
fn flow_tx_owner_abandonment_poison_excludes_successor() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    let abandoned = state
        .session_pool_tx
        .try_lock()
        .expect("claim flow Tx owner for abandonment control");
    // This is the exact negative control: omit the consuming terminal and
    // exercise the armed lexical-abandonment path.
    drop(abandoned);

    assert!(matches!(
        state.session_pool_tx.try_lock(),
        Err(crate::authority::AuthorityTryLockError::Authority(
            crate::authority::AuthorityError::Poisoned(_)
        ))
    ));
}

#[test]
#[doc = "pkthere-allocation-supplement|control-send-evidence-reuse-v1"]
fn control_send_evidence_reuse_is_allocation_free_after_preallocation() {
    let now = Instant::now();
    let mut control = ControlSendV1::new(0, now, now + Duration::from_secs(1));
    let (_, allocations) = count_allocations(|| {
        control
            .reset_for_new_transaction(now, now + Duration::from_secs(2))
            .expect("preallocated control evidence resets in place");
    });
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|bound-control-send-terminal-v1"]
fn bound_control_send_terminal_is_allocation_free_and_rejects_foreign_owner() {
    let now = Instant::now();
    let mut first = ControlSendV1::new(61, now, now + Duration::from_secs(1));
    let mut second = ControlSendV1::new(62, now, now + Duration::from_secs(1));
    let first_attempt = first
        .lease_due(now, super::MAX_HANDSHAKE_RETRY_ATTEMPTS)
        .expect("first lease")
        .expect("first due");
    let first_attempt = first
        .record_sequence(first_attempt, 91)
        .expect("first sequence");
    let second_attempt = second
        .lease_due(now, super::MAX_HANDSHAKE_RETRY_ATTEMPTS)
        .expect("second lease")
        .expect("second due");
    let second_attempt = second
        .record_sequence(second_attempt, 91)
        .expect("second sequence");
    let foreign = ModeledControlSocketBackendV1::pass().execute(first_attempt, now);
    let exact = ModeledControlSocketBackendV1::pass().execute(second_attempt, now);

    let (foreign_applied, allocations) = count_allocations(|| {
        second
            .bind_terminal(foreign)
            .terminalize()
            .expect("foreign terminal is stale")
            .applied()
    });
    assert!(!foreign_applied);
    assert_eq!(allocations, 0);
    assert!(second.in_flight());
    assert!(
        second
            .bind_terminal(exact)
            .terminalize()
            .expect("exact terminal")
            .applied()
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|handshake-typestate-abandonment-v1"]
fn abandoned_handshake_typestate_retains_its_physical_payload_without_allocation() {
    let payload = std::sync::Arc::new(());
    let probe = std::sync::Arc::clone(&payload);
    let owner = CommittingHandshakeV1::new(71, payload, Instant::now() + Duration::from_secs(1));
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&probe),
        2,
        "armed abandonment must retain the exact physical payload owner"
    );
}

impl FlowRuntimeStateV1 {
    pub fn commit_upstream_reply_id_handshake(
        &self,
        token: ReplyIdHandshakeCommitTokenV1,
    ) -> Result<super::ReplyPayloadSendTaskV1, ReplyIdHandshakeTransitionError> {
        let result = self
            .own_upstream_reply_id_handshake_commit(token)
            .enter_manager_phase(self.reserve_client_flow())
            .commit();
        match result {
            Ok(activation) => {
                defer_post_manager_handshake_for_test(activation)?;
                self.take_due_upstream_reply_payload_send_control_plane(Instant::now())
                    .ok_or(ReplyIdHandshakeTransitionError::InvalidPhase)
            }
            Err(FlowMutationError::Operation(error)) => Err(error),
            Err(FlowMutationError::Authority(error)) => {
                panic!("test handshake commit lost flow authority: {error}")
            }
        }
    }

    pub(crate) fn reset(&self) -> Option<super::DroppedReplyIdHandshakeV1> {
        super::reset_client_flow_for_test(self.reserve_client_flow())
    }
}

fn buffered_payload(bytes: &'static [u8]) -> BufferedPayload {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes);
    BufferedPayload::from_event(&event, None)
}

fn traced_payload(bytes: &'static [u8], packet_id: u64) -> BufferedPayload {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes);
    BufferedPayload::from_event(
        &event,
        Some(PacketTraceId {
            worker_id: 2,
            c2u: true,
            packet_id,
        }),
    )
}

fn ack_for_test(
    state: &FlowRuntimeStateV1,
    destination_id: u16,
    instance: u64,
) -> ReplyIdHandshakeAck {
    let sequence = send_handshake_control_for_test(state);
    observe_handshake_ack_for_test(state, destination_id, instance, sequence)
}

fn send_handshake_control_for_test(state: &FlowRuntimeStateV1) -> u16 {
    send_due_control_at(state, Instant::now()).sequence()
}

fn observe_handshake_ack_for_test(
    state: &FlowRuntimeStateV1,
    destination_id: u16,
    instance: u64,
    sequence: u16,
) -> ReplyIdHandshakeAck {
    state.ack_upstream_reply_id_handshake(destination_id, instance, sequence, None)
}

pub(super) struct TestDataSend<'cache> {
    reservation: ArmedOutboundDataSequenceV1<'cache>,
}

impl TestDataSend<'_> {
    pub(super) fn complete_success(self) -> Option<super::DeferredPeerControl> {
        self.reservation
            .complete_success_for_test()
            .expect("complete production data-sequence evidence")
    }
}

pub(super) fn reserve_data_send<'cache>(
    sequences: &'cache IcmpSequenceArenaOwnerV1,
    cache: &'cache mut WorkerIcmpSequenceCapabilityV1,
    session: SessionId,
    expected_sequence: u16,
) -> TestDataSend<'cache> {
    install_outbound_request_session(sequences, session)
        .expect("prepare production transmit session");
    loop {
        let prepared = claim_prepared_outbound_session(cache, session)
            .expect("claim production transmit-session capability");
        let reservation = StableProtocolReservationV1::acquire_protocol(prepared)
            .expect("reserve production transmit sequence");
        let sequence = reservation.sequence();
        publish_outbound_request_seq(&reservation);
        if sequence == expected_sequence {
            let reservation = reservation
                .arm_data_evidence()
                .expect("reserve production data-sequence evidence");
            return TestDataSend { reservation };
        }
        assert!(
            sequence < expected_sequence,
            "production allocator skipped the requested test boundary"
        );
        reservation.cancel_normal();
    }
}

#[test]
fn delayed_packet_processing_cannot_regress_liveness() {
    let state = FlowRuntimeStateV1::new();
    let start = Instant::now();
    state.record_activity(start, start + Duration::from_secs(9));
    state.record_activity(start, start + Duration::from_secs(3));
    assert_eq!(
        state.last_activity_tick_ns(),
        u64::try_from(Duration::from_secs(9).as_nanos()).expect("test duration fits")
    );
}

#[test]
fn idle_timeout_uses_subsecond_activity_precision() {
    let state = FlowRuntimeStateV1::new();
    let start = Instant::now();
    state.record_activity(start, start + Duration::from_millis(1_900));

    assert!(!state.idle_timeout_reached(
        start,
        start + Duration::from_millis(2_899),
        Duration::from_secs(1),
    ));
    assert!(state.idle_timeout_reached(
        start,
        start + Duration::from_millis(2_900),
        Duration::from_secs(1),
    ));
}

#[test]
fn timeout_writer_revalidates_activity_published_before_reader_drain() {
    let state = FlowRuntimeStateV1::new();
    let start = Instant::now();
    let flow = ClientFlowKey::Icmp(LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2002));
    let transition = state.reserve_client_flow();
    transition
        .publish_locked_retained_for_interleaving(flow)
        .expect("publish locked test flow");
    transition
        .cancel_unpublished()
        .expect("published flow test releases exact writer");

    state.record_activity(start, start + Duration::from_secs(11));
    let transition = state.reserve_client_flow();
    let timeout_due = state
        .timeout_due_under(
            &transition,
            start + Duration::from_secs(12),
            Duration::from_secs(10),
        )
        .expect("revalidate timeout under writer");
    assert!(
        !timeout_due,
        "activity completed before writer admission closed must cancel timeout"
    );
    transition
        .cancel_unpublished()
        .expect("timeout revalidation releases exact writer");
}

#[test]
fn topology_publication_preserves_activity_but_reset_starts_a_new_generation() {
    let state = FlowRuntimeStateV1::new();
    let start = Instant::now();
    let activity = start + Duration::from_secs(2);
    state.record_activity(start, activity);
    let flow = ClientFlowKey::Icmp(LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2002));
    let transition = state.reserve_client_flow();
    transition
        .publish_locked_retained_for_interleaving(flow)
        .expect("publish locked flow under reservation");
    transition
        .cancel_unpublished()
        .expect("activity publication releases exact writer");

    assert_eq!(
        state.last_activity_tick_ns(),
        u64::try_from(Duration::from_secs(2).as_nanos()).expect("test duration fits"),
        "routine topology publication must preserve the logical flow idle clock"
    );

    state.reset();
    assert_eq!(
        state.last_activity_tick_ns(),
        0,
        "reset must exclude activity from the retired logical flow"
    );
}

#[test]
#[doc = "pkthere-evidence|sync-payload-flow-binding-generation|SYNC-PAYLOAD-FRESHNESS-001|production-core|native|net::flow_state::tests::flow_binding_generation_ignores_republication_and_advances_on_reset"]
fn flow_binding_generation_ignores_republication_and_advances_on_reset() {
    let state = FlowRuntimeStateV1::new();
    let flow = ClientFlowKey::Icmp(LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2003));

    state
        .reserve_client_flow()
        .publish_locked(flow)
        .expect("publish initial flow binding");
    let active_generation = state.admission_snapshot().flow_transition_generation;
    assert_ne!(active_generation, 0, "an active binding needs an identity");

    state
        .reserve_client_flow()
        .publish_locked(flow)
        .expect("republish the same live flow");
    assert_eq!(
        state.admission_snapshot().flow_transition_generation,
        active_generation,
        "handshake, rekey, and topology republication cannot renew packet freshness identity"
    );

    state.reset();
    assert!(
        state.admission_snapshot().flow_transition_generation > active_generation,
        "reset must retire the old binding before another packet can be retained"
    );
}

#[test]
fn reply_id_handshake_buffers_until_matching_ack() {
    const INSTANCE: u64 = 17;
    let state = FlowRuntimeStateV1::new();
    assert_eq!(
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"first")),
        ReplyIdHandshakeBegin::Started {
            expected_ack_destination_id: 2002,
            instance: INSTANCE,
            buffered_len: 0,
            buffered_trace: None,
        }
    );
    let sequence = send_handshake_control_for_test(&state);
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 3003, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongDestinationId {
            expected_ack_destination_id: 2002,
            ..
        })
    ));
    assert!(!state.upstream_reply_id_acked());
    assert!(!state.is_locked());

    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence)
    else {
        panic!("matching ack must flush buffered payload");
    };
    let flushed = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases buffered payload");
    assert!(state.upstream_reply_id_acked());
    assert_eq!(flushed.payload_len(), 0);
}

#[test]
fn reply_id_handshake_preserves_zero_length_first_payload_until_ack() {
    const INSTANCE: u64 = 18;
    let state = FlowRuntimeStateV1::new();
    assert!(matches!(
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"")),
        ReplyIdHandshakeBegin::Started {
            buffered_len: 0,
            ..
        }
    ));
    let sequence = send_handshake_control_for_test(&state);
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 3003, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongDestinationId { .. })
    ));
    assert!(!state.upstream_reply_id_acked());

    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence)
    else {
        panic!("matching ack must flush zero-length buffered payload");
    };
    let flushed = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases zero-length payload");
    assert_eq!(flushed.payload_len(), 0);
}

#[test]
#[doc = "pkthere-evidence|handshake-payload-publication-gate|WORKER-SEND-PUBLICATION-001|production-core|native|net::flow_state::tests::post_manager_payload_is_not_sendable_before_worker_publication_ack"]
fn post_manager_payload_is_not_sendable_before_worker_publication_ack() {
    const INSTANCE: u64 = 118;
    let state = Arc::new(FlowRuntimeStateV1::new());
    assert!(matches!(
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"held")),
        ReplyIdHandshakeBegin::Started { .. }
    ));
    let sequence = send_handshake_control_for_test(&state);
    let ReplyIdHandshakeAck::Matched { token, .. } =
        observe_handshake_ack_for_test(&state, 2002, INSTANCE, sequence)
    else {
        panic!("matching ACK must mint the manager commit authority");
    };
    let post_manager = state
        .own_upstream_reply_id_handshake_commit(token)
        .enter_manager_phase(state.reserve_client_flow())
        .commit()
        .expect("manager phase commits");
    let pending = bind_worker_publication_for_test(post_manager, Arc::clone(&state))
        .expect("bind the exact flow to worker publication");

    assert!(
        state
            .take_due_upstream_reply_payload_send_control_plane(Instant::now())
            .is_none(),
        "buffered payload became sendable before worker publication ACK"
    );

    pending
        .complete_after_worker_ack()
        .expect("ACK-gated activation completes");
    let task = state
        .take_due_upstream_reply_payload_send_control_plane(Instant::now())
        .expect("buffered payload becomes sendable only after ACK-gated activation");
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(task, true),
        super::ReplyPayloadDisposition::Sent
    );
}

#[test]
fn reply_id_handshake_timeout_drops_buffered_payload() {
    const INSTANCE: u64 = 19;
    let state = FlowRuntimeStateV1::new();
    assert!(matches!(
        state.begin_upstream_reply_id_handshake(3003, INSTANCE, 2, buffered_payload(b"first")),
        ReplyIdHandshakeBegin::Started { .. }
    ));
    assert_eq!(
        super::expire_reply_id_handshake_for_test(&state, Instant::now()),
        None
    );
    let sequence = send_handshake_control_for_test(&state);
    assert_eq!(
        super::expire_reply_id_handshake_for_test(&state, Instant::now() + Duration::from_secs(11),),
        Some(super::ExpiredReplyIdHandshakeV1 {
            expected_ack_destination_id: 3003,
            instance: INSTANCE,
            started_s: 2,
            buffered_len: 0,
            buffered_trace: None,
        })
    );
    assert!(matches!(
        observe_handshake_ack_for_test(&state, 3003, INSTANCE, sequence),
        ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::NoPending { .. })
    ));
    assert!(!state.upstream_reply_id_acked());
}

#[test]
fn timeout_during_successful_payload_send_does_not_activate_session() {
    const INSTANCE: u64 = 191;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(3003, INSTANCE, 2, buffered_payload(b"in-flight"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 3003, INSTANCE) else {
        panic!("matching ACK must reserve the payload");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases the payload");
    assert_eq!(payload.payload_len(), 0);

    assert_eq!(
        super::expire_reply_id_handshake_for_test(&state, Instant::now() + Duration::from_secs(11),),
        None
    );
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(payload, true),
        super::ReplyPayloadDisposition::FailedTerminal
    );
    assert!(!state.upstream_reply_id_acked());
    assert_eq!(state.upstream_session_id(), None);
}

#[test]
fn timeout_during_failed_payload_send_drops_instead_of_retrying() {
    const INSTANCE: u64 = 192;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(3003, INSTANCE, 2, buffered_payload(b"in-flight"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 3003, INSTANCE) else {
        panic!("matching ACK must reserve the payload");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases the payload");

    assert_eq!(
        super::expire_reply_id_handshake_for_test(&state, Instant::now() + Duration::from_secs(11),),
        None
    );
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(payload, false),
        super::ReplyPayloadDisposition::FailedTerminal
    );
    assert!(
        state
            .take_due_upstream_reply_payload_send_control_plane(
                Instant::now() + Duration::from_secs(1),
            )
            .is_none()
    );
    assert!(!state.upstream_reply_id_acked());
}

#[test]
fn reset_during_payload_send_preserves_the_lease_until_completion() {
    const INSTANCE: u64 = 193;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(3003, INSTANCE, 2, buffered_payload(b"in-flight"))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 3003, INSTANCE) else {
        panic!("matching ACK must reserve the payload");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases the payload");
    assert_eq!(payload.payload_len(), 0);

    assert_eq!(state.reset(), None);
    let reservation = state.reserve_client_flow();
    assert!(
        reservation.is_locked().expect("reservation"),
        "a replacement flow cannot publish while the old send lease is in flight"
    );
    reservation
        .cancel_unpublished()
        .expect("release inspection reservation while payload remains leased");
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(payload, true),
        super::ReplyPayloadDisposition::Reset
    );
    let reservation = state.reserve_client_flow();
    assert!(!reservation.is_locked().expect("reservation"));
    reservation
        .cancel_unpublished()
        .expect("release post-completion inspection reservation");
    assert!(!state.is_locked());
    assert_eq!(state.upstream_session_id(), None);
}

#[test]
#[doc = "pkthere-evidence|flow-reservation-consuming|RESERVATION-TYPESTATE-001|production-core|native|net::flow_state::tests::client_flow_reservation_finish_is_consuming"]
#[doc = "pkthere-miri|Client flow reservation normal terminal releases its exact state topology and FIFO owners once|pkthere|--bin|pkthere|net::flow_state::tests::client_flow_reservation_finish_is_consuming"]
fn client_flow_reservation_finish_is_consuming() {
    let state = FlowRuntimeStateV1::for_single_owner_test();
    state
        .reserve_client_flow()
        .cancel_unpublished()
        .expect("commit consumes both reservation authorities");
    state
        .reserve_client_flow()
        .cancel_unpublished()
        .expect("rollback consumes both reservation authorities");
    state
        .reserve_client_flow()
        .cancel_unpublished()
        .expect("neither completion path leaves an owner token behind");
}

#[test]
fn client_flow_try_reservation_returns_without_waiting_for_live_owner() {
    let state = Arc::new(FlowRuntimeStateV1::new());
    let owner = state.reserve_client_flow();
    let contender_state = Arc::clone(&state);
    let (result_tx, result_rx) = mpsc::channel();
    let contender = thread::spawn(move || {
        result_tx
            .send(contender_state.try_reserve_client_flow().map(drop))
            .expect("publish nonblocking flow-reservation result");
    });
    assert!(matches!(
        result_rx.recv_timeout(crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT),
        Ok(Err(
            crate::net::sock_mgr::transaction_lock::ReservationError::TimedOut
        ))
    ));
    owner
        .cancel_unpublished()
        .expect("release original flow owner");
    contender.join().expect("join flow-reservation contender");
}

#[test]
#[doc = "pkthere-evidence|flow-reservation-unwind|RESERVATION-TYPESTATE-001|production-core|native|net::flow_state::tests::client_flow_reservation_unwind_retains_authority_and_rejects_successor"]
fn client_flow_reservation_unwind_retains_authority_and_rejects_successor() {
    let state = FlowRuntimeStateV1::new();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _reservation = state.reserve_client_flow();
        panic!("exercise reservation emergency cleanup");
    }));
    assert!(unwind.is_err());
    assert!(matches!(
        state.try_reserve_client_flow(),
        Err(crate::net::sock_mgr::transaction_lock::ReservationError::TimedOut)
    ));
}

#[test]
fn receive_commit_reservation_serializes_concurrent_flow_reset() {
    let state = Arc::new(FlowRuntimeStateV1::new());
    let flow = pending_client_lock().flow_key;
    state
        .reserve_client_flow()
        .publish_locked(flow)
        .expect("publish flow");
    let epoch_before = state.flow_epoch();
    let receive_commit = state.reserve_client_flow();
    let start = Arc::new(Barrier::new(2));
    let reset_state = Arc::clone(&state);
    let reset_start = Arc::clone(&start);
    let (completed_tx, completed_rx) = mpsc::channel();
    let resetter = thread::spawn(move || {
        reset_start.wait();
        let reset = reset_state.reserve_client_flow();
        let dropped = super::reset_client_flow_for_test(reset);
        completed_tx
            .send(dropped)
            .expect("publish serialized reset result");
    });

    start.wait();
    assert!(
        completed_rx
            .recv_timeout(crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT)
            .is_err(),
        "flow reset must not cross a live receive-commit reservation"
    );
    receive_commit
        .assert_current()
        .expect("receive reservation remains current");
    assert_eq!(state.flow_epoch(), epoch_before);

    receive_commit
        .cancel_unpublished()
        .expect("receive-commit reservation reaches explicit consuming release");
    let reset_result = completed_rx
        .recv_timeout(SOCKET_IO_TEST_WAIT)
        .expect("reset completes after receive authority is released");
    assert!(reset_result.is_none());
    resetter.join().expect("join serialized reset");
    assert!(state.flow_epoch() > epoch_before);
    assert!(!state.is_locked());
}

#[test]
fn flow_reader_lane_blocks_expiry_writer_until_stable_packet_finishes() {
    let state = Arc::new(FlowRuntimeStateV1::new());
    let flow = pending_client_lock().flow_key;
    state
        .reserve_client_flow()
        .publish_locked(flow)
        .expect("publish flow");
    let epoch_before = state.flow_epoch();
    let reader = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("acquire stable packet flow lane");

    let writer_state = Arc::clone(&state);
    let (started_tx, started_rx) = mpsc::channel();
    let (completed_tx, completed_rx) = mpsc::channel();
    let writer = thread::spawn(move || {
        started_tx.send(()).expect("announce expiry writer");
        let reservation = writer_state.reserve_client_flow();
        let dropped = super::reset_client_flow_for_test(reservation);
        completed_tx
            .send(dropped)
            .expect("publish expiry writer result");
    });

    started_rx
        .recv_timeout(SOCKET_IO_TEST_WAIT)
        .expect("expiry writer starts");
    assert!(
        completed_rx
            .recv_timeout(crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT)
            .is_err(),
        "a lifecycle expiry writer must drain the stable packet lane before mutating flow state"
    );
    assert_eq!(state.flow_epoch(), epoch_before);
    assert!(state.is_locked());

    reader.release();
    let dropped = completed_rx
        .recv_timeout(SOCKET_IO_TEST_WAIT)
        .expect("expiry writer completes after stable packet");
    assert!(dropped.is_none());
    writer.join().expect("join expiry writer");
    assert!(state.flow_epoch() > epoch_before);
    assert!(!state.is_locked());
}

#[test]
fn rollback_publishes_an_equivalent_snapshot_at_the_fresh_epoch() {
    let state = FlowRuntimeStateV1::new();
    let initial = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("initial read");
    let initial_snapshot = state
        .admission_snapshot_with_read(&initial)
        .expect("initial snapshot");
    let initial_locked = initial_snapshot.locked;
    let initial_client_flow = initial_snapshot.client_flow;
    let initial_epoch = initial.transaction_epoch();
    initial.release();

    state
        .reserve_client_flow()
        .cancel_unpublished()
        .expect("explicit rollback publishes equivalent snapshot");

    let read = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("post-rollback read");
    let refreshed = state
        .admission_snapshot_with_read(&read)
        .expect("rollback snapshot");
    assert!(read.transaction_epoch() > initial_epoch);
    assert_eq!(refreshed.locked, initial_locked);
    assert_eq!(refreshed.client_flow, initial_client_flow);
    read.release();
}

#[test]
#[doc = "pkthere-allocation-supplement|stable-snapshot-borrow-v1"]
fn stable_snapshot_view_borrows_one_publication_without_per_packet_copy_or_allocation() {
    const PACKET_COUNT: usize = 10_000;
    let state = FlowRuntimeStateV1::new();
    let read = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("stable flow read");
    let first_address = state
        .admission_snapshot_with_read(&read)
        .map(|snapshot| std::ptr::from_ref(&*snapshot) as usize)
        .expect("initial cache publication");

    let (all_borrowed, allocations) = count_allocations(|| {
        (0..PACKET_COUNT).all(|_| {
            state
                .admission_snapshot_with_read(&read)
                .map(|snapshot| std::ptr::from_ref(&*snapshot) as usize == first_address)
                .unwrap_or(false)
        })
    });

    assert!(all_borrowed);
    assert_eq!(allocations, 0);
    assert!(
        std::mem::size_of::<super::PacketFlowSnapshot>()
            < std::mem::size_of::<super::FlowAdmissionSnapshot>()
    );
    read.release();
}

#[test]
fn consumed_topology_rollback_already_has_its_equivalent_snapshot() {
    let state = FlowRuntimeStateV1::new();
    let mut reservation = state.reserve_client_flow();
    reservation
        .reserve_topology()
        .expect("consume topology reservation")
        .return_unapplied()
        .expect("return consumed topology to its exact outer transaction");
    reservation
        .cancel_unpublished()
        .expect("explicit consumed rollback publishes equivalent snapshot");

    let read = state
        .try_topology_read(FlowReaderLane::new(0))
        .expect("read after consumed rollback");
    let snapshot = state
        .admission_snapshot_with_read(&read)
        .expect("equivalent snapshot was staged before topology ownership transfer");
    assert_eq!(state.flow_epoch(), read.transaction_epoch());
    assert!(!snapshot.locked);
    read.release();
}

#[test]
fn handshake_preserves_origin_trace_through_ack_and_timeout() {
    const INSTANCE: u64 = 20;
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(3003, INSTANCE, 2, traced_payload(b"ack", 41))
        .assert_started_for_test();
    let ReplyIdHandshakeAck::Matched { buffered_trace, .. } = ack_for_test(&state, 3003, INSTANCE)
    else {
        panic!("matching ACK must release payload");
    };
    assert_eq!(buffered_trace.map(|trace| trace.packet_id), Some(41));

    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(3003, INSTANCE, 2, traced_payload(b"timeout", 42))
        .assert_started_for_test();
    let expired =
        super::expire_reply_id_handshake_for_test(&state, Instant::now() + Duration::from_secs(11))
            .expect("handshake expires");
    assert_eq!(
        expired.buffered_trace.map(|trace| trace.packet_id),
        Some(42)
    );
}

#[test]
fn reply_id_handshake_preserves_first_payload_while_pending() {
    const INSTANCE: u64 = 21;
    let state = FlowRuntimeStateV1::new();
    let started =
        state.begin_upstream_reply_id_handshake(2002, INSTANCE, 1, buffered_payload(b"first"));
    assert!(matches!(started, ReplyIdHandshakeBegin::Started { .. }));
    assert!(matches!(started, ReplyIdHandshakeBegin::Started { .. }));

    let reused = state.begin_upstream_reply_id_handshake(2002, 22, 2, buffered_payload(b"second"));
    assert!(matches!(
        reused,
        ReplyIdHandshakeBegin::PendingReused {
            expected_ack_destination_id: 2002,
            started_s: 1,
            buffered_len: 0,
            ..
        }
    ));
    assert!(!matches!(reused, ReplyIdHandshakeBegin::Started { .. }));

    let ReplyIdHandshakeAck::Matched { token, .. } = ack_for_test(&state, 2002, INSTANCE) else {
        panic!("matching ack must flush the first payload");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases the first payload");
    assert_eq!(payload.payload_len(), 0);
}

#[test]
fn reset_invalidates_an_outstanding_negotiation_lease() {
    let state = FlowRuntimeStateV1::new();
    state
        .begin_upstream_reply_id_handshake(2002, 77, 1, buffered_payload(b"first"))
        .assert_started_for_test();
    let mut transport =
        ScriptedControlSendHarnessV1::at(Instant::now() + Duration::from_secs(1), 0);
    let task = transport
        .reserve_due(&state)
        .expect("control-plane scan")
        .expect("negotiation task");
    let dropped = state.reset().expect("reset drops buffered first payload");
    assert_eq!(dropped.instance, 77);
    assert_eq!(
        task.complete(&mut transport)
            .expect("reset is a typed completion outcome")
            .completion(),
        ReplyIdControlSendCompletion::ResetWon
    );
}

mod handshake_closure;
mod handshake_completion;
