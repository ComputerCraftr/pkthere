use super::{
    ClientFlowTransactionV1, ControlTransactionKeyV1, DroppedReplyIdHandshakeV1,
    FlowRuntimeStateV1, PendingIcmpClientLock, PendingIcmpClientLockMismatch,
    PendingIcmpClientLockSet, ReplyIdHandshake, ReplyIdHandshakeAck, RxCandidateReplyOwnerV1,
};
use crate::cli::MAX_FORWARDING_THREADS;
use crate::cli::SupportedProtocol;
use crate::cli::default_icmp_ready_session_target;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::HandshakeAsyncCauseOwnerV1;
use crate::flow_state::PendingClientControl;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::TxHandshakeAckRouteV1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::handshake::{
    lease_due_handshake_control, release_unsequenced_handshake_control,
};
use crate::net::framing_shim::IcmpTunnelControl::NegotiateAck;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::runtime_support::lock_authority_or_shutdown;
use crate::test_timing::ACTIVE_SESSION_FIXTURE_LIFETIME;
use crate::test_timing::EXPIRED_DEADLINE_DELTA;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlExchangeV1;
use crate::worker_support::ScriptedControlSendHarnessV1;
use std::net::Ipv4Addr;
use std::time::Instant;

pub(crate) fn reply_payload_task_for_test(
    flow: &FlowRuntimeStateV1,
    instance: u64,
) -> ReplyPayloadSendTaskV1 {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained-on-drop");
    flow.begin_upstream_reply_id_handshake(
        2_002,
        instance,
        1,
        BufferedPayload::from_event(&event, None),
    )
    .assert_started_for_test();
    let exchange = send_due_control_at(flow, Instant::now());
    let TxHandshakeAckExecutionV1::Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted ACK retains exact receive evidence")
    else {
        panic!("scripted peer response must be an ACK");
    };
    let ReplyIdHandshakeAck::Matched { token, .. } = observation.into_parts().0 else {
        panic!("matching ACK must enter committing state");
    };
    flow.commit_upstream_reply_id_handshake(token)
        .expect("matching ACK leases exact reply task")
}

pub(crate) fn pending_client_lock() -> super::PendingIcmpClientLock {
    let peer = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2002);
    let inbound_local = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 1001);
    let outbound_local = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 3003);
    let session_key = SessionKey::for_tests();
    super::PendingIcmpClientLock {
        flow_key: ClientFlowKey::Icmp(peer),
        session_key: Some(session_key),
        observed_control: Some(PendingClientControl::Negotiate {
            reply_id: peer.id(),
        }),
        reset_challenge: 0,
        reset_evidence: None,
        listener_flow: SocketLegFlow::new(
            Some(FlowTuple::new(peer, inbound_local)),
            Some(FlowTuple::new(outbound_local, peer)),
        ),
    }
}

#[must_use]
pub(crate) struct CandidateFixtureOutcomeV1 {
    pub(crate) status: PendingIcmpClientLockSet,
    pub(crate) reply_owner: RxCandidateReplyOwnerV1,
}

impl FlowRuntimeStateV1 {
    pub(crate) fn complete_candidate_reply_for_test(
        &self,
        sequence_state: &IcmpSequenceArenaOwnerV1,
        outcome: CandidateFixtureOutcomeV1,
        completion: ScriptedCandidateAckSendHarnessV1,
    ) -> Result<(), PendingIcmpClientLockMismatch> {
        outcome
            .reply_owner
            .complete_control_plane(self, &sequence_state.worker_shared(), completion.execute())
            .map(|_| ())
            .map_err(|_| PendingIcmpClientLockMismatch)
    }

    pub(crate) fn prepared_client_sequence_state_for_candidate_fixture(
        &self,
    ) -> IcmpSequenceArenaOwnerV1 {
        IcmpSequenceArenaOwnerV1::new_client_prepared_for_flow(
            default_icmp_ready_session_target() + 3,
            MAX_FORWARDING_THREADS,
            self.ownership_id(),
        )
    }

    pub(crate) fn rx_candidate_fixture_snapshot_v1(
        &self,
        session_key: SessionKey,
    ) -> (bool, Option<(bool, Instant)>, usize) {
        let sessions = lock_authority_or_shutdown(
            &self.session_pool_rx,
            "receive candidate observation fixture",
        );
        let snapshot = (
            sessions
                .pool
                .client_retired_ordinals
                .is_retired(session_key.ordinal()),
            sessions
                .pool
                .client_ready_sessions
                .iter()
                .find(|candidate| candidate.session_key == session_key)
                .map(|candidate| (candidate.is_negotiating(), candidate.absolute_deadline())),
            sessions.pool.client_ready_sessions.len(),
        );
        sessions.terminal_release();
        snapshot
    }

    pub(crate) fn begin_rx_candidate_for_test(
        &self,
        sequence_state: &IcmpSequenceArenaOwnerV1,
        pending: PendingIcmpClientLock,
        trace: PacketTraceId,
        acknowledge_sequence: u16,
        observed_at: Instant,
    ) -> Result<CandidateFixtureOutcomeV1, PendingIcmpClientLockMismatch> {
        let inbound = pending
            .listener_flow
            .inbound
            .ok_or(PendingIcmpClientLockMismatch)?;
        let control = pending
            .full_observed_control()
            .ok_or(PendingIcmpClientLockMismatch)?;
        let key = ControlTransactionKeyV1::new(
            self.flow_epoch(),
            true,
            Some(pending.flow_key),
            IcmpPayloadMeta::new_control(
                inbound.src.id(),
                inbound.dst.id(),
                acknowledge_sequence,
                control,
            ),
        );
        let observation =
            super::publish_control_observation_fixture_v1(self, 0, true, observed_at, Some(key))
                .map_err(|_| PendingIcmpClientLockMismatch)?
                .ok_or(PendingIcmpClientLockMismatch)?
                .into_rx_candidate(pending)?;
        let worker_sequences = sequence_state.worker_shared();
        let outcome = observation
            .into_owned(pending, trace)?
            .execute_control_plane(self, &worker_sequences)
            .map_err(|_| PendingIcmpClientLockMismatch)?;
        Ok(CandidateFixtureOutcomeV1 {
            status: outcome.status,
            reply_owner: outcome.reply_owner,
        })
    }

    pub(crate) fn set_pending_icmp_client_lock_at(
        &self,
        pending: PendingIcmpClientLock,
        trace: PacketTraceId,
        acknowledge_sequence: u16,
        observed_at: Instant,
    ) -> Result<PendingIcmpClientLockSet, PendingIcmpClientLockMismatch> {
        let sequence_state = self.prepared_client_sequence_state_for_candidate_fixture();
        let flow_was_active = self.is_locked();
        let outcome = self.begin_rx_candidate_for_test(
            &sequence_state,
            pending,
            trace,
            acknowledge_sequence,
            observed_at,
        )?;
        let completion = if flow_was_active {
            ScriptedCandidateAckSendHarnessV1::drop_send()
        } else {
            ScriptedCandidateAckSendHarnessV1::pass()
        };
        self.complete_candidate_reply_for_test(
            &sequence_state,
            CandidateFixtureOutcomeV1 {
                status: outcome.status,
                reply_owner: outcome.reply_owner,
            },
            completion,
        )?;
        Ok(outcome.status)
    }

    pub(crate) fn set_pending_icmp_client_lock(
        &self,
        pending: PendingIcmpClientLock,
        trace: PacketTraceId,
        acknowledge_sequence: u16,
    ) -> Result<PendingIcmpClientLockSet, PendingIcmpClientLockMismatch> {
        self.set_pending_icmp_client_lock_at(pending, trace, acknowledge_sequence, Instant::now())
    }

    pub(crate) fn admit_and_ack_client_candidate_for_test(
        &self,
        sequence_state: &IcmpSequenceArenaOwnerV1,
        pending: PendingIcmpClientLock,
        observed_at: Instant,
    ) -> Result<bool, PendingIcmpClientLockMismatch> {
        let outcome = self.begin_rx_candidate_for_test(
            sequence_state,
            pending,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            0,
            observed_at,
        )?;
        self.complete_candidate_reply_for_test(
            sequence_state,
            outcome,
            ScriptedCandidateAckSendHarnessV1::pass(),
        )?;
        Ok(true)
    }
}

pub(crate) fn pending_client_lock_with_session(
    mut pending: super::PendingIcmpClientLock,
    session_key: SessionKey,
) -> super::PendingIcmpClientLock {
    let reply_id = pending
        .listener_flow
        .inbound
        .map_or(1, |flow| flow.src.id());
    pending.session_key = Some(session_key);
    pending.observed_control = Some(PendingClientControl::Negotiate { reply_id });
    pending
}

pub(crate) fn send_due_control_at(
    state: &FlowRuntimeStateV1,
    now: Instant,
) -> ScriptedControlExchangeV1<'_> {
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    let Sent(exchange) = transport
        .execute_due(state)
        .expect("scripted control-plane send remains coherent")
    else {
        panic!("scripted control-plane send was not due");
    };
    exchange
}

pub(crate) fn install_scripted_control_sessions(
    state: &FlowRuntimeStateV1,
    transport: &mut ScriptedControlSendHarnessV1,
) -> Result<(), super::ReplyIdHandshakeInvariantError> {
    let sessions = lock_authority_or_shutdown(
        &state.session_pool_tx,
        "scripted transmit session publication",
    );
    let mut pending = [None; super::MAX_CONCURRENT_SESSION_CANDIDATES + 2];
    let mut len = 0usize;
    if let Some(session) = sessions.control.upstream_pending_key {
        pending[len] = Some(session.session_id());
        len += 1;
    }
    if let Some(advance) = sessions.pool.upstream_generation_advance.as_ref() {
        pending[len] = Some(advance.current.session_id());
        len += 1;
    }
    for candidate in sessions
        .pool
        .upstream_reserve_handshake
        .iter()
        .map(|owner| &owner.candidate)
    {
        let Some(slot) = pending.get_mut(len) else {
            sessions.terminal_release();
            return Err(super::ReplyIdHandshakeInvariantError);
        };
        *slot = Some(candidate.session_key.session_id());
        len += 1;
    }
    sessions.terminal_release();
    for session in pending.into_iter().flatten() {
        transport
            .install_control_session(session)
            .map_err(|_| super::ReplyIdHandshakeInvariantError)?;
    }
    Ok(())
}

pub(crate) fn activate_upstream_session(state: &FlowRuntimeStateV1, session_id: u64) {
    let session_id = SessionId::new(session_id).expect("initial test session must be nonzero");
    let session_key =
        SessionKey::initial(session_id).expect("initial test session reserves a response identity");
    activate_upstream_session_with_key(state, session_key);
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
pub(crate) fn reserve_control_is_due_for_test(
    state: &FlowRuntimeStateV1,
    now: Instant,
) -> Result<bool, super::ReplyIdHandshakeInvariantError> {
    let Some(prepared) = lease_due_handshake_control(&state.session_pool_tx, now)? else {
        return Ok(false);
    };
    let prepared = ReplyIdControlCompletionAuthorityV1::mint(state).bind_unsequenced(prepared);
    release_unsequenced_handshake_control(prepared)?;
    Ok(true)
}

pub(crate) fn activate_fresh_upstream_session(state: &FlowRuntimeStateV1) -> SessionId {
    let session_key = SessionKey::fresh_initial()
        .expect("fresh test session must come from the production identity allocator");
    let session_id = session_key.session_id();
    activate_upstream_session_with_key(state, session_key);
    session_id
}

fn activate_upstream_session_with_key(state: &FlowRuntimeStateV1, session_key: SessionKey) {
    let session_id = session_key.session_id();
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"initial");
    state
        .begin_upstream_reply_id_handshake_with_key(
            2002,
            session_key,
            1,
            Instant::now() + ACTIVE_SESSION_FIXTURE_LIFETIME,
            BufferedPayload::from_event(&event, None),
        )
        .assert_started_for_test();
    let sequence = send_due_control_at(state, Instant::now()).sequence();
    let ReplyIdHandshakeAck::Matched { token, .. } =
        state.ack_upstream_reply_id_handshake(2002, session_id.get(), sequence, None)
    else {
        panic!("initial session ACK");
    };
    let payload = state
        .commit_upstream_reply_id_handshake(token)
        .expect("initial payload lease");
    assert_eq!(state.upstream_session_id(), Some(session_id));
    assert_eq!(
        crate::worker_support::test_support::resolve_reply_payload_for_test(payload, true),
        super::ReplyPayloadDisposition::Sent
    );
}

pub(crate) fn reset_client_flow_for_test(
    mut transition: ClientFlowTransactionV1<'_>,
) -> Option<DroppedReplyIdHandshakeV1> {
    let topology = transition
        .reserve_topology()
        .expect("test reset closes and drains the production topology")
        .socket_transitions_applied()
        .expect("test reset records the production socket-transition phase")
        .manager_state_prepared()
        .expect("test reset records the production manager phase");
    let (committed, dropped) = topology
        .commit_reset()
        .expect("test reset commits the production session activation transaction");
    committed
        .stage_for_worker_publication()
        .expect("test reset stages the production snapshot");
    transition
        .into_staged_worker_publication()
        .expect("test reset seals worker publication")
        .complete_after_worker_ack()
        .expect("test reset releases the production FIFO reservation");
    dropped
}

pub(crate) fn expire_reply_id_handshake_for_test(
    state: &FlowRuntimeStateV1,
    now: Instant,
) -> Option<super::ExpiredReplyIdHandshakeV1> {
    let transition = state.reserve_client_flow();
    let sessions = lock_authority_or_shutdown(&state.sessions, "test flow session");
    let peer_flow = sessions.authority.client_flow;
    sessions.terminal_release();
    let expired = super::expire_handshake(
        &state.session_pool_tx,
        &state.control_observations,
        state.flow_epoch(),
        peer_flow,
        now,
    );
    if expired.is_some() {
        state
            .invalidate_flow_authority_under(&transition)
            .expect("test handshake expiry invalidates the flow authority");
    }
    transition
        .cancel_unpublished()
        .expect("test handshake expiry releases the flow writer");
    expired
}

pub(crate) fn pending_icmp_client_lock_for_test(
    state: &FlowRuntimeStateV1,
) -> Option<super::PendingIcmpClientLock> {
    let sessions = lock_authority_or_shutdown(&state.session_pool_rx, "receive session pool");
    let pending = sessions
        .pending_icmp_client_lock
        .map(|pending| pending.candidate);
    sessions.terminal_release();
    pending
}

pub(crate) fn client_receive_session_id_for_test(state: &FlowRuntimeStateV1) -> Option<SessionId> {
    let sessions = lock_authority_or_shutdown(&state.session_pool_rx, "receive session pool");
    let receive = sessions.active.receive;
    sessions.terminal_release();
    receive
}

impl FlowRuntimeStateV1 {
    pub(crate) fn ack_upstream_reply_id_handshake_key_fixture_v1(
        &self,
        observed_ack_destination_id: u16,
        observed_key: SessionKey,
        observed_sequence: u16,
        observed_reset_challenge: u64,
        observed_at: Instant,
        trigger_trace: Option<PacketTraceId>,
    ) -> ReplyIdHandshakeAck {
        let acknowledgement = ReplyIdNegotiation::acknowledge_key_and_challenge(
            observed_ack_destination_id,
            observed_key,
            observed_reset_challenge,
        )
        .expect("test acknowledgement identity must remain valid");
        let icmp = IcmpPayloadMeta::new_control(
            observed_ack_destination_id,
            observed_ack_destination_id,
            observed_sequence,
            NegotiateAck(acknowledgement),
        );
        let epoch = self.flow_epoch();
        let guard = super::publish_control_observation_fixture_v1(
            self,
            0,
            false,
            observed_at,
            Some(ControlTransactionKeyV1::new(epoch, false, None, icmp)),
        )
        .expect("publish test receive observation")
        .expect("handshake acknowledgement requires an observation");
        let observation = self
            .validate_tx_control_observation(
                epoch,
                guard
                    .into_tx_control()
                    .expect("bind test Tx control observation"),
                icmp,
            )
            .expect("verify exact test acknowledgement observation");
        let trace = trigger_trace.unwrap_or(PacketTraceId {
            worker_id: 0,
            c2u: false,
            packet_id: 1,
        });
        match observation.execute_handshake_ack(
            self,
            TxHandshakeAckRouteV1::from_control_send(observed_ack_destination_id, 0),
            trace,
        ) {
            TxHandshakeAckExecutionV1::Observed(observed) => {
                if observed.publishes_reserve_for_test() {
                    self.reserve_client_flow()
                        .publish_admission_snapshot_and_cancel()
                        .expect("publish test acknowledgement through its actual flow transaction");
                }
                observed.into_parts().0
            }
            TxHandshakeAckExecutionV1::NotAck => {
                panic!("test acknowledgement did not enter the production ACK transaction")
            }
        }
    }

    pub(crate) fn corrupt_pending_tx_control_identity_fixture_v1(&self) {
        let mut sessions = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "transmit session pool fault fixture",
        );
        sessions.control.upstream_pending_key = None;
        sessions.terminal_release();
    }

    pub(crate) fn tx_control_in_flight_fixture_v1(&self) -> bool {
        let sessions = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "transmit session pool observation fixture",
        );
        let in_flight = matches!(
            &sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::Pending { control, .. } if control.in_flight()
        );
        sessions.terminal_release();
        in_flight
    }

    pub(crate) fn reserve_control_in_flight_fixture_v1(&self) -> bool {
        let sessions = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "reserve control observation fixture",
        );
        let in_flight = sessions
            .pool
            .upstream_reserve_handshake
            .as_ref()
            .is_some_and(|owner| owner.candidate.control.in_flight());
        sessions.terminal_release();
        in_flight
    }

    pub(crate) fn expire_pending_tx_handshake_fixture_v1(&self) -> Instant {
        let deadline = Instant::now() - EXPIRED_DEADLINE_DELTA;
        let mut sessions =
            lock_authority_or_shutdown(&self.session_pool_tx, "transmit handshake expiry fixture");
        let ReplyIdHandshake::Pending {
            absolute_deadline, ..
        } = &mut sessions.control.upstream_reply_id_handshake
        else {
            panic!("test handshake remains pending");
        };
        *absolute_deadline = deadline;
        sessions.terminal_release();
        deadline
    }

    pub(crate) fn request_committing_tx_timeout_fixture_v1(&self) {
        let mut sessions =
            lock_authority_or_shutdown(&self.session_pool_tx, "transmit handshake timeout fixture");
        let ReplyIdHandshake::Committing { cancellation, .. } =
            &mut sessions.control.upstream_reply_id_handshake
        else {
            panic!("handshake remains committing");
        };
        *cancellation = Some(HandshakeAsyncCauseOwnerV1::Timeout);
        sessions.terminal_release();
    }

    pub fn ack_upstream_reply_id_handshake(
        &self,
        observed_ack_destination_id: u16,
        observed_instance: u64,
        observed_sequence: u16,
        trigger_trace: Option<PacketTraceId>,
    ) -> ReplyIdHandshakeAck {
        let observed_key = {
            let sessions =
                lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
            let observed = sessions
                .pool
                .upstream_reserve_handshake
                .iter()
                .map(|owner| owner.candidate.session_key)
                .chain(
                    sessions
                        .pool
                        .upstream_ready_sessions
                        .iter()
                        .map(|ready| ready.session_key),
                )
                .chain(sessions.control.upstream_pending_key)
                .find(|key| key.session_id().get() == observed_instance)
                .unwrap_or_else(|| {
                    SessionKey::new(
                        observed_instance,
                        0,
                        SessionId::new(observed_instance)
                            .expect("test handshake instance must be nonzero"),
                    )
                    .expect("test handshake generation must be nonzero")
                });
            sessions.terminal_release();
            observed
        };
        self.ack_upstream_reply_id_handshake_key_fixture_v1(
            observed_ack_destination_id,
            observed_key,
            observed_sequence,
            0,
            Instant::now(),
            trigger_trace,
        )
    }
}
