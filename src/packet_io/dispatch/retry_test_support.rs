use crate::diagnostics::PacketTraceId;
use crate::flow_state::BoundReplyIdControlSendCompletionV1;
use crate::flow_state::ControlTransactionKeyV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedTxHandshakeObservationV1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::flow_state::ReplyIdControlSendCompletion;
use crate::flow_state::ReplyIdControlSendCompletionV1;
use crate::flow_state::ReplyIdControlSendOutcome;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::ScriptedControlSocketV1;
use crate::flow_state::TxHandshakeAckExecutionV1;
use crate::flow_state::TxHandshakeAckRouteV1;
use crate::flow_state::TxHandshakeControlClassificationV1::Handshake;
use crate::flow_state::TxHandshakeControlClassificationV1::NotHandshake;
use crate::flow_state::TxPoolMaintenanceOutcomeV1;
use crate::flow_state::install_scripted_control_sessions;
use crate::flow_state::publish_control_observation_fixture_v1;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeAck;
use crate::net::framing_shim::IcmpTunnelControl::ChallengeNegotiate;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvanceAck;
use crate::net::framing_shim::IcmpTunnelControl::Negotiate;
use crate::net::framing_shim::IcmpTunnelControl::NegotiateAck;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::InstalledReserveSequenceWindowV1;
use crate::net::icmp_sequence::OutboundSessionNotInstalled;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::payload::IcmpPayloadMeta;
use std::time::Instant;

/// Concrete test transport for exercising production control-send completion.
///
/// The fault script controls whether a modeled syscall succeeds. Completion
/// identity and time are derived internally, so tests cannot manufacture the
/// lifecycle's terminal evidence.
#[cfg(test)]
#[must_use = "scripted control-send ownership must execute or terminally abandon"]
pub(crate) struct ScriptedControlSendHarnessV1 {
    sequences: IcmpSequenceArenaOwnerV1,
    tx_arena: IcmpSequenceTxArenaOwnerV1,
    sequence_capability: Option<WorkerIcmpSequenceCapabilityV1>,
    sequence_lifecycle: IcmpSequenceTxLifecycleV1,
    socket: ScriptedControlSocketV1,
}

#[cfg(test)]
#[must_use]
pub(crate) enum ScriptedControlAttemptV1<'state> {
    Sent(ScriptedControlExchangeV1<'state>),
    NotDue,
}

/// Sealed evidence produced by the scripted syscall boundary.
///
/// Tests may inspect the production send outcome or feed the peer response
/// through the production receive-observation and ACK transaction. They cannot
/// manufacture the response identity, receive time, or sequence separately.
#[cfg(test)]
#[must_use]
pub(crate) struct ScriptedControlExchangeV1<'state> {
    state: &'state FlowRuntimeStateV1,
    outcome: ReplyIdControlSendOutcome,
    response: Option<IcmpTunnelControl>,
    expected_ack_destination_id: u16,
    sequence: u16,
    session_id: SessionId,
    observed_at: Instant,
}

#[cfg(test)]
#[must_use]
pub(crate) struct ScriptedControlInFlightV1<'state> {
    state: &'state FlowRuntimeStateV1,
    task: PreparedReplyIdControlSendV1,
}

#[cfg(test)]
impl<'state> ScriptedControlInFlightV1<'state> {
    pub(crate) fn into_prepared_for_allocation_test(self) -> PreparedReplyIdControlSendV1 {
        self.task
    }

    pub(crate) fn into_unsubmitted_completion_for_allocation_test(
        self,
    ) -> ReplyIdControlSendCompletionV1 {
        self.task.cancel_before_submission()
    }

    pub(crate) fn into_bound_completion_for_allocation_test(
        self,
    ) -> BoundReplyIdControlSendCompletionV1 {
        let completion = self.task.cancel_before_submission();
        let _state = self.state;
        completion.bind_exact_owner()
    }
}

#[cfg(test)]
impl ScriptedControlSendHarnessV1 {
    fn sequence_arena() -> IcmpSequenceArenaOwnerV1 {
        #[cfg(miri)]
        return IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
        #[cfg(not(miri))]
        IcmpSequenceArenaOwnerV1::new()
    }

    pub(crate) fn pass() -> Self {
        Self::drop_first(0)
    }

    pub(crate) fn drop_first(count: u8) -> Self {
        let now = Instant::now();
        let sequences = Self::sequence_arena();
        let sequence_capability = sequences.worker_capability();
        let (tx_arena, _rx_arena) = sequences.directional_owners_for_test();
        Self {
            sequences,
            tx_arena,
            sequence_capability: Some(sequence_capability),
            sequence_lifecycle: IcmpSequenceTxLifecycleV1::new(),
            socket: ScriptedControlSocketV1::new(count, now),
        }
    }

    pub(crate) fn at(now: Instant, drops_remaining: u8) -> Self {
        let sequences = Self::sequence_arena();
        Self::with_sequence_arena(sequences, now, drops_remaining)
    }

    pub(crate) fn at_for_flow(
        state: &FlowRuntimeStateV1,
        now: Instant,
        drops_remaining: u8,
    ) -> Self {
        let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(state);
        Self::with_sequence_arena(sequences, now, drops_remaining)
    }

    #[cfg(loom)]
    pub(crate) fn at_with_sequence_arena_for_model(
        sequences: IcmpSequenceArenaOwnerV1,
        now: Instant,
        drops_remaining: u8,
    ) -> Self {
        Self::with_sequence_arena(sequences, now, drops_remaining)
    }

    fn with_sequence_arena(
        sequences: IcmpSequenceArenaOwnerV1,
        now: Instant,
        drops_remaining: u8,
    ) -> Self {
        let sequence_capability = sequences.worker_capability();
        let (tx_arena, _rx_arena) = sequences.directional_owners_for_test();
        Self {
            sequences,
            tx_arena,
            sequence_capability: Some(sequence_capability),
            sequence_lifecycle: IcmpSequenceTxLifecycleV1::new(),
            socket: ScriptedControlSocketV1::new(drops_remaining, now),
        }
    }

    pub(crate) fn sequence_owners(
        &mut self,
    ) -> (
        &IcmpSequenceArenaOwnerV1,
        &mut WorkerIcmpSequenceCapabilityV1,
    ) {
        (
            &self.sequences,
            self.sequence_capability
                .as_mut()
                .expect("scripted sequence capability remains owned"),
        )
    }

    pub(crate) fn advance(
        &mut self,
        duration: std::time::Duration,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        self.socket.advance(duration)
    }

    pub(crate) fn drop_next(&mut self, count: u8) {
        self.socket.drop_next(count);
    }

    pub(crate) fn install_maintenance(
        &mut self,
        outcome: TxPoolMaintenanceOutcomeV1,
    ) -> Result<(usize, Option<InstalledReserveSequenceWindowV1>), OutboundSessionNotInstalled>
    {
        outcome
            .install_sequence_resources(&mut self.sequence_lifecycle, &self.tx_arena)
            .map(|installed| (installed.candidate_added, installed.sequence_window))
    }

    pub(crate) fn install_control_session(
        &mut self,
        session: SessionId,
    ) -> Result<(), OutboundSessionNotInstalled> {
        self.sequence_lifecycle
            .prepare_control_send_session(&self.tx_arena, session)
    }

    pub(crate) fn install_recovery_control_session(
        &mut self,
        prepared: PreparedControlSessionInstallationV1,
    ) -> Result<(), OutboundSessionNotInstalled> {
        self.sequence_lifecycle
            .install_control_session(&self.tx_arena, prepared)
    }

    pub(crate) fn execute_due<'state>(
        &mut self,
        state: &'state FlowRuntimeStateV1,
    ) -> Result<ScriptedControlAttemptV1<'state>, ReplyIdHandshakeInvariantError> {
        let Some(in_flight) = self.reserve_due(state)? else {
            return Ok(ScriptedControlAttemptV1::NotDue);
        };
        in_flight.complete(self).map(ScriptedControlAttemptV1::Sent)
    }

    pub(crate) fn reserve_due<'state>(
        &mut self,
        state: &'state FlowRuntimeStateV1,
    ) -> Result<Option<ScriptedControlInFlightV1<'state>>, ReplyIdHandshakeInvariantError> {
        install_scripted_control_sessions(state, self)?;
        state
            .prepare_due_reply_id_control_send_for_scripted_transport(
                self.sequence_capability
                    .as_ref()
                    .expect("scripted sequence capability remains owned"),
                self.socket.clock(),
            )
            .map(|task| task.map(|task| ScriptedControlInFlightV1 { state, task }))
    }
}

#[cfg(test)]
impl Drop for ScriptedControlSendHarnessV1 {
    fn drop(&mut self) {
        if let Some(capability) = self.sequence_capability.take() {
            capability.retire_control_plane();
        }
    }
}

#[cfg(test)]
impl<'state> ScriptedControlInFlightV1<'state> {
    pub(crate) fn session_id(&self) -> SessionId {
        self.task.session_id()
    }

    pub(crate) fn control(&self) -> IcmpTunnelControl {
        self.task.control()
    }

    pub(crate) fn sequence(&self) -> u16 {
        self.task.sequence()
    }

    pub(crate) fn complete(
        self,
        transport: &mut ScriptedControlSendHarnessV1,
    ) -> Result<ScriptedControlExchangeV1<'state>, ReplyIdHandshakeInvariantError> {
        let result = transport.socket.execute(self.task);
        let peer_observed_submission = result.peer_observed_submission();
        let completed = result
            .completion
            .bind_exact_owner()
            .complete()
            .into_result()?;
        let (outcome, expected_ack_destination_id) = completed.into_scripted_parts();
        Ok(ScriptedControlExchangeV1 {
            state: self.state,
            outcome,
            response: peer_observed_submission.then(|| scripted_peer_response(result.control)),
            expected_ack_destination_id,
            sequence: result.sequence,
            session_id: result.session_id,
            observed_at: result.observed_at,
        })
    }
}

#[cfg(test)]
impl<'state> ScriptedControlExchangeV1<'state> {
    pub(crate) const fn completion(&self) -> ReplyIdControlSendCompletion {
        self.outcome.completion()
    }

    pub(crate) const fn sequence(&self) -> u16 {
        self.sequence
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub(crate) fn observe_peer_response(
        self,
    ) -> Result<TxHandshakeAckExecutionV1, ReplyIdHandshakeInvariantError> {
        let state = self.state;
        let observation = self.into_owned_peer_response()?;
        let observed = observation.execute_handshake_ack(state);
        // The fixture drives the real admission transaction rather than
        // treating insertion into the private pool as ready publication.
        if observed.publishes_reserve_for_test() {
            state
                .reserve_client_flow()
                .publish_admission_snapshot_and_cancel()
                .map_err(|_| ReplyIdHandshakeInvariantError)?;
        }
        Ok(observed)
    }

    pub(crate) fn into_owned_peer_response(
        self,
    ) -> Result<OwnedTxHandshakeObservationV1, ReplyIdHandshakeInvariantError> {
        let response = self.response.ok_or(ReplyIdHandshakeInvariantError)?;
        let icmp = IcmpPayloadMeta::new_control(
            self.expected_ack_destination_id,
            self.expected_ack_destination_id,
            self.sequence,
            response,
        );
        let guard = publish_control_observation_fixture_v1(
            self.state,
            0,
            false,
            self.observed_at,
            Some(ControlTransactionKeyV1::new(
                self.state.flow_epoch(),
                false,
                None,
                icmp,
            )),
        )
        .map_err(|_| ReplyIdHandshakeInvariantError)?
        .ok_or(ReplyIdHandshakeInvariantError)?;
        let observation = guard.into_tx_control()?;
        let verified = self.state.validate_tx_control_observation(
            self.state.flow_epoch(),
            observation,
            icmp,
        )?;
        match verified.classify_handshake_control(
            TxHandshakeAckRouteV1::from_control_send(self.expected_ack_destination_id, 0),
            PacketTraceId {
                worker_id: 0,
                c2u: false,
                packet_id: 1,
            },
        ) {
            Handshake(observation) => Ok(observation),
            NotHandshake(_) => Err(ReplyIdHandshakeInvariantError),
        }
    }
}

#[cfg(test)]
fn scripted_peer_response(control: IcmpTunnelControl) -> IcmpTunnelControl {
    match control {
        Negotiate(negotiation) => NegotiateAck(
            ReplyIdNegotiation::acknowledge_key_and_challenge(
                negotiation.reply_id(),
                negotiation.session_key(),
                negotiation.reset_challenge(),
            )
            .expect("scripted peer retains a nonzero reply ID"),
        ),
        ChallengeNegotiate(challenge) => ChallengeAck(challenge),
        GenerationAdvance(advance) => GenerationAdvanceAck(advance),
        other => other,
    }
}
