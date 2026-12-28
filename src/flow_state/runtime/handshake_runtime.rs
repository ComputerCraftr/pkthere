use crate::atomic_core::MonotonicClockV1;
use crate::atomic_core::RevalidatedDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::handshake_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(test)]
use crate::cli::DEFAULT_TIMEOUT_SECS;
use crate::cli::RuntimeConfig;
#[cfg(test)]
use crate::diagnostics::PacketTraceId;
use crate::flow_state::ControlPlaneHandshakeStartOutcomeV1;
use crate::flow_state::FlowTopologyError::OwnershipLost as TopologyOwnershipLost;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
#[cfg(test)]
use crate::flow_state::ReplyIdHandshakeTransitionError::InvalidPhase;
#[cfg(test)]
use crate::flow_state::ReplyIdHandshakeTransitionError::StaleToken;
use crate::flow_state::StagedClientFlowPublicationV1;
#[cfg(test)]
use crate::flow_state::runtime::BufferedPayload;
use crate::flow_state::runtime::Duration;
use crate::flow_state::runtime::FlowAuthorityError;
use crate::flow_state::runtime::FlowMutationError;
#[cfg(test)]
use crate::flow_state::runtime::PayloadEvent;
use crate::flow_state::runtime::ReplyIdHandshakeTransitionError;
use crate::flow_state::runtime::handshake_control_send::ControlSendTerminalEvidenceV1;
#[cfg(test)]
use crate::flow_state::runtime::handshake_control_send::ScriptedControlClockV1;
use crate::flow_state::runtime::{
    ClientFlowTransactionV1, ExpiredReplyIdHandshakeV1, FlowRuntimeStateV1, HandshakeStartV1,
    Instant, ReplyIdControlSendCompletion, ReplyIdHandshakeBegin, ReplyIdHandshakeCommitTokenV1,
    ReplyIdHandshakeInvariantError, SessionId, begin_handshake,
    commit_handshake_manager_and_session, expire_handshake, handshake, lease_due_handshake_control,
    lease_due_handshake_payload, release_unsequenced_handshake_control, rollback_handshake,
};
#[cfg(test)]
use crate::flow_state::runtime::{ReplyIdHandshake, SessionKey};
use crate::flow_state::{PreparedReplyIdHandshakeV1, ReplyIdHandshakeActivationLeaseV1};
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::reserve_control_sequence_control_plane;
use crate::net::payload::ControlPacketProxyV1;
use crate::net::sock_mgr::transaction_lock::ReservationError::OwnershipLost as ReservationOwnershipLost;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use std::mem::ManuallyDrop;

#[cfg(test)]
pub(in crate::net::flow_state) fn bind_worker_publication_for_test(
    mut owner: PostManagerHandshakeV1<'_, '_>,
    state: std::sync::Arc<FlowRuntimeStateV1>,
) -> Result<PendingHandshakeActivationV1, ReplyIdHandshakeTransitionError> {
    if !std::ptr::eq(owner.state, std::sync::Arc::as_ptr(&state)) {
        return Err(StaleToken);
    }
    let activation = owner.activation.take().ok_or(InvalidPhase)?;
    let transition = owner.transition.take().ok_or(InvalidPhase)?;
    transition.cancel_unpublished().map_err(|_| InvalidPhase)?;
    owner.terminal = true;
    Ok(PendingHandshakeActivationV1 {
        state: std::mem::ManuallyDrop::new(state),
        activation: std::mem::ManuallyDrop::new(Some(activation)),
        terminal: false,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyPayloadDisposition {
    Sent,
    FailedRetryable,
    FailedTerminal,
    Reset,
}

impl ReplyPayloadDisposition {
    /// The transaction already applied this disposition. Observing or
    /// discarding the diagnostic copy grants no further lifecycle authority.
    pub(crate) const fn discard_observational(self) {}
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReplyIdHandshakeManagerCommitV1<'flow, 'transaction> {
    state: &'flow FlowRuntimeStateV1,
    transition: ManuallyDrop<Option<ClientFlowTransactionV1<'transaction>>>,
    token: Option<ReplyIdHandshakeCommitTokenV1>,
    terminal: bool,
}

pub(crate) use crate::flow_state::runtime::handshake_runtime_identity::PreparedTxSessionIdentityV1;
pub(in crate::net::flow_state) use crate::flow_state::runtime::handshake_runtime_identity::{
    BoundTxSessionIdentityV1, UpstreamRekeyRequestV1,
};

#[cfg(test)]
pub(crate) struct UpstreamRekeyEventV1<'a> {
    pub(crate) old_session_id: SessionId,
    pub(crate) new_session_id: SessionId,
    pub(crate) expected_ack_destination_id: u16,
    pub(crate) started_s: u64,
    pub(crate) absolute_deadline: Instant,
    pub(crate) event: &'a PayloadEvent<'a>,
    pub(crate) trace: Option<PacketTraceId>,
    pub(crate) received_at: Instant,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct HandshakeCommitAuthorityV1<'state> {
    state: &'state FlowRuntimeStateV1,
    token: Option<ReplyIdHandshakeCommitTokenV1>,
    terminal: bool,
}

#[must_use = "post-manager handshake ownership must publish or roll back"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PostManagerHandshakeV1<'flow, 'transaction> {
    pub(super) state: &'flow FlowRuntimeStateV1,
    pub(super) transition: ManuallyDrop<Option<ClientFlowTransactionV1<'transaction>>>,
    pub(super) activation: ManuallyDrop<Option<ReplyIdHandshakeActivationLeaseV1>>,
    pub(super) terminal: bool,
}

/// The exact post-manager handshake activation retained behind physical worker
/// publication.  The buffered payload cannot become worker-sendable until the
/// consuming publication completion owns both the ACK and retired resources.
#[must_use = "pending handshake activation must complete after worker publication ACK"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PendingHandshakeActivationV1 {
    state: ManuallyDrop<std::sync::Arc<FlowRuntimeStateV1>>,
    activation: ManuallyDrop<Option<ReplyIdHandshakeActivationLeaseV1>>,
    terminal: bool,
}

pub(crate) use crate::flow_state::runtime::handshake_control_send::{
    ControlPlaneReplyIdControlSendOutcomeV1, PreparedReplyIdControlSendV1,
    ReplyIdControlSendCompletionV1, ReplyIdControlSendOutcome,
};
pub(crate) use crate::flow_state::send_transaction_core::ReplyPayloadSendTaskV1;

/// Exact flow destination and backend-produced completion bound before the
/// directional lifecycle mutates.  Completion accepts no caller-selected
/// disposition, timestamp, or lifecycle authority.
#[must_use = "bound reply-ID control completion must terminalize its exact flow owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReplyIdControlSendCompletionV1 {
    completion: ManuallyDrop<Option<ReplyIdControlSendCompletionV1>>,
    armed: bool,
}

#[must_use = "control-send completion resolution must be consumed"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ReplyIdControlSendCompletionResolutionV1 {
    result: Result<ControlPlaneReplyIdControlSendOutcomeV1, FailedReplyIdControlSendCompletionV1>,
}

#[must_use = "failed control-send completion must retain its exact backend owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct FailedReplyIdControlSendCompletionV1 {
    owner: BoundReplyIdControlSendCompletionV1,
}

impl ReplyIdControlSendCompletionResolutionV1 {
    pub(crate) fn into_result(
        self,
    ) -> Result<ControlPlaneReplyIdControlSendOutcomeV1, ReplyIdHandshakeInvariantError> {
        self.result
            .map_err(FailedReplyIdControlSendCompletionV1::terminalize_retained)
    }
}

impl FailedReplyIdControlSendCompletionV1 {
    fn terminalize_retained(mut self) -> ReplyIdHandshakeInvariantError {
        self.owner.armed = false;
        ReplyIdHandshakeInvariantError
    }
}

impl BoundReplyIdControlSendCompletionV1 {
    pub(crate) fn complete(mut self) -> ReplyIdControlSendCompletionResolutionV1 {
        let completion = self.completion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound reply-ID control completion lost its backend result",
            )
        });
        self.armed = false;
        let transaction = completion.into_terminal_transaction().unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "reply-ID control completion could not terminalize its exact transaction",
            )
        });
        let expected_ack_destination_id = transaction.expected_ack_destination_id();
        let session_id = transaction.session_id();
        let sequence = transaction.sequence();
        let (authority, terminalized) = transaction
            .terminalize()
            .map(|terminal| terminal.into_parts())
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "reply-ID control completion violated its exact handshake lifecycle",
                )
            });
        let state = authority.state().unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "reply-ID control completion lost its exact flow authority",
            )
        });
        let (result, terminal) = terminalized.into_parts();
        let deferred = if matches!(
            result,
            ReplyIdControlSendCompletion::Stale | ReplyIdControlSendCompletion::ResetWon
        ) {
            None
        } else {
            state.complete_deferred_upstream_control_response_inner(session_id, sequence, terminal)
        };
        state.invalidate_maintenance_schedule();
        ReplyIdControlSendCompletionResolutionV1 {
            result: Ok(ControlPlaneReplyIdControlSendOutcomeV1 {
                authority,
                outcome: ReplyIdControlSendOutcome {
                    completion: result,
                    deferred,
                },
                expected_ack_destination_id,
            }),
        }
    }
}

impl Drop for BoundReplyIdControlSendCompletionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-runtime-boundreplyidcontrolsendcompletion-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(20));
        }
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) fn execute_handshake_start_control_plane(
        &self,
        transition: ClientFlowTransactionV1<'static>,
        payload: ControlPacketProxyV1,
        negotiation: ReplyIdNegotiation,
        cfg: &RuntimeConfig,
    ) -> Result<ControlPlaneHandshakeStartOutcomeV1, super::FlowAuthorityError> {
        let session = negotiation.session_key().session_id();
        let mut payload = Some(payload);
        let received_at = payload
            .as_ref()
            .ok_or(FlowAuthorityError::Topology(TopologyOwnershipLost))?
            .received_at();
        let absolute_deadline =
            match received_at.checked_add(Duration::from_secs(cfg.icmp_handshake_timeout_secs)) {
                Some(deadline) => deadline,
                None => {
                    let owned = payload
                        .take()
                        .ok_or(FlowAuthorityError::Topology(TopologyOwnershipLost))?;
                    owned.finish();
                    transition.cancel_unpublished()?;
                    return Err(FlowAuthorityError::Reservation(ReservationOwnershipLost));
                }
            };
        let prepared = PreparedReplyIdHandshakeV1::new(
            negotiation.reply_id(),
            negotiation.session_key(),
            self.control_plane_elapsed_seconds(received_at),
            absolute_deadline,
        );
        if transition.ownership_id() != self.ownership_id() {
            let owned = payload
                .take()
                .ok_or(FlowAuthorityError::Topology(TopologyOwnershipLost))?;
            owned.finish();
            transition.cancel_unpublished()?;
            return Err(FlowAuthorityError::Topology(TopologyOwnershipLost));
        }
        let result = self.begin_upstream_reply_id_handshake_with_owned_payload_under(
            &transition,
            prepared,
            &mut payload,
        );
        let release = transition.cancel_unpublished();
        match (result, release) {
            (Ok(outcome), Ok(())) => {
                let sequence_publication = matches!(outcome, ReplyIdHandshakeBegin::Started { .. })
                    .then_some(PreparedControlSessionInstallationV1 { session });
                if sequence_publication.is_none() {
                    let rejected = payload
                        .take()
                        .ok_or(FlowAuthorityError::Reservation(ReservationOwnershipLost))?;
                    rejected.finish();
                }
                Ok(ControlPlaneHandshakeStartOutcomeV1 {
                    sequence_publication,
                })
            }
            (Err(error), _) | (_, Err(error)) => {
                if let Some(rejected) = payload.take() {
                    rejected.finish();
                }
                Err(error)
            }
        }
    }

    /// Leases, allocates, and publishes one due control sequence entirely
    /// under the control-plane Tx owner before transferring immutable send
    /// work to a serving worker.
    pub(crate) fn prepare_due_reply_id_control_send_control_plane(
        &self,
        sequence_capability: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<Option<PreparedReplyIdControlSendV1>, ReplyIdHandshakeInvariantError> {
        self.prepare_due_reply_id_control_send_with_clock(
            sequence_capability,
            &SystemMonotonicClockV1,
        )
    }

    fn prepare_due_reply_id_control_send_with_clock<Clock>(
        &self,
        sequence_capability: &WorkerIcmpSequenceCapabilityV1,
        clock: &Clock,
    ) -> Result<Option<PreparedReplyIdControlSendV1>, ReplyIdHandshakeInvariantError>
    where
        Clock: MonotonicClockV1<Instant = Instant, Duration = Duration>,
    {
        let now = clock.sample();
        let Some(lease) = lease_due_handshake_control(&self.session_pool_tx, now)? else {
            return Ok(None);
        };
        let lease = ReplyIdControlCompletionAuthorityV1::mint(self).bind_unsequenced(lease);
        let session_id = lease.session_id();
        let sequence = match reserve_control_sequence_control_plane(sequence_capability, session_id)
        {
            Ok(sequence) => sequence,
            Err(_) => {
                release_unsequenced_handshake_control(lease)?;
                self.invalidate_maintenance_schedule();
                return Ok(None);
            }
        };
        let recorded = handshake::record_handshake_control_sequence(lease, sequence.sequence())?;
        let sequenced = match recorded {
            handshake::HandshakeControlSequenceAttemptV1::Resolved(
                handshake::BoundReplyIdControlSequenceRecordV1::Recorded(sequenced),
            ) => sequenced,
            handshake::HandshakeControlSequenceAttemptV1::Resolved(
                handshake::BoundReplyIdControlSequenceRecordV1::HandshakeAdvanced
                | handshake::BoundReplyIdControlSequenceRecordV1::ResetWon,
            ) => {
                sequence.cancel();
                return Ok(None);
            }
            handshake::HandshakeControlSequenceAttemptV1::Contended(lease) => {
                sequence.cancel();
                release_unsequenced_handshake_control(lease)?;
                self.invalidate_maintenance_schedule();
                return Ok(None);
            }
        };
        let published = sequence
            .commit()
            .map_err(|_| ReplyIdHandshakeInvariantError)?;
        if published.session_id() != sequenced.session_id()
            || published.sequence() != sequenced.sequence()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let (completion_authority, sequenced) = sequenced.into_parts();
        Ok(Some(PreparedReplyIdControlSendV1 {
            flow_owner: self.ownership_id(),
            completion_authority: std::mem::ManuallyDrop::new(Some(completion_authority)),
            lease: std::mem::ManuallyDrop::new(Some(sequenced)),
        }))
    }

    #[cfg(test)]
    pub(crate) fn prepare_due_reply_id_control_send_for_scripted_transport(
        &self,
        sequence_capability: &WorkerIcmpSequenceCapabilityV1,
        clock: &ScriptedControlClockV1,
    ) -> Result<Option<PreparedReplyIdControlSendV1>, ReplyIdHandshakeInvariantError> {
        self.prepare_due_reply_id_control_send_with_clock(sequence_capability, clock)
    }
}

impl ReplyIdControlSendCompletionV1 {
    pub(crate) fn bind_exact_owner(self) -> BoundReplyIdControlSendCompletionV1 {
        BoundReplyIdControlSendCompletionV1 {
            completion: ManuallyDrop::new(Some(self)),
            armed: true,
        }
    }
}

impl FlowRuntimeStateV1 {
    #[inline]
    #[cfg(test)]
    pub fn upstream_reply_id_acked(&self) -> bool {
        let sessions = lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
        let acked = matches!(
            sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::Sending { .. }
                | ReplyIdHandshake::AckedRetryable { .. }
                | ReplyIdHandshake::Acked { .. }
        );
        sessions.terminal_release();
        acked
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn upstream_session_id(&self) -> Option<SessionId> {
        let sessions = lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
        let session = sessions.active.transmit;
        sessions.terminal_release();
        session
    }

    pub(crate) fn use_reflected_upstream_session_for_debug_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<(), super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_tx, "flow session");
        let changed = sessions.reflect_receive_session_for_debug();
        sessions.terminal_release();
        if changed {
            self.invalidate_flow_authority_under(transition)?;
        }
        Ok(())
    }

    #[inline]
    #[cfg(test)]
    #[doc = "pkthere-authority-operation|transition-only"]
    pub fn begin_upstream_reply_id_handshake(
        &self,
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        payload: BufferedPayload,
    ) -> ReplyIdHandshakeBegin {
        let session_id = SessionId::new(instance)
            .expect("reply-ID handshake instance must be a nonzero session ID");
        let absolute_deadline = payload.received_at() + Duration::from_secs(DEFAULT_TIMEOUT_SECS);
        self.begin_upstream_reply_id_handshake_with_key(
            expected_ack_destination_id,
            SessionKey::initial(session_id)
                .expect("test handshake session reserves a response identity"),
            started_s,
            absolute_deadline,
            payload,
        )
    }

    #[cfg(test)]
    pub(crate) fn begin_upstream_reply_id_handshake_with_key(
        &self,
        expected_ack_destination_id: u16,
        session_key: SessionKey,
        started_s: u64,
        absolute_deadline: Instant,
        payload: BufferedPayload,
    ) -> ReplyIdHandshakeBegin {
        let payload = ControlPacketProxyV1::from_test_payload(payload, session_key.session_id());
        let trigger_trace = payload.trace();
        let started_at = payload.received_at();
        let mut payload = Some(payload);
        let result = begin_handshake(
            &self.session_pool_tx,
            HandshakeStartV1 {
                expected_ack_destination_id,
                session_key,
                started_s,
                absolute_deadline,
                trigger_trace,
                started_at,
            },
            &mut payload,
        );
        self.invalidate_maintenance_schedule();
        result
    }

    pub(crate) fn begin_upstream_reply_id_handshake_with_owned_payload_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        prepared: PreparedReplyIdHandshakeV1,
        payload: &mut Option<ControlPacketProxyV1>,
    ) -> Result<ReplyIdHandshakeBegin, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let Some(buffered) = payload.as_ref() else {
            return Err(FlowAuthorityError::Reservation(ReservationOwnershipLost));
        };
        let trigger_trace = buffered.trace();
        let PreparedReplyIdHandshakeV1 {
            expected_ack_destination_id,
            session_key,
            started_s,
            absolute_deadline,
        } = prepared;
        let result = begin_handshake(
            &self.session_pool_tx,
            HandshakeStartV1 {
                expected_ack_destination_id,
                session_key,
                started_s,
                absolute_deadline,
                trigger_trace,
                started_at: buffered.received_at(),
            },
            payload,
        );
        if matches!(result, ReplyIdHandshakeBegin::Started { .. }) {
            self.invalidate_flow_authority_under(transition)?;
        }
        self.invalidate_maintenance_schedule();
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn begin_upstream_rekey_from_event(
        &self,
        event: UpstreamRekeyEventV1<'_>,
    ) -> Result<ReplyIdHandshakeBegin, super::FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let UpstreamRekeyEventV1 {
            old_session_id,
            new_session_id,
            expected_ack_destination_id,
            started_s,
            absolute_deadline,
            event,
            trace,
            received_at,
        } = event;
        self.begin_upstream_rekey(
            old_session_id,
            new_session_id,
            expected_ack_destination_id,
            started_s,
            absolute_deadline,
            BufferedPayload::from_event_at(event, trace, received_at),
        )
    }

    #[cfg(test)]
    #[doc = "pkthere-authority-operation|transition-only"]
    pub(crate) fn begin_upstream_rekey(
        &self,
        old_session_id: SessionId,
        new_session_id: SessionId,
        expected_ack_destination_id: u16,
        started_s: u64,
        absolute_deadline: Instant,
        payload: BufferedPayload,
    ) -> Result<ReplyIdHandshakeBegin, super::FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let payload = ControlPacketProxyV1::from_test_payload(payload, new_session_id);
        let transition = self
            .try_reserve_client_flow()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        UpstreamRekeyRequestV1::new(
            old_session_id,
            PreparedTxSessionIdentityV1::prepared_for_test(
                old_session_id,
                SessionKey::for_tests_with(new_session_id, 0),
            )
            .bind_owner(old_session_id)
            .expect("test rekey identity is bound"),
            expected_ack_destination_id,
            started_s,
            absolute_deadline,
            payload,
        )
        .bind_execution(transition)
        .execute()
    }

    fn complete_deferred_upstream_control_response_inner(
        &self,
        session_id: SessionId,
        sequence: u16,
        terminal: ControlSendTerminalEvidenceV1,
    ) -> Option<super::DeferredPeerControl> {
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_tx, "flow session");
        let result = (|| {
            let index = sessions
                .recovery
                .upstream_deferred_peer_controls
                .iter()
                .position(|deferred| {
                    matches!(
                        deferred,
                        super::DeferredPeerControl::ResetRequired { control, .. }
                            if control.rejected_session() == session_id
                                && control.rejected_sequence() == sequence
                    )
                })?;
            let deferred = sessions
                .recovery
                .upstream_deferred_peer_controls
                .remove(index)?;
            terminal.was_submitted().then_some(deferred)
        })();
        sessions.terminal_release();
        result
    }

    #[inline]
    pub(crate) fn own_upstream_reply_id_handshake_commit(
        &self,
        token: ReplyIdHandshakeCommitTokenV1,
    ) -> HandshakeCommitAuthorityV1<'_> {
        HandshakeCommitAuthorityV1 {
            state: self,
            token: Some(token),
            terminal: false,
        }
    }

    #[inline]
    pub(crate) fn take_due_upstream_reply_payload_send_control_plane(
        &self,
        now: Instant,
    ) -> Option<ReplyPayloadSendTaskV1> {
        lease_due_handshake_payload(&self.session_pool_tx, now).map(|lease| {
            let lease = ReplyIdControlCompletionAuthorityV1::mint(self).bind_payload(lease);
            lease.into_reply_task()
        })
    }
}

impl<'state> HandshakeCommitAuthorityV1<'state> {
    pub(crate) fn enter_manager_phase<'transaction>(
        mut self,
        transition: ClientFlowTransactionV1<'transaction>,
    ) -> ReplyIdHandshakeManagerCommitV1<'state, 'transaction> {
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("handshake commit authority lost its token")
        });
        self.terminal = true;
        ReplyIdHandshakeManagerCommitV1 {
            state: self.state,
            transition: ManuallyDrop::new(Some(transition)),
            token: Some(token),
            terminal: false,
        }
    }

    pub(crate) fn rollback(
        mut self,
    ) -> Result<super::HandshakeRollbackOutcome, super::ReplyIdHandshakeTransitionError> {
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("handshake commit authority lost its token")
        });
        let result = rollback_handshake(&self.state.session_pool_tx, token);
        self.terminal = true;
        result
    }
}

impl Drop for HandshakeCommitAuthorityV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-runtime-handshakecommitauthority-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(7));
        }
    }
}

impl<'flow, 'transaction> ReplyIdHandshakeManagerCommitV1<'flow, 'transaction> {
    pub(crate) fn commit(
        mut self,
    ) -> Result<
        PostManagerHandshakeV1<'flow, 'transaction>,
        super::FlowMutationError<super::ReplyIdHandshakeTransitionError>,
    > {
        let mut transition = ManuallyDrop::new(self.transition.take());
        let Some(transition_ref) = transition.as_ref() else {
            self.terminal = true;
            return Err(FlowMutationError::Authority(FlowAuthorityError::Topology(
                TopologyOwnershipLost,
            )));
        };
        if let Err(error) = transition_ref.assert_current() {
            if let Some(transition) = transition.take() {
                transition.abandon_fatally();
            }
            self.terminal = true;
            return Err(FlowMutationError::Authority(FlowAuthorityError::from(
                error,
            )));
        }
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("manager handshake commit lost its exact ACK token")
        });
        let activation =
            match commit_handshake_manager_and_session(&self.state.session_pool_tx, token) {
                Ok(activation) => activation,
                Err(error) => {
                    if let Some(transition) = transition.take() {
                        transition.abandon_fatally();
                    }
                    self.terminal = true;
                    return Err(FlowMutationError::Operation(error));
                }
            };
        if let Err(error) = self.state.invalidate_flow_authority_under(transition_ref) {
            activation.abandon_fatally();
            if let Some(transition) = transition.take() {
                transition.abandon_fatally();
            }
            self.terminal = true;
            return Err(FlowMutationError::Authority(error));
        }
        let post_manager = PostManagerHandshakeV1 {
            state: self.state,
            transition: ManuallyDrop::new(transition.take()),
            activation: ManuallyDrop::new(Some(activation)),
            terminal: false,
        };
        self.terminal = true;
        Ok(post_manager)
    }
}

impl Drop for ReplyIdHandshakeManagerCommitV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-runtime-replyidhandshakemanagercommit-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

impl<'flow, 'transaction> PostManagerHandshakeV1<'flow, 'transaction> {
    pub(crate) fn flow_transaction(&self) -> &ClientFlowTransactionV1<'transaction> {
        self.transition.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "post-manager handshake lost its exact flow transaction",
            )
        })
    }

    pub(crate) fn into_staged_metadata_worker_publication(
        mut self,
        state: std::sync::Arc<FlowRuntimeStateV1>,
    ) -> Result<
        (
            StagedClientFlowPublicationV1<'transaction>,
            PendingHandshakeActivationV1,
        ),
        super::FlowAuthorityError,
    > {
        if !std::ptr::eq(self.state, std::sync::Arc::as_ptr(&state)) {
            return Err(FlowAuthorityError::Topology(TopologyOwnershipLost));
        }
        let transition = self
            .transition
            .take()
            .ok_or(FlowAuthorityError::Topology(TopologyOwnershipLost))?;
        let activation = self
            .activation
            .take()
            .ok_or(FlowAuthorityError::Topology(TopologyOwnershipLost))?;
        let publication = transition.into_staged_metadata_worker_publication()?;
        self.terminal = true;
        Ok((
            publication,
            PendingHandshakeActivationV1 {
                state: ManuallyDrop::new(state),
                activation: ManuallyDrop::new(Some(activation)),
                terminal: false,
            },
        ))
    }
}

impl PendingHandshakeActivationV1 {
    pub(crate) fn complete_after_worker_ack(
        mut self,
    ) -> Result<(), super::ReplyIdHandshakeTransitionError> {
        let activation = self
            .activation
            .take()
            .ok_or(ReplyIdHandshakeTransitionError::InvalidPhase)?;
        let result = handshake::defer_handshake_activation_to_worker(
            &self.state.session_pool_tx,
            activation,
        );
        if result.is_ok() {
            self.state.invalidate_maintenance_schedule();
        }
        self.terminal = true;
        // SAFETY: normal completion has consumed the activation and disarmed
        // abandonment before releasing the sole retained Arc anchor.
        unsafe { ManuallyDrop::drop(&mut self.state) };
        result
    }
}

impl Drop for PendingHandshakeActivationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-runtime-pendinghandshakeactivation-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(8));
            self.terminal = true;
        }
    }
}

impl Drop for PostManagerHandshakeV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-runtime-postmanagerhandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(3));
            self.terminal = true;
        }
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) fn expire_reply_id_handshake_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        deadline: &RevalidatedDeadlineV1<Instant>,
    ) -> Result<Option<ExpiredReplyIdHandshakeV1>, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let sessions = lock_authority_or_shutdown(&self.sessions, "flow session");
        let peer_flow = sessions.authority.client_flow;
        sessions.terminal_release();
        let expired = expire_handshake(
            &self.session_pool_tx,
            &self.control_observations,
            self.flow_epoch(),
            peer_flow,
            deadline.sampled_at(),
        );
        if expired.is_some() {
            self.invalidate_flow_authority_under(transition)?;
        }
        Ok(expired)
    }
}
