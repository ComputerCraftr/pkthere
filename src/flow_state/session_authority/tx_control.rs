#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::OwnedTxPoolControlObservationV1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::UpstreamRecoveryRequest;
use crate::flow_state::UpstreamSessionRecovery;
use crate::flow_state::handshake::commit_core::CommittingHandshakeV1;
use crate::flow_state::session_authority::state::PendingReadyPublicationV1;
use crate::flow_state::session_authority::state::ReserveCandidateRestartEvidenceV1;
use crate::flow_state::session_authority::state::RetiredReserveCandidateV1;
use crate::flow_state::session_pool::evidence::rollover_challenge_is_in_flight;
use crate::flow_state::session_pool::evidence::rollover_challenge_matches;
use crate::flow_state::{
    DeferredPeerControl, FlowRuntimeStateV1, ReplyIdHandshake, ReplyIdHandshakeAck,
    ReplyIdHandshakeAckIgnored, ReplyIdHandshakeCommitTokenV1, ReplyIdHandshakeInvariantError,
    SessionKey, SessionPoolTxLifecycleV1,
};
use crate::net::framing_shim::ChallengeControl;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvanceAck;
use crate::net::framing_shim::IcmpTunnelControl::ResetRequired as ResetRequiredControl;
use crate::net::framing_shim::RejectedFrameEvidence::Negotiate as NegotiateEvidence;
use crate::net::framing_shim::RejectedFrameKind::Negotiate as NegotiateKind;
use crate::net::framing_shim::ResetRequired;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use std::io;
use std::time::{Duration, Instant};

pub(super) fn fixed_tx_control_error() -> io::Error {
    io::Error::from(io::ErrorKind::Other)
}

#[cfg(all(test, miri))]
mod tx_control_miri_tests {
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::flow_state::session_authority::PendingReadyPublicationV1;
    use crate::net::framing_shim::{SessionId, SessionKey};
    use crate::runtime_support::lock_authority_or_shutdown;
    use std::time::{Duration, Instant};

    fn stage(state: &FlowRuntimeStateV1, ordinal: u32) {
        let session =
            SessionId::new(u64::from(200 + ordinal)).expect("nonzero Miri session identity");
        let now = Instant::now();
        let mut owner = lock_authority_or_shutdown(
            &state.session_pool_tx,
            "Miri ready-publication transfer fixture",
        );
        let permit = owner
            .pool
            .reserve_candidate_permit
            .take()
            .expect("fixture owns the candidate permit");
        assert!(
            owner
                .pool
                .pending_ready_publication
                .replace(PendingReadyPublicationV1 {
                    permit,
                    session_key: SessionKey::for_tests_with(session, ordinal),
                    started_at: now,
                    publication_deadline: now + Duration::from_secs(3_600),
                })
                .is_none()
        );
        owner.terminal_release();
    }

    #[test]
    #[doc = "pkthere-miri|Ready-session insertion transfers the compact session owner exactly once on success and rejection"]
    fn ready_session_insertion_transfers_each_owner_exactly_once() {
        let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1);
        for ordinal in [1, 2] {
            stage(&state, ordinal);
            state
                .reserve_client_flow()
                .publish_admission_snapshot_and_cancel()
                .expect("consume exact compact ready owner");
        }
        stage(&state, 3);
        assert!(
            state
                .reserve_client_flow()
                .publish_admission_snapshot_and_cancel()
                .is_err(),
            "the full preallocated pool must reject the consumed extra owner"
        );
        let snapshot = state.session_pool_snapshot();
        assert_eq!(snapshot.pool.transmit_ready, 2);
        assert_eq!(snapshot.metrics.ready_publications, 2);
    }
}

impl OwnedTxPoolControlObservationV1 {
    /// Executes the complete Tx-pool observation and any required recovery on
    /// the control-plane owner. The receive worker has already relinquished
    /// its observation lane and cannot choose the resulting disposition.
    pub(crate) fn execute_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        sequences: &WorkerIcmpSequenceCapabilityV1,
        identity_authority: &mut ControlPlaneTxIdentityAuthorityV1,
        cfg: &RuntimeConfig,
    ) -> io::Result<Option<PreparedControlSessionInstallationV1>> {
        let (observed_flow_epoch, icmp, observed_at, expected_ack_destination) = self.parts();
        if observed_flow_epoch != state.flow_epoch() {
            return Ok(None);
        }
        let candidate_deadline = observed_at + Duration::from_secs(cfg.icmp_handshake_timeout_secs);
        match icmp.control() {
            Some(GenerationAdvanceAck(advance)) => {
                let mut owner = lock_authority_or_shutdown(
                    &state.session_pool_tx,
                    "control-plane transmit session generation acknowledgement",
                );
                let accepted = owner.accept_generation_advance_ack(
                    advance,
                    icmp.seq(),
                    observed_at,
                    candidate_deadline,
                );
                owner.terminal_release();
                let accepted = accepted.map_err(|_| fixed_tx_control_error())?;
                if !accepted {
                    return Ok(None);
                }
            }
            Some(ResetRequiredControl(reset)) => {
                let expected = expected_ack_destination.ok_or_else(fixed_tx_control_error)?;
                let expected_id = expected.id();
                let accepted = execute_rollover_challenge(
                    state,
                    reset,
                    expected_id,
                    observed_at,
                    candidate_deadline,
                )?;
                if !accepted {
                    let identity =
                        identity_authority.mint_bound_replacement(reset.rejected_session())?;
                    let transition = state
                        .try_reserve_client_flow()
                        .map_err(|_| fixed_tx_control_error())?;
                    let recovery = UpstreamRecoveryRequest::new(
                        sequences,
                        reset,
                        expected_id,
                        observed_at,
                        candidate_deadline,
                        state.control_plane_elapsed_seconds(observed_at),
                        identity,
                    )
                    .map_err(|_| fixed_tx_control_error())?
                    .bind_execution(transition)
                    .execute();
                    let recovery = match recovery {
                        Ok(recovery) => recovery,
                        Err(_) => {
                            return Err(fixed_tx_control_error());
                        }
                    };
                    if let UpstreamSessionRecovery::Recovered {
                        sequence_publication,
                        ..
                    } = recovery
                    {
                        state.invalidate_maintenance_schedule();
                        return Ok(sequence_publication);
                    }
                }
            }
            _ => {
                return Err(fixed_tx_control_error());
            }
        }
        state.invalidate_maintenance_schedule();
        Ok(None)
    }
}

impl DeferredPeerControl {
    pub(in crate::net::flow_state) fn execute_completed_send_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        expected_ack_destination_id: u16,
        cfg: &RuntimeConfig,
    ) -> io::Result<()> {
        let Self::ResetRequired {
            control,
            observed_at,
        } = self
        else {
            return Err(fixed_tx_control_error());
        };
        let accepted = execute_rollover_challenge(
            state,
            control,
            expected_ack_destination_id,
            observed_at,
            observed_at + Duration::from_secs(cfg.icmp_handshake_timeout_secs),
        )?;
        if !accepted {
            return Err(fixed_tx_control_error());
        }
        Ok(())
    }
}

fn execute_rollover_challenge(
    state: &FlowRuntimeStateV1,
    reset: ResetRequired,
    expected_ack_destination_id: u16,
    now: Instant,
    candidate_deadline: Instant,
) -> io::Result<bool> {
    if reset.rejected_kind() != NegotiateKind {
        return Ok(false);
    }
    {
        let mut owner = lock_authority_or_shutdown(
            &state.session_pool_tx,
            "transmit session pool challenge inspection",
        );
        if !rollover_challenge_matches(&owner, reset, expected_ack_destination_id, now) {
            owner.terminal_release();
            return Ok(false);
        }
        if rollover_challenge_is_in_flight(&owner, reset, expected_ack_destination_id, now) {
            let deferred = owner.defer_peer_control(DeferredPeerControl::ResetRequired {
                control: reset,
                observed_at: now,
            });
            owner.terminal_release();
            return Ok(deferred);
        }
        owner.terminal_release();
    }

    // Random session-key construction may allocate or call the OS. It occurs
    // outside the Tx authority, followed by exact revalidation under that
    // authority before any mutation.
    let replacement = SessionKey::fresh_initial()?;
    let mut owner = lock_authority_or_shutdown(
        &state.session_pool_tx,
        "transmit session pool challenge commit",
    );
    let committed = owner.commit_rollover_challenge(
        reset,
        expected_ack_destination_id,
        now,
        candidate_deadline,
        replacement,
    );
    owner.terminal_release();
    committed
}

#[must_use = "bound ready-session insertion must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReadySessionInsertionV1<'owner> {
    owner: Option<&'owner mut SessionPoolTxLifecycleV1>,
    candidate: std::mem::ManuallyDrop<Option<RetiredReserveCandidateV1>>,
    #[cfg(test)]
    retention_probe: Option<std::mem::ManuallyDrop<std::sync::Arc<()>>>,
}

/// Preparation is not insertion or publication: this carries no timestamp.
/// Its matching pool retains the candidate permit until outer flow finality.
#[must_use = "ready insertion must be consumed into its acknowledgement"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct ReadySessionPreparedV1<'pool> {
    owner: &'pool mut SessionPoolTxLifecycleV1,
    expected_ack_destination_id: u16,
    session_key: SessionKey,
}

impl ReadySessionPreparedV1<'_> {
    fn into_acknowledgement(self, trigger_trace: Option<PacketTraceId>) -> ReplyIdHandshakeAck {
        let Self {
            owner,
            expected_ack_destination_id,
            session_key,
        } = self;
        if !owner
            .pool
            .pending_ready_publication
            .as_ref()
            .is_some_and(|pending| pending.session_key == session_key)
        {
            fatal_invariant_or_shutdown_static(
                "ready insertion lost its exact pending publication",
            );
        }
        ReplyIdHandshakeAck::ReserveReady {
            instance: session_key.session_id().get(),
            expected_ack_destination_id,
            trigger_trace,
        }
    }
}

impl<'owner> BoundReadySessionInsertionV1<'owner> {
    #[doc = "pkthere-allocation-owner|allocation-hot-flow-state-session-authority-boundreadysessioninsertion-execute|hot"]
    pub(super) fn execute(
        mut self,
    ) -> Result<ReadySessionPreparedV1<'owner>, ReplyIdHandshakeInvariantError> {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound ready-session insertion lost its exact pool owner",
            )
        });
        let candidate = self.candidate.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound ready-session insertion lost its exact reserve candidate",
            )
        });
        let RetiredReserveCandidateV1 {
            expected_ack_destination_id,
            session_key,
            started_at,
            publication_deadline,
        } = candidate;
        let ready_count = owner.pool.upstream_ready_sessions.len();
        if ready_count >= owner.pool.ready_session_target
            || ready_count >= owner.pool.upstream_ready_sessions.capacity()
            || owner.pool.pending_ready_publication.is_some()
            || owner.pool.reserve_candidate_permit.is_none()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let permit = owner
            .pool
            .reserve_candidate_permit
            .take()
            .ok_or(ReplyIdHandshakeInvariantError)?;
        if owner
            .pool
            .pending_ready_publication
            .replace(PendingReadyPublicationV1 {
                permit,
                session_key,
                started_at,
                publication_deadline,
            })
            .is_some()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(ReadySessionPreparedV1 {
            owner,
            expected_ack_destination_id,
            session_key,
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl BoundReadySessionInsertionV1<'static> {
    pub(super) fn retained_only_for_allocation_test(probe: std::sync::Arc<()>) -> Self {
        Self {
            owner: None,
            candidate: std::mem::ManuallyDrop::new(None),
            retention_probe: Some(std::mem::ManuallyDrop::new(probe)),
        }
    }
}

impl Drop for BoundReadySessionInsertionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-tx-control-boundreadysessioninsertion-drop|drop"]
    fn drop(&mut self) {
        let armed = self.candidate.is_some();
        #[cfg(test)]
        let armed = armed || self.retention_probe.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(24));
        }
    }
}

impl SessionPoolTxLifecycleV1 {
    /// Move the exact candidate into the closed flow transaction without
    /// inserting it into the consumer-visible ready queue. Only that
    /// transaction can publish it after topology and FIFO finality.
    pub(in crate::net::flow_state) fn take_pending_ready_publication(
        &mut self,
    ) -> Result<Option<PendingReadyPublicationV1>, ReplyIdHandshakeInvariantError> {
        let Some(pending) = self.pool.pending_ready_publication.as_ref() else {
            return Ok(None);
        };
        let ready_count = self.pool.upstream_ready_sessions.len();
        if ready_count >= self.pool.ready_session_target
            || ready_count >= self.pool.upstream_ready_sessions.capacity()
            || Instant::now() > pending.publication_deadline
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        Ok(self.pool.pending_ready_publication.take())
    }

    pub(super) fn bind_ready_publication(
        &mut self,
        candidate: RetiredReserveCandidateV1,
    ) -> BoundReadySessionInsertionV1<'_> {
        BoundReadySessionInsertionV1 {
            owner: Some(self),
            candidate: std::mem::ManuallyDrop::new(Some(candidate)),
            #[cfg(test)]
            retention_probe: None,
        }
    }

    fn acknowledge_reserve_handshake(
        &mut self,
        observed_ack_destination_id: u16,
        observed_key: SessionKey,
        observed_sequence: u16,
        observed_challenge: Option<ChallengeControl>,
        observed_at: Instant,
        trigger_trace: Option<PacketTraceId>,
    ) -> Option<ReplyIdHandshakeAck> {
        let owner = self.pool.upstream_reserve_handshake.as_ref()?;
        if owner.candidate.session_key != observed_key {
            return None;
        }
        let candidate = &owner.candidate;
        let observed_instance = observed_key.session_id().get();
        if candidate.expected_ack_destination_id != observed_ack_destination_id {
            return Some(ReplyIdHandshakeAck::Ignored(
                ReplyIdHandshakeAckIgnored::WrongDestinationId {
                    expected_ack_destination_id: candidate.expected_ack_destination_id,
                    buffered_trace: None,
                    trigger_trace,
                },
            ));
        }
        if candidate.challenge != observed_challenge {
            return Some(ReplyIdHandshakeAck::Ignored(
                ReplyIdHandshakeAckIgnored::WrongInstance {
                    expected_instance: candidate.session_key.session_id().get(),
                    observed_instance,
                    buffered_trace: None,
                    trigger_trace,
                },
            ));
        }
        let publication_deadline = owner.publication_deadline;
        if observed_at >= candidate.control.deadline() || Instant::now() >= publication_deadline {
            return Some(ReplyIdHandshakeAck::Ignored(
                ReplyIdHandshakeAckIgnored::Expired {
                    buffered_trace: None,
                    trigger_trace,
                },
            ));
        }
        let acknowledged = self
            .pool
            .upstream_reserve_handshake
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "matched reserve acknowledgement lost its mutable candidate owner",
                )
            })
            .candidate
            .control
            .accept_acknowledged_sequence_with_ledger(
                observed_sequence,
                &mut self.acknowledged_leases,
                self.control.control_lease_epoch,
            )
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "reserve-session acknowledgement found invalid control-send ownership",
                )
            });
        if !acknowledged {
            return Some(ReplyIdHandshakeAck::Ignored(
                ReplyIdHandshakeAckIgnored::UnsentSequence {
                    observed_sequence,
                    buffered_trace: None,
                    trigger_trace,
                },
            ));
        }
        if Instant::now() >= publication_deadline {
            return Some(ReplyIdHandshakeAck::Ignored(
                ReplyIdHandshakeAckIgnored::Expired {
                    buffered_trace: None,
                    trigger_trace,
                },
            ));
        }
        let candidate = self
            .pool
            .begin_reserve_candidate_terminal()
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "reserve acknowledgement lost its unique candidate permit",
                )
            })
            .retire();
        let publication = self
            .bind_ready_publication(candidate)
            .execute()
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "reserve acknowledgement exceeded its preallocated ready-session target",
                )
            });
        Some(publication.into_acknowledgement(trigger_trace))
    }

    pub(in crate::net::flow_state) fn acknowledge_handshake_control(
        &mut self,
        observed_ack_destination_id: u16,
        observed_key: SessionKey,
        observed_sequence: u16,
        observed_challenge: Option<ChallengeControl>,
        observed_at: Instant,
        trigger_trace: Option<PacketTraceId>,
    ) -> ReplyIdHandshakeAck {
        let observed_instance = observed_key.session_id().get();
        if let Some(reserve_ack) = self.acknowledge_reserve_handshake(
            observed_ack_destination_id,
            observed_key,
            observed_sequence,
            observed_challenge,
            observed_at,
            trigger_trace,
        ) {
            return reserve_ack;
        }
        if self
            .pool
            .upstream_ready_sessions
            .iter()
            .any(|session| session.session_key == observed_key)
        {
            return ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::AlreadyAcked {
                trigger_trace,
            });
        }
        let expected_pending_key = self.control.upstream_pending_key;
        let expected_pending_challenge = self.control.upstream_pending_challenge;
        if let ReplyIdHandshake::Pending {
            expected_ack_destination_id,
            instance,
            absolute_deadline,
            payload,
            ..
        } = &self.control.upstream_reply_id_handshake
            && *expected_ack_destination_id == observed_ack_destination_id
            && *instance == observed_instance
            && expected_pending_key == Some(observed_key)
            && expected_pending_challenge == observed_challenge
            && observed_at >= *absolute_deadline
        {
            return ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::Expired {
                buffered_trace: payload.trace(),
                trigger_trace,
            });
        }
        let flow_lease_epoch = self.control.control_lease_epoch;
        let guard = &mut self.control.upstream_reply_id_handshake;
        let acknowledgement_accepted = match guard {
            ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                control,
                ..
            } if *expected_ack_destination_id == observed_ack_destination_id
                && *instance == observed_instance
                && expected_pending_key == Some(observed_key)
                && expected_pending_challenge == observed_challenge =>
            {
                control
                    .accept_acknowledged_sequence_with_ledger(
                        observed_sequence,
                        &mut self.acknowledged_leases,
                        flow_lease_epoch,
                    )
                    .unwrap_or_else(|_| {
                        fatal_invariant_or_shutdown_static(
                            "initial-session acknowledgement found invalid control-send ownership",
                        )
                    })
            }
            _ => false,
        };
        match std::mem::replace(guard, ReplyIdHandshake::NotRequired) {
            ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                payload,
                started_s,
                absolute_deadline,
                control,
                ..
            } if expected_ack_destination_id == observed_ack_destination_id
                && instance == observed_instance
                && expected_pending_key == Some(observed_key)
                && expected_pending_challenge == observed_challenge
                && acknowledgement_accepted =>
            {
                let token = ReplyIdHandshakeCommitTokenV1 { instance };
                let buffered_len = payload.payload_len();
                let buffered_trace = payload.trace();
                *guard = ReplyIdHandshake::Committing {
                    commit: CommittingHandshakeV1::new(instance, payload, absolute_deadline),
                    control,
                    expected_ack_destination_id,
                    instance,
                    started_s,
                    absolute_deadline,
                    cancellation: None,
                };
                ReplyIdHandshakeAck::Matched {
                    token,
                    instance,
                    expected_ack_destination_id,
                    buffered_len,
                    buffered_trace,
                    trigger_trace,
                }
            }
            ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                payload,
                started_s,
                absolute_deadline,
                control,
            } if expected_ack_destination_id != observed_ack_destination_id => {
                let buffered_trace = payload.trace();
                *guard = ReplyIdHandshake::Pending {
                    expected_ack_destination_id,
                    instance,
                    payload,
                    started_s,
                    absolute_deadline,
                    control,
                };
                ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongDestinationId {
                    expected_ack_destination_id,
                    buffered_trace,
                    trigger_trace,
                })
            }
            ReplyIdHandshake::Pending {
                expected_ack_destination_id,
                instance,
                payload,
                started_s,
                absolute_deadline,
                control,
            } => {
                let buffered_trace = payload.trace();
                *guard = ReplyIdHandshake::Pending {
                    expected_ack_destination_id,
                    instance,
                    payload,
                    started_s,
                    absolute_deadline,
                    control,
                };
                if instance == observed_instance
                    && expected_pending_key == Some(observed_key)
                    && expected_pending_challenge == observed_challenge
                {
                    ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::UnsentSequence {
                        observed_sequence,
                        buffered_trace,
                        trigger_trace,
                    })
                } else {
                    ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::WrongInstance {
                        expected_instance: instance,
                        observed_instance,
                        buffered_trace,
                        trigger_trace,
                    })
                }
            }
            committing @ (ReplyIdHandshake::Committing { .. }
            | ReplyIdHandshake::ManagerPublished { .. }) => {
                *guard = committing;
                ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::CommitInProgress {
                    trigger_trace,
                })
            }
            pending_send @ ReplyIdHandshake::Sending { .. } => {
                *guard = pending_send;
                ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::CommitInProgress {
                    trigger_trace,
                })
            }
            acked @ (ReplyIdHandshake::AckedRetryable { .. } | ReplyIdHandshake::Acked { .. }) => {
                *guard = acked;
                ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::AlreadyAcked {
                    trigger_trace,
                })
            }
            ReplyIdHandshake::NotRequired => {
                *guard = ReplyIdHandshake::NotRequired;
                ReplyIdHandshakeAck::Ignored(ReplyIdHandshakeAckIgnored::NoPending {
                    trigger_trace,
                })
            }
        }
    }

    fn accept_generation_advance_ack(
        &mut self,
        advance: GenerationAdvance,
        sequence: u16,
        now: Instant,
        candidate_deadline: Instant,
    ) -> Result<bool, ReplyIdHandshakeInvariantError> {
        let Some(pending) = self.pool.upstream_generation_advance.as_mut() else {
            return Ok(false);
        };
        if now >= pending.control.deadline()
            || pending.current != advance.current()
            || pending.proposed_key.generation() != advance.proposed_generation()
        {
            return Ok(false);
        }
        if !pending.control.accept_acknowledged_sequence_with_ledger(
            sequence,
            &mut self.acknowledged_leases,
            self.control.control_lease_epoch,
        )? {
            return Ok(false);
        }
        let pending = self
            .pool
            .upstream_generation_advance
            .take()
            .ok_or(ReplyIdHandshakeInvariantError)?;
        let mut control = pending.control;
        control.reset_for_new_transaction(now, candidate_deadline)?;
        let Some(admission) = self.pool.begin_reserve_candidate_admission() else {
            self.pool.recycle_control_send(control);
            return Err(ReplyIdHandshakeInvariantError);
        };
        admission
            .prepare(
                pending.expected_ack_destination_id,
                pending.proposed_key,
                None,
                now,
                control,
            )
            .install();
        Ok(true)
    }

    fn commit_rollover_challenge(
        &mut self,
        reset: ResetRequired,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
        replacement: SessionKey,
    ) -> io::Result<bool> {
        if !rollover_challenge_matches(self, reset, expected_ack_destination_id, now) {
            return Ok(false);
        }
        if let Some(rejected_key) = self
            .control
            .upstream_pending_key
            .filter(|key| key.session_id() == reset.rejected_session())
        {
            return self.commit_primary_rollover_challenge(
                reset,
                expected_ack_destination_id,
                now,
                replacement,
                rejected_key,
            );
        }
        let Some(rejected_key) = self
            .pool
            .upstream_reserve_handshake
            .as_ref()
            .map(|owner| &owner.candidate)
            .filter(|candidate| {
                candidate.session_key.session_id() == reset.rejected_session()
                    && candidate.control.was_sent(reset.rejected_sequence())
            })
            .map(|candidate| candidate.session_key)
        else {
            return Ok(false);
        };
        let challenge = ChallengeControl::new(
            expected_ack_destination_id,
            reset.challenge(),
            reset.receiver_generation(),
            NegotiateEvidence {
                candidate: rejected_key,
                sequence: reset.rejected_sequence(),
            },
            replacement,
        )
        .ok_or_else(fixed_tx_control_error)?;
        self.pool
            .begin_reserve_candidate_terminal()
            .map_err(|_| fixed_tx_control_error())?
            .prepare_restart(ReserveCandidateRestartEvidenceV1::new(
                expected_ack_destination_id,
                replacement,
                challenge,
                now,
                candidate_deadline,
            ))
            .map(|restart| restart.install())
            .map_err(|_| fixed_tx_control_error())?;
        Ok(true)
    }

    fn commit_primary_rollover_challenge(
        &mut self,
        reset: ResetRequired,
        expected_ack_destination_id: u16,
        now: Instant,
        replacement: SessionKey,
        rejected_key: SessionKey,
    ) -> io::Result<bool> {
        let previous = std::mem::replace(
            &mut self.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired,
        );
        let ReplyIdHandshake::Pending {
            expected_ack_destination_id: pending_destination,
            started_s,
            absolute_deadline,
            payload,
            mut control,
            ..
        } = previous
        else {
            self.control.upstream_reply_id_handshake = previous;
            return Ok(false);
        };
        if pending_destination != expected_ack_destination_id
            || !control.was_sent(reset.rejected_sequence())
        {
            control.restart(now).map_err(|_| fixed_tx_control_error())?;
            self.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                expected_ack_destination_id: pending_destination,
                instance: reset.rejected_session().get(),
                started_s,
                absolute_deadline,
                payload,
                control,
            };
            return Ok(false);
        }
        let Some(challenge) = ChallengeControl::new(
            expected_ack_destination_id,
            reset.challenge(),
            reset.receiver_generation(),
            NegotiateEvidence {
                candidate: rejected_key,
                sequence: reset.rejected_sequence(),
            },
            replacement,
        ) else {
            control.restart(now).map_err(|_| fixed_tx_control_error())?;
            self.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
                expected_ack_destination_id: pending_destination,
                instance: rejected_key.session_id().get(),
                started_s,
                absolute_deadline,
                payload,
                control,
            };
            return Err(fixed_tx_control_error());
        };
        self.pool.synchronized_runway_generation = None;
        if !self.pool.upstream_ready_sessions.is_empty() {
            self.pool.upstream_ready_sessions.clear();
            self.publish_upstream_pool_change();
        }
        let invalidated_leases = self.invalidate_control_leases();
        self.pool
            .retire_controls_after_lease_invalidation(&invalidated_leases);
        self.control.upstream_pending_key = Some(replacement);
        self.control.upstream_pending_challenge = Some(challenge);
        control = control
            .invalidate_leases_for_rearm(&invalidated_leases, now, absolute_deadline)
            .rearm();
        self.control.upstream_reply_id_handshake = ReplyIdHandshake::Pending {
            expected_ack_destination_id,
            instance: replacement.session_id().get(),
            started_s,
            absolute_deadline,
            payload,
            control,
        };
        self.reset_responses_accepted = self.reset_responses_accepted.saturating_add(1);
        Ok(true)
    }
}
