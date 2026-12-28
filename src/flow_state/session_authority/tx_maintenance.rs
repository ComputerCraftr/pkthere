#[cfg(not(test))]
use crate::atomic_core::MonotonicClockV1;
#[cfg(not(test))]
use crate::atomic_core::SystemMonotonicClockV1;
use crate::authority::AuthorityTryLockError::Authority;
use crate::authority::AuthorityTryLockError::WouldBlock;
use crate::control_plane::BoundTxPoolMaintenanceExecutionV1;
use crate::control_plane::BoundTxPoolMaintenanceInstallationV1;
use crate::flow_state::ControlTransactionKeyV1;
use crate::flow_state::GenerationAdvanceHandshakeV1;
use crate::flow_state::observations::ExactControlObservation;
use crate::flow_state::observations::ExpectedControlAckV1;
use crate::flow_state::recovery_core::RecoveryExpiryTransitionV1;
use crate::flow_state::recovery_core::RecoveryShutdownTransitionV1;
use crate::flow_state::runtime::RecoveryPacketClaimV1;
use crate::flow_state::{
    ClientFlowKey, ControlObservationLanes, FlowRuntimeStateV1, MAX_CONCURRENT_SESSION_CANDIDATES,
    SessionKey, SessionPoolTxLifecycleV1,
};
use crate::net::framing_shim::IcmpTunnelControl::SessionActivated as SessionActivatedControl;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::SessionId;
#[cfg(test)]
use crate::net::icmp_sequence::IcmpSequenceTxArenaOwnerV1;
#[cfg(test)]
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::InstalledReserveSequenceWindowV1;
#[cfg(test)]
use crate::net::icmp_sequence::OutboundSessionNotInstalled;
#[cfg(test)]
use crate::net::icmp_sequence::ReserveControlSendPreparationV1::CompletionWindowPending;
#[cfg(test)]
use crate::net::icmp_sequence::ReserveControlSendPreparationV1::Installed;
use crate::net::payload::IcmpPayloadMeta;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
#[cfg(test)]
use crate::worker_support::ScriptedControlSendHarnessV1;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TxPoolMaintenanceErrorV1 {
    Authority,
    ControlState,
    DeadlineExhausted,
    IdentityExhausted,
    MissingGeneration,
    RouteSnapshot,
}

#[must_use = "Tx pool maintenance must install every candidate sequence resource"]
pub(crate) struct TxPoolMaintenanceOutcomeV1 {
    pub(crate) added: usize,
    pub(crate) packet_retired: bool,
    pub(crate) candidate_sessions: [Option<SessionId>; MAX_CONCURRENT_SESSION_CANDIDATES],
    pub(crate) retired_sessions: [Option<SessionId>; MAX_CONCURRENT_SESSION_CANDIDATES],
}

/// Result of one nonblocking control-plane maintenance attempt.
///
/// Contention is not a protocol failure: a serving-side send completion may
/// still own the directional lifecycle briefly. The control plane retains the
/// due maintenance obligation and retries it at its own deadline.
#[must_use = "maintenance contention must be retained or a completed outcome installed"]
pub(crate) enum TxPoolMaintenanceAttemptV1<'owners, 'state> {
    Completed(BoundTxPoolMaintenanceInstallationV1<'owners, 'state>),
    Contended,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "unbound maintenance must be bound to its exact sequence owner or retained"]
enum UnboundTxPoolMaintenanceAttemptV1 {
    Completed(TxPoolMaintenanceOutcomeV1),
    Contended,
}

#[cfg(test)]
#[must_use = "installed maintenance resources must be consumed by the scripted transport"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct InstalledTxPoolMaintenanceResourcesV1 {
    pub(crate) candidate_added: usize,
    pub(crate) sequence_window: Option<InstalledReserveSequenceWindowV1>,
}

#[cfg(test)]
impl TxPoolMaintenanceOutcomeV1 {
    pub(crate) fn install_sequence_resources(
        self,
        tx: &mut IcmpSequenceTxLifecycleV1,
        sequences: &IcmpSequenceTxArenaOwnerV1,
    ) -> Result<InstalledTxPoolMaintenanceResourcesV1, OutboundSessionNotInstalled> {
        for session in self.retired_sessions.into_iter().flatten() {
            tx.retire_control_send_session(sequences, session);
        }
        let mut evidence = None;
        for session in self.candidate_sessions.into_iter().flatten() {
            match tx
                .bind_reserve_control_send_preparation(sequences, session)
                .prepare()
            {
                Installed(installed) => {
                    evidence = Some(installed);
                }
                CompletionWindowPending => {
                    return Err(OutboundSessionNotInstalled {
                        session_id: session,
                    });
                }
            }
        }
        Ok(InstalledTxPoolMaintenanceResourcesV1 {
            candidate_added: self.added,
            sequence_window: evidence,
        })
    }
}

#[must_use = "maintenance mutation resources must be installed or terminally retired"]
pub(in crate::net::flow_state) struct TxPoolMaintenanceMutationV1 {
    pub(in crate::net::flow_state) outcome: TxPoolMaintenanceOutcomeV1,
    pub(in crate::net::flow_state) changed: bool,
    pub(in crate::net::flow_state) terminal_payload: Option<RecoveryPacketClaimV1>,
}

#[must_use = "Tx pool maintenance must execute or be abandoned without mutation"]
#[cfg(test)]
pub(crate) struct TxPoolMaintenanceV1<'state> {
    state: &'state FlowRuntimeStateV1,
    expected_ack_destination_id: u16,
    timing: TxPoolMaintenanceTimingV1,
}

#[cfg(test)]
enum TxPoolMaintenanceTimingV1 {
    Modeled {
        now: Instant,
        candidate_deadline: Instant,
    },
}

impl SessionPoolTxLifecycleV1 {
    pub(in crate::net::flow_state) fn maintain(
        &mut self,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
        flow_epoch: u64,
        peer_flow: Option<ClientFlowKey>,
        observations: &ControlObservationLanes,
    ) -> Result<TxPoolMaintenanceMutationV1, TxPoolMaintenanceErrorV1> {
        // A reserve ACK has already consumed the sole candidate permit into
        // consumer-visible publication custody.  No recovery, rollover, or
        // replenishment mutation may overtake that exact transaction before
        // its flow snapshot and ready evidence terminalize.
        if self.pool.pending_ready_publication.is_some() {
            return Ok(TxPoolMaintenanceMutationV1 {
                outcome: self.maintenance_outcome(0, [None; MAX_CONCURRENT_SESSION_CANDIDATES]),
                changed: false,
                terminal_payload: None,
            });
        }
        let mut changed = false;
        let mut terminal_payload = None;
        let mut retired_sessions = [None; MAX_CONCURRENT_SESSION_CANDIDATES];
        #[cfg(test)]
        let expiry_observed_at = now;
        #[cfg(not(test))]
        let expiry_observed_at = { SystemMonotonicClockV1.sample() };
        let expiry_due = self
            .recovery
            .upstream_recovery_payload
            .as_ref()
            .and_then(|recovery| recovery.send.as_ref())
            .is_some_and(|send| expiry_observed_at >= send.absolute_deadline());
        if expiry_due
            && self
                .recovery
                .upstream_recovery_payload
                .as_ref()
                .is_some_and(|recovery| {
                    recovery.absolute_deadline().is_some_and(|deadline| {
                        let active_key = self.pool.upstream_active_key;
                        !active_key.is_some_and(|key| {
                            key.session_id() == recovery.session
                                && observations.blocks_exact_key(
                                    ControlTransactionKeyV1::new(
                                        flow_epoch,
                                        false,
                                        peer_flow,
                                        IcmpPayloadMeta::new_control(
                                            expected_ack_destination_id,
                                            expected_ack_destination_id,
                                            recovery.sequence,
                                            SessionActivatedControl(SessionActivated::new(
                                                key,
                                                recovery.sequence,
                                            )),
                                        ),
                                    ),
                                    deadline,
                                )
                        })
                    })
                })
        {
            let expiry = self
                .recovery
                .upstream_recovery_payload
                .as_mut()
                .and_then(|recovery| recovery.send.take())
                .ok_or(TxPoolMaintenanceErrorV1::ControlState)?;
            #[cfg(test)]
            let expiry = expiry.sample_expiry_at_for_test(now);
            #[cfg(not(test))]
            let expiry = expiry.sample_expiry_system();
            match expiry {
                RecoveryExpiryTransitionV1::Retained(core) => {
                    if let Some(recovery) = self.recovery.upstream_recovery_payload.as_mut() {
                        recovery.send = Some(core);
                    }
                }
                RecoveryExpiryTransitionV1::Terminal(transition) => match transition {
                    RecoveryShutdownTransitionV1::Finished(payload) => {
                        terminal_payload = Some(payload.finish());
                        self.recovery.upstream_recovery_payload = None;
                    }
                    RecoveryShutdownTransitionV1::AwaitingSendCompletion(core) => {
                        if let Some(recovery) = self.recovery.upstream_recovery_payload.as_mut() {
                            recovery.send = Some(core);
                        }
                    }
                },
            }
            changed = true;
        }
        if self.active.transmit.is_none() {
            return Ok(TxPoolMaintenanceMutationV1 {
                outcome: self.maintenance_outcome(0, retired_sessions),
                changed,
                terminal_payload,
            });
        }
        if !matches!(
            &self.control.upstream_reply_id_handshake,
            super::super::ReplyIdHandshake::Sending { .. }
                | super::super::ReplyIdHandshake::AckedRetryable { .. }
                | super::super::ReplyIdHandshake::Acked { .. }
        ) {
            // The primary handshake owns activation/publication finality until
            // the manager receipt has been consumed into the worker-owned
            // payload transaction. Reserve work may overlap that payload send,
            // but never the primary publication receipt itself.
            return Ok(TxPoolMaintenanceMutationV1 {
                outcome: self.maintenance_outcome(0, retired_sessions),
                changed,
                terminal_payload,
            });
        }
        let mut expired_candidates = 0_u64;
        if self.pool.upstream_reserve_handshake.is_some() {
            let retain = {
                let owner = self
                    .pool
                    .upstream_reserve_handshake
                    .as_ref()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "reserve maintenance lost its checked candidate owner",
                        )
                    });
                let candidate = &owner.candidate;
                candidate.control.in_flight()
                    || (now < candidate.control.deadline() && now < owner.publication_deadline)
                    || observations.blocks_exact_control_ack(
                        ExactControlObservation {
                            flow_epoch,
                            c2u: false,
                            peer_flow,
                            remote_source_id: candidate.expected_ack_destination_id,
                            local_destination_id: candidate.expected_ack_destination_id,
                            deadline: candidate.control.deadline(),
                        },
                        &candidate.control,
                        ExpectedControlAckV1::Negotiation {
                            session_key: candidate.session_key,
                            challenge: candidate.challenge,
                        },
                    )
            };
            if !retain {
                let candidate = self
                    .pool
                    .begin_reserve_candidate_terminal()
                    .map_err(|_| TxPoolMaintenanceErrorV1::ControlState)?
                    .retire();
                retired_sessions[0] = Some(candidate.session_key.session_id());
                expired_candidates = expired_candidates.saturating_add(1);
            }
        }
        changed |= expired_candidates != 0;
        self.metrics.candidate_expirations = self
            .metrics
            .candidate_expirations
            .saturating_add(expired_candidates);
        let generation = self
            .pool
            .upstream_pool_generation
            .or_else(|| self.pool.upstream_active_key.map(SessionKey::generation))
            .ok_or(TxPoolMaintenanceErrorV1::MissingGeneration)?;
        let mut added = 0;
        if self.pool.session_ordinals.requires_generation_advance() {
            if self
                .pool
                .upstream_generation_advance
                .as_ref()
                .is_some_and(|advance| {
                    now >= advance.control.deadline()
                        && !advance.control.in_flight()
                        && !observations.blocks_exact_control_ack(
                            ExactControlObservation {
                                flow_epoch,
                                c2u: false,
                                peer_flow,
                                remote_source_id: advance.expected_ack_destination_id,
                                local_destination_id: advance.expected_ack_destination_id,
                                deadline: advance.control.deadline(),
                            },
                            &advance.control,
                            ExpectedControlAckV1::GenerationAdvance {
                                current: advance.current,
                                proposed_generation: advance.proposed_key.generation(),
                            },
                        )
                })
            {
                self.pool.clear_quiescent_generation_advance();
                self.metrics.candidate_expirations =
                    self.metrics.candidate_expirations.saturating_add(1);
                changed = true;
            }
            if self.pool.upstream_generation_advance.is_none()
                && !self
                    .pool
                    .upstream_reserve_handshake
                    .as_ref()
                    .is_some_and(|owner| owner.candidate.control.in_flight())
            {
                if self.pool.control_send_pool.is_empty() {
                    return Ok(TxPoolMaintenanceMutationV1 {
                        outcome: self.maintenance_outcome(added, retired_sessions),
                        changed,
                        terminal_payload,
                    });
                }
                self.pool.clear_quiescent_reserve_handshakes();
                let current = self
                    .pool
                    .upstream_active_key
                    .ok_or(TxPoolMaintenanceErrorV1::MissingGeneration)?;
                let proposed_key = SessionKey::fresh_initial()
                    .map_err(|_| TxPoolMaintenanceErrorV1::IdentityExhausted)?;
                let control = self
                    .pool
                    .take_control_send(now, candidate_deadline)
                    .map_err(|_| TxPoolMaintenanceErrorV1::ControlState)?;
                self.pool.upstream_generation_advance = Some(GenerationAdvanceHandshakeV1::new(
                    current,
                    proposed_key,
                    expected_ack_destination_id,
                    control,
                ));
                added += 1;
                changed = true;
            }
            return Ok(TxPoolMaintenanceMutationV1 {
                outcome: self.maintenance_outcome(added, retired_sessions),
                changed,
                terminal_payload,
            });
        }
        while self.pool.upstream_ready_sessions.len()
            + usize::from(self.pool.upstream_reserve_handshake.is_some())
            < self.pool.ready_session_target
            && !self.pool.has_live_reserve_candidate()
        {
            self.metrics.ready_obligation_started_at.get_or_insert(now);
            if self.pool.control_send_pool.is_empty() {
                break;
            }
            let ordinal = self
                .pool
                .session_ordinals
                .allocate()
                .map_err(|_| TxPoolMaintenanceErrorV1::IdentityExhausted)?;
            let session_key = SessionKey::fresh_in_generation(generation, ordinal)
                .map_err(|_| TxPoolMaintenanceErrorV1::IdentityExhausted)?;
            let control = self
                .pool
                .take_control_send(now, candidate_deadline)
                .map_err(|_| TxPoolMaintenanceErrorV1::ControlState)?;
            let Some(admission) = self.pool.begin_reserve_candidate_admission() else {
                self.pool.recycle_control_send(control);
                break;
            };
            admission
                .prepare(expected_ack_destination_id, session_key, None, now, control)
                .install();
            added += 1;
            changed = true;
        }
        Ok(TxPoolMaintenanceMutationV1 {
            outcome: self.maintenance_outcome(added, retired_sessions),
            changed,
            terminal_payload,
        })
    }

    fn maintenance_outcome(
        &self,
        added: usize,
        retired_sessions: [Option<SessionId>; MAX_CONCURRENT_SESSION_CANDIDATES],
    ) -> TxPoolMaintenanceOutcomeV1 {
        let mut candidate_sessions = [None; MAX_CONCURRENT_SESSION_CANDIDATES];
        for (destination, candidate) in candidate_sessions.iter_mut().zip(
            self.pool
                .upstream_reserve_handshake
                .iter()
                .map(|owner| &owner.candidate),
        ) {
            *destination = Some(candidate.session_key.session_id());
        }
        TxPoolMaintenanceOutcomeV1 {
            added,
            packet_retired: false,
            candidate_sessions,
            retired_sessions,
        }
    }
}

impl FlowRuntimeStateV1 {
    pub(crate) fn install_reserve_sequence_window(
        &self,
        evidence: InstalledReserveSequenceWindowV1,
    ) -> Result<(), TxPoolMaintenanceErrorV1> {
        let mut owner = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "reserve sequence-window installation",
        );
        let result = owner
            .pool
            .upstream_reserve_handshake
            .as_mut()
            .ok_or(TxPoolMaintenanceErrorV1::ControlState)?
            .candidate
            .install_sequence_window(evidence)
            .map_err(|_| TxPoolMaintenanceErrorV1::ControlState);
        owner.terminal_release();
        result
    }

    pub(crate) fn execute_bound_tx_pool_maintenance_control_plane<
        'owners,
        'state,
        'manager,
        'config,
    >(
        execution: BoundTxPoolMaintenanceExecutionV1<'owners, 'state, 'manager, 'config>,
    ) -> Result<TxPoolMaintenanceAttemptV1<'owners, 'state>, TxPoolMaintenanceErrorV1> {
        // The certified replacement clock begins before manager observation
        // and preparation; no pre-stage work is allowed to disappear from the
        // end-to-end ready-publication bound.
        let now = Instant::now();
        let snapshot = execution
            .manager
            .try_snapshot_state()
            .map_err(|_| TxPoolMaintenanceErrorV1::RouteSnapshot)?;
        let expected_ack_destination_id = match snapshot.upstream_local_filter.id() {
            0 => snapshot.upstream_remote_filter.id(),
            realized => realized,
        };
        let candidate_deadline = now
            .checked_add(Duration::from_secs(
                execution.config.icmp_handshake_timeout_secs,
            ))
            .ok_or(TxPoolMaintenanceErrorV1::DeadlineExhausted)?;
        match execution.state.maintain_upstream_session_pool_at(
            expected_ack_destination_id,
            now,
            candidate_deadline,
        )? {
            UnboundTxPoolMaintenanceAttemptV1::Completed(outcome) => Ok(
                TxPoolMaintenanceAttemptV1::Completed(BoundTxPoolMaintenanceInstallationV1 {
                    owners: execution.owners,
                    state: execution.state,
                    upstream: execution.upstream,
                    outcome,
                }),
            ),
            UnboundTxPoolMaintenanceAttemptV1::Contended => {
                Ok(TxPoolMaintenanceAttemptV1::Contended)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn begin_tx_pool_maintenance_for_model(
        &self,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
    ) -> TxPoolMaintenanceV1<'_> {
        TxPoolMaintenanceV1 {
            state: self,
            expected_ack_destination_id,
            timing: TxPoolMaintenanceTimingV1::Modeled {
                now,
                candidate_deadline,
            },
        }
    }

    fn maintain_upstream_session_pool_at(
        &self,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
    ) -> Result<UnboundTxPoolMaintenanceAttemptV1, TxPoolMaintenanceErrorV1> {
        if expected_ack_destination_id == 0 {
            return Ok(UnboundTxPoolMaintenanceAttemptV1::Completed(
                TxPoolMaintenanceOutcomeV1 {
                    added: 0,
                    packet_retired: false,
                    candidate_sessions: [None; MAX_CONCURRENT_SESSION_CANDIDATES],
                    retired_sessions: [None; MAX_CONCURRENT_SESSION_CANDIDATES],
                },
            ));
        }
        let Some(candidate_start) = self.ready_publication_finality.try_claim_candidate_start()
        else {
            return Ok(UnboundTxPoolMaintenanceAttemptV1::Contended);
        };
        let result = self.maintain_upstream_session_pool_claimed(
            expected_ack_destination_id,
            now,
            candidate_deadline,
        );
        candidate_start.complete();
        result
    }

    fn maintain_upstream_session_pool_claimed(
        &self,
        expected_ack_destination_id: u16,
        now: Instant,
        candidate_deadline: Instant,
    ) -> Result<UnboundTxPoolMaintenanceAttemptV1, TxPoolMaintenanceErrorV1> {
        let flow_epoch = self.flow_epoch();
        let peer_flow = match self.sessions.try_lock() {
            Ok(owner) => {
                let peer_flow = owner.authority.client_flow;
                owner.terminal_release();
                peer_flow
            }
            Err(WouldBlock) => {
                return Ok(UnboundTxPoolMaintenanceAttemptV1::Contended);
            }
            Err(Authority(_)) => {
                return Err(TxPoolMaintenanceErrorV1::Authority);
            }
        };
        let TxPoolMaintenanceMutationV1 {
            mut outcome,
            changed,
            terminal_payload,
        } = {
            let mut owner = match self.session_pool_tx.try_lock() {
                Ok(owner) => owner,
                Err(WouldBlock) => {
                    return Ok(UnboundTxPoolMaintenanceAttemptV1::Contended);
                }
                Err(Authority(_)) => {
                    return Err(TxPoolMaintenanceErrorV1::Authority);
                }
            };
            let mutation = owner.maintain(
                expected_ack_destination_id,
                now,
                candidate_deadline,
                flow_epoch,
                peer_flow,
                &self.control_observations,
            );
            owner.terminal_release();
            mutation?
        };
        outcome.packet_retired = terminal_payload.is_some();
        if let Some(payload) = terminal_payload {
            payload.finish_terminal();
        }
        if changed {
            self.invalidate_maintenance_schedule();
        }
        Ok(UnboundTxPoolMaintenanceAttemptV1::Completed(outcome))
    }
}

#[cfg(test)]
impl TxPoolMaintenanceV1<'_> {
    pub(crate) fn execute(
        self,
        transport: &mut ScriptedControlSendHarnessV1,
    ) -> Result<usize, std::io::Error> {
        let (now, candidate_deadline) = match self.timing {
            TxPoolMaintenanceTimingV1::Modeled {
                now,
                candidate_deadline,
            } => (now, candidate_deadline),
        };
        let outcome = self
            .state
            .maintain_upstream_session_pool_at(
                self.expected_ack_destination_id,
                now,
                candidate_deadline,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let UnboundTxPoolMaintenanceAttemptV1::Completed(outcome) = outcome else {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        };
        let (installed, evidence) = transport
            .install_maintenance(outcome)
            .map_err(std::io::Error::other)?;
        if let Some(evidence) = evidence {
            self.state
                .install_reserve_sequence_window(evidence)
                .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        }
        Ok(installed)
    }
}
