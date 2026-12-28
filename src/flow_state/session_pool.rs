use super::{
    ClientFlowTransactionV1, FlowAdmissionSnapshot, FlowPhase, FlowRuntimeStateV1,
    FlowTopologyError, ReplyIdHandshake, SessionAdmissionSnapshot, SessionId, SessionPoolSnapshot,
    active_session_count, expire_draining_sessions, session_admission_snapshot,
};
use crate::flow_claim::CommittedFlowClaimV1;
use crate::flow_state::FlowAuthorityError;
use crate::flow_state::ResetRecoveryMetricsSnapshot;
use crate::flow_state::SessionPoolMetricsSnapshot;
use crate::flow_state::SessionPoolStateSnapshot;
use crate::flow_state::session_state::ReadySessionIdSnapshot;
use crate::runtime_support::lock_authority_or_shutdown;
use std::time::Instant;
#[path = "session_pool/evidence.rs"]
pub(super) mod evidence;

impl FlowRuntimeStateV1 {
    pub(super) fn flow_active_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<bool, FlowTopologyError> {
        Ok(self
            .published_admission
            .copy_for_closed_writer(transition)?
            .locked)
    }

    #[cfg(test)]
    pub(crate) fn admission_snapshot(&self) -> FlowAdmissionSnapshot {
        let transition = self.reserve_client_flow();
        let snapshot = self
            .admission_snapshot_under(&transition)
            .expect("assemble test admission snapshot");
        transition
            .cancel_unpublished()
            .expect("release test admission snapshot writer");
        snapshot
    }

    pub(super) fn admission_snapshot_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<FlowAdmissionSnapshot, FlowTopologyError> {
        let mut snapshot = self
            .published_admission
            .copy_for_closed_writer(transition)?;
        snapshot.session_pool = self.session_pool_snapshot_control_plane();
        if let Ok(sessions) = self.sessions.try_lock() {
            snapshot.locked = sessions.authority.flow == FlowPhase::Active;
            snapshot.client_flow = sessions.authority.client_flow;
            snapshot.flow_claim_generation = sessions
                .authority
                .flow_claim
                .as_ref()
                .map(CommittedFlowClaimV1::generation);
            snapshot.flow_transition_generation = sessions.authority.transition_generation;
            sessions.terminal_release();
        }
        if let Ok(sessions) = self.session_pool_rx.try_lock() {
            snapshot.pending_icmp_client_lock = sessions
                .pending_icmp_client_lock
                .map(|pending| pending.candidate);
            snapshot.pending_icmp_client_deadline = sessions
                .pending_icmp_client_lock
                .map(|pending| pending.deadline);
            snapshot.client_active_session_key = sessions.pool.client_active_key;
            snapshot.client_transmit_session_id = sessions.active.peer_response;
            snapshot.client_receive_session_id = sessions.active.receive;
            snapshot.client_sessions = session_admission_snapshot(
                sessions.active.receive,
                &sessions.pool.client_ready_sessions,
                &sessions.pool.client_draining_sessions,
            );
            sessions.terminal_release();
        }
        if let Ok(sessions) = self.session_pool_tx.try_lock() {
            snapshot.upstream_active_session_key = sessions.pool.upstream_active_key;
            let receive = sessions.active.peer_response.or(sessions.active.transmit);
            snapshot.upstream_receive_session_id = receive;
            snapshot.upstream_transmit_session_id = sessions.active.transmit;
            let handshake = &sessions.control.upstream_reply_id_handshake;
            snapshot.upstream_reply_id_acked = matches!(
                handshake,
                ReplyIdHandshake::Sending { .. }
                    | ReplyIdHandshake::ManagerPublished { .. }
                    | ReplyIdHandshake::AckedRetryable { .. }
                    | ReplyIdHandshake::Acked { .. }
            );
            // Once the exact peer ACK has committed, payload-send retry owns
            // its own bounded terminal lifecycle. Its original handshake
            // deadline must not be reinterpreted as an idle-watchdog deadline:
            // doing so lets one delayed worker retry request process-wide Exit
            // while every flow is actively forwarding.
            snapshot.upstream_handshake_deadline = if snapshot.upstream_reply_id_acked {
                None
            } else {
                match handshake {
                    ReplyIdHandshake::Pending {
                        absolute_deadline, ..
                    }
                    | ReplyIdHandshake::Committing {
                        absolute_deadline, ..
                    }
                    | ReplyIdHandshake::ManagerPublished {
                        absolute_deadline, ..
                    } => Some(absolute_deadline),
                    ReplyIdHandshake::NotRequired
                    | ReplyIdHandshake::Sending { .. }
                    | ReplyIdHandshake::AckedRetryable { .. }
                    | ReplyIdHandshake::Acked { .. } => None,
                }
                .copied()
            };
            snapshot.upstream_sessions =
                session_admission_snapshot(receive, &[], &sessions.pool.upstream_draining_sessions);
            sessions.terminal_release();
        }
        Ok(snapshot)
    }

    /// Builds the immutable visibility update for an Rx-only lifecycle
    /// transaction without touching the Tx owner. The flow writer has already
    /// drained packet readers, so the prior publication is a coherent base;
    /// only direction-neutral flow state and the physical Rx owner are read.
    pub(in crate::net::flow_state) fn rx_admission_snapshot_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<FlowAdmissionSnapshot, FlowTopologyError> {
        let mut snapshot = self
            .published_admission
            .copy_for_closed_writer(transition)?;
        if let Ok(sessions) = self.sessions.try_lock() {
            snapshot.locked = sessions.authority.flow == FlowPhase::Active;
            snapshot.client_flow = sessions.authority.client_flow;
            snapshot.flow_claim_generation = sessions
                .authority
                .flow_claim
                .as_ref()
                .map(CommittedFlowClaimV1::generation);
            snapshot.flow_transition_generation = sessions.authority.transition_generation;
            sessions.terminal_release();
        }
        if let Ok(sessions) = self.session_pool_rx.try_lock() {
            snapshot.pending_icmp_client_lock = sessions
                .pending_icmp_client_lock
                .map(|pending| pending.candidate);
            snapshot.pending_icmp_client_deadline = sessions
                .pending_icmp_client_lock
                .map(|pending| pending.deadline);
            snapshot.client_active_session_key = sessions.pool.client_active_key;
            snapshot.client_transmit_session_id = sessions.active.peer_response;
            snapshot.client_receive_session_id = sessions.active.receive;
            snapshot.client_sessions = session_admission_snapshot(
                sessions.active.receive,
                &sessions.pool.client_ready_sessions,
                &sessions.pool.client_draining_sessions,
            );
            sessions.terminal_release();
        }
        Ok(snapshot)
    }

    pub(crate) fn packet_snapshot_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        session_id: Option<SessionId>,
    ) -> Result<super::PacketFlowSnapshot, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        Ok(self
            .admission_snapshot_under(transition)?
            .for_packet(session_id))
    }

    /// Revalidates a tentative watchdog timeout after the flow gate has closed
    /// and all admitted packet readers have drained.
    pub(crate) fn timeout_due_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        now: Instant,
        idle_timeout: std::time::Duration,
    ) -> Result<bool, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let snapshot = self.admission_snapshot_under(transition)?;
        Ok(snapshot.locked
            && (snapshot
                .upstream_handshake_deadline
                .is_some_and(|deadline| now >= deadline)
                || self.owned_idle_timeout_reached(now, idle_timeout)))
    }

    /// Builds the diagnostic projection on the control-plane owner. Production
    /// observers consume the copy embedded in `FlowSnapshotPublicationV1` and
    /// therefore never contend on either directional lifecycle cell.
    fn session_pool_snapshot_control_plane(&self) -> SessionPoolSnapshot {
        let (
            transmit_activation_generation,
            pool_epoch,
            pool_epoch_exhausted,
            upstream_transmit_session_id,
            upstream_transmit_session_key,
            upstream_receive_session_id,
            tx_ready,
            synchronized_runway_open,
            tx_negotiating,
            tx_draining,
            target,
            ready_session_ids,
            tx_metrics,
            reset_responses_accepted,
            reset_responses_ignored,
        ) = {
            let sessions =
                lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
            let snapshot = (
                sessions.activation_epoch.observation_generation(),
                sessions.pool.upstream_pool_epoch,
                sessions.pool.upstream_pool_epoch_exhausted,
                sessions.active.transmit,
                sessions.pool.upstream_active_key,
                sessions.active.peer_response,
                sessions.pool.upstream_ready_sessions.len(),
                sessions.pool.synchronized_runway_generation.is_some()
                    && sessions.pool.synchronized_runway_generation
                        == sessions.pool.upstream_pool_generation,
                usize::from(sessions.pool.upstream_reserve_handshake.is_some())
                    + usize::from(matches!(
                        sessions.control.upstream_reply_id_handshake,
                        ReplyIdHandshake::Pending { .. }
                            | ReplyIdHandshake::Committing { .. }
                            | ReplyIdHandshake::ManagerPublished { .. }
                    )),
                sessions.pool.upstream_draining_sessions.len(),
                sessions.pool.ready_session_target,
                ReadySessionIdSnapshot::from_ready_sessions(&sessions.pool.upstream_ready_sessions),
                SessionPoolMetricsSnapshot {
                    candidate_retry_attempts: sessions.metrics.candidate_retry_attempts,
                    candidate_expirations: sessions.metrics.candidate_expirations,
                    candidate_negotiation_latency_ns_total: sessions
                        .metrics
                        .candidate_negotiation_latency_ns_total,
                    candidate_negotiations_completed: sessions
                        .metrics
                        .candidate_negotiations_completed,
                    normal_handoffs: sessions.metrics.normal_handoffs,
                    pool_empty_stalls: sessions.metrics.pool_empty_stalls,
                    unready_handoffs: sessions.metrics.unready_handoffs,
                    stale_session_evictions: sessions.metrics.stale_session_evictions,
                    sparse_retirement_exhaustions: sessions.metrics.sparse_retirement_exhaustions,
                    generation_rollovers: sessions.metrics.generation_rollovers,
                    ready_publications: sessions.metrics.ready_publications,
                    sequence_spaces_consumed: sessions.metrics.sequence_spaces_consumed,
                    longest_ready_publication_gap_ns: sessions
                        .metrics
                        .longest_ready_publication_gap_ns,
                    longest_ready_obligation_gap_ns: sessions
                        .metrics
                        .observed_ready_obligation_gap_ns(),
                    measurement_elapsed_ns: std::time::Instant::now()
                        .saturating_duration_since(sessions.metrics.measurement_started_at)
                        .as_nanos(),
                },
                sessions.reset_responses_accepted,
                sessions.reset_responses_ignored,
            );
            sessions.terminal_release();
            snapshot
        };
        let (
            client_transmit_session_id,
            client_receive_session_id,
            rx_ready,
            rx_negotiating,
            rx_draining,
            rx_metrics,
            reset_recovery,
        ) = {
            let sessions =
                lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
            let snapshot = (
                sessions.active.peer_response,
                sessions.active.receive,
                sessions.pool.client_ready_sessions.len(),
                usize::from(sessions.pending_icmp_client_lock.is_some()),
                sessions.pool.client_draining_sessions.len(),
                SessionPoolMetricsSnapshot {
                    candidate_retry_attempts: sessions.metrics.candidate_retry_attempts,
                    candidate_expirations: sessions.metrics.candidate_expirations,
                    candidate_negotiation_latency_ns_total: sessions
                        .metrics
                        .candidate_negotiation_latency_ns_total,
                    candidate_negotiations_completed: sessions
                        .metrics
                        .candidate_negotiations_completed,
                    normal_handoffs: sessions.metrics.normal_handoffs,
                    pool_empty_stalls: sessions.metrics.pool_empty_stalls,
                    unready_handoffs: sessions.metrics.unready_handoffs,
                    stale_session_evictions: sessions.metrics.stale_session_evictions,
                    sparse_retirement_exhaustions: sessions.metrics.sparse_retirement_exhaustions,
                    generation_rollovers: sessions.metrics.generation_rollovers,
                    ready_publications: sessions.metrics.ready_publications,
                    sequence_spaces_consumed: sessions.metrics.sequence_spaces_consumed,
                    longest_ready_publication_gap_ns: sessions
                        .metrics
                        .longest_ready_publication_gap_ns,
                    longest_ready_obligation_gap_ns: sessions
                        .metrics
                        .observed_ready_obligation_gap_ns(),
                    measurement_elapsed_ns: std::time::Instant::now()
                        .saturating_duration_since(sessions.metrics.measurement_started_at)
                        .as_nanos(),
                },
                ResetRecoveryMetricsSnapshot {
                    reset_challenges_created: sessions.reset_recovery.reset_challenges_created,
                    reset_challenges_reused: sessions.reset_recovery.reset_challenges_reused,
                    reset_challenges_consumed: sessions.reset_recovery.reset_challenges_consumed,
                    reset_challenges_expired: sessions.reset_recovery.reset_challenges_expired,
                    reset_responses_rate_limited: sessions
                        .reset_recovery
                        .reset_responses_rate_limited,
                    reset_responses_accepted,
                    reset_responses_ignored,
                },
            );
            sessions.terminal_release();
            snapshot
        };
        SessionPoolSnapshot {
            pool: SessionPoolStateSnapshot {
                transmit_activation_generation,
                pool_epoch,
                pool_epoch_exhausted,
                active: active_session_count([
                    client_transmit_session_id,
                    client_receive_session_id,
                    upstream_transmit_session_id,
                    upstream_receive_session_id,
                ]),
                client_transmit_session_id,
                client_receive_session_id,
                upstream_transmit_session_id,
                upstream_transmit_session_key,
                upstream_receive_session_id,
                transmit_ready: tx_ready,
                synchronized_runway_open,
                ready: tx_ready + rx_ready,
                negotiating: tx_negotiating + rx_negotiating,
                draining: tx_draining + rx_draining,
                target,
                ready_session_ids,
            },
            metrics: SessionPoolMetricsSnapshot {
                candidate_retry_attempts: tx_metrics
                    .candidate_retry_attempts
                    .saturating_add(rx_metrics.candidate_retry_attempts),
                candidate_expirations: tx_metrics
                    .candidate_expirations
                    .saturating_add(rx_metrics.candidate_expirations),
                candidate_negotiation_latency_ns_total: tx_metrics
                    .candidate_negotiation_latency_ns_total
                    .saturating_add(rx_metrics.candidate_negotiation_latency_ns_total),
                candidate_negotiations_completed: tx_metrics
                    .candidate_negotiations_completed
                    .saturating_add(rx_metrics.candidate_negotiations_completed),
                normal_handoffs: tx_metrics.normal_handoffs,
                pool_empty_stalls: tx_metrics.pool_empty_stalls,
                unready_handoffs: tx_metrics.unready_handoffs,
                stale_session_evictions: tx_metrics
                    .stale_session_evictions
                    .saturating_add(rx_metrics.stale_session_evictions),
                sparse_retirement_exhaustions: rx_metrics.sparse_retirement_exhaustions,
                generation_rollovers: tx_metrics.generation_rollovers,
                ready_publications: tx_metrics.ready_publications,
                sequence_spaces_consumed: tx_metrics.sequence_spaces_consumed,
                longest_ready_publication_gap_ns: tx_metrics.longest_ready_publication_gap_ns,
                longest_ready_obligation_gap_ns: tx_metrics.longest_ready_obligation_gap_ns,
                measurement_elapsed_ns: tx_metrics.measurement_elapsed_ns,
            },
            reset_recovery,
            maintenance_wake_failures: self
                .maintenance_wake_failures
                .load(std::sync::atomic::Ordering::Acquire),
        }
    }

    #[cfg(test)]
    pub(crate) fn session_pool_snapshot(&self) -> SessionPoolSnapshot {
        let mut snapshot = self.session_pool_snapshot_control_plane();
        self.complete_ready_publication_diagnostics(self.flow_epoch(), &mut snapshot)
            .expect("test snapshot must include coherent ready-publication finality");
        snapshot
    }

    pub(crate) fn reserve_accounting_snapshot_is_current(
        &self,
        pool_epoch: u64,
        ready_session_ids: &ReadySessionIdSnapshot,
    ) -> bool {
        let Ok(permit) = self.try_diagnostic_topology_read() else {
            return false;
        };
        let current = match self.admission_snapshot_with_read(&permit) {
            Ok(snapshot) => {
                let published = &snapshot.session_pool.pool;
                !published.pool_epoch_exhausted
                    && published.pool_epoch == pool_epoch
                    && published.ready_session_ids == *ready_session_ids
            }
            Err(_) => false,
        };
        permit.release();
        current
    }

    pub(crate) fn client_session_admission(&self, now: Instant) -> SessionAdmissionSnapshot {
        let mut sessions = lock_authority_or_shutdown(&self.session_pool_rx, "flow session");
        sessions.expire_candidates(now, &self.control_observations);
        let previous_len = sessions.pool.client_draining_sessions.len();
        expire_draining_sessions(&mut sessions.pool.client_draining_sessions, now);
        sessions.metrics.stale_session_evictions = sessions
            .metrics
            .stale_session_evictions
            .saturating_add((previous_len - sessions.pool.client_draining_sessions.len()) as u64);
        let snapshot = session_admission_snapshot(
            sessions.active.receive,
            &sessions.pool.client_ready_sessions,
            &sessions.pool.client_draining_sessions,
        );
        sessions.terminal_release();
        snapshot
    }

    pub(crate) fn upstream_session_admission(&self, now: Instant) -> SessionAdmissionSnapshot {
        let mut sessions =
            lock_authority_or_shutdown(&self.session_pool_tx, "upstream session admission");
        let previous_len = sessions.pool.upstream_draining_sessions.len();
        expire_draining_sessions(&mut sessions.pool.upstream_draining_sessions, now);
        sessions.metrics.stale_session_evictions = sessions
            .metrics
            .stale_session_evictions
            .saturating_add((previous_len - sessions.pool.upstream_draining_sessions.len()) as u64);
        let snapshot = session_admission_snapshot(
            sessions.active.peer_response.or(sessions.active.transmit),
            &[],
            &sessions.pool.upstream_draining_sessions,
        );
        sessions.terminal_release();
        snapshot
    }
}
