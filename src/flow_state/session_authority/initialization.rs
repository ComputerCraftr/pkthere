use super::{
    ActivationEpochV1, ClientSessionPool, ResetRecoveryState, RxActiveSessionV1,
    SessionControlState, SessionOrdinalCursorV1, SessionPoolMetrics, SessionPoolRxLifecycleV1,
    SessionPoolTxLifecycleV1, TxActiveSessionV1, UpstreamRecoveryState, UpstreamSessionPool,
};
use crate::app_runtime::{SessionPoolRxAllocationDimensionV1, SessionPoolTxAllocationDimensionV1};
use crate::flow_state::session_lifecycles::AcknowledgedLeaseLedgerV1;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::flow_state::{OrdinalRetirementWindow, ReplyIdHandshake, ResetResponseBudget};
use std::collections::VecDeque;

impl Default for SessionPoolMetrics {
    fn default() -> Self {
        Self {
            candidate_retry_attempts: 0,
            candidate_expirations: 0,
            candidate_negotiation_latency_ns_total: 0,
            candidate_negotiations_completed: 0,
            normal_handoffs: 0,
            pool_empty_stalls: 0,
            unready_handoffs: 0,
            stale_session_evictions: 0,
            sparse_retirement_exhaustions: 0,
            generation_rollovers: 0,
            ready_publications: 0,
            sequence_spaces_consumed: 0,
            longest_ready_publication_gap_ns: 0,
            longest_ready_obligation_gap_ns: 0,
            ready_obligation_started_at: None,
            measurement_started_at: std::time::Instant::now(),
        }
    }
}

impl SessionPoolMetrics {
    pub(in crate::net::flow_state) fn observed_ready_obligation_gap_ns(&self) -> u128 {
        self.ready_obligation_started_at
            .map_or(self.longest_ready_obligation_gap_ns, |started| {
                self.longest_ready_obligation_gap_ns.max(
                    std::time::Instant::now()
                        .saturating_duration_since(started)
                        .as_nanos(),
                )
            })
    }
}

impl SessionPoolTxLifecycleV1 {
    pub(in crate::net::flow_state) fn has_activation_authority(&self) -> bool {
        self.pool.upstream_active_key.is_some() || self.active != TxActiveSessionV1::default()
    }

    pub(in crate::net::flow_state) fn from_workspace(
        dimension: SessionPoolTxAllocationDimensionV1,
    ) -> Self {
        Self::new_with_ordinal_cursor(dimension, SessionOrdinalCursorV1::new())
    }

    #[cfg(test)]
    pub(in crate::net::flow_state) fn new(ready_session_target: usize) -> Self {
        Self::new_with_ordinal_cursor(
            SessionPoolTxAllocationDimensionV1::for_test(ready_session_target),
            SessionOrdinalCursorV1::new(),
        )
    }

    fn new_with_ordinal_cursor(
        dimension: SessionPoolTxAllocationDimensionV1,
        session_ordinals: SessionOrdinalCursorV1,
    ) -> Self {
        let (
            [
                control_send_count,
                ready_session_target,
                draining_count,
                deferred_control_count,
            ],
            controls,
        ) = dimension.into_dimensions();
        let now = std::time::Instant::now();
        let mut control_send_pool = Vec::with_capacity(control_send_count);
        for (owner_identity, control_dimension) in controls.enumerate() {
            control_send_pool.push(ControlSendV1::from_workspace(
                control_dimension,
                owner_identity as u64,
                now,
                now,
            ));
        }
        Self {
            acknowledged_leases: AcknowledgedLeaseLedgerV1::new(),
            activation_epoch: ActivationEpochV1::new(),
            active: TxActiveSessionV1::default(),
            control: SessionControlState {
                upstream_reply_id_handshake: ReplyIdHandshake::NotRequired,
                control_lease_epoch: 0,
                control_lease_epoch_exhausted: false,
                upstream_pending_key: None,
                upstream_pending_challenge: None,
            },
            pool: UpstreamSessionPool {
                pending_ready_publication: None,
                upstream_active_key: None,
                upstream_pool_generation: None,
                synchronized_runway_generation: None,
                upstream_ready_sessions: VecDeque::with_capacity(ready_session_target),
                upstream_pool_epoch: 0,
                upstream_pool_epoch_exhausted: false,
                upstream_reserve_handshake: None,
                reserve_candidate_permit: Some(super::ReserveCandidatePermitV1 { epoch: 0 }),
                reserve_candidate_epoch_exhausted: false,
                upstream_generation_advance: None,
                control_send_pool,
                upstream_draining_sessions: VecDeque::with_capacity(draining_count),
                ready_session_target,
                session_ordinals,
            },
            recovery: UpstreamRecoveryState {
                upstream_recovery_payload: None,
                upstream_same_generation_fallback: None,
                upstream_deferred_peer_controls: VecDeque::with_capacity(deferred_control_count),
                upstream_activation_confirmed: false,
            },
            metrics: SessionPoolMetrics::default(),
            reset_responses_accepted: 0,
            reset_responses_ignored: 0,
            depletion_claim: None,
        }
    }
}

impl SessionPoolRxLifecycleV1 {
    pub(in crate::net::flow_state) fn has_activation_authority(&self) -> bool {
        self.pending_icmp_client_lock.is_some()
            || self.pool.client_active_key.is_some()
            || self.active != RxActiveSessionV1::default()
    }

    #[cfg(test)]
    pub(in crate::net::flow_state) fn new() -> Self {
        Self::from_workspace(SessionPoolRxAllocationDimensionV1::for_test())
    }

    pub(in crate::net::flow_state) fn from_workspace(
        dimension: SessionPoolRxAllocationDimensionV1,
    ) -> Self {
        let [ready_count, draining_count, challenge_count, budget_count] =
            dimension.into_capacities();
        Self {
            activation_epoch: ActivationEpochV1::new(),
            active: RxActiveSessionV1::default(),
            pending_icmp_client_lock: None,
            pool: ClientSessionPool {
                client_active_key: None,
                client_staged_generation: None,
                client_retired_ordinals: OrdinalRetirementWindow::default(),
                client_ready_sessions: Vec::with_capacity(ready_count),
                client_generation_authorization: None,
                next_receive_installation_order: 0,
                client_draining_sessions: VecDeque::with_capacity(draining_count),
            },
            metrics: SessionPoolMetrics::default(),
            reset_recovery: ResetRecoveryState {
                client_reset_challenge: None,
                stateless_client_reset_challenges: VecDeque::with_capacity(challenge_count),
                reset_challenges_created: 0,
                reset_challenges_reused: 0,
                reset_challenges_consumed: 0,
                reset_challenges_expired: 0,
                reset_responses_rate_limited: 0,
                client_reset_response_budget: ResetResponseBudget::new(),
                stateless_reset_response_budgets: VecDeque::with_capacity(budget_count),
            },
        }
    }
}

#[cfg(test)]
pub(crate) fn actual_session_workspace_capacities_for_test(
    ready_session_target: usize,
) -> super::SessionWorkspaceDimensionsV1 {
    let tx = SessionPoolTxLifecycleV1::new(ready_session_target);
    let rx = SessionPoolRxLifecycleV1::new();
    let bitmap_words = tx
        .pool
        .control_send_pool
        .first()
        .map_or(0, |control| control.reserved_bitmap_words_for_test() / 2);
    let expected = super::session_workspace_dimensions_v1(ready_session_target);
    super::SessionWorkspaceDimensionsV1 {
        control_send_count: tx.pool.control_send_pool.capacity(),
        control_bitmap_words_per_send: bitmap_words,
        tx_ready_count: tx.pool.upstream_ready_sessions.capacity(),
        tx_draining_count: tx.pool.upstream_draining_sessions.capacity(),
        deferred_peer_control_count: tx.recovery.upstream_deferred_peer_controls.capacity(),
        rx_ready_count: rx.pool.client_ready_sessions.capacity(),
        rx_draining_count: rx.pool.client_draining_sessions.capacity(),
        reset_challenge_count: rx
            .reset_recovery
            .stateless_client_reset_challenges
            .capacity(),
        reset_budget_count: rx
            .reset_recovery
            .stateless_reset_response_budgets
            .capacity(),
        fixed_reserved_bytes: expected.fixed_reserved_bytes,
        compact_ready_bytes: expected.compact_ready_bytes,
    }
}
