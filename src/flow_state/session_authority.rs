use super::{
    ChallengeControl, ClientFlowKey, DeferredPeerControl, DrainingSession,
    GenerationAdvanceHandshakeV1, GenerationAuthorization, OrdinalRetirementWindow, PoolGeneration,
    ReadySession, ReceiveCandidate, RecoveryPayloadV1, ReplyIdHandshake, ReserveReplyIdHandshakeV1,
    ResetChallenge, ResetResponseBudget, SameGenerationFallback, SessionId, SessionKey,
    StatelessResetResponseBudget, TimedPendingIcmpClientLock,
};
use crate::atomic_core::IcmpTimingWriterCoreV1;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::PendingIcmpClientLockSet;
use crate::flow_state::session_lifecycles::AcknowledgedLeaseLedgerV1;
pub(crate) use crate::flow_state::workspace::session_workspace_dimensions_v1;
use crate::net::framing_shim::GenerationAdvance;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::worker_support::SessionControlSendEvidenceV1;
use std::collections::VecDeque;

#[path = "session_authority/activation_publication.rs"]
pub(crate) mod activation_publication;
#[cfg(all(test, not(loom), not(miri)))]
#[path = "session_authority/activation_publication_allocation_tests.rs"]
mod activation_publication_allocation_tests;
pub(in crate::net::flow_state) use activation_publication::SessionActivationResetCauseV1;
#[cfg(all(test, loom))]
pub(in crate::net::flow_state) use activation_publication::abandon_session_activation_after_staging_for_test;
#[path = "session_authority/initialization.rs"]
mod initialization;
#[cfg(test)]
pub(crate) use initialization::actual_session_workspace_capacities_for_test;
#[path = "session_authority/rollover.rs"]
mod rollover;
#[path = "session_authority/rx_admission.rs"]
mod rx_admission;
#[cfg(test)]
#[path = "session_authority/rx_admission_tests.rs"]
mod rx_admission_tests;
#[path = "session_authority/state.rs"]
mod state;
#[cfg(all(test, not(loom), not(miri)))]
#[path = "session_authority/state_allocation_tests.rs"]
mod state_allocation_tests;
#[cfg(all(test, miri))]
#[path = "session_authority/state_miri_tests.rs"]
mod state_miri_tests;
#[cfg(all(test, not(loom), not(miri)))]
mod state_test_support {
    use crate::flow_state::session_authority::state::InFlightReserveCandidateV1;
    use crate::flow_state::session_authority::state::PreparedReserveCandidateRestartV1;
    use crate::flow_state::session_authority::state::UpstreamSessionPool;
    pub(super) fn prepared_restart_for_allocation_test<'pool>(
        pool: &'pool mut UpstreamSessionPool,
        candidate: InFlightReserveCandidateV1,
    ) -> PreparedReserveCandidateRestartV1<'pool> {
        PreparedReserveCandidateRestartV1::from_parts(pool, candidate)
    }
}
#[cfg(test)]
#[path = "session_authority/test_support.rs"]
mod test_support;
#[path = "session_authority/tx_control.rs"]
mod tx_control;
#[cfg(all(test, not(loom), not(miri)))]
#[path = "session_authority/tx_control_allocation_tests.rs"]
mod tx_control_allocation_tests;
#[cfg(all(test, not(loom), not(miri)))]
mod tx_control_test_support {
    use crate::flow_state::session_authority::tx_control::BoundReadySessionInsertionV1;
    use crate::flow_state::session_authority::tx_control::fixed_tx_control_error;
    pub(super) fn retained_ready_insertion_for_allocation_test(
        probe: std::sync::Arc<()>,
    ) -> BoundReadySessionInsertionV1<'static> {
        BoundReadySessionInsertionV1::retained_only_for_allocation_test(probe)
    }

    pub(super) fn fixed_tx_control_error_for_test() -> std::io::Error {
        fixed_tx_control_error()
    }
}
#[path = "session_authority/tx_maintenance.rs"]
mod tx_maintenance;
#[cfg(all(test, not(miri)))]
#[path = "session_authority/tx_maintenance_tests.rs"]
mod tx_maintenance_tests;

pub(in crate::net::flow_state) use activation_publication::execute_session_activation_reset;

pub(crate) use rollover::{PreparedBufferedTxRolloverRequestV1, TxBufferedRolloverCompletionV1};
#[cfg(test)]
pub(in crate::net::flow_state) use rollover::{TxSessionDepletionV1, TxSessionRolloverExecutionV1};
pub(crate) use rx_admission::{
    RxCandidateCompletionV1, RxCandidateReplyOwnerV1, RxInitialCandidateActivationV1,
};
pub(crate) use state::FlowAuthorityState;
pub(in crate::net::flow_state) use state::{
    ClientSessionPool, FlowPhase, PendingReadyPublicationV1, ReserveCandidatePermitV1,
    RxActiveSessionV1, SessionControlState, SessionOrdinalCursorV1, TxActiveSessionV1,
    UpstreamSessionPool,
};

impl SessionOrdinalCursorV1 {
    const HEADROOM: u32 = {
        let bytes = super::MAX_RECEIVE_SESSION_CANDIDATES.to_le_bytes();
        assert!(super::MAX_RECEIVE_SESSION_CANDIDATES <= u32::MAX as usize);
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    };

    pub(in crate::net::flow_state) const fn new() -> Self {
        Self { next: 1 }
    }

    pub(in crate::net::flow_state) const fn requires_generation_advance(self) -> bool {
        self.next > u32::MAX - (Self::HEADROOM - 1)
    }

    pub(in crate::net::flow_state) fn allocate(&mut self) -> Result<u32, std::io::Error> {
        let ordinal = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("ICMP session ordinal exhausted"))?;
        Ok(ordinal)
    }

    pub(in crate::net::flow_state) fn advance_past(&mut self, ordinal: u32) {
        self.next = ordinal.saturating_add(1);
    }

    pub(in crate::net::flow_state) fn reset(&mut self) {
        self.next = 1;
    }
}
#[cfg(test)]
pub(in crate::net::flow_state) use test_support::stage_reserve_candidate_for_test;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) use test_support::{
    weakened_overwrite_live_reserve_candidate_for_model, weakened_rebind_activation_epoch_for_model,
};
pub(crate) use tx_maintenance::TxPoolMaintenanceOutcomeV1;
pub(crate) use tx_maintenance::{TxPoolMaintenanceAttemptV1, TxPoolMaintenanceErrorV1};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct SessionWorkspaceDimensionsV1 {
    pub(crate) control_send_count: usize,
    pub(crate) control_bitmap_words_per_send: usize,
    pub(crate) tx_ready_count: usize,
    pub(crate) tx_draining_count: usize,
    pub(crate) deferred_peer_control_count: usize,
    pub(crate) rx_ready_count: usize,
    pub(crate) rx_draining_count: usize,
    pub(crate) reset_challenge_count: usize,
    pub(crate) reset_budget_count: usize,
    pub(crate) fixed_reserved_bytes: usize,
    pub(crate) compact_ready_bytes: usize,
}

pub(super) struct SessionPoolMetrics {
    pub(super) candidate_retry_attempts: u64,
    pub(super) candidate_expirations: u64,
    pub(super) candidate_negotiation_latency_ns_total: u128,
    pub(super) candidate_negotiations_completed: u64,
    pub(super) normal_handoffs: u64,
    pub(super) pool_empty_stalls: u64,
    pub(super) unready_handoffs: u64,
    pub(super) stale_session_evictions: u64,
    pub(super) sparse_retirement_exhaustions: u64,
    pub(super) generation_rollovers: u64,
    pub(super) ready_publications: u64,
    pub(super) sequence_spaces_consumed: u64,
    pub(super) longest_ready_publication_gap_ns: u128,
    pub(super) longest_ready_obligation_gap_ns: u128,
    pub(super) ready_obligation_started_at: Option<std::time::Instant>,
    pub(super) measurement_started_at: std::time::Instant,
}

pub(super) struct UpstreamRecoveryState {
    pub(super) upstream_recovery_payload: Option<RecoveryPayloadV1>,
    pub(super) upstream_same_generation_fallback: Option<SameGenerationFallback>,
    pub(super) upstream_deferred_peer_controls: VecDeque<DeferredPeerControl>,
    pub(super) upstream_activation_confirmed: bool,
}

/// Physical transmit-pool owner moved behind its directional authority;
/// receive-pool state is deliberately unreachable through this guard.
pub(super) struct SessionPoolTxLifecycleV1 {
    pub(super) acknowledged_leases: AcknowledgedLeaseLedgerV1,
    pub(super) activation_epoch: ActivationEpochV1,
    pub(super) active: TxActiveSessionV1,
    pub(super) control: SessionControlState,
    pub(super) pool: UpstreamSessionPool,
    pub(super) recovery: UpstreamRecoveryState,
    pub(super) metrics: SessionPoolMetrics,
    pub(super) reset_responses_accepted: u64,
    pub(super) reset_responses_ignored: u64,
    depletion_claim: Option<SessionId>,
}

/// Physical owner of all receive-pool resources.
///
/// Pending client admission belongs here because it is the unique precursor
/// to receive-session promotion.
pub(super) struct SessionPoolRxLifecycleV1 {
    pub(super) activation_epoch: ActivationEpochV1,
    pub(super) active: RxActiveSessionV1,
    pub(super) pending_icmp_client_lock: Option<TimedPendingIcmpClientLock>,
    pub(super) pool: ClientSessionPool,
    pub(super) metrics: SessionPoolMetrics,
    pub(super) reset_recovery: ResetRecoveryState,
}

pub(super) struct RxPoolCandidateAdmissionV1<'observation> {
    pending: super::PendingIcmpClientLock,
    transaction_key: super::ControlTransactionKeyV1,
    started_s: u64,
    trace: super::PacketTraceId,
    observed_at: std::time::Instant,
    deadline: std::time::Instant,
    flow_active: bool,
    observations: &'observation super::ControlObservationLanes,
}

pub(super) struct ResetRecoveryState {
    pub(super) client_reset_challenge: Option<ResetChallenge>,
    pub(super) stateless_client_reset_challenges: VecDeque<ResetChallenge>,
    pub(super) reset_challenges_created: u64,
    pub(super) reset_challenges_reused: u64,
    pub(super) reset_challenges_consumed: u64,
    pub(super) reset_challenges_expired: u64,
    pub(super) reset_responses_rate_limited: u64,
    pub(super) client_reset_response_budget: ResetResponseBudget,
    pub(super) stateless_reset_response_budgets: VecDeque<StatelessResetResponseBudget>,
}

#[must_use]
pub(super) struct PreparedActivationV1<Direction> {
    expected_epoch: u64,
    direction: std::marker::PhantomData<fn() -> Direction>,
}

pub(super) enum TxActivationDirectionV1 {}
pub(super) enum RxActivationDirectionV1 {}

pub(super) type PreparedTxActivationV1 = PreparedActivationV1<TxActivationDirectionV1>;
pub(super) type PreparedRxActivationV1 = PreparedActivationV1<RxActivationDirectionV1>;

pub(super) struct ActivationEpochV1 {
    current: u64,
    staged: Option<u64>,
}

impl ActivationEpochV1 {
    pub(in crate::net::flow_state) const fn observation_generation(&self) -> u64 {
        self.current
    }

    const fn new() -> Self {
        Self {
            current: 0,
            staged: None,
        }
    }

    fn stage<Direction>(
        &mut self,
    ) -> Result<PreparedActivationV1<Direction>, super::FlowTopologyError> {
        if self.staged.is_some() {
            return Err(FlowTopologyError::Busy);
        }
        self.current
            .checked_add(1)
            .ok_or(FlowTopologyError::EpochExhausted)?;
        self.staged = Some(self.current);
        Ok(PreparedActivationV1 {
            expected_epoch: self.current,
            direction: std::marker::PhantomData,
        })
    }

    fn advance(&mut self) -> Result<(), super::FlowTopologyError> {
        if self.staged.is_some() {
            return Err(FlowTopologyError::Busy);
        }
        self.current = self
            .current
            .checked_add(1)
            .ok_or(FlowTopologyError::EpochExhausted)?;
        Ok(())
    }
}

pub(super) struct FlowSessionState {
    pub(super) authority: FlowAuthorityState,
    pub(super) timing_writer: IcmpTimingWriterCoreV1,
}

impl FlowSessionState {
    pub(super) fn new() -> Self {
        Self {
            timing_writer: IcmpTimingWriterCoreV1::new(),
            authority: FlowAuthorityState {
                flow: FlowPhase::Unlocked,
                client_flow: None,
                flow_claim: None,
                transition_generation: 0,
            },
        }
    }
}

impl SessionPoolTxLifecycleV1 {
    pub(in crate::net::flow_state) fn authorize_primary_rekey_admission(
        &self,
    ) -> Result<(), super::ReplyIdHandshakeInvariantError> {
        primary_rekey_admission_core(self.pool.has_live_reserve_candidate())
    }

    fn stage_activation_reset(
        &mut self,
    ) -> Result<PreparedTxActivationV1, super::FlowTopologyError> {
        self.activation_epoch.stage()
    }

    pub(super) fn activate_committed_session(&mut self, session_key: SessionKey) {
        self.activation_epoch.advance().unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!(
                "transmit activation epoch exhausted: {error}"
            ))
        });
        self.active.transmit = Some(session_key.session_id());
        self.active.peer_response = Some(session_key.response_session_id());
        self.pool.upstream_active_key = Some(session_key);
        self.pool.upstream_pool_generation = Some(session_key.generation());
        self.recovery.upstream_activation_confirmed = false;
    }

    pub(super) fn clear_transmit_session(&mut self) {
        if self.active.transmit.take().is_some() {
            self.activation_epoch.advance().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "transmit activation epoch exhausted while clearing: {error}"
                ))
            });
        }
    }

    pub(super) fn reflect_receive_session_for_debug(&mut self) -> bool {
        let changed = self.active.peer_response != self.active.transmit;
        if changed {
            self.activation_epoch.advance().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "transmit activation epoch exhausted while reflecting: {error}"
                ))
            });
            self.active.peer_response = self.active.transmit;
        }
        changed
    }

    pub(super) fn clear_active_recovery_session(&mut self) {
        let changed =
            self.active.transmit.take().is_some() || self.pool.upstream_active_key.is_some();
        self.pool.upstream_active_key = None;
        self.recovery.upstream_activation_confirmed = false;
        if changed {
            self.activation_epoch.advance().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "transmit activation epoch exhausted during recovery clear: {error}"
                ))
            });
        }
    }

    fn consume_exhausted_session(
        &mut self,
        exhausted_session: SessionId,
        drain_until: std::time::Instant,
    ) -> Result<TxPoolExhaustionV1, super::ReplyIdHandshakeInvariantError> {
        if self.active.transmit != Some(exhausted_session) {
            return Ok(self
                .active
                .transmit
                .map_or(TxPoolExhaustionV1::Superseded, TxPoolExhaustionV1::Active));
        }
        let exhausted_key = self
            .pool
            .upstream_active_key
            .filter(|key| key.session_id() == exhausted_session)
            .ok_or(super::ReplyIdHandshakeInvariantError)?;
        let Some(next) = self.pool.upstream_ready_sessions.pop_front() else {
            self.metrics.pool_empty_stalls = self.metrics.pool_empty_stalls.saturating_add(1);
            self.metrics.unready_handoffs = self.metrics.unready_handoffs.saturating_add(1);
            if self.depletion_claim.is_some() {
                return Ok(TxPoolExhaustionV1::OwnedByAnotherPacket);
            }
            self.depletion_claim = Some(exhausted_session);
            return Ok(TxPoolExhaustionV1::Claimed(TxDepletionClaimV1 {
                exhausted: exhausted_session,
            }));
        };
        self.metrics
            .ready_obligation_started_at
            .get_or_insert_with(std::time::Instant::now);
        self.depletion_claim = None;
        self.activation_epoch
            .advance()
            .map_err(|_| super::ReplyIdHandshakeInvariantError)?;
        self.publish_upstream_pool_change();
        if super::push_draining_session(
            &mut self.pool.upstream_draining_sessions,
            exhausted_key.response_key(),
            drain_until,
        ) {
            self.metrics.stale_session_evictions =
                self.metrics.stale_session_evictions.saturating_add(1);
        }
        self.active.transmit = Some(next.session_key.session_id());
        self.active.peer_response = Some(next.session_key.response_session_id());
        self.pool.upstream_active_key = Some(next.session_key);
        self.recovery.upstream_activation_confirmed = false;
        if next.session_key.generation() != exhausted_key.generation() {
            let ready_before = self.pool.upstream_ready_sessions.len();
            self.pool
                .upstream_ready_sessions
                .retain(|ready| ready.session_key.generation() == next.session_key.generation());
            if self.pool.upstream_ready_sessions.len() != ready_before {
                self.publish_upstream_pool_change();
            }
            if self
                .pool
                .upstream_reserve_handshake
                .as_ref()
                .is_some_and(|owner| {
                    owner.candidate.session_key.generation() != next.session_key.generation()
                })
            {
                drop(
                    self.pool
                        .begin_reserve_candidate_terminal()
                        .map_err(|_| super::ReplyIdHandshakeInvariantError)?
                        .retire(),
                );
            }
            self.pool.upstream_pool_generation = Some(next.session_key.generation());
            self.pool
                .session_ordinals
                .advance_past(next.session_key.ordinal());
            self.metrics.generation_rollovers = self.metrics.generation_rollovers.saturating_add(1);
        }
        self.control.upstream_reply_id_handshake = ReplyIdHandshake::Acked {
            instance: next.session_key.session_id().get(),
        };
        self.metrics.normal_handoffs = self.metrics.normal_handoffs.saturating_add(1);
        self.metrics.sequence_spaces_consumed =
            self.metrics.sequence_spaces_consumed.saturating_add(1);
        Ok(TxPoolExhaustionV1::Active(next.session_key.session_id()))
    }

    fn consume_depletion_claim(
        &mut self,
        claim: TxDepletionClaimV1,
    ) -> Result<SessionId, super::ReplyIdHandshakeInvariantError> {
        if self.depletion_claim != Some(claim.exhausted)
            || self.active.transmit != Some(claim.exhausted)
        {
            return Err(super::ReplyIdHandshakeInvariantError);
        }
        self.depletion_claim = None;
        Ok(claim.exhausted)
    }

    pub(super) fn clear_depletion_claim_for_reset(&mut self) {
        self.depletion_claim = None;
    }

    #[cfg(test)]
    pub(in crate::net::flow_state) const fn has_depletion_claim_for_test(&self) -> bool {
        self.depletion_claim.is_some()
    }
}

fn primary_rekey_admission_core(
    reserve_candidate_live: bool,
) -> Result<(), super::ReplyIdHandshakeInvariantError> {
    if reserve_candidate_live {
        return Err(super::ReplyIdHandshakeInvariantError);
    }
    Ok(())
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) fn weakened_primary_rekey_admission_for_model()
-> Result<(), super::ReplyIdHandshakeInvariantError> {
    primary_rekey_admission_core(false)
}

#[must_use]
pub(super) enum TxPoolExhaustionV1 {
    Active(SessionId),
    Claimed(TxDepletionClaimV1),
    OwnedByAnotherPacket,
    Superseded,
}

pub(super) struct TxDepletionClaimV1 {
    exhausted: SessionId,
}

impl SessionPoolRxLifecycleV1 {
    fn authorizes_prelock_receive_reserve(
        &self,
        candidate: super::PendingIcmpClientLock,
        observed_at: std::time::Instant,
    ) -> bool {
        let Some(anchor) = self.pending_icmp_client_lock else {
            return false;
        };
        if observed_at >= anchor.deadline
            || anchor.candidate.flow_key != candidate.flow_key
            || anchor.candidate.listener_flow != candidate.listener_flow
        {
            return false;
        }
        let (Some(anchor_key), Some(candidate_key)) =
            (anchor.candidate.session_key, candidate.session_key)
        else {
            return false;
        };
        anchor_key.ordinal() == 0
            && candidate_key.generation() == anchor_key.generation()
            && candidate_key.ordinal() > anchor_key.ordinal()
    }

    fn authorize_generation_advance(
        &mut self,
        advance: GenerationAdvance,
        observed_at: std::time::Instant,
        expires_at: std::time::Instant,
        flow_active: bool,
    ) -> bool {
        if !flow_active
            || self.pool.client_active_key != Some(advance.current())
            || advance.proposed_generation() == advance.current().generation()
        {
            return false;
        }
        let requested = super::GenerationAuthorization {
            current: advance.current(),
            proposed_generation: advance.proposed_generation(),
            expires_at,
        };
        match self.pool.client_generation_authorization {
            Some(existing)
                if existing.current == requested.current
                    && existing.proposed_generation == requested.proposed_generation =>
            {
                observed_at < existing.expires_at
            }
            Some(existing) if observed_at < existing.expires_at => false,
            _ => {
                self.pool.client_ready_sessions.retain(|candidate| {
                    candidate.session_key.generation() == advance.current().generation()
                        && !candidate.is_negotiating()
                });
                self.pool.client_generation_authorization = Some(requested);
                true
            }
        }
    }

    fn admit_client_candidate(
        &mut self,
        input: RxPoolCandidateAdmissionV1<'_>,
    ) -> Result<super::PendingIcmpClientLockSet, super::PendingIcmpClientLockMismatch> {
        let RxPoolCandidateAdmissionV1 {
            pending,
            transaction_key,
            started_s,
            trace,
            observed_at,
            deadline,
            flow_active,
            observations,
        } = input;
        if flow_active {
            self.expire_candidates(observed_at, observations);
            let session_key = pending
                .session_key
                .ok_or(super::PendingIcmpClientLockMismatch)?;
            let session_id = session_key.session_id();
            if self.active.receive == Some(session_id)
                || self.pool.client_ready_sessions.iter().any(|candidate| {
                    candidate.session_key == session_key && candidate.is_live_at(observed_at)
                })
                || self
                    .pool
                    .client_draining_sessions
                    .iter()
                    .any(|draining| draining.session_key == session_key)
            {
                return Ok(PendingIcmpClientLockSet::Reused);
            }
            let conflicting_generation = self
                .pool
                .client_active_key
                .is_some_and(|active| active.generation() != session_key.generation());
            let generation_advance_authorized = conflicting_generation
                && session_key.ordinal() == 0
                && self
                    .pool
                    .client_generation_authorization
                    .is_some_and(|authorization| {
                        observed_at < authorization.expires_at
                            && self.pool.client_active_key == Some(authorization.current)
                            && session_key.generation() == authorization.proposed_generation
                    });
            if (conflicting_generation
                && !generation_advance_authorized
                && !self.consume_client_reset_challenge(pending, observed_at))
                || self.pool.client_active_key.is_some_and(|active| {
                    active.generation() == session_key.generation()
                        && session_key.ordinal() <= active.ordinal()
                })
                || self
                    .pool
                    .client_retired_ordinals
                    .is_retired(session_key.ordinal())
            {
                return Err(super::PendingIcmpClientLockMismatch);
            }
            if generation_advance_authorized {
                self.pool.client_generation_authorization = None;
                self.pool.client_staged_generation = Some(session_key);
            }
            if self.pool.client_ready_sessions.len() == super::MAX_RECEIVE_SESSION_CANDIDATES {
                let Some((oldest_index, _)) = self
                    .pool
                    .client_ready_sessions
                    .iter()
                    .enumerate()
                    .filter_map(|(index, candidate)| {
                        candidate
                            .ready_installation_order()
                            .map(|order| (index, order))
                    })
                    .min_by_key(|(_, order)| *order)
                else {
                    return Err(super::PendingIcmpClientLockMismatch);
                };
                let evicted = self.pool.client_ready_sessions.swap_remove(oldest_index);
                if self
                    .pool
                    .client_retired_ordinals
                    .retire_exact(evicted.session_key.ordinal())
                    .is_err()
                {
                    self.metrics.sparse_retirement_exhaustions =
                        self.metrics.sparse_retirement_exhaustions.saturating_add(1);
                    return Err(super::PendingIcmpClientLockMismatch);
                }
                self.metrics.stale_session_evictions =
                    self.metrics.stale_session_evictions.saturating_add(1);
            }
            self.admit_negotiating_candidate(session_key, transaction_key, deadline);
            return Ok(PendingIcmpClientLockSet::Started);
        }

        match self.pending_icmp_client_lock {
            Some(existing) if existing.candidate != pending => {
                Err(super::PendingIcmpClientLockMismatch)
            }
            Some(existing) if observed_at < existing.deadline => {
                Ok(PendingIcmpClientLockSet::Reused)
            }
            Some(_) => Err(super::PendingIcmpClientLockMismatch),
            None => {
                if pending.reset_challenge != 0
                    && !self.consume_client_reset_challenge(pending, observed_at)
                {
                    return Err(super::PendingIcmpClientLockMismatch);
                }
                self.pending_icmp_client_lock = Some(super::TimedPendingIcmpClientLock {
                    candidate: pending,
                    transaction_key,
                    started_s,
                    trace,
                    deadline,
                });
                Ok(PendingIcmpClientLockSet::Started)
            }
        }
    }

    pub(super) fn take_pending_client_lock(&mut self) -> Option<SessionId> {
        self.pending_icmp_client_lock
            .take()
            .and_then(|pending| pending.candidate.session_id())
    }

    pub(super) fn expire_pending_client_lock(
        &mut self,
        now: std::time::Instant,
        observations: &super::ControlObservationLanes,
    ) -> Option<super::ExpiredPendingIcmpClientLock> {
        let pending = self.pending_icmp_client_lock?;
        if now < pending.deadline
            || observations.blocks_exact_key(pending.transaction_key, pending.deadline)
        {
            return None;
        }
        self.pending_icmp_client_lock = None;
        Some(super::ExpiredPendingIcmpClientLock {
            candidate: pending.candidate,
            started_s: pending.started_s,
            trace: pending.trace,
        })
    }

    fn consume_client_reset_challenge(
        &mut self,
        pending: super::PendingIcmpClientLock,
        now: std::time::Instant,
    ) -> bool {
        let Some(session_key) = pending.session_key else {
            return false;
        };
        let challenge_location = if self
            .reset_recovery
            .client_reset_challenge
            .is_some_and(|challenge| challenge.peer_flow == pending.flow_key)
        {
            None
        } else {
            self.reset_recovery
                .stateless_client_reset_challenges
                .iter()
                .position(|challenge| challenge.peer_flow == pending.flow_key)
        };
        let Some(mut challenge) =
            challenge_location.map_or(self.reset_recovery.client_reset_challenge, |index| {
                self.reset_recovery
                    .stateless_client_reset_challenges
                    .get(index)
                    .copied()
            })
        else {
            return false;
        };
        if challenge.consumed
            || now >= challenge.expires_at
            || pending.reset_challenge == 0
            || challenge.challenge.get() != pending.reset_challenge
            || challenge.peer_flow != pending.flow_key
            || pending.reset_evidence != Some(challenge.context)
            || session_key.ordinal() != 0
            || challenge.receiver_generation == Some(session_key.generation())
            || challenge.context.session_id() == session_key.session_id()
        {
            return false;
        }
        challenge.consumed = true;
        if let Some(index) = challenge_location {
            self.reset_recovery
                .stateless_client_reset_challenges
                .remove(index);
        } else {
            self.reset_recovery.client_reset_challenge = Some(challenge);
        }
        self.pool.client_staged_generation = Some(session_key);
        self.reset_recovery.reset_challenges_consumed = self
            .reset_recovery
            .reset_challenges_consumed
            .saturating_add(1);
        true
    }

    pub(super) fn expire_candidates(
        &mut self,
        now: std::time::Instant,
        observations: &super::ControlObservationLanes,
    ) {
        let mut expired = [None; super::MAX_RECEIVE_SESSION_CANDIDATES];
        let mut expired_len = 0;
        self.pool.client_ready_sessions.retain_mut(|candidate| {
            let blocked = observations
                .blocks_exact_key(candidate.transaction_key, candidate.absolute_deadline());
            if candidate.expire_if_due(now, blocked) {
                expired[expired_len] = Some(candidate.session_key.ordinal());
                expired_len += 1;
                false
            } else {
                true
            }
        });
        for ordinal in expired.into_iter().take(expired_len).flatten() {
            if self
                .pool
                .client_retired_ordinals
                .retire_exact(ordinal)
                .is_err()
            {
                self.metrics.sparse_retirement_exhaustions =
                    self.metrics.sparse_retirement_exhaustions.saturating_add(1);
            }
        }
        self.metrics.candidate_expirations = self
            .metrics
            .candidate_expirations
            .saturating_add(expired_len as u64);
    }

    fn stage_activation_reset(
        &mut self,
    ) -> Result<PreparedRxActivationV1, super::FlowTopologyError> {
        self.activation_epoch.stage()
    }

    pub(super) fn activate_pending_for_flow_publication(&mut self) -> bool {
        let pending = self
            .pending_icmp_client_lock
            .and_then(|pending| pending.candidate.session_key);
        let changed = pending.is_some_and(|pending| self.pool.client_active_key != Some(pending));
        if let Some(session_key) = pending {
            self.activation_epoch.advance().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "receive activation epoch exhausted while publishing flow: {error}"
                ))
            });
            self.active.receive = Some(session_key.session_id());
            self.active.peer_response = Some(session_key.response_session_id());
            self.pool.client_active_key = Some(session_key);
        }
        self.pending_icmp_client_lock = None;
        changed
    }

    fn admit_negotiating_candidate(
        &mut self,
        session_key: SessionKey,
        transaction_key: super::ControlTransactionKeyV1,
        deadline: std::time::Instant,
    ) {
        self.pool
            .client_ready_sessions
            .push(ReceiveCandidate::negotiating(
                session_key,
                transaction_key,
                deadline,
            ));
    }

    fn begin_candidate_ack(
        &mut self,
        session_key: SessionKey,
        observed_at: std::time::Instant,
    ) -> Result<Option<rx_admission::ClientCandidateAckLeaseV1>, super::PendingIcmpClientLockMismatch>
    {
        let Some(index) = self
            .pool
            .client_ready_sessions
            .iter()
            .position(|candidate| candidate.session_key == session_key)
        else {
            return if self.pool.client_active_key == Some(session_key) {
                Ok(None)
            } else {
                Err(super::PendingIcmpClientLockMismatch)
            };
        };
        let pool = &mut self.pool;
        let permit = pool.client_ready_sessions[index]
            .begin_ack_send(observed_at, &mut pool.next_receive_installation_order)?;
        Ok(
            permit.map(|permit| rx_admission::ClientCandidateAckLeaseV1 {
                session_key,
                permit,
            }),
        )
    }

    fn complete_candidate_ack(
        &mut self,
        lease: rx_admission::ClientCandidateAckLeaseV1,
        completion: SessionControlSendEvidenceV1,
    ) -> Result<(), super::PendingIcmpClientLockMismatch> {
        let Some(index) = self
            .pool
            .client_ready_sessions
            .iter()
            .position(|candidate| candidate.session_key == lease.session_key)
        else {
            return if self.pool.client_active_key == Some(lease.session_key) {
                Ok(())
            } else {
                Err(super::PendingIcmpClientLockMismatch)
            };
        };
        self.pool.client_ready_sessions[index].complete_ack_send(lease.permit, completion)
    }

    fn consume_promotable_session(
        &mut self,
        session_id: SessionId,
    ) -> Result<bool, super::PendingIcmpClientLockMismatch> {
        if self.active.receive == Some(session_id) {
            return Ok(false);
        }
        let Some(index) = self.pool.client_ready_sessions.iter().position(|ready| {
            ready.session_key.session_id() == session_id && ready.is_promotable()
        }) else {
            return Err(super::PendingIcmpClientLockMismatch);
        };
        let next = self.pool.client_ready_sessions.swap_remove(index);
        let drain_until = next.absolute_deadline();
        if self
            .pool
            .client_retired_ordinals
            .is_retired(next.session_key.ordinal())
        {
            return Err(super::PendingIcmpClientLockMismatch);
        }
        if let Some(active) = self.pool.client_active_key {
            if active.generation() != next.session_key.generation() {
                if self.pool.client_staged_generation != Some(next.session_key) {
                    return Err(super::PendingIcmpClientLockMismatch);
                }
                self.pool.client_retired_ordinals = Default::default();
                self.pool.client_staged_generation = None;
                self.reset_recovery.client_reset_challenge = None;
            } else {
                if next.session_key.ordinal() <= active.ordinal() {
                    return Err(super::PendingIcmpClientLockMismatch);
                }
                self.reset_recovery.client_reset_challenge = None;
                self.pool
                    .client_retired_ordinals
                    .retire_through(next.session_key.ordinal().saturating_sub(1));
            }
        }
        self.pool.client_ready_sessions.retain(|candidate| {
            candidate.session_key.generation() == next.session_key.generation()
                && candidate.session_key.ordinal() > next.session_key.ordinal()
        });
        if let Some(previous) = self.pool.client_active_key
            && super::push_draining_session(
                &mut self.pool.client_draining_sessions,
                previous,
                drain_until,
            )
        {
            self.metrics.stale_session_evictions =
                self.metrics.stale_session_evictions.saturating_add(1);
        }
        self.activation_epoch
            .advance()
            .map_err(|_| super::PendingIcmpClientLockMismatch)?;
        self.active.receive = Some(session_id);
        self.active.peer_response = Some(next.session_key.response_session_id());
        self.pool.client_active_key = Some(next.session_key);
        Ok(true)
    }
}
