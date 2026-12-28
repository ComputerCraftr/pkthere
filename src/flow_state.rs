use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::ControlPlaneCellV1;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::tags::FlowReservation;
use crate::authority::tags::Maintenance;
use crate::authority::tags::SessionControl;
use crate::authority::tags::SessionPoolRxV1;
use crate::authority::tags::SessionPoolTxV1;
use crate::diagnostics::PacketTraceId;
use crate::flow_claim::CommittedFlowClaimV1;
use crate::flow_key::{ClientFlowKey, SocketLegFlow};
use crate::net::framing_shim::{
    ChallengeControl, PoolGeneration, RejectedFrameEvidence, ResetRequired, SessionId, SessionKey,
};
use crate::net::managed_socket::ManagedWakePair;
use crate::net::payload::ControlPacketProxyV1;
use crate::net::sock_mgr::transaction_lock::ManagerTransactionV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};

#[path = "net/icmp_sequence.rs"]
pub(crate) mod icmp_sequence;

#[path = "flow_state/workspace.rs"]
mod workspace;
pub(crate) use workspace::{
    ACTIVITY_LANE_BYTES, CONTROL_OBSERVATION_LANE_BYTES, FlowRuntimeWorkspaceDimensionsV1,
    MAX_CONCURRENT_SESSION_CANDIDATES, MAX_DRAINING_SESSIONS, MAX_RECEIVE_SESSION_CANDIDATES,
    MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1,
};
use workspace::{
    CONTROL_OBSERVATION_WORDS, CONTROL_SEND_POOL_CAPACITY, MAX_HANDSHAKE_RETRY_ATTEMPTS,
    MAX_OBSERVATION_GENERATION, MAX_STATELESS_RESET_CHALLENGES, NO_MAINTENANCE_DEADLINE,
    OBSERVATION_OBSERVED, OBSERVATION_PHASE_MASK, OBSERVATION_POLLING,
    ORDINAL_RETIREMENT_WINDOW_BITS,
};

pub(crate) use session_authority::FlowAuthorityState;
#[cfg(test)]
pub(crate) use session_authority::actual_session_workspace_capacities_for_test;
pub(crate) use session_authority::session_workspace_dimensions_v1;
pub(crate) use worker_capability::WORKER_COMMAND_WAKE_SLOT_BYTES_V1;

#[must_use]
pub(crate) struct FlowRuntimeStateV1 {
    ownership_id: FlowOwnershipIdV1,
    worker: Arc<worker_capability::WorkerFlowSharedV1>,
    sessions: ControlPlaneCellV1<SessionControl, FlowSessionState>,
    session_pool_tx: ControlPlaneCellV1<SessionPoolTxV1, SessionPoolTxLifecycleV1>,
    session_pool_rx: ControlPlaneCellV1<SessionPoolRxV1, SessionPoolRxLifecycleV1>,
    client_flow_reservation: Arc<ManagerTransactionV1<FlowReservation>>,
    maintenance_published_epoch: AuthorityAtomic<Maintenance, AtomicU64>,
    maintenance_repair_owner: AuthorityAtomic<Maintenance, AtomicBool>,
    handshake_timeout: Duration,
    ready_publication_finality: ReadyPublicationFinalityCoreV1,
}

impl ReviewedSynchronizationOwnerV1 for FlowRuntimeStateV1 {}

/// Non-cloneable stable-arena capability for the exact flow that minted a
/// control-send task. The pointer and its target live in this sealed core so
/// the target lifetime and generation validation cannot drift independently.
#[must_use = "control-send completion authority must return through its exact task"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(in crate::net::flow_state) struct ReplyIdControlCompletionAuthorityV1 {
    state: NonNull<FlowRuntimeStateV1>,
    owner: FlowOwnershipIdV1,
}

// SAFETY: this capability never exposes mutable access. Its pointer addresses
// an Arc-backed flow-arena entry whose lifetime strictly contains the control
// SPSC lanes, and the private owner generation is revalidated before use.
unsafe impl Send for ReplyIdControlCompletionAuthorityV1 {}

impl ReplyIdControlCompletionAuthorityV1 {
    pub(in crate::net::flow_state) fn mint(state: &FlowRuntimeStateV1) -> Self {
        Self {
            state: NonNull::from(state),
            owner: state.ownership_id(),
        }
    }

    pub(in crate::net::flow_state) fn state(
        &self,
    ) -> Result<&FlowRuntimeStateV1, ReplyIdHandshakeInvariantError> {
        // SAFETY: construction is private and the flow arena outlives all
        // control lanes. Generation validation excludes a recycled owner.
        let state = unsafe { self.state.as_ref() };
        (state.ownership_id() == self.owner)
            .then_some(state)
            .ok_or(ReplyIdHandshakeInvariantError)
    }
}

impl std::ops::Deref for FlowRuntimeStateV1 {
    type Target = worker_capability::WorkerFlowSharedV1;

    fn deref(&self) -> &Self::Target {
        &self.worker
    }
}

#[path = "flow_state/deferred_control.rs"]
mod deferred_control;
pub(crate) use deferred_control::DeferredPeerControl;
use observations::core as observation_core;
#[path = "flow_state/observations.rs"]
mod observations;
#[path = "flow_state/recovery_core.rs"]
mod recovery_core;
#[path = "flow_state/relay_reply.rs"]
mod relay_reply;
#[path = "flow_state/session_lifecycles.rs"]
mod session_lifecycles;
pub(crate) use relay_reply::{
    ArmedRelayReplyV1, DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1, ProductionRelayReplyCoreV1,
    RelayReplyRejectionV1, RelayReplyRestorationAuthorityV1, RelayReplyStorageAuthorityV1,
    relay_reply_workspace_bytes_v1,
};
#[cfg(test)]
pub(crate) use runtime::UpstreamRekeyEventV1;
pub(crate) use session_authority::TxBufferedRolloverCompletionV1;
pub(crate) use session_authority::{
    RxCandidateCompletionV1, RxCandidateReplyOwnerV1, RxInitialCandidateActivationV1,
};
pub(crate) use session_lifecycles::take_retained_owner_v1;

pub(crate) use icmp_sequence::TxHandshakeAckObservationV1;
#[cfg(test)]
pub(crate) use observations::publish_control_observation_fixture_v1;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use observations::receive_control_observation_fixture_v1;
use observations::{ActivityLane, ControlObservationLane, ControlObservationLanes};
pub(crate) use observations::{
    ControlObservationGuardV1, ControlTransactionKeyV1, OwnedRxCandidateObservationV1,
    OwnedRxGenerationObservationV1, OwnedTxHandshakeObservationV1, OwnedTxPoolControlObservationV1,
    PollingControlObservationV1, ReceivedControlObservationV1, RxCandidateObservationV1,
    RxGenerationObservationV1, TxHandshakeAckExecutionV1, TxHandshakeAckRouteV1,
    TxHandshakeControlClassificationV1, TxPoolControlClassificationV1,
    VerifiedTxControlObservationV1,
};

#[repr(align(128))]
struct WorkerCommandWakeInnerV1 {
    pair: ManagedWakePair,
    lane: usize,
}

#[must_use]
pub(crate) struct WorkerCommandWakeRegistrationV1<'state> {
    inner: &'state WorkerCommandWakeInnerV1,
}

impl WorkerCommandWakeRegistrationV1<'_> {
    pub(crate) fn completion_lane_for_transport(
        &self,
        transport: &WorkerFlowCapabilityV1,
    ) -> Option<usize> {
        transport
            .worker_command_wakes
            .get(self.inner.lane)
            .and_then(AuthorityOnceLock::get)
            .filter(|inner| std::ptr::eq(*inner, self.inner))
            .map(|inner| inner.lane)
    }
    pub(crate) fn receiver(&self) -> &std::net::UdpSocket {
        self.inner.pair.receiver()
    }

    pub(crate) fn drain(&self) -> std::io::Result<()> {
        self.inner.pair.drain()
    }
}

#[path = "flow_state/ownership.rs"]
mod ownership;
use ownership::{ClientFlowReservationOwnerV1, ClientFlowStateOwnerV1};
pub(super) use ownership::{FlowReservationOwnerV1, FlowStateOwnerV1};

#[must_use = "client-flow transaction must commit, cancel, or fail closed"]
pub(crate) struct ClientFlowTransactionV1<'a> {
    state: std::mem::ManuallyDrop<ClientFlowStateOwnerV1<'a>>,
    resources: std::mem::ManuallyDrop<ClientFlowTransactionResourcesV1<'a>>,
    expected_epoch: u64,
    publication_epoch: u64,
    state_armed: bool,
}

struct ClientFlowTransactionResourcesV1<'a> {
    ready_publication: Option<session_authority::PendingReadyPublicationV1>,
    topology: Option<FlowTopologyWriteTransactionV1<'a>>,
    pending_visibility: Option<FlowVisibilityActionV1<'a>>,
    reservation: Option<ClientFlowReservationOwnerV1<'a>>,
}

enum FlowVisibilityActionV1<'state> {
    PublishCommitted(topology::SessionCommittedTopology<'state>),
    PublishManager(topology::PreparedTopology<'state>),
}

/// A topology phase borrowed from one live client-flow reservation.
///
/// Keeping the outer reservation borrowed prevents its FIFO token and topology
#[must_use]
pub(crate) struct ClientFlowTopologyTransactionV1<'reservation, 'state> {
    owner: &'reservation mut ClientFlowTransactionV1<'state>,
    topology: topology::FlowTopologyWriteTransactionV1<'state>,
}

#[path = "flow_state/reservation.rs"]
mod reservation;
pub(crate) use reservation::FlowOwnershipIdV1;
pub(crate) use reservation::ready_observation::ReadyPublicationFinalityCoreV1;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use reservation::weakened_cancel_without_snapshot_for_loom;
pub(crate) use reservation::{
    ClientFlowSocketTransitionsApplied, CommittedClientFlowTopology, PreparedClientFlowTopology,
    StagedClientFlowPublicationV1,
};
#[path = "flow_state/topology.rs"]
mod topology;
#[path = "flow_state/topology_types.rs"]
mod topology_types;
#[cfg(test)]
pub(crate) use topology::DEFAULT_FLOW_READER_LANES;
#[path = "flow_state/topology_typestate.rs"]
mod topology_typestate;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "flow_state/topology_typestate_loom.rs"]
mod topology_typestate_loom;
pub(crate) use runtime::{OwnedClientFlowReservationV1, PendingClientFlowReservationV1};
#[cfg(test)]
pub(crate) use topology::FlowTopologyV1;
pub(crate) use topology::{
    FLOW_READER_LANE_BYTES, FlowTopologyReadPermitV1, FlowTopologyWriteTransactionV1,
};
pub(crate) use topology_types::{FlowReaderLane, FlowTopologyError};
#[path = "flow_state/errors.rs"]
mod errors;
pub(crate) use errors::{FlowAuthorityError, FlowMutationError, RecoveryPayloadRetention};

#[path = "flow_state/runtime.rs"]
mod runtime;
#[path = "flow_state/worker_capability.rs"]
mod worker_capability;
pub(crate) use runtime::UpstreamRecoveryRequest;
pub(crate) use runtime::{
    PreparedTxSessionIdentityV1, RecoveryPacketClaimV1, RecoveryPayloadSendTaskV1,
};
pub(crate) use worker_capability::{WorkerFlowCapabilityV1, WorkerFlowSharedV1};
#[path = "flow_state/session_authority.rs"]
mod session_authority;
pub(crate) use icmp_sequence::SessionActivationSequenceEvidenceV1;
pub(crate) use session_authority::TxPoolMaintenanceOutcomeV1;
use session_authority::{
    FlowPhase, FlowSessionState, RxActiveSessionV1, SessionPoolRxLifecycleV1,
    SessionPoolTxLifecycleV1, TxActiveSessionV1,
};
pub(crate) use session_authority::{
    PreparedBufferedTxRolloverRequestV1, TxPoolMaintenanceAttemptV1, TxPoolMaintenanceErrorV1,
};

fn advance_nonwrapping_epoch(epoch: &mut u64, exhausted: &mut bool) {
    match epoch.checked_add(1) {
        Some(next) => *epoch = next,
        None => *exhausted = true,
    }
}

impl SessionPoolTxLifecycleV1 {
    fn requires_immediate_maintenance(&self) -> bool {
        if self.active.transmit.is_none() {
            return false;
        }
        if self.pool.session_ordinals.requires_generation_advance() {
            return self.pool.upstream_generation_advance.is_none()
                && !self
                    .pool
                    .upstream_reserve_handshake
                    .as_ref()
                    .is_some_and(|owner| owner.candidate.control.in_flight());
        }
        self.pool.upstream_ready_sessions.len()
            + usize::from(self.pool.upstream_reserve_handshake.is_some())
            < self.pool.ready_session_target
            && !self.pool.has_live_reserve_candidate()
    }

    fn publish_upstream_pool_change(&mut self) {
        advance_nonwrapping_epoch(
            &mut self.pool.upstream_pool_epoch,
            &mut self.pool.upstream_pool_epoch_exhausted,
        );
    }

    fn invalidate_control_leases(&mut self) -> session_lifecycles::InvalidatedControlLeasesV1 {
        session_lifecycles::InvalidatedControlLeasesV1::advance(self)
    }

    fn defer_peer_control(&mut self, control: DeferredPeerControl) -> bool {
        if let Some(existing) = self
            .recovery
            .upstream_deferred_peer_controls
            .iter_mut()
            .find(|existing| existing.same_control(control))
        {
            existing.retain_earliest_observation(control);
            return true;
        }
        if self
            .recovery
            .upstream_deferred_peer_controls
            .iter()
            .any(|existing| existing.same_data_identity(control))
        {
            return false;
        }
        if self.recovery.upstream_deferred_peer_controls.len() >= MAX_RECEIVE_SESSION_CANDIDATES {
            return false;
        }
        self.recovery
            .upstream_deferred_peer_controls
            .push_back(control);
        true
    }

    fn reset_for_activation_publication(
        &mut self,
        reset_cause: session_authority::SessionActivationResetCauseV1,
    ) -> ResetHandshakeFinalityV1 {
        let invalidated_leases = self.invalidate_control_leases();
        let previous = std::mem::replace(
            &mut self.control.upstream_reply_id_handshake,
            ReplyIdHandshake::NotRequired,
        );
        let mut handshake_payload = None;
        let dropped = match previous {
            ReplyIdHandshake::Sending {
                identity,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                attempts,
                cancellation: _,
            } => {
                self.control.upstream_reply_id_handshake = ReplyIdHandshake::Sending {
                    identity,
                    cancellation: Some(reset_cause.into_handshake_cause()),
                    expected_ack_destination_id,
                    instance,
                    started_s,
                    absolute_deadline,
                    attempts,
                };
                None
            }
            ReplyIdHandshake::Committing {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation: _,
            } => {
                let payload = commit.payload();
                let dropped = DroppedReplyIdHandshakeV1 {
                    expected_ack_destination_id,
                    instance,
                    buffered_len: payload.payload_len(),
                    buffered_trace: payload.trace(),
                };
                self.control.upstream_reply_id_handshake = ReplyIdHandshake::Committing {
                    commit,
                    control,
                    expected_ack_destination_id,
                    instance,
                    started_s,
                    absolute_deadline,
                    cancellation: Some(reset_cause.into_handshake_cause()),
                };
                Some(dropped)
            }
            ReplyIdHandshake::ManagerPublished {
                commit,
                control,
                expected_ack_destination_id,
                instance,
                started_s,
                absolute_deadline,
                cancellation: _,
            } => {
                let payload = commit.payload();
                let dropped = DroppedReplyIdHandshakeV1 {
                    expected_ack_destination_id,
                    instance,
                    buffered_len: payload.payload_len(),
                    buffered_trace: payload.trace(),
                };
                self.control.upstream_reply_id_handshake = ReplyIdHandshake::ManagerPublished {
                    commit,
                    control,
                    expected_ack_destination_id,
                    instance,
                    started_s,
                    absolute_deadline,
                    cancellation: Some(reset_cause.into_handshake_cause()),
                };
                Some(dropped)
            }
            other => match other {
                ReplyIdHandshake::Pending {
                    expected_ack_destination_id,
                    instance,
                    payload,
                    control,
                    ..
                } => {
                    let evidence = DroppedReplyIdHandshakeV1 {
                        expected_ack_destination_id,
                        instance,
                        buffered_len: payload.payload_len(),
                        buffered_trace: payload.trace(),
                    };
                    self.pool.recycle_control_send(
                        control.invalidate_leases(&invalidated_leases).retire(),
                    );
                    handshake_payload = Some(payload);
                    Some(evidence)
                }
                ReplyIdHandshake::AckedRetryable {
                    commit,
                    expected_ack_destination_id,
                    instance,
                    ..
                } => {
                    let payload = commit.payload();
                    let evidence = Some(DroppedReplyIdHandshakeV1 {
                        expected_ack_destination_id,
                        instance,
                        buffered_len: payload.payload_len(),
                        buffered_trace: payload.trace(),
                    });
                    handshake_payload = Some(
                        commit
                            .bind_terminal_cause(reset_cause.into_handshake_cause())
                            .terminalize(),
                    );
                    evidence
                }
                ReplyIdHandshake::NotRequired | ReplyIdHandshake::Acked { .. } => None,
                ReplyIdHandshake::Sending { .. }
                | ReplyIdHandshake::Committing { .. }
                | ReplyIdHandshake::ManagerPublished { .. } => fatal_invariant_or_shutdown_static(
                    "reset handshake phase escaped its dedicated ownership branch",
                ),
            },
        };
        self.active = TxActiveSessionV1::default();
        if !self.pool.upstream_ready_sessions.is_empty() {
            self.pool.upstream_ready_sessions.clear();
            self.publish_upstream_pool_change();
        }
        self.pool
            .retire_controls_after_lease_invalidation(&invalidated_leases);
        self.control.upstream_pending_key = None;
        self.control.upstream_pending_challenge = None;
        // Reset cancels this generation's replenishment obligation. Keep
        // historical publication measurements, but never age a cancelled
        // obligation while the new flow is inactive.
        self.metrics.ready_obligation_started_at = None;
        self.pool.upstream_active_key = None;
        self.clear_depletion_claim_for_reset();
        self.pool.upstream_pool_generation = None;
        self.pool.session_ordinals.reset();
        self.pool.upstream_draining_sessions.clear();
        let recovery_finality = self
            .recovery
            .upstream_recovery_payload
            .as_mut()
            .and_then(|recovery| recovery.send.take())
            .map(|send| send.bind_reset_finality(invalidated_leases).finish());
        let (recovery_payload, recovery_finished) = match recovery_finality {
            Some(transition) => match transition {
                recovery_core::RecoveryShutdownTransitionV1::Finished(payload) => {
                    (Some(payload.finish()), true)
                }
                recovery_core::RecoveryShutdownTransitionV1::AwaitingSendCompletion(core) => {
                    if let Some(recovery) = self.recovery.upstream_recovery_payload.as_mut() {
                        recovery.send = Some(core);
                    }
                    (None, false)
                }
            },
            None => (None, false),
        };
        if recovery_finished {
            self.recovery.upstream_recovery_payload = None;
        }
        self.recovery.upstream_same_generation_fallback = None;
        self.recovery.upstream_deferred_peer_controls.clear();
        self.recovery.upstream_activation_confirmed = false;
        ResetHandshakeFinalityV1 {
            evidence: dropped,
            handshake_payload,
            recovery_payload,
        }
    }

    fn earliest_maintenance_deadline(&self) -> Option<Instant> {
        let mut earliest = None;
        let mut include = |candidate: Instant| {
            earliest = Some(earliest.map_or(candidate, |current: Instant| current.min(candidate)));
        };
        match &self.control.upstream_reply_id_handshake {
            ReplyIdHandshake::Pending {
                absolute_deadline,
                control,
                ..
            } => {
                include(*absolute_deadline);
                include(control.next_attempt());
            }
            ReplyIdHandshake::Committing {
                absolute_deadline, ..
            }
            | ReplyIdHandshake::ManagerPublished {
                absolute_deadline, ..
            }
            | ReplyIdHandshake::Sending {
                absolute_deadline, ..
            } => include(*absolute_deadline),
            ReplyIdHandshake::AckedRetryable {
                absolute_deadline,
                next_attempt,
                ..
            } => {
                include(*absolute_deadline);
                include(*next_attempt);
            }
            ReplyIdHandshake::NotRequired | ReplyIdHandshake::Acked { .. } => {}
        }
        if let Some(owner) = &self.pool.upstream_reserve_handshake {
            let candidate = &owner.candidate;
            include(owner.publication_deadline);
            include(candidate.control.deadline());
            include(candidate.control.next_attempt());
        }
        if let Some(advance) = &self.pool.upstream_generation_advance {
            include(advance.control.deadline());
            include(advance.control.next_attempt());
        }
        for draining in &self.pool.upstream_draining_sessions {
            include(draining.expires_at);
        }
        if let Some(recovery) = &self.recovery.upstream_recovery_payload {
            if let Some(deadline) = recovery.absolute_deadline() {
                include(deadline);
            }
            if let Some(when) = recovery
                .send
                .as_ref()
                .and_then(|send| send.retry_deadline())
            {
                include(when);
            }
        }
        earliest
    }
}

impl SessionPoolRxLifecycleV1 {
    fn reset_for_activation_publication(&mut self) {
        self.active = RxActiveSessionV1::default();
        self.pending_icmp_client_lock = None;
        self.pool.client_active_key = None;
        self.pool.client_staged_generation = None;
        self.pool.client_retired_ordinals = OrdinalRetirementWindow::default();
        self.pool.client_ready_sessions.clear();
        self.pool.next_receive_installation_order = 0;
        self.pool.client_generation_authorization = None;
        self.pool.client_draining_sessions.clear();
        self.reset_recovery.client_reset_challenge = None;
        self.reset_recovery
            .stateless_client_reset_challenges
            .clear();
        self.reset_recovery.stateless_reset_response_budgets.clear();
    }

    fn earliest_maintenance_deadline(&self) -> Option<Instant> {
        let candidate_deadline = self
            .pool
            .client_ready_sessions
            .iter()
            .filter(|candidate| candidate.ready_installation_order().is_none())
            .map(|candidate| candidate.absolute_deadline())
            .min();
        let authorization_deadline = self
            .pool
            .client_generation_authorization
            .map(|authorization| authorization.expires_at);
        let draining_deadline = self
            .pool
            .client_draining_sessions
            .iter()
            .map(|draining| draining.expires_at)
            .min();
        let challenge_deadline = self
            .reset_recovery
            .client_reset_challenge
            .map(|challenge| challenge.expires_at)
            .into_iter()
            .chain(
                self.reset_recovery
                    .stateless_client_reset_challenges
                    .iter()
                    .map(|challenge| challenge.expires_at),
            )
            .min();
        [
            candidate_deadline,
            authorization_deadline,
            draining_deadline,
            challenge_deadline,
            self.pending_icmp_client_lock
                .map(|pending| pending.deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

impl FlowSessionState {
    fn has_flow_authority(&self) -> bool {
        self.authority.flow != FlowPhase::Unlocked || self.authority.client_flow.is_some()
    }

    fn reset_for_activation_publication(&mut self) -> Option<CommittedFlowClaimV1> {
        if self.has_flow_authority() {
            self.authority.transition_generation = self
                .authority
                .transition_generation
                .checked_add(1)
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "flow transition generation exhausted during reset",
                    )
                });
        }
        self.authority.flow = FlowPhase::Unlocked;
        self.authority.client_flow = None;
        self.authority.flow_claim.take()
    }
}
#[path = "flow_state/session_state.rs"]
mod session_state;
#[path = "flow_state/snapshot_publication.rs"]
mod snapshot_publication;
pub(crate) use recovery_core::CompletedRecoverySendV1;

/// Sealed evidence produced by the actual first recovery send.  Completion
/// time is sampled here, rather than accepted from a lifecycle caller.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryInitialSendCompletionV1 {
    session: SessionId,
    sequence: u16,
    outcome: InitialSendOutcomeV1,
    completed_at: Instant,
}

#[derive(Clone, Copy)]
enum InitialSendOutcomeV1 {
    Sent,
    Failed,
}
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryPayloadRetentionV1 {
    deadline: Instant,
    completion: RecoveryInitialSendCompletionV1,
}

/// Completion minted only by the actual bound retry operation or its closed
/// modeled backend. The task identity, outcome and timestamp never project
/// out to a caller that could reconstruct a different terminal decision.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryRetrySendCompletionV1 {
    token: RecoveryPayloadSendKeyV1,
    outcome: RetrySendOutcomeV1,
    completed_at: Instant,
}

enum RetrySendOutcomeV1 {
    Sent { sequence: u16 },
    Failed,
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use recovery_core::RecoverySendLeaseV1;
#[cfg(test)]
pub(crate) use runtime::RecoveryPayloadSendCompletionV1;
use runtime::SameGenerationFallback;
#[cfg(test)]
use session_state::fresh_nonzero_challenge_from_test_result;
pub(crate) use session_state::initialize_global_reset_response_budget;
use session_state::{
    DrainingSession, GenerationAdvanceHandshakeV1, GenerationAuthorization,
    OrdinalRetirementWindow, ReadySession, ReceiveCandidate, RecoveryPayloadV1,
    ReserveReplyIdHandshakeV1, ResetResponseBudget, StatelessResetResponseBudget,
    active_session_count, expire_draining_sessions, fresh_nonzero_challenge,
    global_reset_response_budget, inspect_existing_reset_challenge,
    inspect_stateless_reset_challenge, push_draining_session, session_admission_snapshot,
    upstream_data_evidence, upstream_inflight_reset_session_matches,
    upstream_reset_identity_matches, upstream_reset_matches,
};
pub(crate) use session_state::{
    FlowAdmissionSnapshot, PacketFlowSnapshot, PacketSessionAdmission, RecoveryPayloadSendKeyV1,
    ResetChallenge, ResetChallengeIssue, ResetRecoveryMetricsSnapshot, RxPromotableCandidateV1,
    SessionAdmissionSnapshot, SessionPoolMetricsSnapshot, SessionPoolSnapshot,
    SessionPoolStateSnapshot,
};
use session_state::{RecoveryPayloadSendLeaseV1, RecoveryPayloadSendTokenV1};
pub(crate) use snapshot_publication::FlowSnapshotViewV1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingClientControl {
    Negotiate {
        reply_id: u16,
    },
    ChallengeNegotiate {
        reply_id: u16,
        receiver_generation: Option<PoolGeneration>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingIcmpClientLock {
    pub(crate) flow_key: ClientFlowKey,
    pub(crate) listener_flow: SocketLegFlow,
    pub(crate) session_key: Option<SessionKey>,
    pub(crate) observed_control: Option<PendingClientControl>,
    pub(crate) reset_challenge: u64,
    pub(crate) reset_evidence: Option<RejectedFrameEvidence>,
}

#[derive(Clone, Copy)]
struct TimedPendingIcmpClientLock {
    candidate: PendingIcmpClientLock,
    transaction_key: ControlTransactionKeyV1,
    started_s: u64,
    trace: PacketTraceId,
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpiredPendingIcmpClientLock {
    pub(crate) candidate: PendingIcmpClientLock,
    pub(crate) started_s: u64,
    pub(crate) trace: PacketTraceId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingIcmpClientLockMismatch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingIcmpClientLockSet {
    Started,
    Reused,
}

enum ReplyIdHandshake {
    NotRequired,
    Pending {
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        absolute_deadline: Instant,
        payload: ControlPacketProxyV1,
        control: session_lifecycles::ControlSendV1,
    },
    Committing {
        commit: handshake::commit_core::CommittingHandshakeV1<ControlPacketProxyV1>,
        control: session_lifecycles::ControlSendV1,
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        absolute_deadline: Instant,
        cancellation: Option<HandshakeAsyncCauseOwnerV1>,
    },
    ManagerPublished {
        commit: handshake::commit_core::ManagerPublishedHandshakeV1<ControlPacketProxyV1>,
        control: session_lifecycles::ControlSendV1,
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        absolute_deadline: Instant,
        cancellation: Option<HandshakeAsyncCauseOwnerV1>,
    },
    Sending {
        identity: u64,
        cancellation: Option<HandshakeAsyncCauseOwnerV1>,
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        absolute_deadline: Instant,
        attempts: u32,
    },
    AckedRetryable {
        commit: handshake::commit_core::RetryableHandshakeV1<ControlPacketProxyV1>,
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        absolute_deadline: Instant,
        next_attempt: Instant,
        attempts: u32,
    },
    Acked {
        instance: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum HandshakeAsyncCauseOwnerV1 {
    Timeout,
    Reset,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ReplyIdHandshakeCommitTokenV1 {
    instance: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReplyIdHandshakeInvariantError;

#[derive(Debug, PartialEq, Eq)]
#[must_use = "control-session storage must be installed by its Tx lifecycle owner"]
pub(crate) struct PreparedControlSessionInstallationV1 {
    session: SessionId,
}

impl PreparedControlSessionInstallationV1 {
    pub(crate) fn into_session(self) -> SessionId {
        self.session
    }
}

#[must_use = "a successful control-plane handshake start must install its sequence resource"]
pub(crate) struct ControlPlaneHandshakeStartOutcomeV1 {
    sequence_publication: Option<PreparedControlSessionInstallationV1>,
}

impl ControlPlaneHandshakeStartOutcomeV1 {
    pub(crate) fn into_sequence_publication(self) -> Option<PreparedControlSessionInstallationV1> {
        self.sequence_publication
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UpstreamSessionRecovery {
    Deferred,
    Ignored,
    Recovered {
        handshake: ReplyIdHandshakeBegin,
        sequence_publication: Option<PreparedControlSessionInstallationV1>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyIdHandshakeTransitionError {
    StaleToken,
    InvalidPhase,
}

#[derive(Debug)]
pub(crate) enum HandshakeRollbackOutcome {
    Retryable,
    TimedOut { payload: ControlPacketProxyV1 },
    ResetApplied { payload: ControlPacketProxyV1 },
}

impl HandshakeRollbackOutcome {
    pub(crate) fn dispose_control_plane(self) {
        match self {
            Self::Retryable => {}
            Self::TimedOut { payload } | Self::ResetApplied { payload } => payload.finish(),
        }
    }
}

pub(crate) type ReplyIdPayloadSendLeaseV1 =
    handshake::commit_core::SendingHandshakeV1<ControlPacketProxyV1>;
pub(crate) type ReplyIdHandshakeActivationLeaseV1 =
    handshake::commit_core::HandshakeActivationLeaseV1;

#[cfg(not(test))]
pub(in crate::net::flow_state) use runtime::PostManagerHandshakeV1;
#[cfg(test)]
pub(crate) use runtime::{
    BoundReplyIdControlSendCompletionV1, HandshakeCommitAuthorityV1, PostManagerHandshakeV1,
    ReplyIdControlSendOutcome, ReplyIdHandshakeManagerCommitV1, ScriptedControlSocketV1,
};
pub(crate) use runtime::{
    PendingHandshakeActivationV1, PreparedReplyIdControlSendV1, ReplyIdControlSendCompletionV1,
    ReplyIdControlSocketTerminalV1, ReplyPayloadDisposition, ReplyPayloadSendTaskV1,
};
use session_lifecycles::{ReplyIdControlSendLeaseV1, SequencedReplyIdControlSendLeaseV1};

use session_lifecycles::ReplyIdControlSequenceRecordV1;
#[path = "flow_state/handshake_types.rs"]
mod handshake_types;
pub(crate) use handshake_types::{
    DroppedReplyIdHandshakeV1, ExpiredReplyIdHandshakeV1, ReplyIdControlSendCompletion,
    ReplyIdHandshakeAck, ReplyIdHandshakeAckIgnored, ReplyIdHandshakeBegin,
};

#[must_use]
struct ResetHandshakeFinalityV1 {
    evidence: Option<DroppedReplyIdHandshakeV1>,
    handshake_payload: Option<ControlPacketProxyV1>,
    recovery_payload: Option<runtime::RecoveryPacketClaimV1>,
}

impl ResetHandshakeFinalityV1 {
    fn finish(mut self) -> Option<DroppedReplyIdHandshakeV1> {
        if let Some(payload) = self.handshake_payload.take() {
            payload.finish();
        }
        if let Some(payload) = self.recovery_payload.take() {
            payload.finish_terminal();
        }
        self.evidence
    }
}

#[path = "flow_state/handshake.rs"]
mod handshake;
#[path = "flow_state/send_transaction_core.rs"]
pub(crate) mod send_transaction_core;
pub(crate) use handshake::PreparedReplyIdHandshakeV1;
use handshake::{
    begin_handshake, commit_handshake_manager_and_session, expire_handshake,
    lease_due_handshake_control, lease_due_handshake_payload,
    release_unsequenced_handshake_control, rollback_handshake,
};
pub(crate) use send_transaction_core::handshake_core;

#[path = "flow_state/session_pool.rs"]
mod session_pool;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "flow_state/session_pool_lifecycle_loom.rs"]
mod session_pool_lifecycle_loom;

#[cfg(test)]
#[path = "flow_state/tests/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "flow_state/test_support.rs"]
mod test_support;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use test_support::reserve_control_is_due_for_test;
#[cfg(test)]
pub(crate) use test_support::{
    activate_upstream_session, client_receive_session_id_for_test,
    expire_reply_id_handshake_for_test, install_scripted_control_sessions, pending_client_lock,
    pending_client_lock_with_session, pending_icmp_client_lock_for_test,
    reply_payload_task_for_test, reset_client_flow_for_test, send_due_control_at,
};

#[cfg(test)]
#[path = "flow_state/recovery_tests.rs"]
mod recovery_tests;
