#[cfg(test)]
use super::RecoveryPayloadSendKeyV1;
use super::{
    ClientFlowTransactionV1, DeferredPeerControl, ExpiredPendingIcmpClientLock,
    ExpiredReplyIdHandshakeV1, FlowAuthorityError, FlowMutationError, FlowPhase,
    FlowRuntimeStateV1, FlowSessionState, HandshakeRollbackOutcome, MAX_STATELESS_RESET_CHALLENGES,
    RecoveryPayloadRetention, RecoveryPayloadSendLeaseV1, RecoveryPayloadV1,
    ReplyIdControlSendCompletion, ReplyIdHandshake, ReplyIdHandshakeBegin,
    ReplyIdHandshakeCommitTokenV1, ReplyIdHandshakeInvariantError, ReplyIdHandshakeTransitionError,
    ResetChallenge, ResetChallengeIssue, ResetResponseBudget, StatelessResetResponseBudget,
    UpstreamSessionRecovery, begin_handshake, commit_handshake_manager_and_session,
    expire_handshake, fresh_nonzero_challenge, global_reset_response_budget, handshake,
    inspect_existing_reset_challenge, inspect_stateless_reset_challenge,
    lease_due_handshake_control, lease_due_handshake_payload,
    release_unsequenced_handshake_control, rollback_handshake, upstream_data_evidence,
    upstream_inflight_reset_session_matches, upstream_reset_identity_matches,
    upstream_reset_matches,
};
use crate::app_runtime::FlowRuntimeAllocationDimensionV1;
use crate::app_runtime::RelayReplyAllocationDimensionV1;
#[cfg(test)]
use crate::app_runtime::SessionPoolRxAllocationDimensionV1;
use crate::atomic_core::MaintenanceRepairCore;
use crate::atomic_core::read_activity_lane;
use crate::atomic_core::{IcmpTimingSettingsErrorV1, IcmpTimingSettingsV1, IcmpTimingWriterCoreV1};
use crate::authority::AtomicProtocolId::ActivityPublication;
use crate::authority::AtomicProtocolId::DiagnosticCounter;
use crate::authority::AtomicProtocolId::IcmpTimingPublication;
use crate::authority::AtomicProtocolId::MaintenanceDeadline;
use crate::authority::AtomicProtocolId::MaintenanceRepairOwnership;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityId::SessionControl;
use crate::authority::AuthorityId::SessionPoolRxV1;
use crate::authority::AuthorityId::SessionPoolTxV1;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityOnceLock;
use crate::authority::ControlPlaneCellV1;
#[cfg(test)]
use crate::cli::default_icmp_ready_session_target;
use crate::control_plane::MaintenanceDeadlineInvalidationProducerV1;
use crate::control_plane::MaintenanceRepairPermitV1;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::control_plane::WorkerControlWakePermitV1;
use crate::flow_claim::FlowClaimPublicationPermitV1;
use crate::flow_claim::PublishedFlowClaimManagerTransactionV1;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::ActivityLane;
use crate::flow_state::ControlObservationLanes;
#[cfg(test)]
use crate::flow_state::DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeWorkspaceDimensionsV1;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::ProductionRelayReplyCoreV1;
#[cfg(test)]
use crate::flow_state::SessionActivationSequenceEvidenceV1;
use crate::flow_state::SessionAdmissionSnapshot;
use crate::flow_state::SessionPoolRxLifecycleV1;
use crate::flow_state::SessionPoolSnapshot;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::handshake::HandshakeStartV1;
use crate::flow_state::handshake::finish_handshake_for_shutdown;
use crate::flow_state::recovery_core::RecoveryShutdownTransitionV1;
use crate::flow_state::snapshot_publication::FlowSnapshotPublicationV1;
#[cfg(test)]
use crate::flow_state::topology::DEFAULT_FLOW_READER_LANES;
use crate::flow_state::topology::FlowTopologyV1;
use crate::flow_state::worker_capability::WorkerFlowSharedV1;
use crate::net::framing_shim::{ResetRequired, SessionId, SessionKey};
#[cfg(test)]
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
#[cfg(test)]
use crate::net::payload::BufferedPayload;
#[cfg(test)]
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::transaction_lock::ManagerTransactionV1;
use crate::net::sock_mgr::transaction_lock::ReservationError::TicketExhausted;
use crate::runtime_support::FlowShutdownFinalityEvidenceV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::runtime_support::publish_process_fatal;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

#[path = "runtime/client_flow.rs"]
mod client_flow;
pub(crate) use client_flow::{OwnedClientFlowReservationV1, PendingClientFlowReservationV1};
#[path = "runtime/client_session.rs"]
mod client_session;
#[path = "runtime/handshake_control_send.rs"]
pub(super) mod handshake_control_send;
#[cfg(all(test, not(loom)))]
#[path = "runtime/handshake_control_send_allocation_tests.rs"]
mod handshake_control_send_allocation_tests;
#[cfg(all(test, not(loom), not(miri)))]
mod handshake_identity_permit_allocation_tests {
    use crate::allocation_test_support::StableForwardAuthoritySnapshot;
    use crate::allocation_test_support::count_allocations;
    use crate::flow_state::runtime::handshake_runtime::{
        BoundTxSessionIdentityV1, PreparedTxSessionIdentityV1,
    };
    use crate::net::framing_shim::{SessionId, SessionKey};

    #[test]
    #[doc = "pkthere-evidence|tx-identity-permit-hot-consumption|ATOMIC-RMW-HOTPATH-001|production-core|native|net::flow_state::runtime::handshake_identity_permit_allocation_tests::prepared_tx_identity_consumption_allocates_and_performs_no_administrative_rmw"]
    #[doc = "pkthere-allocation-supplement|prepared-tx-identity-consumption-v1"]
    fn prepared_tx_identity_consumption_allocates_and_performs_no_administrative_rmw() {
        let replaced = SessionId::new(31).expect("replaced session");
        let permit = PreparedTxSessionIdentityV1::prepared_for_test(
            replaced,
            SessionKey::for_tests_with(SessionId::new(41).expect("replacement session"), 0),
        );
        let authority = StableForwardAuthoritySnapshot::capture();
        let (replacement, allocations) = count_allocations(|| {
            permit
                .bind_owner(replaced)
                .map(BoundTxSessionIdentityV1::consume)
        });
        assert_eq!(allocations, 0);
        assert_eq!(
            replacement.expect("bound permit").session_id(),
            SessionId::new(41).expect("replacement session")
        );
        authority.assert_unchanged();
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "runtime/handshake_identity_permit_loom.rs"]
mod handshake_identity_permit_loom;
#[path = "runtime/handshake_runtime.rs"]
mod handshake_runtime;
#[path = "runtime/handshake_runtime_identity.rs"]
mod handshake_runtime_identity;
#[cfg(test)]
#[cfg(test)]
#[path = "runtime/test_support.rs"]
pub(super) mod test_support;
pub(crate) use handshake_control_send::ReplyIdControlSocketTerminalV1;
#[cfg(test)]
pub(crate) use handshake_control_send::ScriptedControlSocketV1;
#[cfg(not(test))]
pub(in crate::net::flow_state) use handshake_runtime::PostManagerHandshakeV1;
#[cfg(test)]
pub(crate) use handshake_runtime::ReplyIdControlSendOutcome;
#[cfg(test)]
pub(crate) use handshake_runtime::UpstreamRekeyEventV1;
#[cfg(test)]
pub(in crate::net::flow_state) use handshake_runtime::bind_worker_publication_for_test;
#[cfg(test)]
pub(crate) use handshake_runtime::{
    BoundReplyIdControlSendCompletionV1, HandshakeCommitAuthorityV1, PostManagerHandshakeV1,
    ReplyIdHandshakeManagerCommitV1,
};
pub(in crate::net::flow_state) use handshake_runtime::{
    BoundTxSessionIdentityV1, UpstreamRekeyRequestV1,
};
pub(crate) use handshake_runtime::{
    PendingHandshakeActivationV1, PreparedReplyIdControlSendV1, PreparedTxSessionIdentityV1,
    ReplyIdControlSendCompletionV1, ReplyPayloadDisposition, ReplyPayloadSendTaskV1,
};
#[cfg(test)]
pub(crate) use test_support::defer_post_manager_handshake_for_test;
#[path = "runtime/recovery.rs"]
mod recovery;
#[path = "runtime/recovery_execution.rs"]
mod recovery_execution;
#[cfg(test)]
pub(crate) use recovery::RecoveryPayloadSendCompletionV1;
pub(crate) use recovery::UpstreamRecoveryRequest;
pub(crate) use recovery::{RecoveryPacketClaimV1, RecoveryPayloadSendTaskV1};
pub(in crate::net::flow_state) use recovery_execution::SameGenerationFallback;

impl FlowRuntimeStateV1 {
    pub(crate) fn primary_payload_allows_tx_handoff(&self) -> bool {
        let sessions = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "transmit primary payload handoff admission",
        );
        let allowed = sessions.active.transmit.is_some_and(|active| {
            recovery_execution::primary_payload_allows_recovery_handoff(
                &sessions.control.upstream_reply_id_handshake,
                active,
            )
        });
        sessions.terminal_release();
        allowed
    }

    /// Completes packet-bearing transmit lifecycles after worker endpoints
    /// have stopped producing new work. Returns `false` only while an exact
    /// worker send lease still owns a packet and must publish its completion.
    pub(crate) fn finish_packet_lifecycles_for_shutdown_control_plane(
        &self,
        evidence: FlowShutdownFinalityEvidenceV1<'_>,
    ) -> bool {
        let (handshake_evidence, recovery_evidence) = evidence.split();
        let mut sessions = lock_authority_or_shutdown(
            &self.session_pool_tx,
            "transmit session pool shutdown finality",
        );
        let handshake = finish_handshake_for_shutdown(&mut sessions, handshake_evidence);
        let (recovery_payload, awaiting_recovery) =
            match sessions.recovery.upstream_recovery_payload.as_mut() {
                Some(owned) => match owned.send.take() {
                    Some(send) => {
                        let transition = send.finish_for_shutdown(recovery_evidence);
                        match transition {
                            RecoveryShutdownTransitionV1::Finished(payload) => {
                                sessions.recovery.upstream_recovery_payload = None;
                                (Some(payload.finish()), false)
                            }
                            RecoveryShutdownTransitionV1::AwaitingSendCompletion(core) => {
                                if let Some(owned) =
                                    sessions.recovery.upstream_recovery_payload.as_mut()
                                {
                                    owned.send = Some(core);
                                }
                                (None, true)
                            }
                        }
                    }
                    None => (None, false),
                },
                None => (None, false),
            };
        sessions.terminal_release();
        if let Some(payload) = handshake.payload {
            payload.finish();
        }
        if let Some(payload) = recovery_payload {
            payload.finish_terminal();
        }
        !handshake.awaiting_send_completion && !awaiting_recovery
    }

    pub(crate) fn install_control_wake(
        &self,
        wake: PendingControlWakeProducerV1,
    ) -> Result<(), RuntimeFailure> {
        self.topology.install_control_wake(wake)
    }

    pub(crate) fn control_plane_elapsed_seconds(&self, observed_at: Instant) -> u64 {
        observed_at
            .saturating_duration_since(self.maintenance_origin)
            .as_secs()
            .max(1)
    }

    #[cfg(test)]
    pub(crate) fn observe_upstream_session_activated(
        &self,
        evidence: SessionActivationSequenceEvidenceV1,
        sequence: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<bool, ReplyIdHandshakeInvariantError> {
        evidence.apply_to_flow_for_test(self, sequence)
    }

    #[cfg(test)]
    pub fn new() -> Self {
        Self::with_ready_session_target(default_icmp_ready_session_target())
    }

    /// Single-owner custody fixtures retain production state machines but avoid
    /// interpreting thousands of unused relay slots under Miri. Tests of multiple
    /// readers, ready sessions, or relay keys must request their own full shape.
    #[cfg(test)]
    pub(crate) fn for_single_owner_test() -> Self {
        #[cfg(miri)]
        {
            Self::with_runtime_workspace_dimensions(
                FlowRuntimeAllocationDimensionV1::for_miri_single_owner(),
                Duration::from_secs(3),
            )
        }
        #[cfg(not(miri))]
        Self::new()
    }

    #[cfg(test)]
    pub(crate) fn with_handshake_timeout_for_test(handshake_timeout: Duration) -> Self {
        Self::with_runtime_policy(
            default_icmp_ready_session_target(),
            DEFAULT_FLOW_READER_LANES,
            handshake_timeout,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_ready_session_target(ready_session_target: usize) -> Self {
        Self::with_ready_session_target_and_reader_lanes(
            ready_session_target,
            DEFAULT_FLOW_READER_LANES,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_ready_session_target_and_reader_lanes(
        ready_session_target: usize,
        reader_lanes: usize,
    ) -> Self {
        Self::with_runtime_policy(ready_session_target, reader_lanes, Duration::from_secs(3))
    }

    #[cfg(test)]
    pub(crate) fn with_runtime_policy(
        ready_session_target: usize,
        reader_lanes: usize,
        handshake_timeout: Duration,
    ) -> Self {
        Self::with_runtime_workspace_dimensions(
            FlowRuntimeAllocationDimensionV1::for_test(ready_session_target, reader_lanes),
            handshake_timeout,
        )
    }

    pub(crate) fn with_runtime_workspace_dimensions(
        dimension: FlowRuntimeAllocationDimensionV1,
        handshake_timeout: Duration,
    ) -> Self {
        let (dimensions, ownership_id, tx_dimension, rx_dimension, relay_dimension) =
            dimension.into_dimensions();
        Self::with_session_pool_owner_and_reader_lanes(
            dimensions,
            SessionPoolTxLifecycleV1::from_workspace(tx_dimension),
            SessionPoolRxLifecycleV1::from_workspace(rx_dimension),
            ownership_id,
            handshake_timeout,
            relay_dimension,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_replay_owner_for_test(
        ready_session_target: usize,
        reader_lanes: usize,
        ownership_id: FlowOwnershipIdV1,
    ) -> Self {
        Self::with_session_pool_owner_and_reader_lanes(
            FlowRuntimeWorkspaceDimensionsV1::new(ready_session_target, reader_lanes),
            SessionPoolTxLifecycleV1::new(ready_session_target),
            SessionPoolRxLifecycleV1::from_workspace(SessionPoolRxAllocationDimensionV1::for_test()),
            ownership_id,
            Duration::from_secs(3),
            RelayReplyAllocationDimensionV1::for_test(DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1),
        )
    }

    fn with_session_pool_owner_and_reader_lanes(
        dimensions: FlowRuntimeWorkspaceDimensionsV1,
        session_pool_tx: super::SessionPoolTxLifecycleV1,
        session_pool_rx: SessionPoolRxLifecycleV1,
        ownership_id: FlowOwnershipIdV1,
        handshake_timeout: Duration,
        relay_dimension: RelayReplyAllocationDimensionV1,
    ) -> Self {
        let ready_session_target = dimensions.ready_session_target();
        let reader_lanes = dimensions.reader_lanes();
        if !(1..=super::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1)
            .contains(&ready_session_target)
        {
            fatal_invariant_or_shutdown(format_args!(
                "ICMP ready-session target bypassed CLI validation"
            ));
        }
        if reader_lanes == 0 {
            fatal_invariant_or_shutdown(format_args!("flow reader lane capacity must be nonzero"));
        }
        let maintenance_origin = Instant::now();
        let mut activity_lanes = Vec::with_capacity(reader_lanes);
        activity_lanes.resize_with(reader_lanes, ActivityLane::new);
        let initial_admission = super::FlowAdmissionSnapshot {
            locked: false,
            client_flow: None,
            flow_claim_generation: None,
            flow_transition_generation: 0,
            pending_icmp_client_lock: None,
            pending_icmp_client_deadline: None,
            client_active_session_key: None,
            upstream_active_session_key: None,
            client_transmit_session_id: None,
            client_receive_session_id: None,
            upstream_receive_session_id: None,
            upstream_transmit_session_id: None,
            upstream_reply_id_acked: false,
            upstream_handshake_deadline: None,
            client_sessions: SessionAdmissionSnapshot::empty(),
            upstream_sessions: SessionAdmissionSnapshot::empty(),
            session_pool: SessionPoolSnapshot::default(),
        };
        let state = Self {
            ownership_id,
            worker: std::sync::Arc::new(WorkerFlowSharedV1 {
                timing_publication: AuthorityAtomic::new_u64(
                    IcmpTimingWriterCoreV1::INITIAL_WORD,
                    IcmpTimingPublication,
                ),
                relay_replies: ProductionRelayReplyCoreV1::from_workspace(relay_dimension),
                activity_lanes: activity_lanes.into_boxed_slice(),
                activity_generation: AuthorityAtomic::new_u64(1, ActivityPublication),
                published_admission: FlowSnapshotPublicationV1::new(initial_admission),
                control_observations: ControlObservationLanes::from_workspace(
                    dimensions,
                    maintenance_origin,
                ),
                topology: std::sync::Arc::new(FlowTopologyV1::from_workspace(
                    dimensions,
                    ownership_id.get(),
                )),
                maintenance_epoch: AuthorityAtomic::new_u64(0, MaintenanceDeadline),
                maintenance_epoch_exhausted: AuthorityAtomic::new_bool(false, MaintenanceDeadline),
                maintenance_deadline_hint: AuthorityAtomic::new_u64(
                    super::NO_MAINTENANCE_DEADLINE,
                    MaintenanceDeadline,
                ),
                maintenance_deadline_invalidation: AuthorityOnceLock::new(),
                maintenance_origin,
                worker_command_wakes: std::iter::repeat_with(AuthorityOnceLock::new)
                    .take(reader_lanes)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                maintenance_wake_failures: AuthorityAtomic::new_u64(0, DiagnosticCounter),
            }),
            sessions: ControlPlaneCellV1::new(
                FlowSessionState::new(),
                AuthorityInstance {
                    id: SessionControl,
                    flow: ownership_id.get(),
                    direction: 0,
                    kind: 0,
                    session: 0,
                },
            ),
            session_pool_tx: ControlPlaneCellV1::new(
                session_pool_tx,
                AuthorityInstance {
                    id: SessionPoolTxV1,
                    flow: ownership_id.get(),
                    direction: 0,
                    kind: 0,
                    session: 0,
                },
            ),
            session_pool_rx: ControlPlaneCellV1::new(
                session_pool_rx,
                AuthorityInstance {
                    id: SessionPoolRxV1,
                    flow: ownership_id.get(),
                    direction: 1,
                    kind: 0,
                    session: 0,
                },
            ),
            client_flow_reservation: std::sync::Arc::new(ManagerTransactionV1::new_tagged(
                ownership_id.get(),
            )),
            maintenance_published_epoch: AuthorityAtomic::new_u64(0, MaintenanceDeadline),
            maintenance_repair_owner: AuthorityAtomic::new_bool(false, MaintenanceRepairOwnership),
            handshake_timeout,
            ready_publication_finality:
                super::reservation::ready_observation::ReadyPublicationFinalityCoreV1::new(),
        };
        state
            .publish_icmp_timing_control_plane(IcmpTimingSettingsV1::INITIAL)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown(format_args!("initial ICMP tuning publication failed"))
            });
        state
    }

    /// Single-writer settings publication is serialized by this flow's
    /// existing control owner. Readers never acquire that control authority.
    pub(crate) fn publish_icmp_timing_control_plane(
        &self,
        settings: IcmpTimingSettingsV1,
    ) -> Result<(), IcmpTimingSettingsErrorV1> {
        let mut sessions = lock_authority_or_shutdown(&self.sessions, "ICMP timing settings");
        let result = sessions
            .timing_writer
            .publish(&self.worker.timing_publication, settings);
        sessions.terminal_release();
        result
    }

    pub(super) const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    #[cfg(test)]
    pub(crate) fn control_observation_count_for_tests(&self) -> usize {
        self.control_observations.active_count()
    }

    #[track_caller]
    pub(crate) fn invalidate_maintenance_schedule(&self) {
        self.worker.invalidate_maintenance_schedule();
    }

    pub(crate) fn install_maintenance_deadline_invalidation(
        &self,
        producer: MaintenanceDeadlineInvalidationProducerV1,
    ) -> Result<(), super::FlowTopologyError> {
        self.maintenance_deadline_invalidation
            .set(producer)
            .map_err(|_| FlowTopologyError::Poisoned)
    }

    pub(crate) fn notify_worker_control_plane(&self, permit: WorkerControlWakePermitV1) {
        permit.consume();
        self.notify_worker_wakes();
    }

    pub(super) fn notify_worker_wakes(&self) {
        for wake in self
            .worker_command_wakes
            .iter()
            .filter_map(AuthorityOnceLock::get)
        {
            if wake.pair.notify().is_err() {
                self.maintenance_wake_failures.saturating_add(
                    1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }
    }

    /// Recomputes the worker-visible deadline hint from the directional pool
    /// owners. Serving workers only read the atomic hint; this operation is
    /// reserved for the watchdog/control plane because it acquires pool
    /// authorities.
    pub(crate) fn repair_maintenance_schedule_control_plane(
        &self,
        permit: MaintenanceRepairPermitV1,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        permit.consume();
        self.repair_maintenance_schedule_inner()
    }

    fn repair_maintenance_schedule_inner(&self) -> Result<(), ReplyIdHandshakeInvariantError> {
        if self.maintenance_epoch_exhausted.load(Ordering::Acquire) {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let authoritative_epoch = self.maintenance_epoch.load(Ordering::Acquire);
        if self.maintenance_published_epoch.load(Ordering::Acquire) == authoritative_epoch {
            return Ok(());
        }
        let repair = MaintenanceRepairCore::new(
            &self.maintenance_epoch,
            &self.maintenance_published_epoch,
            &self.maintenance_deadline_hint,
            &self.maintenance_repair_owner,
        );
        let Some(repair) = repair.try_begin() else {
            return Ok(());
        };
        let tx = lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
        let immediate = tx.requires_immediate_maintenance();
        let tx_deadline = tx.earliest_maintenance_deadline();
        tx.terminal_release();
        let rx = lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
        let rx_deadline = rx.earliest_maintenance_deadline();
        rx.terminal_release();
        let deadline = if immediate {
            Some(Instant::now())
        } else {
            tx_deadline.into_iter().chain(rx_deadline).min()
        };
        if self.maintenance_epoch_exhausted.load(Ordering::Acquire) {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let tick = deadline.map_or(super::NO_MAINTENANCE_DEADLINE, |deadline| {
            let elapsed = deadline.saturating_duration_since(self.maintenance_origin);
            u64::try_from(elapsed.as_nanos())
                .unwrap_or(super::NO_MAINTENANCE_DEADLINE - 1)
                .min(super::NO_MAINTENANCE_DEADLINE - 1)
        });
        repair.publish(tick);
        Ok(())
    }

    /// Returns the exact repaired control-plane deadline. Unlike the worker
    /// receive timeout hint, absence of maintenance is represented by `None`
    /// and never creates a periodic polling heartbeat.
    pub(crate) fn control_plane_maintenance_deadline(
        &self,
    ) -> Result<Option<Instant>, ReplyIdHandshakeInvariantError> {
        self.repair_maintenance_schedule_inner()?;
        let core = MaintenanceRepairCore::new(
            &self.maintenance_epoch,
            &self.maintenance_published_epoch,
            &self.maintenance_deadline_hint,
            &self.maintenance_repair_owner,
        );
        let Some(hint) = core.current_deadline_hint() else {
            return Ok(Some(Instant::now()));
        };
        if hint == super::NO_MAINTENANCE_DEADLINE {
            return Ok(None);
        }
        self.maintenance_origin
            .checked_add(Duration::from_nanos(hint))
            .map(Some)
            .ok_or(ReplyIdHandshakeInvariantError)
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        let sessions = lock_authority_or_shutdown(&self.sessions, "flow session");
        let locked = sessions.authority.flow == FlowPhase::Active;
        sessions.terminal_release();
        locked
    }

    #[inline]
    pub(super) fn reset_send_in_flight(&self) -> bool {
        let sessions = lock_authority_or_shutdown(&self.session_pool_tx, "transmit session pool");
        let in_flight = matches!(
            &sessions.control.upstream_reply_id_handshake,
            ReplyIdHandshake::Sending {
                cancellation: Some(_),
                ..
            }
        );
        sessions.terminal_release();
        in_flight
    }

    #[inline]
    pub(super) fn publish_locked(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        flow: ClientFlowKey,
        flow_claim: FlowClaimPublicationPermitV1,
    ) -> Result<PublishedFlowClaimManagerTransactionV1, super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let pending_session_changes_authority = {
            let mut receive =
                lock_authority_or_shutdown(&self.session_pool_rx, "receive session pool");
            let changed = receive.activate_pending_for_flow_publication();
            receive.terminal_release();
            changed
        };
        let mut sessions = lock_authority_or_shutdown(&self.sessions, "flow session");
        let flow_binding_changed = sessions.authority.flow != FlowPhase::Active
            || sessions.authority.client_flow != Some(flow);
        let changed = flow_binding_changed || pending_session_changes_authority;
        if flow_binding_changed {
            let Some(next_generation) = sessions.authority.transition_generation.checked_add(1)
            else {
                sessions.terminal_release();
                return Err(FlowAuthorityError::Topology(
                    FlowTopologyError::EpochExhausted,
                ));
            };
            sessions.authority.transition_generation = next_generation;
        }
        sessions.authority.client_flow = Some(flow);
        if sessions.authority.flow_claim.is_some() {
            fatal_invariant_or_shutdown(format_args!(
                "active flow claim would be replaced without release"
            ));
        }
        let claim_destination = sessions.authority.claim_installation_permit();
        let claim_publication = flow_claim.publish().install_into(claim_destination);
        sessions.authority.flow = FlowPhase::Active;
        sessions.terminal_release();
        if changed {
            self.invalidate_flow_authority_under(transition)?;
        }
        Ok(claim_publication)
    }

    #[inline]
    pub(crate) fn flow_epoch(&self) -> u64 {
        self.topology.published_epoch()
    }

    #[track_caller]
    pub(crate) fn try_topology_read(
        &self,
        lane: super::FlowReaderLane,
    ) -> Result<super::FlowTopologyReadPermitV1<'_>, super::FlowTopologyError> {
        self.topology.try_read_lane(lane)
    }

    pub(crate) fn try_diagnostic_topology_read(
        &self,
    ) -> Result<super::FlowTopologyReadPermitV1<'_>, super::FlowTopologyError> {
        self.topology.try_read_diagnostics()
    }

    pub(crate) fn try_watchdog_topology_read(
        &self,
    ) -> Result<super::FlowTopologyReadPermitV1<'_>, super::FlowTopologyError> {
        let lane = self
            .topology
            .reader_lane_count()
            .checked_sub(2)
            .ok_or(FlowTopologyError::ReaderCountExhausted)?;
        self.topology.try_read_lane(FlowReaderLane::new(lane))
    }

    pub(super) fn invalidate_flow_authority_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<(), super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        self.publish_admission_snapshot_under(transition)?;
        self.invalidate_maintenance_schedule();
        Ok(())
    }

    pub(super) fn publish_admission_snapshot_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<(), super::FlowTopologyError> {
        transition
            .assert_current()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        let admission = self.admission_snapshot_under(transition)?;
        self.published_admission
            .publish_under(transition, admission)
    }

    #[cfg(test)]
    pub(super) fn snapshot_identity_for_test(&self) -> u64 {
        self.published_admission.identity_for_test()
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn record_activity_for_worker(
        &self,
        worker_id: usize,
        t_start: Instant,
        t_recv: Instant,
    ) {
        self.publish_activity_tick(
            FlowReaderLane::new(worker_id),
            monotonic_tick_ns(t_start, t_recv),
        );
    }

    #[cfg(test)]
    pub(crate) fn record_activity(&self, t_start: Instant, t_recv: Instant) {
        self.record_activity_for_worker(0, t_start, t_recv);
    }

    #[inline]
    pub fn last_activity_tick_ns(&self) -> u64 {
        let expected_generation = self
            .activity_generation
            .load(std::sync::atomic::Ordering::Acquire);
        self.activity_lanes
            .iter()
            .filter_map(|lane| {
                read_activity_lane(
                    &lane.publication_sequence,
                    &lane.activity_generation,
                    &lane.latest_tick,
                    expected_generation,
                )
            })
            .max()
            .unwrap_or(0)
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn idle_timeout_reached(
        &self,
        t_start: Instant,
        now: Instant,
        timeout: Duration,
    ) -> bool {
        let last_activity_tick_ns = self.last_activity_tick_ns();
        last_activity_tick_ns != 0
            && monotonic_tick_ns(t_start, now).saturating_sub(last_activity_tick_ns)
                >= duration_ns(timeout)
    }

    pub(crate) fn owned_idle_timeout_reached(&self, now: Instant, timeout: Duration) -> bool {
        let last_activity_tick_ns = self.last_activity_tick_ns();
        last_activity_tick_ns != 0
            && monotonic_tick_ns(self.maintenance_origin, now).saturating_sub(last_activity_tick_ns)
                >= duration_ns(timeout)
    }

    pub(crate) fn control_plane_idle_deadline(&self, timeout: Duration) -> Option<Instant> {
        let last_activity_tick_ns = self.last_activity_tick_ns();
        if last_activity_tick_ns == 0 {
            return None;
        }
        let timeout_ns = duration_ns(timeout);
        self.maintenance_origin.checked_add(Duration::from_nanos(
            last_activity_tick_ns.checked_add(timeout_ns)?,
        ))
    }

    pub(super) fn advance_activity_generation_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<(), super::FlowAuthorityError> {
        transition
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        if self
            .activity_generation
            .checked_add(
                1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            publish_process_fatal(format_args!("flow activity generation exhausted"));
            return Err(FlowAuthorityError::Reservation(TicketExhausted));
        }
        Ok(())
    }
}

#[inline]
pub(super) fn monotonic_tick_ns(origin: Instant, instant: Instant) -> u64 {
    duration_ns(instant.saturating_duration_since(origin)).max(1)
}

#[inline]
fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}
