use super::{
    ClientFlowKey, ClientFlowTopologyTransactionV1, ClientFlowTransactionV1,
    DroppedReplyIdHandshakeV1, FlowAuthorityError, FlowTopologyError,
    FlowTopologyWriteTransactionV1, FlowVisibilityActionV1, ReadySession,
};
#[cfg(test)]
use crate::authority::IdentityGenerationV1;
#[cfg(not(test))]
use crate::authority::flow_topology_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_claim::FlowClaimPublicationPermitV1;
use crate::flow_claim::PublishedFlowClaimManagerTransactionV1;
#[cfg(test)]
use crate::flow_state::runtime::test_support::publish_locked_without_claim;
use crate::flow_state::session_authority::PendingReadyPublicationV1;
use crate::flow_state::session_authority::SessionPoolTxLifecycleV1;
use crate::flow_state::session_authority::execute_session_activation_reset;
use crate::flow_state::session_state::ReadySessionIdSnapshot;
use crate::flow_state::topology::ParkedFlowTopologyPublicationV1;
use crate::flow_state::topology::PreparedTopology;
use crate::flow_state::topology::SessionCommittedTopology;
use crate::flow_state::topology::SocketTransitionsAppliedTopology;
use crate::net::sock_mgr::transaction_lock::ReservationError;
use crate::net::sock_mgr::transaction_lock::ReservationError::OwnershipLost;
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::runtime_support::publish_process_fatal;
use crate::runtime_support::publish_process_fatal_static;
use std::num::NonZeroU64;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Instant;

#[cfg(all(test, not(loom), not(miri)))]
#[path = "reservation/ready_finality_tests.rs"]
mod ready_finality_tests;
#[path = "reservation/ready_observation.rs"]
pub(super) mod ready_observation;

#[cfg(test)]
static NEXT_FLOW_OWNERSHIP_ID: IdentityGenerationV1<std::sync::atomic::AtomicU64> =
    IdentityGenerationV1::new_u64(1);

/// Sealed identity shared by one flow authority and the physical protocol
/// resources whose mutation requires that exact flow to be closed and drained.
/// The private field prevents reconstruction from a scalar generation or slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct FlowOwnershipIdV1(NonZeroU64);

impl FlowOwnershipIdV1 {
    pub(crate) fn from_plan_index(index: usize) -> Result<Self, &'static str> {
        let identity = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .and_then(NonZeroU64::new)
            .ok_or("flow plan identity is not representable")?;
        Ok(Self(identity))
    }
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn modeled_for_test(identity: u64) -> Self {
        Self(NonZeroU64::new(identity).expect("modeled flow identity must be nonzero"))
    }
    #[cfg(test)]
    pub(crate) fn allocate_for_test() -> Self {
        Self::allocate()
    }

    #[cfg(test)]
    pub(super) fn allocate() -> Self {
        let identity = NEXT_FLOW_OWNERSHIP_ID
            .checked_add(1, Ordering::AcqRel, Ordering::Acquire)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("flow ownership identity exhausted")
            });
        Self(NonZeroU64::new(identity).unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("flow ownership identity allocation returned zero")
        }))
    }

    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }
}

pub(crate) struct ClientFlowSocketTransitionsApplied<'reservation, 'state> {
    pub(super) owner: &'reservation mut ClientFlowTransactionV1<'state>,
    pub(super) topology: SocketTransitionsAppliedTopology<'state>,
}

/// One prepared flow-topology reservation whose immutable snapshot has been
/// assembled before any socket-topology authority is entered. Dropping this
/// token before socket reservation succeeds leaves the closed flow writer in
/// its owning transaction so the control plane can retry without reopening
/// packet admission.
#[must_use = "prepared flow topology must be consumed after socket reservation or retained by its owner"]
pub(crate) struct PreparedClientFlowTopologyReservationV1<'reservation, 'state> {
    owner: &'reservation mut ClientFlowTransactionV1<'state>,
}

pub(crate) struct PreparedClientFlowTopology<'reservation, 'state> {
    pub(super) owner: &'reservation mut ClientFlowTransactionV1<'state>,
    pub(super) topology: PreparedTopology<'state>,
}

pub(crate) struct CommittedClientFlowTopology<'reservation, 'state> {
    pub(super) owner: &'reservation mut ClientFlowTransactionV1<'state>,
    pub(super) topology: SessionCommittedTopology<'state>,
}

enum FlowVisibilityAction<'state> {
    Cancel(FlowTopologyWriteTransactionV1<'state>),
}

/// Minted only after this flow's immutable admission publication, topology
/// terminal, and FIFO commit have all succeeded. It cannot escape its pool or
/// expose a timestamp with which a caller could fabricate publication success.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct ReadyPublishedEvidenceV1<'state> {
    finality: ready_observation::ReadyPublicationFinalityV1<'state>,
    started_at: Instant,
    published_at: Instant,
    publication_epoch: u64,
    flow_owner_generation: u64,
    publications: u64,
    measurement_started_at: Instant,
    obligation_started_at: Option<Instant>,
}

impl ReadyPublishedEvidenceV1<'_> {
    fn terminalize(self) -> Result<(), ()> {
        let Self {
            finality,
            started_at,
            published_at,
            publication_epoch,
            flow_owner_generation,
            publications,
            measurement_started_at,
            obligation_started_at,
        } = self;
        let elapsed = published_at
            .saturating_duration_since(measurement_started_at)
            .as_nanos();
        let history = finality.prior_finality(flow_owner_generation)?.unwrap_or(
            ready_observation::ReadyPublicationHistoryV1 {
                previous_elapsed: None,
                latency_total: 0,
                longest_publication_gap: 0,
                longest_obligation_gap: 0,
            },
        );
        let publication_gap = history
            .previous_elapsed
            .map_or(0, |previous| elapsed.saturating_sub(previous))
            .max(history.longest_publication_gap);
        let obligation_gap = obligation_started_at
            .map_or(0, |started| {
                published_at.saturating_duration_since(started).as_nanos()
            })
            .max(history.longest_obligation_gap);
        let completed = ready_observation::CompletedReadyObservationV1::from_finality(
            publication_epoch,
            flow_owner_generation,
            publications,
            [
                history.latency_total.saturating_add(
                    published_at
                        .saturating_duration_since(started_at)
                        .as_nanos(),
                ),
                publication_gap,
                obligation_gap,
                elapsed,
            ],
        );
        finality.publish(completed)?;
        Ok(())
    }
}

/// A flow whose immutable visibility is staged behind physical worker
/// publication.  The only normal terminal consumes the ACK-gated owner.
#[must_use]
pub(crate) struct StagedClientFlowPublicationV1<'state> {
    publication: ParkedFlowTopologyPublicationV1<'state>,
}

impl StagedClientFlowPublicationV1<'_> {
    pub(crate) fn complete_after_worker_ack(self) -> Result<(), FlowAuthorityError> {
        self.publication.publish().map_err(FlowAuthorityError::from)
    }
}

fn finish_flow_snapshot_publication<'state>(
    owner: &ClientFlowTransactionV1<'state>,
    action: FlowVisibilityAction<'state>,
) -> Result<(), FlowTopologyError> {
    owner.state.publish_admission_snapshot_under(owner)?;
    match action {
        FlowVisibilityAction::Cancel(topology) => topology.cancel(),
    }
}

fn publish_staged_flow_visibility(
    action: FlowVisibilityActionV1<'_>,
) -> Result<(), FlowTopologyError> {
    match action {
        FlowVisibilityActionV1::PublishCommitted(topology) => topology.publish(),
        FlowVisibilityActionV1::PublishManager(topology) => topology.publish_manager_only(),
    }
}

/// Refreshes the transmit projection while the consuming ready-finality
/// transaction retains its exact FIFO lease, closed topology writer, and Tx
/// lifecycle claim. This private data projection cannot publish or escape as
/// a transferable writer permit.
fn refresh_ready_snapshot_from_tx(
    snapshot: &mut super::FlowAdmissionSnapshot,
    sessions: &SessionPoolTxLifecycleV1,
) {
    let prior_rx_ready = snapshot
        .session_pool
        .pool
        .ready
        .saturating_sub(snapshot.session_pool.pool.transmit_ready);
    let pool = &mut snapshot.session_pool.pool;
    pool.transmit_activation_generation = sessions.activation_epoch.observation_generation();
    pool.pool_epoch = sessions.pool.upstream_pool_epoch;
    pool.pool_epoch_exhausted = sessions.pool.upstream_pool_epoch_exhausted;
    pool.upstream_transmit_session_id = sessions.active.transmit;
    pool.upstream_transmit_session_key = sessions.pool.upstream_active_key;
    pool.upstream_receive_session_id = sessions.active.peer_response;
    pool.transmit_ready = sessions.pool.upstream_ready_sessions.len();
    pool.synchronized_runway_open = sessions
        .pool
        .synchronized_runway_generation
        .is_some_and(|generation| Some(generation) == sessions.pool.upstream_pool_generation);
    pool.ready = pool.transmit_ready.saturating_add(prior_rx_ready);
    pool.target = sessions.pool.ready_session_target;
    pool.ready_session_ids =
        ReadySessionIdSnapshot::from_ready_sessions(&sessions.pool.upstream_ready_sessions);
    pool.active = super::active_session_count([
        pool.client_transmit_session_id,
        pool.client_receive_session_id,
        pool.upstream_transmit_session_id,
        pool.upstream_receive_session_id,
    ]);

    snapshot.upstream_active_session_key = sessions.pool.upstream_active_key;
    let receive = sessions.active.peer_response.or(sessions.active.transmit);
    snapshot.upstream_receive_session_id = receive;
    snapshot.upstream_transmit_session_id = sessions.active.transmit;
    let handshake = &sessions.control.upstream_reply_id_handshake;
    snapshot.upstream_reply_id_acked = matches!(
        handshake,
        super::ReplyIdHandshake::Sending { .. }
            | super::ReplyIdHandshake::ManagerPublished { .. }
            | super::ReplyIdHandshake::AckedRetryable { .. }
            | super::ReplyIdHandshake::Acked { .. }
    );
    snapshot.upstream_handshake_deadline = if snapshot.upstream_reply_id_acked {
        None
    } else {
        match handshake {
            super::ReplyIdHandshake::Pending {
                absolute_deadline, ..
            }
            | super::ReplyIdHandshake::Committing {
                absolute_deadline, ..
            }
            | super::ReplyIdHandshake::ManagerPublished {
                absolute_deadline, ..
            } => Some(absolute_deadline),
            super::ReplyIdHandshake::NotRequired
            | super::ReplyIdHandshake::Sending { .. }
            | super::ReplyIdHandshake::AckedRetryable { .. }
            | super::ReplyIdHandshake::Acked { .. } => None,
        }
        .copied()
    };
    snapshot.upstream_sessions =
        super::session_admission_snapshot(receive, &[], &sessions.pool.upstream_draining_sessions);
}

impl<'state> ClientFlowTransactionV1<'state> {
    pub(in crate::net::flow_state) fn runtime_state(&self) -> &super::FlowRuntimeStateV1 {
        &self.state
    }

    pub(crate) fn publish_admission_snapshot_and_cancel(
        mut self,
    ) -> Result<(), FlowAuthorityError> {
        self.prepare_ready_publication_finality()?;
        self.cancel_unpublished()
    }

    fn prepare_ready_publication_finality(&mut self) -> Result<(), FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        let mut owner = lock_authority_or_shutdown(
            &self.state.session_pool_tx,
            "ready-session visibility preparation",
        );
        let pending = owner.take_pending_ready_publication();
        owner.terminal_release();
        self.resources.ready_publication =
            pending.map_err(|_| FlowAuthorityError::Topology(FlowTopologyError::OwnershipLost))?;
        Ok(())
    }

    fn release_state_owner(&mut self) {
        if self.state_armed {
            // SAFETY: `state_armed` is private and cleared in this sole explicit
            // normal-terminal release. Abandonment Drop never calls it.
            unsafe { std::mem::ManuallyDrop::drop(&mut self.state) };
            self.state_armed = false;
        }
    }

    pub(crate) fn ownership_id(&self) -> super::FlowOwnershipIdV1 {
        self.state.ownership_id
    }

    fn validate(&self) -> Result<(), ReservationError> {
        self.resources
            .reservation
            .as_ref()
            .ok_or(OwnershipLost)?
            .validate()
            .inspect_err(|_| {
                publish_process_fatal(format_args!("client-flow reservation lost ownership"));
            })
    }

    #[inline]
    pub(crate) fn assert_current(&self) -> Result<(), ReservationError> {
        self.validate()
    }

    #[inline]
    pub(crate) fn is_locked(&self) -> Result<bool, ReservationError> {
        self.validate()?;
        Ok(self.state.is_locked() || self.state.reset_send_in_flight())
    }

    #[inline]
    pub(crate) fn publish_locked_with_claim(
        &self,
        flow: ClientFlowKey,
        flow_claim: FlowClaimPublicationPermitV1,
    ) -> Result<PublishedFlowClaimManagerTransactionV1, FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        self.state.publish_locked(self, flow, flow_claim)
    }

    #[cfg(test)]
    pub(crate) fn publish_locked(self, flow: ClientFlowKey) -> Result<(), FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        publish_locked_without_claim(&self.state, &self, flow)?;
        self.finish_recoverable_inner()
    }

    /// Test-only interleaving hook for schedules that intentionally retain the
    /// exact FIFO/topology owner after state publication. Normal fixtures use
    /// the consuming `publish_locked` terminal above.
    #[cfg(test)]
    pub(crate) fn publish_locked_retained_for_interleaving(
        &self,
        flow: ClientFlowKey,
    ) -> Result<(), FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        publish_locked_without_claim(&self.state, self, flow)
    }

    pub(crate) fn publication_epoch(&self) -> Result<u64, FlowAuthorityError> {
        self.validate().map_err(|error| {
            if error.class().is_fatal() {
                publish_process_fatal(format_args!(
                    "client-flow reservation lost ownership before snapshot publication"
                ));
            }
            FlowAuthorityError::Reservation(error)
        })?;
        Ok(self.publication_epoch)
    }

    pub(super) const fn previous_epoch(&self) -> u64 {
        self.expected_epoch
    }

    pub(super) fn revalidate_observed_epoch(
        &self,
        observed_epoch: u64,
    ) -> Result<bool, FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        Ok(self.expected_epoch == observed_epoch)
    }

    pub(crate) fn state_flow_epoch(&self) -> Result<u64, FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        self.publication_epoch()
    }

    pub(crate) fn reserve_topology(
        &mut self,
    ) -> Result<ClientFlowTopologyTransactionV1<'_, 'state>, FlowTopologyError> {
        self.prepare_topology_reservation()?.complete()
    }

    pub(crate) fn prepare_topology_reservation(
        &mut self,
    ) -> Result<PreparedClientFlowTopologyReservationV1<'_, 'state>, FlowTopologyError> {
        self.validate().map_err(|error| {
            if error.class().is_fatal() {
                publish_process_fatal(format_args!(
                    "client-flow reservation lost ownership before topology reservation"
                ));
            }
            FlowTopologyError::OwnershipLost
        })?;
        self.state.publish_admission_snapshot_under(self)?;
        if self.resources.topology.is_none() {
            publish_process_fatal(format_args!(
                "client-flow topology reservation was consumed more than once"
            ));
            return Err(FlowTopologyError::OwnershipLost);
        }
        Ok(PreparedClientFlowTopologyReservationV1 { owner: self })
    }
}

impl<'reservation, 'state> PreparedClientFlowTopologyReservationV1<'reservation, 'state> {
    pub(crate) fn complete(
        self,
    ) -> Result<ClientFlowTopologyTransactionV1<'reservation, 'state>, FlowTopologyError> {
        let topology = self.owner.resources.topology.take().ok_or_else(|| {
            publish_process_fatal(format_args!("prepared client-flow topology lost its owner"));
            FlowTopologyError::OwnershipLost
        })?;
        Ok(ClientFlowTopologyTransactionV1 {
            owner: self.owner,
            topology,
        })
    }
}

impl<'state> ClientFlowTransactionV1<'state> {
    /// Releases both one-shot reservation authorities after the owning
    /// operation has already published or cancelled its topology state.
    ///
    /// There is deliberately no caller-selected commit/rollback outcome here:
    /// both recoverable paths have the same authority disposition.
    fn finish_recoverable_inner(self) -> Result<(), FlowAuthorityError> {
        self.finish_recoverable_with_snapshot(None)
    }

    fn finish_recoverable_with_snapshot(
        mut self,
        prepared_snapshot: Option<super::FlowAdmissionSnapshot>,
    ) -> Result<(), FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        let visibility = self.resources.pending_visibility.take();
        let topology = self.resources.topology.take();
        if let Some(pending) = self.resources.ready_publication.take() {
            // Assemble the cross-directional base before claiming the Tx
            // lifecycle owner. The exact FIFO lease and closed topology writer
            // remain in this consuming transaction throughout finalization.
            let mut snapshot = self.state.admission_snapshot_under(&self)?;
            let reservation = self.resources.reservation.take().ok_or_else(|| {
                publish_process_fatal(format_args!(
                    "client-flow FIFO reservation was consumed more than once"
                ));
                FlowAuthorityError::Reservation(OwnershipLost)
            })?;
            self.resources.reservation = Some(reservation.park()?);
            let mut owner = lock_authority_or_shutdown(
                &self.state.session_pool_tx,
                "ready-session publication finality",
            );
            let ready_count = owner.pool.upstream_ready_sessions.len();
            if Instant::now() > pending.publication_deadline
                || ready_count >= owner.pool.ready_session_target
                || ready_count >= owner.pool.upstream_ready_sessions.capacity()
            {
                if owner
                    .pool
                    .reserve_candidate_permit
                    .replace(pending.permit)
                    .is_some()
                {
                    publish_process_fatal_static(
                        "failed ready publication found a duplicate candidate permit",
                    );
                }
                refresh_ready_snapshot_from_tx(&mut snapshot, &owner);
                owner.terminal_release();
                self.state
                    .published_admission
                    .publish_under(&self, snapshot)?;
                let reservation = self.resources.reservation.take().ok_or_else(|| {
                    publish_process_fatal_static(
                        "parked client-flow FIFO reservation was consumed more than once",
                    );
                    FlowAuthorityError::Reservation(OwnershipLost)
                })?;
                reservation.commit()?.confirm();
                if let Some(visibility) = visibility {
                    publish_staged_flow_visibility(visibility)?;
                } else if let Some(topology) = topology {
                    topology.cancel()?;
                } else {
                    return Err(FlowAuthorityError::Topology(
                        FlowTopologyError::OwnershipLost,
                    ));
                }
                self.release_state_owner();
                return Err(FlowAuthorityError::Topology(
                    FlowTopologyError::OwnershipLost,
                ));
            }
            let finality = self
                .state
                .ready_publication_finality
                .try_claim()
                .ok_or_else(|| {
                    publish_process_fatal_static(
                        "unique ready candidate overlapped prior publication finality",
                    );
                    FlowAuthorityError::Topology(FlowTopologyError::OwnershipLost)
                })?;
            let session_key = pending.session_key;
            let insert_at = owner
                .pool
                .upstream_ready_sessions
                .iter()
                .position(|existing| existing.session_key.ordinal() > session_key.ordinal())
                .unwrap_or(ready_count);
            owner
                .pool
                .upstream_ready_sessions
                .insert(insert_at, ReadySession { session_key });
            if owner.pool.upstream_ready_sessions.len() >= owner.pool.ready_session_target {
                owner.pool.synchronized_runway_generation = owner.pool.upstream_pool_generation;
            }
            owner.publish_upstream_pool_change();

            refresh_ready_snapshot_from_tx(&mut snapshot, &owner);
            self.state
                .published_admission
                .publish_under(&self, snapshot)?;
            let reservation = self.resources.reservation.take().ok_or_else(|| {
                publish_process_fatal_static(
                    "parked client-flow FIFO reservation was consumed more than once",
                );
                FlowAuthorityError::Reservation(OwnershipLost)
            })?;
            let flow_owner_generation = self.state.ownership_id().get();
            owner.metrics.candidate_negotiations_completed = owner
                .metrics
                .candidate_negotiations_completed
                .saturating_add(1);
            owner.metrics.ready_publications = owner.metrics.ready_publications.saturating_add(1);
            let publications = owner.metrics.ready_publications;
            let measurement_started_at = owner.metrics.measurement_started_at;
            let obligation_started_at = owner.metrics.ready_obligation_started_at;
            owner.metrics.ready_obligation_started_at = (owner.pool.upstream_ready_sessions.len()
                < owner.pool.ready_session_target)
                .then_some(Instant::now());
            let PendingReadyPublicationV1 {
                permit,
                started_at,
                session_key: _,
                publication_deadline: _,
            } = pending;
            if owner
                .pool
                .reserve_candidate_permit
                .replace(permit)
                .is_some()
            {
                publish_process_fatal_static(
                    "ready publication found a duplicate candidate permit",
                );
            }
            owner.terminal_release();
            reservation.commit()?.confirm();
            if let Some(visibility) = visibility {
                publish_staged_flow_visibility(visibility)?;
            } else if let Some(topology) = topology {
                topology.cancel()?;
            } else {
                return Err(FlowAuthorityError::Topology(
                    FlowTopologyError::OwnershipLost,
                ));
            }
            ReadyPublishedEvidenceV1 {
                finality,
                started_at,
                published_at: Instant::now(),
                publication_epoch: self.publication_epoch,
                flow_owner_generation,
                publications,
                measurement_started_at,
                obligation_started_at,
            }
            .terminalize()
            .map_err(|()| {
                publish_process_fatal_static(
                    "ready publication could not consume its exact prior finality",
                );
                FlowAuthorityError::Topology(FlowTopologyError::OwnershipLost)
            })?;
        } else {
            if let Some(visibility) = visibility {
                publish_staged_flow_visibility(visibility)?;
            } else if let Some(topology) = topology {
                if let Some(snapshot) = prepared_snapshot {
                    self.state
                        .published_admission
                        .publish_under(&self, snapshot)?;
                    topology.cancel()?;
                } else {
                    finish_flow_snapshot_publication(
                        &self,
                        FlowVisibilityAction::Cancel(topology),
                    )?;
                }
            } else {
                return Err(FlowAuthorityError::Topology(
                    FlowTopologyError::OwnershipLost,
                ));
            }
            let reservation = self.resources.reservation.take().ok_or_else(|| {
                publish_process_fatal(format_args!(
                    "client-flow FIFO reservation was consumed more than once"
                ));
                FlowAuthorityError::Reservation(OwnershipLost)
            })?;
            reservation.commit()?.confirm();
        }
        self.release_state_owner();
        Ok(())
    }

    /// Converts a flow with already-staged immutable visibility into the sole
    /// token that can reopen admission after physical worker ACK collection.
    pub(crate) fn into_staged_worker_publication(
        mut self,
    ) -> Result<StagedClientFlowPublicationV1<'state>, FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        let visibility =
            self.resources
                .pending_visibility
                .take()
                .ok_or(FlowAuthorityError::Topology(
                    FlowTopologyError::OwnershipLost,
                ))?;
        let publication = match visibility {
            FlowVisibilityActionV1::PublishCommitted(topology) => {
                topology.park_for_worker_publication()?
            }
            FlowVisibilityActionV1::PublishManager(topology) => {
                topology.park_for_worker_publication()?
            }
        };
        let reservation = self
            .resources
            .reservation
            .take()
            .ok_or(FlowAuthorityError::Reservation(OwnershipLost))?;
        reservation
            .commit()
            .map_err(FlowAuthorityError::from)?
            .confirm();
        self.release_state_owner();
        Ok(StagedClientFlowPublicationV1 { publication })
    }

    /// Consumes a control-plane metadata transition into the ACK-gated flow
    /// publication owner. The caller cannot separately advance the topology
    /// phases or publish the immutable snapshot, so a handshake transition
    /// cannot enqueue worker resources without also retaining closed flow
    /// visibility until every physical acknowledgement arrives.
    pub(crate) fn into_staged_metadata_worker_publication(
        mut self,
    ) -> Result<StagedClientFlowPublicationV1<'state>, FlowAuthorityError> {
        self.validate().map_err(FlowAuthorityError::from)?;
        if self.resources.pending_visibility.is_some() {
            return Err(FlowAuthorityError::Topology(
                FlowTopologyError::AlreadyCommitted,
            ));
        }
        let topology = self
            .resources
            .topology
            .take()
            .ok_or(FlowAuthorityError::Topology(
                FlowTopologyError::OwnershipLost,
            ))?;
        let prepared = topology
            .socket_transitions_applied()?
            .manager_state_prepared()?;
        self.state.publish_admission_snapshot_under(&self)?;
        self.resources.pending_visibility = Some(FlowVisibilityActionV1::PublishManager(prepared));
        self.into_staged_worker_publication()
    }

    /// Cancels an unpublished reservation.  Staged visibility cannot pass
    /// through this terminal and therefore cannot bypass worker ACKs.
    pub(crate) fn cancel_unpublished(self) -> Result<(), FlowAuthorityError> {
        if self.resources.pending_visibility.is_some() {
            return Err(FlowAuthorityError::Topology(
                FlowTopologyError::AlreadyCommitted,
            ));
        }
        self.finish_recoverable_inner()
    }

    /// Closes an Rx-only flow mutation without reconstructing visibility from
    /// the Tx lifecycle. The snapshot is minted internally from the drained
    /// publication and exact Rx owner; callers cannot provide its contents or
    /// select a terminal disposition.
    pub(in crate::net::flow_state) fn cancel_rx_unpublished(
        self,
    ) -> Result<(), FlowAuthorityError> {
        if self.resources.pending_visibility.is_some() {
            return Err(FlowAuthorityError::Topology(
                FlowTopologyError::AlreadyCommitted,
            ));
        }
        let snapshot = self.state.rx_admission_snapshot_under(&self)?;
        self.state.invalidate_maintenance_schedule();
        self.finish_recoverable_with_snapshot(Some(snapshot))
    }

    /// Consumes an armed flow transaction without reopening normal FIFO
    /// progress. The caller must publish fatal shutdown before entering this
    /// terminal; both the topology writer and FIFO reservation then retain
    /// shutdown wakeability while rejecting successor ownership.
    pub(crate) fn abandon_fatally(mut self) {
        if let Some(visibility) = self.resources.pending_visibility.take() {
            match visibility {
                FlowVisibilityActionV1::PublishCommitted(topology) => drop(topology),
                FlowVisibilityActionV1::PublishManager(topology) => {
                    topology.abandon_after_manager_publication();
                }
            }
        }
        if let Some(topology) = self.resources.topology.take() {
            drop(topology);
        }
        if let Some(reservation) = self.resources.reservation.take() {
            reservation.abandon_fatally();
        }
    }
}

/// Exact Loom negative control that removes only immutable snapshot
/// publication while preserving the production transaction, topology
/// cancellation, FIFO terminal, and state-owner release. This free function
/// exists only in the Loom test build so the production lifecycle type gains
/// no caller-selectable weakened terminal method.
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn weakened_cancel_without_snapshot_for_loom(
    mut transaction: ClientFlowTransactionV1<'_>,
) -> Result<(), FlowAuthorityError> {
    transaction.validate().map_err(FlowAuthorityError::from)?;
    if transaction.resources.pending_visibility.is_some() {
        return Err(FlowAuthorityError::Topology(
            FlowTopologyError::AlreadyCommitted,
        ));
    }
    if let Some(topology) = transaction.resources.topology.take() {
        topology.cancel()?;
    }
    let reservation = transaction
        .resources
        .reservation
        .take()
        .ok_or_else(|| FlowAuthorityError::Reservation(OwnershipLost))?;
    reservation.commit()?.confirm();
    transaction.release_state_owner();
    Ok(())
}

impl ClientFlowTopologyTransactionV1<'_, '_> {
    pub(crate) fn drained_flow_transaction(&self) -> &ClientFlowTransactionV1<'_> {
        self.owner
    }
}

impl<'reservation, 'state> ClientFlowTopologyTransactionV1<'reservation, 'state> {
    fn validate_owner(&self) -> Result<(), FlowTopologyError> {
        self.owner.validate().map_err(|error| {
            if error.class().is_fatal() {
                publish_process_fatal(format_args!(
                    "client-flow reservation lost ownership during topology transaction"
                ));
            }
            FlowTopologyError::OwnershipLost
        })
    }

    pub(crate) fn socket_transitions_applied(
        self,
    ) -> Result<ClientFlowSocketTransitionsApplied<'reservation, 'state>, FlowTopologyError> {
        self.validate_owner()?;
        Ok(ClientFlowSocketTransitionsApplied {
            owner: self.owner,
            topology: self.topology.socket_transitions_applied()?,
        })
    }

    /// Returns an unapplied topology reservation to the exact outer flow
    /// transaction that lent it. This is not a second terminal: the outer
    /// transaction again owns topology, snapshot, and FIFO authority together
    /// and its single consuming terminal decides publication.
    pub(crate) fn return_unapplied(self) -> Result<(), FlowTopologyError> {
        self.validate_owner()?;
        if self.owner.resources.topology.is_some() {
            publish_process_fatal_static(
                "unapplied client-flow topology returned to an occupied owner",
            );
            return Err(FlowTopologyError::OwnershipLost);
        }
        self.owner.resources.topology = Some(self.topology);
        Ok(())
    }
}

impl<'reservation, 'state> ClientFlowSocketTransitionsApplied<'reservation, 'state> {
    pub(crate) fn manager_state_prepared(
        self,
    ) -> Result<PreparedClientFlowTopology<'reservation, 'state>, FlowTopologyError> {
        self.owner
            .validate()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        Ok(PreparedClientFlowTopology {
            owner: self.owner,
            topology: self.topology.manager_state_prepared()?,
        })
    }
}

impl<'reservation, 'state> PreparedClientFlowTopology<'reservation, 'state> {
    pub(crate) fn drained_flow_transaction(&self) -> &ClientFlowTransactionV1<'_> {
        self.owner
    }

    pub(crate) fn abandon_after_manager_publication(self) {
        self.topology.abandon_after_manager_publication();
    }

    pub(crate) fn commit_established(
        self,
        flow: ClientFlowKey,
        claim: FlowClaimPublicationPermitV1,
    ) -> Result<
        (
            CommittedClientFlowTopology<'reservation, 'state>,
            PublishedFlowClaimManagerTransactionV1,
        ),
        FlowAuthorityError,
    > {
        self.owner.validate().map_err(FlowAuthorityError::from)?;
        let claim_publication = self.owner.publish_locked_with_claim(flow, claim)?;
        let resulting_epoch = self.owner.state_flow_epoch()?;
        let topology = self
            .topology
            .commit_session(self.owner.expected_epoch, resulting_epoch)?;
        Ok((
            CommittedClientFlowTopology {
                owner: self.owner,
                topology,
            },
            claim_publication,
        ))
    }

    pub(crate) fn commit_reset(
        self,
    ) -> Result<
        (
            CommittedClientFlowTopology<'reservation, 'state>,
            Option<DroppedReplyIdHandshakeV1>,
        ),
        FlowAuthorityError,
    > {
        execute_session_activation_reset(self)
    }

    /// Installs the immutable snapshot while retaining the closed topology
    /// gate. The outer owning flow transaction is the only value that can
    /// later publish visibility after worker resource acknowledgements.
    pub(crate) fn stage_manager_visibility(self) -> Result<(), FlowTopologyError> {
        self.owner
            .validate()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        self.owner
            .state
            .publish_admission_snapshot_under(self.owner)?;
        if self.owner.resources.pending_visibility.is_some() {
            return Err(FlowTopologyError::AlreadyCommitted);
        }
        self.owner.resources.pending_visibility =
            Some(FlowVisibilityActionV1::PublishManager(self.topology));
        Ok(())
    }
}

impl CommittedClientFlowTopology<'_, '_> {
    /// Installs committed flow content without reopening admission. Physical
    /// publication ACK/exit collection must complete before the outer flow
    /// transaction can consume this staged visibility.
    pub(crate) fn stage_for_worker_publication(self) -> Result<(), FlowTopologyError> {
        self.owner
            .validate()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        self.owner
            .state
            .publish_admission_snapshot_under(self.owner)?;
        if self.owner.resources.pending_visibility.is_some() {
            return Err(FlowTopologyError::AlreadyCommitted);
        }
        self.owner.resources.pending_visibility =
            Some(FlowVisibilityActionV1::PublishCommitted(self.topology));
        Ok(())
    }
}

impl Drop for ClientFlowTransactionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-client-flow-transaction|drop"]
    fn drop(&mut self) {
        if self.resources.pending_visibility.is_some()
            || self.resources.topology.is_some()
            || self.resources.reservation.is_some()
            || self.state_armed
        {
            // Retain all three authorities. Only explicit consuming terminals
            // may publish/cancel topology state or release the FIFO owner.
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_topology_emergency_failure_code(5));
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod ready_visibility_loom_tests {
    use super::{PendingReadyPublicationV1, ReadySession};
    use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1, SessionKey};
    use crate::runtime_support::lock_authority_or_shutdown;
    use loom::sync::Arc;
    use loom::thread;
    use std::time::{Duration, Instant};

    const ACTOR_STACK_BYTES: usize = 4 * 1024 * 1024;

    fn published_runway(state: &FlowRuntimeStateV1) -> Option<(usize, bool)> {
        let permit = state.try_topology_read(FlowReaderLane::new(0)).ok()?;
        let snapshot = state.admission_snapshot_with_read(&permit).ok()?;
        let result = (
            snapshot.session_pool.pool.transmit_ready,
            snapshot
                .session_pool
                .pool
                .synchronized_transmit_runway_ready(),
        );
        drop(snapshot);
        permit.release();
        Some(result)
    }

    fn stage_pending(state: &FlowRuntimeStateV1) {
        let now = Instant::now();
        let mut owner = lock_authority_or_shutdown(
            &state.session_pool_tx,
            "ready visibility Loom fixture staging",
        );
        let permit = owner
            .pool
            .reserve_candidate_permit
            .take()
            .expect("fixture owns reserve permit");
        assert!(
            owner
                .pool
                .pending_ready_publication
                .replace(PendingReadyPublicationV1 {
                    permit,
                    session_key: SessionKey::for_tests(),
                    started_at: now,
                    publication_deadline: now + Duration::from_secs(1),
                })
                .is_none()
        );
        owner.terminal_release();
    }

    fn model_ready_publication_finality() {
        let state = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
        stage_pending(&state);
        let transaction = state.reserve_client_flow();

        let reader = thread::Builder::new()
            .stack_size(ACTOR_STACK_BYTES)
            .spawn({
                let state = Arc::clone(&state);
                move || {
                    if let Some(observed) = published_runway(&state) {
                        assert!(
                            observed == (0, false) || observed == (1, true),
                            "packet consumer observed partially finalized ready publication"
                        );
                    }
                }
            })
            .expect("spawn ready visibility reader");

        let successor = thread::Builder::new()
            .stack_size(ACTOR_STACK_BYTES)
            .spawn({
                let state = Arc::clone(&state);
                move || {
                    state
                        .reserve_client_flow()
                        .cancel_unpublished()
                        .expect("FIFO successor observes completed publication");
                }
            })
            .expect("spawn FIFO successor");

        transaction
            .publish_admission_snapshot_and_cancel()
            .expect("complete flow/FIFO/ready publication");
        reader.join().expect("ready visibility reader");
        successor.join().expect("FIFO successor");
        assert_eq!(state.session_pool_snapshot().pool.ready, 1);
        assert_eq!(published_runway(&state), Some((1, true)));
    }

    #[test]
    #[doc = "pkthere-evidence|ready-publication-after-flow-fifo-finality|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::reservation::ready_visibility_loom_tests::production_ready_generation_is_invisible_until_flow_and_fifo_finality"]
    fn production_ready_generation_is_invisible_until_flow_and_fifo_finality() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(ACTOR_STACK_BYTES)
                .spawn(model_ready_publication_finality)
                .expect("spawn ready publication model actor")
                .join()
                .expect("ready publication model actor");
        });
    }

    #[test]
    #[should_panic(expected = "weakened early insertion exposed an incomplete ready generation")]
    #[doc = "pkthere-evidence|ready-publication-before-flow-fifo-finality-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|net::flow_state::reservation::ready_visibility_loom_tests::weakened_ready_insertion_precedes_flow_and_fifo_finality"]
    fn weakened_ready_insertion_precedes_flow_and_fifo_finality() {
        loom::model(|| {
            let actor = thread::Builder::new()
                .stack_size(ACTOR_STACK_BYTES)
                .spawn(|| {
                    let state =
                        FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                    stage_pending(&state);
                    let mut owner = lock_authority_or_shutdown(
                        &state.session_pool_tx,
                        "weakened early ready insertion",
                    );
                    let key = owner
                        .pool
                        .pending_ready_publication
                        .as_ref()
                        .expect("pending ready fixture")
                        .session_key;
                    owner
                        .pool
                        .upstream_ready_sessions
                        .push_back(ReadySession { session_key: key });
                    owner.publish_upstream_pool_change();
                    owner.terminal_release();
                    // A coherent diagnostic snapshot rejects this deliberately
                    // inconsistent state. Observe the consumer-visible pool
                    // through a fresh claim after the publisher released it.
                    let observer = lock_authority_or_shutdown(
                        &state.session_pool_tx,
                        "observe weakened ready insertion",
                    );
                    let exposed = observer
                        .pool
                        .pending_ready_publication
                        .as_ref()
                        .is_some_and(|pending| pending.session_key == key)
                        && observer
                            .pool
                            .upstream_ready_sessions
                            .iter()
                            .any(|ready| ready.session_key == key);
                    observer.terminal_release();
                    exposed
                })
                .expect("spawn weakened ready visibility actor");
            let exposed = actor.join().expect("ready visibility observer");
            assert!(
                !exposed,
                "weakened early insertion exposed an incomplete ready generation"
            );
        });
    }
}

#[cfg(test)]
mod plan_identity_tests {
    use super::FlowOwnershipIdV1;
    use std::collections::BTreeSet;
    use std::thread;

    #[test]
    fn concurrent_plan_indices_mint_unique_flow_ownership_identities() {
        let handles = (0..32)
            .map(|index| {
                thread::spawn(move || {
                    FlowOwnershipIdV1::from_plan_index(index)
                        .expect("plan index")
                        .get()
                })
            })
            .collect::<Vec<_>>();
        let identities = handles
            .into_iter()
            .map(|handle| handle.join().expect("identity derivation thread"))
            .collect::<BTreeSet<_>>();
        assert_eq!(identities.len(), 32);
        assert_eq!(identities.first(), Some(&1));
        assert_eq!(identities.last(), Some(&32));
    }
}
