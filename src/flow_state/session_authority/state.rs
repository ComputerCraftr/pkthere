use super::{
    ChallengeControl, ClientFlowKey, DrainingSession, GenerationAdvanceHandshakeV1,
    GenerationAuthorization, OrdinalRetirementWindow, PoolGeneration, ReadySession,
    ReceiveCandidate, ReplyIdHandshake, ReserveReplyIdHandshakeV1, SessionId, SessionKey,
};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_claim::BoundFlowClaimInstallationV1;
use crate::flow_claim::CommittedFlowClaimV1;
use crate::flow_claim::FlowClaimInstallationPermitV1;
use crate::flow_state::CONTROL_SEND_POOL_CAPACITY;
use crate::flow_state::ReplyIdHandshakeInvariantError;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::flow_state::session_lifecycles::InvalidatedControlLeasesV1;
use crate::flow_state::take_retained_owner_v1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::net::flow_state) enum FlowPhase {
    Unlocked,
    Active,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::net::flow_state) struct TxActiveSessionV1 {
    pub(in crate::net::flow_state) transmit: Option<SessionId>,
    pub(in crate::net::flow_state) peer_response: Option<SessionId>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::net::flow_state) struct RxActiveSessionV1 {
    pub(in crate::net::flow_state) receive: Option<SessionId>,
    pub(in crate::net::flow_state) peer_response: Option<SessionId>,
}

pub(crate) struct FlowAuthorityState {
    pub(in crate::net::flow_state) flow: FlowPhase,
    pub(in crate::net::flow_state) client_flow: Option<ClientFlowKey>,
    pub(in crate::net::flow_state) flow_claim: Option<CommittedFlowClaimV1>,
    pub(in crate::net::flow_state) transition_generation: u64,
}

impl FlowAuthorityState {
    /// Mints the only installation authority for this session owner. The
    /// destination and expected flow remain inseparable behind the permit.
    pub(in crate::net::flow_state) fn claim_installation_permit(
        &mut self,
    ) -> FlowClaimInstallationPermitV1<'_> {
        FlowClaimInstallationPermitV1::from_session_authority(self)
    }

    pub(crate) fn install_bound_flow_claim(&mut self, installation: BoundFlowClaimInstallationV1) {
        let claim = installation.into_claim();
        if self.flow_claim.is_some() {
            fatal_invariant_or_shutdown_static(
                "active flow claim would be replaced without release",
            );
        }
        let expected_flow = self.client_flow.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "flow claim installation authority has no bound client flow",
            )
        });
        if let Some(claim) = &claim
            && claim.bound_flow() != expected_flow
        {
            fatal_invariant_or_shutdown_static(
                "flow claim publication destination identity mismatch",
            );
        }
        self.flow_claim = claim;
    }
}

pub(in crate::net::flow_state) struct SessionControlState {
    pub(in crate::net::flow_state) upstream_reply_id_handshake: ReplyIdHandshake,
    pub(in crate::net::flow_state) control_lease_epoch: u64,
    pub(in crate::net::flow_state) control_lease_epoch_exhausted: bool,
    pub(in crate::net::flow_state) upstream_pending_key: Option<SessionKey>,
    pub(in crate::net::flow_state) upstream_pending_challenge: Option<ChallengeControl>,
}

pub(in crate::net::flow_state) struct ClientSessionPool {
    pub(in crate::net::flow_state) client_active_key: Option<SessionKey>,
    pub(in crate::net::flow_state) client_staged_generation: Option<SessionKey>,
    pub(in crate::net::flow_state) client_retired_ordinals: OrdinalRetirementWindow,
    pub(in crate::net::flow_state) client_ready_sessions: Vec<ReceiveCandidate>,
    pub(in crate::net::flow_state) client_generation_authorization: Option<GenerationAuthorization>,
    pub(in crate::net::flow_state) next_receive_installation_order: u64,
    pub(in crate::net::flow_state) client_draining_sessions: VecDeque<DrainingSession>,
}

pub(in crate::net::flow_state) struct UpstreamSessionPool {
    pub(in crate::net::flow_state) upstream_active_key: Option<SessionKey>,
    pub(in crate::net::flow_state) upstream_pool_generation: Option<PoolGeneration>,
    /// Minted only after this generation publishes its full startup runway.
    /// Consumption for a normal handoff does not revoke service admission.
    pub(in crate::net::flow_state) synchronized_runway_generation: Option<PoolGeneration>,
    pub(in crate::net::flow_state) upstream_ready_sessions: VecDeque<ReadySession>,
    pub(in crate::net::flow_state) upstream_pool_epoch: u64,
    pub(in crate::net::flow_state) upstream_pool_epoch_exhausted: bool,
    pub(in crate::net::flow_state) upstream_reserve_handshake: Option<InFlightReserveCandidateV1>,
    pub(in crate::net::flow_state) reserve_candidate_permit: Option<ReserveCandidatePermitV1>,
    pub(in crate::net::flow_state) pending_ready_publication: Option<PendingReadyPublicationV1>,
    pub(in crate::net::flow_state) reserve_candidate_epoch_exhausted: bool,
    pub(in crate::net::flow_state) upstream_generation_advance:
        Option<GenerationAdvanceHandshakeV1>,
    pub(in crate::net::flow_state) control_send_pool: Vec<ControlSendV1>,
    pub(in crate::net::flow_state) upstream_draining_sessions: VecDeque<DrainingSession>,
    pub(in crate::net::flow_state) ready_session_target: usize,
    pub(in crate::net::flow_state) session_ordinals: SessionOrdinalCursorV1,
}

#[derive(Debug)]
#[must_use = "reserve candidate permission must be installed or returned"]
pub(in crate::net::flow_state) struct ReserveCandidatePermitV1 {
    pub(in crate::net::flow_state) epoch: u64,
}

#[must_use = "an in-flight reserve candidate must remain installed until a consuming terminal transition"]
pub(in crate::net::flow_state) struct InFlightReserveCandidateV1 {
    pub(super) permit: ReserveCandidatePermitV1,
    pub(in crate::net::flow_state) candidate: ReserveReplyIdHandshakeV1,
    pub(in crate::net::flow_state) publication_deadline: std::time::Instant,
}

#[must_use = "reserve candidate terminal disposition must be applied before a successor begins"]
pub(in crate::net::flow_state) struct RetiredReserveCandidateV1 {
    pub(in crate::net::flow_state) expected_ack_destination_id: u16,
    pub(in crate::net::flow_state) session_key: SessionKey,
    pub(in crate::net::flow_state) started_at: std::time::Instant,
    pub(in crate::net::flow_state) publication_deadline: std::time::Instant,
}

/// Custody remains in the exact pool while admission visibility is pending.
/// In particular the next reserve handshake cannot acquire this permit yet.
#[must_use = "pending readiness must become consumer-visible or retain its permit"]
pub(in crate::net::flow_state) struct PendingReadyPublicationV1 {
    pub(in crate::net::flow_state) permit: ReserveCandidatePermitV1,
    pub(in crate::net::flow_state) session_key: SessionKey,
    pub(in crate::net::flow_state) started_at: std::time::Instant,
    pub(in crate::net::flow_state) publication_deadline: std::time::Instant,
}

impl RetiredReserveCandidateV1 {
    /// Consumes terminal retirement evidence when the caller needs no fields.
    pub(in crate::net::flow_state) fn terminal_discard(self) {
        let Self { .. } = self;
    }
}

#[must_use]
pub(super) struct TerminalReserveCandidateV1 {
    pub(super) permit: ReserveCandidatePermitV1,
    pub(super) candidate: ReserveReplyIdHandshakeV1,
    pub(super) publication_deadline: std::time::Instant,
}

#[must_use = "reserve admission must consume its unique permit into one in-flight candidate"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(in crate::net::flow_state) struct ReserveCandidateAdmissionV1<'pool> {
    pool: &'pool mut UpstreamSessionPool,
    permit: ReserveCandidatePermitV1,
}

#[must_use = "a prepared reserve candidate must be installed into its exact pool owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct PreparedReserveCandidateV1<'pool> {
    pool: std::mem::ManuallyDrop<Option<&'pool mut UpstreamSessionPool>>,
    candidate: std::mem::ManuallyDrop<Option<InFlightReserveCandidateV1>>,
    terminal: bool,
}

#[must_use = "the exact in-flight reserve owner must reach one consuming terminal transition"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(in crate::net::flow_state) struct ReserveCandidateTerminalV1<'pool> {
    pub(super) pool: std::mem::ManuallyDrop<Option<&'pool mut UpstreamSessionPool>>,
    pub(super) owner: std::mem::ManuallyDrop<Option<TerminalReserveCandidateV1>>,
    pub(super) terminal: bool,
}

#[must_use = "a prepared reserve restart must reinstall the exact in-flight owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PreparedReserveCandidateRestartV1<'pool> {
    pool: std::mem::ManuallyDrop<Option<&'pool mut UpstreamSessionPool>>,
    candidate: std::mem::ManuallyDrop<Option<InFlightReserveCandidateV1>>,
    terminal: bool,
}

impl<'pool> PreparedReserveCandidateRestartV1<'pool> {
    pub(super) fn from_parts(
        pool: &'pool mut UpstreamSessionPool,
        candidate: InFlightReserveCandidateV1,
    ) -> Self {
        Self {
            pool: std::mem::ManuallyDrop::new(Some(pool)),
            candidate: std::mem::ManuallyDrop::new(Some(candidate)),
            terminal: false,
        }
    }
}

#[must_use]
pub(super) struct ReserveCandidateRestartEvidenceV1 {
    expected_ack_destination_id: u16,
    session_key: SessionKey,
    challenge: ChallengeControl,
    now: std::time::Instant,
    deadline: std::time::Instant,
}

impl ReserveCandidateRestartEvidenceV1 {
    pub(super) const fn new(
        expected_ack_destination_id: u16,
        session_key: SessionKey,
        challenge: ChallengeControl,
        now: std::time::Instant,
        deadline: std::time::Instant,
    ) -> Self {
        Self {
            expected_ack_destination_id,
            session_key,
            challenge,
            now,
            deadline,
        }
    }
}
impl UpstreamSessionPool {
    pub(in crate::net::flow_state) fn recycle_control_send(&mut self, control: ControlSendV1) {
        if !control.is_quiescent() {
            fatal_invariant_or_shutdown_static(
                "in-flight ICMP control-send storage reached ordinary recycling",
            );
        }
        if self.control_send_pool.len() >= CONTROL_SEND_POOL_CAPACITY {
            fatal_invariant_or_shutdown(format_args!("ICMP control-send storage pool overflowed"));
        }
        self.control_send_pool.push(control);
    }

    pub(in crate::net::flow_state) fn clear_quiescent_reserve_handshakes(&mut self) {
        while self.upstream_reserve_handshake.is_some() {
            self.begin_reserve_candidate_terminal()
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static(
                        "reserve candidate lost its unique pool permit during clearing",
                    )
                })
                .retire()
                .terminal_discard();
        }
    }

    pub(in crate::net::flow_state) fn clear_quiescent_generation_advance(&mut self) {
        if let Some(advance) = self.upstream_generation_advance.take() {
            self.recycle_control_send(advance.control);
        }
    }

    pub(in crate::net::flow_state) fn retire_controls_after_lease_invalidation(
        &mut self,
        proof: &InvalidatedControlLeasesV1,
    ) {
        while self.upstream_reserve_handshake.is_some() {
            self.begin_reserve_candidate_terminal()
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static(
                        "reserve candidate lost its unique pool permit during lease invalidation",
                    )
                })
                .retire_after_lease_invalidation(proof);
        }
        if let Some(advance) = self.upstream_generation_advance.take() {
            self.recycle_control_send(advance.control.invalidate_leases(proof).retire());
        }
    }
}

impl InFlightReserveCandidateV1 {
    #[cfg(test)]
    pub(in crate::net::flow_state) const fn permit_epoch_for_test(&self) -> u64 {
        self.permit.epoch
    }

    fn into_terminal(self) -> TerminalReserveCandidateV1 {
        TerminalReserveCandidateV1 {
            permit: self.permit,
            candidate: self.candidate,
            publication_deadline: self.publication_deadline,
        }
    }

    fn restart(
        mut self,
        evidence: ReserveCandidateRestartEvidenceV1,
    ) -> ReserveCandidateRestartResolutionV1 {
        if self
            .candidate
            .control
            .reset_for_new_transaction(evidence.now, evidence.deadline)
            .is_err()
        {
            return ReserveCandidateRestartResolutionV1::Rejected(std::mem::ManuallyDrop::new(
                Some(self),
            ));
        }
        ReserveCandidateRestartResolutionV1::Restarted(std::mem::ManuallyDrop::new(Some(Self {
            permit: self.permit,
            candidate: ReserveReplyIdHandshakeV1::new(
                evidence.expected_ack_destination_id,
                evidence.session_key,
                Some(evidence.challenge),
                evidence.now,
                self.candidate.control,
            ),
            publication_deadline: self.publication_deadline,
        })))
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum ReserveCandidateRestartResolutionV1 {
    Restarted(std::mem::ManuallyDrop<Option<InFlightReserveCandidateV1>>),
    Rejected(std::mem::ManuallyDrop<Option<InFlightReserveCandidateV1>>),
    Consumed,
}

impl ReserveCandidateRestartResolutionV1 {
    fn is_restarted(&self) -> bool {
        matches!(self, Self::Restarted(_))
    }

    fn into_candidate(mut self) -> InFlightReserveCandidateV1 {
        let candidate = match &mut self {
            Self::Restarted(candidate) | Self::Rejected(candidate) => {
                // SAFETY: the result is disarmed before the extracted owner
                // can leave this consuming method.
                take_retained_owner_v1(candidate, "reserve restart lost its exact candidate")
            }
            Self::Consumed => {
                fatal_invariant_or_shutdown_static("reserve restart result was consumed twice")
            }
        };
        self = Self::Consumed;
        candidate
    }
}

impl Drop for ReserveCandidateRestartResolutionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-state-reservecandidaterestartresolution-drop|drop"]
    fn drop(&mut self) {
        if match self {
            Self::Consumed => false,
            Self::Restarted(_) | Self::Rejected(_) => true,
        } {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(16));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(in crate::net::flow_state) struct SessionOrdinalCursorV1 {
    pub(in crate::net::flow_state) next: u32,
}

impl UpstreamSessionPool {
    pub(in crate::net::flow_state) fn begin_reserve_candidate_admission(
        &mut self,
    ) -> Option<ReserveCandidateAdmissionV1<'_>> {
        if self.upstream_reserve_handshake.is_some()
            || self.pending_ready_publication.is_some()
            || self.reserve_candidate_epoch_exhausted
        {
            return None;
        }
        let permit = self.reserve_candidate_permit.take()?;
        let Some(epoch) = permit.epoch.checked_add(1) else {
            self.reserve_candidate_epoch_exhausted = true;
            return None;
        };
        Some(ReserveCandidateAdmissionV1 {
            pool: self,
            permit: ReserveCandidatePermitV1 { epoch },
        })
    }

    pub(in crate::net::flow_state) fn begin_reserve_candidate_terminal(
        &mut self,
    ) -> Result<ReserveCandidateTerminalV1<'_>, ReplyIdHandshakeInvariantError> {
        let in_flight = self
            .upstream_reserve_handshake
            .take()
            .ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(ReserveCandidateTerminalV1 {
            pool: std::mem::ManuallyDrop::new(Some(self)),
            owner: std::mem::ManuallyDrop::new(Some(in_flight.into_terminal())),
            terminal: false,
        })
    }

    pub(in crate::net::flow_state) fn has_live_reserve_candidate(&self) -> bool {
        self.upstream_reserve_handshake.is_some()
    }

    pub(in crate::net::flow_state) fn take_control_send(
        &mut self,
        now: std::time::Instant,
        deadline: std::time::Instant,
    ) -> Result<ControlSendV1, ReplyIdHandshakeInvariantError> {
        let mut control = self
            .control_send_pool
            .pop()
            .ok_or(ReplyIdHandshakeInvariantError)?;
        control.reset_for_new_transaction(now, deadline)?;
        Ok(control)
    }
}

impl<'pool> ReserveCandidateAdmissionV1<'pool> {
    pub(in crate::net::flow_state) fn prepare(
        self,
        expected_ack_destination_id: u16,
        session_key: SessionKey,
        challenge: Option<ChallengeControl>,
        now: std::time::Instant,
        control: ControlSendV1,
    ) -> PreparedReserveCandidateV1<'pool> {
        PreparedReserveCandidateV1 {
            pool: std::mem::ManuallyDrop::new(Some(self.pool)),
            candidate: std::mem::ManuallyDrop::new(Some(InFlightReserveCandidateV1 {
                permit: self.permit,
                candidate: ReserveReplyIdHandshakeV1::new(
                    expected_ack_destination_id,
                    session_key,
                    challenge,
                    now,
                    control,
                ),
                publication_deadline: now
                    .checked_add(pkthere_runtime_profile::CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_V1)
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "reserve candidate publication deadline overflowed",
                        )
                    }),
            })),
            terminal: false,
        }
    }
}

impl PreparedReserveCandidateV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-hot-flow-state-session-authority-preparedreservecandidate-install|hot"]
    pub(in crate::net::flow_state) fn install(mut self) {
        self.terminal = true;
        // SAFETY: install disarms before extracting the exact pool borrow.
        let pool = take_retained_owner_v1(&mut self.pool, "reserve install lost its pool owner");
        // SAFETY: install is the sole normal terminal and disarms first.
        let candidate =
            take_retained_owner_v1(&mut self.candidate, "reserve install lost its candidate");
        pool.upstream_reserve_handshake = Some(candidate);
    }
}

impl<'pool> ReserveCandidateTerminalV1<'pool> {
    pub(in crate::net::flow_state) fn retire(mut self) -> RetiredReserveCandidateV1 {
        self.terminal = true;
        // SAFETY: retirement disarms before extracting the exact pool borrow.
        let pool = take_retained_owner_v1(&mut self.pool, "reserve retirement lost its pool owner");
        // SAFETY: retirement disarms before extracting exact terminal custody.
        let owner =
            take_retained_owner_v1(&mut self.owner, "reserve retirement lost terminal owner");
        let TerminalReserveCandidateV1 {
            permit,
            candidate,
            publication_deadline,
        } = owner;
        let ReserveReplyIdHandshakeV1 {
            expected_ack_destination_id,
            session_key,
            started_at,
            control,
            ..
        } = candidate;
        pool.recycle_control_send(control);
        if pool.reserve_candidate_permit.replace(permit).is_some() {
            fatal_invariant_or_shutdown_static(
                "reserve candidate terminal path found a duplicate returned permit",
            );
        }
        RetiredReserveCandidateV1 {
            expected_ack_destination_id,
            session_key,
            started_at,
            publication_deadline,
        }
    }

    pub(super) fn prepare_restart(
        mut self,
        evidence: ReserveCandidateRestartEvidenceV1,
    ) -> Result<PreparedReserveCandidateRestartV1<'pool>, ReplyIdHandshakeInvariantError> {
        self.terminal = true;
        // SAFETY: restart disarms before extracting the exact pool borrow.
        let pool = take_retained_owner_v1(&mut self.pool, "reserve restart lost its pool owner");
        // SAFETY: restart preparation disarms before exact extraction.
        let owner = take_retained_owner_v1(&mut self.owner, "reserve restart lost terminal owner");
        let TerminalReserveCandidateV1 {
            permit,
            candidate,
            publication_deadline,
        } = owner;
        let in_flight = InFlightReserveCandidateV1 {
            permit,
            candidate,
            publication_deadline,
        };
        let resolution = in_flight.restart(evidence);
        if resolution.is_restarted() {
            let restarted = resolution.into_candidate();
            Ok(PreparedReserveCandidateRestartV1::from_parts(
                pool, restarted,
            ))
        } else {
            let original = resolution.into_candidate();
            pool.upstream_reserve_handshake = Some(original);
            Err(ReplyIdHandshakeInvariantError)
        }
    }

    fn retire_after_lease_invalidation(mut self, proof: &InvalidatedControlLeasesV1) {
        self.terminal = true;
        // SAFETY: invalidation disarms before extracting the exact pool borrow.
        let pool =
            take_retained_owner_v1(&mut self.pool, "reserve invalidation lost its pool owner");
        // SAFETY: invalidation retirement disarms before exact extraction.
        let owner =
            take_retained_owner_v1(&mut self.owner, "reserve invalidation lost terminal owner");
        let TerminalReserveCandidateV1 {
            permit, candidate, ..
        } = owner;
        pool.recycle_control_send(candidate.control.invalidate_leases(proof).retire());
        if pool.reserve_candidate_permit.replace(permit).is_some() {
            fatal_invariant_or_shutdown_static(
                "reserve invalidation found a duplicate returned permit",
            );
        }
    }
}

impl PreparedReserveCandidateRestartV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-hot-flow-state-session-authority-preparedreservecandidaterestart-install|hot"]
    pub(super) fn install(mut self) {
        self.terminal = true;
        // SAFETY: install disarms before extracting the exact pool borrow.
        let pool = take_retained_owner_v1(&mut self.pool, "reserve reinstall lost its pool owner");
        // SAFETY: install disarms before transferring the exact candidate.
        let candidate =
            take_retained_owner_v1(&mut self.candidate, "reserve reinstall lost its candidate");
        PreparedReserveCandidateV1 {
            pool: std::mem::ManuallyDrop::new(Some(pool)),
            candidate: std::mem::ManuallyDrop::new(Some(candidate)),
            terminal: false,
        }
        .install();
    }
}

impl Drop for PreparedReserveCandidateV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-state-preparedreservecandidate-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(17));
        }
    }
}

impl Drop for ReserveCandidateTerminalV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-state-reservecandidateterminal-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(18));
        }
    }
}

impl Drop for PreparedReserveCandidateRestartV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-state-preparedreservecandidaterestart-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(19));
        }
    }
}
