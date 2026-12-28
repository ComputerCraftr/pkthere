use crate::authority::AuthorityId::ResetBudget as ResetBudgetAuthority;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityOnceLock;
use crate::authority::ControlPlaneCellV1;
use crate::authority::tags::ResetBudget;
use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
use crate::flow_state::PendingClientControl;
use crate::flow_state::recovery_core::RecoveryPayloadCustodyV1;
use crate::flow_state::recovery_core::RecoverySendLeaseV1;
use crate::flow_state::runtime::RecoveryPacketClaimV1;
use crate::flow_state::session_lifecycles::ReceiveCandidateAckPermitV1;
use crate::flow_state::session_lifecycles::{
    ControlSendV1, ReceiveCandidateAckCoreV1, ReceiveCandidateAckTransactionV1,
};
use crate::flow_state::{
    ChallengeControl, ClientFlowKey, MAX_DRAINING_SESSIONS, MAX_RECEIVE_SESSION_CANDIDATES,
    NonZeroU64, ORDINAL_RETIREMENT_WINDOW_BITS, PendingIcmpClientLock, PoolGeneration,
    RejectedFrameEvidence, ReplyIdHandshakeInvariantError, ResetRequired, SessionId, SessionKey,
    VecDeque,
};
use crate::net::framing_shim::IcmpTunnelControl::{ChallengeNegotiate, Negotiate};
use crate::net::framing_shim::{IcmpTunnelControl, ReplyIdNegotiation};
use crate::net::icmp_sequence::DataSequenceEvidenceState;
use crate::net::icmp_sequence::DataSequenceEvidenceState::Sent;
use crate::net::icmp_sequence::InstalledReserveSequenceWindowV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::SessionControlSendEvidenceV1;
use std::time::{Duration, Instant};

static GLOBAL_RESET_RESPONSE_BUDGET: AuthorityOnceLock<
    ResetBudget,
    ControlPlaneCellV1<ResetBudget, ResetResponseBudget>,
> = AuthorityOnceLock::new();

impl PendingClientControl {
    pub(crate) const fn from_control(control: IcmpTunnelControl) -> Option<Self> {
        match control {
            Negotiate(negotiation) => Some(Self::Negotiate {
                reply_id: negotiation.reply_id(),
            }),
            ChallengeNegotiate(challenge) => Some(Self::ChallengeNegotiate {
                reply_id: challenge.reply_id(),
                receiver_generation: challenge.receiver_generation(),
            }),
            _ => None,
        }
    }
}

impl PendingIcmpClientLock {
    #[inline]
    pub(crate) const fn session_id(self) -> Option<SessionId> {
        match self.session_key {
            Some(key) => Some(key.session_id()),
            None => None,
        }
    }

    pub(crate) fn full_observed_control(self) -> Option<IcmpTunnelControl> {
        let session_key = self.session_key?;
        match self.observed_control? {
            PendingClientControl::Negotiate { reply_id } => {
                ReplyIdNegotiation::negotiate_with_key_and_challenge(
                    reply_id,
                    session_key,
                    self.reset_challenge,
                )
                .map(Negotiate)
            }
            PendingClientControl::ChallengeNegotiate {
                reply_id,
                receiver_generation,
            } => ChallengeControl::new(
                reply_id,
                NonZeroU64::new(self.reset_challenge)?,
                receiver_generation,
                self.reset_evidence?,
                session_key,
            )
            .map(ChallengeNegotiate),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionPoolSnapshot {
    pub(crate) pool: SessionPoolStateSnapshot,
    pub(crate) metrics: SessionPoolMetricsSnapshot,
    pub(crate) reset_recovery: ResetRecoveryMetricsSnapshot,
    pub(crate) maintenance_wake_failures: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadySessionIdSnapshot {
    entries: [Option<SessionId>; MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1],
    len: usize,
}

impl ReadySessionIdSnapshot {
    pub(super) fn from_ready_sessions(sessions: &VecDeque<ReadySession>) -> Self {
        let mut snapshot = Self::default();
        for session in sessions {
            let Some(entry) = snapshot.entries.get_mut(snapshot.len) else {
                fatal_invariant_or_shutdown(format_args!(
                    "ready-session diagnostics exceeded the configured pool bound"
                ));
            };
            *entry = Some(session.session_key.session_id());
            snapshot.len += 1;
        }
        snapshot
    }

    /// Ready generations have never entered the allocator: their compact
    /// negotiated identities carry a full, unused wire sequence namespace.
    /// Physical completion windows belong only to active/draining generations.
    pub(crate) fn usable_sequence_capacity(&self) -> Option<u64> {
        u64::try_from(self.len).ok()?.checked_mul(u64::from(
            pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get(),
        ))
    }
}

impl Default for ReadySessionIdSnapshot {
    fn default() -> Self {
        Self {
            entries: [None; MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1],
            len: 0,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionPoolStateSnapshot {
    pub(crate) transmit_activation_generation: u64,
    pub(crate) pool_epoch: u64,
    pub(crate) pool_epoch_exhausted: bool,
    pub(crate) active: usize,
    pub(crate) client_transmit_session_id: Option<SessionId>,
    pub(crate) client_receive_session_id: Option<SessionId>,
    pub(crate) upstream_transmit_session_id: Option<SessionId>,
    pub(crate) upstream_transmit_session_key: Option<SessionKey>,
    pub(crate) upstream_receive_session_id: Option<SessionId>,
    /// Compact transmit generations ready for handoff. This excludes receive
    /// candidates so synchronized activation cannot mistake inbound protocol
    /// state for transmit runway. The active upstream transmit generation is
    /// deliberately excluded: it may be one sequence away from exhaustion
    /// when a ready-publication outage begins and therefore contributes no
    /// certified reserve capacity.
    pub(crate) transmit_ready: usize,
    /// Exact-generation startup runway was published; normal handoffs may
    /// consume it while bounded replenishment runs concurrently.
    pub(crate) synchronized_runway_open: bool,
    pub(crate) ready: usize,
    pub(crate) negotiating: usize,
    pub(crate) draining: usize,
    pub(crate) target: usize,
    pub(crate) ready_session_ids: ReadySessionIdSnapshot,
}

impl SessionPoolStateSnapshot {
    pub(crate) const fn synchronized_transmit_runway_ready(&self) -> bool {
        self.target != 0
            && (self.transmit_ready >= self.target
                || (self.synchronized_runway_open && self.upstream_transmit_session_id.is_some()))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionPoolMetricsSnapshot {
    pub(crate) candidate_retry_attempts: u64,
    pub(crate) candidate_expirations: u64,
    pub(crate) candidate_negotiation_latency_ns_total: u128,
    pub(crate) candidate_negotiations_completed: u64,
    pub(crate) normal_handoffs: u64,
    pub(crate) pool_empty_stalls: u64,
    pub(crate) unready_handoffs: u64,
    pub(crate) stale_session_evictions: u64,
    pub(crate) sparse_retirement_exhaustions: u64,
    pub(crate) generation_rollovers: u64,
    pub(crate) ready_publications: u64,
    pub(crate) sequence_spaces_consumed: u64,
    pub(crate) longest_ready_publication_gap_ns: u128,
    pub(crate) longest_ready_obligation_gap_ns: u128,
    pub(crate) measurement_elapsed_ns: u128,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResetRecoveryMetricsSnapshot {
    pub(crate) reset_challenges_created: u64,
    pub(crate) reset_challenges_reused: u64,
    pub(crate) reset_challenges_consumed: u64,
    pub(crate) reset_challenges_expired: u64,
    pub(crate) reset_responses_rate_limited: u64,
    pub(crate) reset_responses_accepted: u64,
    pub(crate) reset_responses_ignored: u64,
}

#[must_use = "reserve handshake ownership must publish, retry, or retire"]
pub(super) struct ReserveReplyIdHandshakeV1 {
    pub(super) expected_ack_destination_id: u16,
    pub(super) session_key: SessionKey,
    pub(super) challenge: Option<ChallengeControl>,
    pub(super) started_at: Instant,
    pub(super) control: ControlSendV1,
    sequence_window: ReserveSequenceWindowStateV1,
}

enum ReserveSequenceWindowStateV1 {
    Pending,
    Installed,
}

pub(super) struct GenerationAdvanceHandshakeV1 {
    pub(super) current: SessionKey,
    pub(super) proposed_key: SessionKey,
    pub(super) expected_ack_destination_id: u16,
    pub(super) control: ControlSendV1,
}

impl GenerationAdvanceHandshakeV1 {
    pub(super) fn new(
        current: SessionKey,
        proposed_key: SessionKey,
        expected_ack_destination_id: u16,
        control: ControlSendV1,
    ) -> Self {
        Self {
            current,
            proposed_key,
            expected_ack_destination_id,
            control,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GenerationAuthorization {
    pub(super) current: SessionKey,
    pub(super) proposed_generation: PoolGeneration,
    pub(super) expires_at: Instant,
}

impl ReserveReplyIdHandshakeV1 {
    pub(super) fn new(
        expected_ack_destination_id: u16,
        session_key: SessionKey,
        challenge: Option<ChallengeControl>,
        now: Instant,
        control: ControlSendV1,
    ) -> Self {
        Self {
            expected_ack_destination_id,
            session_key,
            challenge,
            started_at: now,
            control,
            sequence_window: ReserveSequenceWindowStateV1::Pending,
        }
    }

    pub(super) fn install_sequence_window(
        &mut self,
        evidence: InstalledReserveSequenceWindowV1,
    ) -> Result<(), super::ReplyIdHandshakeInvariantError> {
        if evidence.session_id() != self.session_key.session_id() {
            return Err(super::ReplyIdHandshakeInvariantError);
        }
        self.sequence_window = ReserveSequenceWindowStateV1::Installed;
        Ok(())
    }

    pub(super) const fn sequence_window_is_installed(&self) -> bool {
        matches!(
            self.sequence_window,
            ReserveSequenceWindowStateV1::Installed
        )
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a ready session must be installed, retained, or consumed by an exact handoff permit"]
pub(super) struct ReadySession {
    pub(super) session_key: SessionKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReceiveCandidate {
    pub(super) session_key: SessionKey,
    pub(super) transaction_key: super::ControlTransactionKeyV1,
    ack: ReceiveCandidateAckCoreV1,
}

impl ReceiveCandidate {
    pub(super) fn negotiating(
        session_key: SessionKey,
        transaction_key: super::ControlTransactionKeyV1,
        absolute_deadline: Instant,
    ) -> Self {
        Self {
            session_key,
            transaction_key,
            ack: ReceiveCandidateAckCoreV1::new(absolute_deadline),
        }
    }

    pub(super) fn expire_if_due(&mut self, now: Instant, exact_observation_blocks: bool) -> bool {
        self.ack.expire_if_due(now, exact_observation_blocks)
    }

    pub(super) fn is_live_at(self, observed_at: Instant) -> bool {
        self.ack.is_live_at(observed_at)
    }

    pub(super) fn is_negotiating(self) -> bool {
        self.ack.is_negotiating()
    }

    pub(super) fn is_promotable(self) -> bool {
        self.ack.is_promotable()
    }

    pub(super) fn begin_ack_send(
        &mut self,
        observed_at: Instant,
        next_installation_order: &mut u64,
    ) -> Result<Option<ReceiveCandidateAckPermitV1>, super::PendingIcmpClientLockMismatch> {
        ReceiveCandidateAckTransactionV1::new(&mut self.ack, next_installation_order)
            .begin_send(observed_at)
    }

    pub(super) fn complete_ack_send(
        &mut self,
        permit: ReceiveCandidateAckPermitV1,
        completion: SessionControlSendEvidenceV1,
    ) -> Result<(), super::PendingIcmpClientLockMismatch> {
        self.ack.complete_bound_send(permit, completion)
    }

    pub(super) fn ready_installation_order(self) -> Option<u64> {
        self.ack.ready_installation_order()
    }

    pub(super) fn promotable_installation_order(self) -> Option<u64> {
        self.ack.promotable_installation_order()
    }

    pub(super) const fn absolute_deadline(self) -> Instant {
        self.ack.deadline()
    }
}

#[derive(Debug)]
pub(super) struct RecoveryPayloadV1 {
    pub(super) session: SessionId,
    pub(super) sequence: u16,
    pub(super) send: Option<RecoveryPayloadCustodyV1<RecoveryPacketClaimV1>>,
}

impl RecoveryPayloadV1 {
    pub(super) fn absolute_deadline(&self) -> Option<Instant> {
        self.send.as_ref().map(|send| send.absolute_deadline())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct RecoveryPayloadSendKeyV1 {
    pub(super) session: SessionId,
    pub(super) attempt: u32,
    pub(super) flow_owner: super::FlowOwnershipIdV1,
}

impl RecoveryPayloadSendKeyV1 {
    pub(crate) const fn session(self) -> SessionId {
        self.session
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) struct RecoveryPayloadSendTokenV1 {
    pub(super) key: RecoveryPayloadSendKeyV1,
}

pub(crate) type RecoveryPayloadSendLeaseV1 = RecoverySendLeaseV1<RecoveryPacketClaimV1>;

#[derive(Clone)]
pub(super) struct ResetResponseBudget {
    pub(super) packet_tokens: u32,
    pub(super) byte_tokens: u32,
    pub(super) packet_burst: u32,
    pub(super) packet_refill_per_second: u32,
    pub(super) byte_burst: u32,
    pub(super) byte_refill_per_second: u32,
    pub(super) last_refill: Instant,
}

pub(super) struct StatelessResetResponseBudget {
    pub(super) peer_flow: ClientFlowKey,
    pub(super) budget: ResetResponseBudget,
    pub(super) last_used: Instant,
}

pub(crate) fn initialize_global_reset_response_budget() -> Result<(), &'static str> {
    if GLOBAL_RESET_RESPONSE_BUDGET.get().is_some() {
        return Ok(());
    }
    let budget = ControlPlaneCellV1::new(
        ResetResponseBudget::global(),
        AuthorityInstance {
            id: ResetBudgetAuthority,
            flow: 0,
            direction: 0,
            kind: 3,
            session: 0,
        },
    );
    if let Err(rejected) = GLOBAL_RESET_RESPONSE_BUDGET.set(budget) {
        rejected.discard_uninstalled();
    }
    GLOBAL_RESET_RESPONSE_BUDGET
        .get()
        .map(|_| ())
        .ok_or("global reset response budget bootstrap was not published")
}

impl ResetResponseBudget {
    pub(super) fn new() -> Self {
        Self::new_at(Instant::now())
    }

    pub(super) fn new_at(now: Instant) -> Self {
        let mut budget = Self::with_limits(2, 1, 512, 128);
        budget.last_refill = now;
        budget
    }

    pub(super) fn global() -> Self {
        Self::with_limits(32, 16, 8_192, 2_048)
    }

    pub(super) fn with_limits(
        packet_burst: u32,
        packet_refill_per_second: u32,
        byte_burst: u32,
        byte_refill_per_second: u32,
    ) -> Self {
        Self {
            packet_tokens: packet_burst,
            byte_tokens: byte_burst,
            packet_burst,
            packet_refill_per_second,
            byte_burst,
            byte_refill_per_second,
            last_refill: Instant::now(),
        }
    }

    pub(super) fn reserve(&mut self, now: Instant, bytes: u32) -> bool {
        let elapsed_seconds = now.saturating_duration_since(self.last_refill).as_secs();
        if elapsed_seconds != 0 {
            let elapsed = u32::try_from(elapsed_seconds).unwrap_or(u32::MAX);
            self.packet_tokens = self
                .packet_tokens
                .saturating_add(elapsed.saturating_mul(self.packet_refill_per_second))
                .min(self.packet_burst);
            self.byte_tokens = self
                .byte_tokens
                .saturating_add(elapsed.saturating_mul(self.byte_refill_per_second))
                .min(self.byte_burst);
            self.last_refill = self
                .last_refill
                .checked_add(Duration::from_secs(elapsed_seconds))
                .unwrap_or(now);
        }
        if self.packet_tokens == 0 || self.byte_tokens < bytes {
            return false;
        }
        self.packet_tokens -= 1;
        self.byte_tokens -= bytes;
        true
    }

    pub(super) fn reserve_with(
        first: &mut Self,
        second: &mut Self,
        now: Instant,
        bytes: u32,
    ) -> bool {
        let mut next_first = first.clone();
        let mut next_second = second.clone();
        if !next_first.reserve(now, bytes) || !next_second.reserve(now, bytes) {
            return false;
        }
        *first = next_first;
        *second = next_second;
        true
    }
}

pub(super) fn global_reset_response_budget()
-> &'static ControlPlaneCellV1<ResetBudget, ResetResponseBudget> {
    GLOBAL_RESET_RESPONSE_BUDGET.get().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static(
            "global reset response budget was not initialized before serving",
        )
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResetChallenge {
    pub(crate) peer_flow: ClientFlowKey,
    pub(crate) receiver_generation: Option<PoolGeneration>,
    pub(crate) context: RejectedFrameEvidence,
    pub(crate) challenge: NonZeroU64,
    pub(crate) expires_at: Instant,
    pub(crate) consumed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResetChallengeIssue {
    Created(ResetChallenge),
    Reused(ResetChallenge),
    DifferentConflictPending,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct OrdinalRetirementWindow {
    pub(super) retired_through: Option<u32>,
    pub(super) sparse: u64,
}

impl OrdinalRetirementWindow {
    pub(super) fn is_retired(self, ordinal: u32) -> bool {
        let base = self
            .retired_through
            .map_or(0, |value| value.saturating_add(1));
        if self.retired_through.is_some_and(|value| ordinal <= value) {
            return true;
        }
        let Some(offset) = ordinal.checked_sub(base) else {
            return true;
        };
        offset < ORDINAL_RETIREMENT_WINDOW_BITS && self.sparse & (1_u64 << offset) != 0
    }

    pub(super) fn retire_exact(
        &mut self,
        ordinal: u32,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        if self.is_retired(ordinal) {
            return Ok(());
        }
        let base = self
            .retired_through
            .map_or(0, |value| value.saturating_add(1));
        let offset = ordinal
            .checked_sub(base)
            .ok_or(ReplyIdHandshakeInvariantError)?;
        if offset >= ORDINAL_RETIREMENT_WINDOW_BITS {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.sparse |= 1_u64 << offset;
        while self.sparse & 1 != 0 {
            self.sparse >>= 1;
            self.retired_through = Some(
                self.retired_through
                    .map_or(0, |value| value.saturating_add(1)),
            );
        }
        Ok(())
    }

    pub(super) fn retire_through(&mut self, ordinal: u32) {
        if self.retired_through.is_none_or(|current| ordinal > current) {
            let old_base = self
                .retired_through
                .map_or(0, |value| value.saturating_add(1));
            let shift = ordinal.saturating_add(1).saturating_sub(old_base);
            self.sparse = if shift >= u64::BITS {
                0
            } else {
                self.sparse >> shift
            };
            self.retired_through = Some(ordinal);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct DrainingSession {
    pub(super) session_key: SessionKey,
    pub(super) expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionAdmissionSnapshot {
    pub(super) active: Option<SessionId>,
    pub(super) candidates: [Option<SessionId>; MAX_RECEIVE_SESSION_CANDIDATES],
    pub(super) draining: [Option<SessionId>; MAX_DRAINING_SESSIONS],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FlowAdmissionSnapshot {
    pub(crate) locked: bool,
    pub(crate) client_flow: Option<ClientFlowKey>,
    pub(crate) flow_claim_generation: Option<NonZeroU64>,
    pub(crate) flow_transition_generation: u64,
    pub(crate) pending_icmp_client_lock: Option<PendingIcmpClientLock>,
    pub(crate) pending_icmp_client_deadline: Option<Instant>,
    pub(crate) client_active_session_key: Option<SessionKey>,
    pub(crate) upstream_active_session_key: Option<SessionKey>,
    pub(crate) client_transmit_session_id: Option<SessionId>,
    pub(crate) client_receive_session_id: Option<SessionId>,
    pub(crate) upstream_receive_session_id: Option<SessionId>,
    pub(crate) upstream_transmit_session_id: Option<SessionId>,
    pub(crate) upstream_reply_id_acked: bool,
    pub(crate) upstream_handshake_deadline: Option<Instant>,
    pub(crate) client_sessions: SessionAdmissionSnapshot,
    pub(crate) upstream_sessions: SessionAdmissionSnapshot,
    /// Control-plane-owned diagnostic projection published with the same packed
    /// generation/slot identity as packet admission. Stats and diagnostics may
    /// observe this value, but never claim the directional session owners.
    pub(crate) session_pool: SessionPoolSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketSessionAdmission {
    None,
    Active,
    Candidate,
    Draining,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketFlowSnapshot {
    publication_epoch: u64,
    pub(crate) locked: bool,
    pub(crate) client_flow: Option<ClientFlowKey>,
    pub(crate) flow_claim_generation: Option<NonZeroU64>,
    pub(crate) flow_transition_generation: u64,
    pub(crate) pending_icmp_client_lock: Option<PendingIcmpClientLock>,
    pub(crate) pending_icmp_client_deadline: Option<Instant>,
    pub(crate) client_active_session_key: Option<SessionKey>,
    pub(crate) upstream_active_session_key: Option<SessionKey>,
    pub(crate) client_transmit_session_id: Option<SessionId>,
    pub(crate) client_receive_session_id: Option<SessionId>,
    pub(crate) upstream_receive_session_id: Option<SessionId>,
    pub(crate) upstream_transmit_session_id: Option<SessionId>,
    pub(crate) upstream_reply_id_acked: bool,
    pub(crate) upstream_handshake_deadline: Option<Instant>,
    pub(crate) client_packet_session: PacketSessionAdmission,
    pub(crate) upstream_packet_session: PacketSessionAdmission,
    packet_session_id: Option<SessionId>,
}

/// Receive-admission evidence for one exact promotable session.
///
/// The token is derived only from an immutable packet snapshot that classified
/// that same session as a candidate. Callers cannot construct it from a raw
/// session identifier or select a different promotion target later.
#[must_use]
pub(crate) struct RxPromotableCandidateV1 {
    session_id: SessionId,
    publication_epoch: u64,
}

impl RxPromotableCandidateV1 {
    pub(super) const fn parts(self) -> (SessionId, u64) {
        (self.session_id, self.publication_epoch)
    }
}

impl PacketFlowSnapshot {
    /// A fresh publication may add a ready reserve without changing any
    /// authority used by this prepared send. Preserve every active identity
    /// and admission field; only the publication container's epoch is ignored.
    /// The caller must still acquire and validate a fresh topology read.
    pub(crate) fn same_prepared_send_identity(&self, prepared: &Self) -> bool {
        Self {
            publication_epoch: prepared.publication_epoch,
            ..*self
        } == *prepared
    }

    pub(crate) fn into_rx_promotable_candidate(self) -> Option<RxPromotableCandidateV1> {
        (self.client_packet_session == PacketSessionAdmission::Candidate)
            .then_some(self.packet_session_id)
            .flatten()
            .map(|session_id| RxPromotableCandidateV1 {
                session_id,
                publication_epoch: self.publication_epoch,
            })
    }
}

impl FlowAdmissionSnapshot {
    pub(crate) fn for_packet(&self, session_id: Option<SessionId>) -> PacketFlowSnapshot {
        self.for_packet_at(0, session_id)
    }

    pub(super) fn for_packet_at(
        &self,
        publication_epoch: u64,
        session_id: Option<SessionId>,
    ) -> PacketFlowSnapshot {
        PacketFlowSnapshot {
            publication_epoch,
            locked: self.locked,
            client_flow: self.client_flow,
            flow_claim_generation: self.flow_claim_generation,
            flow_transition_generation: self.flow_transition_generation,
            pending_icmp_client_lock: self.pending_icmp_client_lock,
            pending_icmp_client_deadline: self.pending_icmp_client_deadline,
            client_active_session_key: self.client_active_session_key,
            upstream_active_session_key: self.upstream_active_session_key,
            client_transmit_session_id: self.client_transmit_session_id,
            client_receive_session_id: self.client_receive_session_id,
            upstream_receive_session_id: self.upstream_receive_session_id,
            upstream_transmit_session_id: self.upstream_transmit_session_id,
            upstream_reply_id_acked: self.upstream_reply_id_acked,
            upstream_handshake_deadline: self.upstream_handshake_deadline,
            client_packet_session: self.client_sessions.classify(session_id),
            upstream_packet_session: self.upstream_sessions.classify(session_id),
            packet_session_id: session_id,
        }
    }
}

impl SessionAdmissionSnapshot {
    pub(crate) const fn empty() -> Self {
        Self {
            active: None,
            candidates: [None; MAX_RECEIVE_SESSION_CANDIDATES],
            draining: [None; MAX_DRAINING_SESSIONS],
        }
    }

    #[inline]
    pub(crate) fn contains(self, session_id: SessionId) -> bool {
        self.active == Some(session_id)
            || self.candidates.contains(&Some(session_id))
            || self.draining.contains(&Some(session_id))
    }

    #[inline]
    pub(crate) fn is_candidate(self, session_id: SessionId) -> bool {
        self.candidates.contains(&Some(session_id))
    }

    #[inline]
    pub(crate) fn is_draining(self, session_id: SessionId) -> bool {
        self.draining.contains(&Some(session_id))
    }

    pub(crate) fn classify(self, session_id: Option<SessionId>) -> PacketSessionAdmission {
        let Some(session_id) = session_id else {
            return PacketSessionAdmission::None;
        };
        if self.active == Some(session_id) {
            PacketSessionAdmission::Active
        } else if self.is_candidate(session_id) {
            PacketSessionAdmission::Candidate
        } else if self.is_draining(session_id) {
            PacketSessionAdmission::Draining
        } else {
            PacketSessionAdmission::Unknown
        }
    }
}

pub(super) fn active_session_count(session_ids: [Option<SessionId>; 4]) -> usize {
    let mut active = [None; 4];
    let mut count = 0;
    for session_id in session_ids.into_iter().flatten() {
        if !active[..count].contains(&Some(session_id)) {
            active[count] = Some(session_id);
            count += 1;
        }
    }
    count
}

pub(super) fn session_admission_snapshot(
    active: Option<SessionId>,
    candidates: &[ReceiveCandidate],
    draining: &VecDeque<DrainingSession>,
) -> SessionAdmissionSnapshot {
    let mut snapshot = SessionAdmissionSnapshot::empty();
    snapshot.active = active;
    for (slot, candidate) in snapshot.candidates.iter_mut().zip(
        candidates
            .iter()
            .filter(|candidate| candidate.promotable_installation_order().is_some()),
    ) {
        *slot = Some(candidate.session_key.session_id());
    }
    for (slot, session) in snapshot.draining.iter_mut().zip(draining) {
        *slot = Some(session.session_key.session_id());
    }
    snapshot
}

pub(super) fn expire_draining_sessions(sessions: &mut VecDeque<DrainingSession>, now: Instant) {
    sessions.retain(|session| now < session.expires_at);
}

pub(super) fn push_draining_session(
    sessions: &mut VecDeque<DrainingSession>,
    session_key: SessionKey,
    expires_at: Instant,
) -> bool {
    if sessions
        .iter()
        .any(|session| session.session_key == session_key)
    {
        return false;
    }
    let mut evicted = false;
    if sessions.len() == MAX_DRAINING_SESSIONS {
        let Some(earliest) = sessions
            .iter()
            .enumerate()
            .min_by_key(|(_, session)| session.expires_at)
            .map(|(index, _)| index)
        else {
            return false;
        };
        sessions.remove(earliest);
        evicted = true;
    }
    sessions.push_back(DrainingSession {
        session_key,
        expires_at,
    });
    evicted
}

pub(super) fn fresh_nonzero_challenge() -> std::io::Result<NonZeroU64> {
    let mut bytes = [0_u8; size_of::<u64>()];
    getrandom::fill(&mut bytes)
        .map_err(|error| std::io::Error::other(format!("reset challenge RNG failed: {error}")))?;
    NonZeroU64::new(u64::from_ne_bytes(bytes))
        .ok_or_else(|| std::io::Error::other("reset challenge RNG produced zero"))
}

#[cfg(test)]
pub(super) fn fresh_nonzero_challenge_from_test_result(
    result: Result<[u8; size_of::<u64>()], String>,
) -> std::io::Result<NonZeroU64> {
    let bytes = result
        .map_err(|error| std::io::Error::other(format!("reset challenge RNG failed: {error}")))?;
    NonZeroU64::new(u64::from_ne_bytes(bytes))
        .ok_or_else(|| std::io::Error::other("reset challenge RNG produced zero"))
}

pub(super) fn inspect_existing_reset_challenge(
    sessions: &mut super::SessionPoolRxLifecycleV1,
    peer_flow: ClientFlowKey,
    context: RejectedFrameEvidence,
    now: Instant,
) -> Option<ResetChallengeIssue> {
    let existing = sessions.reset_recovery.client_reset_challenge?;
    if now >= existing.expires_at || existing.consumed {
        sessions.reset_recovery.client_reset_challenge = None;
        sessions.reset_recovery.reset_challenges_expired = sessions
            .reset_recovery
            .reset_challenges_expired
            .saturating_add(1);
        return None;
    }
    if existing.peer_flow == peer_flow && existing.context == context {
        sessions.reset_recovery.reset_challenges_reused = sessions
            .reset_recovery
            .reset_challenges_reused
            .saturating_add(1);
        Some(ResetChallengeIssue::Reused(existing))
    } else {
        Some(ResetChallengeIssue::DifferentConflictPending)
    }
}

pub(super) fn inspect_stateless_reset_challenge(
    sessions: &mut super::SessionPoolRxLifecycleV1,
    peer_flow: ClientFlowKey,
    context: RejectedFrameEvidence,
    now: Instant,
) -> Option<ResetChallengeIssue> {
    let before = sessions
        .reset_recovery
        .stateless_client_reset_challenges
        .len();
    sessions
        .reset_recovery
        .stateless_client_reset_challenges
        .retain(|challenge| now < challenge.expires_at && !challenge.consumed);
    sessions.reset_recovery.reset_challenges_expired = sessions
        .reset_recovery
        .reset_challenges_expired
        .saturating_add(
            (before
                - sessions
                    .reset_recovery
                    .stateless_client_reset_challenges
                    .len()) as u64,
        );
    let existing = sessions
        .reset_recovery
        .stateless_client_reset_challenges
        .iter()
        .find(|challenge| challenge.peer_flow == peer_flow)
        .copied()?;
    if existing.context == context {
        sessions.reset_recovery.reset_challenges_reused = sessions
            .reset_recovery
            .reset_challenges_reused
            .saturating_add(1);
        Some(ResetChallengeIssue::Reused(existing))
    } else {
        Some(ResetChallengeIssue::DifferentConflictPending)
    }
}

pub(super) fn upstream_reset_matches(
    sessions: &super::SessionPoolTxLifecycleV1,
    reset: ResetRequired,
    evidence: DataSequenceEvidenceState,
    now: Instant,
    expected_ack_destination_id: u16,
) -> bool {
    upstream_reset_identity_matches(sessions, reset, now, expected_ack_destination_id)
        && evidence == Sent
}

pub(super) fn upstream_reset_identity_matches(
    sessions: &super::SessionPoolTxLifecycleV1,
    reset: ResetRequired,
    now: Instant,
    expected_ack_destination_id: u16,
) -> bool {
    let Some(recovery) = sessions.recovery.upstream_recovery_payload.as_ref() else {
        return false;
    };
    recovery
        .absolute_deadline()
        .is_some_and(|deadline| now < deadline)
        && recovery.session == reset.rejected_session()
        && recovery.sequence == reset.rejected_sequence()
        && sessions.active.transmit == Some(recovery.session)
        && sessions.pool.upstream_active_key.is_some()
        && expected_ack_destination_id != 0
}

pub(super) fn upstream_inflight_reset_session_matches(
    sessions: &super::SessionPoolTxLifecycleV1,
    reset: ResetRequired,
    expected_ack_destination_id: u16,
) -> bool {
    sessions.active.transmit == Some(reset.rejected_session())
        && sessions
            .pool
            .upstream_active_key
            .is_some_and(|key| key.session_id() == reset.rejected_session())
        && sessions
            .recovery
            .upstream_recovery_payload
            .as_ref()
            .is_some_and(|recovery| recovery.session == reset.rejected_session())
        && expected_ack_destination_id != 0
}

pub(super) fn upstream_data_evidence(
    upstream_sequences: &WorkerIcmpSequenceCapabilityV1,
    reset: ResetRequired,
) -> DataSequenceEvidenceState {
    upstream_sequences.outbound_data_evidence(reset.rejected_session(), reset.rejected_sequence())
}
