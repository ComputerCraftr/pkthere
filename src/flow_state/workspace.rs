use super::{ActivityLane, ControlObservationLane};
use super::{
    DeferredPeerControl, DrainingSession, FlowRuntimeStateV1, ReadySession, ReceiveCandidate,
    ResetChallenge, StatelessResetResponseBudget,
};
use crate::authority::shared_owner_allocation_bytes_v1;
use crate::authority::tags::{FlowReservation, FlowWrite};
use crate::cli::MAX_ICMP_HANDSHAKE_TIMEOUT_SECS;
use crate::flow_state::session_authority::SessionWorkspaceDimensionsV1;
use crate::flow_state::session_lifecycles::{SentControlSequences, control_send_reserved_bytes_v1};
use crate::flow_state::topology::FlowTopologyV1;
use crate::flow_state::worker_capability::WorkerFlowSharedV1;
use crate::net::sock_mgr::transaction_lock::ManagerTransactionV1;

pub(super) const MAX_HANDSHAKE_RETRY_ATTEMPTS: u32 =
    pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::maximum_handshake_retry_attempts(
        MAX_ICMP_HANDSHAKE_TIMEOUT_SECS,
    );
pub(crate) const MAX_CONCURRENT_SESSION_CANDIDATES: usize = 1;
pub(super) const CONTROL_SEND_POOL_CAPACITY: usize = MAX_CONCURRENT_SESSION_CANDIDATES + 1;
pub(super) const MAX_STATELESS_RESET_CHALLENGES: usize = 64;
pub(super) const ORDINAL_RETIREMENT_WINDOW_BITS: u32 = u64::BITS;
/// The sparse ordinal retirement bitmap is the authoritative representability
/// limit. One position is reserved for the uniquely owned negotiated candidate;
/// the remaining positions can back a configured ready/draining pool.
pub(crate) const MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1: usize =
    u64::BITS as usize - MAX_CONCURRENT_SESSION_CANDIDATES;
pub(crate) const MAX_RECEIVE_SESSION_CANDIDATES: usize = u64::BITS as usize;
pub(crate) const MAX_DRAINING_SESSIONS: usize = MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
pub(crate) const ACTIVITY_LANE_BYTES: usize = size_of::<ActivityLane>();
pub(super) const OBSERVATION_PHASE_MASK: u64 = 0b11;
pub(super) const OBSERVATION_POLLING: u64 = 0b01;
pub(super) const OBSERVATION_OBSERVED: u64 = 0b10;
pub(super) const MAX_OBSERVATION_GENERATION: u64 = u64::MAX >> 2;
pub(super) const CONTROL_OBSERVATION_WORDS: usize = 16;
pub(crate) const CONTROL_OBSERVATION_LANE_BYTES: usize = size_of::<ControlObservationLane>();
pub(super) const NO_MAINTENANCE_DEADLINE: u64 = u64::MAX;
const _: () = assert!(MAX_HANDSHAKE_RETRY_ATTEMPTS < u16::MAX as u32 + 1);

/// Immutable shape used to calculate and compare flow storage. This is not
/// allocation authority: the public flow constructor requires the plan's
/// non-copyable FlowRuntimeAllocationDimensionV1 in addition to this shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct FlowRuntimeWorkspaceDimensionsV1 {
    pub(super) ready_session_target: usize,
    pub(super) reader_lanes: usize,
}

impl FlowRuntimeWorkspaceDimensionsV1 {
    pub(crate) const fn new(ready_session_target: usize, reader_lanes: usize) -> Self {
        Self {
            ready_session_target,
            reader_lanes,
        }
    }

    pub(crate) const fn ready_session_target(self) -> usize {
        self.ready_session_target
    }

    pub(crate) const fn reader_lanes(self) -> usize {
        self.reader_lanes
    }
}

/// Actual heap requests of the physical flow constructor. Inline fields are
/// included by their enclosing shared owner; separately allocated queues and
/// both FIFO authorities are charged once. Overflow propagates to the checked
/// whole-runtime plan as an unrepresentable byte count.
pub(crate) fn session_workspace_dimensions_v1(
    ready_session_target: usize,
) -> SessionWorkspaceDimensionsV1 {
    let control_send_count = CONTROL_SEND_POOL_CAPACITY;
    let deferred_peer_control_count = MAX_CONCURRENT_SESSION_CANDIDATES + 1;
    let control_send_bytes = control_send_count.saturating_mul(control_send_reserved_bytes_v1());
    let fixed_queue_bytes = deferred_peer_control_count
        .saturating_mul(size_of::<DeferredPeerControl>())
        .saturating_add(
            MAX_RECEIVE_SESSION_CANDIDATES.saturating_mul(size_of::<ReceiveCandidate>()),
        )
        .saturating_add(MAX_DRAINING_SESSIONS.saturating_mul(size_of::<DrainingSession>()))
        .saturating_add(MAX_STATELESS_RESET_CHALLENGES.saturating_mul(size_of::<ResetChallenge>()))
        .saturating_add(
            MAX_STATELESS_RESET_CHALLENGES
                .saturating_mul(size_of::<StatelessResetResponseBudget>()),
        );
    let compact_ready_bytes = ready_session_target
        .saturating_mul(size_of::<ReadySession>().saturating_add(size_of::<DrainingSession>()));
    let shared_owners = shared_owner_allocation_bytes_v1::<FlowRuntimeStateV1>()
        .and_then(|bytes| {
            bytes.checked_add(shared_owner_allocation_bytes_v1::<WorkerFlowSharedV1>()?)
        })
        .and_then(|bytes| bytes.checked_add(shared_owner_allocation_bytes_v1::<FlowTopologyV1>()?))
        .and_then(|bytes| {
            bytes.checked_add(shared_owner_allocation_bytes_v1::<
                ManagerTransactionV1<FlowWrite>,
            >()?)
        })
        .and_then(|bytes| {
            bytes.checked_add(shared_owner_allocation_bytes_v1::<
                ManagerTransactionV1<FlowReservation>,
            >()?)
        })
        .unwrap_or(usize::MAX);
    SessionWorkspaceDimensionsV1 {
        control_send_count,
        control_bitmap_words_per_send: SentControlSequences::WORD_COUNT,
        tx_ready_count: ready_session_target,
        tx_draining_count: ready_session_target,
        deferred_peer_control_count,
        rx_ready_count: MAX_RECEIVE_SESSION_CANDIDATES,
        rx_draining_count: MAX_DRAINING_SESSIONS,
        reset_challenge_count: MAX_STATELESS_RESET_CHALLENGES,
        reset_budget_count: MAX_STATELESS_RESET_CHALLENGES,
        fixed_reserved_bytes: shared_owners
            .saturating_add(control_send_bytes)
            .saturating_add(fixed_queue_bytes),
        compact_ready_bytes,
    }
}
