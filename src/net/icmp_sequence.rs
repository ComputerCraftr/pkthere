use crate::authority::AtomicProtocolId::ReceiveReplay;
use crate::authority::AtomicProtocolId::TransmitCompletion;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityScope;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::authority::tags::DiagnosticCounter;
use crate::authority::tags::ProtocolReceive;
use crate::authority::tags::ProtocolTransmit;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::DeferredPeerControl;
use crate::flow_state::DeferredPeerControl::ResetRequired;
use crate::flow_state::DeferredPeerControl::SessionActivated;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::MAX_DRAINING_SESSIONS;
use crate::flow_state::MAX_RECEIVE_SESSION_CANDIDATES;
use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
use crate::flow_state::SessionAdmissionSnapshot;
use crate::net::framing_shim::SessionId;
use crate::net::managed_socket::ManagedSendLeaseV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::OutboundPayloadEvent;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::IcmpRealtimeScheduleV1;
use crate::worker_support::IcmpRealtimeTransmitDirectionV1;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

const MAX_SEQUENCE_GENERATION: u64 = u64::MAX >> 16;
const MAX_TRACKED_TRANSMIT_SESSIONS: usize =
    MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 + 3;
pub(crate) const MAX_TRACKED_RECEIVE_SESSIONS: usize =
    1 + MAX_RECEIVE_SESSION_CANDIDATES + MAX_DRAINING_SESSIONS;
const UNPUBLISHED_SEQUENCE: u32 = u32::MAX;
pub(crate) const SEQUENCE_ARENA_FIXED_BYTES_V1: usize =
    std::mem::size_of::<IcmpSequenceTxArenaV1>()
        + std::mem::size_of::<IcmpSequenceRxArenaV1>()
        + 4 * std::mem::size_of::<usize>();
pub(crate) const TRANSMIT_WINDOW_FIXED_BYTES_V1: usize =
    std::mem::size_of::<TransmitSequenceWindow>();
pub(crate) const RECEIVE_WINDOW_FIXED_BYTES_V1: usize =
    std::mem::size_of::<ProductionReceiveReplayCore>();
pub(crate) use send_completion_store::COMPLETION_DEFERRED_SLOT_BYTES_V1;
const RECEIVE_REPLAY_VACANT: u8 = 0;
const RECEIVE_REPLAY_CANDIDATE: u8 = 1;
const RECEIVE_REPLAY_ACTIVE: u8 = 2;
const RECEIVE_REPLAY_DRAINING: u8 = 3;
pub(crate) const DEFAULT_RECEIVE_REPLAY_WINDOW_CAPACITY_V1: usize = 4_096;
/// Physical completion/rebind windows are an independently bounded active and
/// draining resource. Compact ready generations allocate none of these.
pub(crate) const ACTIVE_COMPLETION_WINDOW_CAPACITY_V1: usize = 4;

#[path = "icmp_sequence/workspace.rs"]
mod workspace;
pub(crate) use workspace::{IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1};

#[path = "icmp_sequence/backend_send.rs"]
mod backend_send;
#[path = "icmp_sequence/observation.rs"]
mod observation;
#[path = "icmp_sequence/replay_core.rs"]
mod replay_core;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "icmp_sequence/replay_horizon_loom.rs"]
mod replay_horizon_loom;
#[path = "icmp_sequence/reservation.rs"]
mod reservation;
pub(crate) use reservation::{BoundOutboundDataProtocolV1, RetainedOutboundDataProtocolV1};
#[path = "icmp_sequence/completion_reply_wait.rs"]
mod completion_reply_wait;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "icmp_sequence/completion_reply_wait_loom.rs"]
mod completion_reply_wait_loom;
#[cfg(all(test, not(loom), not(miri)))]
#[path = "icmp_sequence/reply_completion_tests.rs"]
mod reply_completion_tests;
pub(crate) use completion_reply_wait::ReplyWaitRegistrationV1;
pub(crate) use send_completion_states::{
    COMPLETION_HISTORY_SLOT_BYTES_V1, PHYSICAL_COMPLETION_SLOT_BYTES_V1,
};
pub(crate) use sequence_error::register_pending_reply_completion;
pub(crate) use sequence_error::validate_request_submission;
#[path = "icmp_sequence/flow_bootstrap.rs"]
mod flow_bootstrap;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "icmp_sequence/request_submission_loom.rs"]
mod request_submission_loom;
#[path = "icmp_sequence/send_completion.rs"]
mod send_completion;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "icmp_sequence/send_completion_loom.rs"]
mod send_completion_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "icmp_sequence/send_completion_loom_support.rs"]
mod send_completion_loom_support;
#[path = "icmp_sequence/send_completion_permits.rs"]
mod send_completion_permits;
#[path = "icmp_sequence/send_completion_protocol.rs"]
mod send_completion_protocol;
#[path = "icmp_sequence/send_completion_states.rs"]
mod send_completion_states;
#[path = "icmp_sequence/send_completion_store.rs"]
mod send_completion_store;
#[path = "icmp_sequence/send_completion_terminal.rs"]
mod send_completion_terminal;
#[path = "icmp_sequence/sequence_error.rs"]
mod sequence_error;
#[path = "icmp_sequence/session_binding.rs"]
mod session_binding;
#[path = "icmp_sequence/session_ownership.rs"]
mod session_ownership;
#[path = "icmp_sequence/transmit_completion_window.rs"]
mod transmit_completion_window;
#[path = "icmp_sequence/transmit_window_lifecycle.rs"]
mod transmit_window_lifecycle;
#[path = "icmp_sequence/worker_capability.rs"]
mod worker_capability;
pub(crate) use flow_bootstrap::FlowSequenceBootstrapV1;

impl OutboundDataSendCompletionV1 {
    pub(crate) const fn relay_reply_was_sent(&self) -> bool {
        matches!(self.disposition, DataSendDispositionV1::Sent)
    }

    #[cfg(test)]
    pub(super) const fn modeled_sent() -> Self {
        Self {
            disposition: DataSendDispositionV1::Sent,
        }
    }

    #[cfg(test)]
    pub(super) const fn modeled_failed() -> Self {
        Self {
            disposition: DataSendDispositionV1::Failed,
        }
    }
}
pub(crate) use observation::IcmpSequenceObservationV1;
pub(crate) use reservation::{
    OutboundDataProtocol, OutboundDataReservationV1, OutboundDataSendIdentityV1,
    PreparedOutboundSession, PublishedControlSequenceV1, RelayReplyBindingAuthorityV1,
    claim_prepared_outbound_session, outbound_data_reservation,
    outbound_request_session_is_prepared, reserve_control_sequence_control_plane,
    reserve_outbound_reply_seq,
};
pub(crate) use sequence_error::{
    SequenceAdmissionError, SequenceRejectionCounters, outbound_session_rekey_requirement,
    take_rekey_required,
};
use sequence_error::{SequenceRangeRejection, validate_range};
#[cfg(test)]
pub(crate) use session_ownership::PreparedTxSessionActivationV1;
pub(crate) use session_ownership::{
    BoundReadyAckPublicationV1, BoundReadyTxSequenceInstallationV1, CompletionCapacityMissV1,
    InstalledReserveSequenceWindowV1, OutboundSessionNotInstalled, OwnedTxSequenceExhaustionV1,
    PendingMatchedTxPublicationV1, PendingReadySessionAckV1, PreparedMatchedTxActivationV1,
    RekeyRequired, ReserveControlSendPreparationV1, SequenceControlCoreV1,
    StagedMatchedTxPublicationV1, TxHandshakeAckObservationV1, TxHandshakeAckPublicationV1,
    TxSequenceExhaustionV1, TxSequenceReservationErrorV1, UpstreamHandshakeCommitRequestV1,
    WorkerSequenceCapabilitySetV1, validate_installed_outbound_session,
};
#[cfg(test)]
pub(crate) use state::IcmpSequenceArenaLivenessProbeV1;
pub(crate) use state::worker_capability_from_directional_owners;
pub(crate) use worker_capability::{
    WorkerIcmpSequenceCapabilityV1, duplicate_worker_sequence_capability_v1,
};

#[cfg(test)]
#[path = "icmp_sequence/test_support.rs"]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::allocator_exhaustion_in_for_loom;
#[cfg(all(test, loom))]
pub(crate) use test_support::allocator_exhaustion_pair_for_loom;
#[cfg(test)]
pub(crate) use test_support::{
    activate_receive_session_for_test, directional_replay_owners_for_test,
    install_outbound_request_session, publish_outbound_request_through,
    register_receive_candidate_for_test, replay_owner_pair_for_test,
    reserve_and_publish_outbound_request_seq, reserve_outbound_request_seq,
    reset_sequence_pair_for_test, reset_sequence_state, reset_sequence_state_and_seed_receive,
    retain_admitted_receive_sessions_for_test, unregister_receive_candidate_for_test,
};

type ProductionTransmitCompletionWindowV1 = transmit_completion_window::TransmitCompletionWindowV1<
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    send_completion_store::ProductionDeferredStore,
    DeferredPeerControl,
>;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use transmit_completion_window::AppliedSessionActivationV1;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use transmit_completion_window::RejectedCompletedControlRequestV1;
pub(crate) use transmit_completion_window::{
    BoundReceivedSessionActivationV1, BoundSessionActivationV1, CompletedDeferredPeerControlV1,
    CompletedReceivedSessionActivationV1, ReceivedSessionActivationOutcomeV1,
    SessionActivationSequenceEvidenceV1,
};

#[cfg(test)]
type ProductionCompletionCore = send_completion::SendCompletionV1<
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    send_completion_store::ProductionDeferredStore,
    DeferredPeerControl,
>;
type ProductionCompletionStates = send_completion_states::BoxedSendCompletionStates<
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
>;
type ProductionReservedCompletionV1<'core> = send_completion::ReservedSendCompletionV1<
    'core,
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    send_completion_store::ProductionDeferredStore,
    DeferredPeerControl,
    ProductionCompletionStates,
>;
type ProductionArmedCompletionV1<'core> = send_completion::ArmedSendCompletionV1<
    'core,
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    send_completion_store::ProductionDeferredStore,
    DeferredPeerControl,
    ProductionCompletionStates,
>;

struct TransmitSequenceWindow {
    authority_id: u64,
    completion_window: ProductionTransmitCompletionWindowV1,
    latest_published_seq: AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    activation_recovery_claimed: AuthorityAtomic<ProtocolTransmit, AtomicBool>,
    published: AuthorityAtomic<ProtocolTransmit, AtomicBool>,
}

impl ReviewedSynchronizationOwnerV1 for TransmitSequenceWindow {}

#[derive(Clone, Copy)]
enum DataSendDispositionV1 {
    Sent,
    Failed,
}

/// Backend-derived terminal evidence for one armed data send. The disposition
/// is private so protocol callers cannot select a completion cause.
#[must_use = "backend send evidence must consume the exact armed sequence owner"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct OutboundDataSendCompletionV1 {
    disposition: DataSendDispositionV1,
}

/// One sequence protocol and one managed-socket lease bound before ordinary
/// backend execution.  Only this core can observe the backend result and
/// terminalize the exact sequence owner.
#[must_use = "a bound ordinary data send must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundOutboundOrdinarySendV1<'socket, 'operation, 'event, 'sequence> {
    protocol: reservation::BoundOutboundDataProtocolV1<'sequence>,
    lease: ManagedSendLeaseV1<'socket>,
    destination: &'operation socket2::SockAddr,
    policy: pkthere_socket_policy::v1::SocketSendPolicy,
    source_ip: Option<std::net::IpAddr>,
    outbound: &'operation OutboundPayloadEvent<'event>,
}

#[must_use = "the bound realtime protocol/socket transaction must submit and terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundOutboundRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire, 'sequence> {
    protocol: reservation::BoundOutboundDataProtocolV1<'sequence>,
    lease: ManagedSendLeaseV1<'socket>,
    expected_worker_lane: usize,
    expected_direction: IcmpRealtimeTransmitDirectionV1,
    buffers: &'buffers [std::io::IoSlice<'wire>],
    destination: &'buffers socket2::SockAddr,
    schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
}

impl<'sequence> reservation::BoundOutboundDataProtocolV1<'sequence> {
    pub(crate) fn bind_realtime_backend<'socket, 'schedule, 'buffers, 'wire>(
        self,
        lease: ManagedSendLeaseV1<'socket>,
        expected_worker_lane: usize,
        expected_direction: IcmpRealtimeTransmitDirectionV1,
        buffers: &'buffers [std::io::IoSlice<'wire>],
        destination: &'buffers socket2::SockAddr,
        schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
    ) -> BoundOutboundRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire, 'sequence> {
        BoundOutboundRealtimeSendV1 {
            protocol: self,
            lease,
            expected_worker_lane,
            expected_direction,
            buffers,
            destination,
            schedule,
        }
    }

    pub(crate) fn bind_ordinary_backend<'socket, 'operation, 'event>(
        self,
        lease: ManagedSendLeaseV1<'socket>,
        destination: &'operation socket2::SockAddr,
        policy: pkthere_socket_policy::v1::SocketSendPolicy,
        source_ip: Option<std::net::IpAddr>,
        outbound: &'operation OutboundPayloadEvent<'event>,
    ) -> BoundOutboundOrdinarySendV1<'socket, 'operation, 'event, 'sequence> {
        BoundOutboundOrdinarySendV1 {
            protocol: self,
            lease,
            destination,
            policy,
            source_ip,
            outbound,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn execute_modeled_backend(
        self,
        sent: bool,
    ) -> Result<OutboundDataSendIdentityV1, RekeyRequired> {
        let identity = self
            .send_identity()
            .ok_or_else(|| RekeyRequired::for_authority(0, SessionId::for_tests()))?;
        let completion = if sent {
            OutboundDataSendCompletionV1::modeled_sent()
        } else {
            OutboundDataSendCompletionV1::modeled_failed()
        };
        reservation::BoundOutboundDataProtocolCompletionV1::bind(self, completion).terminalize()?;
        Ok(identity)
    }
}

#[path = "icmp_sequence/transmit_window.rs"]
mod transmit_window;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataSequenceEvidenceState {
    Unknown,
    InFlight,
    Sent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeferredDataControlOutcome {
    Deferred,
    Apply(DeferredPeerControl),
    Rejected,
}

fn control_sequence(control: DeferredPeerControl) -> u16 {
    match control {
        ResetRequired { control, .. } => control.rejected_sequence(),
        SessionActivated { control, .. } => control.accepted_sequence(),
    }
}

impl send_completion_states::SendCompletionAtomic for AuthorityAtomic<ProtocolTransmit, AtomicU32> {
    fn new(value: u32) -> Self {
        Self::new_u32(value, TransmitCompletion)
    }

    fn load(&self) -> u32 {
        <AuthorityAtomic<ProtocolTransmit, AtomicU32>>::load(self, Ordering::Acquire)
    }

    fn compare_exchange(&self, current: u32, next: u32) -> Result<u32, u32> {
        <AuthorityAtomic<ProtocolTransmit, AtomicU32>>::compare_exchange(
            self,
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    }

    fn store(&self, value: u32) {
        <AuthorityAtomic<ProtocolTransmit, AtomicU32>>::store(self, value, Ordering::Release);
    }
}

impl send_completion_states::SendAllocationAtomic for AuthorityAtomic<ProtocolTransmit, AtomicU64> {
    fn new(value: u64) -> Self {
        Self::new_u64(value, TransmitCompletion)
    }

    fn load(&self) -> u64 {
        <AuthorityAtomic<ProtocolTransmit, AtomicU64>>::load(self, Ordering::Acquire)
    }

    fn compare_exchange(&self, current: u64, next: u64) -> Result<u64, u64> {
        <AuthorityAtomic<ProtocolTransmit, AtomicU64>>::compare_exchange(
            self,
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
    }

    fn store(&self, value: u64) {
        <AuthorityAtomic<ProtocolTransmit, AtomicU64>>::store(self, value, Ordering::Release);
    }
}

impl send_completion::SendCompletionControl for DeferredPeerControl {
    fn same_control(self, other: Self) -> bool {
        DeferredPeerControl::same_control(self, other)
    }

    fn retain_earliest(&mut self, other: Self) {
        self.retain_earliest_observation(other);
    }
}

struct ProductionReceiveReplayCore {
    replay: replay_core::ReceiveReplayCoreV1<
        AuthorityAtomic<ProtocolReceive, AtomicU64>,
        AuthorityAtomic<ProtocolReceive, AtomicU64>,
    >,
    role: AuthorityAtomic<ProtocolReceive, AtomicU8>,
}

impl ReviewedSynchronizationOwnerV1 for ProductionReceiveReplayCore {}

impl ProductionReceiveReplayCore {
    fn new_with_words(owner: FlowOwnershipIdV1, replay_words: usize) -> Self {
        Self {
            replay: replay_core::ReceiveReplayCoreV1::new(
                owner.get(),
                AuthorityAtomic::new_u64(0, ReceiveReplay),
                AuthorityAtomic::new_u64(0, ReceiveReplay),
                (0..replay_words)
                    .map(|_| AuthorityAtomic::new_u64(0, ReceiveReplay))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ),
            role: AuthorityAtomic::new_u8(RECEIVE_REPLAY_VACANT, ReceiveReplay),
        }
    }

    fn session_id(&self) -> Option<SessionId> {
        self.replay.session_id()
    }

    fn publish_role(&self, role: u8) {
        self.role.store(role, Ordering::Release);
    }

    fn role(&self) -> u8 {
        self.role.load(Ordering::Acquire)
    }

    fn retire_drained(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        expected: SessionId,
    ) -> Result<(), ()> {
        let drain =
            replay_core::ReplayDrainPermitV1::from_flow_transaction(transition, &self.replay)?;
        let vacant = drain.bind_retirement(expected).execute()?;
        self.role.store(RECEIVE_REPLAY_VACANT, Ordering::Release);
        vacant.terminalize();
        Ok(())
    }

    fn admit(&self, session: SessionId, sequence: u16) -> replay_core::ReplayAdmissionV1 {
        if !matches!(
            self.role.load(Ordering::Acquire),
            RECEIVE_REPLAY_CANDIDATE | RECEIVE_REPLAY_ACTIVE | RECEIVE_REPLAY_DRAINING
        ) {
            return replay_core::ReplayAdmissionV1::WrongSession;
        }
        self.replay.admit(session, sequence)
    }
}

#[doc = "pkthere-semantic-classification|sequence-tx-state"]
pub(crate) struct TransmitSequenceState {
    generation: u64,
}

#[doc = "pkthere-semantic-classification|sequence-rx-state"]
pub(crate) struct ReceiveSequenceState {
    generation: u64,
}

#[doc = "pkthere-semantic-classification|sequence-tx-lifecycle"]
pub(crate) struct IcmpSequenceTxLifecycleV1 {
    state: TransmitSequenceState,
}

#[doc = "pkthere-semantic-classification|sequence-rx-lifecycle"]
pub(crate) struct IcmpSequenceRxLifecycleV1 {
    state: ReceiveSequenceState,
}

impl IcmpSequenceTxLifecycleV1 {
    pub(crate) const fn new() -> Self {
        Self {
            state: TransmitSequenceState { generation: 1 },
        }
    }
}

impl IcmpSequenceRxLifecycleV1 {
    pub(crate) const fn new() -> Self {
        Self {
            state: ReceiveSequenceState { generation: 1 },
        }
    }
}

/// Fixed transmit storage. It is physically independent from receive replay
/// storage so neither direction can retain or finalize the other direction's
/// resources.
struct IcmpSequenceTxArenaV1 {
    authority_id: u64,
    physical_identity: state::PhysicalArenaId,
    flow_owner: FlowOwnershipIdV1,
    transmit_windows: Box<[TransmitSequenceWindow]>,
    generation: AuthorityAtomic<ProtocolTransmit, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for IcmpSequenceTxArenaV1 {}

/// Fixed receive/replay storage. Reset publication may coordinate this arena
/// with its paired transmit arena, but ordinary directional operations never
/// share an ownership object.
struct IcmpSequenceRxArenaV1 {
    flow_owner: FlowOwnershipIdV1,
    receive_windows: Box<[ProductionReceiveReplayCore]>,
    generation: AuthorityAtomic<ProtocolReceive, AtomicU64>,
    active_session: AuthorityAtomic<ProtocolReceive, AtomicU64>,
    future_rejections: AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    stale_rejections: AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    duplicate_rejections: AuthorityAtomic<DiagnosticCounter, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for IcmpSequenceRxArenaV1 {}

impl admission::ReplySequenceBindingStateV1 for IcmpSequenceRxArenaV1 {
    fn flow_owner(&self) -> u64 {
        self.flow_owner.get()
    }

    fn receive_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn replay_session(&self, index: usize) -> Option<SessionId> {
        self.receive_windows
            .get(index)
            .and_then(ProductionReceiveReplayCore::session_id)
    }

    fn replay_index(&self, session: SessionId) -> Option<usize> {
        self.receive_windows
            .iter()
            .position(|window| window.session_id() == Some(session))
    }
}

#[must_use]
pub(crate) struct IcmpSequenceArenaOwnerV1 {
    tx: std::sync::Arc<IcmpSequenceTxArenaV1>,
    rx: std::sync::Arc<IcmpSequenceRxArenaV1>,
}

/// Unique control-plane owner of the physical transmit arena.  The combined
/// pre-Ready bundle is consumed into this value before the control thread
/// starts serving, so no runtime lifecycle owner can reach receive state.
#[must_use]
pub(crate) struct IcmpSequenceTxArenaOwnerV1 {
    tx: std::sync::Arc<IcmpSequenceTxArenaV1>,
}

/// Unique control-plane owner of the physical receive/replay arena.  It is
/// deliberately distinct from [`IcmpSequenceTxArenaOwnerV1`].
#[must_use]
pub(crate) struct IcmpSequenceRxArenaOwnerV1 {
    rx: std::sync::Arc<IcmpSequenceRxArenaV1>,
}

/// Restricted worker-visible receive/replay capability. It contains only the
/// preallocated atomic arena; directional lifecycle collections remain in the
/// unique control-plane owner and cannot be reached from a forwarding task.
#[must_use]
pub(crate) struct WorkerIcmpSequenceSharedV1 {
    rx: std::sync::Arc<IcmpSequenceRxArenaV1>,
}

#[must_use = "reserved ICMP sequence ownership must be transferred or cancelled"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OutboundRequestSequence<'session> {
    generation: u64,
    session_id: SessionId,
    sequence: u16,
    arena: &'session IcmpSequenceTxArenaV1,
    session: &'session TransmitSequenceWindow,
    window_index: usize,
    binding: std::mem::ManuallyDrop<
        Option<
            session_binding::SessionBindingLeaseV1<
                'session,
                session_binding::ProductionSessionBindingAtomic,
            >,
        >,
    >,
    completion: std::mem::ManuallyDrop<Option<ProductionReservedCompletionV1<'session>>>,
    reserved: bool,
    authority: std::mem::ManuallyDrop<Option<AuthorityScope<ProtocolTransmit>>>,
}

/// Allocator-produced control-sequence evidence after the protocol authority
/// has been released but before the pool lifecycle accepts the sequence.
#[must_use = "detached control sequence evidence must be committed or cancelled"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct DetachedControlSequenceV1<'session> {
    session_id: SessionId,
    sequence: u16,
    session: &'session TransmitSequenceWindow,
    binding: std::mem::ManuallyDrop<
        Option<
            session_binding::SessionBindingLeaseV1<
                'session,
                session_binding::ProductionSessionBindingAtomic,
            >,
        >,
    >,
    completion: std::mem::ManuallyDrop<Option<ProductionReservedCompletionV1<'session>>>,
    armed: bool,
}

#[path = "icmp_sequence/armed_data.rs"]
mod armed_data;
pub(crate) use armed_data::{ArmedOutboundDataSequenceV1, OutboundReplySequence};

impl fmt::Debug for OutboundRequestSequence<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundRequestSequence")
            .field("generation", &self.generation)
            .field("session_id", &self.session_id)
            .field("sequence", &self.sequence)
            .finish()
    }
}

impl<'session> OutboundRequestSequence<'session> {
    #[inline]
    #[cfg(test)]
    pub(crate) fn sequence(&self) -> u16 {
        self.sequence
    }

    #[cfg(test)]
    pub(crate) fn arm_data_evidence(
        self,
    ) -> Result<ArmedOutboundDataSequenceV1<'session>, RekeyRequired> {
        self.arm_data_protocol(false, false)
            .map(|(evidence, _)| evidence)
    }

    fn arm_data_protocol(
        mut self,
        publish: bool,
        claim_activation_recovery: bool,
    ) -> Result<(ArmedOutboundDataSequenceV1<'session>, bool), RekeyRequired> {
        if self.arena.generation.load(Ordering::Acquire) != self.generation
            || self.session.session_id() != Some(self.session_id)
        {
            let error = RekeyRequired::for_authority(self.session.authority_id, self.session_id);
            self.cancel_normal();
            return Err(error);
        }
        let binding = match (session_binding::SessionBindingAcquireRequestV1 {
            core: self.session.completion_window.binding(),
        })
        .acquire()
        {
            Ok(binding) => binding,
            Err(_) => {
                let error =
                    RekeyRequired::for_authority(self.session.authority_id, self.session_id);
                self.cancel_normal();
                return Err(error);
            }
        };
        if !binding.is_current() {
            binding.terminal_release();
            let error = RekeyRequired::for_authority(self.session.authority_id, self.session_id);
            self.cancel_normal();
            return Err(error);
        }
        let completion = self.completion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "ICMP data sequence lost its reserved completion permit",
            )
        });
        let completion = match completion.arm() {
            Ok(send_completion::OwnedArmSendDispositionV1::Armed(completion)) => completion,
            Ok(send_completion::OwnedArmSendDispositionV1::Retired(disposition)) => {
                if matches!(
                    disposition,
                    send_completion::CompletionDisposition::Apply(_)
                ) {
                    publish_process_fatal_static(
                        "retired ICMP reservation produced an invalid apply disposition",
                    );
                }
                let error =
                    RekeyRequired::for_authority(self.session.authority_id, self.session_id);
                binding.terminal_release();
                self.cancel_normal();
                return Err(error);
            }
            Err(error) => {
                if error.is_internal_invariant() {
                    publish_process_fatal_static("ICMP send-completion reservation failed");
                }
                let error =
                    RekeyRequired::for_authority(self.session.authority_id, self.session_id);
                binding.terminal_release();
                self.cancel_normal();
                return Err(error);
            }
        };
        self.reserved = false;
        if publish {
            self.publish_data();
        }
        let activation_recovery_claimed = if claim_activation_recovery {
            self.claim_activation_recovery()
        } else {
            false
        };
        self.binding
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "armed ICMP data sequence lost its reservation binding",
                )
            })
            .terminal_release();
        let evidence = ArmedOutboundDataSequenceV1 {
            sequence: self.sequence,
            arena: self.arena,
            window_index: self.window_index,
            session: self.session,
            binding: Some(std::mem::ManuallyDrop::new(binding)),
            completion: Some(std::mem::ManuallyDrop::new(completion)),
            authority: Some(std::mem::ManuallyDrop::new(
                self.authority.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "armed ICMP data sequence lost its protocol authority",
                    )
                }),
            )),
        };
        Ok((evidence, activation_recovery_claimed))
    }

    /// Explicit normal cancellation. Armed Drop retains all owners and emits
    /// only fixed abandonment evidence.
    pub(crate) fn cancel_normal(mut self) {
        if self
            .completion
            .take()
            .is_some_and(|completion| completion.cancel().is_err())
        {
            publish_process_fatal_static("ICMP sequence cancellation lost allocator ownership");
        }
        if let Some(binding) = self.binding.take() {
            binding.terminal_release();
        }
        if let Some(authority) = self.authority.take() {
            authority.terminal_release();
        }
        self.reserved = false;
    }

    fn detach_control(mut self) -> DetachedControlSequenceV1<'session> {
        self.reserved = false;
        self.authority
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "detached control sequence lost its protocol authority",
                )
            })
            .terminal_release();
        DetachedControlSequenceV1 {
            session_id: self.session_id,
            sequence: self.sequence,
            session: self.session,
            binding: std::mem::ManuallyDrop::new(self.binding.take()),
            completion: std::mem::ManuallyDrop::new(self.completion.take()),
            armed: true,
        }
    }

    fn publish_data(&self) {
        if !self
            .binding
            .as_ref()
            .is_some_and(session_binding::SessionBindingLeaseV1::is_current)
        {
            fatal_invariant_or_shutdown_static(
                "ICMP sequence publication lost its exact session-binding generation",
            );
        }
        self.session.publish(self.sequence);
    }

    fn claim_activation_recovery(&self) -> bool {
        self.session
            .activation_recovery_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

impl DetachedControlSequenceV1<'_> {
    pub(crate) const fn sequence(&self) -> u16 {
        self.sequence
    }

    pub(crate) fn commit(mut self) -> io::Result<PublishedControlSequenceV1> {
        if !self
            .binding
            .as_ref()
            .is_some_and(session_binding::SessionBindingLeaseV1::is_current)
        {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        self.session.publish(self.sequence);
        self.completion
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "control sequence publication lost its completion permit",
                )
            })
            .cancel()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))?;
        self.armed = false;
        if let Some(binding) = self.binding.take() {
            binding.terminal_release();
        }
        Ok(PublishedControlSequenceV1::new(
            self.session_id,
            self.sequence,
        ))
    }

    /// Explicitly releases a detached control reservation on the normal path.
    /// Unwind/drop is deliberately not allowed to perform this rich protocol
    /// cleanup because it cannot prove that the surrounding transition is
    /// still in a state from which reuse is sound.
    pub(crate) fn cancel(mut self) {
        if self
            .completion
            .take()
            .is_some_and(|completion| completion.cancel().is_err())
        {
            publish_process_fatal_static(
                "detached control sequence cancellation lost allocator ownership",
            );
        }
        self.armed = false;
        if let Some(binding) = self.binding.take() {
            binding.terminal_release();
        }
    }
}

impl Drop for DetachedControlSequenceV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-detachedcontrolsequence-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(3));
        }
    }
}

impl Drop for OutboundRequestSequence<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-outboundrequestsequence-drop|drop"]
    fn drop(&mut self) {
        if self.reserved {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(2));
        }
    }
}

#[path = "icmp_sequence/state.rs"]
mod state;

#[path = "icmp_sequence/reset.rs"]
mod reset;
pub(crate) use reset::SequenceResetDirectionV1;
pub(in crate::net) use reset::execute_sequence_pair_reset_v1;
#[cfg(test)]
use reset::preflight_sequence_generations;
use reset::worker_capability_from_windows;

#[path = "icmp_sequence/admission.rs"]
mod admission;
pub(crate) use admission::{
    AdmittedReplySequenceV1, activate_receive_session, admit_inbound_sequence,
    admit_reply_sequence, bind_admitted_reply_sequence, prepare_receive_candidate_registration,
    retain_admitted_receive_sessions, unregister_receive_candidate_under,
};
#[cfg(test)]
pub(crate) use admission::{admitted_reply_sequence_for_relay_test, relay_marker_for_test};

#[cfg(test)]
pub(crate) fn publish_outbound_request_seq(reservation: &OutboundRequestSequence<'_>) {
    reservation.publish_data();
}

#[cfg(test)]
#[path = "icmp_sequence/tests.rs"]
mod tests;
