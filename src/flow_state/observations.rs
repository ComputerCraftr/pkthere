use crate::authority::AtomicProtocolId::ActivityPublication;
use crate::authority::AuthorityAtomic;
#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::authority::tags::Activity;
use crate::authority::tags::ControlObservation;
use crate::cli::RuntimeConfig;
use crate::cli::SupportedProtocol::ICMP;
use crate::diagnostics::PacketTraceId;
#[cfg(all(test, loom))]
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::observation_core::ControlObservationV1;
use crate::flow_state::observation_core::ObservedObservationCoreV1;
use crate::flow_state::observation_core::PollingObservationCoreV1;
use crate::flow_state::observation_core::ReceivedObservationCoreV1;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::flow_state::{
    CONTROL_OBSERVATION_WORDS, ClientFlowKey, MAX_OBSERVATION_GENERATION, OBSERVATION_OBSERVED,
    OBSERVATION_PHASE_MASK, OBSERVATION_POLLING, PoolGeneration, RejectedFrameEvidence, SessionKey,
    runtime, worker_capability::WorkerFlowSharedV1,
};
use crate::net::framing_shim::ChallengeControl;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::TxHandshakeAckObservationV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use std::mem::ManuallyDrop;

#[path = "observations/core.rs"]
pub(in crate::net::flow_state) mod core;
#[path = "observations/lane_lifecycle.rs"]
mod lane_lifecycle;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

#[path = "observations/generation_observation.rs"]
mod generation_observation;
#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) fn into_retained(
        mut guard: super::ControlObservationGuardV1<'_>,
    ) -> super::RetainedControlObservationV1<'_> {
        super::RetainedControlObservationV1 {
            state: guard.state,
            observation: guard.observation.take(),
        }
    }
}
pub(super) use generation_observation::OwnedRxGenerationObservationPartsV1;
pub(crate) use generation_observation::{
    OwnedRxGenerationObservationV1, RxGenerationObservationV1,
};

pub(super) struct ActivityLane {
    pub(super) publication_sequence: AuthorityAtomic<Activity, AtomicU64>,
    pub(super) activity_generation: AuthorityAtomic<Activity, AtomicU64>,
    pub(super) latest_tick: AuthorityAtomic<Activity, AtomicU64>,
}

impl ActivityLane {
    pub(super) const fn new() -> Self {
        Self {
            publication_sequence: AuthorityAtomic::new_u64(0, ActivityPublication),
            activity_generation: AuthorityAtomic::new_u64(0, ActivityPublication),
            latest_tick: AuthorityAtomic::new_u64(0, ActivityPublication),
        }
    }
}

#[must_use = "control observation guard must classify or clear its reservation"]
pub(crate) struct ControlObservationGuardV1<'a> {
    state: &'a WorkerFlowSharedV1,
    observation: Option<ManuallyDrop<ObservedLaneTokenV1<'a>>>,
    key: ControlTransactionKeyV1,
    observed_at: Instant,
}

#[must_use = "polling control observation must complete its receive transaction"]
pub(crate) struct PollingControlObservationV1<'a> {
    pub(super) state: &'a WorkerFlowSharedV1,
    pub(super) observation: Option<ManuallyDrop<PollingLaneTokenV1<'a>>>,
    pub(super) flow_epoch: u64,
    pub(super) c2u: bool,
}

#[must_use]
pub(crate) struct ReceivedControlObservationV1<'a> {
    state: &'a WorkerFlowSharedV1,
    observation: Option<ManuallyDrop<ReceivedLaneTokenV1<'a>>>,
    flow_epoch: u64,
    c2u: bool,
    observed_at: Instant,
}

impl Drop for ControlObservationGuardV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observations-controlobservationguard-drop|drop"]
    fn drop(&mut self) {
        if self.observation.is_some() {
            publish_control_observation_guard_abandonment_v1();
        }
    }
}

impl Drop for PollingControlObservationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observations-pollingcontrolobservation-drop|drop"]
    fn drop(&mut self) {
        if self.observation.is_some() {
            publish_polling_control_observation_abandonment_v1();
        }
    }
}

impl Drop for ReceivedControlObservationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observations-receivedcontrolobservation-drop|drop"]
    fn drop(&mut self) {
        if self.observation.is_some() {
            publish_received_control_observation_abandonment_v1();
        }
    }
}

#[must_use = "the exact received observation and derived binding must publish together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundControlObservationPublicationV1<'a> {
    received: ReceivedControlObservationV1<'a>,
    key: ControlTransactionKeyV1,
}

/// Sealed evidence that one admitted receive carried the exact candidate
/// control used by an Rx-pool mutation.
#[must_use = "retained control observation must be transferred or terminally cleared"]
pub(super) struct RetainedControlObservationV1<'a> {
    state: &'a WorkerFlowSharedV1,
    observation: Option<ManuallyDrop<ObservedLaneTokenV1<'a>>>,
}

fn publish_retained_control_observation_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(3));
}

fn publish_control_observation_guard_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(4));
}

fn publish_polling_control_observation_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(5));
}

fn publish_received_control_observation_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(2));
}

impl Drop for RetainedControlObservationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-observations-retainedcontrolobservation-drop|drop"]
    fn drop(&mut self) {
        if self.observation.is_some() {
            publish_retained_control_observation_abandonment_v1();
        }
    }
}

impl RetainedControlObservationV1<'_> {
    fn release(mut self) -> Result<(), super::ReplyIdHandshakeInvariantError> {
        ManuallyDrop::into_inner(
            self.observation
                .take()
                .ok_or(super::ReplyIdHandshakeInvariantError)?,
        )
        .release()
        .map_err(|_| super::ReplyIdHandshakeInvariantError)?
        .complete();
        self.state.invalidate_maintenance_schedule();
        Ok(())
    }
}

#[must_use]
pub(crate) struct RxCandidateObservationV1<'a> {
    _retained: RetainedControlObservationV1<'a>,
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
}

#[must_use = "owned Rx-candidate evidence must be transferred to its control owner"]
pub(crate) struct OwnedRxCandidateObservationV1 {
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
    pending: super::PendingIcmpClientLock,
    trace: super::PacketTraceId,
}

/// Receive-owned evidence for one exact upstream control transaction.
///
/// The packet worker can move this token into a directional transaction, but
/// cannot manufacture its timestamp, flow epoch, sequence, or control key.
#[must_use]
pub(crate) struct TxControlObservationV1<'a> {
    retained: RetainedControlObservationV1<'a>,
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
}

/// Exact receive-derived evidence after flow epoch and ICMP identity validation.
#[must_use]
pub(crate) struct VerifiedTxControlObservationV1<'a> {
    _retained: RetainedControlObservationV1<'a>,
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
}

/// Owned receive evidence for a Tx-pool control after the observation lane has
/// been released. Only [`VerifiedTxControlObservationV1`] can mint this value;
/// workers cannot supply a transaction key, timestamp, or terminal outcome.
#[must_use = "owned Tx-pool evidence must be transferred to its control owner"]
pub(crate) struct OwnedTxPoolControlObservationV1 {
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
    expected_ack_destination: Option<ExpectedUpstreamAckDestinationV1>,
}

#[must_use = "owned handshake evidence must be transferred to its control owner"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct OwnedTxHandshakeObservationV1 {
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
    route: TxHandshakeAckRouteV1,
    trace: PacketTraceId,
}

#[must_use]
pub(crate) enum TxPoolControlClassificationV1<'a> {
    NotPoolControl(VerifiedTxControlObservationV1<'a>),
    PoolControl(OwnedTxPoolControlObservationV1),
}

#[must_use]
pub(crate) enum TxHandshakeControlClassificationV1<'a> {
    NotHandshake(VerifiedTxControlObservationV1<'a>),
    Handshake(OwnedTxHandshakeObservationV1),
}

#[must_use]
pub(crate) enum TxHandshakeAckExecutionV1 {
    NotAck,
    Observed(TxHandshakeAckObservationV1),
}

#[cfg(test)]
impl TxHandshakeAckExecutionV1 {
    pub(crate) fn publishes_reserve_for_test(&self) -> bool {
        matches!(self, Self::Observed(observation) if observation.publishes_reserve_for_test())
    }
}

/// Sealed route facts used by the ACK transaction.
///
/// Runtime receive derives this from installed handles. A control-send owner
/// may retain the equivalent expected destination for composition tests and
/// deferred completion without exposing a caller-selected scalar.
#[must_use]
pub(crate) struct TxHandshakeAckRouteV1 {
    pub(super) expected_destination_id: u16,
    pub(super) reflected_kernel_echo: bool,
    pub(super) observed_topology_epoch: u64,
}

impl TxHandshakeAckRouteV1 {
    pub(crate) fn from_installed_handles(
        cfg: &RuntimeConfig,
        handles: &WorkerSocketBundleV1,
    ) -> Self {
        Self {
            expected_destination_id: handles.route.upstream.upstream_local_filter.id(),
            reflected_kernel_echo: cfg.debug_behavior.icmp_kernel_echo_self_handshake
                && cfg.upstream_proto == ICMP
                && !handles
                    .route
                    .upstream
                    .policy
                    .icmp
                    .is_some_and(|policy| policy.can_honor_disjoint_ids()),
            observed_topology_epoch: handles.io.upstream_sock.topology_epoch(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn from_control_send(
        expected_destination_id: u16,
        observed_topology_epoch: u64,
    ) -> Self {
        Self {
            expected_destination_id,
            reflected_kernel_echo: false,
            observed_topology_epoch,
        }
    }
}

impl<'a> TxControlObservationV1<'a> {
    fn into_exact_meta(
        self,
        expected_flow_epoch: u64,
        expected_icmp: IcmpPayloadMeta,
    ) -> Result<VerifiedTxControlObservationV1<'a>, super::ReplyIdHandshakeInvariantError> {
        if self.transaction_key.flow_epoch != expected_flow_epoch
            || self.transaction_key.c2u
            || self.transaction_key.icmp != expected_icmp
        {
            return Err(super::ReplyIdHandshakeInvariantError);
        }
        Ok(VerifiedTxControlObservationV1 {
            _retained: self.retained,
            transaction_key: self.transaction_key,
            observed_at: self.observed_at,
        })
    }
}

impl<'a> VerifiedTxControlObservationV1<'a> {
    pub(crate) const fn icmp(&self) -> IcmpPayloadMeta {
        self.transaction_key.icmp
    }
    pub(crate) const fn observed_at(&self) -> Instant {
        self.observed_at
    }

    /// Explicit terminal for a verified control observation that was not
    /// consumed by any recognized control protocol.
    pub(crate) fn release_unhandled(self) -> Result<(), super::ReplyIdHandshakeInvariantError> {
        self._retained.release()
    }

    /// Finish the exact activation receive lane after its completion incarnation
    /// has been captured. The packet kind is read from sealed receive evidence.
    pub(crate) fn finish_session_activation(
        self,
    ) -> Result<(), super::ReplyIdHandshakeInvariantError> {
        if !matches!(
            self.icmp().control(),
            Some(IcmpTunnelControl::SessionActivated(_))
        ) {
            return Err(super::ReplyIdHandshakeInvariantError);
        }
        self._retained.release()
    }

    pub(crate) fn classify_tx_pool_control(
        self,
        expected_ack_destination: Option<ExpectedUpstreamAckDestinationV1>,
    ) -> Result<TxPoolControlClassificationV1<'a>, super::ReplyIdHandshakeInvariantError> {
        let Some(control) = self.transaction_key.icmp.control() else {
            return Ok(TxPoolControlClassificationV1::NotPoolControl(self));
        };
        if !matches!(
            control,
            crate::net::framing_shim::IcmpTunnelControl::GenerationAdvanceAck(_)
                | crate::net::framing_shim::IcmpTunnelControl::ResetRequired(_)
        ) {
            return Ok(TxPoolControlClassificationV1::NotPoolControl(self));
        }
        if matches!(
            control,
            crate::net::framing_shim::IcmpTunnelControl::ResetRequired(_)
        ) && expected_ack_destination.is_none()
        {
            return Err(super::ReplyIdHandshakeInvariantError);
        }
        // Releasing the retained observation is part of the consuming
        // conversion. No control-plane operation can overlap the receive lane.
        self._retained.release()?;
        Ok(TxPoolControlClassificationV1::PoolControl(
            OwnedTxPoolControlObservationV1 {
                transaction_key: self.transaction_key,
                observed_at: self.observed_at,
                expected_ack_destination,
            },
        ))
    }

    pub(crate) fn classify_handshake_control(
        self,
        route: TxHandshakeAckRouteV1,
        trace: PacketTraceId,
    ) -> TxHandshakeControlClassificationV1<'a> {
        let icmp = self.transaction_key.icmp;
        let ordinary_ack = icmp.acknowledges_reply_id()
            && !icmp.negotiates_reply_id()
            && icmp.inbound_header_ident() == route.expected_destination_id
            && matches!(
                icmp.control(),
                Some(
                    crate::net::framing_shim::IcmpTunnelControl::NegotiateAck(_)
                        | crate::net::framing_shim::IcmpTunnelControl::ChallengeAck(_)
                )
            );
        let reflected = route.reflected_kernel_echo
            && icmp.reply_id_negotiation().is_some_and(|negotiation| {
                negotiation.is_negotiate()
                    && negotiation.reply_id() == route.expected_destination_id
            })
            && icmp.flow_identity().remote_source_id() == route.expected_destination_id;
        if !ordinary_ack && !reflected {
            return TxHandshakeControlClassificationV1::NotHandshake(self);
        }
        if self._retained.release().is_err() {
            fatal_invariant_or_shutdown_static("Tx handshake observation lost its retained lane");
        }
        TxHandshakeControlClassificationV1::Handshake(OwnedTxHandshakeObservationV1 {
            transaction_key: self.transaction_key,
            observed_at: self.observed_at,
            route,
            trace,
        })
    }
}

impl OwnedTxHandshakeObservationV1 {
    /// Model a duplicated wire ACK through actual receive observation without
    /// projecting raw metadata out of the sealed production evidence.
    #[cfg(all(test, loom))]
    pub(crate) fn duplicate_observation_for_loom(&self, flow: &FlowRuntimeStateV1) -> Self {
        let icmp = self.transaction_key.icmp;
        let observed_at = Instant::now();
        let guard = publish_control_observation_fixture_v1(
            flow,
            0,
            false,
            observed_at,
            Some(ControlTransactionKeyV1::new(
                flow.flow_epoch(),
                false,
                None,
                icmp,
            )),
        )
        .expect("publish naturally duplicated ACK observation")
        .expect("duplicate ACK observation lane is available");
        let observation = guard
            .into_tx_control()
            .expect("duplicate ACK becomes Tx-control observation");
        let verified = flow
            .validate_tx_control_observation(flow.flow_epoch(), observation, icmp)
            .expect("validate naturally duplicated ACK");
        match verified.classify_handshake_control(
            TxHandshakeAckRouteV1::from_control_send(icmp.inbound_header_ident(), 0),
            PacketTraceId {
                worker_id: 0,
                c2u: false,
                packet_id: 2,
            },
        ) {
            TxHandshakeControlClassificationV1::Handshake(duplicate) => duplicate,
            TxHandshakeControlClassificationV1::NotHandshake(_) => {
                panic!("naturally duplicated ACK lost its handshake classification")
            }
        }
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        u64,
        IcmpPayloadMeta,
        Instant,
        TxHandshakeAckRouteV1,
        PacketTraceId,
    ) {
        (
            self.transaction_key.flow_epoch,
            self.transaction_key.icmp,
            self.observed_at,
            self.route,
            self.trace,
        )
    }
}

impl OwnedTxPoolControlObservationV1 {
    pub(super) const fn parts(
        self,
    ) -> (
        u64,
        IcmpPayloadMeta,
        Instant,
        Option<ExpectedUpstreamAckDestinationV1>,
    ) {
        (
            self.transaction_key.flow_epoch,
            self.transaction_key.icmp,
            self.observed_at,
            self.expected_ack_destination,
        )
    }
}

impl WorkerFlowSharedV1 {
    pub(crate) fn validate_tx_control_observation<'a>(
        &self,
        expected_flow_epoch: u64,
        observation: TxControlObservationV1<'a>,
        expected_icmp: IcmpPayloadMeta,
    ) -> Result<VerifiedTxControlObservationV1<'a>, super::ReplyIdHandshakeInvariantError> {
        observation.into_exact_meta(expected_flow_epoch, expected_icmp)
    }
}

impl RxCandidateObservationV1<'_> {
    pub(crate) fn into_owned(
        self,
        pending: super::PendingIcmpClientLock,
        trace: super::PacketTraceId,
    ) -> Result<OwnedRxCandidateObservationV1, super::PendingIcmpClientLockMismatch> {
        if self.transaction_key.peer_flow != Some(pending.flow_key)
            || self.transaction_key.icmp.control() != pending.full_observed_control()
            || self.transaction_key.icmp.session_id()
                != pending
                    .session_id()
                    .ok_or(super::PendingIcmpClientLockMismatch)?
        {
            return Err(super::PendingIcmpClientLockMismatch);
        }
        if self._retained.release().is_err() {
            return Err(super::PendingIcmpClientLockMismatch);
        }
        Ok(OwnedRxCandidateObservationV1 {
            transaction_key: self.transaction_key,
            observed_at: self.observed_at,
            pending,
            trace,
        })
    }
}

impl OwnedRxCandidateObservationV1 {
    pub(crate) const fn icmp(&self) -> IcmpPayloadMeta {
        self.transaction_key.icmp
    }

    pub(super) const fn parts(
        self,
    ) -> (
        u64,
        ControlTransactionKeyV1,
        Instant,
        super::PendingIcmpClientLock,
        super::PacketTraceId,
    ) {
        (
            self.transaction_key.flow_epoch,
            self.transaction_key,
            self.observed_at,
            self.pending,
            self.trace,
        )
    }
}

type ObservationAtomicV1 = AuthorityAtomic<ControlObservation, AtomicU64>;
type ObservationCoreV1 = ControlObservationV1<ObservationAtomicV1, CONTROL_OBSERVATION_WORDS>;
type PollingLaneTokenV1<'a> =
    PollingObservationCoreV1<'a, ObservationAtomicV1, CONTROL_OBSERVATION_WORDS>;
type ReceivedLaneTokenV1<'a> =
    ReceivedObservationCoreV1<'a, ObservationAtomicV1, CONTROL_OBSERVATION_WORDS>;
type ObservedLaneTokenV1<'a> =
    ObservedObservationCoreV1<'a, ObservationAtomicV1, CONTROL_OBSERVATION_WORDS>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ControlTransactionKeyV1 {
    flow_epoch: u64,
    c2u: bool,
    peer_flow: Option<ClientFlowKey>,
    icmp: IcmpPayloadMeta,
}

impl ControlTransactionKeyV1 {
    pub(crate) const fn new(
        flow_epoch: u64,
        c2u: bool,
        peer_flow: Option<ClientFlowKey>,
        icmp: IcmpPayloadMeta,
    ) -> Self {
        Self {
            flow_epoch,
            c2u,
            peer_flow,
            icmp,
        }
    }
}

pub(super) struct ControlObservationLanes {
    lanes: Box<[ControlObservationLane]>,
    origin: Instant,
}

pub(super) struct ExactControlObservation {
    pub(super) flow_epoch: u64,
    pub(super) c2u: bool,
    pub(super) peer_flow: Option<ClientFlowKey>,
    pub(super) remote_source_id: u16,
    pub(super) local_destination_id: u16,
    pub(super) deadline: Instant,
}

#[derive(Clone, Copy)]
pub(super) enum ExpectedControlAckV1 {
    Negotiation {
        session_key: SessionKey,
        challenge: Option<ChallengeControl>,
    },
    GenerationAdvance {
        current: SessionKey,
        proposed_generation: PoolGeneration,
    },
}

impl ControlObservationLanes {
    pub(super) fn from_workspace(
        dimensions: super::FlowRuntimeWorkspaceDimensionsV1,
        origin: Instant,
    ) -> Self {
        let capacity = dimensions.reader_lanes();
        let mut lanes = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            lanes.push(ControlObservationLane::new());
        }
        Self {
            lanes: lanes.into_boxed_slice(),
            origin,
        }
    }

    pub(super) fn lane(&self, index: usize) -> Option<&ControlObservationLane> {
        self.lanes.get(index)
    }

    pub(super) fn blocks_exact_control_ack(
        &self,
        expected: ExactControlObservation,
        sent: &ControlSendV1,
        acknowledgement: ExpectedControlAckV1,
    ) -> bool {
        let deadline_tick = runtime::monotonic_tick_ns(self.origin, expected.deadline);
        self.lanes.iter().any(|lane| {
            let Some(observed) = lane.observed() else {
                return false;
            };
            if observed.observed_tick >= deadline_tick {
                return false;
            }
            let sequence = observed.binding.sequence();
            if !sent.acknowledges(sequence) {
                return false;
            }
            expected_ack_controls(expected.remote_source_id, acknowledgement)
                .into_iter()
                .flatten()
                .any(|control| {
                    observed.binding.matches_key(ControlTransactionKeyV1::new(
                        expected.flow_epoch,
                        expected.c2u,
                        expected.peer_flow,
                        IcmpPayloadMeta::new_control(
                            expected.remote_source_id,
                            expected.local_destination_id,
                            sequence,
                            control,
                        ),
                    ))
                })
        })
    }

    pub(super) fn blocks_exact_key(
        &self,
        transaction_key: ControlTransactionKeyV1,
        deadline: Instant,
    ) -> bool {
        let deadline_tick = runtime::monotonic_tick_ns(self.origin, deadline);
        let expected = ControlObservationBinding::from_key(transaction_key);
        self.lanes
            .iter()
            .any(|lane| lane.core.blocks_exact(&expected.words, deadline_tick))
    }

    #[cfg(test)]
    pub(super) fn active_count(&self) -> usize {
        self.lanes
            .iter()
            .filter(|lane| lane.core.is_active())
            .count()
    }
}

fn expected_ack_controls(
    expected_ack_destination_id: u16,
    expected: ExpectedControlAckV1,
) -> [Option<IcmpTunnelControl>; 2] {
    match expected {
        ExpectedControlAckV1::Negotiation {
            session_key: _,
            challenge: Some(challenge),
        } => [Some(IcmpTunnelControl::ChallengeAck(challenge)), None],
        ExpectedControlAckV1::Negotiation {
            session_key,
            challenge: None,
        } => [
            ReplyIdNegotiation::acknowledge_key_and_challenge(
                expected_ack_destination_id,
                session_key,
                0,
            )
            .map(IcmpTunnelControl::NegotiateAck),
            ReplyIdNegotiation::negotiate_with_key(expected_ack_destination_id, session_key)
                .map(IcmpTunnelControl::Negotiate),
        ],
        ExpectedControlAckV1::GenerationAdvance {
            current,
            proposed_generation,
        } => [
            Some(IcmpTunnelControl::GenerationAdvanceAck(
                GenerationAdvance::new(current, proposed_generation),
            )),
            None,
        ],
    }
}

#[derive(Clone, Copy)]
struct ObservedControlSnapshot {
    binding: ControlObservationBinding,
    observed_tick: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ControlObservationBinding {
    words: [u64; CONTROL_OBSERVATION_WORDS],
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct ControlObservationBindingEvidenceV1(ControlObservationBinding);

impl ControlObservationBinding {
    fn from_key(key: ControlTransactionKeyV1) -> Self {
        let mut words = [0_u64; CONTROL_OBSERVATION_WORDS];
        words[0] = key.flow_epoch;
        words[1] = u64::from(key.c2u);
        if let Some(peer_flow) = key.peer_flow {
            let (kind, endpoint) = match peer_flow {
                ClientFlowKey::Udp(endpoint) => (1_u64, endpoint),
                ClientFlowKey::Icmp(endpoint) => (2_u64, endpoint),
            };
            words[1] |= kind << 1;
            match endpoint.ip() {
                std::net::IpAddr::V4(ip) => {
                    words[1] |= 1 << 3;
                    words[2] = u64::from(u32::from(ip));
                }
                std::net::IpAddr::V6(ip) => {
                    words[1] |= 2 << 3;
                    let address = u128::from(ip);
                    let bytes = address.to_le_bytes();
                    words[2] = u64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]);
                    words[3] = (address >> 64) as u64;
                }
            }
            words[4] = u64::from(endpoint.id()) | (u64::from(endpoint.scope_id()) << 16);
        }
        let identity = key.icmp.flow_identity();
        words[5] = u64::from(identity.remote_source_id())
            | (u64::from(identity.local_destination_id()) << 16)
            | (u64::from(key.icmp.seq()) << 32);
        words[6] = key.icmp.session_id().get();
        if let Some(control) = key.icmp.control() {
            Self::encode_control(&mut words, control);
        }
        Self { words }
    }

    pub(super) fn matches_key(self, expected: ControlTransactionKeyV1) -> bool {
        self == Self::from_key(expected)
    }

    pub(super) const fn sequence(self) -> u16 {
        u16::from_le_bytes([
            self.words[5].to_le_bytes()[4],
            self.words[5].to_le_bytes()[5],
        ])
    }

    fn encode_session_key(words: &mut [u64; CONTROL_OBSERVATION_WORDS], key: SessionKey) {
        words[8] = key.pool_generation();
        words[9] = u64::from(key.ordinal());
        words[10] = key.session_id().get();
    }

    fn encode_rejected(
        words: &mut [u64; CONTROL_OBSERVATION_WORDS],
        rejected: RejectedFrameEvidence,
    ) {
        words[14] = (u64::from(rejected.sequence()) << 40) | u64::from(rejected.kind() as u8);
        words[15] = rejected.session_id().get();
        if let RejectedFrameEvidence::Negotiate { candidate, .. } = rejected {
            words[13] = candidate.pool_generation();
            words[14] |= u64::from(candidate.ordinal()) << 8;
        }
    }

    fn encode_control(words: &mut [u64; CONTROL_OBSERVATION_WORDS], control: IcmpTunnelControl) {
        match control {
            IcmpTunnelControl::Negotiate(negotiation)
            | IcmpTunnelControl::NegotiateAck(negotiation) => {
                words[7] = if negotiation.is_negotiate() { 1 } else { 2 }
                    | (u64::from(negotiation.reply_id()) << 8);
                Self::encode_session_key(words, negotiation.session_key());
                words[11] = negotiation.reset_challenge();
            }
            IcmpTunnelControl::ResetRequired(reset) => {
                words[7] = 3;
                words[11] = reset.challenge().get();
                words[12] = reset.receiver_generation().map_or(0, PoolGeneration::get);
                words[14] = (u64::from(reset.rejected_sequence()) << 40)
                    | u64::from(reset.rejected_kind() as u8);
                words[15] = reset.rejected_session().get();
            }
            IcmpTunnelControl::ChallengeNegotiate(challenge)
            | IcmpTunnelControl::ChallengeAck(challenge) => {
                words[7] = if matches!(control, IcmpTunnelControl::ChallengeNegotiate(_)) {
                    4
                } else {
                    5
                } | (u64::from(challenge.reply_id()) << 8);
                Self::encode_session_key(words, challenge.new_session());
                words[11] = challenge.challenge().get();
                words[12] = challenge
                    .receiver_generation()
                    .map_or(0, PoolGeneration::get);
                Self::encode_rejected(words, challenge.rejected());
            }
            IcmpTunnelControl::GenerationAdvance(advance)
            | IcmpTunnelControl::GenerationAdvanceAck(advance) => {
                words[7] = if matches!(control, IcmpTunnelControl::GenerationAdvance(_)) {
                    6
                } else {
                    7
                };
                Self::encode_session_key(words, advance.current());
                words[12] = advance.proposed_generation().get();
            }
            IcmpTunnelControl::SessionActivated(activated) => {
                words[7] = 8 | (u64::from(activated.accepted_sequence()) << 8);
                Self::encode_session_key(words, activated.session_key());
            }
        }
    }
}

#[repr(align(128))]
pub(super) struct ControlObservationLane {
    core: ObservationCoreV1,
}

#[path = "observations/key.rs"]
mod key;
use key::control_transaction_key;
#[cfg(test)]
pub(crate) use key::{
    publish_control_observation_fixture_v1, receive_control_observation_fixture_v1,
};
