use crate::app_runtime::RelayReplyAllocationDimensionV1;
use crate::authority::AtomicProtocolId::RelayReplyCorrelation;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationBorrowV1;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::authority::tags::ProtocolTransmit;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::{
    AcquiredRelayTransportPublicationV1, ObservedRelayTransportPublicationV1,
};
use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
use socket2::Domain;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "relay_reply/worker_binding.rs"]
mod worker_binding;

pub(crate) const DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1: usize = 4_096;

const PHASE_BITS: u32 = 3;
const PHASE_MASK: u64 = (1 << PHASE_BITS) - 1;
const FREE: u64 = 0;
const RESERVING: u64 = 1;
const PREBACKEND: u64 = 2;
const COMMITTED: u64 = 3;
const CONSUMING: u64 = 4;
const RESPONDED_PREBACKEND: u64 = 5;
const FREE_BACKEND_FAILED: u64 = 6;
const FREE_RESPONDED: u64 = 7;
const INITIAL_GENERATION: u64 = 1;
const MAX_GENERATION: u64 = u64::MAX >> PHASE_BITS;

pub(crate) const fn relay_reply_workspace_bytes_v1(keyed_capacity: usize) -> usize {
    // The transport slot is inline in WorkerFlowSharedV1 and is already
    // included in that shared allocation. Only keyed storage is separate.
    keyed_capacity.saturating_mul(std::mem::size_of::<ProductionRelayReplySlotV1>())
}

/// Private reconstruction authority; scalar callers cannot mint packet evidence.
pub(crate) struct RelayReplyRestorationAuthorityV1 {
    _private: (),
}

/// Unforgeable storage authority. Requiring it prevents production callers
/// from extracting scalar fields from admitted reply evidence.
pub(crate) struct RelayReplyStorageAuthorityV1 {
    _private: (),
}

#[must_use = "transport arm publication must remain bound to its relay transaction"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RelayTransportArmPublicationV1 {
    words: [u64; 4],
}

#[must_use = "transport observation publication must be consumed by relay correlation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RelayTransportObservationPublicationV1 {
    words: [u64; 4],
}

impl RelayTransportArmPublicationV1 {
    fn from_acquired_upstream_publication(
        publication: AcquiredRelayTransportPublicationV1,
    ) -> Result<Self, RelayReplyRejectionV1> {
        Self::from_socket_evidence(publication.into_relay_evidence())
    }

    fn from_socket_evidence(evidence: SocketEvidenceKey) -> Result<Self, RelayReplyRejectionV1> {
        socket_publication_words(evidence).map(|words| Self { words })
    }
}

impl RelayTransportObservationPublicationV1 {
    fn from_observed_upstream_publication(
        publication: ObservedRelayTransportPublicationV1,
    ) -> Result<Self, RelayReplyRejectionV1> {
        let arm = RelayTransportArmPublicationV1::from_socket_evidence(
            publication.into_relay_evidence(),
        )?;
        Ok(Self { words: arm.words })
    }
}

#[cfg(test)]
pub(super) fn relay_transport_test_publications_v1() -> (
    RelayTransportArmPublicationV1,
    RelayTransportObservationPublicationV1,
) {
    let evidence = SocketEvidenceKey::initial(
        SocketRole::Upstream,
        0,
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 1)),
    );
    let words = socket_publication_words(evidence).expect("fixed upstream test publication");
    (
        RelayTransportArmPublicationV1 { words },
        RelayTransportObservationPublicationV1 { words },
    )
}

#[cfg(test)]
pub(super) fn replacement_relay_transport_test_publications_v1() -> (
    RelayTransportArmPublicationV1,
    RelayTransportObservationPublicationV1,
) {
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 1));
    let evidence = SocketEvidenceKey::initial(SocketRole::Upstream, 0, address)
        .replacement(address)
        .expect("fixed replacement test publication");
    let words = socket_publication_words(evidence).expect("replacement upstream test publication");
    (
        RelayTransportArmPublicationV1 { words },
        RelayTransportObservationPublicationV1 { words },
    )
}

pub(crate) trait RelayReplyAtomicU64V1: Sized {
    fn new_v1(value: u64) -> Self;
    fn load_v1(&self, ordering: Ordering) -> u64;
    fn store_v1(&self, value: u64, ordering: Ordering);
    fn compare_exchange_v1(
        &self,
        current: u64,
        next: u64,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u64, u64>;
}

pub(crate) trait RelayReplyAtomicBoolV1: Sized {
    fn new_v1(value: bool) -> Self;
    #[cfg(test)]
    fn load_v1(&self, ordering: Ordering) -> bool;
    fn store_v1(&self, value: bool, ordering: Ordering);
}

#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
type ProductionRelayAtomicU64V1 = AuthorityAtomic<ProtocolTransmit, AtomicU64>;
#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
type ProductionRelayAtomicBoolV1 = AuthorityAtomic<ProtocolTransmit, AtomicBool>;

impl RelayReplyAtomicU64V1 for ProductionRelayAtomicU64V1 {
    fn new_v1(value: u64) -> Self {
        Self::new_u64(value, RelayReplyCorrelation)
    }
    fn load_v1(&self, ordering: Ordering) -> u64 {
        self.load(ordering)
    }
    fn store_v1(&self, value: u64, ordering: Ordering) {
        self.store(value, ordering);
    }
    fn compare_exchange_v1(
        &self,
        current: u64,
        next: u64,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u64, u64> {
        self.compare_exchange(current, next, success, failure)
    }
}

impl RelayReplyAtomicBoolV1 for ProductionRelayAtomicBoolV1 {
    fn new_v1(value: bool) -> Self {
        Self::new_bool(value, RelayReplyCorrelation)
    }
    #[cfg(test)]
    fn load_v1(&self, ordering: Ordering) -> bool {
        self.load(ordering)
    }
    fn store_v1(&self, value: bool, ordering: Ordering) {
        self.store(value, ordering);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "relay reply rejection evidence must select an exact terminal disposition"]
pub(crate) enum RelayReplyRejectionV1 {
    Occupied,
    Missing,
    Vacant,
    VacantAfterBackendFailure,
    VacantAfterResponse,
    Publishing,
    AlreadyConsumed,
    Successor,
    WrongSession,
    WrongSocketPublication,
    Expired,
    GenerationExhausted,
    Retired,
    Corrupt,
}

impl RelayReplyRejectionV1 {
    /// Static exact rejection evidence; serving-thread failure never formats
    /// or allocates while preserving the cause that selected shutdown.
    pub(crate) const fn fatal_message(self) -> &'static str {
        match self {
            Self::Occupied => "relay reply response found an occupied arm transition",
            Self::Missing => "relay reply response found no published correlation",
            Self::Vacant => "relay reply response found a prematurely vacant correlation",
            Self::VacantAfterBackendFailure => {
                "relay reply response arrived after its backend reported failure"
            }
            Self::VacantAfterResponse => {
                "relay reply response attempted to consume an already-completed correlation"
            }
            Self::Publishing => "relay reply response found an unpublished correlation",
            Self::AlreadyConsumed => "relay reply response found an already-consumed correlation",
            Self::Successor => "relay reply response reached a successor correlation generation",
            Self::WrongSession => "relay reply response had the wrong session or sequence",
            Self::WrongSocketPublication => "relay reply response had the wrong socket publication",
            Self::Expired => "relay reply response exceeded its fixed correlation deadline",
            Self::GenerationExhausted => "relay reply correlation generation was exhausted",
            Self::Retired => "relay reply correlation retired during response consumption",
            Self::Corrupt => "relay reply correlation retained corrupt causal evidence",
        }
    }
}

#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
struct RelayReplySlotV1<A> {
    state: A,
    downstream_session: A,
    downstream_sequence: A,
    deadline: A,
    origin_0: A,
    origin_1: A,
    origin_2: A,
    origin_3: A,
    origin_4: A,
    socket_process: A,
    socket_role_domain: A,
    socket_slot: A,
    socket_generation: A,
}

#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
struct RelayReplyArmV1 {
    origin: AdmittedReplySequenceV1,
    downstream_session: u64,
    downstream_sequence: u64,
    deadline: u64,
    now: u64,
    transport_socket: Option<[u64; 4]>,
}

impl<A: RelayReplyAtomicU64V1> RelayReplySlotV1<A> {
    fn new() -> Self {
        Self {
            state: A::new_v1(state_word(INITIAL_GENERATION, FREE)),
            downstream_session: A::new_v1(0),
            downstream_sequence: A::new_v1(0),
            deadline: A::new_v1(0),
            origin_0: A::new_v1(0),
            origin_1: A::new_v1(0),
            origin_2: A::new_v1(0),
            origin_3: A::new_v1(0),
            origin_4: A::new_v1(0),
            socket_process: A::new_v1(0),
            socket_role_domain: A::new_v1(0),
            socket_slot: A::new_v1(0),
            socket_generation: A::new_v1(0),
        }
    }

    fn origin_words(&self) -> [u64; 5] {
        [
            self.origin_0.load_v1(Ordering::Relaxed),
            self.origin_1.load_v1(Ordering::Relaxed),
            self.origin_2.load_v1(Ordering::Relaxed),
            self.origin_3.load_v1(Ordering::Relaxed),
            self.origin_4.load_v1(Ordering::Relaxed),
        ]
    }

    fn store_origin(&self, words: [u64; 5]) {
        self.origin_0.store_v1(words[0], Ordering::Relaxed);
        self.origin_1.store_v1(words[1], Ordering::Relaxed);
        self.origin_2.store_v1(words[2], Ordering::Relaxed);
        self.origin_3.store_v1(words[3], Ordering::Relaxed);
        self.origin_4.store_v1(words[4], Ordering::Relaxed);
    }

    fn transport_socket_words(&self) -> [u64; 4] {
        [
            self.socket_process.load_v1(Ordering::Relaxed),
            self.socket_role_domain.load_v1(Ordering::Relaxed),
            self.socket_slot.load_v1(Ordering::Relaxed),
            self.socket_generation.load_v1(Ordering::Relaxed),
        ]
    }

    fn store_transport_socket(&self, words: [u64; 4]) {
        self.socket_process.store_v1(words[0], Ordering::Relaxed);
        self.socket_role_domain
            .store_v1(words[1], Ordering::Relaxed);
        self.socket_slot.store_v1(words[2], Ordering::Relaxed);
        self.socket_generation.store_v1(words[3], Ordering::Relaxed);
    }
}

#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
type ProductionRelayReplySlotV1 = RelayReplySlotV1<ProductionRelayAtomicU64V1>;
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(crate) type ProductionRelayReplyCoreV1 =
    RelayReplyCoreV1<ProductionRelayAtomicU64V1, ProductionRelayAtomicBoolV1>;

#[must_use = "relay reply publication must consume sealed backend evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum ArmedRelayReplyV1<'core> {
    Keyed(ArmedKeyedRelayReplyV1<'core, ProductionRelayAtomicU64V1, ProductionRelayAtomicBoolV1>),
    Transport(
        ArmedTransportRelayReplyV1<'core, ProductionRelayAtomicU64V1, ProductionRelayAtomicBoolV1>,
    ),
}

impl ArmedRelayReplyV1<'_> {
    pub(crate) fn terminalize_from_backend(
        self,
        completion: OutboundDataSendCompletionV1,
    ) -> OutboundDataSendCompletionV1 {
        let terminal = match (self, completion.relay_reply_was_sent()) {
            (Self::Keyed(armed), true) => armed.terminalize_backend_sent(),
            (Self::Transport(armed), true) => armed.terminalize_backend_sent(),
            (Self::Keyed(armed), false) => armed.terminalize_backend_failed(),
            (Self::Transport(armed), false) => armed.terminalize_backend_failed(),
        };
        if terminal.is_err() {
            publish_process_fatal_static("backend completion lost relay reply finality");
        }
        completion
    }

    #[cfg(test)]
    pub(crate) fn backend_sent_for_test(self) -> Result<(), RelayReplyRejectionV1> {
        match self {
            Self::Keyed(armed) => armed.backend_sent_for_test(),
            Self::Transport(armed) => armed.backend_sent_for_test(),
        }
    }
}

/// One bounded, allocation-free correlation owner. The state word is the
/// linearization point and includes an ABA generation on every reusable slot.
#[doc = "pkthere-semantic-classification|synchronization-owner"]
pub(crate) struct RelayReplyCoreV1<A, B> {
    keyed: Box<[RelayReplySlotV1<A>]>,
    transport: RelayReplySlotV1<A>,
    abandonment_latched: B,
}

impl<A, B> ReviewedSynchronizationOwnerV1 for RelayReplyCoreV1<A, B> {}

impl<A: RelayReplyAtomicU64V1, B: RelayReplyAtomicBoolV1> RelayReplyCoreV1<A, B> {
    #[cfg(test)]
    pub(crate) fn with_keyed_capacity(capacity: usize) -> Self {
        Self::from_workspace(RelayReplyAllocationDimensionV1::for_test(capacity))
    }

    pub(crate) fn from_workspace(dimension: RelayReplyAllocationDimensionV1) -> Self {
        let capacity = dimension.into_keyed_capacity();
        if capacity == 0 {
            fatal_invariant_or_shutdown_static("relay reply capacity must be nonzero");
        }
        Self {
            keyed: (0..capacity)
                .map(|_| RelayReplySlotV1::new())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            transport: RelayReplySlotV1::new(),
            abandonment_latched: B::new_v1(false),
        }
    }

    pub(crate) fn arm_keyed(
        &self,
        origin: AdmittedReplySequenceV1,
        expected_response_session: SessionId,
        downstream_sequence: u16,
        deadline: u64,
        now: u64,
    ) -> Result<ArmedKeyedRelayReplyV1<'_, A, B>, RelayReplyRejectionV1> {
        // This identity is the directional response session minted alongside
        // the transmit/request session, never the request session itself.
        let index = usize::from(downstream_sequence) % self.keyed.len();
        self.arm_slot(
            &self.keyed[index],
            RelayReplyArmV1 {
                origin,
                downstream_session: expected_response_session.get(),
                downstream_sequence: u64::from(downstream_sequence),
                deadline,
                now,
                transport_socket: None,
            },
        )
        .map(|state| ArmedKeyedRelayReplyV1 {
            core: self,
            index,
            state,
            armed: true,
        })
    }

    pub(crate) fn arm_transport(
        &self,
        origin: AdmittedReplySequenceV1,
        transport_socket: RelayTransportArmPublicationV1,
        deadline: u64,
        now: u64,
    ) -> Result<ArmedTransportRelayReplyV1<'_, A, B>, RelayReplyRejectionV1> {
        self.arm_slot(
            &self.transport,
            RelayReplyArmV1 {
                origin,
                downstream_session: 0,
                downstream_sequence: 0,
                deadline,
                now,
                transport_socket: Some(transport_socket.words),
            },
        )
        .map(|state| ArmedTransportRelayReplyV1 {
            core: self,
            state,
            armed: true,
        })
    }

    fn arm_slot(
        &self,
        slot: &RelayReplySlotV1<A>,
        arm: RelayReplyArmV1,
    ) -> Result<u64, RelayReplyRejectionV1> {
        let RelayReplyArmV1 {
            origin,
            downstream_session,
            downstream_sequence,
            deadline,
            now,
            transport_socket,
        } = arm;
        let free = loop {
            let observed = slot.state.load_v1(Ordering::Acquire);
            if is_free_phase(phase(observed)) {
                break observed;
            }
            let stale_committed = phase(observed) == COMMITTED
                && (now > slot.deadline.load_v1(Ordering::Relaxed)
                    || transport_socket
                        .is_some_and(|words| slot.transport_socket_words() != words));
            if !stale_committed {
                return Err(RelayReplyRejectionV1::Occupied);
            }
            let free = self.next_free(observed)?;
            if slot
                .state
                .compare_exchange_v1(observed, free, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                continue;
            }
        };
        let generation = generation(free);
        if generation == 0 || generation > MAX_GENERATION {
            return Err(RelayReplyRejectionV1::GenerationExhausted);
        }
        let reserving = state_word(generation, RESERVING);
        slot.state
            .compare_exchange_v1(free, reserving, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| RelayReplyRejectionV1::Occupied)?;
        slot.downstream_session
            .store_v1(downstream_session, Ordering::Relaxed);
        slot.downstream_sequence
            .store_v1(downstream_sequence, Ordering::Relaxed);
        slot.deadline.store_v1(deadline, Ordering::Relaxed);
        slot.store_origin(origin.into_relay_words(RelayReplyStorageAuthorityV1 { _private: () }));
        slot.store_transport_socket(transport_socket.unwrap_or([0; 4]));
        let published = state_word(generation, PREBACKEND);
        slot.state
            .compare_exchange_v1(reserving, published, Ordering::Release, Ordering::Acquire)
            .map_err(|_| RelayReplyRejectionV1::Retired)?;
        Ok(published)
    }

    pub(crate) fn consume_keyed(
        &self,
        downstream_session: SessionId,
        downstream_sequence: u16,
        now: u64,
    ) -> Result<AdmittedReplySequenceV1, RelayReplyRejectionV1> {
        let slot = &self.keyed[usize::from(downstream_sequence) % self.keyed.len()];
        let mut published = self.validate_response(
            slot,
            downstream_session.get(),
            u64::from(downstream_sequence),
            now,
        )?;
        let arm_generation = generation(published);
        loop {
            let response_phase = phase(published);
            let response_state = if response_phase == PREBACKEND {
                state_word(arm_generation, RESPONDED_PREBACKEND)
            } else {
                state_word(arm_generation, CONSUMING)
            };
            match slot.state.compare_exchange_v1(
                published,
                response_state,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let origin = AdmittedReplySequenceV1::from_relay_words(
                        slot.origin_words(),
                        RelayReplyRestorationAuthorityV1 { _private: () },
                    )
                    .ok_or(RelayReplyRejectionV1::Corrupt)?;
                    if response_phase == COMMITTED {
                        self.free_consuming(slot, arm_generation)?;
                    }
                    return Ok(origin);
                }
                Err(observed)
                    if response_phase == PREBACKEND
                        && observed == state_word(arm_generation, COMMITTED) =>
                {
                    // Backend success linearized after validation but before
                    // this response claim. Retry only the same generation's
                    // committed state; never chase a successor slot.
                    published = self.validate_response(
                        slot,
                        downstream_session.get(),
                        u64::from(downstream_sequence),
                        now,
                    )?;
                    if generation(published) != arm_generation {
                        return Err(missing_rejection(published));
                    }
                }
                Err(observed) if generation(observed) != arm_generation => {
                    return Err(RelayReplyRejectionV1::Successor);
                }
                Err(observed) => return Err(missing_rejection(observed)),
            }
        }
    }

    pub(crate) fn consume_transport(
        &self,
        transport_socket: RelayTransportObservationPublicationV1,
        now: u64,
    ) -> Result<AdmittedReplySequenceV1, RelayReplyRejectionV1> {
        let slot = &self.transport;
        let mut published = self.validate_transport_response(slot, transport_socket.words, now)?;
        let arm_generation = generation(published);
        loop {
            let response_phase = phase(published);
            let response_state = if response_phase == PREBACKEND {
                state_word(arm_generation, RESPONDED_PREBACKEND)
            } else {
                state_word(arm_generation, CONSUMING)
            };
            match slot.state.compare_exchange_v1(
                published,
                response_state,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let origin = AdmittedReplySequenceV1::from_relay_words(
                        slot.origin_words(),
                        RelayReplyRestorationAuthorityV1 { _private: () },
                    )
                    .ok_or(RelayReplyRejectionV1::Corrupt)?;
                    if response_phase == COMMITTED {
                        self.free_consuming(slot, arm_generation)?;
                    }
                    return Ok(origin);
                }
                Err(observed)
                    if response_phase == PREBACKEND
                        && observed == state_word(arm_generation, COMMITTED) =>
                {
                    // Same race as keyed responses: backend success may win
                    // after validation. Revalidate the same generation only.
                    published =
                        self.validate_transport_response(slot, transport_socket.words, now)?;
                    if generation(published) != arm_generation {
                        return Err(missing_rejection(published));
                    }
                }
                Err(observed) if generation(observed) != arm_generation => {
                    return Err(RelayReplyRejectionV1::Successor);
                }
                Err(observed) => return Err(missing_rejection(observed)),
            }
        }
    }

    /// Transport responses are correlated by the exact flow-owned socket and
    /// the single in-flight transport slot. Keyed ICMP responses are
    /// correlated by the allocator-minted session identity and packet-bound
    /// sequence in this per-flow core. Topology publications may legitimately
    /// advance while either exact operation is live, so a mutable topology
    /// epoch is not part of either permit's identity.
    fn validate_transport_response(
        &self,
        slot: &RelayReplySlotV1<A>,
        transport_socket: [u64; 4],
        now: u64,
    ) -> Result<u64, RelayReplyRejectionV1> {
        let published = slot.state.load_v1(Ordering::Acquire);
        if !matches!(phase(published), PREBACKEND | COMMITTED) {
            return Err(missing_rejection(published));
        }
        if slot.transport_socket_words() != transport_socket {
            return Err(RelayReplyRejectionV1::WrongSocketPublication);
        }
        if now > slot.deadline.load_v1(Ordering::Relaxed) {
            return Err(RelayReplyRejectionV1::Expired);
        }
        Ok(published)
    }

    fn validate_response(
        &self,
        slot: &RelayReplySlotV1<A>,
        downstream_session: u64,
        downstream_sequence: u64,
        now: u64,
    ) -> Result<u64, RelayReplyRejectionV1> {
        let published = slot.state.load_v1(Ordering::Acquire);
        if !matches!(phase(published), PREBACKEND | COMMITTED) {
            return Err(missing_rejection(published));
        }
        if slot.downstream_session.load_v1(Ordering::Relaxed) != downstream_session
            || slot.downstream_sequence.load_v1(Ordering::Relaxed) != downstream_sequence
        {
            return Err(RelayReplyRejectionV1::WrongSession);
        }
        if now > slot.deadline.load_v1(Ordering::Relaxed) {
            return Err(RelayReplyRejectionV1::Expired);
        }
        Ok(published)
    }

    fn free_consuming(
        &self,
        slot: &RelayReplySlotV1<A>,
        old_generation: u64,
    ) -> Result<(), RelayReplyRejectionV1> {
        let next =
            self.next_free_with_phase(state_word(old_generation, CONSUMING), FREE_RESPONDED)?;
        slot.state
            .compare_exchange_v1(
                state_word(old_generation, CONSUMING),
                next,
                Ordering::Release,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| RelayReplyRejectionV1::Retired)
    }

    #[cfg(test)]
    pub(crate) fn reclaim_expired(&self, now: u64) -> usize {
        self.keyed
            .iter()
            .chain(std::iter::once(&self.transport))
            .filter(|slot| {
                self.reclaim_committed_if(slot, now > slot.deadline.load_v1(Ordering::Relaxed))
            })
            .count()
    }

    #[cfg(test)]
    pub(crate) fn reclaim_downstream_session(&self, session: SessionId) -> usize {
        self.keyed
            .iter()
            .filter(|slot| {
                self.reclaim_committed_if(
                    slot,
                    slot.downstream_session.load_v1(Ordering::Relaxed) == session.get(),
                )
            })
            .count()
    }

    #[cfg(test)]
    fn reclaim_committed_if(&self, slot: &RelayReplySlotV1<A>, selected: bool) -> bool {
        let current = slot.state.load_v1(Ordering::Acquire);
        if phase(current) != COMMITTED || !selected {
            return false;
        }
        let Some(next) = generation(current)
            .checked_add(1)
            .filter(|next| *next <= MAX_GENERATION)
        else {
            return false;
        };
        slot.state
            .compare_exchange_v1(
                current,
                state_word(next, FREE),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn abandonment_latched(&self) -> bool {
        self.abandonment_latched.load_v1(Ordering::Acquire)
    }

    #[cfg(all(test, loom))]
    pub(super) fn weaken_forget_occupied_keyed_slot_for_loom(&self, downstream_sequence: u16) {
        let slot = &self.keyed[usize::from(downstream_sequence) % self.keyed.len()];
        let occupied = slot.state.load_v1(Ordering::Acquire);
        let free = self
            .next_free(occupied)
            .expect("weakened fixture generation remains representable");
        slot.state.store_v1(free, Ordering::Release);
    }
}

fn state_word(generation: u64, phase: u64) -> u64 {
    (generation << PHASE_BITS) | phase
}
fn generation(state: u64) -> u64 {
    state >> PHASE_BITS
}
fn phase(state: u64) -> u64 {
    state & PHASE_MASK
}

fn is_free_phase(value: u64) -> bool {
    matches!(value, FREE | FREE_BACKEND_FAILED | FREE_RESPONDED)
}

fn missing_rejection(state: u64) -> RelayReplyRejectionV1 {
    match phase(state) {
        FREE => RelayReplyRejectionV1::Vacant,
        FREE_BACKEND_FAILED => RelayReplyRejectionV1::VacantAfterBackendFailure,
        FREE_RESPONDED => RelayReplyRejectionV1::VacantAfterResponse,
        RESERVING => RelayReplyRejectionV1::Publishing,
        CONSUMING | RESPONDED_PREBACKEND => RelayReplyRejectionV1::AlreadyConsumed,
        _ => RelayReplyRejectionV1::Missing,
    }
}

#[must_use = "armed keyed reply correlation must publish or fail from backend evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ArmedKeyedRelayReplyV1<'core, A, B: RelayReplyAtomicBoolV1> {
    core: &'core RelayReplyCoreV1<A, B>,
    index: usize,
    state: u64,
    armed: bool,
}

impl<A, B: RelayReplyAtomicBoolV1> ReviewedSynchronizationBorrowV1
    for ArmedKeyedRelayReplyV1<'_, A, B>
{
}

#[must_use = "armed transport reply correlation must publish or fail from backend evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ArmedTransportRelayReplyV1<'core, A, B: RelayReplyAtomicBoolV1> {
    core: &'core RelayReplyCoreV1<A, B>,
    state: u64,
    armed: bool,
}

impl<A, B: RelayReplyAtomicBoolV1> ReviewedSynchronizationBorrowV1
    for ArmedTransportRelayReplyV1<'_, A, B>
{
}

impl<A: RelayReplyAtomicU64V1, B: RelayReplyAtomicBoolV1> ArmedKeyedRelayReplyV1<'_, A, B> {
    fn terminalize_backend_sent(mut self) -> Result<(), RelayReplyRejectionV1> {
        let slot = &self.core.keyed[self.index];
        self.core.commit_backend_success(slot, self.state)?;
        self.armed = false;
        Ok(())
    }
    fn terminalize_backend_failed(mut self) -> Result<(), RelayReplyRejectionV1> {
        let result = self
            .core
            .cancel_backend_failure(&self.core.keyed[self.index], self.state);
        self.armed = false;
        result
    }

    #[cfg(test)]
    pub(super) fn backend_sent_for_test(self) -> Result<(), RelayReplyRejectionV1> {
        self.terminalize_backend_sent()
    }

    #[cfg(test)]
    pub(super) fn backend_failed_for_test(self) -> Result<(), RelayReplyRejectionV1> {
        self.terminalize_backend_failed()
    }
}

impl<A: RelayReplyAtomicU64V1, B: RelayReplyAtomicBoolV1> ArmedTransportRelayReplyV1<'_, A, B> {
    fn terminalize_backend_sent(mut self) -> Result<(), RelayReplyRejectionV1> {
        self.core
            .commit_backend_success(&self.core.transport, self.state)?;
        self.armed = false;
        Ok(())
    }
    fn terminalize_backend_failed(mut self) -> Result<(), RelayReplyRejectionV1> {
        let result = self
            .core
            .cancel_backend_failure(&self.core.transport, self.state);
        self.armed = false;
        result
    }

    #[cfg(test)]
    pub(super) fn backend_sent_for_test(self) -> Result<(), RelayReplyRejectionV1> {
        self.terminalize_backend_sent()
    }

    #[cfg(test)]
    pub(super) fn backend_failed_for_test(self) -> Result<(), RelayReplyRejectionV1> {
        self.terminalize_backend_failed()
    }
}

impl<A: RelayReplyAtomicU64V1, B: RelayReplyAtomicBoolV1> RelayReplyCoreV1<A, B> {
    fn next_free(&self, state: u64) -> Result<u64, RelayReplyRejectionV1> {
        self.next_free_with_phase(state, FREE)
    }

    fn next_free_with_phase(
        &self,
        state: u64,
        free_phase: u64,
    ) -> Result<u64, RelayReplyRejectionV1> {
        generation(state)
            .checked_add(1)
            .filter(|next| *next <= MAX_GENERATION)
            .map(|next| state_word(next, free_phase))
            .ok_or(RelayReplyRejectionV1::GenerationExhausted)
    }

    fn commit_backend_success(
        &self,
        slot: &RelayReplySlotV1<A>,
        prebackend: u64,
    ) -> Result<(), RelayReplyRejectionV1> {
        let committed = state_word(generation(prebackend), COMMITTED);
        match slot.state.compare_exchange_v1(
            prebackend,
            committed,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(observed)
                if observed == state_word(generation(prebackend), RESPONDED_PREBACKEND) =>
            {
                let free = self.next_free_with_phase(observed, FREE_RESPONDED)?;
                slot.state
                    .compare_exchange_v1(observed, free, Ordering::Release, Ordering::Acquire)
                    .map(|_| ())
                    .map_err(|_| RelayReplyRejectionV1::Retired)
            }
            Err(_) => Err(RelayReplyRejectionV1::Retired),
        }
    }

    fn cancel_backend_failure(
        &self,
        slot: &RelayReplySlotV1<A>,
        prebackend: u64,
    ) -> Result<(), RelayReplyRejectionV1> {
        let free = self.next_free_with_phase(prebackend, FREE_BACKEND_FAILED)?;
        match slot
            .state
            .compare_exchange_v1(prebackend, free, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(observed)
                if observed == state_word(generation(prebackend), RESPONDED_PREBACKEND) =>
            {
                self.abandonment_latched.store_v1(true, Ordering::Release);
                #[cfg(not(test))]
                latch_emergency_failure_code(sequence_emergency_failure_code(10));
                slot.state
                    .compare_exchange_v1(observed, free, Ordering::Release, Ordering::Acquire)
                    .map(|_| ())
                    .map_err(|_| RelayReplyRejectionV1::Retired)
            }
            Err(_) => Err(RelayReplyRejectionV1::Retired),
        }
    }
}

impl<A, B: RelayReplyAtomicBoolV1> Drop for ArmedKeyedRelayReplyV1<'_, A, B> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-relay-reply-armed-keyed-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.core
                .abandonment_latched
                .store_v1(true, Ordering::Release);
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(9));
        }
    }
}
impl<A, B: RelayReplyAtomicBoolV1> Drop for ArmedTransportRelayReplyV1<'_, A, B> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-relay-reply-armed-transport-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.core
                .abandonment_latched
                .store_v1(true, Ordering::Release);
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(9));
        }
    }
}

fn socket_publication_words(
    evidence: SocketEvidenceKey,
) -> Result<[u64; 4], RelayReplyRejectionV1> {
    if evidence.role != SocketRole::Upstream {
        return Err(RelayReplyRejectionV1::WrongSocketPublication);
    }
    let domain = if evidence.domain == Domain::IPV4 {
        4
    } else if evidence.domain == Domain::IPV6 {
        6
    } else {
        return Err(RelayReplyRejectionV1::Corrupt);
    };
    Ok([
        u64::from(evidence.process_id),
        (1_u64 << 32) | domain,
        u64::from(evidence.socket_slot),
        evidence.generation,
    ])
}
