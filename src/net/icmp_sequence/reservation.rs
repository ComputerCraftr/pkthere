use super::{
    AdmittedReplySequenceV1, ArmedOutboundDataSequenceV1, IcmpSequenceTxArenaV1,
    OutboundReplySequence, OutboundRequestSequence, OutboundSessionNotInstalled, RekeyRequired,
    SequenceAdmissionError, SessionId, TransmitSequenceWindow, WorkerIcmpSequenceCapabilityV1,
};
use crate::atomic_core::PreparedSessionGeneration;
use crate::authority::AuthorityId::ProtocolTransmit as AuthorityIdProtocolTransmit;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityScope;
use crate::authority::tags::ProtocolTransmit;
use crate::flow_state::ArmedRelayReplyV1;
use crate::flow_state::RelayReplyRejectionV1;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::DataSendDispositionV1::Failed;
use crate::net::icmp_sequence::TxSequenceReservationErrorV1::CompletionCapacity;
use crate::net::icmp_sequence::TxSequenceReservationErrorV1::Rekey;
use crate::net::icmp_sequence::armed_data::BoundArmedOutboundDataSequenceV1;
use crate::net::icmp_sequence::session_binding::SessionBindingAcquireRequestV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::AcquiredRelayTransportPublicationV1;
use crate::worker_support::StableProtocolReservationV1;
use std::sync::atomic::Ordering;

#[cfg(test)]
use super::{
    DetachedControlSequenceV1, IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1,
    IcmpSequenceTxLifecycleV1, directional_replay_owners_for_test,
    duplicate_worker_sequence_capability_v1, install_outbound_request_session,
    replay_owner_pair_for_test, reserve_outbound_request_seq, reset_sequence_pair_for_test,
    reset_sequence_state_and_seed_receive, send_completion, session_binding,
};

/// Sealed evidence that the pool accepted and the allocator published one
/// exact control sequence.
#[must_use]
pub(crate) struct PublishedControlSequenceV1 {
    session_id: SessionId,
    sequence: u16,
}

impl PublishedControlSequenceV1 {
    pub(super) const fn new(session_id: SessionId, sequence: u16) -> Self {
        Self {
            session_id,
            sequence,
        }
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub(crate) const fn sequence(&self) -> u16 {
        self.sequence
    }
}

/// Reserves from an already prepared worker capability. This is the only request
/// allocator used while a destination socket lane is held.
pub(crate) fn claim_prepared_outbound_session<'capability>(
    capability: &'capability WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Result<PreparedOutboundSession<'capability>, OutboundSessionNotInstalled> {
    let exact_session = capability
        .tx
        .transmit_windows
        .iter()
        .find(|session| session.session_id() == Some(session_id) && session.is_published());
    let expected_generation = capability.tx.generation.load(Ordering::Acquire);
    let generation = PreparedSessionGeneration::claim(
        &capability.tx.generation,
        expected_generation,
        exact_session.is_some(),
    )
    .ok_or(OutboundSessionNotInstalled { session_id })?;
    let session = capability
        .tx
        .transmit_windows
        .iter()
        .enumerate()
        .find(|(_, session)| session.session_id() == Some(session_id) && session.is_published())
        .ok_or(OutboundSessionNotInstalled { session_id })?;
    Ok(PreparedOutboundSession::new(
        &capability.tx,
        session.1,
        session.0,
        generation,
        session_id,
    ))
}

/// Reserves and detaches one control sequence for the process control owner.
///
/// The returned evidence has released `ProtocolTransmit` authority but still
/// owns the allocator reservation.  The directional session lifecycle must
/// consume it by recording and committing the exact sequence, or dropping it
/// cancels the reservation.  Serving workers never call this entry point.
pub(crate) fn reserve_control_sequence_control_plane(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Result<super::DetachedControlSequenceV1<'_>, PreparedControlReservationErrorV1> {
    let reservation = claim_prepared_outbound_session(capability, session_id)
        .map_err(PreparedControlReservationErrorV1::NotInstalled)?
        .acquire_sequence()
        .map_err(|error| match error {
            Rekey(error) => PreparedControlReservationErrorV1::Exhausted(error),
            CompletionCapacity(error) => {
                PreparedControlReservationErrorV1::CompletionCapacity(error)
            }
        })?;
    Ok(reservation.detach_control())
}

#[derive(Debug)]
pub(crate) enum PreparedControlReservationErrorV1 {
    NotInstalled(OutboundSessionNotInstalled),
    Exhausted(RekeyRequired),
    CompletionCapacity(super::CompletionCapacityMissV1),
}

impl std::fmt::Display for PreparedControlReservationErrorV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled(error) => error.fmt(formatter),
            Self::Exhausted(error) => error.fmt(formatter),
            Self::CompletionCapacity(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PreparedControlReservationErrorV1 {}

pub(crate) fn outbound_request_session_is_prepared(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> bool {
    capability
        .tx
        .transmit_windows
        .iter()
        .any(|session| session.session_id() == Some(session_id) && session.is_published())
}

pub(crate) fn reserve_outbound_reply_seq(
    capability: &WorkerIcmpSequenceCapabilityV1,
    admitted: super::AdmittedReplySequenceV1,
) -> Result<OutboundReplySequence, SequenceAdmissionError> {
    let (session_id, sequence) = admitted.consume_for_reply(capability)?;
    let authority = transmit_authority(&capability.tx, session_id, 1);
    Ok(OutboundReplySequence {
        sequence,
        _authority: authority,
    })
}

fn transmit_authority(
    arena: &IcmpSequenceTxArenaV1,
    session_id: SessionId,
    direction: u8,
) -> AuthorityScope<ProtocolTransmit> {
    AuthorityScope::enter(AuthorityInstance {
        id: AuthorityIdProtocolTransmit,
        flow: arena.authority_id,
        direction,
        kind: 0,
        session: session_id.get(),
    })
    .unwrap_or_else(|_| {
        fatal_invariant_or_shutdown_static("ICMP transmit authority order was violated")
    })
}

/// Borrowed proof that one worker capability contains the exact active transmit
/// session and generation selected before destination socket admission.
#[must_use = "a prepared transmit-session capability must be reserved or released"]
pub(crate) struct PreparedOutboundSession<'capability> {
    arena: &'capability IcmpSequenceTxArenaV1,
    session: &'capability TransmitSequenceWindow,
    window_index: usize,
    generation: PreparedSessionGeneration,
    session_id: SessionId,
}

impl<'capability> PreparedOutboundSession<'capability> {
    pub(super) const fn new(
        arena: &'capability IcmpSequenceTxArenaV1,
        session: &'capability TransmitSequenceWindow,
        window_index: usize,
        generation: PreparedSessionGeneration,
        session_id: SessionId,
    ) -> Self {
        Self {
            arena,
            session,
            window_index,
            generation,
            session_id,
        }
    }

    pub(crate) fn activation_recovery_already_claimed(&self) -> Result<bool, RekeyRequired> {
        if !self.generation.is_current(&self.arena.generation) {
            return Err(RekeyRequired::for_authority(
                self.arena.authority_id,
                self.session_id,
            ));
        }
        Ok(self
            .session
            .activation_recovery_claimed
            .load(Ordering::Acquire))
    }

    fn acquire_sequence(
        self,
    ) -> Result<OutboundRequestSequence<'capability>, super::TxSequenceReservationErrorV1> {
        if !self.generation.is_current(&self.arena.generation) {
            return Err(Rekey(RekeyRequired::for_authority(
                self.arena.authority_id,
                self.session_id,
            )));
        }
        let authority = transmit_authority(self.arena, self.session_id, 0);
        let binding = match (SessionBindingAcquireRequestV1 {
            core: self.session.completion_window.binding(),
        })
        .acquire()
        {
            Ok(binding) => binding,
            Err(_) => {
                authority.terminal_release();
                return Err(Rekey(RekeyRequired::for_authority(
                    self.session.authority_id,
                    self.session_id,
                )));
            }
        };
        if !binding.is_current() || self.session.session_id() != Some(self.session_id) {
            binding.terminal_release();
            authority.terminal_release();
            return Err(Rekey(RekeyRequired::for_authority(
                self.session.authority_id,
                self.session_id,
            )));
        }
        let completion = match self.session.acquire_completion() {
            Ok(completion) => completion,
            Err(error) => {
                binding.terminal_release();
                authority.terminal_release();
                return Err(error);
            }
        };
        let sequence = completion.sequence();
        Ok(OutboundRequestSequence {
            generation: self.generation.generation(),
            session_id: self.session_id,
            sequence,
            arena: self.arena,
            session: self.session,
            window_index: self.window_index,
            binding: std::mem::ManuallyDrop::new(Some(binding)),
            completion: std::mem::ManuallyDrop::new(Some(completion)),
            reserved: true,
            authority: std::mem::ManuallyDrop::new(Some(authority)),
        })
    }
}

impl<'capability> StableProtocolReservationV1 for PreparedOutboundSession<'capability> {
    type Protocol = OutboundRequestSequence<'capability>;
    type Error = super::TxSequenceReservationErrorV1;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        PreparedOutboundSession::acquire_sequence(self)
    }
}

#[must_use]
pub(crate) struct OutboundDataReservationV1<'capability> {
    prepared: Option<PreparedOutboundSession<'capability>>,
    tracked: bool,
    claim_activation_recovery: bool,
}

/// Allocator-minted identity for one data send.  Callers may carry this
/// evidence into completion/recovery transactions, but cannot manufacture or
/// independently alter the request, expected response, or sequence identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct OutboundDataSendIdentityV1 {
    request_session_id: SessionId,
    expected_response_session_id: SessionId,
    sequence: u16,
}

/// Unforgeable authority for coupling one prepared protocol identity to the
/// relay-reply core. Only the consuming protocol binder can mint it.
#[must_use = "relay-reply binding authority must be consumed by the exact packet-bound operation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RelayReplyBindingAuthorityV1 {
    _private: (),
}

impl RelayReplyBindingAuthorityV1 {
    /// Consumes the exact protocol-minted relay binding authority. The unit
    /// representation is private so no caller can manufacture this permit.
    pub(crate) const fn consume(self) {}
}

impl OutboundDataSendIdentityV1 {
    pub(crate) const fn session_id(self) -> SessionId {
        self.request_session_id
    }

    pub(crate) const fn expected_response_session_id(self) -> SessionId {
        self.expected_response_session_id
    }

    pub(crate) const fn sequence(self) -> u16 {
        self.sequence
    }
}

pub(crate) struct OutboundDataProtocol<'capability> {
    _untracked_reservation: Option<OutboundRequestSequence<'capability>>,
    evidence: Option<ArmedOutboundDataSequenceV1<'capability>>,
    relay_reply: Option<ArmedRelayReplyV1<'capability>>,
    identity: Option<OutboundDataSendIdentityV1>,
    activation_recovery_claimed: bool,
}

/// Exact protocol owner after the optional relay-reply obligation has been
/// selected and consumed. Backend execution accepts only this bound typestate.
#[must_use = "the bound outbound protocol must reach backend finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundOutboundDataProtocolV1<'capability> {
    pub(super) protocol: OutboundDataProtocol<'capability>,
}

#[must_use = "retained sequence custody must resume or cancel"]
pub(crate) struct RetainedOutboundDataProtocolV1<'capability> {
    protocol: BoundOutboundDataProtocolV1<'capability>,
}

impl<'capability> BoundOutboundDataProtocolV1<'capability> {
    pub(in crate::net) fn retain_between_iterations(
        mut self,
    ) -> RetainedOutboundDataProtocolV1<'capability> {
        if self.protocol._untracked_reservation.is_some() {
            fatal_invariant_or_shutdown_static("retained protocol requires tracked reservation");
        }
        if let Some(armed) = self.protocol.evidence.as_mut() {
            std::mem::ManuallyDrop::into_inner(armed.authority.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("retained protocol lost serving scope")
            }))
            .terminal_release();
        }
        RetainedOutboundDataProtocolV1 { protocol: self }
    }
}

impl<'capability> RetainedOutboundDataProtocolV1<'capability> {
    #[cfg(test)]
    pub(crate) fn send_identity_for_test(&self) -> Option<OutboundDataSendIdentityV1> {
        self.protocol.send_identity()
    }

    pub(crate) fn resume(mut self) -> BoundOutboundDataProtocolV1<'capability> {
        if let Some(armed) = self.protocol.protocol.evidence.as_mut() {
            let session = armed.session;
            let session_id = session.session_id().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("retained protocol lost session identity")
            });
            let scope = AuthorityScope::enter(AuthorityInstance {
                id: AuthorityIdProtocolTransmit,
                flow: session.authority_id,
                direction: 0,
                kind: 0,
                session: session_id.get(),
            })
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("retained protocol resumed out of order")
            });
            if armed
                .authority
                .replace(std::mem::ManuallyDrop::new(scope))
                .is_some()
            {
                fatal_invariant_or_shutdown_static("retained protocol retained serving scope");
            }
        }
        self.protocol
    }

    pub(crate) fn cancel(self) {
        self.resume().terminalize_pre_backend_rejection();
    }
}

/// Exact protocol owner after the pre-bound backend operation has produced
/// its sealed causal completion.  Terminalization accepts no other owner or
/// caller-selected disposition.
#[must_use = "a bound outbound protocol completion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundOutboundDataProtocolCompletionV1<'capability> {
    protocol: BoundOutboundDataProtocolV1<'capability>,
    completion: super::OutboundDataSendCompletionV1,
}

impl<'capability> OutboundDataProtocol<'capability> {
    pub(in crate::net) const fn framing_sequence(&self) -> Option<u16> {
        match self.identity {
            Some(identity) => Some(identity.sequence),
            None => None,
        }
    }

    pub(crate) const fn send_identity(&self) -> Option<OutboundDataSendIdentityV1> {
        self.identity
    }

    pub(crate) const fn activation_recovery_claimed(&self) -> bool {
        self.activation_recovery_claimed
    }

    fn bind_relay_reply(
        mut self,
        relay_reply: ArmedRelayReplyV1<'capability>,
    ) -> BoundOutboundDataProtocolV1<'capability> {
        if self.relay_reply.replace(relay_reply).is_some() {
            fatal_invariant_or_shutdown_static(
                "outbound data protocol already retained relay reply authority",
            );
        }
        BoundOutboundDataProtocolV1 { protocol: self }
    }

    /// Binds the exact allocator-minted downstream identity to the admitted
    /// request origin in one consuming operation. Callers never receive an
    /// independently pairable relay-reply arm or supply session/sequence
    /// scalars to the correlation owner.
    pub(crate) fn bind_relay_reply_origin(
        self,
        flow_state: &'capability WorkerFlowSharedV1,
        origin: AdmittedReplySequenceV1,
        transport_publication: AcquiredRelayTransportPublicationV1,
        received_at: std::time::Instant,
        freshness: std::time::Duration,
    ) -> Result<BoundOutboundDataProtocolV1<'capability>, RelayReplyRejectionV1> {
        let identity = self.send_identity();
        match flow_state.arm_relay_reply(
            RelayReplyBindingAuthorityV1 { _private: () },
            origin,
            identity,
            transport_publication,
            received_at,
            freshness,
        ) {
            Ok(armed) => Ok(self.bind_relay_reply(armed)),
            Err(error) => {
                self.terminalize_pre_backend_rejection();
                Err(error)
            }
        }
    }

    pub(in crate::net) fn seal_without_relay(self) -> BoundOutboundDataProtocolV1<'capability> {
        BoundOutboundDataProtocolV1 { protocol: self }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn seal_without_relay_for_test(self) -> BoundOutboundDataProtocolV1<'capability> {
        self.seal_without_relay()
    }

    /// Consumes protocol ownership after wire preparation itself rejected the
    /// send. The failure disposition is minted here rather than supplied by a
    /// worker caller.
    pub(in crate::net) fn terminalize_pre_backend_rejection(mut self) {
        let completion = super::OutboundDataSendCompletionV1 {
            disposition: Failed,
        };
        let completion = match self.relay_reply.take() {
            Some(reply) => reply.terminalize_from_backend(completion),
            None => completion,
        };
        if let Some(reservation) = self._untracked_reservation.take() {
            reservation.cancel_normal();
        }
        if let Some(evidence) = self.evidence.take() {
            let terminal =
                BoundArmedOutboundDataSequenceV1::bind(evidence, completion).terminalize();
            if terminal.is_err() {
                publish_process_fatal_static("pre-backend ICMP rejection lost sequence finality");
            }
        }
    }
}

impl BoundOutboundDataProtocolV1<'_> {
    pub(crate) const fn send_identity(&self) -> Option<OutboundDataSendIdentityV1> {
        self.protocol.send_identity()
    }

    pub(crate) const fn activation_recovery_claimed(&self) -> bool {
        self.protocol.activation_recovery_claimed()
    }

    pub(in crate::net) fn terminalize_pre_backend_rejection(self) {
        self.protocol.terminalize_pre_backend_rejection();
    }
}

impl<'capability> BoundOutboundDataProtocolCompletionV1<'capability> {
    pub(super) const fn bind(
        protocol: BoundOutboundDataProtocolV1<'capability>,
        completion: super::OutboundDataSendCompletionV1,
    ) -> Self {
        Self {
            protocol,
            completion,
        }
    }

    pub(super) fn terminalize(
        self,
    ) -> Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired> {
        let mut protocol = self.protocol.protocol;
        let completion = match protocol.relay_reply.take() {
            Some(reply) => reply.terminalize_from_backend(self.completion),
            None => self.completion,
        };
        protocol.evidence.map_or(Ok(None), |evidence| {
            BoundArmedOutboundDataSequenceV1::bind(evidence, completion).terminalize()
        })
    }
}

impl<'capability> StableProtocolReservationV1 for OutboundDataReservationV1<'capability> {
    type Protocol = OutboundDataProtocol<'capability>;
    type Error = super::TxSequenceReservationErrorV1;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        let reservation = self
            .prepared
            .map(PreparedOutboundSession::acquire_sequence)
            .transpose()?;
        let identity = reservation.as_ref().map(|reservation| {
            let request_session_id = reservation.session_id;
            let expected_response_session_id = match request_session_id.response_session_id() {
                Some(session) => session,
                None => fatal_invariant_or_shutdown_static(
                    "outbound request session had no directional response identity",
                ),
            };
            OutboundDataSendIdentityV1 {
                request_session_id,
                expected_response_session_id,
                sequence: reservation.sequence,
            }
        });
        let (untracked_reservation, evidence, activation_recovery_claimed) = if self.tracked {
            match reservation {
                Some(reservation) => {
                    let (evidence, claimed) =
                        reservation.arm_data_protocol(true, self.claim_activation_recovery)?;
                    (None, Some(evidence), claimed)
                }
                None => (None, None, false),
            }
        } else {
            if let Some(reservation) = reservation.as_ref() {
                reservation.publish_data();
            }
            let claimed = if self.claim_activation_recovery {
                reservation
                    .as_ref()
                    .is_some_and(OutboundRequestSequence::claim_activation_recovery)
            } else {
                false
            };
            (reservation, None, claimed)
        };
        Ok(OutboundDataProtocol {
            _untracked_reservation: untracked_reservation,
            evidence,
            relay_reply: None,
            identity,
            activation_recovery_claimed,
        })
    }
}

pub(crate) fn outbound_data_reservation(
    prepared: Option<PreparedOutboundSession<'_>>,
    tracked: bool,
    claim_activation_recovery: bool,
) -> OutboundDataReservationV1<'_> {
    OutboundDataReservationV1 {
        prepared,
        tracked,
        claim_activation_recovery,
    }
}
#[cfg(test)]
mod reservation_tests {
    use super::{
        DetachedControlSequenceV1, IcmpSequenceArenaOwnerV1, OutboundRequestSequence,
        OutboundSessionNotInstalled, claim_prepared_outbound_session,
        duplicate_worker_sequence_capability_v1, install_outbound_request_session,
        outbound_data_reservation, reserve_control_sequence_control_plane,
        reserve_outbound_request_seq,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::net::framing_shim::SessionId;
    use crate::worker_support::StableProtocolReservationV1;

    #[test]
    fn outbound_data_identity_retains_request_and_allocator_derived_response_sessions() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let request_session = SessionId::new(81).expect("request session");
        let expected_response_session = request_session
            .response_session_id()
            .expect("directional response session");
        install_outbound_request_session(&state, request_session)
            .expect("install request transmit session");
        let capability = state.worker_capability();
        let prepared = claim_prepared_outbound_session(&capability, request_session)
            .expect("claim exact request session");
        let protocol = StableProtocolReservationV1::acquire_protocol(outbound_data_reservation(
            Some(prepared),
            false,
            false,
        ))
        .expect("reserve outbound data identity");
        let identity = protocol.send_identity().expect("ICMP send identity");

        assert_eq!(identity.session_id(), request_session);
        assert_eq!(
            identity.expected_response_session_id(),
            expected_response_session
        );
        protocol.terminalize_pre_backend_rejection();
    }

    #[test]
    fn retired_session_rejects_a_cached_reservation_without_consuming_a_sequence() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let mut cache = state.worker_capability();
        let session_id = SessionId::for_tests();
        let first = reserve_outbound_request_seq(&state, &mut cache, session_id)
            .expect("initial reservation");
        assert_eq!(first.sequence(), 0);
        first.cancel_normal();
        assert_eq!(state.retire_outbound_sessions(&[session_id]), 1);

        assert!(
            reserve_outbound_request_seq(&state, &mut cache, session_id).is_err(),
            "a stale cached session must reject allocation after retirement"
        );
        assert!(state.tx.transmit_windows.iter().any(|window| {
            window.session_id() == Some(session_id)
                && window.status() != super::send_completion::TransmitSessionStatus::Active
        }));
    }

    #[test]
    #[doc = "pkthere-miri|Outbound request and detached control normal terminals transfer every retained owner exactly once|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::reservation::reservation_tests::outbound_and_detached_normal_terminals_transfer_each_owner_once"]
    fn outbound_and_detached_normal_terminals_transfer_each_owner_once() {
        #[cfg(miri)]
        let state = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
        #[cfg(not(miri))]
        let state = IcmpSequenceArenaOwnerV1::new();
        let mut cache = state.worker_capability();
        let session_id = SessionId::for_tests();

        let request = reserve_outbound_request_seq(&state, &mut cache, session_id)
            .expect("reserve normal outbound request");
        request.cancel_normal();

        let detached = reserve_control_sequence_control_plane(&cache, session_id)
            .expect("reserve normal detached control");
        let published = detached.commit().expect("publish detached control");
        assert_eq!(published.session_id(), session_id);

        let window = state
            .tx
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session_id))
            .expect("normal terminal transmit window");
        assert_eq!(
            window.allocated(),
            2,
            "normal terminals consume two nonwrapping sequence identities"
        );
        window
            .completion_window
            .binding()
            .begin_rebind()
            .expect("normal terminals release both exact binding leases")
            .commit()
            .expect("released physical storage can advance generation");
        let (tx_owner, rx_owner) = state.into_directional();
        drop(tx_owner);
        drop(rx_owner);
        cache.retire_control_plane();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|outbound-request-reservation-normal-terminal-v1"]
    fn prepared_outbound_reservation_and_normal_cancel_are_allocation_free() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let mut cache = state.worker_capability();
        let session_id = SessionId::for_tests();

        let warm = reserve_outbound_request_seq(&state, &mut cache, session_id)
            .expect("warm prepared reservation");
        warm.cancel_normal();

        let (reservation, reserve_allocations) =
            count_allocations(|| reserve_outbound_request_seq(&state, &mut cache, session_id));
        assert_eq!(reserve_allocations, 0);
        let reservation = reservation.expect("reserve exact prepared session");
        let ((), cancel_allocations) = count_allocations(|| reservation.cancel_normal());
        assert_eq!(cancel_allocations, 0);

        let window = state
            .tx
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session_id))
            .expect("prepared transmit window");
        window
            .completion_window
            .binding()
            .begin_rebind()
            .expect("normal cancellation releases the exact binding")
            .commit()
            .expect("advance the released physical generation");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-outboundrequestsequence-drop|drop"]
    fn abandoned_outbound_request_allocates_nothing_and_retains_completion_generation() {
        std::thread::spawn(|| {
            let state = IcmpSequenceArenaOwnerV1::new();
            let mut cache = state.worker_capability();
            let session_id = SessionId::for_tests();
            let reservation: OutboundRequestSequence<'_> =
                reserve_outbound_request_seq(&state, &mut cache, session_id)
                    .expect("reserve outbound request");
            let ((), allocations) = count_allocations(|| drop(reservation));
            assert_eq!(allocations, 0);
            let window = state
                .tx
                .transmit_windows
                .iter()
                .find(|window| window.session_id() == Some(session_id))
                .expect("reserved transmit window");
            assert_eq!(window.allocated(), 1);
            assert_eq!(
                window.completion_window.binding().begin_rebind().err(),
                Some(super::session_binding::SessionBindingErrorV1::Busy),
                "abandonment must retain exact session and completion ownership"
            );
        })
        .join()
        .expect("join outbound-request allocation actor");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-detachedcontrolsequence-drop|drop"]
    fn abandoned_detached_control_allocates_nothing_and_retains_completion_generation() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let session_id = SessionId::for_tests();
        install_outbound_request_session(&state, session_id).expect("install control session");
        let cache = state.worker_capability();
        let detached: DetachedControlSequenceV1<'_> =
            reserve_control_sequence_control_plane(&cache, session_id)
                .expect("reserve detached control sequence");
        let ((), allocations) = count_allocations(|| drop(detached));
        assert_eq!(allocations, 0);
        let window = state
            .tx
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session_id))
            .expect("detached transmit window");
        assert_eq!(window.allocated(), 1);
        assert_eq!(
            window.completion_window.binding().begin_rebind().err(),
            Some(super::session_binding::SessionBindingErrorV1::Busy)
        );
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|compact-ready-generation-window-reuse-v1"]
    fn compact_ready_generations_reuse_one_physical_completion_window() {
        let state = IcmpSequenceArenaOwnerV1::new_prepared(1, 1);
        let cache = state.worker_capability();
        let first = SessionId::new(41).expect("first nonzero session");
        let second = SessionId::new(43).expect("second nonzero session");

        let (installed, first_allocations) =
            count_allocations(|| install_outbound_request_session(&state, first));
        assert_eq!(installed, Ok(()));
        assert_eq!(first_allocations, 0);

        assert_eq!(state.retire_outbound_sessions(&[first]), 1);
        let (rebound, rebind_allocations) =
            count_allocations(|| install_outbound_request_session(&state, second));
        assert_eq!(rebound, Ok(()));
        assert_eq!(rebind_allocations, 0);
        assert!(claim_prepared_outbound_session(&cache, first).is_err());
        assert!(claim_prepared_outbound_session(&cache, second).is_ok());
        assert_eq!(state.tx.transmit_windows.len(), 1);
    }

    #[cfg(not(miri))]
    #[test]
    fn activation_recovery_has_exactly_one_atomic_owner() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let session_id = SessionId::for_tests();
        let prepared = state.worker_capability();
        install_outbound_request_session(&state, session_id)
            .expect("install concurrent recovery owner");
        let first_cache = duplicate_worker_sequence_capability_v1(&prepared);
        let second_cache = duplicate_worker_sequence_capability_v1(&prepared);
        let start = std::sync::Arc::new(std::sync::Barrier::new(3));
        let mut workers = Vec::new();
        for cache in [first_cache, second_cache] {
            let start = std::sync::Arc::clone(&start);
            workers.push(std::thread::spawn(move || {
                start.wait();
                let reservation =
                    claim_prepared_outbound_session(&cache, session_id).and_then(|prepared| {
                        StableProtocolReservationV1::acquire_protocol(prepared)
                            .map_err(|_| OutboundSessionNotInstalled { session_id })
                    });
                reservation.map(|reservation| reservation.claim_activation_recovery())
            }));
        }
        start.wait();
        let outcomes = workers
            .into_iter()
            .map(|worker| worker.join().expect("claim worker"))
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| matches!(result, Ok(true)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| matches!(result, Ok(false) | Err(_)))
                .count(),
            1,
            "the non-owner must return either bounded reservation contention or an atomic claim loss"
        );
    }
}
#[cfg(test)]
mod transaction_identity_tests {
    use super::{
        IcmpSequenceRxLifecycleV1, IcmpSequenceTxLifecycleV1, claim_prepared_outbound_session,
        directional_replay_owners_for_test, outbound_request_session_is_prepared,
        replay_owner_pair_for_test, reset_sequence_pair_for_test,
        reset_sequence_state_and_seed_receive,
    };
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::framing_shim::SessionId;
    use crate::net::payload::IcmpPayloadMeta;

    #[test]
    fn foreign_flow_transaction_cannot_mutate_replay_storage() {
        let (_owner, state) = replay_owner_pair_for_test();
        let mut tx = IcmpSequenceTxLifecycleV1::new();
        let mut rx = IcmpSequenceRxLifecycleV1::new();
        let foreign_flow = FlowRuntimeStateV1::new();
        let foreign_transaction = foreign_flow.reserve_client_flow();
        let session = SessionId::new(31).expect("session");
        let first_data = IcmpPayloadMeta::new(1, 2, 1, session, None);

        assert!(
            reset_sequence_state_and_seed_receive(
                &foreign_transaction,
                &state,
                &mut tx,
                &mut rx,
                Some(&first_data),
            )
            .is_err(),
            "a drained transaction from another flow cannot bind replay storage"
        );
        foreign_transaction
            .cancel_unpublished()
            .expect("release foreign flow transaction");
        assert_eq!(state.receive_session_id_for_tests(), None);
    }

    #[test]
    #[doc = "pkthere-evidence|client-response-sequence-physical-publication|WORKER-SEND-PUBLICATION-001|production-core|native|net::flow_state::icmp_sequence::reservation::transaction_identity_tests::grouped_reset_installs_the_published_client_response_session"]
    fn grouped_reset_installs_the_published_client_response_session() {
        let (mut client, mut upstream) = directional_replay_owners_for_test();
        let request = SessionId::new(81).expect("request session");
        let response = request.response_session_id().expect("response session");
        let initial = IcmpPayloadMeta::new(1, 2, 0, request, None);

        reset_sequence_pair_for_test(&mut client, Some(&initial), &mut upstream)
            .expect("grouped reset installs receive and response-transmit resources together");

        let capability = client.worker_capability();
        assert!(outbound_request_session_is_prepared(&capability, response));
        let prepared = claim_prepared_outbound_session(&capability, response)
            .expect("published response identity is immediately reservable");
        drop(prepared);
    }
}
