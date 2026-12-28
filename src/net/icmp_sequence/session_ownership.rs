use super::{
    IcmpSequenceRxArenaOwnerV1, IcmpSequenceTxArenaOwnerV1, WorkerIcmpSequenceCapabilityV1,
    activate_receive_session, send_completion, worker_capability_from_directional_owners,
};
#[cfg(not(test))]
use crate::authority::{
    handshake_emergency_failure_code, latch_emergency_failure_code, sequence_emergency_failure_code,
};
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::SessionAdmissionSnapshot;
use crate::flow_state::{FlowOwnershipIdV1, ReplyIdHandshakeAck, ReplyIdHandshakeCommitTokenV1};
use crate::flow_state::{PendingHandshakeActivationV1, StagedClientFlowPublicationV1};
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::admission::activate_receive_session_on_capability;
use crate::net::icmp_sequence::admission::retain_admitted_receive_sessions_on_capability;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use std::mem::ManuallyDrop;
use std::sync::atomic::Ordering;

#[path = "session_installation.rs"]
mod installation;
pub(crate) use installation::{
    BoundReadyAckPublicationV1, BoundReadyTxSequenceInstallationV1, PreparedMatchedTxActivationV1,
    SequenceControlCoreV1,
};

#[must_use]
pub(crate) struct TxHandshakeAckObservationV1 {
    acknowledgement: ReplyIdHandshakeAck,
    peer_source_id: u16,
    peer_reply_id: u16,
    #[cfg(test)]
    observed_ack_destination_id: u16,
    observed_topology_epoch: u64,
    flow_owner: FlowOwnershipIdV1,
    session_key: SessionKey,
}

#[must_use = "a matched handshake request must be consumed by the control plane"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct UpstreamHandshakeCommitRequestV1 {
    pub(crate) observed_topology_epoch: u64,
    pub(crate) peer_source_id: u16,
    pub(crate) peer_reply_id: u16,
    flow_owner: FlowOwnershipIdV1,
    session_key: SessionKey,
    token: Option<ReplyIdHandshakeCommitTokenV1>,
    armed: bool,
}

#[must_use]
pub(crate) enum TxHandshakeAckPublicationV1 {
    Matched(UpstreamHandshakeCommitRequestV1),
    ReserveReady(PendingReadySessionAckV1),
    Ignored,
}

/// ACK acceptance has staged a pending candidate, not yet a usable ready
/// session. Only the actual observation mints this full-key publication cause.
#[must_use = "pending ready ACK must publish through its exact control owner"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct PendingReadySessionAckV1 {
    flow_owner: FlowOwnershipIdV1,
    session_key: SessionKey,
}

/// The complete temporary worker capability set derived from one sequence
/// control core. Its inert capability drops make explicit normal retirement
/// mandatory; abandonment only records fixed fatal evidence.
#[must_use = "worker sequence capabilities must be published or explicitly retired"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct WorkerSequenceCapabilitySetV1 {
    capabilities: ManuallyDrop<Option<Vec<[WorkerIcmpSequenceCapabilityV1; 2]>>>,
}

impl WorkerSequenceCapabilitySetV1 {
    pub(crate) fn new(capabilities: Vec<[WorkerIcmpSequenceCapabilityV1; 2]>) -> Self {
        Self {
            capabilities: ManuallyDrop::new(Some(capabilities)),
        }
    }

    pub(crate) fn as_slice(&self) -> &[[WorkerIcmpSequenceCapabilityV1; 2]] {
        self.capabilities.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("publication lost worker sequence capabilities")
        })
    }

    pub(super) fn install_bound_upstream(
        &mut self,
        flow_index: usize,
        worker: WorkerIcmpSequenceCapabilityV1,
    ) -> Result<(), RuntimeFailure> {
        let Some(pair) = self
            .capabilities
            .as_deref_mut()
            .and_then(|capabilities| capabilities.get_mut(flow_index))
        else {
            worker.retire_control_plane();
            return Err(RuntimeFailure::fatal_static(
                "staged handshake referenced an unknown worker sequence slot",
            ));
        };
        let displaced = std::mem::replace(&mut pair[1], worker);
        displaced.retire_control_plane();
        Ok(())
    }

    pub(crate) fn retire_control_plane(mut self) {
        let capabilities = self.capabilities.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("publication sequence capabilities retired twice")
        });
        for pair in capabilities {
            for capability in pair {
                capability.retire_control_plane();
            }
        }
    }
}

impl Drop for WorkerSequenceCapabilitySetV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-staged-worker-sequence-set|drop"]
    fn drop(&mut self) {
        if self.capabilities.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

/// Complete staged handshake publication. Its fields remain private so a
/// caller cannot reorder visibility, payload activation, and worker sequence
/// installation or pair the sequence capability with another flow slot.
#[must_use = "staged matched activation must install its exact worker capability"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct StagedMatchedTxPublicationV1<'transaction> {
    owned: Option<ManuallyDrop<StagedMatchedTxPublicationFieldsV1<'transaction>>>,
}

struct StagedMatchedTxPublicationFieldsV1<'transaction> {
    flow: StagedClientFlowPublicationV1<'transaction>,
    activation: PendingHandshakeActivationV1,
    workers: ManuallyDrop<WorkerSequenceCapabilitySetV1>,
}

/// ACK-gated terminal owner minted only after the exact worker sequence slot
/// has been installed. Visibility and payload activation cannot escape it.
#[must_use = "matched handshake publication must complete after worker ACK"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PendingMatchedTxPublicationV1<'transaction> {
    owned: Option<ManuallyDrop<PendingMatchedTxPublicationFieldsV1<'transaction>>>,
}

struct PendingMatchedTxPublicationFieldsV1<'transaction> {
    flow: Option<StagedClientFlowPublicationV1<'transaction>>,
    activation: Option<PendingHandshakeActivationV1>,
}

impl<'transaction> StagedMatchedTxPublicationV1<'transaction> {
    pub(super) fn new(
        flow: StagedClientFlowPublicationV1<'transaction>,
        activation: PendingHandshakeActivationV1,
        workers: WorkerSequenceCapabilitySetV1,
    ) -> Self {
        Self {
            owned: Some(ManuallyDrop::new(StagedMatchedTxPublicationFieldsV1 {
                flow,
                activation,
                workers: ManuallyDrop::new(workers),
            })),
        }
    }

    /// Projects only the immutable publication input from the exact owned set.
    /// It cannot be paired with another control core or mutated by the caller.
    pub(crate) fn worker_capabilities(&self) -> &[[WorkerIcmpSequenceCapabilityV1; 2]] {
        self.owned
            .as_deref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("staged handshake lost its complete owner")
            })
            .workers
            .as_slice()
    }

    /// Worker command publication has consumed the immutable projection. Move
    /// only the ACK-gated flow/session lifecycle forward and retire every
    /// temporary control-plane capability explicitly.
    pub(crate) fn complete_worker_enqueue(mut self) -> PendingMatchedTxPublicationV1<'transaction> {
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("staged handshake lost its terminal owner")
        }));
        ManuallyDrop::into_inner(owned.workers).retire_control_plane();
        PendingMatchedTxPublicationV1 {
            owned: Some(ManuallyDrop::new(PendingMatchedTxPublicationFieldsV1 {
                flow: Some(owned.flow),
                activation: Some(owned.activation),
            })),
        }
    }
}

impl PendingMatchedTxPublicationV1<'_> {
    pub(crate) fn complete_after_worker_ack(mut self) -> Result<(), RuntimeFailure> {
        let owned = self.owned.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pending matched publication lost exact resources")
        });
        owned
            .flow
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "pending matched publication lost staged visibility",
                )
            })
            .complete_after_worker_ack()
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane handshake visibility publication failed: {error}"
                ))
            })?;
        owned
            .activation
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "pending matched publication lost payload activation",
                )
            })
            .complete_after_worker_ack()
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane handshake payload activation failed after worker ACK: {error:?}"
                ))
            })?;
        drop(ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(
            || {
                fatal_invariant_or_shutdown_static(
                    "completed matched publication lost its retired owner",
                )
            },
        )));
        Ok(())
    }
}

impl Drop for StagedMatchedTxPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|matched-staged-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

impl Drop for PendingMatchedTxPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|matched-pending-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

#[cfg(all(test, miri))]
mod staged_capability_miri_tests {
    use super::{WorkerSequenceCapabilitySetV1, worker_capability_from_directional_owners};
    use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;

    #[test]
    #[doc = "pkthere-miri|Staged handshake capability replacement and normal retirement release every exact Arc owner once|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::session_ownership::staged_capability_miri_tests::staged_handshake_capability_set_replaces_and_retires_exact_owners"]
    fn staged_handshake_capability_set_replaces_and_retires_exact_owners() {
        let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
        let (tx, rx) = arena.directional_owners_for_test();
        let probe = worker_capability_from_directional_owners(&tx, &rx);
        let mut set = WorkerSequenceCapabilitySetV1::new(vec![[
            worker_capability_from_directional_owners(&tx, &rx),
            worker_capability_from_directional_owners(&tx, &rx),
        ]]);
        set.install_bound_upstream(0, worker_capability_from_directional_owners(&tx, &rx))
            .unwrap();
        let before = probe.physical_owner_strong_count_for_test();
        set.retire_control_plane();
        assert_eq!(
            probe.physical_owner_strong_count_for_test() + 2,
            before,
            "normal staged retirement must release both retained worker capabilities",
        );
        let before_rejected = probe.physical_owner_strong_count_for_test();
        let mut empty = WorkerSequenceCapabilitySetV1::new(Vec::new());
        assert!(
            empty
                .install_bound_upstream(1, worker_capability_from_directional_owners(&tx, &rx))
                .is_err()
        );
        assert_eq!(
            probe.physical_owner_strong_count_for_test(),
            before_rejected,
            "rejected capability installation must retire the incoming physical owner",
        );
        empty.retire_control_plane();
        probe.retire_control_plane();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RekeyRequired {
    authority_id: u64,
    pub(super) session_id: SessionId,
}

impl RekeyRequired {
    pub(super) const fn for_authority(authority_id: u64, session_id: SessionId) -> Self {
        Self {
            authority_id,
            session_id,
        }
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl std::fmt::Display for RekeyRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "ICMP session {} exhausted its 16-bit sequence space; rekey required",
            self.session_id.get()
        )
    }
}

impl std::error::Error for RekeyRequired {}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct CompletionCapacityMissV1 {
    session_id: SessionId,
}

impl CompletionCapacityMissV1 {
    pub(super) const fn for_session(session_id: SessionId) -> Self {
        Self { session_id }
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl std::fmt::Display for CompletionCapacityMissV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "ICMP session {} has no free physical completion slot",
            self.session_id.get()
        )
    }
}

impl std::error::Error for CompletionCapacityMissV1 {}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) enum TxSequenceReservationErrorV1 {
    Rekey(RekeyRequired),
    CompletionCapacity(CompletionCapacityMissV1),
}

impl std::fmt::Display for TxSequenceReservationErrorV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rekey(error) => error.fmt(formatter),
            Self::CompletionCapacity(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TxSequenceReservationErrorV1 {}

impl From<RekeyRequired> for TxSequenceReservationErrorV1 {
    fn from(error: RekeyRequired) -> Self {
        Self::Rekey(error)
    }
}

/// Non-cloneable ownership of one allocator exhaustion and the exact
/// direction-local sequence state that produced it.
#[must_use = "sequence exhaustion must enter a rollover transaction"]
pub(crate) struct TxSequenceExhaustionV1<'sequence, 'capability> {
    required: RekeyRequired,
    capability: &'capability WorkerIcmpSequenceCapabilityV1,
    _sequence: std::marker::PhantomData<&'sequence mut ()>,
}

/// Ownership-bearing exhaustion evidence that may cross the worker/control
/// boundary. Its scalar identity is private and cannot be reconstructed by a
/// caller; only the exact published sequence capability can mint or bind it.
#[must_use = "owned sequence exhaustion must enter the control-plane rollover transaction"]
pub(crate) struct OwnedTxSequenceExhaustionV1 {
    required: RekeyRequired,
}

impl WorkerIcmpSequenceCapabilityV1 {
    pub(crate) fn own_tx_exhaustion<'sequence, 'capability>(
        &'capability self,
        required: RekeyRequired,
    ) -> Result<TxSequenceExhaustionV1<'sequence, 'capability>, RekeyRequired> {
        if required.authority_id != self.tx.authority_id {
            return Err(required);
        }
        Ok(TxSequenceExhaustionV1 {
            required,
            capability: self,
            _sequence: std::marker::PhantomData,
        })
    }

    pub(crate) fn own_tx_exhaustion_for_control(
        &self,
        required: RekeyRequired,
    ) -> Result<OwnedTxSequenceExhaustionV1, RekeyRequired> {
        if required.authority_id != self.tx.authority_id {
            return Err(required);
        }
        Ok(OwnedTxSequenceExhaustionV1 { required })
    }
}

impl OwnedTxSequenceExhaustionV1 {
    pub(crate) const fn session_id(&self) -> SessionId {
        self.required.session_id()
    }

    pub(crate) fn bind(
        self,
        capability: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<TxSequenceExhaustionV1<'_, '_>, RekeyRequired> {
        capability.own_tx_exhaustion(self.required)
    }
}

impl TxSequenceExhaustionV1<'_, '_> {
    pub(crate) const fn session_id(&self) -> SessionId {
        self.required.session_id()
    }

    pub(crate) fn activate_next_and_retire(
        self,
        transition: &ClientFlowTransactionV1<'_>,
        transmit: SessionId,
        receive: SessionId,
        receive_admission: SessionAdmissionSnapshot,
    ) -> Result<(), OutboundSessionNotInstalled> {
        let exhausted = self.required.session_id();
        self.capability
            .request_outbound_session_retirement(exhausted);
        validate_installed_outbound_session(self.capability, transmit)?;
        retain_admitted_receive_sessions_on_capability(
            transition,
            self.capability,
            receive_admission,
        );
        activate_receive_session_on_capability(transition, self.capability, receive);
        Ok(())
    }

    pub(crate) fn retire(self) {
        self.capability
            .request_outbound_session_retirement(self.required.session_id());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutboundSessionNotInstalled {
    pub(crate) session_id: SessionId,
}

/// Non-cloneable proof that the exact transmit window selected by a matched
/// handshake is installed and active. The proof is prepared on the cold
/// transition path and consumed before the matching flow snapshot is
/// published, so flow metadata can never name an absent sequence resource.
#[must_use = "prepared transmit activation must be committed before flow publication"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedTxSessionActivationV1<'state> {
    tx_arena: &'state IcmpSequenceTxArenaOwnerV1,
    rx_arena: &'state IcmpSequenceRxArenaOwnerV1,
    generation: u64,
    session: Option<usize>,
    cancel_unpublished: bool,
}

#[must_use = "a bound transmit activation must commit or cancel"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundTxSessionActivationV1<'state, 'transition, 'flow> {
    prepared: PreparedTxSessionActivationV1<'state>,
    transition: &'transition ClientFlowTransactionV1<'flow>,
    receive_session: SessionId,
}

impl std::fmt::Display for OutboundSessionNotInstalled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "ICMP transmit session {} has not been installed",
            self.session_id.get()
        )
    }
}

impl std::error::Error for OutboundSessionNotInstalled {}

/// Sealed result of binding a reserve candidate to bounded physical send
/// storage. A pending result retains the candidate in its flow lifecycle and
/// grants no send authority; control-plane maintenance retries after the
/// preceding physical completion releases its binding lease.
#[must_use = "reserve completion-window preparation must be installed or retried"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum ReserveControlSendPreparationV1 {
    Installed(InstalledReserveSequenceWindowV1),
    CompletionWindowPending,
}

/// Exact sequence-core authority for one reserve-window installation attempt.
/// The lifecycle, arena, and session identity are bound once; preparation then
/// consumes this permit and admits no caller-provided terminal result.
#[must_use = "bound reserve sequence preparation must be consumed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReserveControlSendPreparationV1<'lifecycle, 'arena> {
    lifecycle: &'lifecycle mut super::IcmpSequenceTxLifecycleV1,
    tx_arena: &'arena IcmpSequenceTxArenaOwnerV1,
    session_id: SessionId,
}

/// Causal evidence that the exact reserve-session identity now owns a
/// published physical completion window. Construction is private to the
/// sequence core; flow state can only consume it.
#[must_use = "installed reserve sequence evidence must authorize its exact candidate"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct InstalledReserveSequenceWindowV1 {
    session_id: SessionId,
}

impl InstalledReserveSequenceWindowV1 {
    pub(crate) const fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl super::IcmpSequenceTxLifecycleV1 {
    pub(crate) fn install_control_session(
        &mut self,
        tx_arena: &IcmpSequenceTxArenaOwnerV1,
        prepared: PreparedControlSessionInstallationV1,
    ) -> Result<(), OutboundSessionNotInstalled> {
        self.prepare_control_send_session(tx_arena, prepared.into_session())
    }

    pub(crate) fn retire_control_send_session(
        &mut self,
        tx_arena: &IcmpSequenceTxArenaOwnerV1,
        session_id: SessionId,
    ) {
        if let Some(session) = tx_arena
            .tx
            .transmit_windows
            .iter()
            .find(|session| session.session_id() == Some(session_id))
        {
            session.supersede();
        }
    }

    pub(crate) fn prepare_control_send_session(
        &mut self,
        tx_arena: &IcmpSequenceTxArenaOwnerV1,
        session_id: SessionId,
    ) -> Result<(), OutboundSessionNotInstalled> {
        if tx_arena.tx.transmit_windows.iter().any(|session| {
            session.session_id() == Some(session_id)
                && session.is_published()
                && session.status() == send_completion::TransmitSessionStatus::Active
        }) {
            return Ok(());
        }
        for session in &tx_arena.tx.transmit_windows {
            if session.session_id().is_some()
                && session.status() == send_completion::TransmitSessionStatus::Active
            {
                continue;
            }
            let installed = if session.session_id().is_some() {
                session.prepare_rebind(session_id)
            } else {
                session.bind(session_id)
            };
            if installed.is_err() {
                continue;
            }
            session.publish_activation();
            return Ok(());
        }
        Err(OutboundSessionNotInstalled { session_id })
    }

    pub(crate) fn bind_reserve_control_send_preparation<'lifecycle, 'arena>(
        &'lifecycle mut self,
        tx_arena: &'arena IcmpSequenceTxArenaOwnerV1,
        session_id: SessionId,
    ) -> BoundReserveControlSendPreparationV1<'lifecycle, 'arena> {
        BoundReserveControlSendPreparationV1 {
            lifecycle: self,
            tx_arena,
            session_id,
        }
    }

    fn prepare_tx_session_activation_inner<'arena>(
        &mut self,
        tx_arena: &'arena IcmpSequenceTxArenaOwnerV1,
        rx_arena: &'arena IcmpSequenceRxArenaOwnerV1,
        session_id: SessionId,
    ) -> Result<PreparedTxSessionActivationV1<'arena>, OutboundSessionNotInstalled> {
        let generation = self.state.generation;
        // The lifecycle borrow remains the reset exclusion. These loads only
        // reject a foreign/stale lifecycle before binding any physical window;
        // they cannot replace custody through reset and manager publication.
        if tx_arena.tx.generation.load(Ordering::Acquire) != generation
            || rx_arena.rx.generation.load(Ordering::Acquire) != generation
        {
            return Err(OutboundSessionNotInstalled { session_id });
        }
        let existing = tx_arena.tx.transmit_windows.iter().position(|session| {
            session.session_id() == Some(session_id)
                && session.is_published()
                && session.status() == send_completion::TransmitSessionStatus::Active
        });
        let (session, cancel_unpublished) = if let Some(existing) = existing {
            (existing, false)
        } else {
            let (index, window) = tx_arena
                .tx
                .transmit_windows
                .iter()
                .enumerate()
                .find(|(_, window)| {
                    window.session_id().is_none()
                        || window.status() != send_completion::TransmitSessionStatus::Active
                })
                .ok_or(OutboundSessionNotInstalled { session_id })?;
            let installed = if window.session_id().is_some() {
                window.prepare_rebind(session_id)
            } else {
                window.bind(session_id)
            };
            installed.map_err(|_| OutboundSessionNotInstalled { session_id })?;
            (index, true)
        };
        Ok(PreparedTxSessionActivationV1 {
            tx_arena,
            rx_arena,
            generation,
            session: Some(session),
            cancel_unpublished,
        })
    }

    #[cfg(test)]
    pub(crate) fn prepare_tx_session_activation<'arena>(
        &mut self,
        tx_arena: &'arena IcmpSequenceTxArenaOwnerV1,
        rx_arena: &'arena IcmpSequenceRxArenaOwnerV1,
        session_id: SessionId,
    ) -> Result<PreparedTxSessionActivationV1<'arena>, OutboundSessionNotInstalled> {
        self.prepare_tx_session_activation_inner(tx_arena, rx_arena, session_id)
    }
}

impl BoundReserveControlSendPreparationV1<'_, '_> {
    pub(crate) fn prepare(self) -> ReserveControlSendPreparationV1 {
        match self
            .lifecycle
            .prepare_control_send_session(self.tx_arena, self.session_id)
        {
            Ok(()) => {
                ReserveControlSendPreparationV1::Installed(InstalledReserveSequenceWindowV1 {
                    session_id: self.session_id,
                })
            }
            Err(_) => ReserveControlSendPreparationV1::CompletionWindowPending,
        }
    }
}

impl<'state> PreparedTxSessionActivationV1<'state> {
    pub(crate) fn cancel(mut self) {
        if self.cancel_unpublished
            && let Some(index) = self.session.take()
            && let Some(window) = self.tx_arena.tx.transmit_windows.get(index)
        {
            window.cancel_unpublished();
        }
        self.cancel_unpublished = false;
    }

    /// Commits the physical transmit/receive activation and returns the exact
    /// worker capability that may be moved through worker publication. No
    /// worker-owned capability is borrowed or mutated while control authority is
    /// held.
    fn bind_control_plane_inner<'transition, 'flow>(
        self,
        transition: &'transition ClientFlowTransactionV1<'flow>,
        receive_session: SessionId,
    ) -> BoundTxSessionActivationV1<'state, 'transition, 'flow> {
        BoundTxSessionActivationV1 {
            prepared: self,
            transition,
            receive_session,
        }
    }

    #[cfg(test)]
    pub(crate) fn bind_control_plane<'transition, 'flow>(
        self,
        transition: &'transition ClientFlowTransactionV1<'flow>,
        receive_session: SessionId,
    ) -> BoundTxSessionActivationV1<'state, 'transition, 'flow> {
        self.bind_control_plane_inner(transition, receive_session)
    }
}

impl BoundTxSessionActivationV1<'_, '_, '_> {
    pub(crate) fn commit(
        mut self,
    ) -> Result<WorkerIcmpSequenceCapabilityV1, OutboundSessionNotInstalled> {
        let session_index = self
            .prepared
            .session
            .take()
            .ok_or(OutboundSessionNotInstalled {
                session_id: self.receive_session,
            })?;
        let session = &self.prepared.tx_arena.tx.transmit_windows[session_index];
        let transmit_session = session.session_id().ok_or(OutboundSessionNotInstalled {
            session_id: self.receive_session,
        })?;
        if self.prepared.tx_arena.tx.generation.load(Ordering::Acquire) != self.prepared.generation
            || session.status() != send_completion::TransmitSessionStatus::Active
        {
            return Err(OutboundSessionNotInstalled {
                session_id: transmit_session,
            });
        }
        let capability = worker_capability_from_directional_owners(
            self.prepared.tx_arena,
            self.prepared.rx_arena,
        );
        let receive = self.prepared.rx_arena.worker_shared();
        activate_receive_session(self.transition, &receive, self.receive_session);
        session.publish_activation();
        self.prepared.cancel_unpublished = false;
        Ok(capability)
    }
}

impl Drop for PreparedTxSessionActivationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-session-ownership-preparedtxsessionactivation-drop|drop"]
    fn drop(&mut self) {
        if self.cancel_unpublished {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(12));
        }
    }
}

/// Validates that protocol storage was installed by the cold publication path.
/// The fixed arena is keyed by the exact session identity, so callers do not
/// maintain a second mutable window index that can become stale across
/// control-plane publication.
pub(crate) fn validate_installed_outbound_session(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Result<(), OutboundSessionNotInstalled> {
    let generation = capability.tx.generation.load(Ordering::Acquire);
    let installed = capability.tx.transmit_windows.iter().any(|session| {
        session.session_id() == Some(session_id)
            && session.is_published()
            && session.status() == send_completion::TransmitSessionStatus::Active
    });
    if !installed {
        return Err(OutboundSessionNotInstalled { session_id });
    }
    if generation != capability.tx.generation.load(Ordering::Acquire) {
        return Err(OutboundSessionNotInstalled { session_id });
    }
    Ok(())
}
