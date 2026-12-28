use super::{BoundControlObservationV1, ObservedControlCompletionV1};
use crate::authority::tags::ProtocolTransmit;
use crate::authority::{AuthorityAtomic, ThreadOwned};
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, sequence_emergency_failure_code};
use crate::control_plane::{DeferredCompletionRequestSinkV1, DeferredUpstreamControlRequestV1};
use crate::flow_state::recovery_core::RecoveryRecognitionTransitionV1;
use crate::flow_state::send_transaction_core::sync_payload::BoundActivationResetV1;
use crate::flow_state::{
    DeferredPeerControl, FlowOwnershipIdV1, FlowRuntimeStateV1, ReplyIdHandshakeInvariantError,
};
#[cfg(test)]
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::{ResetRequired, SessionActivated};
use crate::net::icmp_sequence::ArmedOutboundDataSequenceV1;
#[cfg(test)]
use crate::net::icmp_sequence::DataSequenceEvidenceState::Sent;
use crate::net::icmp_sequence::TransmitSequenceWindow;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::send_completion::CompletionDisposition;
use crate::net::icmp_sequence::send_completion::CompletionDisposition::{Apply, Reject};
use crate::net::icmp_sequence::send_completion_permits::BoundArmedSendCompletionV1;
use crate::net::icmp_sequence::send_completion_store::ProductionDeferredStore;
#[cfg(test)]
use crate::net::icmp_sequence::session_binding::SessionBindingErrorV1;
use crate::net::icmp_sequence::session_binding::{
    ProductionSessionBindingAtomic, SessionBindingIncarnationV1, SessionBindingLeaseV1,
};
use crate::net::icmp_sequence::state::PhysicalArenaId;
use crate::net::icmp_sequence::{OutboundDataSendCompletionV1, RekeyRequired};
use crate::net::packet_transaction::AuthorizedActivationPacketV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use std::mem::ManuallyDrop;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::time::Instant;

/// Sequence-owner-derived observation bound to one exact activation packet.
///
/// The terminal fact is deliberately kept opaque outside the flow-state
/// authority domain. Callers can move this evidence, but cannot split a
/// caller-selectable success bit away from the packet identity that proved it.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct SessionActivationSequenceEvidenceV1 {
    source: ActivationEvidenceSourceV1,
}

enum ActivationEvidenceSourceV1 {
    Captured(CompletedReceivedSessionActivationV1),
    #[cfg(test)]
    Unbound {
        activated: SessionActivated,
        observed_at: Instant,
        sent: bool,
    },
}

impl SessionActivationSequenceEvidenceV1 {
    pub(crate) fn from_received_completion(
        completed: CompletedReceivedSessionActivationV1,
    ) -> Self {
        Self {
            source: ActivationEvidenceSourceV1::Captured(completed),
        }
    }

    pub(crate) fn bind_to_flow<'flow, 'reset>(
        self,
        state: &'flow FlowRuntimeStateV1,
        sequence: &'flow WorkerIcmpSequenceCapabilityV1,
        retirement: BoundActivationResetV1<'reset>,
    ) -> Result<BoundSessionActivationV1<'flow, 'reset>, RuntimeFailure> {
        if !retirement.matches_flow(state) {
            return Err(RuntimeFailure::fatal_static(
                "activation reset target belongs to another flow",
            ));
        }
        Ok(BoundSessionActivationV1 {
            owned: Some(ManuallyDrop::new(BoundSessionActivationFieldsV1 {
                pool: ActivationPoolApplicationV1::bind(self, state, sequence),
                retirement,
            })),
        })
    }

    #[cfg(test)]
    pub(crate) fn apply_to_flow_for_test(
        self,
        state: &FlowRuntimeStateV1,
        sequence: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<bool, ReplyIdHandshakeInvariantError> {
        let application = ActivationPoolApplicationV1::bind(self, state, sequence);
        let result = application.execute().map(|outcome| outcome.confirmed);
        application.finish();
        result
    }

    #[cfg(test)]
    fn into_test_facts(self) -> (SessionActivated, Instant, bool) {
        match self.source {
            ActivationEvidenceSourceV1::Captured(completed) => {
                (completed.activated, completed.observed_at, completed.sent)
            }
            ActivationEvidenceSourceV1::Unbound {
                activated,
                observed_at,
                sent,
            } => (activated, observed_at, sent),
        }
    }
    #[cfg(test)]
    pub(crate) fn without_received_incarnation_for_test(self) -> Self {
        let (activated, observed_at, sent) = self.into_test_facts();
        Self {
            source: ActivationEvidenceSourceV1::Unbound {
                activated,
                observed_at,
                sent,
            },
        }
    }

    /// Exact negative control: erase only the physical-arena distinction
    /// while retaining the logical owner and window-incarnation checks.
    #[cfg(test)]
    pub(crate) fn without_physical_arena_check_for_test(
        mut self,
        replacement: &WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        match &mut self.source {
            ActivationEvidenceSourceV1::Captured(completed) => {
                completed.incarnation.physical_arena = replacement.tx().physical_identity;
            }
            ActivationEvidenceSourceV1::Unbound { .. } => {
                panic!("physical arena negative control requires captured evidence")
            }
        }
        self
    }
    #[cfg(test)]
    pub(crate) fn from_sequence_for_test(
        sequence: &WorkerIcmpSequenceCapabilityV1,
        activated: SessionActivated,
        observed_at: Instant,
    ) -> Self {
        let sent = sequence.outbound_data_evidence(
            activated.session_key().session_id(),
            activated.accepted_sequence(),
        ) == Sent;
        Self {
            source: ActivationEvidenceSourceV1::Unbound {
                activated,
                observed_at,
                sent,
            },
        }
    }
    #[cfg(test)]
    pub(crate) const fn from_sent_for_test(
        activated: SessionActivated,
        observed_at: Instant,
    ) -> Self {
        Self {
            source: ActivationEvidenceSourceV1::Unbound {
                activated,
                observed_at,
                sent: true,
            },
        }
    }
    #[cfg(test)]
    pub(crate) fn assert_session_identity_for_test(self, expected: SessionActivated) {
        let (observed, _, _) = self.into_test_facts();
        assert_eq!(observed.session_key(), expected.session_key());
        assert_eq!(observed.accepted_sequence(), expected.accepted_sequence());
    }
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn into_verified_activation_for_test(
        self,
    ) -> Result<SessionActivated, ReplyIdHandshakeInvariantError> {
        let (activated, _, sent) = self.into_test_facts();
        if sent {
            Ok(activated)
        } else {
            Err(ReplyIdHandshakeInvariantError)
        }
    }
}

/// The entry consumes opaque evidence into this exact pool/sequence operation.
/// Its fields and executor are private; no caller can re-pair terminal facts.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct ActivationPoolApplicationV1<'a> {
    evidence: ActivationEvidenceSourceV1,
    application: Option<BoundActivationApplicationV1<'a>>,
    state: &'a FlowRuntimeStateV1,
}

/// This outcome never escapes the exact activation/reset operation.
#[must_use = "activation-pool outcome must drive exact completion finality"]
struct ActivationPoolOutcomeV1 {
    confirmed: bool,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundSessionActivationV1<'flow, 'reset> {
    owned: Option<ManuallyDrop<BoundSessionActivationFieldsV1<'flow, 'reset>>>,
}

struct BoundSessionActivationFieldsV1<'flow, 'reset> {
    pool: ActivationPoolApplicationV1<'flow>,
    retirement: BoundActivationResetV1<'reset>,
}

/// Pool mutation is complete, but its exact incarnation remains held through
/// publication to the already-bound reset lane. Neither result nor lease escapes.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct AppliedSessionActivationV1<'flow, 'reset> {
    owned: Option<ManuallyDrop<AppliedSessionActivationFieldsV1<'flow, 'reset>>>,
}

/// Exact negative-control state: pool application completed, but the reset
/// interval was deliberately released before reset publication. Only the
/// registered weakened control constructs this consuming state.
#[cfg(test)]
#[must_use = "weakened applied activation must publish or retain its exact owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct AppliedSessionActivationWithoutResetIntervalV1<'flow, 'reset> {
    applied: AppliedSessionActivationV1<'flow, 'reset>,
}

struct AppliedSessionActivationFieldsV1<'flow, 'reset> {
    activation: BoundSessionActivationFieldsV1<'flow, 'reset>,
    result: Result<ActivationPoolOutcomeV1, ReplyIdHandshakeInvariantError>,
}

impl BoundSessionActivationV1<'_, '_> {
    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        self.apply_pool().finish()
    }
}

impl<'flow, 'reset> BoundSessionActivationV1<'flow, 'reset> {
    fn apply_pool(mut self) -> AppliedSessionActivationV1<'flow, 'reset> {
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound activation lost its whole terminal owner")
        }));
        let result = owned.pool.execute();
        AppliedSessionActivationV1 {
            owned: Some(ManuallyDrop::new(AppliedSessionActivationFieldsV1 {
                activation: owned,
                result,
            })),
        }
    }

    #[cfg(test)]
    pub(crate) fn pause_after_pool_for_test(self) -> AppliedSessionActivationV1<'flow, 'reset> {
        self.apply_pool()
    }
}

impl<'flow, 'reset> AppliedSessionActivationV1<'flow, 'reset> {
    fn finish(mut self) -> Result<(), RuntimeFailure> {
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("applied activation lost its whole terminal owner")
        }));
        let result = match owned.result {
            Ok(outcome) if outcome.confirmed => owned.activation.retirement.finish(),
            Ok(_) => Ok(()),
            Err(_) => Err(RuntimeFailure::fatal_static(
                "bound activation pool completion failed",
            )),
        };
        // This release must follow actual reset publication, even when that
        // publication fails. Early return must not strand a normal reader.
        owned.activation.pool.finish();
        result
    }

    #[cfg(test)]
    pub(crate) fn finish_for_test(self) -> Result<(), RuntimeFailure> {
        self.finish()
    }

    #[cfg(test)]
    pub(crate) fn release_reset_interval_for_negative_control(
        self,
    ) -> AppliedSessionActivationWithoutResetIntervalV1<'flow, 'reset> {
        let mut applied = self;
        let owned = applied
            .owned
            .as_deref_mut()
            .expect("applied activation owner");
        if let Some(application) = owned.activation.pool.application.take() {
            application.finish();
        }
        AppliedSessionActivationWithoutResetIntervalV1 { applied }
    }
}

#[cfg(test)]
impl AppliedSessionActivationWithoutResetIntervalV1<'_, '_> {
    pub(crate) fn finish(self) -> Result<(), RuntimeFailure> {
        self.applied.finish()
    }
}

impl Drop for AppliedSessionActivationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-applied-session-activation|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(32));
        }
    }
}

impl Drop for BoundSessionActivationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-bound-session-activation|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(32));
        }
    }
}

#[cfg(test)]
impl FlowRuntimeStateV1 {
    pub(crate) fn assert_activation_unconfirmed_for_test(&self) {
        let sessions =
            lock_authority_or_shutdown(&self.session_pool_tx, "activation test observation");
        assert!(!sessions.recovery.upstream_activation_confirmed);
        sessions.terminal_release();
    }
}

impl<'a> ActivationPoolApplicationV1<'a> {
    fn bind(
        evidence: SessionActivationSequenceEvidenceV1,
        state: &'a FlowRuntimeStateV1,
        sequence: &'a WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        let application = match &evidence.source {
            ActivationEvidenceSourceV1::Captured(completed) => {
                completed.bind_to_flow(sequence, state)
            }
            #[cfg(test)]
            ActivationEvidenceSourceV1::Unbound { .. } => None,
        };
        Self {
            evidence: evidence.source,
            application,
            state,
        }
    }

    fn execute(&self) -> Result<ActivationPoolOutcomeV1, ReplyIdHandshakeInvariantError> {
        let state = self.state;
        let application = &self.application;
        let (activated, observed_at, sent) = match &self.evidence {
            ActivationEvidenceSourceV1::Captured(completed) => {
                if application.is_none() {
                    return Ok(ActivationPoolOutcomeV1 { confirmed: false });
                }
                (completed.activated, completed.observed_at, completed.sent)
            }
            #[cfg(test)]
            ActivationEvidenceSourceV1::Unbound {
                activated,
                observed_at,
                sent,
            } => (*activated, *observed_at, *sent),
        };
        let mut sessions =
            lock_authority_or_shutdown(&state.session_pool_tx, "transmit session pool");
        let mut terminal_recovery_payload = None;
        let result = 'resolved: {
            // Check while holding the actual pool owner, not before a possible
            // same-key pool replacement. Keep the binding through mutation.
            if application
                .as_ref()
                .is_some_and(|application| !application.is_current())
            {
                break 'resolved Ok(false);
            }
            if sessions.pool.upstream_active_key != Some(activated.session_key()) {
                break 'resolved Ok(false);
            }
            let session = activated.session_key().session_id();
            let recovery_expired = match sessions.recovery.upstream_recovery_payload.as_ref() {
                Some(recovery) => {
                    recovery.session == session
                        && recovery
                            .absolute_deadline()
                            .is_some_and(|deadline| observed_at >= deadline)
                }
                None => false,
            };
            if recovery_expired {
                break 'resolved Ok(false);
            }
            if sent {
                sessions.recovery.upstream_activation_confirmed = true;
                sessions.recovery.upstream_same_generation_fallback = None;
                if let Some(mut recovery) = sessions.recovery.upstream_recovery_payload.take() {
                    if recovery.session != session {
                        sessions.recovery.upstream_recovery_payload = Some(recovery);
                        break 'resolved Ok(true);
                    }
                    let Some(send) = recovery.send.take() else {
                        break 'resolved Err(ReplyIdHandshakeInvariantError);
                    };
                    let transition = match send.observe_actual_activation(activated) {
                        Ok(transition) => transition,
                        Err(error) => break 'resolved Err(error),
                    };
                    match transition {
                        RecoveryRecognitionTransitionV1::Finished(payload) => {
                            terminal_recovery_payload = Some(payload.finish());
                        }
                        RecoveryRecognitionTransitionV1::Retained(core) => {
                            recovery.send = Some(core);
                            sessions.recovery.upstream_recovery_payload = Some(recovery);
                        }
                    }
                }
                break 'resolved Ok(true);
            }
            Ok(false)
        };
        sessions.terminal_release();
        if let Some(payload) = terminal_recovery_payload {
            payload.finish_terminal();
        }
        result.map(|confirmed| ActivationPoolOutcomeV1 { confirmed })
    }

    fn finish(self) {
        if let Some(application) = self.application {
            application.finish();
        }
    }
}

type BoundProductionObservationV1<'a> = BoundControlObservationV1<
    'a,
    AuthorityAtomic<ProtocolTransmit, AtomicU32>,
    AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    ProductionDeferredStore,
    DeferredPeerControl,
>;

/// Only the still-authorized receive owner can bind this worker-local operation.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReceivedSessionActivationV1<'a> {
    observation: ThreadOwned<ProtocolTransmit, Option<BoundProductionObservationV1<'a>>>,
    incarnation: Option<ReceivedActivationIncarnationV1>,
}

#[must_use]
pub(crate) enum ReceivedSessionActivationOutcomeV1 {
    Deferred,
    Rejected,
    Completed(CompletedReceivedSessionActivationV1),
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct CompletedReceivedSessionActivationV1 {
    activated: SessionActivated,
    observed_at: Instant,
    sent: bool,
    incarnation: ReceivedActivationIncarnationV1,
}

/// The actual send terminal, not a worker direction flag, minted this control
/// and (for activation) its still-bound completion incarnation together.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct CompletedDeferredPeerControlV1 {
    kind: CompletedDeferredControlKindV1,
}

enum CompletedDeferredControlKindV1 {
    Activation(CompletedReceivedSessionActivationV1),
    Reset {
        control: ResetRequired,
        observed_at: Instant,
    },
}

/// Only a failed request conversion creates this complete rejected owner.
#[must_use = "rejected completed control must consume its failed conversion terminal"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RejectedCompletedControlRequestV1 {
    completed: Option<CompletedDeferredPeerControlV1>,
}

impl RejectedCompletedControlRequestV1 {
    pub(crate) fn terminalize(mut self) -> RuntimeFailure {
        // The incarnation is an inert captured identity, not a held binding.
        // A failed conversion invalidates this control observation; it must
        // never be applied later or turned back into caller-selected facts.
        let _cancelled_observation = self.completed.take();
        RuntimeFailure::fatal_static("completed upstream control lost its send-route authority")
    }
}

impl Drop for RejectedCompletedControlRequestV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-rejected-completed-control-request|drop"]
    fn drop(&mut self) {
        if self.completed.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(32));
        }
    }
}

impl CompletedDeferredPeerControlV1 {
    pub(crate) fn into_request(
        self,
        sink: DeferredCompletionRequestSinkV1<'_>,
    ) -> Result<DeferredUpstreamControlRequestV1, RejectedCompletedControlRequestV1> {
        match self.kind {
            CompletedDeferredControlKindV1::Activation(completed) => Ok(sink.activation(completed)),
            CompletedDeferredControlKindV1::Reset {
                control,
                observed_at,
            } => match sink.reset(control, observed_at) {
                Ok(request) => Ok(request),
                Err(_) => Err(RejectedCompletedControlRequestV1 {
                    completed: Some(self),
                }),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn control(&self) -> DeferredPeerControl {
        match &self.kind {
            CompletedDeferredControlKindV1::Activation(completed) => {
                DeferredPeerControl::SessionActivated {
                    control: completed.activated,
                    observed_at: completed.observed_at,
                }
            }
            CompletedDeferredControlKindV1::Reset {
                control,
                observed_at,
            } => DeferredPeerControl::ResetRequired {
                control: *control,
                observed_at: *observed_at,
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn into_activation(self) -> Option<CompletedReceivedSessionActivationV1> {
        match self.kind {
            CompletedDeferredControlKindV1::Activation(completed) => Some(completed),
            CompletedDeferredControlKindV1::Reset { .. } => None,
        }
    }

    #[cfg(test)]
    pub(in crate::net::flow_state::icmp_sequence) fn into_control_for_test(
        self,
    ) -> DeferredPeerControl {
        self.control()
    }
}

impl ArmedOutboundDataSequenceV1<'_> {
    fn bind_completed_control(
        &self,
        control: DeferredPeerControl,
    ) -> CompletedDeferredPeerControlV1 {
        let kind = match control {
            DeferredPeerControl::SessionActivated {
                control: activated,
                observed_at,
            } => {
                if activated.accepted_sequence() != self.sequence {
                    fatal_invariant_or_shutdown_static(
                        "completed activation does not match its armed sequence",
                    );
                }
                let binding = self.binding.as_deref().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("completed activation lost armed binding");
                });
                if !binding.is_current()
                    || self.session.session_id() != Some(activated.session_key().session_id())
                    || !self
                        .arena
                        .transmit_windows
                        .get(self.window_index)
                        .is_some_and(|window| ptr::eq(window, self.session))
                {
                    fatal_invariant_or_shutdown_static(
                        "completed activation lost physical incarnation",
                    );
                }
                CompletedDeferredControlKindV1::Activation(CompletedReceivedSessionActivationV1 {
                    activated,
                    observed_at,
                    sent: true,
                    incarnation: ReceivedActivationIncarnationV1 {
                        flow: self.arena.flow_owner,
                        arena: self.arena.authority_id,
                        physical_arena: self.arena.physical_identity,
                        window: self.window_index,
                        binding: binding.incarnation(),
                    },
                })
            }
            DeferredPeerControl::ResetRequired {
                control,
                observed_at,
            } => CompletedDeferredControlKindV1::Reset {
                control,
                observed_at,
            },
        };
        CompletedDeferredPeerControlV1 { kind }
    }
}

/// Exact packet sequence owner after it has been bound to backend causal
/// evidence by a pre-bound socket/sequence operation.
#[must_use = "a bound outbound sequence completion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state::icmp_sequence) struct BoundArmedOutboundDataSequenceV1<'session> {
    armed: ArmedOutboundDataSequenceV1<'session>,
    completion: OutboundDataSendCompletionV1,
}

impl<'session> BoundArmedOutboundDataSequenceV1<'session> {
    pub(in crate::net::flow_state::icmp_sequence) const fn bind(
        armed: ArmedOutboundDataSequenceV1<'session>,
        completion: OutboundDataSendCompletionV1,
    ) -> Self {
        Self { armed, completion }
    }

    pub(in crate::net::flow_state::icmp_sequence) fn terminalize(
        mut self,
    ) -> Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired> {
        let _authority = self.armed.authority.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "armed ICMP data completion lost its protocol authority",
            )
        });
        let binding_is_current = self
            .armed
            .binding
            .as_deref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "armed ICMP data completion lost its session binding",
                )
            })
            .is_current();
        if !binding_is_current {
            return Err(RekeyRequired::for_authority(
                self.armed.session.authority_id,
                self.armed.session.session_id().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "armed ICMP data completion lost its session identity",
                    )
                }),
            ));
        }
        let session_id = self.armed.session.session_id().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "armed ICMP data completion lost its session identity",
            )
        });
        let disposition =
            ManuallyDrop::into_inner(self.armed.completion.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "armed ICMP data completion lost its exact completion permit",
                )
            }));
        let disposition = BoundArmedSendCompletionV1 {
            armed: disposition,
            completion: self.completion,
        }
        .terminalize()
        .map(|disposition| match disposition {
            Apply(control) => Some(self.armed.bind_completed_control(control)),
            CompletionDisposition::None | Reject(_) => None,
        });
        let terminal = disposition
            .map_err(|_| RekeyRequired::for_authority(self.armed.session.authority_id, session_id));
        // Completion has consumed the exact slot permit. Normal terminalization
        // now releases the exact session reader and protocol authority; armed
        // Drop retains both on unwind.
        let binding = ManuallyDrop::into_inner(self.armed.binding.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "armed ICMP data completion lost its session binding",
            )
        }));
        binding.terminal_release();
        let authority =
            ManuallyDrop::into_inner(self.armed.authority.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "armed ICMP data completion lost its protocol authority",
                )
            }));
        authority.terminal_release();
        terminal
    }
}

/// Stable directional arena identity plus its exact physical-window binding.
/// The owning control lane retains the arena; this value retains no reader.
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct ReceivedActivationIncarnationV1 {
    flow: FlowOwnershipIdV1,
    arena: u64,
    physical_arena: PhysicalArenaId,
    window: usize,
    binding: SessionBindingIncarnationV1,
}

pub(super) fn same_physical_arena_v1(captured: PhysicalArenaId, current: PhysicalArenaId) -> bool {
    captured == current
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundActivationApplicationV1<'a> {
    window: &'a TransmitSequenceWindow,
    binding: SessionBindingLeaseV1<'a, ProductionSessionBindingAtomic>,
}

impl BoundActivationApplicationV1<'_> {
    fn is_current(&self) -> bool {
        self.binding.is_current() && self.window.is_published()
    }

    fn finish(self) {
        self.binding.terminal_release();
    }
}

impl WorkerIcmpSequenceCapabilityV1 {
    #[cfg(test)]
    pub(crate) fn try_rebind_exact_activation_window_for_test(&self, session: SessionId) -> bool {
        let window = self
            .tx()
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session))
            .expect("actual activation window");
        match window.completion_window.begin_rebind(session) {
            Ok(rebind) => {
                rebind.commit().expect("actual completion successor commit");
                let successor = window
                    .completion_window
                    .reserve_slot()
                    .expect("actual successor reservation");
                assert_eq!(successor.sequence(), 0);
                successor
                    .cancel()
                    .expect("actual successor reservation terminal");
                true
            }
            Err(SessionBindingErrorV1::Busy) => false,
            Err(error) => panic!("unexpected exact-window rebind: {error:?}"),
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_activation_binding_retained_for_test(&self, session: SessionId) {
        let window = self
            .tx()
            .transmit_windows
            .iter()
            .find(|window| window.session_id() == Some(session))
            .expect("actual activation window");
        assert!(matches!(
            window.completion_window.binding.begin_rebind(),
            Err(SessionBindingErrorV1::Busy)
        ));
    }

    pub(in crate::net) fn bind_received_activation(
        &self,
        packet: AuthorizedActivationPacketV1<'_, '_, '_>,
    ) -> Result<BoundReceivedSessionActivationV1<'_>, ReplyIdHandshakeInvariantError> {
        let control = packet.control();
        let DeferredPeerControl::SessionActivated {
            control: activated, ..
        } = control
        else {
            fatal_invariant_or_shutdown_static(
                "authorized activation packet changed classification",
            );
        };
        let bound = if packet.matches_completion_owner(self.tx().flow_owner) {
            self.tx()
                .transmit_windows
                .iter()
                .enumerate()
                .find(|(_, window)| {
                    window.session_id() == Some(activated.session_key().session_id())
                        && window.is_published()
                })
                .and_then(|(index, window)| {
                    window
                        .completion_window
                        .bind_control(
                            activated.session_key().session_id(),
                            activated.accepted_sequence(),
                            control,
                        )
                        .ok()
                        .map(|observation| {
                            let binding = observation.binding.as_ref().unwrap_or_else(|| {
                                fatal_invariant_or_shutdown_static(
                                    "activation capture lost binding",
                                );
                            });
                            let incarnation = ReceivedActivationIncarnationV1 {
                                flow: self.tx().flow_owner,
                                arena: self.tx().authority_id,
                                physical_arena: self.tx().physical_identity,
                                window: index,
                                binding: binding.incarnation(),
                            };
                            (observation, incarnation)
                        })
                })
        } else {
            None
        };
        if let Err(error) = packet.finish() {
            if let Some((observation, _)) = bound {
                observation.cancel();
            }
            return Err(error);
        }
        let (observation, incarnation) = match bound {
            Some((observation, incarnation)) => (Some(observation), Some(incarnation)),
            None => (None, None),
        };
        Ok(BoundReceivedSessionActivationV1 {
            observation: ThreadOwned::new(observation),
            incarnation,
        })
    }
}

impl BoundReceivedSessionActivationV1<'_> {
    pub(crate) fn execute(self) -> Result<ReceivedSessionActivationOutcomeV1, RuntimeFailure> {
        let Some(observation) = self.observation.into_inner() else {
            return Ok(ReceivedSessionActivationOutcomeV1::Rejected);
        };
        let incarnation = self.incarnation.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("activation observation lost incarnation");
        });
        let outcome = observation.observe_completion().map_err(|_| {
            RuntimeFailure::fatal_static("bound activation completion observation failed")
        })?;
        Ok(match outcome {
            ObservedControlCompletionV1::Deferred => ReceivedSessionActivationOutcomeV1::Deferred,
            ObservedControlCompletionV1::Rejected => ReceivedSessionActivationOutcomeV1::Rejected,
            ObservedControlCompletionV1::Completed(evidence) => match evidence.control {
                DeferredPeerControl::SessionActivated {
                    control,
                    observed_at,
                } => ReceivedSessionActivationOutcomeV1::Completed(
                    CompletedReceivedSessionActivationV1 {
                        activated: control,
                        observed_at,
                        sent: evidence.sent,
                        incarnation,
                    },
                ),
                DeferredPeerControl::ResetRequired { .. } => {
                    return Err(RuntimeFailure::fatal_static(
                        "activation observer received a different deferred control owner",
                    ));
                }
            },
        })
    }
}

impl CompletedReceivedSessionActivationV1 {
    fn bind_to_flow<'a>(
        &self,
        sequence: &'a WorkerIcmpSequenceCapabilityV1,
        flow: &FlowRuntimeStateV1,
    ) -> Option<BoundActivationApplicationV1<'a>> {
        let arena = sequence.tx();
        if self.incarnation.flow != flow.ownership_id()
            || self.incarnation.flow != arena.flow_owner
            || self.incarnation.arena != arena.authority_id
            || !same_physical_arena_v1(self.incarnation.physical_arena, arena.physical_identity)
        {
            return None;
        }
        let window = arena.transmit_windows.get(self.incarnation.window)?;
        let binding = window
            .completion_window
            .bind_captured_incarnation(&self.incarnation.binding)?;
        if window.session_id() != Some(self.activated.session_key().session_id())
            || !window.is_published()
        {
            binding.terminal_release();
            return None;
        }
        Some(BoundActivationApplicationV1 { window, binding })
    }

    #[cfg(test)]
    pub(crate) fn activated(&self) -> SessionActivated {
        self.activated
    }
    #[cfg(test)]
    pub(crate) fn was_sent(&self) -> bool {
        self.sent
    }
}
