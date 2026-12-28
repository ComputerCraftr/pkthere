use super::completion_reply_wait::ReplyWaitRegistrationV1;
#[cfg(test)]
use super::send_completion::SendCompletionState;
use super::send_completion::{
    ControlObservation, ReservedSendCompletionV1, RetirementProgress, SendCompletionControl,
    SendCompletionError, SendCompletionEvidence, SendCompletionStore, SendCompletionStoreFactory,
    SendCompletionV1, TransmitSessionStatus,
};
use super::send_completion_states::{
    BoxedSendCompletionStates, SendAllocationAtomic, SendCompletionAtomic,
};
use super::session_binding::{
    SessionBindingAcquireRequestV1, SessionBindingAtomicV1, SessionBindingCoreV1,
    SessionBindingErrorV1, SessionBindingIncarnationV1, SessionBindingLeaseV1,
    SessionBindingRebindRequestV1, SessionRebindV1,
};
use crate::flow_state::WorkerCommandWakeRegistrationV1;
use crate::net::framing_shim::SessionId;
use crate::runtime_support::publish_process_fatal_static;

#[cfg(all(test, not(loom), not(miri)))]
#[path = "transmit_completion_window/caller_tests.rs"]
mod caller_tests;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "transmit_completion_window/incarnation_loom.rs"]
mod incarnation_loom;

type WindowReservationV1<'a, Atomic, Wide, Store, Control> = ReservedSendCompletionV1<
    'a,
    Atomic,
    Wide,
    Store,
    Control,
    BoxedSendCompletionStates<Atomic, Wide>,
>;
#[path = "transmit_completion_window/observation.rs"]
mod observation;
#[path = "transmit_completion_window/received_activation.rs"]
mod received_activation;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use received_activation::AppliedSessionActivationV1;
pub(super) use received_activation::BoundArmedOutboundDataSequenceV1;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use received_activation::RejectedCompletedControlRequestV1;
pub(crate) use received_activation::{
    BoundReceivedSessionActivationV1, BoundSessionActivationV1, CompletedDeferredPeerControlV1,
    CompletedReceivedSessionActivationV1, ReceivedSessionActivationOutcomeV1,
    SessionActivationSequenceEvidenceV1,
};

/// The completion fact and the control that obtained it cannot be recombined.
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct CompletedControlObservationV1<Control> {
    control: Control,
    sent: bool,
}

#[must_use = "observed completion must be consumed by its exact control continuation"]
enum ObservedControlCompletionV1<Control> {
    Deferred,
    Rejected,
    Completed(CompletedControlObservationV1<Control>),
}

/// Identity, incarnation admission, and completion storage are one physical owner.
/// A session ID may be repeated; only the retained binding excludes physical reuse.
#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
pub(super) struct TransmitCompletionWindowV1<Atomic, Wide, Store, Control> {
    session_id: Wide,
    binding: SessionBindingCoreV1<Wide>,
    completion: SendCompletionV1<Atomic, Wide, Store, Control>,
}

#[must_use = "the bound observation must execute before its incarnation can be reused"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundControlObservationV1<
    'a,
    Atomic,
    Wide: SessionBindingAtomicV1,
    Store,
    Control,
> {
    window: &'a TransmitCompletionWindowV1<Atomic, Wide, Store, Control>,
    binding: Option<SessionBindingLeaseV1<'a, Wide>>,
    sequence: u16,
    control: Control,
}

#[must_use = "the closed completion incarnation must publish its replacement"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PreparedTransmitCompletionRebindV1<
    'a,
    Atomic,
    Wide: SessionBindingAtomicV1,
    Store,
    Control,
> {
    window: &'a TransmitCompletionWindowV1<Atomic, Wide, Store, Control>,
    rebind: SessionRebindV1<'a, Wide>,
    next_session: SessionId,
}

impl<Atomic, Wide, Store, Control> TransmitCompletionWindowV1<Atomic, Wide, Store, Control>
where
    Atomic: SendCompletionAtomic,
    Wide: SendAllocationAtomic + SessionBindingAtomicV1,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
{
    pub(super) fn new_unbound(
        states: BoxedSendCompletionStates<Atomic, Wide>,
        capacity: usize,
    ) -> Self {
        Self {
            session_id: <Wide as SendAllocationAtomic>::new(0),
            binding: SessionBindingCoreV1::new_unbound(),
            completion: SendCompletionV1::with_states(states, capacity),
        }
    }

    pub(super) fn session_id(&self) -> Option<SessionId> {
        SessionId::new(self.session_id.load())
    }

    pub(super) fn binding(&self) -> &SessionBindingCoreV1<Wide> {
        &self.binding
    }

    /// Reacquisition, not a scalar preflight: comparison and retained admission
    /// refer to the same nonwrapping physical incarnation.
    fn bind_captured_incarnation(
        &self,
        incarnation: &SessionBindingIncarnationV1,
    ) -> Option<SessionBindingLeaseV1<'_, Wide>> {
        let binding = SessionBindingAcquireRequestV1 {
            core: &self.binding,
        }
        .acquire()
        .ok()?;
        if !binding.matches_incarnation(incarnation) {
            binding.terminal_release();
            return None;
        }
        Some(binding)
    }

    pub(super) fn register_reply_wait(
        &self,
        request: SessionId,
        response: SessionId,
        sequence: u16,
        target: &WorkerCommandWakeRegistrationV1<'_>,
    ) -> ReplyWaitRegistrationV1 {
        let Ok(binding) = (SessionBindingAcquireRequestV1 {
            core: &self.binding,
        })
        .acquire() else {
            return ReplyWaitRegistrationV1::RecheckTerminal;
        };
        let result = if self
            .session_id()
            .is_some_and(|session| session == request || session == response)
        {
            self.completion.states.register_reply_wait(sequence, target)
        } else {
            ReplyWaitRegistrationV1::RecheckTerminal
        };
        binding.terminal_release();
        result
    }

    #[cfg(test)]
    pub(super) fn state_for_test(
        &self,
        sequence: u16,
    ) -> Result<SendCompletionState, SendCompletionError> {
        self.completion.state_for_test(sequence)
    }

    pub(super) fn bind(&self, session: SessionId) -> Result<(), SessionBindingErrorV1> {
        self.session_id
            .compare_exchange(0, session.get())
            .map_err(|_| SessionBindingErrorV1::Busy)?;
        if let Err(error) = self.binding.install_initial() {
            self.session_id.store(0);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn begin_rebind(
        &self,
        next_session: SessionId,
    ) -> Result<
        PreparedTransmitCompletionRebindV1<'_, Atomic, Wide, Store, Control>,
        SessionBindingErrorV1,
    > {
        let rebind = SessionBindingRebindRequestV1 {
            core: &self.binding,
        }
        .begin()?;
        match self.completion.request_retired() {
            Ok(RetirementProgress::Complete) => {}
            Ok(RetirementProgress::Draining) => {
                publish_process_fatal_static(
                    "ICMP retirement began before stable send permits drained",
                );
            }
            Err(_) => publish_process_fatal_static("ICMP send-completion retirement failed"),
        }
        self.completion
            .reset_retired()
            .map_err(|_| SessionBindingErrorV1::InvalidState)?;
        Ok(PreparedTransmitCompletionRebindV1 {
            window: self,
            rebind,
            next_session,
        })
    }

    pub(super) fn bind_control(
        &self,
        expected_session: SessionId,
        sequence: u16,
        control: Control,
    ) -> Result<BoundControlObservationV1<'_, Atomic, Wide, Store, Control>, SessionBindingErrorV1>
    {
        let binding = SessionBindingAcquireRequestV1 {
            core: &self.binding,
        }
        .acquire()?;
        if self.session_id() != Some(expected_session) {
            binding.terminal_release();
            return Err(SessionBindingErrorV1::InvalidState);
        }
        Ok(BoundControlObservationV1 {
            window: self,
            binding: Some(binding),
            sequence,
            control,
        })
    }

    pub(super) fn evidence(
        &self,
        expected_session: SessionId,
        sequence: u16,
    ) -> Result<SendCompletionEvidence, SendCompletionError> {
        let Ok(binding) = (SessionBindingAcquireRequestV1 {
            core: &self.binding,
        })
        .acquire() else {
            return Ok(SendCompletionEvidence::Unknown);
        };
        let evidence = if self.session_id() == Some(expected_session) {
            self.completion.evidence(sequence)
        } else {
            Ok(SendCompletionEvidence::Unknown)
        };
        binding.terminal_release();
        evidence
    }

    pub(super) fn reserve_slot(
        &self,
    ) -> Result<WindowReservationV1<'_, Atomic, Wide, Store, Control>, SendCompletionError> {
        self.completion.reserve_slot()
    }

    #[cfg(test)]
    pub(super) fn allocated(&self) -> Result<u32, SendCompletionError> {
        self.completion.allocated()
    }

    pub(super) fn status(&self) -> Result<TransmitSessionStatus, SendCompletionError> {
        self.completion.status()
    }

    pub(super) fn request_retired(&self) -> Result<RetirementProgress, SendCompletionError> {
        self.completion.request_retired()
    }

    pub(super) fn request_superseded(&self) -> Result<RetirementProgress, SendCompletionError> {
        self.completion.request_superseded()
    }
}

impl<Atomic, Wide, Store, Control> BoundControlObservationV1<'_, Atomic, Wide, Store, Control>
where
    Atomic: SendCompletionAtomic,
    Wide: SendAllocationAtomic + SessionBindingAtomicV1,
    Store: SendCompletionStore<Control> + SendCompletionStoreFactory,
    Control: SendCompletionControl,
{
    pub(super) fn execute(self) -> Result<ControlObservation<Control>, SendCompletionError> {
        let outcome = self
            .window
            .completion
            .observe_control_sealed(self.sequence, self.control);
        if let Some(binding) = self.binding {
            binding.terminal_release();
        }
        outcome
    }

    /// Preserve the activation policy while retaining one incarnation through
    /// the initial evidence read, any deferred-control CAS, and its terminal fact.
    fn observe_completion(
        self,
    ) -> Result<ObservedControlCompletionV1<Control>, SendCompletionError> {
        let outcome = (|| {
            let evidence = self.window.completion.evidence(self.sequence)?;
            if evidence != SendCompletionEvidence::InFlight {
                return Ok(ObservedControlCompletionV1::Completed(
                    CompletedControlObservationV1 {
                        control: self.control,
                        sent: evidence == SendCompletionEvidence::Sent,
                    },
                ));
            }
            Ok(
                match self
                    .window
                    .completion
                    .observe_control_sealed(self.sequence, self.control)?
                {
                    ControlObservation::Deferred => ObservedControlCompletionV1::Deferred,
                    ControlObservation::Apply(control) => {
                        ObservedControlCompletionV1::Completed(CompletedControlObservationV1 {
                            control,
                            sent: true,
                        })
                    }
                    ControlObservation::Reject(_)
                    | ControlObservation::Stale
                    | ControlObservation::Conflict => ObservedControlCompletionV1::Rejected,
                },
            )
        })();
        self.cancel();
        outcome
    }

    fn cancel(self) {
        if let Some(binding) = self.binding {
            binding.terminal_release();
        }
    }
}

impl<Atomic, Wide, Store, Control>
    PreparedTransmitCompletionRebindV1<'_, Atomic, Wide, Store, Control>
where
    Wide: SendAllocationAtomic + SessionBindingAtomicV1,
{
    pub(super) fn commit(self) -> Result<(), SessionBindingErrorV1> {
        self.window.session_id.store(self.next_session.get());
        self.rebind.commit()
    }
}
