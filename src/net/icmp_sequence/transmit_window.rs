use super::{
    CompletionCapacityMissV1, DataSequenceEvidenceState, DeferredDataControlOutcome,
    ProductionReservedCompletionV1, RekeyRequired, TransmitSequenceWindow,
    TxSequenceReservationErrorV1, UNPUBLISHED_SEQUENCE, control_sequence, send_completion,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::flow_state::DeferredPeerControl;
use crate::net::framing_shim::SessionId;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::sync::atomic::Ordering;

impl TransmitSequenceWindow {
    #[cfg(test)]
    pub(super) fn allocated(&self) -> u32 {
        self.completion_window.allocated().unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("ICMP transmit allocation state is invalid")
        })
    }

    pub(super) fn status(&self) -> send_completion::TransmitSessionStatus {
        self.completion_window.status().unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "ICMP transmit session has invalid allocation status",
            )
        })
    }

    pub(super) fn publish_activation(&self) {
        self.published.store(true, Ordering::Release);
    }

    pub(super) fn is_published(&self) -> bool {
        self.published.load(Ordering::Acquire)
    }

    pub(super) fn acquire_completion(
        &self,
    ) -> Result<ProductionReservedCompletionV1<'_>, TxSequenceReservationErrorV1> {
        let session_id = self.session_id().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "unbound ICMP transmit session was used for reservation",
            )
        });
        self.completion_window.reserve_slot().map_err(|error| {
            if error == send_completion::SendCompletionError::PhysicalCapacityExhausted {
                TxSequenceReservationErrorV1::CompletionCapacity(
                    CompletionCapacityMissV1::for_session(session_id),
                )
            } else {
                if error.is_internal_invariant() {
                    publish_process_fatal_static("ICMP sequence reservation invariant failed");
                }
                TxSequenceReservationErrorV1::Rekey(RekeyRequired::for_authority(
                    self.authority_id,
                    session_id,
                ))
            }
        })
    }

    pub(super) fn supersede(&self) {
        self.published.store(false, Ordering::Release);
        match self.completion_window.request_superseded() {
            Ok(send_completion::RetirementProgress::Complete) => {}
            Ok(send_completion::RetirementProgress::Draining) => {
                publish_process_fatal_static(
                    "ICMP supersession began before stable send permits drained",
                );
            }
            Err(_) => publish_process_fatal_static("ICMP send-completion supersession failed"),
        }
    }

    pub(super) fn retire(&self) {
        self.published.store(false, Ordering::Release);
        match self.completion_window.request_retired() {
            Ok(send_completion::RetirementProgress::Complete) => {}
            Ok(send_completion::RetirementProgress::Draining) => {
                publish_process_fatal_static(
                    "ICMP retirement began before stable send permits drained",
                );
            }
            Err(_) => publish_process_fatal_static("ICMP send-completion retirement failed"),
        }
    }

    pub(super) fn cancel_unpublished(&self) {
        self.published.store(false, Ordering::Release);
        if self.completion_window.request_retired().is_err() {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(10));
        }
    }

    pub(super) fn publish(&self, sequence: u16) {
        let sequence = u32::from(sequence);
        loop {
            let published = self.latest_published_seq.load(Ordering::Acquire);
            if published != UNPUBLISHED_SEQUENCE && published >= sequence {
                return;
            }
            if self
                .latest_published_seq
                .compare_exchange(published, sequence, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    pub(super) fn latest_published(&self) -> Option<u16> {
        let published = self.latest_published_seq.load(Ordering::Acquire);
        (published != UNPUBLISHED_SEQUENCE).then_some(published as u16)
    }

    pub(super) fn data_evidence(
        &self,
        expected_session_id: SessionId,
        sequence: u16,
    ) -> DataSequenceEvidenceState {
        match self
            .completion_window
            .evidence(expected_session_id, sequence)
        {
            Ok(send_completion::SendCompletionEvidence::Sent) => DataSequenceEvidenceState::Sent,
            Ok(send_completion::SendCompletionEvidence::InFlight) => {
                DataSequenceEvidenceState::InFlight
            }
            Ok(send_completion::SendCompletionEvidence::Unknown) => {
                DataSequenceEvidenceState::Unknown
            }
            Err(error) => {
                if error.is_internal_invariant() {
                    publish_process_fatal_static("ICMP send-completion evidence failed");
                }
                DataSequenceEvidenceState::Unknown
            }
        }
    }

    pub(super) fn defer_control(
        &self,
        expected_session_id: SessionId,
        control: DeferredPeerControl,
    ) -> DeferredDataControlOutcome {
        let Ok(observation) = self.completion_window.bind_control(
            expected_session_id,
            control_sequence(control),
            control,
        ) else {
            return DeferredDataControlOutcome::Rejected;
        };
        match observation.execute() {
            Ok(send_completion::ControlObservation::Deferred) => {
                DeferredDataControlOutcome::Deferred
            }
            Ok(send_completion::ControlObservation::Apply(control)) => {
                DeferredDataControlOutcome::Apply(control)
            }
            Ok(
                send_completion::ControlObservation::Reject(_)
                | send_completion::ControlObservation::Stale
                | send_completion::ControlObservation::Conflict,
            ) => DeferredDataControlOutcome::Rejected,
            Err(error) => {
                if error.is_internal_invariant() {
                    publish_process_fatal_static("ICMP send-completion control observation failed");
                }
                DeferredDataControlOutcome::Rejected
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DataSequenceEvidenceState, DeferredDataControlOutcome, TransmitSequenceWindow};
    use crate::allocation_test_support::count_allocations;
    use crate::flow_state::DeferredPeerControl;
    use crate::net::framing_shim::{SessionActivated, SessionId, SessionKey};
    use crate::net::icmp_sequence::send_completion::OwnedArmSendDispositionV1::Armed;
    use std::time::Instant;

    #[test]
    #[doc = "pkthere-evidence|sequence-observation-binding-finality|SEND-COMPLETION-NO-OVERWRITE-001|production-core|native|net::flow_state::icmp_sequence::transmit_window::tests::normal_sequence_observations_release_binding_before_window_reuse"]
    #[doc = "pkthere-allocation-supplement|sequence-observation-binding-finality"]
    #[doc = "pkthere-miri|Sequence observation terminals release their exact binding before physical window reuse|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::transmit_window::tests::normal_sequence_observations_release_binding_before_window_reuse"]
    fn normal_sequence_observations_release_binding_before_window_reuse() {
        let key = SessionKey::fresh_initial().expect("sequence observation identity");
        let session = key.session_id();
        let foreign = SessionId::new(session.get().wrapping_add(1).max(1))
            .expect("different observation identity");
        let window = TransmitSequenceWindow::new_unbound(7, 2, 8);
        window.bind(session).expect("bind observation window");
        window.publish_activation();
        let reserved = window
            .completion_window
            .reserve_slot()
            .expect("reserve observation slot");
        let sequence = reserved.sequence();
        let Armed(completion) = reserved.arm().expect("arm observation slot") else {
            panic!("fresh observation slot was retired");
        };
        let control = DeferredPeerControl::SessionActivated {
            control: SessionActivated::new(key, sequence),
            observed_at: Instant::now(),
        };
        let (_, allocations) = count_allocations(|| {
            assert_eq!(
                window.data_evidence(session, sequence),
                DataSequenceEvidenceState::InFlight
            );
            assert_eq!(
                window.data_evidence(foreign, sequence),
                DataSequenceEvidenceState::Unknown
            );
            assert_eq!(
                window.defer_control(foreign, control),
                DeferredDataControlOutcome::Rejected
            );
            assert_eq!(
                window.defer_control(session, control),
                DeferredDataControlOutcome::Deferred
            );
        });
        assert_eq!(allocations, 0);
        completion
            .complete_success_for_test()
            .expect("terminalize observed slot");
        window.supersede();
        window
            .prepare_rebind(foreign)
            .expect("every observation released its binding");
    }
}
