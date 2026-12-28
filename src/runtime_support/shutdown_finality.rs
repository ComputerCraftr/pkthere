use super::ShutdownControllerV1;

/// Non-cloneable authority proving that process shutdown has actually been
/// published. It is the only production source of per-flow shutdown evidence.
#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ProcessShutdownFinalityPermitV1<'shutdown> {
    shutdown: &'shutdown ShutdownControllerV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct FlowShutdownFinalityEvidenceV1<'permit> {
    _permit: std::marker::PhantomData<&'permit mut ()>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct HandshakeShutdownEvidenceV1(());

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct RecoveryShutdownEvidenceV1(());

impl<'shutdown> ProcessShutdownFinalityPermitV1<'shutdown> {
    pub(crate) fn authorize_flow(self) -> FlowShutdownFinalityEvidenceV1<'shutdown> {
        if !self.shutdown.is_requested() {
            super::fatal_invariant_or_shutdown_static(
                "process shutdown finality permit outlived its published cause",
            );
        }
        FlowShutdownFinalityEvidenceV1 {
            _permit: std::marker::PhantomData,
        }
    }
}

impl FlowShutdownFinalityEvidenceV1<'_> {
    pub(crate) fn split(self) -> (HandshakeShutdownEvidenceV1, RecoveryShutdownEvidenceV1) {
        (
            HandshakeShutdownEvidenceV1(()),
            RecoveryShutdownEvidenceV1(()),
        )
    }
}

impl HandshakeShutdownEvidenceV1 {
    pub(crate) const fn consume(self) {}
}

impl RecoveryShutdownEvidenceV1 {
    pub(crate) const fn consume(self) {}
}

impl ShutdownControllerV1 {
    pub(crate) fn process_shutdown_finality_permit(
        &self,
    ) -> Option<ProcessShutdownFinalityPermitV1<'_>> {
        self.is_requested()
            .then_some(ProcessShutdownFinalityPermitV1 { shutdown: self })
    }
}

/// Exact weakened control: removes only the production requirement that a
/// shutdown publication precede lifecycle-finality evidence.
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn weakened_flow_shutdown_evidence_without_publication_for_test()
-> FlowShutdownFinalityEvidenceV1<'static> {
    FlowShutdownFinalityEvidenceV1 {
        _permit: std::marker::PhantomData,
    }
}

/// Loom-only causal input for schedules whose subject is a downstream
/// production lifecycle core. Shutdown publication ordering has its own Loom
/// suite and the exact weakened control above.
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) fn modeled_recovery_shutdown_evidence_after_publication_for_test()
-> RecoveryShutdownEvidenceV1 {
    RecoveryShutdownEvidenceV1(())
}
