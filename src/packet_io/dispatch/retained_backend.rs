//! Retained send accounting consumes the already completed worker-owned backend.
use super::send_outcome::PacketSendEventIdentityV1;
use super::{
    PayloadBackendTerminalV1, PayloadSendFailureV1, PayloadSendResult, RetainedPayloadSendResultV1,
    StableSendPurposeV1,
};
use crate::diagnostics::PacketTraceId;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::{
    Deferred, Submitted,
};
use crate::net::managed_socket::{ManagedPacketBackendCompletionV1, ManagedSendFailureV1};
use crate::net::packet_transaction::{PacketContext, PacketSendAccountingPermitV1};
use crate::net::session::{HandledSendOutcome, PacketSendFinalityV1};

#[must_use]
pub(super) struct RetainedDataPayloadSendOutputV1 {
    pub(super) backend: ManagedPacketBackendCompletionV1,
    pub(super) deferred: Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired>,
    pub(super) submission: Option<ManagedRealtimeSubmissionOutcomeV1>,
}

#[must_use = "the exact backend observation must terminalize packet accounting"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct CompletedRetainedBackendObservationV1<'a, 'state, 'stats> {
    pub(super) runtime: (
        &'a mut PacketContext<'state, 'stats>,
        PacketSendEventIdentityV1,
        &'a socket2::SockAddr,
    ),
    pub(super) trace: Option<PacketTraceId>,
    pub(super) backend: RetainedDataPayloadSendOutputV1,
}

impl CompletedRetainedBackendObservationV1<'_, '_, '_> {
    pub(super) fn terminalize(self) -> Result<PayloadBackendTerminalV1, PayloadSendFailureV1> {
        let Self {
            runtime,
            trace,
            backend,
        } = self;
        let (context, event, destination) = runtime;
        let send_outcome = backend;
        let purpose = StableSendPurposeV1::Sync;
        let RetainedDataPayloadSendOutputV1 {
            backend,
            deferred: deferred_control_result,
            submission,
        } = send_outcome;
        let attempted_at = backend.attempted_at();
        let completed_at = backend.completed_at();
        let syscall_submitted = !matches!(
    submission.as_ref(),
    Some(
        crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Deferred(_)
    )
);
        let association_stale = syscall_submitted
            .then(|| {
                backend
                    .result()
                    .as_ref()
                    .err()
                    .and_then(ManagedSendFailureV1::association_stale)
            })
            .flatten();
        let deferred_control = deferred_control_result.map_err(PayloadSendFailureV1::Rekey)?;
        let deferred_evidence = match submission {
            Some(Deferred(evidence)) => Some(evidence),
            Some(Submitted(evidence)) => {
                evidence.terminalize();
                None
            }
            None => None,
        };
        let (outcome, finality) = if let Some(deferred_evidence) = deferred_evidence {
            (
                HandledSendOutcome::Deferred,
                PacketSendFinalityV1::from_deferred_backend_evidence(deferred_evidence),
            )
        } else {
            let accounting =
                PacketSendAccountingPermitV1::retained_c2u(event, destination, trace, purpose);
            let handled = accounting
                .complete_backend(backend)
                .bind_context(context)
                .terminalize();
            handled.into_parts()
        };
        if let Some(stale) = association_stale {
            return Err(PayloadSendFailureV1::AssociationStale { stale });
        }
        Ok(PayloadBackendTerminalV1 {
            result: PayloadSendResult::Retained(RetainedPayloadSendResultV1 {
                outcome,
                attempted_at,
                completed_at,
                deferred_control,
            }),
            finality,
        })
    }
}
