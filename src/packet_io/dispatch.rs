use super::{
    ControlFrameAccountingV1, RetainedPreparedControlProtocolV1, RetainedPreparedDataProtocolV1,
};
use super::{PacketContext, WorkerSendCapabilityV1};
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::control_plane::DeferredUpstreamControlRequestV1;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::TxRolloverRequestV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerSyncSendTaskV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::RelayReplyRejectionV1;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::CompletionCapacityMissV1;
use crate::net::icmp_sequence::OutboundDataSendIdentityV1;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::outbound_session_rekey_requirement;
use crate::net::icmp_sequence::take_rekey_required;
use crate::net::managed_socket::AssociationStale;
use crate::net::managed_socket::ManagedSendFailureV1;
use crate::net::managed_socket::ManagedSendFailureV1::AssociationStale as ManagedSendFailureV1AssociationStale;
use crate::net::managed_socket::ManagedSendFailureV1::Io;
use crate::net::managed_socket::ManagedSendFailureV1::RealtimeWindowClosed;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerBeginV1::Published;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerBeginV1::Rejected;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerTransitionV1;
use crate::net::packet_transaction::client_process_outbound::try_build_control_proxy;
use crate::net::payload::BufferedPayload;
use crate::net::payload::ControlPacketProxyV1;
use crate::net::payload::reply_id_negotiation_for_c2u;
use crate::net::session::HandledSendOutcome;
use crate::net::session::PacketSendFinalityV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use std::io;
use std::time::Instant;

mod custody_iteration;
mod packet_finality;
mod persistent_control;
mod persistent_finality;
mod persistent_sync;
mod prepared_custody;
mod sync_custody;
pub(in crate::net::packet_transaction) use custody_iteration::SyncIterationServiceV1;
pub(in crate::net::packet_transaction) use persistent_control::PersistentControlSendV1;
pub(in crate::net::packet_transaction) use persistent_finality::PersistentSyncBackendCompletionV1;
pub(in crate::net::packet_transaction) use persistent_sync::PersistentPreparationResourcesV1;
pub(in crate::net::packet_transaction) use prepared_custody::PersistentSyncSendV1;
pub(crate) use sync_custody::SyncCustodyBootstrapV1;
pub(crate) use sync_custody::sync_custody_workspace_bytes_v1;
pub(in crate::net::packet_transaction) use sync_custody::{
    IdleSyncCustodyV1, PersistentSyncTerminalV1, SyncWorkerCustodyV1,
};
mod route;
pub(in crate::net::packet_transaction) use packet_finality::finality::{
    BoundActivatedDispatchV1, BoundClientDispatchFinalityV1, C2uDispatchTerminalV1,
};
pub(crate) use packet_finality::{PacketBackendSendInputsV1, PreparedPacketBackendSendV1};
pub(crate) use route::outbound_upstream_session_id;
pub(crate) use route::{UserPayloadRoute, record_user_payload_route};

#[derive(Debug)]
#[must_use = "payload send failure carries terminal ownership evidence"]
pub(crate) enum PayloadSendFailureV1 {
    Io(io::Error),
    Runtime(RuntimeFailure),
    RealtimeWindowClosed,
    Rekey(RekeyRequired),
    CompletionCapacity(CompletionCapacityMissV1),
    RelayReply(RelayReplyRejectionV1),
    AssociationStale { stale: AssociationStale },
}

impl From<RuntimeFailure> for PayloadSendFailureV1 {
    fn from(error: RuntimeFailure) -> Self {
        Self::Runtime(error)
    }
}

impl From<io::Error> for PayloadSendFailureV1 {
    fn from(error: io::Error) -> Self {
        match take_rekey_required(error) {
            Ok(rekey) => Self::Rekey(rekey),
            Err(error) => Self::Io(error),
        }
    }
}

impl From<ManagedSendFailureV1> for PayloadSendFailureV1 {
    fn from(error: ManagedSendFailureV1) -> Self {
        match error {
            Io(error) => Self::Io(error),
            RealtimeWindowClosed => Self::RealtimeWindowClosed,
            ManagedSendFailureV1AssociationStale(stale) => Self::AssociationStale { stale },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SyncSessionTransitionKindV1 {
    Exhausted { exhaustion: RekeyRequired },
    BeginHandshake { negotiation: ReplyIdNegotiation },
}

#[must_use = "the observed session transition and exact sync task must be consumed together"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct SyncSessionTransitionRequiredV1 {
    task: WorkerSyncSendTaskV1,
    kind: SyncSessionTransitionKindV1,
}

#[must_use = "the observed sync failure and exact sync task must be consumed together"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct SyncSendFailureEvidenceV1 {
    task: WorkerSyncSendTaskV1,
    failure: PayloadSendFailureV1,
}

impl SyncSendFailureEvidenceV1 {
    pub(in crate::net::packet_transaction) fn into_parts(
        self,
    ) -> (WorkerSyncSendTaskV1, PayloadSendFailureV1) {
        (self.task, self.failure)
    }

    pub(crate) fn finish_pending(
        self,
        pending: &mut PendingIcmpDatagramV1,
        stats: &mut crate::stats::StatsRecorder,
    ) -> PayloadSendFailureV1 {
        if pending.complete(self.task).is_err() {
            stats.invariant_failure(true);
            crate::runtime_support::publish_process_fatal_static(
                "backend failure could not restore the worker-local packet",
            );
        }
        self.failure
    }
}

#[must_use]
pub(crate) enum SyncSendAttemptV1 {
    Complete(CompletedWorkerSyncSendV1),
    Failed(SyncSendFailureEvidenceV1),
}

/// Preflight can return the complete live packet task for another iteration;
/// it cannot manufacture a backend completion or terminal submission evidence.
#[must_use = "a preflight result retains its exact live packet owner"]
pub(crate) enum SyncSessionProbeOutcomeV1 {
    TransitionRequired(SyncSessionTransitionRequiredV1),
    PendingTask(WorkerSyncSendTaskV1),
    Failed(SyncSendFailureEvidenceV1),
}

/// Backend-derived sync completion with no caller-provided task identity;
/// exact task binding occurs when the retained task consumes this evidence.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct SyncBackendTerminalV1 {
    result: PayloadSendResult,
}

#[must_use = "observed sync backend result must mint exactly one sealed terminal"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundSyncBackendResultV1 {
    result: PayloadSendResult,
}

impl BoundSyncBackendResultV1 {
    fn terminalize(self) -> SyncBackendTerminalV1 {
        SyncBackendTerminalV1 {
            result: self.result,
        }
    }
}

impl SyncBackendTerminalV1 {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn result(&self) -> &PayloadSendResult {
        &self.result
    }

    pub(crate) fn into_result(self) -> PayloadSendResult {
        self.result
    }
}

#[inline]
pub(super) const fn is_retryable_outbound_session_race(error: &PayloadSendFailureV1) -> bool {
    matches!(
        error,
        PayloadSendFailureV1::Rekey(_) | PayloadSendFailureV1::RealtimeWindowClosed
    )
}

pub(crate) enum PayloadSendResult {
    Ordinary(crate::flow_state::send_transaction_core::OrdinaryPayloadSendResultV1),
    Retained(RetainedPayloadSendResultV1),
}

pub(crate) struct RetainedPayloadSendResultV1 {
    outcome: HandledSendOutcome,
    attempted_at: Instant,
    completed_at: Instant,
    deferred_control: Option<CompletedDeferredPeerControlV1>,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use = "fabricated send result must be consumed by its exact negative control"]
pub(crate) struct FabricatedPayloadSendResultV1(pub(in crate::net) PayloadSendResult);

impl PayloadSendResult {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn into_fabricated_sent_negative_control(self) -> FabricatedPayloadSendResultV1 {
        let mut result = self;
        match &mut result {
            Self::Retained(result) => {
                result.outcome = HandledSendOutcome::Sent {
                    retried_unconnected: false,
                    used_unconnected: false,
                };
            }
            Self::Ordinary(_) => panic!("weakened modeled backend received an ordinary result"),
        }
        FabricatedPayloadSendResultV1(result)
    }

    pub(crate) fn into_sync_backend_terminal(self) -> SyncBackendTerminalV1 {
        BoundSyncBackendResultV1 { result: self }.terminalize()
    }
    pub(crate) fn into_dispatch_continuations(
        self,
    ) -> (
        Option<RecoveryPayloadRetentionV1>,
        Option<CompletedDeferredPeerControlV1>,
    ) {
        match self {
            Self::Ordinary(result) => result.into_dispatch_continuations(),
            Self::Retained(result) => (None, result.deferred_control),
        }
    }
    pub(crate) const fn outcome(&self) -> HandledSendOutcome {
        match self {
            Self::Ordinary(result) => result.outcome(),
            Self::Retained(result) => result.outcome,
        }
    }
    pub(crate) const fn attempted_at(&self) -> Instant {
        match self {
            Self::Ordinary(result) => result.attempted_at(),
            Self::Retained(result) => result.attempted_at,
        }
    }
    pub(crate) const fn completed_at(&self) -> Instant {
        match self {
            Self::Ordinary(result) => result.completed_at(),
            Self::Retained(result) => result.completed_at,
        }
    }
}

/// Backend terminal retained inside the pre-bound packet operation, never the observational API.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct PayloadBackendTerminalV1 {
    result: PayloadSendResult,
    finality: PacketSendFinalityV1,
}

pub(crate) use crate::flow_state::send_transaction_core::RecoveryPayloadRetentionV1;

impl PayloadSendResult {
    pub(crate) const fn send_identity(&self) -> Option<OutboundDataSendIdentityV1> {
        match self {
            Self::Ordinary(result) => result.send_identity(),
            Self::Retained(_) => None,
        }
    }
    pub(crate) const fn has_recovery(&self) -> bool {
        match self {
            Self::Ordinary(result) => result.has_recovery(),
            Self::Retained(_) => false,
        }
    }
    pub(crate) fn take_recovery(&mut self) -> Option<RecoveryPayloadRetentionV1> {
        match self {
            Self::Ordinary(result) => result.take_recovery(),
            Self::Retained(_) => None,
        }
    }
}
pub(crate) fn publish_deferred_upstream_control(
    producer: &mut WorkerDeferredUpstreamControlProducerV1,
    handles: &WorkerSocketBundleV1,
    send_capability: &WorkerSendCapabilityV1,
    control: CompletedDeferredPeerControlV1,
) -> Result<(), RuntimeFailure> {
    let request =
        DeferredUpstreamControlRequestV1::from_completed_send(control, send_capability, handles)?;
    request
        .bind_publication(producer)
        .execute()
        .map_err(|rejected| rejected.terminalize())
}

#[cfg(all(test, not(loom), not(miri)))]
mod retry_control_send_allocation_tests {
    use crate::flow_state::send_transaction_core::control_send::BoundPreparedControlPayloadSendV1;

    use crate::allocation_test_support::count_allocations;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-dispatch-retry-boundpreparedcontrolpayloadsend-drop|drop"]
    fn armed_bound_control_send_allocates_nothing_and_retains_exact_authorities() {
        let probe = Arc::new(());
        let owner: BoundPreparedControlPayloadSendV1<'_, '_, '_> =
            BoundPreparedControlPayloadSendV1::retained_only_for_allocation_test(Arc::clone(
                &probe,
            ));
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&probe), 2);
    }
}
#[cfg(test)]
mod retry_test_support;
pub(crate) use crate::flow_state::send_transaction_core::control_send::{
    PreparedNegotiationSendOutcomeV1, bind_upstream_negotiation_task,
};
#[cfg(all(test, not(miri), not(loom)))]
use crate::flow_state::send_transaction_core::control_send::{
    explicit_reply_id_ack, reflected_kernel_echo_negotiation_matches,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use crate::flow_state::send_transaction_core::recovery_send::ModeledRecoverySocketBackendV1;
#[cfg(test)]
pub(crate) use crate::flow_state::send_transaction_core::recovery_send::ScriptedRecoveryPayloadSendHarnessV1;
pub(crate) use crate::flow_state::send_transaction_core::recovery_send::{
    RecoverySendResourcesV1, service_upstream_recovery_payload_task,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use payload_backend::ModeledInitialRecoveryBackendV1;
#[cfg(test)]
pub(crate) use retry_test_support::{
    ScriptedControlAttemptV1, ScriptedControlExchangeV1, ScriptedControlSendHarnessV1,
};
#[derive(Clone, Copy)]
#[must_use]
pub(crate) enum StableSendPurposeV1 {
    Forward,
    RecoveryRetry,
    Sync,
}

impl StableSendPurposeV1 {
    pub(crate) const fn account_success(self) -> bool {
        matches!(self, Self::Forward)
    }

    pub(crate) const fn retain_recovery(self) -> bool {
        matches!(self, Self::Forward)
    }

    pub(crate) const fn audit_same_thread_pipeline(self) -> bool {
        matches!(self, Self::Forward | Self::Sync)
    }
}

pub(crate) use crate::flow_state::send_transaction_core::ordinary_backend as payload_backend;
mod retained_backend;
pub(super) use payload_backend::{BoundPayloadEventBackendV1, StableSendResourcesV1};
use retained_backend::RetainedDataPayloadSendOutputV1;

#[must_use = "the exact sync task must request its transition or remain deferred"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct SyncSessionPreparationV1<'a, 'state, 'stats, 'flow> {
    pub(in crate::net::packet_transaction) context: &'a mut PacketContext<'state, 'stats>,
    pub(in crate::net::packet_transaction) handles: &'a WorkerSocketBundleV1,
    pub(in crate::net::packet_transaction) upstream_sequence_capability:
        &'a WorkerIcmpSequenceCapabilityV1,
    pub(in crate::net::packet_transaction) sync_task: WorkerSyncSendTaskV1,
    pub(in crate::net::packet_transaction) stable_permit: StableForwardPermitV1<'flow>,
}

impl SyncSessionPreparationV1<'_, '_, '_, '_> {
    pub(in crate::net::packet_transaction) fn execute(self) -> SyncSessionProbeOutcomeV1 {
        let Self {
            context,
            handles,
            upstream_sequence_capability,
            sync_task,
            stable_permit,
        } = self;
        let Some(snapshot) = context.flow_snapshot else {
            stable_permit.release();
            return SyncSessionProbeOutcomeV1::Failed(SyncSendFailureEvidenceV1 {
                task: sync_task,
                failure: io::Error::from(io::ErrorKind::InvalidData).into(),
            });
        };
        if let Some(session) = snapshot.upstream_transmit_session_id
            && let Some(exhaustion) =
                outbound_session_rekey_requirement(upstream_sequence_capability, session)
        {
            stable_permit.release();
            return SyncSessionProbeOutcomeV1::TransitionRequired(
                SyncSessionTransitionRequiredV1 {
                    task: sync_task,
                    kind: SyncSessionTransitionKindV1::Exhausted { exhaustion },
                },
            );
        }
        let negotiation = sync_task.payload().map(|payload| {
            reply_id_negotiation_for_c2u(
                &payload.as_event(),
                snapshot.upstream_reply_id_acked,
                handles.route.upstream.upstream_local_filter.id(),
            )
        });
        stable_permit.release();
        match negotiation {
            Some(Ok(Some(negotiation))) if negotiation.is_negotiate() => {
                SyncSessionProbeOutcomeV1::TransitionRequired(SyncSessionTransitionRequiredV1 {
                    task: sync_task,
                    kind: SyncSessionTransitionKindV1::BeginHandshake { negotiation },
                })
            }
            Some(Err(error)) => SyncSessionProbeOutcomeV1::Failed(SyncSendFailureEvidenceV1 {
                task: sync_task,
                failure: error.into(),
            }),
            _ => SyncSessionProbeOutcomeV1::PendingTask(sync_task),
        }
    }
}

#[must_use = "the bound sync transition transaction must be executed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SyncSessionTransitionExecutionV1<'a, 'state, 'stats> {
    context: &'a mut PacketContext<'state, 'stats>,
    handles: &'a WorkerSocketBundleV1,
    send_capability: &'a mut WorkerSendCapabilityV1,
    upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    tx_pool_control: &'a mut WorkerTxPoolControlProducerV1,
    tx_rollover: &'a mut Option<TxRolloverWorkerTransitionV1>,
    sync_payload: &'a mut PendingIcmpDatagramV1,
    required: SyncSessionTransitionRequiredV1,
}

#[must_use = "runtime session authorities must enter one synchronized transition"]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(super) struct SyncSessionRuntimeAuthoritiesV1<'a, 'state, 'stats> {
    pub(super) context: &'a mut PacketContext<'state, 'stats>,
    pub(super) handles: &'a WorkerSocketBundleV1,
    pub(super) send: &'a mut WorkerSendCapabilityV1,
    pub(super) sequence: &'a mut WorkerIcmpSequenceCapabilityV1,
}

#[must_use = "control session authorities must enter one synchronized transition"]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(super) struct SyncSessionControlAuthoritiesV1<'a> {
    pub(super) pool: &'a mut WorkerTxPoolControlProducerV1,
    pub(super) rollover: &'a mut Option<TxRolloverWorkerTransitionV1>,
    pub(super) payload: &'a mut PendingIcmpDatagramV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SyncSessionTransitionFailureV1 {
    ExhaustionSuperseded,
    AckDestinationUnavailable,
    ControlProxyUnavailable,
    TaskLeaseLost,
    RolloverOwnerMissing,
    HandshakeDestinationUnavailable,
}

#[must_use = "a synchronized session transition outcome must terminalize the current slot"]
pub(super) enum SyncSessionTransitionOutcomeV1 {
    ControlRequested,
    Retry,
}

impl<'a, 'state, 'stats> SyncSessionTransitionExecutionV1<'a, 'state, 'stats> {
    pub(super) fn bind(
        runtime: SyncSessionRuntimeAuthoritiesV1<'a, 'state, 'stats>,
        control: SyncSessionControlAuthoritiesV1<'a>,
        required: SyncSessionTransitionRequiredV1,
    ) -> Self {
        let SyncSessionRuntimeAuthoritiesV1 {
            context,
            handles,
            send: send_capability,
            sequence: upstream_sequence_capability,
        } = runtime;
        let SyncSessionControlAuthoritiesV1 {
            pool: tx_pool_control,
            rollover: tx_rollover,
            payload: sync_payload,
        } = control;
        Self {
            context,
            handles,
            send_capability,
            upstream_sequence_capability,
            tx_pool_control,
            tx_rollover,
            sync_payload,
            required,
        }
    }

    pub(super) fn execute(
        self,
    ) -> Result<SyncSessionTransitionOutcomeV1, SyncSessionTransitionFailureV1> {
        let Self {
            context,
            handles,
            send_capability,
            upstream_sequence_capability,
            tx_pool_control,
            tx_rollover,
            sync_payload,
            required,
        } = self;
        let SyncSessionTransitionRequiredV1 {
            task: sync_task,
            kind,
        } = required;
        match kind {
            SyncSessionTransitionKindV1::Exhausted { exhaustion } => {
                let exhaustion = upstream_sequence_capability
                    .own_tx_exhaustion_for_control(exhaustion)
                    .map_err(|_| SyncSessionTransitionFailureV1::ExhaustionSuperseded)?;
                let expected_ack_destination = send_capability
                    .resolved_upstream_ack_destination(handles)
                    .ok_or(SyncSessionTransitionFailureV1::AckDestinationUnavailable)?;
                let proxy_received_at = sync_task
                    .payload()
                    .map_or(context.t_event, BufferedPayload::received_at);
                let proxy_trace = sync_task.payload().and_then(BufferedPayload::trace);
                let control_proxy =
                    try_build_control_proxy(handles, proxy_trace, proxy_received_at)
                        .ok_or(SyncSessionTransitionFailureV1::ControlProxyUnavailable)?;
                sync_payload
                    .complete(sync_task)
                    .map_err(|_| SyncSessionTransitionFailureV1::TaskLeaseLost)?;
                let request =
                    TxRolloverRequestV1::new(exhaustion, expected_ack_destination, control_proxy);
                let state = tx_rollover
                    .take()
                    .ok_or(SyncSessionTransitionFailureV1::RolloverOwnerMissing)?;
                match state.begin(request) {
                    Published(state) | Rejected(state) => {
                        *tx_rollover = Some(state);
                    }
                }
                Ok(SyncSessionTransitionOutcomeV1::ControlRequested)
            }
            SyncSessionTransitionKindV1::BeginHandshake { negotiation } => {
                handles
                    .route
                    .listener
                    .listener_flow
                    .outbound_destination()
                    .map(LogicalEndpoint::id)
                    .ok_or(SyncSessionTransitionFailureV1::HandshakeDestinationUnavailable)?;
                let proxy = ControlPacketProxyV1::from_received_packet(None, context.t_event);
                sync_payload
                    .complete(sync_task)
                    .map_err(|_| SyncSessionTransitionFailureV1::TaskLeaseLost)?;
                let receipt = tx_pool_control.publish_handshake_start(proxy, negotiation);
                if let Some(rejected) = receipt.into_rejected() {
                    rejected.finish();
                    return Ok(SyncSessionTransitionOutcomeV1::Retry);
                }
                Ok(SyncSessionTransitionOutcomeV1::ControlRequested)
            }
        }
    }
}

#[cfg(all(test, loom))]
mod modeled_sync;
#[cfg(all(test, loom))]
mod modeled_sync_tests {
    use crate::net::packet_transaction::dispatch::modeled_sync::ModeledSyncSocketBackendV1;
    use crate::net::session::HandledSendOutcome;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::thread;

    #[test]
    #[doc = "pkthere-evidence|modeled-sync-backend-exact-operation|WORKER-PACKET-FINALITY-001|production-core|loom|net::packet_transaction::dispatch::modeled_sync_tests::production_modeled_sync_backend_send_and_close_have_one_winner"]
    fn production_modeled_sync_backend_send_and_close_have_one_winner() {
        loom::model(|| {
            let backend = Box::leak(Box::new(ModeledSyncSocketBackendV1::new()));
            let (send, close) = backend.into_owners();
            let successes = Arc::new(AtomicUsize::new(0));
            let send_actor = {
                let successes = Arc::clone(&successes);
                thread::spawn(move || {
                    if matches!(
                        send.bind_send().execute().into_result().outcome(),
                        HandledSendOutcome::Sent { .. }
                    ) {
                        successes.fetch_add(1, Ordering::AcqRel);
                    }
                })
            };
            let close_actor = thread::spawn(move || close.close());
            send_actor.join().expect("modeled sync send actor");
            close_actor.join().expect("modeled sync close actor");
            assert!(successes.load(Ordering::Acquire) <= 1);
        });
    }
}
#[cfg(all(test, loom))]
pub(crate) use modeled_sync::ModeledSyncSocketBackendV1;

#[cfg(all(test, not(miri)))]
mod send_capability_tests;
pub(crate) use crate::net::managed_socket::packet_accounting as send_outcome;
#[cfg(all(test, not(miri), not(loom)))]
mod tests;
