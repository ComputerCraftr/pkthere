//! Pre-bound recovery task, packet and backend transaction.
use super::{BoundRecoveryPayloadSendTaskV1, RecoveryBackendFailureProofV1};
use crate::control_plane::{
    PendingIcmpDatagramV1, WorkerDeferredUpstreamControlProducerV1, WorkerSyncPayloadPermitV1,
};
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::{
    ExpectedUpstreamAckDestinationV1, PacketContext, PreparedPacketBackendSendV1,
    StableForwardPermitV1, StableSendPurposeV1::RecoveryRetry, SyncSendAttemptV1,
    WorkerSendCapabilityV1,
};
use std::mem::ManuallyDrop;
use std::time::Instant;

#[cfg(all(test, not(loom), not(miri)))]
std::thread_local! {
    static FAILED_RETRY_PROBE_V1: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
    static FAILED_RETRY_PROBE_ARMED_V1: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, not(loom), not(miri)))]
pub(super) fn arm_failed_retry_probe_for_test() {
    FAILED_RETRY_PROBE_V1.with(|result| result.set(None));
    FAILED_RETRY_PROBE_ARMED_V1.with(|armed| assert!(!armed.replace(true)));
}

#[cfg(all(test, not(loom), not(miri)))]
pub(super) fn take_failed_retry_probe_for_test() -> Option<(usize, usize)> {
    FAILED_RETRY_PROBE_V1.with(|result| result.take())
}

/// The failure, exact recovery task, packet lane and publication route were
/// bound before the backend ran. No caller chooses its terminal disposition.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct FailedRecoveryRetryV1<'worker, 'lane> {
    task: ManuallyDrop<Option<BoundRecoveryPayloadSendTaskV1<'worker>>>,
    failure: ManuallyDrop<Option<crate::worker_support::SyncSendFailureEvidenceV1>>,
    pending: &'lane mut PendingIcmpDatagramV1,
    stats: &'lane mut crate::stats::StatsRecorder,
    expected: Option<ExpectedUpstreamAckDestinationV1>,
}

impl FailedRecoveryRetryV1<'_, '_> {
    fn terminalize(mut self) -> crate::worker_support::PayloadSendFailureV1 {
        let mut owner = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed retry lost its bound recovery owner")
        });
        let task = ManuallyDrop::into_inner(owner.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed retry lost its exact recovery task")
        }));
        let failure = self.failure.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed retry lost actual backend evidence")
        });
        let expected = self.expected.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("failed retry lost its exact route")
        });
        let completion =
            task.complete_failed_backend(RecoveryBackendFailureProofV1 { private: () });
        let backend_failure = failure.finish_pending(self.pending, self.stats);
        let publication_result = owner.bind_completed(completion, expected).terminalize();
        if publication_result.is_err() {
            self.stats.invariant_failure(true);
        }
        backend_failure
    }
}

impl Drop for FailedRecoveryRetryV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|recovery-failed-retry-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.task.is_some() || self.failure.is_some() {
            #[cfg(not(test))]
            crate::authority::latch_emergency_failure_code(
                crate::authority::control_send_emergency_failure_code(31),
            );
        }
    }
}

/// The retry task, pending lane and exact packet enter the backend together.
/// A terminal operation receives no caller-selected outcome or other task.
#[must_use = "the bound recovery retry must execute or retain its owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRecoveryRetryV1<'a, 'worker, 'state, 'stats, 'flow> {
    task: ManuallyDrop<Option<BoundRecoveryPayloadSendTaskV1<'worker>>>,
    packet: ManuallyDrop<Option<PacketSendTransactionV1<WorkerSyncPayloadPermitV1>>>,
    stable: ManuallyDrop<Option<StableForwardPermitV1<'flow>>>,
    pending: &'a mut PendingIcmpDatagramV1,
    context: &'a mut PacketContext<'state, 'stats>,
    handles: &'a WorkerSocketBundleV1,
    send: &'a mut WorkerSendCapabilityV1,
    sequence: &'a mut WorkerIcmpSequenceCapabilityV1,
    deferred: &'a mut WorkerDeferredUpstreamControlProducerV1,
    expected: Option<ExpectedUpstreamAckDestinationV1>,
    trace: Option<crate::worker_support::PacketTraceId>,
}

pub(crate) struct RecoveryBackendResourcesV1<'a, 'state, 'stats> {
    pub(crate) context: &'a mut PacketContext<'state, 'stats>,
    pub(crate) handles: &'a WorkerSocketBundleV1,
    pub(crate) send: &'a mut WorkerSendCapabilityV1,
    pub(crate) sequence: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(crate) deferred: &'a mut WorkerDeferredUpstreamControlProducerV1,
}

impl<'a, 'worker, 'state, 'stats, 'flow> BoundRecoveryRetryV1<'a, 'worker, 'state, 'stats, 'flow> {
    pub(crate) fn bind(
        task: BoundRecoveryPayloadSendTaskV1<'worker>,
        packet: PacketSendTransactionV1<WorkerSyncPayloadPermitV1>,
        stable: StableForwardPermitV1<'flow>,
        pending: &'a mut PendingIcmpDatagramV1,
        resources: RecoveryBackendResourcesV1<'a, 'state, 'stats>,
        expected: ExpectedUpstreamAckDestinationV1,
        trace: Option<crate::worker_support::PacketTraceId>,
    ) -> Self {
        Self {
            task: ManuallyDrop::new(Some(task)),
            packet: ManuallyDrop::new(Some(packet)),
            stable: ManuallyDrop::new(Some(stable)),
            pending,
            context: resources.context,
            handles: resources.handles,
            send: resources.send,
            sequence: resources.sequence,
            deferred: resources.deferred,
            expected: Some(expected),
            trace,
        }
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-bound-recovery-retry-execute|hot"]
    pub(crate) fn execute(
        mut self,
    ) -> Result<Option<Instant>, crate::worker_support::PayloadSendFailureV1> {
        let task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its task")
        });
        let packet = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its packet")
        });
        let stable_permit = self.stable.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its flow permit")
        });
        let expected = self.expected.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound recovery retry lost its route")
        });
        let context = PacketContext {
            worker_id: self.context.worker_id,
            t_start: self.context.t_start,
            t_event: self.context.t_event,
            cfg: self.context.cfg,
            stats: &mut *self.context.stats,
            flow_state: self.context.flow_state,
            flow_lane: self.context.flow_lane,
            flow_snapshot: self.context.flow_snapshot,
        };
        let attempt = PreparedPacketBackendSendV1::bind(
            packet,
            context,
            crate::worker_support::PacketBackendSendInputsV1 {
                handles: self.handles,
                send_capability: &mut *self.send,
                upstream_sequence_capability: &mut *self.sequence,
                trace: self.trace,
                purpose: RecoveryRetry,
                stable_permit,
            },
        )
        .execute()
        .into_sync_attempt();
        let result = match attempt {
            SyncSendAttemptV1::Complete(completed) => {
                let publication = task.bind_actual_backend(&completed, expected);
                let packet_result = self.pending.complete_recovery_from_actual_send(completed);
                let publication_result = publication.terminalize();
                match (packet_result, publication_result) {
                    (Ok(result), Ok(())) => result,
                    (Ok(result), Err(error)) => {
                        let _retained_backend = ManuallyDrop::new(result);
                        return Err(error.into());
                    }
                    (Err(error), Err(_)) => {
                        self.context.stats.invariant_failure(true);
                        return Err(error.into());
                    }
                    (Err(error), Ok(())) => return Err(error.into()),
                }
            }
            SyncSendAttemptV1::Failed(failure) => {
                let owner: FailedRecoveryRetryV1<'_, '_> = FailedRecoveryRetryV1 {
                    task: ManuallyDrop::new(Some(task)),
                    failure: ManuallyDrop::new(Some(failure)),
                    pending: &mut *self.pending,
                    stats: &mut *self.context.stats,
                    expected: Some(expected),
                };
                #[cfg(all(test, not(loom), not(miri)))]
                if FAILED_RETRY_PROBE_ARMED_V1.with(|armed| armed.replace(false)) {
                    let (((), allocations), deallocations) =
                        crate::allocation_test_support::count_deallocations(|| {
                            crate::allocation_test_support::count_allocations(|| drop(owner))
                        });
                    FAILED_RETRY_PROBE_V1
                        .with(|result| result.set(Some((allocations, deallocations))));
                    return Err(crate::runtime_support::RuntimeFailure::fatal_static(
                        "controlled failed-retry abandonment",
                    )
                    .into());
                }
                return Err(owner.terminalize());
            }
        };
        let attempted_at = result.attempted_at();
        let (recovery, deferred) = result.into_dispatch_continuations();
        if recovery.is_some() {
            fatal_invariant_or_shutdown_static(
                "recovery retry recursively retained recovery authority",
            );
        }
        if let Some(deferred) = deferred {
            crate::worker_support::publish_deferred_upstream_control(
                &mut *self.deferred,
                self.handles,
                &*self.send,
                deferred,
            )?;
        }
        Ok(Some(attempted_at))
    }
}

impl Drop for BoundRecoveryRetryV1<'_, '_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-bound-recovery-retry|drop"]
    fn drop(&mut self) {
        if self.task.is_some() || self.packet.is_some() || self.stable.is_some() {
            #[cfg(not(test))]
            crate::authority::latch_emergency_failure_code(
                crate::authority::control_send_emergency_failure_code(31),
            );
        }
    }
}
