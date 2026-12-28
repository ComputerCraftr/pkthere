use super::{
    BoundSyncDueAttemptV1, CompletedWorkerSyncSendV1, ControlSyncPayloadLaneV1,
    ControlSyncPayloadsV1, PendingIcmpDatagramFinalityV1, PendingIcmpDatagramV1,
    RetiredIcmpDatagramV1, SyncPayloadRetirementV1, SyncRetirementWakeV1,
    WorkerSyncPayloadAbsentV1, WorkerSyncPayloadPermitV1, WorkerSyncSendTaskV1, increment_evidence,
    retired_packet,
};
use crate::atomic_core::DeferredSpscPushErrorV1;
use crate::cli::RuntimeConfig;
use crate::control_plane::WorkerControlWakePermitV1;
use crate::control_plane::sync_payload::WorkerSyncPayloadClaimV1;
use crate::flow_state::{FlowRuntimeStateV1, SessionActivationSequenceEvidenceV1};
use crate::net::icmp_sequence::{BoundSessionActivationV1, WorkerIcmpSequenceCapabilityV1};
use crate::net::payload::BufferedPayload;
use crate::net::payload::PacketSendTransactionV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::PacketDisposition::DropSyncReplaced;
use crate::worker_support::PayloadSendResult;
use crate::worker_support::SyncBackendTerminalV1;
use crate::worker_support::WorkerSyncPayloadFinalityV1;
use std::mem::ManuallyDrop;
use std::sync::Arc;

fn reborrow_packet_finality<'borrow>(
    finality: &'borrow mut WorkerSyncPayloadFinalityV1<'_>,
) -> WorkerSyncPayloadFinalityV1<'borrow> {
    match finality {
        WorkerSyncPayloadFinalityV1::Receiver { receiver, stats } => {
            WorkerSyncPayloadFinalityV1::for_receiver(receiver, stats)
        }
        WorkerSyncPayloadFinalityV1::LocalReturns { returns, stats } => {
            WorkerSyncPayloadFinalityV1::for_local_returns(returns, stats)
        }
    }
}

impl PendingIcmpDatagramFinalityV1 {
    pub(crate) fn bind_worker_finality<'worker>(
        self,
        finality: WorkerSyncPayloadFinalityV1<'worker>,
        cfg: &'worker RuntimeConfig,
    ) -> BoundPendingIcmpDatagramFinalityV1<'worker> {
        BoundPendingIcmpDatagramFinalityV1 {
            pending: ManuallyDrop::new(Some(self)),
            finality: ManuallyDrop::new(Some(finality)),
            cfg,
            armed: true,
        }
    }
}

#[must_use = "bound shutdown packet batch must consume every exact finality owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPendingIcmpDatagramFinalityV1<'worker> {
    pending: ManuallyDrop<Option<PendingIcmpDatagramFinalityV1>>,
    finality: ManuallyDrop<Option<WorkerSyncPayloadFinalityV1<'worker>>>,
    cfg: &'worker RuntimeConfig,
    armed: bool,
}

impl BoundPendingIcmpDatagramFinalityV1<'_> {
    /// Retains causal dispositions until each exact packet/buffer/stats owner
    /// reaches the same finality core used during serving. One failed member
    /// never suppresses finality for the remaining members.
    pub(crate) fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let pending = self.pending.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound shutdown lost exact packet owners")
        });
        let mut finality = self.finality.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound shutdown lost worker finality")
        });
        self.armed = false;
        let mut failure = None;
        for retired in pending.pending.into_iter().flatten() {
            let result = retired
                .bind_worker_finality(reborrow_packet_finality(&mut finality), self.cfg)
                .terminalize();
            if let Err(error) = result
                && failure.is_none()
            {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for BoundPendingIcmpDatagramFinalityV1<'_> {
    #[doc = "pkthere-allocation-owner|bound-pending-icmp-shutdown-finality-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            super::record_bound_icmp_datagram_abandonment_v1();
        }
    }
}

/// Minted only while the actual control payload owner validates its lane.
/// The continuation is immediately consumed into the bound activation.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundActivationResetV1<'a> {
    lane: &'a mut ControlSyncPayloadLaneV1,
}

impl BoundActivationResetV1<'_> {
    pub(crate) fn matches_flow(&self, state: &FlowRuntimeStateV1) -> bool {
        match &self.lane.wake {
            SyncRetirementWakeV1::Bound(flow) => std::ptr::eq(Arc::as_ptr(flow), state),
            #[cfg(test)]
            SyncRetirementWakeV1::IsolatedQueue => false,
        }
    }

    pub(crate) fn finish(self) -> Result<(), RuntimeFailure> {
        self.lane.retire(SyncPayloadRetirementV1::Reset)
    }
}

/// Exact packet finality and its backend continuation leave the pending owner together.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct CompletedPendingSendV1 {
    terminal: Option<ManuallyDrop<(Option<BufferedPayload>, PayloadSendResult)>>,
}

impl CompletedPendingSendV1 {
    fn new(payload: Option<BufferedPayload>, result: PayloadSendResult) -> Self {
        Self {
            terminal: Some(ManuallyDrop::new((payload, result))),
        }
    }

    pub(crate) fn into_terminal_parts(mut self) -> (Option<BufferedPayload>, PayloadSendResult) {
        ManuallyDrop::into_inner(self.terminal.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pending send terminal lost whole custody")
        }))
    }
}

impl Drop for CompletedPendingSendV1 {
    #[doc = "pkthere-allocation-owner|completed-pending-worker-send-v1|drop"]
    fn drop(&mut self) {
        if self.terminal.is_some() {
            super::record_bound_icmp_datagram_abandonment_v1();
        }
    }
}

impl BoundSyncDueAttemptV1<'_> {
    /// Previous packet finality is a prerequisite of issuance, not optional
    /// work a caller must remember before preparing the next absolute slot.
    pub(crate) fn finalize_before_prepare(
        self,
        mut finality: WorkerSyncPayloadFinalityV1<'_>,
        cfg: &RuntimeConfig,
    ) -> Result<WorkerSyncSendTaskV1, RuntimeFailure> {
        // Drain fixed local slots before observing the one pending reset: a
        // reset cannot overwrite the previous generation's physical owner.
        for phase in 0..2 {
            if phase == 1 {
                self.worker.apply_reset()?;
            }
            for retired in [
                self.worker.completed_retired.take(),
                self.worker.retired.take(),
            ]
            .into_iter()
            .flatten()
            {
                retired
                    .bind_worker_finality(reborrow_packet_finality(&mut finality), cfg)
                    .terminalize()?;
            }
        }
        self.begin_without_reset()
    }
}

impl PendingIcmpDatagramV1 {
    /// Recovery retries retain the original packet for its recovery owner.
    /// The actual backend evidence stays bound until its packet task has
    /// returned to this exact pending lane.
    pub(crate) fn complete_recovery_from_actual_send(
        &mut self,
        completed: CompletedWorkerSyncSendV1,
    ) -> Result<PayloadSendResult, RuntimeFailure> {
        let CompletedWorkerSyncSendV1 { task, result } = completed;
        let result = ManuallyDrop::new(result);
        self.complete(task)?;
        Ok(ManuallyDrop::into_inner(result))
    }

    pub(crate) fn complete(
        &mut self,
        mut task: WorkerSyncSendTaskV1,
    ) -> Result<(), RuntimeFailure> {
        if self.sending != Some(task.send_identity) {
            return Err(RuntimeFailure::fatal_static(
                "sync completion did not own the worker-local send lease",
            ));
        }
        self.sending = None;
        self.sending_admission = None;
        let retirement = self
            .reset_sending
            .take()
            .and_then(|(token, retirement)| (token == task.send_identity).then_some(retirement));
        let pending = task.take_pending()?;
        task.terminal = true;
        if let Some(pending) = pending {
            let retired = if let Some(retirement) = retirement {
                Some(retired_packet(pending, retirement))
            } else if self.pending.is_some() {
                self.replacements = increment_evidence(self.replacements);
                Some(RetiredIcmpDatagramV1 {
                    pending: ManuallyDrop::new(Some(pending)),
                    disposition: DropSyncReplaced,
                    armed: true,
                })
            } else {
                self.pending = Some(pending);
                None
            };
            if let Some(retired) = retired {
                if self.completed_retired.is_some() {
                    return Err(RuntimeFailure::fatal_static(
                        "sync completion overtook unreclaimed prior completion",
                    ));
                }
                self.completed_retired = Some(retired);
            }
        }
        Ok(())
    }

    pub(crate) fn complete_from_actual_send(
        &mut self,
        completed: CompletedWorkerSyncSendV1,
    ) -> Result<CompletedPendingSendV1, RuntimeFailure> {
        let CompletedWorkerSyncSendV1 { mut task, result } = completed;
        if !matches!(
            result.outcome(),
            crate::net::session::HandledSendOutcome::Sent { .. }
        ) && !result.has_recovery()
        {
            self.complete(task)?;
            return Ok(CompletedPendingSendV1::new(None, result));
        }
        if self.sending != Some(task.send_identity) {
            return Err(RuntimeFailure::fatal_static(
                "sync send result did not own the worker-local send lease",
            ));
        }
        self.sending = None;
        self.sending_admission = None;
        let retirement = self
            .reset_sending
            .take()
            .and_then(|(token, retirement)| (token == task.send_identity).then_some(retirement));
        let pending = task.take_pending()?;
        task.terminal = true;
        if let Some(retirement) = retirement {
            if let Some(pending) = pending {
                if self.completed_retired.is_some() {
                    return Err(RuntimeFailure::fatal_static(
                        "sync send/reset race overtook unreclaimed prior completion",
                    ));
                }
                self.completed_retired = Some(retired_packet(pending, retirement));
            }
            Ok(CompletedPendingSendV1::new(None, result))
        } else {
            Ok(CompletedPendingSendV1::new(
                pending.map(|pending| pending.payload),
                result,
            ))
        }
    }
}

impl WorkerSyncSendTaskV1 {
    pub(crate) fn bind_backend(
        self,
        terminal: SyncBackendTerminalV1,
    ) -> super::CompletedWorkerSyncSendV1 {
        super::CompletedWorkerSyncSendV1 {
            task: self,
            result: terminal.into_result(),
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn weakened_rebind_completed_without_identity_for_test(
        self,
        completed: super::CompletedWorkerSyncSendV1,
    ) -> (super::CompletedWorkerSyncSendV1, WorkerSyncSendTaskV1) {
        let super::CompletedWorkerSyncSendV1 { task, result } = completed;
        (
            super::CompletedWorkerSyncSendV1 { task: self, result },
            task,
        )
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn weakened_bind_caller_result_for_test(
        self,
        result: crate::net::packet_transaction::FabricatedPayloadSendResultV1,
    ) -> super::CompletedWorkerSyncSendV1 {
        super::CompletedWorkerSyncSendV1 {
            task: self,
            result: result.0,
        }
    }

    pub(crate) fn payload(&self) -> Option<&BufferedPayload> {
        self.payload.as_ref()
    }

    pub(crate) fn claim_payload_for_send(mut self) -> super::WorkerSyncPayloadClaimV1 {
        match self.payload.take() {
            Some(payload) => WorkerSyncPayloadClaimV1::Present(WorkerSyncPayloadPermitV1 {
                task: ManuallyDrop::new(Some(self)),
                payload: ManuallyDrop::new(Some(payload)),
                armed: true,
            }),
            None => WorkerSyncPayloadClaimV1::Absent(WorkerSyncPayloadAbsentV1 {
                task: ManuallyDrop::new(Some(self)),
                armed: true,
                _inline_payload_width: std::mem::MaybeUninit::uninit(),
            }),
        }
    }

    pub(super) fn take_pending(
        &mut self,
    ) -> Result<Option<super::PendingIcmpDatagramEntryV1>, RuntimeFailure> {
        match (
            self.payload.take(),
            self.identity.take(),
            self.freshness.take(),
            self.initial_candidate.take(),
        ) {
            (Some(payload), Some(identity), Some(freshness), initial_candidate) => {
                Ok(Some(super::PendingIcmpDatagramEntryV1 {
                    payload,
                    identity,
                    freshness,
                    initial_candidate,
                }))
            }
            (None, None, None, None) => Ok(None),
            _ => Err(RuntimeFailure::fatal_static(
                "sync send task split its packet freshness owner",
            )),
        }
    }
}

impl WorkerSyncPayloadPermitV1 {
    pub(crate) fn payload(&self) -> &BufferedPayload {
        self.payload.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload permit lost exact packet ownership")
        })
    }

    pub(crate) fn into_send_transaction(self) -> PacketSendTransactionV1<Self> {
        PacketSendTransactionV1::from_owner(self)
    }

    pub(crate) fn restore(mut self) -> super::WorkerSyncSendTaskV1 {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload permit lost packet before restoration")
        });
        let mut task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload permit lost its exact send task")
        });
        if task.payload.replace(payload).is_some() {
            fatal_invariant_or_shutdown_static(
                "sync payload permit restored into an occupied exact task",
            );
        }
        self.armed = false;
        task
    }
}

impl WorkerSyncPayloadAbsentV1 {
    pub(crate) fn into_task(mut self) -> WorkerSyncSendTaskV1 {
        let task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload absence lost its exact send task")
        });
        self.armed = false;
        task
    }
}

impl ControlSyncPayloadsV1 {
    pub(crate) fn bind_session_activation<'flow, 'reset>(
        &'reset mut self,
        evidence: SessionActivationSequenceEvidenceV1,
        flow: &'flow FlowRuntimeStateV1,
        sequence: &'flow WorkerIcmpSequenceCapabilityV1,
        flow_index: usize,
    ) -> Result<BoundSessionActivationV1<'flow, 'reset>, RuntimeFailure> {
        let lane = self.lanes.get_mut(flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("activation reset referenced an unknown worker binding")
        })?;
        evidence.bind_to_flow(flow, sequence, BoundActivationResetV1 { lane })
    }

    /// Consumes every control-side reset producer after all worker-local
    /// consumers have reached their explicit shutdown terminal. Error and
    /// unwind paths deliberately retain these physical queue owners instead.
    pub(crate) fn finish_for_shutdown(self) {
        for lane in self.lanes {
            lane.reset.terminal_release();
        }
    }

    pub(crate) fn reset_flow(&mut self, flow: usize) -> Result<(), RuntimeFailure> {
        self.retire_flow(flow, SyncPayloadRetirementV1::Reset)
    }

    pub(crate) fn timeout_flow(&mut self, flow: usize) -> Result<(), RuntimeFailure> {
        self.retire_flow(flow, SyncPayloadRetirementV1::HandshakeTimeout)
    }

    fn retire_flow(
        &mut self,
        flow: usize,
        retirement: SyncPayloadRetirementV1,
    ) -> Result<(), RuntimeFailure> {
        let lane = self.lanes.get_mut(flow).ok_or_else(|| {
            RuntimeFailure::fatal_static("sync reset referenced an unknown worker binding")
        })?;
        lane.retire(retirement)
    }
}

impl ControlSyncPayloadLaneV1 {
    fn retire(&mut self, retirement: SyncPayloadRetirementV1) -> Result<(), RuntimeFailure> {
        match self.reset.try_push(retirement) {
            Ok(()) | Err(DeferredSpscPushErrorV1::Full(_)) => {
                // Publish before waking. The worker may have consumed the
                // previous wake and parked after an empty queue observation.
                match &self.wake {
                    SyncRetirementWakeV1::Bound(flow) => {
                        flow.notify_worker_control_plane(WorkerControlWakePermitV1::new())
                    }
                    #[cfg(test)]
                    SyncRetirementWakeV1::IsolatedQueue => {}
                }
                Ok(())
            }
            Err(_) => Err(RuntimeFailure::fatal_static(
                "sync reset lost its worker-local owner",
            )),
        }
    }
}
