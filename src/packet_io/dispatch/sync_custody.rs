//! One worker-local storage state owns the pending queue and absolute schedule.
use super::persistent_control::{CompletedPersistentControlCustodyV1, PersistentControlSendV1};
use super::persistent_sync::{CompletedPersistentDataCustodyV1, PersistentDataSendV1};
use super::prepared_custody::PreparedSyncBorrowV1;
use super::{
    PayloadSendFailureV1, SyncSendAttemptV1, is_retryable_outbound_session_race,
    publish_deferred_upstream_control,
};
use crate::app_runtime::SyncCustodyWorkspaceDimensionV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_forwarded_packet;
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::control_plane::{
    CompletedWorkerSyncSendV1, OwnedReplyPayloadTaskV1, PendingIcmpDatagramFinalityV1,
    PendingIcmpDatagramV1, PreparedOwnedRecoveryPayloadSendTaskV1, WorkerRecoveryPayloadV1,
    WorkerRecoveryRetentionV1, WorkerReplyPayloadV1, WorkerSyncSendTaskV1,
    WorkerTxPoolControlProducerV1,
};
use crate::flow_state::PacketFlowSnapshot;
use crate::net::managed_socket::wait_until_wake_deadline;
#[cfg(any(test, feature = "authority-audit"))]
use crate::net::packet_transaction::CLIENT_TO_UPSTREAM;
use crate::net::packet_transaction::ExpectedUpstreamAckDestinationV1;
use crate::net::packet_transaction::client_loop::ClientSchedulingClockV1;
#[cfg(all(test, loom))]
use crate::net::packet_transaction::client_loop::test_support::RetainedTerminalModelV1;
use crate::net::packet_transaction::handshake_payload::finish_reply_payload_for_worker_shutdown;
use crate::net::packet_transaction::pacing::{
    IcmpPacketStageBudgetV1, IcmpPacketStageV1, IcmpTimingCaptureV1,
};
use crate::net::packet_transaction::{CompleteClientWorkerV1, IcmpRealtimeScheduleV1};
#[cfg(any(test, feature = "authority-audit"))]
use crate::net::session::HandledSendOutcome;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use std::mem::ManuallyDrop;
use std::net::UdpSocket;
use std::ops::{Deref, DerefMut};
#[cfg(all(test, not(loom), not(miri)))]
use std::time::Duration;
use std::time::Instant;

#[must_use = "idle custody must remain attached to its exact pending queue"]
pub(in crate::net::packet_transaction) struct IdleSyncCustodyV1 {
    resources: Option<ManuallyDrop<Box<Option<IdleSyncResourcesV1>>>>,
}

pub(in crate::net::packet_transaction) struct IdleSyncResourcesV1 {
    pub(super) pending: PendingIcmpDatagramV1,
    pub(super) schedule: Option<IcmpRealtimeScheduleV1>,
    pub(super) control: WorkerTxPoolControlProducerV1,
    recovery: Option<WorkerRecoveryPayloadV1>,
    reply: Option<WorkerReplyPayloadV1>,
    purpose: Option<RetainedDataPurposeV1>,
    pub(super) prepared_task: Option<WorkerSyncSendTaskV1>,
    pub(super) prepared_snapshot: Option<PacketFlowSnapshot>,
    pub(super) terminal_attempt: Option<SyncSendAttemptV1>,
    failed_prestage_background_due: bool,
    #[cfg(test)]
    suppress_failed_prestage_background_for_test: bool,
}

pub(crate) const fn sync_custody_workspace_bytes_v1() -> usize {
    std::mem::size_of::<Option<IdleSyncResourcesV1>>()
}

/// Empty fixed storage is transferable before worker startup. Only the
/// consuming initialization can place runtime custody inside it; no prepared
/// protocol or reference into worker state is present during transfer.
#[must_use = "synchronized custody bootstrap must initialize or retain its allocation"]
pub(crate) struct SyncCustodyBootstrapV1 {
    storage: Option<ManuallyDrop<Box<Option<IdleSyncResourcesV1>>>>,
}

impl SyncCustodyBootstrapV1 {
    pub(crate) fn from_workspace(
        dimension: SyncCustodyWorkspaceDimensionV1,
    ) -> std::io::Result<Self> {
        if dimension.into_bytes() != sync_custody_workspace_bytes_v1() {
            return Err(std::io::Error::other(
                "synchronized custody workspace shape mismatch",
            ));
        }
        Ok(Self {
            storage: Some(ManuallyDrop::new(Box::new(None))),
        })
    }

    pub(crate) fn cancel_empty(mut self) {
        let storage = self.storage.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("custody bootstrap storage already consumed")
        });
        drop(ManuallyDrop::into_inner(storage));
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::from_workspace(SyncCustodyWorkspaceDimensionV1::for_test())
            .expect("exact test custody dimension")
    }

    pub(in crate::net::packet_transaction) fn initialize(
        mut self,
        pending: PendingIcmpDatagramV1,
        control: WorkerTxPoolControlProducerV1,
        recovery: WorkerRecoveryPayloadV1,
        reply: WorkerReplyPayloadV1,
    ) -> IdleSyncCustodyV1 {
        let mut storage = self.storage.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("custody bootstrap storage already initialized")
        });
        **storage = Some(IdleSyncResourcesV1 {
            pending,
            schedule: None,
            control,
            recovery: Some(recovery),
            reply: Some(reply),
            purpose: None,
            prepared_task: None,
            prepared_snapshot: None,
            terminal_attempt: None,
            failed_prestage_background_due: false,
            #[cfg(test)]
            suppress_failed_prestage_background_for_test: false,
        });
        IdleSyncCustodyV1 {
            resources: Some(storage),
        }
    }
}

impl Drop for SyncCustodyBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-sync-custody-bootstrap|drop"]
    fn drop(&mut self) {
        if self.storage.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

enum RetainedDataPurposeV1 {
    Recovery(PreparedOwnedRecoveryPayloadSendTaskV1),
    Reply(OwnedReplyPayloadTaskV1),
}

impl Deref for IdleSyncCustodyV1 {
    type Target = IdleSyncResourcesV1;
    fn deref(&self) -> &Self::Target {
        self.resources
            .as_ref()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("idle custody lost resources"))
            .as_ref()
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("idle custody was not initialized")
            })
    }
}

impl DerefMut for IdleSyncCustodyV1 {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.resources
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("idle custody lost resources"))
            .as_mut()
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("idle custody was not initialized")
            })
    }
}

impl Drop for IdleSyncCustodyV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-idle-sync-custody|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

#[must_use = "the worker must preserve its single synchronized custody state"]
pub(in crate::net::packet_transaction) enum SyncWorkerCustodyV1<'anchor> {
    Idle(IdleSyncCustodyV1),
    Data(PersistentDataSendV1<'anchor>),
    Control(PersistentControlSendV1),
}

impl IdleSyncCustodyV1 {
    /// A preparation probe that retained no send cannot turn the complete
    /// preparation lead into an exclusion interval. The next safe iteration
    /// belongs to ordinary worker progress; the hard guard still wins when
    /// even the first bounded publication-observation stage no longer fits.
    pub(in crate::net::packet_transaction) fn require_failed_prestage_background(&mut self) {
        #[cfg(test)]
        if self.suppress_failed_prestage_background_for_test {
            return;
        }
        self.failed_prestage_background_due = true;
    }

    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn suppress_failed_prestage_background_for_test(
        &mut self,
    ) {
        self.suppress_failed_prestage_background_for_test = true;
    }

    pub(in crate::net::packet_transaction) fn take_failed_prestage_background_if_safe(
        &mut self,
        now: Instant,
    ) -> Result<bool, crate::net::packet_transaction::pacing::IcmpRealtimeScheduleErrorV1> {
        if !self.failed_prestage_background_due {
            return Ok(false);
        }
        self.failed_prestage_background_due = false;
        self.schedule.as_mut().map_or(Ok(false), |schedule| {
            schedule.permits_packet_stage(IcmpPacketStageV1::PublicationObservation, now)
        })
    }

    pub(in crate::net::packet_transaction) fn claim_recovery(
        &mut self,
        destination: ExpectedUpstreamAckDestinationV1,
    ) -> Result<bool, RuntimeFailure> {
        if !self.pending.has_pending_payload() {
            return Ok(false);
        }
        if self.purpose.is_some() {
            return Ok(self.has_recovery_purpose());
        }
        if let Some(task) = WorkerRecoveryPayloadV1::claim_owned_task(&mut self.recovery)? {
            self.purpose = Some(RetainedDataPurposeV1::Recovery(
                task.bind_expected_ack_destination(destination),
            ));
            return Ok(true);
        }
        Ok(false)
    }

    pub(in crate::net::packet_transaction) fn claim_reply(&mut self) -> Result<(), RuntimeFailure> {
        if !self.pending.has_pending_payload() || self.purpose.is_some() {
            return Ok(());
        }
        if let Some(task) = WorkerReplyPayloadV1::claim_owned_task(&mut self.reply)? {
            self.purpose = Some(RetainedDataPurposeV1::Reply(task));
        }
        Ok(())
    }

    pub(in crate::net::packet_transaction) fn has_recovery_purpose(&self) -> bool {
        matches!(self.purpose, Some(RetainedDataPurposeV1::Recovery(_)))
    }

    pub(in crate::net::packet_transaction) fn cancel_data_purpose(&mut self) {
        match self.purpose.take() {
            Some(RetainedDataPurposeV1::Recovery(task)) => {
                self.recovery = Some(
                    task.cancel_before_submission()
                        .terminalize()
                        .unwrap_or_else(|_| {
                            fatal_invariant_or_shutdown_static(
                                "retained recovery cancellation failed",
                            )
                        }),
                );
            }
            Some(RetainedDataPurposeV1::Reply(task)) => {
                self.reply = Some(
                    task.cancel_before_submission()
                        .terminalize()
                        .unwrap_or_else(|_| {
                            fatal_invariant_or_shutdown_static("retained reply cancellation failed")
                        }),
                );
            }
            None => {}
        }
    }

    fn finish_data_purpose(&mut self, completed: &mut CompletedWorkerSyncSendV1) {
        match self.purpose.take() {
            Some(RetainedDataPurposeV1::Recovery(task)) => {
                self.recovery = Some(
                    task.bind_actual_sync_backend(completed)
                        .terminalize()
                        .unwrap_or_else(|_| {
                            fatal_invariant_or_shutdown_static(
                                "retained recovery completion failed",
                            )
                        }),
                );
            }
            Some(RetainedDataPurposeV1::Reply(task)) => {
                self.reply = Some(
                    task.bind_actual_sync_backend(completed)
                        .terminalize()
                        .unwrap_or_else(|_| {
                            fatal_invariant_or_shutdown_static("retained reply completion failed")
                        }),
                );
            }
            None => {}
        }
    }

    pub(in crate::net::packet_transaction) fn ordinary_packet_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        &mut WorkerTxPoolControlProducerV1,
        &mut WorkerRecoveryRetentionV1,
    ) {
        let resources = &mut **self;
        let retention = match &mut resources.purpose {
            Some(RetainedDataPurposeV1::Recovery(task)) => task.retention_mut(),
            _ => resources
                .recovery
                .as_mut()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("idle recovery endpoint absent")
                })
                .retention_mut(),
        };
        (&mut resources.pending, &mut resources.control, retention)
    }

    pub(in crate::net::packet_transaction) fn ordinary_retry_resources(
        &mut self,
    ) -> (&mut PendingIcmpDatagramV1, &mut WorkerRecoveryPayloadV1) {
        let resources = &mut **self;
        (
            &mut resources.pending,
            resources.recovery.as_mut().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("ordinary recovery endpoint retained")
            }),
        )
    }

    pub(in crate::net::packet_transaction) fn ordinary_reply_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        &mut WorkerRecoveryRetentionV1,
        &mut WorkerReplyPayloadV1,
    ) {
        let resources = &mut **self;
        (
            &mut resources.pending,
            resources
                .recovery
                .as_mut()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("ordinary recovery endpoint retained")
                })
                .retention_mut(),
            resources.reply.as_mut().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("ordinary reply endpoint retained")
            }),
        )
    }

    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn bootstrap(
        pending: PendingIcmpDatagramV1,
        control: WorkerTxPoolControlProducerV1,
        recovery: WorkerRecoveryPayloadV1,
        reply: WorkerReplyPayloadV1,
    ) -> Self {
        SyncCustodyBootstrapV1::for_test().initialize(pending, control, recovery, reply)
    }

    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn schedule(&self) -> Option<&IcmpRealtimeScheduleV1> {
        self.schedule.as_ref()
    }

    pub(in crate::net::packet_transaction) fn schedule_slot(
        &mut self,
    ) -> &mut Option<IcmpRealtimeScheduleV1> {
        &mut self.schedule
    }

    pub(super) fn packet_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        Option<IcmpPacketStageBudgetV1<'_>>,
    ) {
        let resources = &mut **self;
        (
            &mut resources.pending,
            resources
                .schedule
                .as_mut()
                .map(IcmpRealtimeScheduleV1::packet_stage_budget),
        )
    }

    pub(in crate::net::packet_transaction) fn finish_for_worker_shutdown(
        mut self,
    ) -> Result<PendingIcmpDatagramFinalityV1, RuntimeFailure> {
        self.cancel_data_purpose();
        let mut storage =
            ManuallyDrop::into_inner(self.resources.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("idle shutdown lost resources")
            }));
        let resources = storage.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("idle shutdown lost initialized storage")
        });
        if resources.prepared_task.is_some()
            || resources.prepared_snapshot.is_some()
            || resources.terminal_attempt.is_some()
        {
            fatal_invariant_or_shutdown_static("idle shutdown retained unfinished send custody");
        }
        drop(storage);
        if let Some(schedule) = resources.schedule {
            schedule.finish_timing_summary(resources.pending.audit_evidence());
        }
        let mut recovery = resources.recovery.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("shutdown lost recovery endpoint")
        });
        let mut reply = resources
            .reply
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("shutdown lost reply endpoint"));
        let recovery_result = recovery.finish_for_worker_shutdown();
        let reply_result = finish_reply_payload_for_worker_shutdown(&mut reply);
        let packets = resources.pending.finish_for_worker_shutdown();
        resources.control.terminal_release()?;
        recovery.terminal_release();
        reply.terminal_release();
        recovery_result?;
        reply_result?;
        packets
    }
}

#[must_use = "persistent terminal owns its exact pending queue and schedule"]
pub(in crate::net::packet_transaction) struct PersistentSyncTerminalV1 {
    idle: ManuallyDrop<Option<IdleSyncCustodyV1>>,
}

impl PersistentSyncTerminalV1 {
    pub(super) fn control_completed(completed: CompletedPersistentControlCustodyV1) -> Self {
        Self {
            idle: ManuallyDrop::new(Some(completed.into_idle())),
        }
    }
    pub(super) fn cancelled(mut idle: IdleSyncCustodyV1) -> Self {
        idle.cancel_data_purpose();
        let task = idle.prepared_task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent cancellation lost stored packet")
        });
        if idle.pending.complete(task).is_err() {
            fatal_invariant_or_shutdown_static(
                "persistent cancellation lost exact pending authority",
            );
        }
        idle.prepared_snapshot = None;
        Self {
            idle: ManuallyDrop::new(Some(idle)),
        }
    }

    pub(super) fn submitted_retained(completed: CompletedPersistentDataCustodyV1) -> Self {
        Self {
            idle: ManuallyDrop::new(Some(completed.into_idle())),
        }
    }

    pub(in crate::net::packet_transaction) fn finish_cancelled(mut self) -> IdleSyncCustodyV1 {
        if self
            .idle
            .as_ref()
            .is_some_and(|idle| idle.terminal_attempt.is_some())
        {
            fatal_invariant_or_shutdown_static("backend completion requires its finality sink");
        }
        self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent terminal lost idle custody")
        })
    }
}

impl CompleteClientWorkerV1<'_> {
    #[cfg(all(test, loom))]
    pub(in crate::net::packet_transaction) fn execute_retained_model(
        &mut self,
        mode: RetainedTerminalModelV1,
    ) {
        let resources = self
            .resources
            .as_deref_mut()
            .expect("complete worker resources");
        let mut permit = resources
            .state
            .send
            .begin_serving_iteration()
            .expect("exact worker serving permit");
        let published = permit.installed();
        let custody = resources
            .state
            .sync_payload
            .take()
            .expect("worker retained custody");
        let terminal = match custody {
            SyncWorkerCustodyV1::Data(prepared) => match mode {
                RetainedTerminalModelV1::Exact => prepared.execute(
                    &mut resources.context,
                    &published.bundle,
                    &mut published.primary,
                ),
                RetainedTerminalModelV1::SkipSnapshotRevalidation => prepared
                    .execute_without_snapshot_revalidation_for_model(
                        &mut resources.context,
                        &published.bundle,
                        &mut published.primary,
                    ),
                RetainedTerminalModelV1::RequirePublicationEpoch => prepared
                    .execute_requiring_publication_epoch_for_model(
                        &mut resources.context,
                        &published.bundle,
                        &mut published.primary,
                    ),
            },
            SyncWorkerCustodyV1::Control(prepared) => prepared.execute(
                &mut resources.context,
                &published.bundle,
                &mut published.primary,
            ),
            SyncWorkerCustodyV1::Idle(_) => {
                panic!("execution requires the worker's actual prepared owner")
            }
        };
        resources.state.sync_terminal = Some(ManuallyDrop::new(terminal));
        resources.state.active_serving = Some(ManuallyDrop::new(permit));
        self.finish_pending_terminal();
    }

    pub(in crate::net::packet_transaction) fn finish_pending_terminal(&mut self) {
        let mut terminal_failure = None;
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete client resources already consumed")
        });
        if let Some(terminal) = resources.state.sync_terminal.take() {
            let mut terminal = ManuallyDrop::into_inner(terminal);
            let permit = resources
                .state
                .active_serving
                .as_deref_mut()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "client terminal lost its exact serving permit",
                    )
                });
            let send = permit.installed();
            let idle = terminal.idle.as_mut().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("persistent terminal lost idle custody")
            });
            if let Some(attempt) = idle.terminal_attempt.take() {
                match attempt {
                    SyncSendAttemptV1::Complete(mut completed) => {
                        idle.finish_data_purpose(&mut completed);
                        #[cfg(any(test, feature = "authority-audit"))]
                        if completed.payload().is_some()
                            && matches!(
                                completed.result().outcome(),
                                HandledSendOutcome::Sent { .. }
                            )
                        {
                            record_forwarded_packet(CLIENT_TO_UPSTREAM);
                        }
                        let (payload, result) = idle
                            .pending
                            .complete_from_actual_send(completed)
                            .unwrap_or_else(|_| {
                                fatal_invariant_or_shutdown_static(
                                    "persistent packet terminal failed",
                                )
                            })
                            .into_terminal_parts();
                        if let Some(payload) = payload
                            && send
                                .receiver
                                .bind_terminal_payload_v1(payload, resources.context.stats)
                                .terminalize()
                                .is_err()
                        {
                            terminal_failure.get_or_insert_with(|| {
                                RuntimeFailure::fatal_static(
                                    "persistent receive-buffer terminal failed",
                                )
                            });
                        }
                        let (recovery, deferred) = result.into_dispatch_continuations();
                        if recovery.is_some() {
                            fatal_invariant_or_shutdown_static(
                                "persistent packet terminal retained unconsumed recovery",
                            );
                        }
                        if let Some(deferred) = deferred
                            && let Err(error) = publish_deferred_upstream_control(
                                &mut resources.state.deferred_upstream_control,
                                &send.bundle,
                                &send.primary,
                                deferred,
                            )
                        {
                            terminal_failure.get_or_insert(error);
                        }
                    }
                    SyncSendAttemptV1::Failed(failure) => {
                        idle.cancel_data_purpose();
                        let (task, failure) = failure.into_parts();
                        let completion_failure = idle.pending.complete(task).err();
                        let backend_failure = match failure {
                            PayloadSendFailureV1::Runtime(error) => Some(error),
                            failure if is_retryable_outbound_session_race(&failure) => None,
                            _ => Some(RuntimeFailure::fatal_static(
                                "persistent backend terminal failed",
                            )),
                        };
                        if let Some(error) = completion_failure.or(backend_failure) {
                            terminal_failure.get_or_insert(error);
                        }
                    }
                }
            }
            resources.state.sync_payload = Some(super::SyncWorkerCustodyV1::Idle(
                terminal.finish_cancelled(),
            ));
        }
        if let Some(permit) = resources.state.active_serving.take() {
            resources.state.send = ManuallyDrop::into_inner(permit).finish();
        }
        if let Some(error) = terminal_failure {
            resources.state.retain_iteration_failure(error);
        }
    }
}

impl Drop for PersistentSyncTerminalV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-persistent-sync-terminal|drop"]
    fn drop(&mut self) {
        if self.idle.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

#[cfg(all(test, not(loom)))]
pub(super) mod prepared_owner_test_support {
    use super::IdleSyncCustodyV1;
    use crate::control_plane::{
        ControlPlaneTxIdentityAuthorityV1, ControlTxPoolControlsV1, IcmpSequenceControlOwnersV1,
        PendingControlWakeConsumerV1, PreparedOwnerControlRecoveryPayloadsV1,
        PreparedOwnerControlReplyPayloadsV1, PreparedOwnerControlSyncPayloadsV1,
        pending_control_wake_v1, recovery_payload_lanes_v1, reply_payload_lanes_v1,
        sync_payload_lanes_v1, tx_pool_control_lanes_v1,
    };
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::flow_state::PreparedReplyIdControlSendV1;
    use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
    use crate::net::packet_transaction::admission_test_support::test_config;
    use crate::net::payload::BufferedPayload;
    use std::sync::Arc;
    use std::time::Duration;

    /// Complete bounded lane graph retained beside a Miri ownership boundary.
    /// The storage is issued by the same test workspace dimensions as the
    /// production constructors; only physical socket I/O is absent.
    #[must_use = "the bounded Miri lane graph must reach normal finality"]
    pub(in crate::net::packet_transaction::dispatch) struct MiriCustodyGraphV1 {
        reset: PreparedOwnerControlSyncPayloadsV1,
        control: ControlTxPoolControlsV1,
        recovery: PreparedOwnerControlRecoveryPayloadsV1,
        reply: PreparedOwnerControlReplyPayloadsV1,
        wake: PendingControlWakeConsumerV1,
        flow: Arc<FlowRuntimeStateV1>,
    }

    #[must_use = "published control fixture must consume its exact completion"]
    pub(in crate::net::packet_transaction::dispatch) struct PublishedMiriControlGraphV1 {
        graph: MiriCustodyGraphV1,
    }

    impl MiriCustodyGraphV1 {
        pub(in crate::net::packet_transaction::dispatch) fn new(
            flow: Arc<FlowRuntimeStateV1>,
            payload: Option<BufferedPayload>,
        ) -> (IdleSyncCustodyV1, Self) {
            let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1))
                .expect("bounded sync-payload workspace");
            let mut pending = bootstrap.take_worker(0).expect("worker payload lane");
            if let Some(payload) = payload {
                pending
                    .admit_or_supersede(payload)
                    .expect_admitted("bounded Miri packet");
            }
            let reset = bootstrap
                .take_control_plane()
                .expect("control payload lane");
            let (wake_producer, wake) = pending_control_wake_v1();
            let mut controls = tx_pool_control_lanes_v1(1, &wake_producer).expect("control lanes");
            let control_worker = controls
                .take_worker(0)
                .expect("control worker lane")
                .bind_flow_owner(Arc::clone(&flow));
            let control = controls.take_control_plane().expect("control endpoint");
            let mut recoveries =
                recovery_payload_lanes_v1(1, &wake_producer).expect("recovery lanes");
            let recovery_worker = recoveries
                .take_client_worker(0)
                .expect("recovery worker lane");
            let recovery = recoveries.take_control_plane().expect("recovery endpoint");
            let mut replies = reply_payload_lanes_v1(1, &wake_producer).expect("reply lanes");
            let reply_worker = replies.take_worker(0).expect("reply worker lane");
            let reply = replies.take_control_plane().expect("reply endpoint");
            wake_producer.terminal_release();
            (
                IdleSyncCustodyV1::bootstrap(
                    pending,
                    control_worker,
                    recovery_worker,
                    reply_worker,
                ),
                Self {
                    reset,
                    control,
                    recovery,
                    reply,
                    wake,
                    flow,
                },
            )
        }

        pub(in crate::net::packet_transaction::dispatch) fn publish_control_task(
            mut self,
            task: PreparedReplyIdControlSendV1,
        ) -> PublishedMiriControlGraphV1 {
            self.control
                .publish_prepared_task_for_test(&self.flow, task);
            PublishedMiriControlGraphV1 { graph: self }
        }

        pub(in crate::net::packet_transaction::dispatch) fn finish(
            self,
            idle: IdleSyncCustodyV1,
        ) -> [Option<BufferedPayload>; 3] {
            let packets = idle
                .finish_for_worker_shutdown()
                .expect("idle custody normal shutdown")
                .into_payloads();
            self.reset.finish_for_shutdown();
            self.control
                .terminal_release()
                .expect("control endpoint normal finality");
            self.recovery
                .terminal_release()
                .expect("recovery endpoint normal finality");
            self.reply
                .terminal_release()
                .expect("reply endpoint normal finality");
            drop(self.wake);
            packets
        }
    }

    impl PublishedMiriControlGraphV1 {
        pub(in crate::net::packet_transaction::dispatch) fn complete(
            mut self,
        ) -> MiriCustodyGraphV1 {
            #[cfg(miri)]
            let client = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&self.graph.flow);
            #[cfg(not(miri))]
            let client = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&self.graph.flow);
            #[cfg(miri)]
            let upstream = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&self.graph.flow);
            #[cfg(not(miri))]
            let upstream = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&self.graph.flow);
            let client_liveness = client.liveness_probe_for_test();
            let upstream_liveness = upstream.liveness_probe_for_test();
            let mut sequences =
                IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1)
                    .expect("bounded directional sequence owners");
            let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
            self.graph.control.complete_one_send_for_test(
                std::slice::from_ref(&self.graph.flow),
                &mut sequences,
                &mut identity,
                &test_config(Default::default()),
            );
            sequences.retire_control_plane();
            assert_eq!(client_liveness.arenas_are_live(), [false, false]);
            assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
            self.graph
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    #[cfg(not(miri))]
    use super::SyncCustodyBootstrapV1;
    use super::{IdleSyncCustodyV1, PersistentSyncTerminalV1};
    use crate::allocation_test_support::count_allocations;
    #[cfg(not(miri))]
    use crate::allocation_test_support::count_deallocations;
    use crate::cli::SupportedProtocol::ICMP;
    use crate::control_plane::test_support::begin_due_attempt;
    use crate::control_plane::{
        pending_control_wake_v1, recovery_payload_lanes_v1, reply_payload_lanes_v1,
        sync_payload_lanes_v1, tx_pool_control_lanes_v1,
    };
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::ClientFlowKey::Udp;
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::packet_transaction::AdmittedPacketIdentityV1;
    use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use crate::net::payload::{BufferedPayload, PayloadEvent};
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use std::mem::forget;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[cfg(not(miri))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-sync-custody-bootstrap|drop"]
    fn bootstrap_abandonment_keeps_storage_until_explicit_empty_cancellation() {
        let abandoned = SyncCustodyBootstrapV1::for_test();
        let (((), frees), allocations) =
            count_allocations(|| count_deallocations(|| drop(abandoned)));
        assert_eq!(allocations, 0, "armed startup unwind must not allocate");
        assert_eq!(
            frees, 0,
            "armed startup unwind must not deallocate custody storage"
        );
        let empty = SyncCustodyBootstrapV1::for_test();
        let (((), allocations), frees) =
            count_deallocations(|| count_allocations(|| empty.cancel_empty()));
        assert_eq!(allocations, 0);
        assert_eq!(
            frees, 1,
            "explicit empty cancellation retires exactly its one allocation"
        );
    }

    #[cfg(not(miri))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-persistent-sync-terminal|drop"]
    fn opaque_terminal_returns_exact_idle_custody_and_abandons_without_cleanup() {
        for abandon in [false, true] {
            terminal_custody_case(abandon);
        }
    }

    #[cfg(miri)]
    #[test]
    #[doc = "pkthere-miri|Common synchronized custody ManuallyDrop storage preserves and returns its exact packet once through normal terminal|pkthere|--bin|pkthere|net::packet_transaction::dispatch::sync_custody::tests::common_custody_normal_terminal_preserves_and_returns_one_packet"]
    #[doc = "pkthere-allocation-supplement|common-sync-custody-normal-terminal-v1"]
    fn common_custody_normal_terminal_preserves_and_returns_one_packet() {
        terminal_custody_case(false);
    }

    fn terminal_custody_case(abandon: bool) {
        let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).expect("lanes");
        let mut pending = bootstrap.take_worker(0).expect("worker owner");
        let control_resets = bootstrap.take_control_plane().expect("control owner");
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut controls = tx_pool_control_lanes_v1(1, &wake).expect("control lanes");
        let control = controls
            .take_worker(0)
            .expect("control worker")
            .bind_flow_owner(Arc::new(FlowRuntimeStateV1::for_single_owner_test()));
        let control_consumer = controls.take_control_plane().expect("control endpoint");
        let mut recoveries = recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
        let recovery_consumer = recoveries.take_control_plane().expect("recovery endpoint");
        let recovery = recoveries.take_client_worker(0).expect("recovery worker");
        let mut replies = reply_payload_lanes_v1(1, &wake).expect("reply lanes");
        let reply_consumer = replies.take_control_plane().expect("reply endpoint");
        let reply = replies.take_worker(0).expect("reply worker");
        let now = Instant::now();
        let packet = BufferedPayload::from_event_at_with_identity_for_test(
            &PayloadEvent::user_payload_plain(ICMP, b"whole terminal custody"),
            None,
            now,
            Some(AdmittedPacketIdentityV1::for_test_exact(
                Udp(LogicalEndpoint::from_socket_addr(SocketAddr::from((
                    [127, 0, 0, 1],
                    41091,
                )))),
                None,
                1,
                1,
            )),
        );
        assert!(
            pending
                .admit_or_supersede(packet)
                .expect_admitted("admit packet")
                .is_none()
        );
        let task = begin_due_attempt(&mut pending).expect("task belongs to pending queue");
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .expect("schedule");
        let mut returned = None;
        let _terminal = schedule
            .claim_due_owned(now + period, &mut returned)
            .expect("due")
            .complete_backend_preparation_rejected()
            .expect("actual no-send stage");
        let mut idle = IdleSyncCustodyV1::bootstrap(pending, control, recovery, reply);
        idle.schedule = returned;
        idle.prepared_task = Some(task);
        let terminal = PersistentSyncTerminalV1::cancelled(idle);
        if abandon {
            let ((), allocations) = count_allocations(|| drop(terminal));
            assert_eq!(
                allocations, 0,
                "armed terminal Drop must not clean up packet custody"
            );
            forget(bootstrap);
        } else {
            let (idle, allocations) = count_allocations(|| terminal.finish_cancelled());
            assert_eq!(allocations, 0);
            assert_eq!(
                idle.schedule()
                    .expect("same slot authority")
                    .audit_evidence()
                    .assigned_slots,
                1
            );
            let packets = idle
                .finish_for_worker_shutdown()
                .expect("exact queue finality")
                .into_payloads();
            assert_eq!(
                packets.iter().flatten().count(),
                1,
                "one complete packet owner returns"
            );
            control_resets.finish_for_shutdown();
            control_consumer.terminal_release().unwrap();
            recovery_consumer.terminal_release().unwrap();
            reply_consumer.terminal_release().unwrap();
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl IdleSyncCustodyV1 {
    pub(super) fn ready_wake_for_test() -> UdpSocket {
        let wake = UdpSocket::bind("127.0.0.1:0").unwrap();
        wake.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        wake.send_to(b"wake", wake.local_addr().unwrap()).unwrap();
        assert_eq!(wake.peek(&mut [0; 4]).unwrap(), 4);
        wake
    }

    pub(super) fn observe_actual_idle_wait_for_test(self, wake: &UdpSocket) -> Self {
        let mut custody = SyncWorkerCustodyV1::Idle(self);
        let (ready, allocations) = crate::allocation_test_support::count_allocations(|| {
            custody
                .wait_for_wake_deadline(wake, Instant::now() + Duration::from_millis(1))
                .unwrap()
        });
        assert!(ready);
        assert_eq!(allocations, 0);
        let SyncWorkerCustodyV1::Idle(idle) = custody else {
            panic!("wait changed custody")
        };
        idle
    }
}

impl<'anchor> SyncWorkerCustodyV1<'anchor> {
    pub(in crate::net::packet_transaction) fn ordinary_packet_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        &mut WorkerTxPoolControlProducerV1,
        &mut WorkerRecoveryRetentionV1,
    ) {
        match self {
            Self::Idle(idle) => idle.ordinary_packet_resources(),
            Self::Data(prepared) => prepared.idle_resources().ordinary_packet_resources(),
            Self::Control(prepared) => prepared.idle_resources().ordinary_packet_resources(),
        }
    }
    pub(in crate::net::packet_transaction) fn control(
        &mut self,
    ) -> &mut WorkerTxPoolControlProducerV1 {
        self.packet_control().1
    }

    pub(in crate::net::packet_transaction) fn packet_control(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        &mut WorkerTxPoolControlProducerV1,
    ) {
        let idle = match self {
            Self::Idle(idle) => idle,
            Self::Data(prepared) => prepared.idle_resources(),
            Self::Control(prepared) => prepared.idle_resources(),
        };
        let resources = &mut **idle;
        (&mut resources.pending, &mut resources.control)
    }
    pub(in crate::net::packet_transaction) fn prepared_mut(
        &mut self,
    ) -> Option<PreparedSyncBorrowV1<'_, 'anchor>> {
        match self {
            Self::Data(prepared) => Some(PreparedSyncBorrowV1::Data(prepared)),
            Self::Control(prepared) => Some(PreparedSyncBorrowV1::Control(prepared)),
            Self::Idle(_) => None,
        }
    }
    pub(in crate::net::packet_transaction) fn timing_wait(
        &mut self,
    ) -> Option<&mut IcmpTimingCaptureV1> {
        match self {
            Self::Idle(idle) => idle
                .schedule_slot()
                .as_mut()
                .map(|schedule| schedule.timing_capture()),
            Self::Data(prepared) => Some(prepared.timing_capture()),
            Self::Control(prepared) => Some(prepared.timing_capture()),
        }
    }

    pub(in crate::net::packet_transaction) fn bind_worker_scheduling_clock(
        &mut self,
        clock: ClientSchedulingClockV1,
    ) {
        let idle = match self {
            Self::Idle(idle) => idle,
            Self::Data(prepared) => prepared.idle_resources(),
            Self::Control(prepared) => prepared.idle_resources(),
        };
        if let Some(schedule) = idle.schedule_slot().as_mut() {
            schedule.bind_worker_scheduling_clock(clock);
        }
    }

    pub(in crate::net::packet_transaction) fn wait_for_wake_deadline(
        &mut self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> std::io::Result<bool> {
        // The idle owner already owns the next absolute assignment. Its actual
        // wait must remain in that same capture if preparation is never reached.
        let mut capture = self.timing_wait();
        let wait = deadline.saturating_duration_since(Instant::now());
        if let Some(capture) = capture.as_mut() {
            capture.wait_started_until(deadline, wait);
        }
        let result = wait_until_wake_deadline(wake, deadline);
        if let Some(capture) = capture.as_mut() {
            capture.wait_resumed(wait);
        }
        result
    }
    pub(in crate::net::packet_transaction) fn packet_resources(
        &mut self,
        clock: ClientSchedulingClockV1,
    ) -> (
        &mut PendingIcmpDatagramV1,
        Option<IcmpPacketStageBudgetV1<'_>>,
    ) {
        let (pending, budget) = match self {
            Self::Idle(idle) => idle.packet_resources(),
            Self::Data(prepared) => prepared.packet_resources(),
            Self::Control(prepared) => prepared.packet_resources(),
        };
        (
            pending,
            budget.map(|budget| budget.with_worker_clock(clock)),
        )
    }
    pub(in crate::net::packet_transaction) fn pending(&self) -> &PendingIcmpDatagramV1 {
        match self {
            Self::Idle(idle) => &idle.pending,
            Self::Data(prepared) => prepared.pending(),
            Self::Control(prepared) => prepared.pending(),
        }
    }

    pub(in crate::net::packet_transaction) fn pending_mut(&mut self) -> &mut PendingIcmpDatagramV1 {
        match self {
            Self::Idle(idle) => &mut idle.pending,
            Self::Data(prepared) => &mut prepared.idle_resources().pending,
            Self::Control(prepared) => &mut prepared.idle_resources().pending,
        }
    }

    pub(in crate::net::packet_transaction) fn idle_mut(&mut self) -> &mut IdleSyncCustodyV1 {
        match self {
            Self::Idle(idle) => idle,
            Self::Data(_) | Self::Control(_) => {
                fatal_invariant_or_shutdown_static("prepared custody cannot lend another slot")
            }
        }
    }
}
