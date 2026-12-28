use super::{ClientLoopState, TxRolloverWorkerTransitionV1, sync_payload_mut};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::control_plane::PendingIcmpDatagramFinalityV1;
use crate::net::packet_transaction::WorkerSendServingPermitV1;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_loop::ActivatedClientFlowPacketV1;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::sync_buffer::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::worker_state_publication::{
    client_resource_retirement_failure, retire_worker_send_participant_v1,
};
use crate::net::packet_transaction::{ClientWorkerResourcesV1, CompleteClientWorkerV1};
use crate::net::packet_transaction::{PacketDisposition, log_packet_disposition};
use crate::net::payload::BufferedPayload;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::mem::ManuallyDrop;

impl ClientLoopState<'_> {
    pub(super) fn service_worker_local_packet_finality(
        &mut self,
        context: &mut ClientWorkerContext<'_>,
        send_permit: &mut WorkerSendServingPermitV1,
    ) -> Result<(), RuntimeFailure> {
        let retired = sync_payload_mut(&mut self.sync_payload).take_retired()?;
        if let Some(retired) = retired {
            let finality = WorkerSyncPayloadFinalityV1::for_receiver(
                &mut send_permit.installed().receiver,
                context.stats,
            );
            retired
                .bind_worker_finality(finality, context.cfg)
                .terminalize()?;
        }
        let expired = sync_payload_mut(&mut self.sync_payload).expire_stale_now()?;
        if let Some(expired) = expired {
            let finality = WorkerSyncPayloadFinalityV1::for_receiver(
                &mut send_permit.installed().receiver,
                context.stats,
            );
            expired
                .bind_worker_finality(finality, context.cfg)
                .terminalize()?;
        }
        Ok(())
    }

    fn finish_tx_rollover_for_worker_shutdown(&mut self) -> Option<BufferedPayload> {
        self.tx_rollover
            .take()
            .and_then(TxRolloverWorkerTransitionV1::into_shutdown_payload)
    }
}

impl<'runtime> CompleteClientWorkerV1<'runtime> {
    pub(in crate::net::packet_transaction) fn into_shutdown(
        mut self,
    ) -> ShutdownPacketFinalityOwnersV1<'runtime> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("client shutdown lost complete worker resources")
        });
        if resources.state.active_serving.is_some() || resources.state.sync_terminal.is_some() {
            fatal_invariant_or_shutdown_static(
                "client shutdown retained unfinished serving authority",
            );
        }
        super::sync_slot::cancel_retained_for_shutdown(
            &mut resources.context,
            &mut resources.state,
        );
        let retained_failure = resources.state.pending_iteration_failure.take();
        let state = &mut resources.state;
        let control_failure = super::sync_custody_mut(&mut state.sync_payload)
            .control()
            .finish_control_send_for_worker_shutdown()
            .err();
        let rollover_payload = state.finish_tx_rollover_for_worker_shutdown();
        let client_flow_payload = state
            .client_flow_transitions
            .take()
            .and_then(ClientFlowWorkerTransitionV1::finish_for_worker_shutdown);
        let activated_payload = state
            .activated_client_packet
            .take()
            .map(ActivatedClientFlowPacketV1::into_payload);
        let stale_payload = state
            .stale_association_transitions
            .take()
            .and_then(StaleAssociationWorkerTransitionV1::finish_for_worker_shutdown);
        let rx_payload = state.rx_control.finish_for_worker_shutdown();
        let sync_finality =
            super::take_idle_custody(&mut state.sync_payload).finish_for_worker_shutdown();
        let (sync_failure, sync_finality) = match sync_finality {
            Ok(finality) => (None, Some(finality)),
            Err(failure) => (Some(failure), None),
        };
        ShutdownPacketFinalityOwnersV1 {
            worker: Some(ManuallyDrop::new(self)),
            rollover_payload: ManuallyDrop::new(rollover_payload),
            client_flow_payload: ManuallyDrop::new(client_flow_payload),
            activated_payload: ManuallyDrop::new(activated_payload),
            stale_payload: ManuallyDrop::new(stale_payload),
            rx_payload: ManuallyDrop::new(rx_payload),
            sync_finality: ManuallyDrop::new(sync_finality),
            control_failure,
            sync_failure,
            first_failure: retained_failure,
            armed: true,
        }
    }
}

#[must_use = "shutdown packet finality must reclaim every retained payload"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct ShutdownPacketFinalityOwnersV1<'runtime> {
    worker: Option<ManuallyDrop<CompleteClientWorkerV1<'runtime>>>,
    rollover_payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    client_flow_payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    activated_payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    stale_payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    rx_payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    sync_finality: std::mem::ManuallyDrop<Option<PendingIcmpDatagramFinalityV1>>,
    control_failure: Option<RuntimeFailure>,
    sync_failure: Option<RuntimeFailure>,
    first_failure: Option<RuntimeFailure>,
    armed: bool,
}

impl Drop for ShutdownPacketFinalityOwnersV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-packet-finality-shutdownpacketfinalityowners-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(33));
        }
    }
}

#[derive(Clone, Copy)]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum ShutdownPayloadKindV1 {
    Rollover,
    ClientFlow,
    Activated,
    StaleAssociation,
    RxControl,
    Sync,
}

#[derive(Clone, Copy)]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum ShutdownFinalityFailureV1 {
    PublicationAcquire,
    ControlSend,
    SyncTransaction,
    Reclaim(ShutdownPayloadKindV1),
}

impl ShutdownPacketFinalityOwnersV1<'_> {
    pub(in crate::net::packet_transaction) fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let worker = self.worker.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("shutdown finality lost its complete worker")
        });
        let resources = worker.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("shutdown finality lost its worker resources")
        });
        macro_rules! record_failure {
            ($failure:expr) => {{
                let message = shutdown_finality_failure_message_v1($failure);
                crate::runtime_support::publish_process_fatal_static(message);
                if self.first_failure.is_none() {
                    self.first_failure = Some(
                        crate::runtime_support::RuntimeFailure::fatal_static(message),
                    );
                }
            }};
        }
        if self.control_failure.take().is_some() {
            record_failure!(ShutdownFinalityFailureV1::ControlSend);
        }
        if self.sync_failure.take().is_some() {
            record_failure!(ShutdownFinalityFailureV1::SyncTransaction);
        }
        match resources.state.send.begin_serving_iteration() {
            Ok(mut serving) => {
                let receiver = &mut serving.installed().receiver;
                let stats = &mut *resources.context.stats;
                macro_rules! reclaim_payload {
                    ($payload:expr, $kind:expr) => {{
                        if let Some(payload) = $payload {
                            let trace = payload.trace();
                            if receiver
                                .bind_terminal_payload_v1(payload, stats)
                                .terminalize()
                                .is_err()
                            {
                                record_failure!(ShutdownFinalityFailureV1::Reclaim($kind));
                            } else if let Some(trace) = trace {
                                // These fields contain only preterminal transition or
                                // promotion owners. This consuming worker shutdown is
                                // their cause; callers cannot supply another reason.
                                log_packet_disposition(
                                    resources.context.cfg,
                                    trace,
                                    PacketDisposition::DropShutdown,
                                );
                            } else {
                                record_failure!(ShutdownFinalityFailureV1::Reclaim($kind));
                            }
                        }
                    }};
                }
                let rollover = self.rollover_payload.take();
                reclaim_payload!(rollover, ShutdownPayloadKindV1::Rollover);
                let client_flow = self.client_flow_payload.take();
                reclaim_payload!(client_flow, ShutdownPayloadKindV1::ClientFlow);
                let activated = self.activated_payload.take();
                reclaim_payload!(activated, ShutdownPayloadKindV1::Activated);
                let stale = self.stale_payload.take();
                reclaim_payload!(stale, ShutdownPayloadKindV1::StaleAssociation);
                let rx = self.rx_payload.take();
                reclaim_payload!(rx, ShutdownPayloadKindV1::RxControl);
                if let Some(finality) = self.sync_finality.take()
                    && finality
                        .bind_worker_finality(
                            WorkerSyncPayloadFinalityV1::for_receiver(receiver, stats),
                            resources.context.cfg,
                        )
                        .terminalize()
                        .is_err()
                {
                    record_failure!(ShutdownFinalityFailureV1::Reclaim(
                        ShutdownPayloadKindV1::Sync
                    ));
                }
                resources.state.send = serving.finish();
            }
            Err(_) => {
                record_failure!(ShutdownFinalityFailureV1::PublicationAcquire);
                let stats = &mut *resources.context.stats;
                for payload in [
                    self.rollover_payload.take(),
                    self.client_flow_payload.take(),
                    self.activated_payload.take(),
                    self.stale_payload.take(),
                    self.rx_payload.take(),
                ]
                .into_iter()
                .flatten()
                {
                    payload.bind_retire_without_send(stats).terminalize();
                }
                if let Some(finality) = self.sync_finality.take() {
                    finality.terminalize_retired(stats);
                }
            }
        }
        #[cfg(any(test, feature = "authority-audit"))]
        super::record_worker_phase(super::ResourceRetirement);
        let worker = ManuallyDrop::into_inner(self.worker.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("shutdown finality consumed its worker twice")
        }));
        let ClientWorkerResourcesV1 { context: _, state } = worker.into_finality_resources();
        let cleanup = retire_worker_send_participant_v1(state.send)
            .map_err(client_resource_retirement_failure);
        state.deferred_upstream_control.terminal_release();
        if let Some(payload) = state.rx_control.terminal_release() {
            let _retained_until_process_exit = ManuallyDrop::new(payload);
            publish_process_fatal_static(
                "Rx-control lane retained a packet after worker packet finality",
            );
        }
        self.armed = false;
        match self.first_failure.take() {
            Some(failure) => Err(failure),
            None => cleanup,
        }
    }
}

fn shutdown_finality_failure_message_v1(failure: ShutdownFinalityFailureV1) -> &'static str {
    match failure {
        ShutdownFinalityFailureV1::PublicationAcquire => {
            "sync shutdown lost worker receive ownership"
        }
        ShutdownFinalityFailureV1::ControlSend => {
            "control-send worker finality failed before stats sealing"
        }
        ShutdownFinalityFailureV1::SyncTransaction => "sync packet finality transaction failed",
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::Rollover) => {
            "Tx rollover shutdown failed to reclaim receive storage"
        }
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::ClientFlow) => {
            "client-flow shutdown failed to reclaim receive storage"
        }
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::Activated) => {
            "activated client-flow shutdown failed to reclaim receive storage"
        }
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::StaleAssociation) => {
            "stale-association shutdown failed to reclaim receive storage"
        }
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::RxControl) => {
            "Rx-control shutdown failed to reclaim receive storage"
        }
        ShutdownFinalityFailureV1::Reclaim(ShutdownPayloadKindV1::Sync) => {
            "sync shutdown failed to reclaim receive storage"
        }
    }
}
