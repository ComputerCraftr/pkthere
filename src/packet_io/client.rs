use super::SyncCustodyBootstrapV1;
use super::{CLIENT_TO_UPSTREAM, IcmpUnstartedScheduleV1};
use crate::cli::RuntimeConfig;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::WorkerClientFlowTransitionReadyV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerRecoveryPayloadV1;
use crate::control_plane::WorkerReplyPayloadV1;
use crate::control_plane::WorkerRxControlV1;
use crate::control_plane::WorkerStaleAssociationTransitionReadyV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::control_plane::WorkerTxRolloverReadyV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::ReceiveFailure;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::{FlowReaderLane, WorkerFlowSharedV1};
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::client_loop::ClientStartupResourcesV1;
use crate::net::packet_transaction::client_loop::run;
use crate::net::packet_transaction::receive::ServingReceiveErrorV1;
use crate::runtime_support::RuntimeStopSourceV1;
use crate::runtime_support::WorkerBootstrapTokenV1;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;
use std::io;
use std::time::Instant;

pub(crate) struct ClientWorkerContext<'a> {
    pub(crate) t_start: Instant,
    pub(crate) cfg: &'a RuntimeConfig,
    pub(crate) worker_id: usize,
    pub(crate) flow_lane: FlowReaderLane,
    pub(crate) flow_state: &'a WorkerFlowSharedV1,
    pub(crate) stats: &'a mut StatsRecorder,
    pub(crate) sync_schedule: Option<IcmpUnstartedScheduleV1>,
    pub(crate) sync_custody_storage: Option<SyncCustodyBootstrapV1>,
    pub(crate) sequence_anchor: &'a WorkerIcmpSequenceCapabilityV1,
    pub(crate) worker_pair_id: usize,
    pub(crate) exit_code_set: &'a dyn RuntimeStopSourceV1,
    pub(crate) client_flow_transitions: Option<WorkerClientFlowTransitionReadyV1>,
    pub(crate) stale_association_transitions: Option<WorkerStaleAssociationTransitionReadyV1>,
    pub(crate) deferred_upstream_control: Option<WorkerDeferredUpstreamControlProducerV1>,
    pub(crate) tx_pool_control: Option<WorkerTxPoolControlProducerV1>,
    pub(crate) tx_rollover: Option<WorkerTxRolloverReadyV1>,
    pub(crate) sync_payload: Option<PendingIcmpDatagramV1>,
    pub(crate) recovery_payload: Option<WorkerRecoveryPayloadV1>,
    pub(crate) rx_control: Option<WorkerRxControlV1>,
    pub(crate) reply_payload: Option<WorkerReplyPayloadV1>,
}

pub(super) fn handle_receive_error(
    context: &mut ClientWorkerContext<'_>,
    failure: ServingReceiveErrorV1,
) -> Result<(), crate::runtime_support::RuntimeFailure> {
    let error = failure.error();
    if error.kind() != io::ErrorKind::WouldBlock && error.kind() != io::ErrorKind::TimedOut {
        publish_worker_reason(
            Error,
            ReceiveFailure,
            [
                error
                    .raw_os_error()
                    .and_then(|code| u64::try_from(code).ok())
                    .unwrap_or(u64::MAX),
                failure.internal_failure_code(),
                failure.internal_failure_detail(),
                0,
            ],
        )
        .discard_observational();
        context.stats.receive_error(CLIENT_TO_UPSTREAM);
        if !failure.is_recoverable() {
            publish_process_fatal_static("client receive operation failed while serving");
            return Err(crate::runtime_support::RuntimeFailure::fatal_static(
                "client receive operation failed while serving",
            ));
        }
    }
    Ok(())
}

pub(super) fn handle_worker_wake_error(
    context: &mut ClientWorkerContext<'_>,
    error: io::Error,
) -> crate::runtime_support::RuntimeFailure {
    publish_worker_reason(
        Error,
        ReceiveFailure,
        [
            error
                .raw_os_error()
                .map_or(0, |code| u64::from_ne_bytes(i64::from(code).to_ne_bytes())),
            0,
            0,
            0,
        ],
    )
    .discard_observational();
    context.stats.receive_error(CLIENT_TO_UPSTREAM);
    publish_process_fatal_static("worker command wake receive failed while serving");
    crate::runtime_support::RuntimeFailure::fatal_static(
        "worker command wake receive failed while serving",
    )
}

pub(super) fn request_fatal_exit_after_client_lock_failure() {
    publish_process_fatal_static("client lock transaction failed");
}

#[doc = "pkthere-allocation-owner|allocation-hot-worker-support-client-free-run-client-to-upstream-thread|hot"]
pub(crate) fn run_client_to_upstream_thread(
    context: ClientWorkerContext<'_>,
    startup: ClientStartupResourcesV1,
    readiness: WorkerBootstrapTokenV1,
) -> super::WorkerPacketFinalityDrainedV1 {
    run(context, startup, readiness)
}
