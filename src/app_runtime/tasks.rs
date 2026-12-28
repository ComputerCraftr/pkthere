use super::{
    ClientWorkerContext, RuntimeConfig, RuntimeFailure, Stats, UpstreamWorkerContext,
    run_client_to_upstream_thread, run_upstream_to_client_thread,
};
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::WorkerClientFlowTransitionReadyV1;
use crate::control_plane::WorkerDeferredUpstreamControlProducerV1;
use crate::control_plane::WorkerRecoveryPayloadV1;
use crate::control_plane::WorkerReplyPayloadV1;
use crate::control_plane::WorkerRxControlV1;
use crate::control_plane::WorkerStaleAssociationTransitionReadyV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::control_plane::WorkerTxRolloverReadyV1;
use crate::deferred_observability::DiagnosticConsumerBootstrapV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::WorkerFlowCapabilityV1;
use crate::logging::PrinterBootstrapV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::runtime_support::RuntimeStopViewV1;
use crate::runtime_support::WorkerBootstrapTokenV1;
use crate::stats::StatsAggregatorBootstrap;
use crate::stats::StatsPrinterInputs;
use crate::stats::StatsRecorder;
use crate::worker_support::ClientStartupResourcesV1;
use crate::worker_support::IcmpUnstartedScheduleV1;
use crate::worker_support::SyncCustodyBootstrapV1;
use crate::worker_support::UpstreamStartupResourcesV1;
use crate::worker_support::WorkerStatsSealedV1;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::Instant;

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ClientWorkerTaskV1 {
    pub(in crate::app_runtime) body: ManuallyDrop<ClientWorkerTaskBodyV1>,
}

#[must_use = "worker runtime owners must be explicitly released after normal finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::app_runtime) struct WorkerTaskRuntimeRetentionV1 {
    flow: ManuallyDrop<WorkerFlowCapabilityV1>,
    stop: ManuallyDrop<RuntimeStopViewV1>,
}

impl WorkerTaskRuntimeRetentionV1 {
    pub(in crate::app_runtime) fn new(
        flow: WorkerFlowCapabilityV1,
        stop: RuntimeStopViewV1,
    ) -> Self {
        Self {
            flow: ManuallyDrop::new(flow),
            stop: ManuallyDrop::new(stop),
        }
    }

    fn flow(&self) -> &WorkerFlowCapabilityV1 {
        &self.flow
    }

    fn stop(&self) -> &RuntimeStopViewV1 {
        &self.stop
    }

    fn terminal_release(self) {
        drop(ManuallyDrop::into_inner(self.flow));
        drop(ManuallyDrop::into_inner(self.stop));
    }
}

#[cfg(all(test, not(loom)))]
mod runtime_retention_tests {
    use super::WorkerTaskRuntimeRetentionV1;
    use crate::flow_state::{FlowRuntimeStateV1, WorkerFlowCapabilityV1};
    use crate::runtime_support::ShutdownControllerV1;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-evidence|worker-runtime-retention-panic|WORKER-RESOURCE-RETURN-001|production-core|native"]
    fn panic_after_actual_worker_runtime_initialization_retains_physical_owners() {
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        let observer = WorkerFlowCapabilityV1::mint(&flow);
        let shutdown = ShutdownControllerV1::new(1).expect("shutdown owner");
        let owner = WorkerTaskRuntimeRetentionV1::new(
            WorkerFlowCapabilityV1::mint(&flow),
            shutdown.stop_view(),
        );
        let retained = observer.physical_owner_strong_count_for_test();
        let result = std::thread::spawn(move || {
            let _actual_worker_runtime = owner;
            panic!("modeled worker initialization panic");
        })
        .join();
        assert!(
            result.is_err(),
            "worker initialization unexpectedly returned"
        );
        assert_eq!(observer.physical_owner_strong_count_for_test(), retained);
    }

    #[test]
    #[doc = "pkthere-miri|The actual worker runtime retention owner releases its flow and stop owners only through the consuming normal terminal"]
    fn normal_worker_runtime_terminal_releases_exact_physical_owner() {
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        let observer = WorkerFlowCapabilityV1::mint(&flow);
        let shutdown = ShutdownControllerV1::new(1).expect("shutdown owner");
        let owner = WorkerTaskRuntimeRetentionV1::new(
            WorkerFlowCapabilityV1::mint(&flow),
            shutdown.stop_view(),
        );
        let retained = observer.physical_owner_strong_count_for_test();
        owner.terminal_release();
        assert_eq!(
            observer.physical_owner_strong_count_for_test(),
            retained - 1
        );
    }
}

#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[must_use = "client task resources must transfer to execution or pre-start cancellation"]
pub(in crate::app_runtime) struct ClientWorkerTaskBodyV1 {
    pub(super) stats: ManuallyDrop<Box<StatsRecorder>>,
    pub(super) t_start: Instant,
    pub(super) cfg: ManuallyDrop<Arc<RuntimeConfig>>,
    pub(super) worker_id: usize,
    pub(super) flow_lane: FlowReaderLane,
    pub(super) runtime: WorkerTaskRuntimeRetentionV1,
    pub(super) sync_schedule: Option<IcmpUnstartedScheduleV1>,
    pub(super) sync_custody_storage: SyncCustodyBootstrapV1,
    pub(super) sequence_anchor: WorkerIcmpSequenceCapabilityV1,
    pub(super) worker_pair_id: usize,
    pub(super) startup: ClientStartupResourcesV1,
    pub(super) readiness: WorkerBootstrapTokenV1,
    pub(super) client_flow_transitions: WorkerClientFlowTransitionReadyV1,
    pub(super) stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    pub(super) deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    pub(super) tx_pool_control: WorkerTxPoolControlProducerV1,
    pub(super) tx_rollover: WorkerTxRolloverReadyV1,
    pub(super) sync_payload: PendingIcmpDatagramV1,
    pub(super) recovery_payload: WorkerRecoveryPayloadV1,
    pub(super) rx_control: WorkerRxControlV1,
    pub(super) reply_payload: WorkerReplyPayloadV1,
}

/// Complete production-issued input set for one client worker. Construction
/// remains inside `app_runtime`: tests cannot substitute raw capacities,
/// readiness state, or terminal outcomes for these exact owners.
#[must_use = "prepared client worker inputs must be consumed into one task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::app_runtime) struct PreparedClientWorkerTaskInputsV1 {
    pub(in crate::app_runtime) stats: Box<StatsRecorder>,
    pub(in crate::app_runtime) t_start: Instant,
    pub(in crate::app_runtime) cfg: Arc<RuntimeConfig>,
    pub(in crate::app_runtime) worker_id: usize,
    pub(in crate::app_runtime) flow_lane: FlowReaderLane,
    pub(in crate::app_runtime) runtime: WorkerTaskRuntimeRetentionV1,
    pub(in crate::app_runtime) sync_schedule: Option<IcmpUnstartedScheduleV1>,
    pub(in crate::app_runtime) sync_custody_storage: SyncCustodyBootstrapV1,
    pub(in crate::app_runtime) sequence_anchor: WorkerIcmpSequenceCapabilityV1,
    pub(in crate::app_runtime) worker_pair_id: usize,
    pub(in crate::app_runtime) startup: ClientStartupResourcesV1,
    pub(in crate::app_runtime) readiness: WorkerBootstrapTokenV1,
    pub(in crate::app_runtime) client_flow_transitions: WorkerClientFlowTransitionReadyV1,
    pub(in crate::app_runtime) stale_association_transitions:
        WorkerStaleAssociationTransitionReadyV1,
    pub(in crate::app_runtime) deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    pub(in crate::app_runtime) tx_pool_control: WorkerTxPoolControlProducerV1,
    pub(in crate::app_runtime) tx_rollover: WorkerTxRolloverReadyV1,
    pub(in crate::app_runtime) sync_payload: PendingIcmpDatagramV1,
    pub(in crate::app_runtime) recovery_payload: WorkerRecoveryPayloadV1,
    pub(in crate::app_runtime) rx_control: WorkerRxControlV1,
    pub(in crate::app_runtime) reply_payload: WorkerReplyPayloadV1,
}

impl ClientWorkerTaskV1 {
    pub(in crate::app_runtime) fn from_prepared(inputs: PreparedClientWorkerTaskInputsV1) -> Self {
        let PreparedClientWorkerTaskInputsV1 {
            stats,
            t_start,
            cfg,
            worker_id,
            flow_lane,
            runtime,
            sync_schedule,
            sync_custody_storage,
            sequence_anchor,
            worker_pair_id,
            startup,
            readiness,
            client_flow_transitions,
            stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
            tx_rollover,
            sync_payload,
            recovery_payload,
            rx_control,
            reply_payload,
        } = inputs;
        Self {
            body: ManuallyDrop::new(ClientWorkerTaskBodyV1 {
                stats: ManuallyDrop::new(stats),
                t_start,
                cfg: ManuallyDrop::new(cfg),
                worker_id,
                flow_lane,
                runtime,
                sync_schedule,
                sync_custody_storage,
                sequence_anchor,
                worker_pair_id,
                startup,
                readiness,
                client_flow_transitions,
                stale_association_transitions,
                deferred_upstream_control,
                tx_pool_control,
                tx_rollover,
                sync_payload,
                recovery_payload,
                rx_control,
                reply_payload,
            }),
        }
    }

    pub(crate) fn cancel_before_start(self) -> Result<ReturnedWorkerResourcesV1, RuntimeFailure> {
        let ClientWorkerTaskBodyV1 {
            stats,
            t_start: _,
            cfg,
            worker_id: _,
            flow_lane: _,
            runtime,
            sync_schedule,
            sync_custody_storage,
            sequence_anchor,
            worker_pair_id: _,
            startup,
            readiness,
            client_flow_transitions,
            stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
            tx_rollover,
            sync_payload,
            recovery_payload,
            rx_control,
            reply_payload,
        } = ManuallyDrop::into_inner(self.body);
        sync_custody_storage.cancel_empty();
        let mut stats = ManuallyDrop::into_inner(stats);
        drop(ManuallyDrop::into_inner(cfg));
        runtime.terminal_release();
        drop(sync_schedule);
        let startup = startup.cancel_before_start();
        readiness.cancel_before_start();
        client_flow_transitions.terminal_release();
        stale_association_transitions.terminal_release();
        deferred_upstream_control.terminal_release();
        let tx_pool_result = tx_pool_control.terminal_release();
        tx_rollover.terminal_release();
        sync_payload.cancel_before_worker_start()?;
        recovery_payload.terminal_release();
        if let Some(payload) = rx_control.terminal_release() {
            payload.bind_retire_without_send(&mut stats).terminalize();
        }
        reply_payload.terminal_release();
        let stats_result = stats.cancel_before_start();
        startup?;
        tx_pool_result?;
        stats_result?;
        Ok(ReturnedWorkerResourcesV1 {
            sequence_anchor: Some(sequence_anchor),
            failed_startup: ManuallyDrop::new(None),
            #[cfg(all(test, not(loom)))]
            retirement_probe: None,
        })
    }

    pub(crate) fn execute(self) -> ReturnedWorkerTaskV1 {
        let mut body = ManuallyDrop::into_inner(self.body);
        let drained = run_client_to_upstream_thread(
            ClientWorkerContext {
                t_start: body.t_start,
                cfg: &body.cfg,
                worker_id: body.worker_id,
                flow_lane: body.flow_lane,
                flow_state: body.runtime.flow(),
                stats: &mut body.stats,
                sync_schedule: body.sync_schedule,
                sync_custody_storage: Some(body.sync_custody_storage),
                sequence_anchor: &body.sequence_anchor,
                worker_pair_id: body.worker_pair_id,
                exit_code_set: body.runtime.stop(),
                client_flow_transitions: Some(body.client_flow_transitions),
                stale_association_transitions: Some(body.stale_association_transitions),
                deferred_upstream_control: Some(body.deferred_upstream_control),
                tx_pool_control: Some(body.tx_pool_control),
                tx_rollover: Some(body.tx_rollover),
                sync_payload: Some(body.sync_payload),
                recovery_payload: Some(body.recovery_payload),
                rx_control: Some(body.rx_control),
                reply_payload: Some(body.reply_payload),
            },
            body.startup,
            body.readiness,
        );
        let stats = ManuallyDrop::into_inner(body.stats);
        drop(ManuallyDrop::into_inner(body.cfg));
        body.runtime.terminal_release();
        ReturnedWorkerTaskV1 {
            stats: drained.seal_stats(*stats),
            resources: ReturnedWorkerResourcesV1 {
                sequence_anchor: Some(body.sequence_anchor),
                failed_startup: ManuallyDrop::new(None),
                #[cfg(all(test, not(loom)))]
                retirement_probe: None,
            },
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct UpstreamWorkerTaskV1 {
    pub(in crate::app_runtime) body: ManuallyDrop<UpstreamWorkerTaskBodyV1>,
}

#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[must_use = "upstream task resources must transfer to execution or pre-start cancellation"]
pub(in crate::app_runtime) struct UpstreamWorkerTaskBodyV1 {
    pub(super) stats: ManuallyDrop<Box<StatsRecorder>>,
    pub(super) t_start: Instant,
    pub(super) cfg: ManuallyDrop<Arc<RuntimeConfig>>,
    pub(super) worker_id: usize,
    pub(super) worker_pair_id: usize,
    pub(super) flow_lane: FlowReaderLane,
    pub(super) runtime: WorkerTaskRuntimeRetentionV1,
    pub(super) startup: UpstreamStartupResourcesV1,
    pub(super) readiness: WorkerBootstrapTokenV1,
    pub(super) stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    pub(super) deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    pub(super) tx_pool_control: WorkerTxPoolControlProducerV1,
}

impl UpstreamWorkerTaskV1 {
    pub(crate) fn cancel_before_start(self) -> Result<ReturnedWorkerResourcesV1, RuntimeFailure> {
        let UpstreamWorkerTaskBodyV1 {
            stats,
            t_start: _,
            cfg,
            worker_id: _,
            worker_pair_id: _,
            flow_lane: _,
            runtime,
            startup,
            readiness,
            stale_association_transitions,
            deferred_upstream_control,
            tx_pool_control,
        } = ManuallyDrop::into_inner(self.body);
        let stats = ManuallyDrop::into_inner(stats);
        drop(ManuallyDrop::into_inner(cfg));
        runtime.terminal_release();
        let startup = startup.cancel_before_start();
        readiness.cancel_before_start();
        stale_association_transitions.terminal_release();
        deferred_upstream_control.terminal_release();
        let tx_pool_result = tx_pool_control.terminal_release();
        let stats_result = stats.cancel_before_start();
        startup?;
        tx_pool_result?;
        stats_result?;
        Ok(ReturnedWorkerResourcesV1::none())
    }

    pub(crate) fn execute(self) -> ReturnedWorkerTaskV1 {
        let mut body = ManuallyDrop::into_inner(self.body);
        let drained = run_upstream_to_client_thread(
            UpstreamWorkerContext {
                t_start: body.t_start,
                cfg: &body.cfg,
                worker_id: body.worker_id,
                worker_pair_id: body.worker_pair_id,
                flow_lane: body.flow_lane,
                flow_state: body.runtime.flow(),
                stats: &mut body.stats,
                exit_code_set: body.runtime.stop(),
            },
            body.startup,
            body.readiness,
            body.stale_association_transitions,
            body.deferred_upstream_control,
            body.tx_pool_control,
        );
        let stats = ManuallyDrop::into_inner(body.stats);
        drop(ManuallyDrop::into_inner(body.cfg));
        body.runtime.terminal_release();
        ReturnedWorkerTaskV1 {
            stats: drained.seal_stats(*stats),
            resources: ReturnedWorkerResourcesV1::none(),
        }
    }
}

/// Complete normal worker return. The bootstrap anchor is not released by a
/// forwarding worker and is never extracted while packet ownership is live.
#[must_use = "worker return must publish terminal evidence and return resources"]
pub(crate) struct ReturnedWorkerTaskV1 {
    pub(crate) stats: WorkerStatsSealedV1,
    pub(crate) resources: ReturnedWorkerResourcesV1,
}

/// Resources crossing the join boundary only after packet/statistics finality.
/// The contained capability has inert abandonment, including a panic between
/// worker completion and terminal publication. Only the supervisor retires it.
#[must_use = "returned worker resources must retire on the supervisor"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReturnedWorkerResourcesV1 {
    sequence_anchor: Option<WorkerIcmpSequenceCapabilityV1>,
    failed_startup: ManuallyDrop<Option<WorkerBootstrapTokenV1>>,
    #[cfg(all(test, not(loom)))]
    retirement_probe: Option<std::mem::ManuallyDrop<BlockingRetirementProbeV1>>,
}

#[cfg(all(test, not(loom)))]
#[must_use = "blocking retirement probe must remain under explicit test custody"]
struct BlockingRetirementProbeV1;

#[cfg(all(test, not(loom)))]
impl Drop for BlockingRetirementProbeV1 {
    fn drop(&mut self) {
        crate::runtime_support::process_deadline_fault_reached_for_test();
        loop {
            std::thread::park();
        }
    }
}

impl ReturnedWorkerResourcesV1 {
    pub(crate) const fn none() -> Self {
        Self {
            sequence_anchor: None,
            failed_startup: ManuallyDrop::new(None),
            #[cfg(all(test, not(loom)))]
            retirement_probe: None,
        }
    }

    pub(crate) fn retain_failed_startup(&mut self, token: Option<WorkerBootstrapTokenV1>) {
        assert!(
            self.failed_startup.is_none(),
            "startup token transferred twice"
        );
        *self.failed_startup = token;
    }

    pub(crate) fn resolve_failed_startup(&mut self) {
        if let Some(token) = self.failed_startup.take() {
            token.cancel_before_start();
        }
    }

    pub(crate) fn retire_on_supervisor(self) {
        #[cfg(all(test, not(loom)))]
        if let Some(probe) = self.retirement_probe {
            drop(std::mem::ManuallyDrop::into_inner(probe));
        }
        if let Some(anchor) = self.sequence_anchor {
            anchor.retire_control_plane();
        }
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) const fn blocking_retirement_for_test() -> Self {
        Self {
            sequence_anchor: None,
            failed_startup: ManuallyDrop::new(None),
            retirement_probe: Some(std::mem::ManuallyDrop::new(BlockingRetirementProbeV1)),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod return_tests {
    use super::ReturnedWorkerResourcesV1;
    use crate::allocation_test_support::count_allocations;
    use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
    use std::mem::ManuallyDrop;

    #[test]
    #[doc = "pkthere-miri|The exact bootstrap sequence anchor crosses normal worker join intact and is retired only by the supervisor"]
    fn normal_join_returns_anchor_before_supervisor_retirement() {
        #[cfg(not(miri))]
        let arena = IcmpSequenceArenaOwnerV1::new();
        #[cfg(miri)]
        let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
        let observer = arena.worker_capability();
        let anchor = arena.worker_capability();
        let baseline = observer.physical_owner_strong_count_for_test();
        let resources = std::thread::spawn(move || ReturnedWorkerResourcesV1 {
            sequence_anchor: Some(anchor),
            failed_startup: ManuallyDrop::new(None),
            retirement_probe: None,
        })
        .join()
        .expect("worker returned exact anchor");
        assert_eq!(observer.physical_owner_strong_count_for_test(), baseline);
        resources.retire_on_supervisor();
        assert_eq!(
            observer.physical_owner_strong_count_for_test(),
            baseline - 1
        );
        observer.retire_control_plane();
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-supplement|returned-worker-resources-abandonment-retention-v1"]
    fn abandoned_anchor_return_neither_allocates_nor_finalizes_the_arena() {
        let arena = IcmpSequenceArenaOwnerV1::new();
        let observer = arena.worker_capability();
        let resources = ReturnedWorkerResourcesV1 {
            sequence_anchor: Some(arena.worker_capability()),
            failed_startup: ManuallyDrop::new(None),
            retirement_probe: None,
        };
        let baseline = observer.physical_owner_strong_count_for_test();
        let ((), allocations) = count_allocations(|| drop(resources));
        assert_eq!(allocations, 0);
        assert_eq!(observer.physical_owner_strong_count_for_test(), baseline);
        observer.retire_control_plane();
    }
}

#[must_use]
pub(crate) struct DiagnosticPrinterTaskV1 {
    pub(super) printer: PrinterBootstrapV1,
    pub(super) consumer: DiagnosticConsumerBootstrapV1,
}

impl DiagnosticPrinterTaskV1 {
    #[cfg(test)]
    pub(crate) fn for_test(
        printer: PrinterBootstrapV1,
        consumer: DiagnosticConsumerBootstrapV1,
    ) -> Self {
        Self { printer, consumer }
    }

    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        self.printer.bind_consumer(self.consumer).run();
        Ok(())
    }

    pub(crate) fn cancel_before_start(self) {
        let Self { printer, consumer } = self;
        printer.cancel_before_start();
        consumer.cancel_before_start();
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct StatsPrinterTaskV1 {
    pub(in crate::app_runtime) body: ManuallyDrop<StatsPrinterTaskBodyV1>,
}

#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[must_use = "stats printer inputs must transfer to execution or pre-start cancellation"]
pub(in crate::app_runtime) struct StatsPrinterTaskBodyV1 {
    pub(super) stats: ManuallyDrop<Arc<Stats>>,
    pub(super) aggregator: ManuallyDrop<StatsAggregatorBootstrap>,
    pub(super) inputs: ManuallyDrop<StatsPrinterInputs>,
}

impl StatsPrinterTaskV1 {
    pub(crate) fn cancel_before_start(self) {
        let StatsPrinterTaskBodyV1 {
            stats,
            aggregator,
            inputs,
        } = ManuallyDrop::into_inner(self.body);
        ManuallyDrop::into_inner(aggregator).terminal_release();
        ManuallyDrop::into_inner(inputs).terminal_release();
        drop(ManuallyDrop::into_inner(stats));
    }

    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        let body = ManuallyDrop::into_inner(self.body);
        let StatsPrinterTaskBodyV1 {
            stats,
            aggregator,
            inputs,
        } = body;
        let result = Stats::run_stats_printer(&stats, aggregator, inputs);
        drop(ManuallyDrop::into_inner(stats));
        result
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn panic_during_role_initialization_for_test(self) -> ! {
        let StatsPrinterTaskBodyV1 {
            stats,
            aggregator,
            inputs,
        } = ManuallyDrop::into_inner(self.body);
        Stats::panic_during_stats_printer_initialization_for_test(&stats, aggregator, inputs)
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn panic_after_role_initialization_for_test(self) -> ! {
        let StatsPrinterTaskBodyV1 {
            stats,
            aggregator,
            inputs,
        } = ManuallyDrop::into_inner(self.body);
        Stats::panic_after_stats_printer_initialization_for_test(&stats, aggregator, inputs)
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn populated_for_startup_panic_test() -> (Box<Self>, Arc<Stats>) {
        Self::for_populated_stats_test(0)
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn populated_with_initialization_failure_for_test(
        donor_producers: usize,
    ) -> (Box<Self>, Arc<Stats>) {
        assert!(
            donor_producers > 0,
            "mismatched statistics bootstrap requires a donor producer"
        );
        Self::for_populated_stats_test(donor_producers)
    }

    #[cfg(all(test, not(loom)))]
    fn for_populated_stats_test(aggregator_producers: usize) -> (Box<Self>, Arc<Stats>) {
        use crate::control_plane::pending_control_wake_v1;
        use crate::deferred_observability::DiagnosticRuntimeV1;
        use crate::net::sock_mgr::{SocketObservationLaneV1, socket_observation_lane_v1};
        use crate::stats::StatsBootstrapV1;

        let StatsBootstrapV1 {
            stats,
            recorders,
            aggregator,
        } = Stats::bootstrap(0, true).expect("populated statistics bootstrap");
        let donor = (aggregator_producers != 0).then(|| {
            Stats::bootstrap(aggregator_producers, true).expect("mismatched statistics bootstrap")
        });
        let (aggregator, retained_donor) = match donor {
            Some(StatsBootstrapV1 {
                stats: donor_stats,
                recorders: donor_recorders,
                aggregator,
            }) => (
                aggregator
                    .expect("mismatched enabled statistics aggregator")
                    .without_one_consumer_for_initialization_failure_test(),
                Some((donor_stats, donor_recorders)),
            ),
            None => (aggregator.expect("enabled statistics aggregator"), None),
        };
        let stats = Arc::new(stats);
        let observer = Arc::clone(&stats);
        let mut diagnostics =
            DiagnosticRuntimeV1::bootstrap(1).expect("statistics diagnostic output");
        let output = diagnostics
            .take_stats_output()
            .expect("statistics output owner");
        let SocketObservationLaneV1 {
            owner,
            producer,
            consumer,
        } = socket_observation_lane_v1(Vec::new()).expect("statistics observation lane");
        let (control_wake, control_wake_consumer) = pending_control_wake_v1();
        let _retained_counterparts = ManuallyDrop::new((
            recorders,
            diagnostics,
            owner,
            producer,
            control_wake_consumer,
            retained_donor,
        ));
        let task = Self {
            body: ManuallyDrop::new(StatsPrinterTaskBodyV1 {
                stats: ManuallyDrop::new(stats),
                aggregator: ManuallyDrop::new(aggregator),
                inputs: ManuallyDrop::new(StatsPrinterInputs {
                    socket_observations: consumer,
                    control_wake,
                    flow_states: Vec::new(),
                    sequence_states: Vec::new(),
                    start: Instant::now(),
                    every_secs: 1,
                    shutdown: crate::runtime_support::ShutdownControllerV1::new(1)
                        .expect("statistics shutdown owner"),
                    output,
                }),
            }),
        };
        (Box::new(task), observer)
    }
}
