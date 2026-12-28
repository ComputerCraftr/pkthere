use super::{
    ActiveDiagnosticConsumerV1, COMPACT_QUEUE_CAPACITY, CONTROL_QUEUE_CAPACITY, DETAIL_BLOCK_COUNT,
    DIAGNOSTIC_RENDER_BUDGET_PER_PASS, DiagnosticAtomicU64, DiagnosticConsumerBootstrapV1,
    DiagnosticConsumerSlotV1, DiagnosticDirectionV1, DiagnosticEnvelopeV1,
    DiagnosticFinalityCoreV1, DiagnosticFinalizerV1, DiagnosticProducerSealV1,
    DiagnosticRecordConsumerV1, DiagnosticRecordProducerV1, DiagnosticRecordViewV1,
    DiagnosticRuntimeV1, DiagnosticThreadWakeV1, FreeDetailV1, ReturnedDetailV1,
    StatsOutputConsumerV1, StatsOutputProducerV1, SupervisorDiagnosticsV1,
    WorkerDiagnosticProducerV1,
};
use super::{
    DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1, DiagnosticCorrelationV1, STATS_OUTPUT_QUEUE_CAPACITY,
};
use super::{detail_bytes, return_detail, timing_lane};
use crate::app_runtime::DiagnosticWorkspaceDimensionV1;
use crate::atomic_core::DeferredProducerFinalityCoreV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{deferred_spsc_cancellable_v1, deferred_spsc_v1};
use crate::authority::AtomicProtocolId::DiagnosticFinalityV1;
use crate::authority::clone_shared_owner;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::sync::Arc;

/// Returns the checked storage inventory for the deferred diagnostic runtime.
pub(crate) const fn workspace_bytes_v1(worker_threads: usize) -> usize {
    let normal_slot = deferred_spsc_workspace_bytes_v1::<
        super::DiagnosticEnvelopeV1,
        { super::COMPACT_QUEUE_CAPACITY },
    >(false)
    .saturating_add(deferred_spsc_workspace_bytes_v1::<
        super::ReturnedDetailV1,
        { super::DETAIL_BLOCK_COUNT },
    >(false));
    let control_slot = deferred_spsc_workspace_bytes_v1::<
        super::DiagnosticEnvelopeV1,
        { super::CONTROL_QUEUE_CAPACITY },
    >(false)
    .saturating_add(deferred_spsc_workspace_bytes_v1::<
        super::ReturnedDetailV1,
        { super::DETAIL_BLOCK_COUNT },
    >(false));
    let stats_output =
        deferred_spsc_workspace_bytes_v1::<String, { super::STATS_OUTPUT_QUEUE_CAPACITY }>(false);
    worker_threads
        .saturating_add(2)
        .saturating_mul(normal_slot)
        .saturating_add(control_slot)
        .saturating_add(stats_output)
        .saturating_add(DiagnosticCorrelationV1::workspace_bytes(
            worker_threads.saturating_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1),
        ))
        .saturating_add(worker_threads.saturating_mul(timing_lane::timing_workspace_bytes_v1()))
        .saturating_add(std::mem::size_of::<super::DiagnosticThreadWakeV1>())
        .saturating_add(std::mem::size_of::<super::DiagnosticFinalityCoreV1>())
        .saturating_add(
            worker_threads
                .saturating_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1)
                .saturating_mul(
                    std::mem::size_of::<super::WorkerDiagnosticProducerV1>()
                        .saturating_add(std::mem::size_of::<super::DiagnosticConsumerSlotV1>())
                        .saturating_add(std::mem::size_of::<
                            [Option<DiagnosticEnvelopeV1>; COMPACT_QUEUE_CAPACITY],
                        >()),
                ),
        )
        .saturating_add(std::mem::size_of::<super::DiagnosticRuntimeV1>())
        .saturating_add(std::mem::size_of::<super::DiagnosticConsumerBootstrapV1>())
}

impl DiagnosticRuntimeV1 {
    fn bootstrap_inner(dimension: DiagnosticWorkspaceDimensionV1) -> std::io::Result<Self> {
        let (worker_threads, packet_details, timing_dimensions, correlation_dimension) =
            dimension.into_topology();
        if worker_threads == 0 {
            return Err(std::io::Error::other(
                "diagnostic runtime requires at least one forwarding worker",
            ));
        }
        let correlation = DiagnosticCorrelationV1::from_workspace(correlation_dimension)?;
        let mut producers = Vec::new();
        let mut consumers = Vec::new();
        let wake = Arc::new(DiagnosticThreadWakeV1::new());
        let (stats_output, stats_output_receiver) =
            deferred_spsc_v1::<String, STATS_OUTPUT_QUEUE_CAPACITY>()
                .map_err(|_| std::io::Error::other("invalid stats output SPSC capacity"))?;
        let producer_count = worker_threads
            .checked_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1)
            .ok_or_else(|| std::io::Error::other("diagnostic producer count overflow"))?;
        let producer_count = u64::try_from(producer_count)
            .map_err(|_| std::io::Error::other("diagnostic producer count exceeds u64"))?;
        let finality = Arc::new(
            DeferredProducerFinalityCoreV1::new(
                DiagnosticAtomicU64::new_u64(producer_count, DiagnosticFinalityV1),
                producer_count,
            )
            .map_err(|_| std::io::Error::other("invalid diagnostic producer finality state"))?,
        );
        producers
            .try_reserve_exact(worker_threads)
            .map_err(|_| std::io::Error::other("could not allocate diagnostic producers"))?;
        consumers
            .try_reserve_exact(worker_threads.saturating_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1))
            .map_err(|_| std::io::Error::other("could not allocate diagnostic consumers"))?;
        for (worker, timing_dimension) in timing_dimensions.enumerate() {
            let direction = if worker % 2 == 0 {
                DiagnosticDirectionV1::ClientToUpstream
            } else {
                DiagnosticDirectionV1::UpstreamToClient
            };
            let (mut producer, mut consumer) = diagnostic_slot(
                worker / 2,
                direction,
                clone_shared_owner(&finality),
                clone_shared_owner(&wake),
                false,
                packet_details,
            );
            let (timing_producer, timing_consumer) = timing_dimension.allocate()?;
            producer.timing = Some(timing_producer);
            consumer.timing = Some(timing_consumer);
            producers.push(Some(producer));
            consumers.push(consumer);
        }
        let mut auxiliaries = Vec::with_capacity(2);
        for _ in 0..2 {
            let (producer, consumer) = diagnostic_slot(
                usize::MAX,
                DiagnosticDirectionV1::None,
                clone_shared_owner(&finality),
                clone_shared_owner(&wake),
                false,
                false,
            );
            auxiliaries.push(Some(producer));
            consumers.push(consumer);
        }
        let (control, control_consumer) = diagnostic_slot(
            usize::MAX,
            DiagnosticDirectionV1::None,
            clone_shared_owner(&finality),
            clone_shared_owner(&wake),
            true,
            false,
        );
        consumers.push(control_consumer);
        Ok(Self {
            producers,
            auxiliaries,
            stats_output: Some(StatsOutputProducerV1 {
                producer: stats_output,
                wake: ManuallyDrop::new(clone_shared_owner(&wake)),
            }),
            supervisor: Some(SupervisorDiagnosticsV1 {
                control,
                finalizer: DiagnosticFinalizerV1 {
                    finality: clone_shared_owner(&finality),
                    wake: clone_shared_owner(&wake),
                },
            }),
            consumer: Some(DiagnosticConsumerBootstrapV1 {
                slots: ManuallyDrop::new(consumers.into_boxed_slice()),
                stats_output: ManuallyDrop::new(StatsOutputConsumerV1 {
                    consumer: Some(stats_output_receiver),
                }),
                finality: ManuallyDrop::new(finality),
                wake: ManuallyDrop::new(wake),
                correlation: ManuallyDrop::new(correlation),
                active: true,
            }),
        })
    }

    pub(crate) fn bootstrap_from_workspace(
        dimension: DiagnosticWorkspaceDimensionV1,
    ) -> std::io::Result<Self> {
        Self::bootstrap_inner(dimension)
    }

    #[cfg(test)]
    pub(crate) fn bootstrap(worker_threads: usize) -> std::io::Result<Self> {
        Self::bootstrap_inner(DiagnosticWorkspaceDimensionV1::for_test(
            worker_threads,
            true,
        ))
    }

    pub(crate) fn take_worker(
        &mut self,
        worker: usize,
    ) -> std::io::Result<WorkerDiagnosticProducerV1> {
        self.producers
            .get_mut(worker)
            .and_then(Option::take)
            .ok_or_else(|| {
                std::io::Error::other("diagnostic producer was unavailable or duplicated")
            })
    }

    pub(crate) fn take_auxiliary(
        &mut self,
        index: usize,
    ) -> std::io::Result<WorkerDiagnosticProducerV1> {
        self.auxiliaries
            .get_mut(index)
            .and_then(Option::take)
            .ok_or_else(|| std::io::Error::other("auxiliary diagnostic producer was unavailable"))
    }

    pub(crate) fn validate_auxiliary_transfer(&self, index: usize) -> std::io::Result<()> {
        if self.auxiliaries.get(index).is_none_or(Option::is_none) {
            return Err(std::io::Error::other(
                "auxiliary diagnostic producer was unavailable or duplicated",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_consumer(&mut self) -> std::io::Result<DiagnosticConsumerBootstrapV1> {
        self.consumer
            .take()
            .ok_or_else(|| std::io::Error::other("diagnostic consumer was already transferred"))
    }

    pub(crate) fn take_supervisor(&mut self) -> std::io::Result<SupervisorDiagnosticsV1> {
        self.supervisor
            .take()
            .ok_or_else(|| std::io::Error::other("supervisor diagnostics were already transferred"))
    }

    pub(crate) fn take_stats_output(&mut self) -> std::io::Result<StatsOutputProducerV1> {
        self.stats_output
            .take()
            .ok_or_else(|| std::io::Error::other("stats output producer was already transferred"))
    }

    pub(crate) fn seal_unclaimed(self) -> std::io::Result<()> {
        let Self {
            producers,
            auxiliaries,
            stats_output,
            supervisor,
            consumer,
        } = self;
        let required_owner_was_unclaimed =
            supervisor.is_some() || consumer.is_some() || stats_output.is_some();

        // This consuming boundary owns every endpoint still present in the
        // bootstrap aggregate. Even when required ownership transfer was
        // incomplete, it must explicitly terminalize the residual graph
        // before reporting the startup error. Returning early would instead
        // invoke armed endpoint Drops and leave the prepared sink topology in
        // a partially abandoned state.
        for producer in producers.into_iter().chain(auxiliaries).flatten() {
            producer.seal();
        }
        if let Some(stats_output) = stats_output {
            stats_output.terminal_release();
        }
        if let Some(supervisor) = supervisor {
            supervisor.finish();
        }
        if let Some(mut consumer) = consumer {
            consumer.release_terminal_resources();
        }

        if required_owner_was_unclaimed {
            Err(std::io::Error::other(
                "diagnostic runtime sealed before required owners were transferred",
            ))
        } else {
            Ok(())
        }
    }
}

pub(super) fn diagnostic_slot(
    worker: usize,
    direction: DiagnosticDirectionV1,
    finality: Arc<DiagnosticFinalityCoreV1>,
    wake: Arc<DiagnosticThreadWakeV1>,
    control: bool,
    packet_details: bool,
) -> (WorkerDiagnosticProducerV1, DiagnosticConsumerSlotV1) {
    let (records, record_consumer) = if control {
        let (producer, consumer) = deferred_spsc_cancellable_v1::<
            DiagnosticEnvelopeV1,
            CONTROL_QUEUE_CAPACITY,
        >()
        .unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("diagnostic control SPSC capacity is invalid")
        });
        (
            DiagnosticRecordProducerV1::Control(producer),
            DiagnosticRecordConsumerV1::Control(consumer),
        )
    } else {
        let (producer, consumer) =
            deferred_spsc_cancellable_v1::<DiagnosticEnvelopeV1, COMPACT_QUEUE_CAPACITY>()
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static("diagnostic worker SPSC capacity is invalid")
                });
        (
            DiagnosticRecordProducerV1::Worker(producer),
            DiagnosticRecordConsumerV1::Worker(consumer),
        )
    };
    let (returned_detail_producer, returned_details) = deferred_spsc_cancellable_v1::<
        ReturnedDetailV1,
        DETAIL_BLOCK_COUNT,
    >()
    .unwrap_or_else(|_| {
        fatal_invariant_or_shutdown_static("diagnostic detail-return SPSC capacity is invalid")
    });
    let details = std::array::from_fn(|_| packet_details.then(FreeDetailV1::new));
    (
        WorkerDiagnosticProducerV1 {
            worker,
            direction,
            returned_details,
            records,
            timing: None,
            timing_wake_pending: false,
            details: ManuallyDrop::new(details),
            pending: ManuallyDrop::new(Box::new(std::array::from_fn(|_| None))),
            pending_head: 0,
            pending_len: 0,
            losses: 0,
            capture_copies: 0,
            capture_bytes: 0,
            wake: ManuallyDrop::new(clone_shared_owner(&wake)),
            seal: DiagnosticProducerSealV1 {
                finality: ManuallyDrop::new(finality),
                wake: ManuallyDrop::new(wake),
                active: true,
            },
        },
        DiagnosticConsumerSlotV1 {
            returned_details: returned_detail_producer,
            records: record_consumer,
            timing: None,
        },
    )
}

pub(super) fn drain_rendered_bounded(active: &mut ActiveDiagnosticConsumerV1) -> bool {
    let timing_remains = timing_lane::drain_bounded(active);
    for _ in 0..DIAGNOSTIC_RENDER_BUDGET_PER_PASS {
        let Some(mut claimed) = active.consumer.try_claim_next() else {
            return timing_remains;
        };
        active.consumer.correlation.consume(
            &mut active.sink,
            DiagnosticRecordViewV1 {
                record: claimed.record,
                detail: claimed.detail.as_ref().map(detail_bytes),
                original_length: claimed.original_length,
            },
        );
        if let Some(detail) = claimed.detail.take() {
            let returned = return_detail(detail);
            let slot = &mut active.consumer.slots[claimed.slot];
            if let Err(rejected) = slot.returned_details.try_push(returned) {
                rejected.into_value().free().retire();
                slot.records.close();
            }
        }
    }
    true
}
