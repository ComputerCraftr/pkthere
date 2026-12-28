//! Fixed-size, authority-free timing observations. Producer loss invalidates
//! certification; it never blocks forwarding or changes a slot's disposition.
use super::{
    ActiveDiagnosticConsumerV1, DiagnosticCodeV1, DiagnosticDirectionV1, DiagnosticLevelV1,
    DiagnosticPublishResultV1, DiagnosticRecordV1, WORKER_PRODUCER,
};
use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, deferred_spsc_workspace_bytes_v1,
};
use crate::authority::IcmpRealtimeAuditEvidenceV1;
use crate::worker_support::IcmpTimingSlotRecordV1;
use pkthere_runtime_profile::ICMP_TIMING_RECORD_SCHEMA_V1;

pub(crate) const TIMING_EVIDENCE_CAPACITY_V1: usize = 256;
pub(crate) type TimingProducerV1 =
    DeferredSpscProducerV1<IcmpTimingSlotRecordV1, TIMING_EVIDENCE_CAPACITY_V1>;
pub(crate) type TimingConsumerV1 =
    DeferredSpscConsumerV1<IcmpTimingSlotRecordV1, TIMING_EVIDENCE_CAPACITY_V1>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum TimingEvidencePublishV1 {
    Recorded,
    Overflow,
    Unavailable,
}

pub(crate) const fn timing_workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<IcmpTimingSlotRecordV1, TIMING_EVIDENCE_CAPACITY_V1>(false)
}

/// One-way terminal observation emitted by the consuming schedule owner. This
/// path exists in ordinary builds too; audit feature selection cannot erase a
/// serving run's final summary. Missing worker ownership never falls back to a
/// startup producer or fabricates a successful receipt.
pub(crate) fn publish_icmp_realtime_summary(
    worker: usize,
    direction: DiagnosticDirectionV1,
    evidence: IcmpRealtimeAuditEvidenceV1,
) -> DiagnosticPublishResultV1 {
    let mut record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::IcmpRealtimeEvidence,
        worker,
        direction,
    );
    record.values[..29].copy_from_slice(&[
        evidence.assigned_slots,
        evidence.on_time_submissions,
        evidence.preparation_misses,
        evidence.missed_before_service,
        evidence.busy_stage_misses,
        evidence.syscall_failures,
        evidence.maximum_lateness_ns,
        evidence.payload_replacements,
        evidence.payload_expirations,
        evidence.execution_domain_identity,
        evidence.configured_pps,
        evidence.worker_count,
        evidence.submission_jitter_ns,
        evidence.slot_guard_ns,
        evidence.bounded_packet_stage_ns,
        evidence.kernel_identity,
        evidence.architecture_identity,
        evidence.clock_backend_identity,
        evidence.cpu_affinity_identity,
        evidence.scheduler_policy_identity,
        evidence.virtualization_identity,
        evidence.ownership_topology_identity,
        evidence.wait_strategy_identity,
        evidence.execution_domain_classified,
        evidence.backend_submission_misses,
        evidence.wake_late,
        evidence.revalidation_late,
        evidence.descriptor_acquire_late,
        evidence.timing_evidence_overflow,
    ]);
    WORKER_PRODUCER.with(|slot| {
        let Ok(mut slot) = slot.try_borrow_mut() else {
            return DiagnosticPublishResultV1::Degraded;
        };
        let Some(producer) = slot.as_mut() else {
            return DiagnosticPublishResultV1::Degraded;
        };
        producer.try_publish(record, None)
    })
}

pub(crate) fn publish_icmp_timing_record(
    record: IcmpTimingSlotRecordV1,
) -> TimingEvidencePublishV1 {
    WORKER_PRODUCER.with(|slot| {
        let Ok(mut slot) = slot.try_borrow_mut() else {
            return TimingEvidencePublishV1::Unavailable;
        };
        let Some(producer) = slot.as_mut() else {
            return TimingEvidencePublishV1::Unavailable;
        };
        let Some(lane) = producer.timing.as_mut() else {
            return TimingEvidencePublishV1::Unavailable;
        };
        if lane.try_push(record).is_err() {
            return TimingEvidencePublishV1::Overflow;
        }
        // Preserve the causal row immediately, but never wake the collector
        // while the backend still owns its flow/descriptor serving permits.
        // Explicit authority-free loop/termination flushing delivers the hint.
        producer.timing_wake_pending = true;
        TimingEvidencePublishV1::Recorded
    })
}

/// Each worker receives the same bounded drain budget. A verbose worker cannot
/// starve another timing lane or the independent statistics output lane.
pub(super) fn drain_bounded(active: &mut ActiveDiagnosticConsumerV1) -> bool {
    const PER_WORKER_BUDGET: usize = 16;
    let mut more = false;
    for slot in active.consumer.slots.iter_mut() {
        let Some(lane) = slot.timing.as_mut() else {
            continue;
        };
        for index in 0..PER_WORKER_BUDGET {
            let record = match lane.try_pop() {
                Ok(Some(record)) => record,
                Ok(None) => break,
                Err(_) => {
                    active.sink.emit(
                        DiagnosticLevelV1::Error,
                        format_args!("icmp-timing-evidence-invalid reason=lane-corruption"),
                    );
                    if let Some(lane) = slot.timing.take() {
                        lane.close();
                    }
                    break;
                }
            };
            active.sink.emit(DiagnosticLevelV1::Debug, format_args!(
                "icmp-slot-timing {{\"schema\":{},\"owner\":{},\"slot\":{},\"slot_count\":{},\"slot_stride\":{},\"period_ns\":{},\"tuning_generation\":{},\"deadline_ns\":{},\"window_end_ns\":{},\"terminal_at_ns\":{},\"stage_presence\":{},\"stage_timestamps_ns\":{:?},\"post_wait_presence\":{},\"post_wait_timestamps_ns\":{:?},\"primary\":{},\"secondary\":{},\"receive_overrun_count\":{},\"receive_overrun_stage_ids\":{:?},\"receive_overrun_events_ns\":{:?},\"lead_used_ns\":{:?},\"lead_before_ns\":{:?},\"lead_after_ns\":{:?},\"adaptation_reason\":{},\"boundary\":\"userspace-syscall\"}}",
                ICMP_TIMING_RECORD_SCHEMA_V1, record.owner, record.slot, record.slot_count, record.slot_stride, record.period_ns, record.tuning_generation, record.deadline_ns,
                record.window_end_ns, record.terminal_at_ns, record.stage_presence, record.stage_timestamps_ns,
                record.post_wait_presence, record.post_wait_timestamps_ns,
                record.primary, record.secondary, record.receive_overrun_count, record.receive_overrun_stage_ids, record.receive_overrun_events_ns,
                record.lead_used_ns, record.lead_before_ns, record.lead_after_ns, record.adaptation_reason,
            ));
            more |= index + 1 == PER_WORKER_BUDGET;
        }
    }
    more
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{TIMING_EVIDENCE_CAPACITY_V1, TimingEvidencePublishV1, publish_icmp_timing_record};
    use crate::allocation_test_support::count_allocations;
    use crate::authority::{OperationId, audit_failed_for_test, operation_count_for_test};
    use crate::deferred_observability::{
        DiagnosticRuntimeV1, flush_worker_diagnostics_v1, install_worker_diagnostics_v1,
    };
    use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
    use crate::worker_support::IcmpTimingSlotRecordV1;
    use pkthere_runtime_profile::ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1;

    // Deliberately authority-free data; this test proves queue preservation and
    // overflow, never that a syscall happened or a slot met its deadline.
    fn observation(slot: u64) -> IcmpTimingSlotRecordV1 {
        IcmpTimingSlotRecordV1 {
            owner: 8,
            slot,
            slot_count: 1,
            slot_stride: 1,
            period_ns: 1000,
            tuning_generation: 3,
            deadline_ns: 1000 + slot,
            window_end_ns: 1250 + slot,
            terminal_at_ns: 1000 + slot,
            stage_timestamps_ns: [slot; 9],
            stage_presence: 511,
            post_wait_timestamps_ns: [slot; 4],
            post_wait_presence: 15,
            primary: 0,
            secondary: 0,
            receive_overrun_count: 0,
            receive_overrun_stage_ids: [0; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
            receive_overrun_events_ns: [[0; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
            lead_used_ns: [250_000, 62_500],
            lead_before_ns: [250_000, 62_500],
            lead_after_ns: [250_000, 62_500],
            adaptation_reason: 0,
        }
    }

    #[test]
    #[doc = "pkthere-evidence|timing-lane-bounded-publication|ICMP-TIMING-CERTIFICATION-001|production-core|native|deferred_observability::timing_lane::tests::timing_records_are_atomic_bounded_and_never_allocate_when_full"]
    #[doc = "pkthere-allocation-supplement|timing-lane-no-growth-v1"]
    fn timing_records_are_atomic_bounded_and_never_allocate_when_full() {
        assert_eq!(
            publish_icmp_timing_record(observation(0)),
            TimingEvidencePublishV1::Unavailable
        );
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("planned runtime");
        let mut consumer = runtime.take_consumer().expect("single consumer");
        let producer = runtime.take_worker(0).expect("single worker");
        let installed = install_worker_diagnostics_v1(producer).expect("worker TLS");
        let ((), allocated) = count_allocations(|| {
            for slot in 0..TIMING_EVIDENCE_CAPACITY_V1 as u64 {
                assert_eq!(
                    publish_icmp_timing_record(observation(slot)),
                    TimingEvidencePublishV1::Recorded
                );
            }
            assert_eq!(
                publish_icmp_timing_record(observation(TIMING_EVIDENCE_CAPACITY_V1 as u64)),
                TimingEvidencePublishV1::Overflow
            );
        });
        assert_eq!(allocated, 0, "full timing lane must not grow or format");
        let lane = consumer.slots[0]
            .timing
            .as_mut()
            .expect("planned timing lane");
        for slot in 0..TIMING_EVIDENCE_CAPACITY_V1 as u64 {
            let record = lane
                .try_pop()
                .expect("valid lane")
                .expect("exact record count");
            assert_eq!(
                (record.owner, record.slot, record.tuning_generation),
                (8, slot, 3)
            );
            assert_eq!(record.stage_timestamps_ns, [slot; 9]);
            assert_eq!(record.stage_presence, 511);
            assert_eq!(record.post_wait_timestamps_ns, [slot; 4]);
            assert_eq!(record.post_wait_presence, 15);
        }
        assert!(lane.try_pop().expect("valid lane").is_none());
        assert_eq!(
            publish_icmp_timing_record(observation(900)),
            TimingEvidencePublishV1::Recorded
        );
        assert_eq!(
            lane.try_pop()
                .expect("valid reused slot")
                .expect("reused record")
                .slot,
            900
        );
        installed.finish().expect("explicit TLS return").seal();
        runtime
            .take_stats_output()
            .expect("stats endpoint")
            .terminal_release();
        runtime.take_supervisor().expect("supervisor").finish();
        runtime.seal_unclaimed().expect("all endpoints accounted");
        consumer.release_terminal_resources();
    }

    #[test]
    #[doc = "pkthere-evidence|timing-wake-authority-free-boundary|ICMP-TIMING-CERTIFICATION-001|production-core|native|deferred_observability::timing_lane::tests::timing_wake_waits_for_authority_free_boundary_even_when_lane_overflows"]
    #[doc = "pkthere-allocation-supplement|timing-evidence-lane-overflow-no-growth-v1"]
    fn timing_wake_waits_for_authority_free_boundary_even_when_lane_overflows() {
        std::thread::spawn(|| {
            let flow = FlowRuntimeStateV1::new();
            let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("planned runtime");
            let mut consumer = runtime.take_consumer().expect("single consumer");
            consumer
                .wake
                .register_current_thread()
                .expect("live collector");
            let producer = runtime.take_worker(0).expect("single worker");
            let installed = install_worker_diagnostics_v1(producer).expect("worker TLS");
            let before = operation_count_for_test(OperationId::DiagnosticWakeHint);
            let read = flow
                .try_topology_read(FlowReaderLane::new(0))
                .expect("actual serving read");
            let ((), allocations) = count_allocations(|| {
                for slot in 0..TIMING_EVIDENCE_CAPACITY_V1 as u64 {
                    assert_eq!(
                        publish_icmp_timing_record(observation(slot)),
                        TimingEvidencePublishV1::Recorded
                    );
                }
                assert_eq!(
                    publish_icmp_timing_record(observation(999)),
                    TimingEvidencePublishV1::Overflow
                );
            });
            read.release();
            assert_eq!(allocations, 0);
            assert!(
                !audit_failed_for_test(),
                "record capture must not wake while FlowRead is held"
            );
            assert_eq!(
                operation_count_for_test(OperationId::DiagnosticWakeHint),
                before
            );
            flush_worker_diagnostics_v1();
            assert_eq!(
                operation_count_for_test(OperationId::DiagnosticWakeHint),
                before + 1
            );
            flush_worker_diagnostics_v1();
            assert_eq!(
                operation_count_for_test(OperationId::DiagnosticWakeHint),
                before + 1
            );
            let lane = consumer.slots[0].timing.as_mut().expect("timing lane");
            for slot in 0..TIMING_EVIDENCE_CAPACITY_V1 as u64 {
                assert_eq!(
                    lane.try_pop()
                        .expect("valid lane")
                        .expect("retained record")
                        .slot,
                    slot
                );
            }
            assert!(lane.try_pop().expect("valid lane").is_none());
            installed.finish().expect("return TLS").seal();
            runtime
                .take_stats_output()
                .expect("stats endpoint")
                .terminal_release();
            runtime.take_supervisor().expect("supervisor").finish();
            runtime.seal_unclaimed().expect("all endpoints accounted");
            consumer.release_terminal_resources();
            assert!(
                !audit_failed_for_test(),
                "normal diagnostic finality must remain authority-free"
            );
        })
        .join()
        .expect("timing wake authority boundary");
    }

    #[test]
    #[doc = "pkthere-evidence|timing-only-terminal-wake|DIAGNOSTIC-WAKE-CORE-001|production-core|native|deferred_observability::timing_lane::tests::timing_only_terminal_flush_wakes_without_another_worker_iteration"]
    fn timing_only_terminal_flush_wakes_without_another_worker_iteration() {
        std::thread::spawn(|| {
            let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("planned runtime");
            let mut consumer = runtime.take_consumer().expect("single consumer");
            consumer
                .wake
                .register_current_thread()
                .expect("live collector");
            let producer = runtime.take_worker(0).expect("single worker");
            let installed = install_worker_diagnostics_v1(producer).expect("worker TLS");
            let before = operation_count_for_test(OperationId::DiagnosticWakeHint);
            assert_eq!(
                publish_icmp_timing_record(observation(77)),
                TimingEvidencePublishV1::Recorded
            );
            assert_eq!(
                operation_count_for_test(OperationId::DiagnosticWakeHint),
                before
            );
            let producer = installed
                .finish()
                .expect("terminal flush returns exact producer");
            assert_eq!(
                operation_count_for_test(OperationId::DiagnosticWakeHint),
                before + 1
            );
            assert_eq!(
                consumer.slots[0]
                    .timing
                    .as_mut()
                    .expect("timing lane")
                    .try_pop()
                    .expect("valid lane")
                    .expect("last record survives")
                    .slot,
                77
            );
            producer.seal();
            runtime
                .take_stats_output()
                .expect("stats endpoint")
                .terminal_release();
            runtime.take_supervisor().expect("supervisor").finish();
            runtime.seal_unclaimed().expect("all endpoints accounted");
            consumer.release_terminal_resources();
            assert!(!audit_failed_for_test());
        })
        .join()
        .expect("timing-only shutdown flush");
    }
}
