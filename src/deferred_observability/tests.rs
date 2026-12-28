use super::{
    COMPACT_QUEUE_CAPACITY, CORRELATION_RETENTION, DETAIL_BLOCK_COUNT, DiagnosticCodeV1,
    DiagnosticDirectionV1, DiagnosticLevelV1, DiagnosticPublishResultV1, DiagnosticRecordV1,
    DiagnosticRuntimeV1, PACKET_DETAIL_BYTES, install_worker_diagnostics_v1, render,
};
use crate::allocation_test_support::count_allocation_bytes;
use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::app_runtime::{DiagnosticCorrelationDimensionV1, DiagnosticWorkspaceDimensionV1};
use crate::atomic_core::FreeDiagnosticDetailV1;
use crate::authority::clone_shared_owner;
use crate::authority::reset_scope_abandonments_for_test;
use crate::authority::{AuthorityId, AuthorityInstance, AuthorityScope};
use crate::deferred_observability::DiagnosticThreadWakeV1;
use crate::deferred_observability::startup_records::STARTUP_RECORD_CAPACITY_FOR_TEST;
use crate::deferred_observability::test_support::discard_available;
use crate::deferred_observability::test_support::drain_records;
use crate::deferred_observability::test_support::panic_after_claim;
use crate::deferred_observability::test_support::return_claimed;
use crate::logging::StartupSinkTransactionV1;
use crate::test_timing::RUNTIME_READINESS_WAIT;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-allocation-supplement|diagnostic-correlation-workspace-capacity-v1"]
fn correlation_storage_matches_the_consumed_dimension_without_growth() {
    for origins in [1, 3, 9] {
        let (correlation, bytes) = count_allocation_bytes(|| {
            render::DiagnosticCorrelationV1::from_workspace(
                DiagnosticCorrelationDimensionV1::for_test(origins),
            )
        });
        let mut correlation = correlation.expect("exact correlation dimension");
        assert_eq!(
            bytes,
            render::DiagnosticCorrelationV1::workspace_bytes(origins)
        );
        let now = Instant::now();
        let (_, allocations) = count_allocations(|| {
            for worker in 0..origins {
                for packet in 0..2 * COMPACT_QUEUE_CAPACITY {
                    let mut record = DiagnosticRecordV1::worker(
                        DiagnosticLevelV1::Debug,
                        DiagnosticCodeV1::PacketAdmission,
                        worker,
                        DiagnosticDirectionV1::ClientToUpstream,
                    );
                    record.packet = packet as u64;
                    correlation.observe_at(record, now).discard_observational();
                }
            }
        });
        assert_eq!(
            allocations, 0,
            "bounded retirement must not grow correlation storage"
        );
    }
}

#[test]
#[doc = "pkthere-allocation-supplement|diagnostic-sink-preallocated-binding-v1"]
fn diagnostic_sink_binding_never_allocates_correlation_storage() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap_from_workspace(
        DiagnosticWorkspaceDimensionV1::for_test(2, false),
    )
    .expect("pre-start planned diagnostics");
    for producer in runtime.producers.iter_mut().filter_map(Option::take) {
        producer.seal();
    }
    for producer in runtime.auxiliaries.iter_mut().filter_map(Option::take) {
        producer.seal();
    }
    runtime
        .take_stats_output()
        .expect("stats output")
        .terminal_release();
    runtime.take_supervisor().expect("supervisor").finish();
    let consumer = runtime.take_consumer().expect("prepared consumer");
    let printer = StartupSinkTransactionV1::active_printer_for_test();
    let (active, allocations) = count_allocations(|| consumer.bind_sink(printer));
    assert_eq!(
        allocations, 0,
        "all correlation storage must exist before thread activation"
    );
    active.run();
}

#[test]
fn diagnostic_detail_allocation_matches_the_issued_workspace() {
    let workers = 2;
    let mut allocations = [0; 2];
    for (index, enabled) in [false, true].into_iter().enumerate() {
        let (mut runtime, allocated) = count_allocation_bytes(|| {
            DiagnosticRuntimeV1::bootstrap_from_workspace(DiagnosticWorkspaceDimensionV1::for_test(
                workers, enabled,
            ))
            .expect("checked diagnostic topology")
        });
        allocations[index] = allocated;
        let expected_details = if enabled { DETAIL_BLOCK_COUNT } else { 0 };
        for producer in runtime.producers.iter_mut().filter_map(Option::take) {
            assert_eq!(producer.details.iter().flatten().count(), expected_details);
            producer.seal();
        }
        for producer in runtime.auxiliaries.iter_mut().filter_map(Option::take) {
            assert_eq!(producer.details.iter().flatten().count(), 0);
            producer.seal();
        }
        runtime
            .take_stats_output()
            .expect("stats output")
            .terminal_release();
        runtime.take_supervisor().expect("supervisor").finish();
        runtime
            .take_consumer()
            .expect("consumer")
            .release_terminal_resources();
    }
    assert!(allocations[0] <= super::workspace_bytes_v1(workers));
    assert_eq!(
        allocations[1] - allocations[0],
        workers * DETAIL_BLOCK_COUNT * super::PACKET_DETAIL_STORAGE_BYTES,
        "disabled packet diagnostics must not allocate retained packet details",
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-nonspecial-scope-finality|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|deferred_observability::tests::nonspecial_diagnostic_render_releases_every_operation_scope"]
fn nonspecial_diagnostic_render_releases_every_operation_scope() {
    reset_scope_abandonments_for_test();
    let (mut printer, emitted) = StartupSinkTransactionV1::observed_active_printer_for_test();
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Warning,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::None,
    );

    render::render_record(
        &mut printer,
        super::DiagnosticRecordViewV1 {
            record,
            detail: None,
            original_length: 0,
        },
    );
    printer.finish();

    let frames = emitted.frames();
    assert_eq!(frames.len(), 1, "render did not reach the bound sink");
    assert!(
        frames[0].contains("diagnostic-record-v1") && frames[0].contains("worker-observation"),
        "bound sink received an unrelated frame: {:?}",
        frames[0]
    );
    let observed = crate::authority::scope_abandonments_for_test();
    assert_eq!(observed, [0; 3]);
}

#[test]
fn rejected_render_scope_cannot_fabricate_observed_output() {
    let (mut printer, emitted) = StartupSinkTransactionV1::observed_active_printer_for_test();
    let held = AuthorityScope::<crate::authority::tags::FlowRead>::enter(AuthorityInstance {
        id: AuthorityId::FlowRead,
        flow: 912,
        direction: 0,
        kind: 0,
        session: 0,
    })
    .expect("bind incompatible test authority");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Warning,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::None,
    );

    render::render_record(
        &mut printer,
        super::DiagnosticRecordViewV1 {
            record,
            detail: None,
            original_length: 0,
        },
    );
    held.terminal_release();
    printer.finish();

    let frames = emitted.frames();
    assert_eq!(frames.len(), 0, "rejected render reached the bound sink");
}

#[test]
fn packet_parse_evidence_retains_exact_raw_icmp_identity() {
    let rendered = render::packet_parse_json(super::DiagnosticPacketParseV1 {
        ip_version: Some(pkthere_wire::packet_headers::IpVersion::V4),
        icmp_source_id: Some(0x1234),
        icmp_destination_id: Some(0xabcd),
        icmp_sequence: Some(0x5678),
    });

    assert_eq!(rendered["headers"]["ip_version"], 4);
    assert_eq!(rendered["headers"]["icmp"]["logical_source_id"], 0x1234);
    assert_eq!(
        rendered["headers"]["icmp"]["logical_destination_id"],
        0xabcd
    );
    assert_eq!(rendered["headers"]["icmp"]["sequence"], 0x5678);
}

#[test]
#[doc = "pkthere-evidence|diagnostic-persistent-wake-no-scan|DIAGNOSTIC-WAKE-CORE-001|production-core|native|deferred_observability::tests::diagnostic_publication_wakes_an_indefinitely_parked_consumer"]
fn diagnostic_publication_wakes_an_indefinitely_parked_consumer() {
    let wake = std::sync::Arc::new(DiagnosticThreadWakeV1::new());
    let consumer_wake = clone_shared_owner(&wake);
    let (registered_tx, registered_rx) = std::sync::mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    let consumer = std::thread::spawn(move || {
        consumer_wake
            .register_current_thread()
            .expect("register diagnostic consumer thread");
        consumer_wake.begin_drain();
        registered_tx.send(()).expect("publish registration");
        consumer_wake.wait_until(None);
        finished_tx.send(()).expect("publish wake completion");
    });
    registered_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("consumer registered before publication");
    wake.notify();
    finished_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("persistent wake must release an indefinite wait");
    consumer.join().expect("consumer exits after wake");
}

#[test]
fn startup_record_publication_is_fixed_and_reports_overflow() {
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::StartupListening,
        0,
        DiagnosticDirectionV1::None,
    );
    for _ in 0..STARTUP_RECORD_CAPACITY_FOR_TEST {
        assert_eq!(
            super::startup_records::try_publish(record),
            DiagnosticPublishResultV1::Published
        );
    }
    assert_eq!(
        super::startup_records::try_publish(record),
        DiagnosticPublishResultV1::DroppedFull
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|diagnostic-fixed-queue-handoff-v1"]
fn worker_diagnostic_installation_is_unique_and_consuming() {
    assert!(
        std::mem::size_of::<super::WorkerDiagnosticProducerV1>()
            < std::mem::size_of::<[Option<super::DiagnosticEnvelopeV1>; COMPACT_QUEUE_CAPACITY]>(),
        "worker handoff must not carry the full pending queue on its stack"
    );
    let mut outer_runtime = DiagnosticRuntimeV1::bootstrap(1).expect("outer runtime");
    let outer = outer_runtime.take_worker(0).expect("outer producer");
    let mut nested_runtime = DiagnosticRuntimeV1::bootstrap(1).expect("nested runtime");
    let mut nested = nested_runtime.take_worker(0).expect("nested producer");
    let rejected_record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        1,
        DiagnosticDirectionV1::UpstreamToClient,
    );
    assert_eq!(
        nested.try_publish(rejected_record, None),
        DiagnosticPublishResultV1::Published
    );
    let (installation, allocations) = count_allocations(|| install_worker_diagnostics_v1(outer));
    assert_eq!(allocations, 0, "TLS installation allocated serving storage");
    let installation = installation.expect("outer installation owns TLS");
    assert!(
        install_worker_diagnostics_v1(nested).is_err(),
        "nested diagnostic producer was accepted"
    );
    let mut rejected_consumer = nested_runtime.take_consumer().expect("nested consumer");
    let rejected_records = drain_records(&mut rejected_consumer);
    assert_eq!(rejected_records.len(), 1);
    assert_eq!(rejected_records[0].record.code, rejected_record.code);
    assert_eq!(rejected_records[0].record.worker, rejected_record.worker);
    assert_eq!(
        rejected_records[0].record.direction,
        rejected_record.direction
    );
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    let (recovered, allocations) = count_allocations(|| installation.finish());
    assert_eq!(allocations, 0, "returning diagnostic ownership allocated");
    let mut recovered = recovered.expect("consume diagnostic installation");
    assert_eq!(
        recovered.try_publish(record, None),
        DiagnosticPublishResultV1::Published
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-overflow-bounded|DIAGNOSTIC-OVERFLOW-001|production-core|native|deferred_observability::tests::full_queue_returns_detail_to_the_unique_producer"]
#[doc = "pkthere-allocation-supplement|diagnostic-full-queue-no-growth-v1"]
fn full_queue_returns_detail_to_the_unique_producer() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        DiagnosticCodeV1::PacketObserved,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    let packet = [7_u8; PACKET_DETAIL_BYTES];
    for _ in 0..COMPACT_QUEUE_CAPACITY {
        assert_eq!(
            producer.try_publish(record, None),
            DiagnosticPublishResultV1::Published
        );
    }
    let (outcome, allocations) = count_allocations(|| producer.try_publish(record, Some(&packet)));
    assert_eq!(outcome, DiagnosticPublishResultV1::DroppedFull);
    assert_eq!(allocations, 0, "full diagnostic storage cannot grow");
    assert_eq!(producer.evidence().0, 1);
    assert_eq!(producer.evidence().1, 1);
    assert_eq!(
        producer.details.iter().flatten().count(),
        DETAIL_BLOCK_COUNT
    );
}

#[test]
fn consumer_returns_every_detail_block_without_a_second_owner() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let mut consumer = runtime.take_consumer().expect("consumer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        DiagnosticCodeV1::PacketObserved,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    let packet = [9_u8; 32];
    assert_eq!(
        producer.try_publish(record, Some(&packet)),
        DiagnosticPublishResultV1::Published
    );
    let records = drain_records(&mut consumer);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].detail.as_deref(), Some(packet.as_slice()));
    assert_eq!(records[0].original_length, packet.len());
    producer.reclaim_one_detail();
    assert_eq!(
        producer.details.iter().flatten().count(),
        DETAIL_BLOCK_COUNT
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-detail-return-after-producer-finality|DIAGNOSTIC-DETAIL-OWNERSHIP-001|production-core|native|deferred_observability::tests::producer_finality_before_consumer_return_retires_the_rejected_detail"]
fn producer_finality_before_consumer_return_retires_the_rejected_detail() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let mut consumer = runtime.take_consumer().expect("consumer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        DiagnosticCodeV1::PacketObserved,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    assert_eq!(
        producer.try_publish(record, Some(&[11_u8; 32])),
        DiagnosticPublishResultV1::Published
    );
    let claimed = consumer
        .try_claim_next()
        .expect("consumer claims the exact published detail");

    producer.seal();
    FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
    let ((), deallocations) = count_deallocations(|| return_claimed(&mut consumer, claimed));
    assert_eq!(
        FreeDiagnosticDetailV1::retirements_for_test(),
        1,
        "a return rejected after producer finality must retire its exact block once"
    );
    assert_eq!(
        deallocations, 2,
        "detail and terminal record lane retire once"
    );

    consumer.finish_for_test();
    assert!(runtime.seal_unclaimed().is_err());
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-observability-warmed-publication-v1"]
fn warmed_compact_publication_and_wake_are_allocation_free() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let mut consumer = runtime.take_consumer().expect("consumer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    assert_eq!(
        producer.try_publish(record, None),
        DiagnosticPublishResultV1::Published
    );
    discard_available(&mut consumer);
    let (result, allocations) = count_allocations(|| producer.try_publish(record, None));
    assert_eq!(result, DiagnosticPublishResultV1::Published);
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-observability-first-publication-v1"]
fn first_compact_publication_and_wake_are_allocation_free() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    let (result, allocations) = count_allocations(|| producer.try_publish(record, None));
    assert_eq!(result, DiagnosticPublishResultV1::Published);
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-observability-sequence-rollover-v1"]
fn sustained_compact_publication_across_sequence_rollover_is_allocation_free() {
    const PUBLICATIONS: usize = 70_000;
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let mut consumer = runtime.take_consumer().expect("consumer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );

    let (published, allocations) = count_allocations(|| {
        let mut published = 0;
        for _ in 0..PUBLICATIONS {
            if producer.try_publish(record, None) == DiagnosticPublishResultV1::Published {
                published += 1;
            }
            discard_available(&mut consumer);
        }
        published
    });

    assert_eq!(published, PUBLICATIONS);
    assert_eq!(allocations, 0);
}

#[test]
fn stats_frame_selected_as_activity_is_returned_as_payload() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut output = runtime.take_stats_output().expect("stats output");
    let mut consumer = runtime.take_consumer().expect("consumer");
    output
        .try_publish("stats-frame".to_owned())
        .expect("publish");
    let frame = consumer
        .stats_output
        .consumer
        .as_mut()
        .expect("stats output consumer")
        .try_pop()
        .expect("stats SPSC state")
        .expect("stats frame");
    assert_eq!(frame, "stats-frame");
}

#[test]
fn full_stats_output_lane_returns_frame_without_waiting_or_losing_ownership() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut output = runtime.take_stats_output().expect("stats output");
    for index in 0..8 {
        output
            .try_publish(format!("stats-{index}"))
            .expect("fill bounded stats output lane");
    }
    let rejected = "stats-owned-by-producer".to_owned();
    let returned = output
        .try_publish(rejected)
        .expect_err("full output lane returns frame ownership");
    assert_eq!(returned, "stats-owned-by-producer");
}

#[test]
fn consumer_panic_with_owned_detail_degrades_without_duplicate_return() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let mut consumer = runtime.take_consumer().expect("consumer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        DiagnosticCodeV1::PacketObserved,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    assert_eq!(
        producer.try_publish(record, Some(&[3_u8; 32])),
        DiagnosticPublishResultV1::Published
    );
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        panic_after_claim(&mut consumer);
    }));
    assert!(unwind.is_err());
    consumer.degrade();
    producer.reclaim_one_detail();
    assert_eq!(
        producer.details.iter().flatten().count(),
        DETAIL_BLOCK_COUNT - 1
    );
    assert_eq!(
        producer.try_publish(record, None),
        DiagnosticPublishResultV1::Degraded
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-consumer-abandonment-retains-queues|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|deferred_observability::tests::consumer_abandonment_does_not_run_normal_queue_close_protocol"]
#[doc = "pkthere-allocation-evidence|allocation-drop-deferred-observability-diagnosticconsumerbootstrap-drop|drop"]
fn consumer_abandonment_does_not_run_normal_queue_close_protocol() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(2).expect("runtime");
    let mut c2u = runtime.take_worker(0).expect("c2u producer");
    let mut u2c = runtime.take_worker(1).expect("u2c producer");
    let consumer: super::DiagnosticConsumerBootstrapV1 = runtime.take_consumer().expect("consumer");
    let retained_wake = std::sync::Arc::clone(&consumer.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);
    let ((), allocations) = count_allocations(|| drop(consumer));
    assert_eq!(allocations, 0, "consumer bootstrap Drop allocated");
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count,
        "consumer abandonment released its preallocated wake owner"
    );

    let c2u_record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    let u2c_record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Info,
        DiagnosticCodeV1::WorkerObservation,
        0,
        DiagnosticDirectionV1::UpstreamToClient,
    );
    assert_eq!(
        c2u.try_publish(c2u_record, None),
        DiagnosticPublishResultV1::Published
    );
    assert_eq!(
        u2c.try_publish(u2c_record, None),
        DiagnosticPublishResultV1::Published
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|diagnostic-worker-producer-abandonment-retention-v1"]
fn worker_producer_abandonment_retains_wake_details_and_pending_storage() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let mut producer = runtime.take_worker(0).expect("producer");
    let record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        DiagnosticCodeV1::PacketObserved,
        0,
        DiagnosticDirectionV1::ClientToUpstream,
    );
    assert_eq!(
        producer.stage(record, Some(&[17_u8; 32])),
        DiagnosticPublishResultV1::Published,
        "fixture must retain a captured detail in the pending queue"
    );
    let retained_wake = std::sync::Arc::clone(&producer.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);

    let (((), deallocations), allocations) =
        count_allocations(|| count_deallocations(|| drop(producer)));

    assert_eq!(allocations, 0, "armed producer abandonment allocated");
    assert_eq!(
        deallocations, 0,
        "armed producer abandonment freed retained detail or pending storage"
    );
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count,
        "armed producer abandonment released notification ownership"
    );
}

#[test]
fn worker_producer_normal_seal_releases_exact_preallocated_storage_once() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let producer = runtime.take_worker(0).expect("producer");
    let retained_wake = std::sync::Arc::clone(&producer.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);

    let ((), deallocations) = count_deallocations(|| producer.seal());

    assert_eq!(
        deallocations,
        DETAIL_BLOCK_COUNT + 1,
        "normal sealing must free every detail block and the fixed pending queue"
    );
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count - 2,
        "normal sealing must release the producer and seal wake owners"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|diagnostic-stats-output-abandonment-retention-v1"]
fn stats_output_abandonment_retains_wake_and_allocates_or_frees_nothing() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let output = runtime.take_stats_output().expect("stats output");
    let retained_wake = std::sync::Arc::clone(&output.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);

    let (((), deallocations), allocations) =
        count_allocations(|| count_deallocations(|| drop(output)));

    assert_eq!(allocations, 0, "stats-output abandonment allocated");
    assert_eq!(deallocations, 0, "stats-output abandonment freed storage");
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count,
        "stats-output abandonment released notification ownership"
    );
}

#[test]
fn stats_output_normal_terminal_releases_wake_once() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let output = runtime.take_stats_output().expect("stats output");
    let retained_wake = std::sync::Arc::clone(&output.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);

    output.terminal_release();

    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count - 1,
        "normal stats-output finality must release its wake owner exactly once"
    );
}

#[test]
fn failed_runtime_seal_terminalizes_every_residual_bootstrap_owner() {
    let runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let retained_wake = std::sync::Arc::clone(
        &runtime
            .stats_output
            .as_ref()
            .expect("unclaimed stats output")
            .wake,
    );
    let retained_count = std::sync::Arc::strong_count(&retained_wake);

    let (result, deallocations) = count_deallocations(|| runtime.seal_unclaimed());

    assert_eq!(
        result
            .expect_err("required owners were deliberately left unclaimed")
            .kind(),
        std::io::ErrorKind::Other
    );
    assert!(deallocations > DETAIL_BLOCK_COUNT);
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        1,
        "the failed consuming seal must release every residual wake owner"
    );
    assert!(
        retained_count > 1,
        "fixture must begin with shared wake owners"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-deferred-observability-diagnosticproducerseal-drop|drop"]
fn diagnostic_producer_seal_abandonment_allocates_nothing_and_retains_finality() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let producer = runtime.take_worker(0).expect("producer");
    let seal: super::DiagnosticProducerSealV1 = producer.seal;
    let retained_finality = std::sync::Arc::clone(&seal.finality);
    let retained_count = std::sync::Arc::strong_count(&retained_finality);
    let ((), allocations) = count_allocations(|| drop(seal));
    assert_eq!(allocations, 0, "diagnostic producer seal Drop allocated");
    assert_eq!(
        std::sync::Arc::strong_count(&retained_finality),
        retained_count,
        "producer abandonment released its preallocated finality owner"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-deferred-observability-installedworkerdiagnostics-drop|drop"]
fn installed_worker_diagnostics_abandonment_allocates_nothing_and_retains_thread_owner() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let producer = runtime.take_worker(0).expect("producer");
    let installed: super::InstalledWorkerDiagnosticsV1 =
        super::install_worker_diagnostics_v1(producer).expect("install producer");
    let ((), allocations) = count_allocations(|| drop(installed));
    assert_eq!(allocations, 0, "installed diagnostics Drop allocated");
    let retained = super::WORKER_PRODUCER.with(|slot| slot.borrow_mut().take());
    assert!(
        retained.is_some(),
        "armed installed diagnostics Drop ran normal thread-local cleanup"
    );
    std::mem::ManuallyDrop::into_inner(retained.expect("checked retained producer")).seal();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-deferred-observability-activediagnosticconsumer-drop|drop"]
fn active_diagnostic_consumer_abandonment_allocates_nothing_and_retains_sink_and_lanes() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    let consumer = runtime.take_consumer().expect("consumer");
    let active: super::ActiveDiagnosticConsumerV1 =
        consumer.bind_sink(StartupSinkTransactionV1::active_printer_for_test());
    let retained_wake = std::sync::Arc::clone(&active.consumer.wake);
    let retained_count = std::sync::Arc::strong_count(&retained_wake);
    let ((), allocations) = count_allocations(|| drop(active));
    assert_eq!(allocations, 0, "active diagnostic consumer Drop allocated");
    assert_eq!(
        std::sync::Arc::strong_count(&retained_wake),
        retained_count,
        "active consumer abandonment released its preallocated lane owner"
    );
}

#[test]
#[doc = "pkthere-evidence|diagnostic-consumer-normal-terminal-release|DIAGNOSTIC-SHUTDOWN-FINALITY-001|production-core|native|deferred_observability::tests::active_diagnostic_consumer_normal_terminal_releases_exact_owner_graph_once"]
#[doc = "pkthere-miri|Deferred diagnostic consumer ManuallyDrop custody releases every lane correlation and sink exactly once|pkthere|--bin|pkthere|deferred_observability::tests::active_diagnostic_consumer_normal_terminal_releases_exact_owner_graph_once"]
fn active_diagnostic_consumer_normal_terminal_releases_exact_owner_graph_once() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("runtime");
    runtime.take_worker(0).expect("worker producer").seal();
    runtime
        .take_auxiliary(0)
        .expect("first auxiliary producer")
        .seal();
    runtime
        .take_auxiliary(1)
        .expect("second auxiliary producer")
        .seal();
    let stats_output = runtime.take_stats_output().expect("stats output producer");
    let supervisor = runtime.take_supervisor().expect("supervisor diagnostics");
    let consumer = runtime.take_consumer().expect("consumer bootstrap");
    runtime
        .seal_unclaimed()
        .expect("all runtime owners were transferred");
    stats_output.terminal_release();
    supervisor.finish();

    consumer
        .bind_sink(StartupSinkTransactionV1::active_printer_for_test())
        .run();
}

fn correlation_record(code: DiagnosticCodeV1, worker: usize, packet: u64) -> DiagnosticRecordV1 {
    let mut record = DiagnosticRecordV1::worker(
        DiagnosticLevelV1::Debug,
        code,
        worker,
        if worker.is_multiple_of(2) {
            DiagnosticDirectionV1::ClientToUpstream
        } else {
            DiagnosticDirectionV1::UpstreamToClient
        },
    );
    record.packet = packet;
    record
}

#[test]
fn completion_before_initial_is_retained_and_duplicate_terminal_is_lossy() {
    let now = Instant::now();
    let mut correlation = render::DiagnosticCorrelationV1::new(2);
    let completion = correlation_record(DiagnosticCodeV1::PacketDisposition, 0, 71);
    let initial = correlation_record(DiagnosticCodeV1::PacketAdmission, 0, 71);

    let retained = correlation.observe_at(completion, now);
    assert!(!retained.render_current);
    assert!(retained.buffered_completion.is_none());
    assert_eq!(correlation.evidence(0), (1, 0, 0));

    let completed = correlation.observe_at(initial, now + Duration::from_millis(1));
    assert!(completed.render_current);
    assert_eq!(
        completed.buffered_completion.map(|record| record.code),
        Some(DiagnosticCodeV1::PacketDisposition)
    );

    let duplicate = correlation.observe_at(completion, now + Duration::from_millis(2));
    assert!(!duplicate.render_current);
    assert!(duplicate.buffered_completion.is_none());
    assert_eq!(correlation.evidence(0), (1, 1, 0));

    correlation.expire(now + CORRELATION_RETENTION + Duration::from_millis(1));
    assert_eq!(correlation.evidence(0), (0, 1, 0));
}

#[test]
#[doc = "pkthere-evidence|cross-worker-diagnostic-correlation|CROSS-WORKER-DIAGNOSTIC-001|production-core|native|deferred_observability::tests::cross_worker_completion_uses_current_worker_queue_and_original_trace_identity"]
fn cross_worker_completion_uses_current_worker_queue_and_original_trace_identity() {
    for completion_first in [false, true] {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(2).expect("runtime");
        let mut worker_a = runtime.take_worker(0).expect("worker A producer");
        let mut worker_b = runtime.take_worker(1).expect("worker B producer");
        let mut consumer = runtime.take_consumer().expect("consumer");
        let initial = correlation_record(DiagnosticCodeV1::PacketAdmission, 0, 91);
        let completion = correlation_record(DiagnosticCodeV1::PacketDisposition, 0, 91);

        if completion_first {
            assert_eq!(
                worker_a.try_publish(completion, None),
                DiagnosticPublishResultV1::Published
            );
            assert_eq!(
                worker_b.try_publish(initial, None),
                DiagnosticPublishResultV1::Published
            );
        } else {
            assert_eq!(
                worker_a.try_publish(initial, None),
                DiagnosticPublishResultV1::Published
            );
            assert_eq!(
                worker_b.try_publish(completion, None),
                DiagnosticPublishResultV1::Published
            );
        }

        let mut correlation = render::DiagnosticCorrelationV1::new(2);
        let mut rendered = 0;
        for drained in drain_records(&mut consumer) {
            let decision = correlation.observe_at(drained.record, Instant::now());
            rendered += usize::from(decision.render_current)
                + usize::from(decision.buffered_completion.is_some());
        }
        assert_eq!(
            rendered, 2,
            "initial and terminal must correlate exactly once"
        );
        assert_eq!(correlation.evidence(0), (1, 0, 0));
        assert_eq!(correlation.evidence(1), (0, 0, 0));
    }
}

#[test]
fn correlation_capacity_is_partitioned_per_origin_worker() {
    let now = Instant::now();
    let mut correlation = render::DiagnosticCorrelationV1::new(2);
    for packet in 0..COMPACT_QUEUE_CAPACITY as u64 {
        assert!(
            correlation
                .observe_at(
                    correlation_record(DiagnosticCodeV1::PacketObserved, 0, packet),
                    now + Duration::from_nanos(packet),
                )
                .render_current
        );
        assert!(
            correlation
                .observe_at(
                    correlation_record(DiagnosticCodeV1::PacketObserved, 1, packet),
                    now + Duration::from_nanos(packet),
                )
                .render_current
        );
    }
    assert!(
        correlation
            .observe_at(
                correlation_record(DiagnosticCodeV1::PacketObserved, 0, 10_000),
                now + Duration::from_millis(1),
            )
            .render_current
    );

    assert_eq!(correlation.evidence(0), (COMPACT_QUEUE_CAPACITY, 1, 1));
    assert_eq!(correlation.evidence(1), (COMPACT_QUEUE_CAPACITY, 1, 0));
}

#[test]
#[doc = "pkthere-evidence|diagnostic-correlation-pending-retention|DIAGNOSTIC-CORRELATION-FINALITY-001|production-core|native|deferred_observability::tests::completed_control_bursts_preserve_pending_packet_finality"]
fn completed_control_bursts_preserve_pending_packet_finality() {
    let now = Instant::now();
    let mut correlation = render::DiagnosticCorrelationV1::new(1);
    let pending = correlation_record(DiagnosticCodeV1::PacketAdmission, 0, 1);
    assert!(correlation.observe_at(pending, now).render_current);
    // Both directions use the originating worker's bounded correlation
    // partition. More than one complete partition of control responses must
    // not erase the still-live user packet's admission evidence.
    for packet in 2..=(COMPACT_QUEUE_CAPACITY as u64 * 2) {
        for code in [
            DiagnosticCodeV1::PacketAdmission,
            DiagnosticCodeV1::PacketDisposition,
        ] {
            let mut control = correlation_record(code, 0, packet);
            control.direction = DiagnosticDirectionV1::UpstreamToClient;
            assert!(correlation.observe_at(control, now).render_current);
        }
    }
    let terminal = correlation_record(DiagnosticCodeV1::PacketDisposition, 0, 1);
    let decision = correlation.observe_at(terminal, now);
    assert!(
        decision.render_current,
        "pending packet finality lost its admission evidence"
    );
    assert!(decision.buffered_completion.is_none());
    assert_eq!(correlation.evidence(0), (COMPACT_QUEUE_CAPACITY, 0, 0));
    correlation.finalize_pending();
    assert_eq!(correlation.evidence(0), (0, 0, 0));
}

#[test]
#[doc = "pkthere-evidence|diagnostic-correlation-finality|DIAGNOSTIC-CORRELATION-FINALITY-001|production-core|native|deferred_observability::tests::missing_initial_expires_and_final_drain_counts_only_incomplete_traces"]
fn missing_initial_expires_and_final_drain_counts_only_incomplete_traces() {
    let now = Instant::now();
    let mut correlation = render::DiagnosticCorrelationV1::new(2);
    let completion = correlation_record(DiagnosticCodeV1::PacketDisposition, 0, 4);
    assert!(!correlation.observe_at(completion, now).render_current);
    correlation.expire(now + CORRELATION_RETENTION);
    assert_eq!(correlation.evidence(0), (0, 1, 1));

    let admission = correlation_record(DiagnosticCodeV1::PacketAdmission, 1, 8);
    let completion = correlation_record(DiagnosticCodeV1::PacketDisposition, 1, 8);
    assert!(correlation.observe_at(admission, now).render_current);
    assert!(
        correlation
            .observe_at(completion, now + Duration::from_nanos(1))
            .render_current
    );
    assert!(
        correlation
            .observe_at(
                correlation_record(DiagnosticCodeV1::PacketObserved, 1, 9),
                now + Duration::from_nanos(2),
            )
            .render_current
    );
    correlation.finalize_pending();
    assert_eq!(correlation.evidence(1), (0, 2, 1));
}
