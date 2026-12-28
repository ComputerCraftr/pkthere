use super::{DiagnosticSinkBackendV1, StartupSinkTransactionV1};
use crate::allocation_test_support::{count_allocations, count_deallocations};
#[cfg(not(loom))]
use crate::app_runtime::DiagnosticPrinterTaskV1;
use crate::deferred_observability::COMPACT_QUEUE_CAPACITY;
use crate::deferred_observability::DiagnosticCodeV1::WorkerObservation;
use crate::deferred_observability::DiagnosticDirectionV1::ClientToUpstream;
use crate::deferred_observability::DiagnosticLevelV1::Info;
use crate::deferred_observability::DiagnosticPublishResultV1;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::DiagnosticRuntimeV1;
use crate::deferred_observability::flush_worker_diagnostics_v1;
use crate::deferred_observability::install_worker_diagnostics_v1;
use crate::deferred_observability::publish_worker_record;
use crate::runtime_support::ShutdownControllerV1;
#[cfg(not(loom))]
use crate::runtime_support::ThreadSupervisorV1;
use crate::test_timing::{
    CHILD_PROCESS_COMPLETION_WAIT, CHILD_STATUS_POLL_INTERVAL, RUNTIME_READINESS_WAIT,
};
use std::fmt;
#[cfg(not(loom))]
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

struct NoopSinkV1;

impl DiagnosticSinkBackendV1 for NoopSinkV1 {
    fn emit_stdout(&mut self, _arguments: fmt::Arguments<'_>) {}
    fn emit_stderr(&mut self, _arguments: fmt::Arguments<'_>) {}
}

#[must_use = "the populated sink must transfer or explicitly cancel its ownership"]
struct UnstartedSinkV1 {
    lifetime: Arc<()>,
}

impl DiagnosticSinkBackendV1 for UnstartedSinkV1 {
    fn emit_stdout(&mut self, _arguments: fmt::Arguments<'_>) {
        panic!("an unstarted sink must not emit");
    }

    fn emit_stderr(&mut self, _arguments: fmt::Arguments<'_>) {
        panic!("an unstarted sink must not emit");
    }
}

impl Drop for UnstartedSinkV1 {
    fn drop(&mut self) {
        assert_eq!(Arc::strong_count(&self.lifetime), 2);
    }
}

#[test]
#[doc = "pkthere-miri|Rejected diagnostic startup consumes the exact sink readiness and populated lane owners without publishing readiness or leaking queued detail storage|pkthere|--bin|pkthere|runtime_domains::logging::tests::unstarted_printer_cancellation_releases_owners_without_readiness"]
fn unstarted_printer_cancellation_releases_owners_without_readiness() {
    crate::atomic_core::FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let producer = runtime.take_worker(0).expect("worker producer");
    let consumer = runtime.take_consumer().expect("consumer");
    let supervisor = runtime.take_supervisor().expect("supervisor");
    let stats = runtime.take_stats_output().expect("stats output");
    runtime.seal_unclaimed().expect("seal unused producers");
    let installed = install_worker_diagnostics_v1(producer).expect("install producer");
    let record = DiagnosticRecordV1::worker(Info, WorkerObservation, 0, ClientToUpstream);
    assert_eq!(
        publish_worker_record(record, Some(b"queued before startup rejection")),
        DiagnosticPublishResultV1::Published
    );
    flush_worker_diagnostics_v1();
    let producer = installed.finish().expect("detach exact producer");
    let lifetime = Arc::new(());
    let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(UnstartedSinkV1 {
        lifetime: Arc::clone(&lifetime),
    }));
    let (bootstrap, readiness) = startup.prepare();
    let shared_readiness = Arc::clone(readiness.ready.shared());
    bootstrap.cancel_before_start();
    consumer.cancel_before_start();
    readiness.cancel_before_start();
    assert!(!shared_readiness.published.load(Ordering::Acquire));
    assert_eq!(Arc::strong_count(&shared_readiness), 1);
    assert_eq!(Arc::strong_count(&lifetime), 1);
    producer.seal();
    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::retirements_for_test(),
        crate::deferred_observability::DETAIL_BLOCK_COUNT as u64
    );
    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::cancellation_retirements_for_test(),
        1
    );
    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::abandonments_for_test(),
        0
    );
    stats.terminal_release();
    supervisor.finish();
}

#[test]
fn degraded_printer_handoff_consumes_the_bound_consumer_and_queued_detail() {
    crate::atomic_core::FreeDiagnosticDetailV1::reset_lifecycle_evidence_for_test();
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let producer = runtime.take_worker(0).expect("worker producer");
    let consumer = runtime.take_consumer().expect("consumer");
    let supervisor = runtime.take_supervisor().expect("supervisor");
    let stats = runtime.take_stats_output().expect("stats output");
    runtime.seal_unclaimed().expect("seal unused producers");
    let installed = install_worker_diagnostics_v1(producer).expect("install producer");
    let record = DiagnosticRecordV1::worker(Info, WorkerObservation, 0, ClientToUpstream);
    assert_eq!(
        publish_worker_record(record, Some(b"queued before degraded handoff")),
        DiagnosticPublishResultV1::Published
    );
    flush_worker_diagnostics_v1();
    let producer = installed.finish().expect("detach exact producer");

    let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(NoopSinkV1));
    let (bootstrap, readiness) = startup.prepare();
    readiness.cancel_before_start();
    bootstrap.bind_consumer(consumer).run();
    producer.seal();

    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::retirements_for_test(),
        crate::deferred_observability::DETAIL_BLOCK_COUNT as u64
    );
    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::cancellation_retirements_for_test(),
        1
    );
    assert_eq!(
        crate::atomic_core::FreeDiagnosticDetailV1::abandonments_for_test(),
        0
    );
    stats.terminal_release();
    supervisor.finish();
}

#[test]
#[doc = "pkthere-evidence|diagnostic-sink-bootstrap-drop-no-allocation|OUTPUT-SINK-EXCLUSIVE-001|production-core|native|runtime_domains::logging::tests::armed_printer_bootstrap_drop_is_allocation_free"]
#[doc = "pkthere-allocation-evidence|allocation-drop-logging-printerbootstrap-drop|drop"]
fn armed_printer_bootstrap_drop_is_allocation_free() {
    let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(NoopSinkV1));
    let (bootstrap, _readiness): (super::PrinterBootstrapV1, _) = startup.prepare();
    let ((), allocations) = count_allocations(|| drop(bootstrap));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-logging-printerreadinessproducer-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-logging-printerreadinessconsumer-drop|drop"]
fn armed_printer_readiness_drop_retains_both_shared_anchors() {
    super::reset_printer_readiness_abandonments_for_test();
    let (producer, consumer) = super::printer_readiness_v1();
    let shared = Arc::clone(producer.shared());
    let retained_count = Arc::strong_count(&shared);
    let (((), deallocations), allocations) = count_allocations(|| {
        count_deallocations(|| {
            drop(producer);
            drop(consumer);
        })
    });
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert_eq!(Arc::strong_count(&shared), retained_count);
    assert_eq!(super::printer_readiness_abandonments_for_test(), (1, 1));
}

#[test]
#[doc = "pkthere-evidence|bound-diagnostic-bootstrap-drop-no-allocation|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_domains::logging::tests::bound_printer_and_consumer_abandonment_is_allocation_free"]
#[doc = "pkthere-allocation-evidence|allocation-drop-logging-boundprinterbootstrap-drop|drop"]
fn bound_printer_and_consumer_abandonment_is_allocation_free() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let consumer = runtime.take_consumer().expect("diagnostic consumer");
    let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(NoopSinkV1));
    let (bootstrap, _readiness) = startup.prepare();
    let bound: super::BoundPrinterBootstrapV1 = bootstrap.bind_consumer(consumer);
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-miri|Bound printer bootstrap ManuallyDrop custody releases exact sink readiness and diagnostic consumer owners only through normal run|pkthere|--bin|pkthere|runtime_domains::logging::tests::bound_printer_normal_run_releases_exact_owner_graph_once"]
fn bound_printer_normal_run_releases_exact_owner_graph_once() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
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
    let consumer = runtime.take_consumer().expect("diagnostic consumer");
    runtime
        .seal_unclaimed()
        .expect("all runtime owners were transferred");
    stats_output.terminal_release();
    supervisor.finish();

    let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(NoopSinkV1));
    let (bootstrap, readiness) = startup.prepare();
    bootstrap.bind_consumer(consumer).run();
    readiness.wait().expect("printer published readiness");
}

#[derive(Default)]
struct BlockingSinkStateV1 {
    entered: bool,
    released: bool,
    calls: u64,
}

#[derive(Clone, Default)]
struct BlockingSinkControlV1 {
    state: Arc<(Mutex<BlockingSinkStateV1>, Condvar)>,
}

impl BlockingSinkControlV1 {
    fn wait_until_blocked(&self) {
        let deadline = Instant::now() + RUNTIME_READINESS_WAIT;
        let (lock, condition) = &*self.state;
        let mut state = lock.lock().expect("lock blocking sink state");
        while !state.entered {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("diagnostic sink was never entered");
            let (next, timeout) = condition
                .wait_timeout(state, remaining)
                .expect("wait for blocked sink");
            state = next;
            assert!(!timeout.timed_out(), "diagnostic sink was never entered");
        }
    }

    fn release(&self) {
        let (lock, condition) = &*self.state;
        let mut state = lock.lock().expect("lock blocking sink state");
        state.released = true;
        condition.notify_all();
    }

    fn calls(&self) -> u64 {
        self.state.0.lock().map_or(u64::MAX, |state| state.calls)
    }

    fn block(&self) {
        let (lock, condition) = &*self.state;
        let mut state = lock.lock().expect("lock blocking sink state");
        state.entered = true;
        state.calls = state.calls.saturating_add(1);
        condition.notify_all();
        while !state.released {
            state = condition.wait(state).expect("wait for sink release");
        }
    }
}

struct BlockingSinkV1(BlockingSinkControlV1);

impl DiagnosticSinkBackendV1 for BlockingSinkV1 {
    fn emit_stdout(&mut self, _arguments: fmt::Arguments<'_>) {
        self.0.block();
    }

    fn emit_stderr(&mut self, _arguments: fmt::Arguments<'_>) {
        self.0.block();
    }
}

#[test]
#[doc = "pkthere-evidence|diagnostic-blocked-sink-independence|DIAGNOSTIC-SINK-INDEPENDENCE-001|production-core|native|runtime_domains::logging::tests::blocked_sink_cannot_block_publication_or_fatal_shutdown"]
fn blocked_sink_cannot_block_publication_or_fatal_shutdown() {
    let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let mut producer = runtime.take_worker(0).expect("diagnostic producer");
    let consumer = runtime.take_consumer().expect("diagnostic consumer");
    let supervisor = runtime.take_supervisor().expect("supervisor diagnostics");
    runtime
        .take_stats_output()
        .expect("stats output producer")
        .terminal_release();
    runtime
        .seal_unclaimed()
        .expect("seal unused diagnostic producers");
    let control = BlockingSinkControlV1::default();
    let startup =
        StartupSinkTransactionV1::new_with_sink_for_test(Box::new(BlockingSinkV1(control.clone())));
    let (bootstrap, readiness) = startup.prepare();
    let printer = std::thread::spawn(move || bootstrap.bind_consumer(consumer).run());
    readiness.wait().expect("printer accepted sink ownership");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");

    let record = DiagnosticRecordV1::worker(Info, WorkerObservation, 0, ClientToUpstream);
    let installation =
        install_worker_diagnostics_v1(producer).expect("install worker diagnostic producer");
    let started = {
        assert_eq!(
            crate::deferred_observability::publish_worker_record(record, None),
            crate::deferred_observability::DiagnosticPublishResultV1::Published
        );
        flush_worker_diagnostics_v1();
        control.wait_until_blocked();
        let started = Instant::now();
        for _ in 0..COMPACT_QUEUE_CAPACITY {
            publish_worker_record(record, None).discard_observational();
            flush_worker_diagnostics_v1();
        }
        started
    };
    producer = installation.finish().expect("finish diagnostic producer");
    assert!(
        started.elapsed() < crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT,
        "diagnostic publication waited for the blocked sink"
    );
    shutdown
        .runtime_fatal_publisher()
        .publish_failure_static("fatal while diagnostic sink is blocked");
    assert_eq!(shutdown.exit_status(), Some(1));
    assert_eq!(
        control.calls(),
        1,
        "fatal and supervisor paths must not attempt a second synchronous sink write"
    );

    producer.seal();
    supervisor.finish();
    control.release();
    printer.join().expect("join diagnostic printer");
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|blocked-diagnostic-sink-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_domains::logging::tests::blocked_diagnostic_sink_is_detached_before_process_exit"]
fn blocked_diagnostic_sink_is_detached_before_process_exit() {
    const CHILD_MODE: &str = "PKTHERE_BLOCKED_DIAGNOSTIC_CHILD";
    if std::env::var(CHILD_MODE).as_deref() == Ok("1") {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
        let mut producer = runtime.take_worker(0).expect("diagnostic producer");
        let consumer = runtime.take_consumer().expect("diagnostic consumer");
        runtime
            .take_auxiliary(0)
            .expect("first auxiliary producer")
            .seal();
        runtime
            .take_auxiliary(1)
            .expect("second auxiliary producer")
            .seal();
        runtime
            .take_stats_output()
            .expect("stats output producer")
            .terminal_release();
        let diagnostic_supervisor = runtime.take_supervisor().expect("supervisor diagnostics");
        runtime
            .seal_unclaimed()
            .expect("seal unused diagnostic producers");

        let control = BlockingSinkControlV1::default();
        let startup = StartupSinkTransactionV1::new_with_sink_for_test(Box::new(BlockingSinkV1(
            control.clone(),
        )));
        let (printer, readiness) = startup.prepare();
        let (shutdown, wake) = ShutdownControllerV1::bootstrap(3).expect("shutdown controller");
        let mut thread_supervisor =
            ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
        thread_supervisor
            .install_process_deadline()
            .expect("install process deadline");
        thread_supervisor
            .bind_diagnostic_printer(Box::new(DiagnosticPrinterTaskV1::for_test(
                printer, consumer,
            )))
            .spawn()
            .expect("spawn diagnostic printer");
        readiness.wait().expect("printer accepted sink ownership");

        let record = DiagnosticRecordV1::worker(Info, WorkerObservation, 0, ClientToUpstream);
        let installation =
            install_worker_diagnostics_v1(producer).expect("install worker diagnostic producer");
        publish_worker_record(record, None).discard_observational();
        flush_worker_diagnostics_v1();
        control.wait_until_blocked();
        producer = installation.finish().expect("finish diagnostic producer");
        producer.seal();
        diagnostic_supervisor.finish();

        shutdown.request_graceful();
        let supervision = shutdown
            .begin_supervision()
            .expect("begin exact shutdown supervision");
        crate::runtime_support::exit_retired_runtime(
            crate::app_runtime::RetiredRuntimeEvidenceV1::no_runtime_fixture(
                supervision.finish_or_force_exit(thread_supervisor),
            ),
        );
    }

    let current_exe = std::env::current_exe().expect("current test executable");
    let test_module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, module)| module);
    let exact_test = format!(
        "{}::blocked_diagnostic_sink_is_detached_before_process_exit",
        test_module
    );
    let mut child = Command::new(current_exe)
        .args(["--exact", &exact_test, "--nocapture"])
        .env(CHILD_MODE, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn blocked-diagnostic child");
    let deadline = Instant::now() + CHILD_PROCESS_COMPLETION_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll blocked-diagnostic child") {
            break status;
        }
        if Instant::now() >= deadline {
            let kill = child.kill();
            let reaped = child.wait().expect("reap blocked-diagnostic child");
            assert!(
                kill.is_ok() || reaped.code().is_some(),
                "blocked-diagnostic child could neither be killed nor observed exited"
            );
            panic!("blocked-diagnostic child exceeded its absolute deadline");
        }
        std::thread::sleep(CHILD_STATUS_POLL_INTERVAL);
    };
    assert_eq!(status.code(), Some(0));
}
