use super::{
    AuxiliaryTaskV1, BoundAuxiliaryTaskV1, BoundThreadExecutionV1, BoundWorkerAuditSealV1,
    RetentionProbeV1, ShutdownControllerV1, SupervisedTaskV1, ThreadBodyTerminalV1, ThreadRole,
    WorkerAuditSealOutcomeV1,
};
#[cfg(not(loom))]
use super::{BoundSupervisedSpawnV1, ThreadSupervisorV1};
use crate::allocation_test_support::count_allocations;
use crate::authority::AuditDirection::ClientToUpstream;
use crate::authority::WorkerAuditIdentity;
#[cfg(not(loom))]
use crate::authority::tags::FlowRead;
#[cfg(not(loom))]
use crate::authority::{
    AuditedOperationScope, AuthorityId, AuthorityInstance, AuthorityScope, OperationId,
};
use crate::runtime_support::{PanicTerminalGuardV1, ThreadTerminalEvidenceV1};
#[cfg(not(loom))]
use crate::runtime_support::{immediate_exit, process_deadline_fault_reached_for_test};
use crate::test_timing::{CHILD_PROCESS_COMPLETION_WAIT, CHILD_STATUS_POLL_INTERVAL};
use pkthere_test_support::timing::SUPERVISED_ROLE_TERMINAL_PUBLICATION_WAIT;
#[cfg(not(loom))]
use std::io::Read;
#[cfg(not(loom))]
use std::process::{Command, Stdio};

#[cfg(not(loom))]
const PROCESS_FINALITY_CHILD_MODE: &str = "PKTHERE_PROCESS_FINALITY_CHILD_MODE";

#[cfg(not(loom))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PopulatedStartupPanicBoundaryV1 {
    BeforeTaskExtraction,
    AfterTaskExtraction,
    DuringRoleInitialization,
    AfterRoleInitialization,
}

#[cfg(not(loom))]
fn inject_next_os_spawn_rejection(supervisor: &mut ThreadSupervisorV1) {
    supervisor.reject_next_os_spawn = true;
}

#[cfg(not(loom))]
fn inject_parent_panic_after_os_spawn(supervisor: &mut ThreadSupervisorV1) {
    supervisor.panic_after_os_spawn_before_publish = true;
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|allocation-drop-reserved-startup-publisher|drop"]
fn reserved_startup_publisher_abandonment_retains_exact_transfer_without_allocation() {
    let transfer = std::sync::Arc::new(super::StartupTaskTransferV1::new());
    let publisher: super::ReservedStartupTaskPublisherV1 =
        super::StartupTaskTransferV1::reserve_publisher(std::sync::Arc::clone(&transfer))
            .unwrap_or_else(|_| panic!("reserve exact startup transfer"));
    let ((), allocations) = count_allocations(|| drop(publisher));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&transfer),
        2,
        "abandonment must retain its transfer"
    );
    assert_eq!(transfer.core.state(), super::STARTUP_TRANSFER_RESERVED);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|allocation-drop-started-startup-publisher|drop"]
fn started_startup_publisher_abandonment_aborts_exact_transfer_without_allocation() {
    let transfer = std::sync::Arc::new(super::StartupTaskTransferV1::new());
    let publisher: super::StartedStartupTaskPublisherV1 =
        super::StartupTaskTransferV1::reserve_publisher(std::sync::Arc::clone(&transfer))
            .unwrap_or_else(|_| panic!("reserve exact startup transfer"))
            .bind_started(std::thread::current());
    let ((), allocations) = count_allocations(|| drop(publisher));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&transfer),
        2,
        "abandonment must retain its transfer"
    );
    assert_eq!(transfer.core.state(), super::STARTUP_TRANSFER_ABORTED);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|allocation-drop-thread-supervisor|drop"]
fn supervisor_abandonment_retains_shutdown_and_wake_without_allocation() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let supervisor = ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
    let wake_probe = std::sync::Arc::clone(&supervisor.wake);
    let shutdown_count = std::sync::Arc::strong_count(&shutdown);
    let wake_count = std::sync::Arc::strong_count(&wake_probe);
    let ((), allocations) = count_allocations(|| drop(supervisor));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&shutdown),
        shutdown_count,
        "abandonment must retain supervisor shutdown owners"
    );
    assert_eq!(
        std::sync::Arc::strong_count(&wake_probe),
        wake_count,
        "abandonment must retain supervisor wake owner"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-miri|Joined supervisor consumes its initialized launch anchors in place and retires both shutdown and wake owners exactly once|pkthere|--bin|pkthere|runtime_support::supervisor::allocation_tests::supervisor_normal_terminal_releases_shutdown_and_wake_owners"]
fn supervisor_normal_terminal_releases_shutdown_and_wake_owners() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let supervisor = ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
    let wake_probe = std::sync::Arc::clone(&supervisor.wake);
    let shutdown_count = std::sync::Arc::strong_count(&shutdown);
    let wake_count = std::sync::Arc::strong_count(&wake_probe);
    assert!(supervisor.finish());
    assert_eq!(std::sync::Arc::strong_count(&shutdown) + 2, shutdown_count);
    assert_eq!(std::sync::Arc::strong_count(&wake_probe) + 1, wake_count);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
fn diagnostic_terminal_visibility_never_releases_detached_launch_borrows() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor =
        ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
    let transfer = std::sync::Arc::downgrade(&supervisor.startup_transfers[0]);
    let retained_shutdown = std::sync::Arc::downgrade(&shutdown);
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    shutdown.request_graceful();
    supervisor
        .bind_task(
            ThreadRole::DiagnosticPrinter,
            "terminal-borrow-probe".to_owned(),
            None,
            SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(std::sync::Arc::clone(
                &drops,
            )))),
        )
        .spawn()
        .expect("start diagnostic probe");
    let slot = supervisor.threads[0].slot;
    assert!(supervisor.finish());
    assert!(shutdown.terminal_outcome(slot).is_some());
    assert_eq!(drops.load(std::sync::atomic::Ordering::Acquire), 1);
    drop(shutdown);
    assert!(retained_shutdown.upgrade().is_some());
    assert!(transfer.upgrade().is_some());
}

#[cfg(not(loom))]
fn panic_at_populated_startup_boundary(
    mut execution: BoundThreadExecutionV1<'_>,
    boundary: PopulatedStartupPanicBoundaryV1,
) -> ! {
    if boundary == PopulatedStartupPanicBoundaryV1::BeforeTaskExtraction {
        panic!("injected panic before populated task extraction");
    }
    // SAFETY: this test-support fault path is the unique extraction site and
    // immediately restores abandonment custody before injecting unwind.
    let task = unsafe { std::mem::ManuallyDrop::take(&mut execution.task) };
    if boundary == PopulatedStartupPanicBoundaryV1::AfterTaskExtraction {
        let _retained = std::mem::ManuallyDrop::new(task);
        panic!("injected panic after populated task extraction");
    }
    match task {
        SupervisedTaskV1::Auxiliary(task)
            if boundary == PopulatedStartupPanicBoundaryV1::AfterRoleInitialization =>
        {
            task.panic_after_diagnostic_install_for_test()
        }
        SupervisedTaskV1::StatsPrinter(task)
            if boundary == PopulatedStartupPanicBoundaryV1::DuringRoleInitialization =>
        {
            (*task).panic_during_role_initialization_for_test()
        }
        SupervisedTaskV1::StatsPrinter(task)
            if boundary == PopulatedStartupPanicBoundaryV1::AfterRoleInitialization =>
        {
            (*task).panic_after_role_initialization_for_test()
        }
        task => {
            let _retained = std::mem::ManuallyDrop::new(task);
            panic!("populated startup boundary is unsupported for this task");
        }
    }
}

#[test]
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[doc = "pkthere-evidence|supervisor-startup-transfer-release-acquire|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::supervisor::allocation_tests::startup_transfer_core_publishes_initialized_ownership_before_claim"]
fn startup_transfer_core_publishes_initialized_ownership_before_claim() {
    use super::{STARTUP_TRANSFER_EMPTY, StartupTaskTransferV1};
    use crate::atomic_core::LoomAtomicU8;
    use loom::sync::Arc;

    loom::model(|| {
        let transfer = Arc::new(StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(
            LoomAtomicU8::new(STARTUP_TRANSFER_EMPTY),
        ));
        let producer_transfer = Arc::clone(&transfer);
        let producer = loom::thread::spawn(move || {
            producer_transfer
                .core
                .reserve_publisher()
                .expect("publisher");
            producer_transfer.write_reserved(1);
        });
        let consumer = loom::thread::spawn(move || {
            while transfer.core.state() != super::STARTUP_TRANSFER_PUBLISHED {
                loom::thread::yield_now();
            }
            assert_eq!(transfer.claim_published().expect("unique startup claim"), 1);
        });
        producer.join().expect("producer");
        consumer.join().expect("consumer");
    });
}

#[test]
#[should_panic(expected = "Causality violation: Concurrent read and write accesses")]
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[doc = "pkthere-evidence|supervisor-startup-transfer-publish-before-initialize|SUPERVISED-THREAD-UNWIND-FINALITY-001|negative-control|loom|runtime_support::supervisor::allocation_tests::weakened_startup_publication_before_initialization_is_detected"]
fn weakened_startup_publication_before_initialization_is_detected() {
    use super::{STARTUP_TRANSFER_EMPTY, StartupTaskTransferV1};
    use crate::atomic_core::LoomAtomicU8;
    use loom::sync::Arc;

    loom::model(|| {
        let transfer = Arc::new(StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(
            LoomAtomicU8::new(STARTUP_TRANSFER_EMPTY),
        ));
        transfer.task.with_mut(|payload| {
            // SAFETY: weakened control initializes before concurrency, then
            // deliberately republishes before its replacement write.
            unsafe { (*payload).write(std::mem::ManuallyDrop::new(0)) };
        });
        let producer_transfer = Arc::clone(&transfer);
        let producer = loom::thread::spawn(move || {
            producer_transfer
                .core
                .reserve_publisher()
                .expect("publisher");
            producer_transfer.core.publish_initialized();
            loom::thread::yield_now();
            producer_transfer.task.with_mut(|payload| {
                // SAFETY: deliberately invalid replacement used only by this
                // exact weakened ordering control.
                unsafe { (*payload).write(std::mem::ManuallyDrop::new(1)) };
            });
        });
        let consumer = loom::thread::spawn(move || {
            while transfer.core.state() != super::STARTUP_TRANSFER_PUBLISHED {
                loom::thread::yield_now();
            }
            assert_eq!(transfer.claim_published().expect("unique startup claim"), 1);
        });
        producer.join().expect("producer");
        consumer.join().expect("consumer");
    });
}

#[test]
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[doc = "pkthere-evidence|supervisor-startup-transfer-single-publisher|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::supervisor::allocation_tests::startup_transfer_reservation_has_exactly_one_concurrent_publisher"]
fn startup_transfer_reservation_has_exactly_one_concurrent_publisher() {
    use super::{STARTUP_TRANSFER_EMPTY, StartupTaskTransferV1};
    use crate::atomic_core::LoomAtomicU8;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};

    loom::model(|| {
        let transfer = Arc::new(StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(
            LoomAtomicU8::new(STARTUP_TRANSFER_EMPTY),
        ));
        let winners = Arc::new(AtomicUsize::new(0));
        let mut publishers = Vec::new();
        for _ in 0..2 {
            let transfer = Arc::clone(&transfer);
            let winners = Arc::clone(&winners);
            publishers.push(loom::thread::spawn(move || {
                if transfer.core.reserve_publisher().is_ok() {
                    winners.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for publisher in publishers {
            publisher.join().expect("publisher");
        }
        assert_eq!(winners.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[doc = "pkthere-evidence|supervisor-startup-transfer-abort-publication-linearization|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::supervisor::allocation_tests::startup_transfer_abort_cannot_replace_completed_publication"]
fn startup_transfer_abort_cannot_replace_completed_publication() {
    use super::{
        STARTUP_TRANSFER_EMPTY, STARTUP_TRANSFER_PUBLISHED, STARTUP_TRANSFER_RESERVED,
        StartedTransferAbortEvidenceV1, StartupTaskTransferV1,
    };
    use crate::atomic_core::LoomAtomicU8;

    loom::model(|| {
        let aborted = StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(LoomAtomicU8::new(
            STARTUP_TRANSFER_EMPTY,
        ));
        aborted
            .core
            .reserve_publisher()
            .expect("unique aborting publisher");
        assert_eq!(
            aborted.core.abort_started(),
            StartedTransferAbortEvidenceV1::Aborted
        );

        let published = StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(
            LoomAtomicU8::new(STARTUP_TRANSFER_EMPTY),
        );
        published
            .core
            .reserve_publisher()
            .expect("unique publishing owner");
        published.write_reserved(17);
        assert_eq!(published.core.state(), STARTUP_TRANSFER_PUBLISHED);
        assert_eq!(
            published.core.abort_started(),
            StartedTransferAbortEvidenceV1::PublicationCompleted
        );
        assert_eq!(published.claim_published().expect("published payload"), 17);

        let invalid = StartupTaskTransferV1::<usize, LoomAtomicU8>::with_state(LoomAtomicU8::new(
            STARTUP_TRANSFER_EMPTY,
        ));
        assert_eq!(
            invalid.core.abort_started(),
            StartedTransferAbortEvidenceV1::InvariantViolation
        );
        assert_eq!(invalid.core.state(), super::STARTUP_TRANSFER_ABORTED);
        assert_eq!(aborted.core.state(), super::STARTUP_TRANSFER_ABORTED);
        assert_ne!(aborted.core.state(), STARTUP_TRANSFER_RESERVED);
    });
}

#[cfg(not(loom))]
fn run_process_finality_child(role: ThreadRole, task: SupervisedTaskV1) -> ! {
    run_process_finality_child_after(role, task, std::time::Duration::ZERO)
}

#[cfg(not(loom))]
fn run_process_finality_child_after(
    role: ThreadRole,
    task: SupervisedTaskV1,
    supervision_delay: std::time::Duration,
) -> ! {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(3).expect("shutdown");
    let mut supervisor =
        ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
    supervisor
        .install_process_deadline()
        .expect("install process deadline");
    // These probes may return immediately. Publish the actual shutdown before
    // starting them so unexpected-early-exit cannot imitate the target fault.
    shutdown.request_graceful();
    supervisor
        .bind_task(role, "deadline-probe".to_owned(), None, task)
        .spawn()
        .expect("spawn deadline probe");
    std::thread::sleep(supervision_delay);
    let supervision = shutdown
        .begin_supervision()
        .expect("begin exact shutdown supervision");
    crate::runtime_support::exit_retired_runtime(
        crate::app_runtime::RetiredRuntimeEvidenceV1::no_runtime_fixture(
            supervision.finish_or_force_exit(supervisor),
        ),
    )
}

#[cfg(not(loom))]
fn assert_process_finality_child_exit(mode: &str, expected_status: i32) {
    let current_exe = std::env::current_exe().expect("current test executable");
    let current_thread = std::thread::current();
    let exact_test = current_thread
        .name()
        .expect("libtest supplies the exact selected test identity");
    let mut child = Command::new(current_exe)
        .args(["--exact", exact_test, "--nocapture"])
        .env(PROCESS_FINALITY_CHILD_MODE, mode)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("RUST_BACKTRACE", "0")
        .spawn()
        .expect("spawn process-finality child");
    let deadline = std::time::Instant::now() + CHILD_PROCESS_COMPLETION_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll process-finality child") {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let kill = child.kill();
            let reaped = child.wait().expect("reap process-finality child");
            assert!(
                kill.is_ok() || reaped.code().is_some(),
                "process-finality child could neither be killed nor observed exited"
            );
            panic!("process-finality child exceeded its absolute deadline");
        }
        std::thread::sleep(CHILD_STATUS_POLL_INTERVAL);
    };
    let mut trace = Vec::new();
    child
        .stderr
        .take()
        .expect("child boundary trace")
        .read_to_end(&mut trace)
        .expect("read child boundary trace");
    let marker = super::super::process_deadline::PROCESS_DEADLINE_FAULT_REACHED;
    assert_eq!(
        trace
            .windows(marker.len())
            .filter(|window| *window == marker)
            .count(),
        1,
        "child must reach exactly one intended blocking boundary before fixed exit: {}",
        String::from_utf8_lossy(&trace)
    );
    assert_eq!(status.code(), Some(expected_status));
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|wedged-role-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::wedged_correctness_role_forces_fixed_failure_process_exit"]
fn wedged_correctness_role_forces_fixed_failure_process_exit() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("wedged-role") {
        run_process_finality_child(ThreadRole::Watchdog, SupervisedTaskV1::DeadlineProbe);
    }
    assert_process_finality_child_exit("wedged-role", 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|rejected-audit-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::fixed_exit_does_not_depend_on_rejected_audit_context"]
fn fixed_exit_does_not_depend_on_rejected_audit_context() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("rejected-exit-audit") {
        let _held_authority = AuthorityScope::<FlowRead>::enter(AuthorityInstance {
            id: AuthorityId::FlowRead,
            flow: 73,
            direction: 0,
            kind: 0,
            session: 0,
        })
        .expect("enter rejected-audit child authority");
        assert!(AuditedOperationScope::enter(OperationId::ProcessImmediateExit).is_err());
        process_deadline_fault_reached_for_test();
        immediate_exit(73);
    }
    assert_process_finality_child_exit("rejected-exit-audit", 73);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|failed-partial-startup-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::failed_partial_startup_with_started_wedged_role_uses_original_deadline"]
fn failed_partial_startup_with_started_wedged_role_uses_original_deadline() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("failed-partial-startup") {
        let (shutdown, wake) = ShutdownControllerV1::bootstrap(3).expect("shutdown");
        let mut supervisor =
            ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
        supervisor
            .install_process_deadline()
            .expect("preboot watchdog");
        supervisor
            .bind_task(
                ThreadRole::Watchdog,
                "partial-startup-probe".to_owned(),
                None,
                SupervisedTaskV1::DeadlineProbe,
            )
            .spawn()
            .expect("actual started role");
        supervisor
            .fatal_publisher
            .publish_failure_static("later startup stage failed");
        std::thread::sleep(super::super::RUNTIME_SHUTDOWN_DEADLINE * 3 / 4);
        supervisor.finish_failed_startup();
    }
    assert_process_finality_child_exit("failed-partial-startup", 1);
}

#[cfg(not(loom))]
#[must_use = "blocking drop probe must remain under explicit test custody"]
pub(super) struct BlockingDropProbeV1;

#[cfg(not(loom))]
impl Drop for BlockingDropProbeV1 {
    fn drop(&mut self) {
        crate::runtime_support::process_deadline_fault_reached_for_test();
        loop {
            std::thread::park();
        }
    }
}

#[cfg(not(loom))]
pub(super) fn install_post_terminal_tls_probe() {
    std::thread_local! { static POST_TERMINAL: BlockingDropProbeV1 = const { BlockingDropProbeV1 }; }
    POST_TERMINAL.with(|_| ());
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|post-terminal-tls-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::post_terminal_tls_destructor_cannot_escape_process_deadline"]
fn post_terminal_tls_destructor_cannot_escape_process_deadline() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("post-terminal-tls") {
        run_process_finality_child(ThreadRole::Watchdog, SupervisedTaskV1::PostTerminalTlsProbe);
    }
    assert_process_finality_child_exit("post-terminal-tls", 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|diagnostic-post-terminal-tls-detached|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::diagnostic_tls_teardown_is_observational_after_terminal_publication"]
fn diagnostic_tls_teardown_is_observational_after_terminal_publication() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("diagnostic-tls") {
        run_process_finality_child(
            ThreadRole::DiagnosticPrinter,
            SupervisedTaskV1::PostTerminalTlsProbe,
        );
    }
    assert_process_finality_child_exit("diagnostic-tls", 0);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|late-supervisor-preserves-process-budget|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::late_supervisor_diagnostic_grace_uses_the_original_shutdown_deadline"]
fn late_supervisor_diagnostic_grace_uses_the_original_shutdown_deadline() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("late-diagnostic-tls") {
        run_process_finality_child_after(
            ThreadRole::DiagnosticPrinter,
            SupervisedTaskV1::DeadlineProbe,
            super::super::RUNTIME_SHUTDOWN_DEADLINE * 3 / 4,
        );
    }
    assert_process_finality_child_exit("late-diagnostic-tls", 0);
}

#[cfg(all(not(loom), unix))]
pub(super) fn block_diagnostic_write_for_test() -> ! {
    use std::io::Write;
    let (mut sink, _unread_peer) = std::os::unix::net::UnixStream::pair().expect("sink pair");
    sink.set_nonblocking(true).expect("fill diagnostic sink");
    let bytes = [0_u8; 4096];
    loop {
        match sink.write(&bytes) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill actual diagnostic sink: {error}"),
        }
    }
    sink.set_nonblocking(false).expect("block diagnostic sink");
    crate::runtime_support::process_deadline_fault_reached_for_test();
    loop {
        sink.write_all(&bytes)
            .expect("write unread diagnostic sink");
    }
}

#[test]
#[cfg(all(not(loom), unix))]
#[doc = "pkthere-evidence|blocked-diagnostic-write-process-finality|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::blocked_diagnostic_write_cannot_retain_process_finality"]
fn blocked_diagnostic_write_cannot_retain_process_finality() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("blocked-diagnostic-write") {
        run_process_finality_child(
            ThreadRole::DiagnosticPrinter,
            SupervisedTaskV1::BlockedDiagnosticWriteProbe,
        );
    }
    assert_process_finality_child_exit("blocked-diagnostic-write", 0);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|returned-resource-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::returned_resource_retirement_cannot_escape_process_deadline"]
fn returned_resource_retirement_cannot_escape_process_deadline() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("returned-resource") {
        run_process_finality_child(ThreadRole::Watchdog, SupervisedTaskV1::ReturnedCleanupProbe);
    }
    assert_process_finality_child_exit("returned-resource", 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|panic-payload-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::panic_payload_destructor_cannot_escape_process_deadline"]
fn panic_payload_destructor_cannot_escape_process_deadline() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("panic-payload") {
        run_process_finality_child(
            ThreadRole::Watchdog,
            SupervisedTaskV1::PanicPayloadCleanupProbe,
        );
    }
    assert_process_finality_child_exit("panic-payload", 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|retirement-fatal-overrides-graceful-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::retirement_failure_cannot_inherit_graceful_join_status"]
fn retirement_failure_cannot_inherit_graceful_join_status() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref() == Ok("retirement-failure") {
        let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
        let mut supervisor =
            ThreadSupervisorV1::planned_for_test(std::sync::Arc::clone(&shutdown), wake);
        supervisor
            .install_process_deadline()
            .expect("install process deadline");
        shutdown.request_graceful();
        let supervision = shutdown.begin_supervision().expect("begin supervision");
        let joined = supervision.finish_or_force_exit(supervisor);
        // The graceful status has already been sealed by real supervision.
        // A subsequently discovered retirement failure must still win at the
        // acquired process-finality boundary, without replacing that evidence.
        shutdown
            .runtime_fatal_publisher()
            .publish_failure_static("controlled retirement failure after graceful join");
        crate::runtime_support::process_deadline_fault_reached_for_test();
        crate::runtime_support::exit_retired_runtime(
            crate::app_runtime::RetiredRuntimeEvidenceV1::no_runtime_fixture(joined),
        );
    }
    assert_process_finality_child_exit("retirement-failure", 1);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-evidence|corrupted-publication-retention-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::corrupted_publication_retention_reaches_fixed_failure_exit"]
fn corrupted_publication_retention_reaches_fixed_failure_exit() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref()
        == Ok("corrupted-publication-retention")
    {
        run_process_finality_child(
            ThreadRole::ClientWorker,
            SupervisedTaskV1::CorruptedPublicationRetentionProbe,
        );
    }
    assert_process_finality_child_exit("corrupted-publication-retention", 1);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-evidence|duplicate-control-send-retention-fixed-process-exit|PROCESS-SHUTDOWN-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::duplicate_control_send_retention_reaches_fixed_failure_exit"]
fn duplicate_control_send_retention_reaches_fixed_failure_exit() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref()
        == Ok("duplicate-control-send-retention")
    {
        run_process_finality_child(
            ThreadRole::ClientWorker,
            SupervisedTaskV1::DuplicateControlSendRetentionProbe,
        );
    }
    assert_process_finality_child_exit("duplicate-control-send-retention", 1);
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-evidence|populated-client-startup-failure-supervision|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::spawned_populated_client_publication_failure_reaches_exact_fixed_exit"]
fn spawned_populated_client_publication_failure_reaches_exact_fixed_exit() {
    if std::env::var(PROCESS_FINALITY_CHILD_MODE).as_deref()
        == Ok("populated-client-startup-publication-failure")
    {
        crate::app_runtime::run_populated_client_startup_failure_process_for_test();
    }
    assert_process_finality_child_exit("populated-client-startup-publication-failure", 1);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-supervisor-boundsupervisedspawn-drop|drop"]
fn bound_supervised_spawn_abandonment_allocates_nothing_and_retains_task() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor = ThreadSupervisorV1::planned_for_test(shutdown, wake);
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bound: BoundSupervisedSpawnV1<'_> = supervisor.bind_task(
        ThreadRole::Watchdog,
        "retained-supervised-probe".to_owned(),
        None,
        SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(std::sync::Arc::clone(&drops)))),
    );
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0, "bound supervised spawn Drop allocated");
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "bound supervised spawn ran rich task cleanup"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|supervisor-unplanned-growth-rejected|RUNTIME-WORKSPACE-PLAN-001|production-core|native|runtime_support::supervisor::allocation_tests::unplanned_supervisor_storage_cannot_start_a_role_or_grow"]
fn unplanned_supervisor_storage_cannot_start_a_role_or_grow() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor = ThreadSupervisorV1::new(shutdown, wake);
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let result = supervisor
        .bind_task(
            ThreadRole::Watchdog,
            "unplanned-inventory-probe".to_owned(),
            None,
            SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(std::sync::Arc::clone(
                &drops,
            )))),
        )
        .spawn();
    assert!(result.is_err(), "a role started without planned inventory");
    assert_eq!(
        supervisor.next_slot, 1,
        "no outcome generation was assigned"
    );
    assert_eq!(supervisor.threads.capacity(), 0, "thread inventory grew");
    assert_eq!(supervisor.expected_audit_workers.capacity(), 0);
    assert!(supervisor.never_started_cancellations.is_empty());
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the normal pre-start rejection did not cancel the exact task"
    );
}

#[test]
#[cfg(not(loom))]
fn injected_os_spawn_rejection_cancels_populated_topology_ownership() {
    use crate::deferred_observability::DiagnosticRuntimeV1;
    use crate::worker_support::admission_test_support::test_config;

    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor = ThreadSupervisorV1::planned_for_test(shutdown.clone(), wake);
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let producer = diagnostics
        .take_auxiliary(1)
        .expect("topology diagnostic producer");
    let (control_wake, _control_wake_consumer) = crate::control_plane::pending_control_wake_v1();
    let (mut preparation, topology) = crate::control_plane::topology_preparation_v1(
        std::sync::Arc::new(test_config(Default::default())),
        shutdown,
        control_wake,
    )
    .expect("topology preparation owners");
    inject_next_os_spawn_rejection(&mut supervisor);

    let result = supervisor
        .bind_prepared_topology_preparation(Box::new(topology), Box::new(producer))
        .spawn();

    assert!(result.is_err(), "injected OS spawn rejection was ignored");
    assert_eq!(
        supervisor.next_slot, 1,
        "a rejected OS spawn consumed a slot"
    );
    assert!(
        supervisor.threads.is_empty(),
        "a rejected OS spawn installed a handle"
    );
    assert_eq!(supervisor.never_started_cancellations.len(), 1);
    let receipt = &supervisor.never_started_cancellations[0];
    assert_eq!(receipt.slot, 1);
    assert_eq!(receipt.role, ThreadRole::TopologyPreparation);
    assert_eq!(receipt.audit_identity, None);
    assert!(
        crate::control_plane::request_after_peer_terminal_for_test(&mut preparation).is_err(),
        "rejected topology ownership remained physically live"
    );
    preparation.terminal_release();
    assert!(diagnostics.seal_unclaimed().is_err());
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|populated-stats-never-started-finality|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::injected_os_spawn_rejection_cancels_populated_stats_ownership"]
fn injected_os_spawn_rejection_cancels_populated_stats_ownership() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor = ThreadSupervisorV1::planned_for_test(shutdown, wake);
    let (task, stats_owner) =
        crate::app_runtime::StatsPrinterTaskV1::populated_for_startup_panic_test();
    let retained = std::sync::Arc::strong_count(&stats_owner);
    inject_next_os_spawn_rejection(&mut supervisor);

    let result = supervisor.bind_prepared_stats_printer(task).spawn();

    assert!(result.is_err(), "injected OS spawn rejection was ignored");
    assert_eq!(
        std::sync::Arc::strong_count(&stats_owner),
        retained - 1,
        "normal never-started finality retained the statistics task owner"
    );
    assert_eq!(supervisor.next_slot, 1, "rejected spawn consumed a slot");
    assert!(
        supervisor.threads.is_empty(),
        "rejected spawn installed a handle"
    );
    assert_eq!(supervisor.never_started_cancellations.len(), 1);
    let receipt = &supervisor.never_started_cancellations[0];
    assert_eq!(receipt.slot, 1);
    assert_eq!(receipt.role, ThreadRole::StatsPrinter);
    assert_eq!(receipt.audit_identity, None);
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-miri|The actual startup transfer moves its initialized task exactly once and normal never-started cancellation releases it|pkthere|--bin|pkthere|runtime_support::supervisor::allocation_tests::startup_transfer_moves_and_cancels_the_exact_task_once"]
fn startup_transfer_moves_and_cancels_the_exact_task_once() {
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transfer = std::sync::Arc::new(super::StartupTaskTransferV1::new());
    let publisher =
        super::StartupTaskTransferV1::reserve_publisher(std::sync::Arc::clone(&transfer))
            .unwrap_or_else(|_| panic!("unique startup reservation"))
            .bind_started(std::thread::current());
    publisher.publish(SupervisedTaskV1::RetentionProbe(Box::new(
        RetentionProbeV1(std::sync::Arc::clone(&drops)),
    )));
    let task = match transfer
        .take_after_thread_start()
        .expect("unique startup claim")
    {
        super::StartupTaskClaimV1::Task(task) => task,
        super::StartupTaskClaimV1::Aborted => panic!("startup publication aborted"),
    };
    task.cancel_never_started().expect("normal cancellation");
    assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[test]
#[cfg(not(loom))]
fn panic_after_startup_publication_before_claim_retains_task_and_publishes_one_role_terminal() {
    let shutdown = std::sync::Arc::new(ShutdownControllerV1::new(2).expect("shutdown"));
    let transfer = std::sync::Arc::new(super::StartupTaskTransferV1::new());
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let publisher =
        super::StartupTaskTransferV1::reserve_publisher(std::sync::Arc::clone(&transfer))
            .unwrap_or_else(|_| panic!("unique startup reservation"))
            .bind_started(std::thread::current());
    publisher.publish(SupervisedTaskV1::RetentionProbe(Box::new(
        RetentionProbeV1(std::sync::Arc::clone(&drops)),
    )));
    let thread_shutdown = std::sync::Arc::clone(&shutdown);
    let thread_transfer = std::sync::Arc::clone(&transfer);
    let thread = std::thread::spawn(move || {
        let _execution =
            PanicTerminalGuardV1::new(&thread_shutdown, 1, ThreadRole::TopologyPreparation).begin();
        assert_eq!(
            thread_transfer.core.state(),
            super::STARTUP_TRANSFER_PUBLISHED
        );
        panic!("injected panic before startup task claim");
    });

    assert!(thread.join().is_err());
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(crate::runtime_support::ThreadOutcome::Panicked(_))
    ));
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "abandonment finalized a published but unclaimed rich task"
    );
    std::mem::forget(transfer);
}

#[test]
#[cfg(not(loom))]
fn started_publisher_abandonment_wakes_child_and_publishes_one_failure_terminal() {
    let shutdown = std::sync::Arc::new(ShutdownControllerV1::new(2).expect("shutdown"));
    let transfer = std::sync::Arc::new(super::StartupTaskTransferV1::new());
    let publisher =
        super::StartupTaskTransferV1::reserve_publisher(std::sync::Arc::clone(&transfer))
            .unwrap_or_else(|_| panic!("unique startup reservation"));
    let child_shutdown = std::sync::Arc::clone(&shutdown);
    let child_transfer = std::sync::Arc::clone(&transfer);
    let child = std::thread::spawn(move || {
        let execution =
            PanicTerminalGuardV1::new(&child_shutdown, 1, ThreadRole::TopologyPreparation).begin();
        assert!(matches!(
            child_transfer
                .take_after_thread_start()
                .expect("fixed startup abort"),
            super::StartupTaskClaimV1::Aborted
        ));
        super::terminalize_started_transfer_abort_v1(execution).complete();
    });
    let started = publisher.bind_started(child.thread().clone());
    drop(started);
    child.join().expect("aborted child completed");
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(crate::runtime_support::ThreadOutcome::Failed(_))
    ));
}

#[test]
#[cfg(not(loom))]
fn parent_panic_after_os_start_retains_task_and_child_borrow_anchors() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let observer = std::sync::Arc::clone(&shutdown);
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let child_drops = std::sync::Arc::clone(&drops);
    let parent = std::thread::spawn(move || {
        let mut supervisor = ThreadSupervisorV1::planned_for_test(shutdown, wake);
        inject_parent_panic_after_os_spawn(&mut supervisor);
        supervisor
            .bind_task(
                ThreadRole::TopologyPreparation,
                "parent-panic-before-publication".to_owned(),
                None,
                SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(child_drops))),
            )
            .spawn()
            .expect("injected parent panic occurs before return");
    });
    assert!(
        parent.join().is_err(),
        "injected parent panic was not reached"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while observer.terminal_outcome(1).is_none() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(matches!(
        observer.terminal_outcome(1),
        Some(crate::runtime_support::ThreadOutcome::Failed(_))
    ));
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "parent abandonment ran rich task cleanup"
    );
}

#[test]
#[cfg(not(loom))]
fn auxiliary_diagnostic_install_rejection_cancels_the_populated_topology_task() {
    use crate::deferred_observability::{DiagnosticRuntimeV1, install_worker_diagnostics_v1};
    use crate::worker_support::admission_test_support::test_config;

    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
    let installed = install_worker_diagnostics_v1(
        diagnostics
            .take_worker(0)
            .expect("outer diagnostic producer"),
    )
    .expect("install outer diagnostic producer");
    let auxiliary = diagnostics
        .take_auxiliary(1)
        .expect("topology diagnostic producer");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let (control_wake, _control_wake_consumer) = crate::control_plane::pending_control_wake_v1();
    let (mut preparation, topology) = crate::control_plane::topology_preparation_v1(
        std::sync::Arc::new(test_config(Default::default())),
        shutdown,
        control_wake,
    )
    .expect("topology preparation owners");
    let terminal = BoundAuxiliaryTaskV1 {
        task: std::mem::ManuallyDrop::new(AuxiliaryTaskV1::TopologyPreparation(
            std::mem::ManuallyDrop::new(Box::new(topology)),
        )),
        deferred_observability: std::mem::ManuallyDrop::new(Box::new(auxiliary)),
    }
    .execute();

    assert!(matches!(terminal, ThreadBodyTerminalV1::Failed(_)));
    assert!(
        crate::control_plane::request_after_peer_terminal_for_test(&mut preparation).is_err(),
        "diagnostic rejection left the populated topology task accepting work"
    );
    preparation.terminal_release();
    installed
        .finish()
        .expect("outer diagnostic ownership")
        .seal();
    assert!(
        diagnostics.seal_unclaimed().is_err(),
        "test deliberately retains required diagnostic bootstrap owners"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|populated-topology-startup-panic-boundaries|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::populated_topology_task_retains_owners_across_each_startup_panic_boundary"]
fn populated_topology_task_retains_owners_across_each_startup_panic_boundary() {
    use crate::deferred_observability::DiagnosticRuntimeV1;
    use crate::worker_support::admission_test_support::test_config;

    for boundary in [
        PopulatedStartupPanicBoundaryV1::BeforeTaskExtraction,
        PopulatedStartupPanicBoundaryV1::AfterTaskExtraction,
        PopulatedStartupPanicBoundaryV1::AfterRoleInitialization,
    ] {
        let shutdown = std::sync::Arc::new(ShutdownControllerV1::new(2).expect("shutdown"));
        let observer = std::sync::Arc::clone(&shutdown);
        let (control_wake, _control_wake_consumer) =
            crate::control_plane::pending_control_wake_v1();
        let (mut preparation, topology) = crate::control_plane::topology_preparation_v1(
            std::sync::Arc::new(test_config(Default::default())),
            std::sync::Arc::clone(&shutdown),
            control_wake,
        )
        .expect("topology preparation owners");
        let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).expect("diagnostic runtime");
        let producer = diagnostics
            .take_auxiliary(1)
            .expect("topology diagnostic producer");
        let thread = std::thread::spawn(move || {
            let execution =
                PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::TopologyPreparation).begin();
            panic_at_populated_startup_boundary(
                BoundThreadExecutionV1 {
                    execution,
                    begin_error: None,
                    task: std::mem::ManuallyDrop::new(SupervisedTaskV1::Auxiliary(
                        BoundAuxiliaryTaskV1 {
                            task: std::mem::ManuallyDrop::new(
                                AuxiliaryTaskV1::TopologyPreparation(std::mem::ManuallyDrop::new(
                                    Box::new(topology),
                                )),
                            ),
                            deferred_observability: std::mem::ManuallyDrop::new(Box::new(producer)),
                        },
                    )),
                },
                boundary,
            )
        });

        assert!(
            thread.join().is_err(),
            "injected {boundary:?} panic returned"
        );
        assert!(matches!(
            observer.terminal_outcome(1),
            Some(crate::runtime_support::ThreadOutcome::Panicked(_))
        ));
        assert!(
            crate::control_plane::request_after_peer_terminal_for_test(&mut preparation)
                .expect("retained topology consumer remains physically present"),
            "{boundary:?} released the populated topology consumer during unwind"
        );
        preparation.terminal_release();
        assert!(
            diagnostics.seal_unclaimed().is_err(),
            "{boundary:?} returned an extracted diagnostic producer during unwind"
        );
    }
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|populated-stats-startup-panic-boundaries|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::populated_stats_task_retains_owners_and_publishes_one_terminal_across_initialization_panics"]
fn populated_stats_task_retains_owners_and_publishes_one_terminal_across_initialization_panics() {
    for boundary in [
        PopulatedStartupPanicBoundaryV1::BeforeTaskExtraction,
        PopulatedStartupPanicBoundaryV1::AfterTaskExtraction,
        PopulatedStartupPanicBoundaryV1::DuringRoleInitialization,
        PopulatedStartupPanicBoundaryV1::AfterRoleInitialization,
    ] {
        let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
        let observer = std::sync::Arc::clone(&shutdown);
        let (task, stats_owner) =
            crate::app_runtime::StatsPrinterTaskV1::populated_for_startup_panic_test();
        let retained = std::sync::Arc::strong_count(&stats_owner);
        let thread = std::thread::spawn(move || {
            let execution =
                PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::StatsPrinter).begin();
            panic_at_populated_startup_boundary(
                BoundThreadExecutionV1 {
                    execution,
                    begin_error: None,
                    task: std::mem::ManuallyDrop::new(SupervisedTaskV1::StatsPrinter(task)),
                },
                boundary,
            )
        });

        assert!(
            thread.join().is_err(),
            "injected {boundary:?} statistics panic returned"
        );
        assert!(matches!(
            observer.terminal_outcome(1),
            Some(crate::runtime_support::ThreadOutcome::Panicked(_))
        ));
        assert_eq!(
            std::sync::Arc::strong_count(&stats_owner),
            retained,
            "{boundary:?} released the populated statistics task during unwind"
        );
    }
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|populated-stats-initialization-early-failure|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::supervisor::allocation_tests::populated_stats_initialization_failure_retires_owners_and_publishes_one_failed_terminal"]
fn populated_stats_initialization_failure_retires_owners_and_publishes_one_failed_terminal() {
    for donor_producers in [1, 2] {
        let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
        let observer = std::sync::Arc::clone(&shutdown);
        let (task, stats_owner) =
            crate::app_runtime::StatsPrinterTaskV1::populated_with_initialization_failure_for_test(
                donor_producers,
            );
        let retained = std::sync::Arc::strong_count(&stats_owner);
        let (completed, completion) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let execution =
                PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::StatsPrinter).begin();
            let terminal = BoundThreadExecutionV1 {
                execution,
                begin_error: None,
                task: std::mem::ManuallyDrop::new(SupervisedTaskV1::StatsPrinter(task)),
            }
            .execute();
            terminal.complete();
            completed
                .send(())
                .expect("statistics failure completion observer");
        });

        completion
            .recv_timeout(SUPERVISED_ROLE_TERMINAL_PUBLICATION_WAIT)
            .expect("statistics initialization failure finality blocked");
        thread
            .join()
            .expect("statistics initialization failure thread panicked");
        assert_eq!(
            std::sync::Arc::strong_count(&stats_owner),
            retained - 1,
            "explicit statistics initialization failure retained the task's outer stats owner"
        );
        assert!(matches!(
            observer.terminal_outcome(1),
            Some(crate::runtime_support::ThreadOutcome::Failed(_))
        ));
    }
}

#[test]
#[cfg(not(loom))]
fn bound_supervised_spawn_normal_terminal_releases_the_exact_task_once() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown");
    let mut supervisor = ThreadSupervisorV1::planned_for_test(shutdown, wake);
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    supervisor
        .bind_task(
            ThreadRole::Watchdog,
            "normal-supervised-probe".to_owned(),
            None,
            SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(std::sync::Arc::clone(
                &drops,
            )))),
        )
        .spawn()
        .expect("spawn retained task");
    assert!(supervisor.finish(), "supervisor did not join normal task");
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "normal terminal did not release its exact task once"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|supervised-bound-execution-abandonment-v1"]
fn bound_thread_execution_abandonment_is_fixed_and_retains_the_exact_task() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let execution = PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::Watchdog).begin();
    let bound = BoundThreadExecutionV1 {
        execution,
        begin_error: None,
        task: std::mem::ManuallyDrop::new(SupervisedTaskV1::RetentionProbe(Box::new(
            RetentionProbeV1(std::sync::Arc::clone(&drops)),
        ))),
    };
    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0, "bound execution abandonment allocated");
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "bound execution abandonment ran rich task cleanup"
    );
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(super::super::ThreadOutcome::Panicked(_))
    ));
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-miri|Bound supervised execution ManuallyDrop custody retains the task on abandonment and releases its exact task once through the normal terminal|pkthere|--bin|pkthere|runtime_support::supervisor::allocation_tests::bound_thread_execution_normal_terminal_releases_the_exact_task_once"]
fn bound_thread_execution_normal_terminal_releases_the_exact_task_once() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
    shutdown.request_graceful();
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let execution = PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::Watchdog).begin();
    let terminal = BoundThreadExecutionV1 {
        execution,
        begin_error: None,
        task: std::mem::ManuallyDrop::new(SupervisedTaskV1::RetentionProbe(Box::new(
            RetentionProbeV1(std::sync::Arc::clone(&drops)),
        ))),
    }
    .execute();
    assert_eq!(
        drops.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "normal execution did not release its exact task"
    );
    terminal.complete();
    assert_eq!(
        shutdown.terminal_outcome(1),
        Some(super::super::ThreadOutcome::Completed)
    );
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|supervised-bound-execution-retention|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::supervisor::allocation_tests::production_bound_execution_abandonment_retains_task_and_publishes_one_terminal"]
fn production_bound_execution_abandonment_retains_task_and_publishes_one_terminal() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
                let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let execution =
                    PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::Watchdog).begin();
                drop(BoundThreadExecutionV1 {
                    execution,
                    begin_error: None,
                    task: std::mem::ManuallyDrop::new(SupervisedTaskV1::RetentionProbe(Box::new(
                        RetentionProbeV1(std::sync::Arc::clone(&drops)),
                    ))),
                });
                assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 0);
                assert!(matches!(
                    shutdown.terminal_outcome(1),
                    Some(super::super::ThreadOutcome::Panicked(_))
                ));
            })
            .expect("spawn bound-execution actor")
            .join()
            .expect("join bound-execution actor");
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "weakened execution abandonment released rich task cleanup")]
#[doc = "pkthere-evidence|supervised-bound-execution-rich-drop-weakened|SUPERVISED-THREAD-UNWIND-FINALITY-001|negative-control|loom|runtime_support::supervisor::allocation_tests::weakened_execution_owner_without_retention_runs_rich_task_drop"]
fn weakened_execution_owner_without_retention_runs_rich_task_drop() {
    loom::model(|| {
        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = SupervisedTaskV1::RetentionProbe(Box::new(RetentionProbeV1(
            std::sync::Arc::clone(&drops),
        )));
        drop(task);
        if drops.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            panic!("weakened execution abandonment released rich task cleanup");
        }
    });
}

#[test]
#[doc = "pkthere-evidence|supervised-worker-audit-seal-owner|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::supervisor::allocation_tests::bound_worker_audit_seal_consumes_the_exact_running_owner"]
fn bound_worker_audit_seal_consumes_the_exact_running_owner() {
    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(assert_bound_worker_audit_seal_consumes_exact_owner)
            .expect("spawn exact audit-seal actor")
            .join()
            .expect("join exact audit-seal actor");
    });
    #[cfg(not(all(loom, not(miri), not(target_env = "musl"))))]
    assert_bound_worker_audit_seal_consumes_exact_owner();
}

fn assert_bound_worker_audit_seal_consumes_exact_owner() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown");
    let identity = WorkerAuditIdentity {
        worker: 0,
        direction: ClientToUpstream,
    };
    let worker = shutdown
        .audit_workers
        .register(1, identity)
        .expect("register audit owner")
        .begin()
        .expect("begin audit owner");
    let execution = PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::ClientWorker).begin();
    let terminal = ThreadTerminalEvidenceV1::completed(execution);
    let outcome = BoundWorkerAuditSealV1 {
        worker,
        terminal: &terminal,
        role: ThreadRole::ClientWorker,
    }
    .execute();
    assert!(matches!(outcome, WorkerAuditSealOutcomeV1::Sealed));
    terminal.complete();
    assert_eq!(
        shutdown
            .audit_workers
            .records()
            .expect("audit record")
            .len(),
        1
    );
}

#[test]
#[cfg(not(loom))]
fn rejected_audit_seal_preserves_prior_role_failure_and_remains_observable() {
    for begin_error in [None, Some("injected role initialization failure")] {
        std::thread::spawn(move || {
            let shutdown = ShutdownControllerV1::new(3).expect("shutdown");
            let identity = WorkerAuditIdentity {
                worker: 0,
                direction: ClientToUpstream,
            };
            let worker = shutdown
                .audit_workers
                .register(1, identity)
                .expect("first audit registration")
                .begin()
                .expect("first audit start");
            // A second registration on the same thread consumes the TLS audit
            // identity. The first owner's real seal must now reject rather
            // than tests manufacturing an audit-failure evidence value.
            shutdown
                .audit_workers
                .register(
                    2,
                    WorkerAuditIdentity {
                        worker: 1,
                        ..identity
                    },
                )
                .expect("second audit registration")
                .begin()
                .expect("second audit start")
                .seal_completed_for_test()
                .expect("second audit seal");
            let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let terminal = BoundThreadExecutionV1 {
                execution: PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::ClientWorker)
                    .begin(),
                begin_error,
                task: std::mem::ManuallyDrop::new(SupervisedTaskV1::RetentionProbe(Box::new(
                    RetentionProbeV1(std::sync::Arc::clone(&drops)),
                ))),
            }
            .execute();
            let original = *terminal.outcome();
            let WorkerAuditSealOutcomeV1::Failed(failure) = (BoundWorkerAuditSealV1 {
                worker,
                terminal: &terminal,
                role: ThreadRole::ClientWorker,
            })
            .execute() else {
                panic!("missing TLS identity must reject the actual audit seal");
            };
            let audit_error = failure.error;
            terminal
                .bind_audit_seal_failure(failure)
                .complete_for_supervisor()
                .retire_on_supervisor();
            let expected = match original {
                super::super::ThreadOutcome::Completed => {
                    super::super::ThreadOutcome::Failed(audit_error)
                }
                failure => failure,
            };
            assert_eq!(shutdown.terminal_outcome(1), Some(expected));
            assert_eq!(shutdown.outcome(0), Some(expected));
            assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(
                shutdown
                    .audit_workers
                    .records()
                    .expect_err("audit defect remains visible"),
                "registered worker audit slot was abandoned before terminal publication",
            );
        })
        .join()
        .expect("role and audit finality must not panic");
    }
}
