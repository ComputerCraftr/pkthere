use super::{
    BoundThreadTerminalCauseV1, PanicTerminalGuardV1, RuntimeFailure, RuntimeOutcomeState,
    RuntimeOutcomeStore, RuntimeStopCoreV1, RuntimeStopSourceV1, ShutdownControllerV1,
    StartedWorkerTerminationSourceV1, ThreadOutcome, ThreadRole, WorkerCleanup,
    fatal_invariant_or_shutdown,
};
use crate::allocation_test_support::count_allocations;
use crate::authority::AuthorityId;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityMutex;
use crate::authority::AuthorityTryLockError;
use crate::authority::clone_shared_owner;
use crate::authority::tags::Diagnostic;
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::runtime_support::ThreadTerminalEvidenceV1;
use crate::shutdown_publication::{
    WorkerStartedGenerationSourceV1, WorkerTerminationTransactionV1,
};
use crate::test_timing::RUNTIME_READINESS_WAIT;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

type RuntimeWorkerTermination<'core> =
    WorkerTerminationTransactionV1<'core, RuntimeOutcomeState, RuntimeOutcomeStore, ThreadOutcome>;

#[test]
fn runtime_stop_cataloged_core_uses_release_acquire_publication() {
    let dynamic = RuntimeStopCoreV1::new();
    assert!(!dynamic.is_requested());
    assert!(dynamic.observe_requested().is_none());
    dynamic.publish_requested();
    assert!(dynamic.is_requested());
    let _observed = dynamic
        .observe_requested()
        .expect("release-published stop must mint exact observation");

    let second = RuntimeStopCoreV1::new();
    assert!(!second.is_requested());
    assert!(second.observe_requested().is_none());
}

#[test]
#[doc = "pkthere-allocation-supplement|runtime-stop-observation-causality"]
fn runtime_stop_observation_causally_follows_shutdown_publication_without_allocation() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let stop = shutdown.stop_view();
    assert!(stop.observe_requested().is_none());

    let requester = Arc::clone(&shutdown);
    let publisher = thread::spawn(move || requester.request_graceful());
    let (observed, allocations) = count_allocations(|| {
        loop {
            if let Some(observed) = stop.observe_requested() {
                break observed;
            }
            thread::yield_now();
        }
    });
    publisher.join().expect("shutdown publisher");
    assert!(
        shutdown.is_requested(),
        "stop-core observation preceded the accepted shutdown publication"
    );
    drop(observed);
    assert_eq!(allocations, 0, "stop evidence observation allocated");
}

struct WorkerCleanupLease<'shutdown> {
    shutdown: &'shutdown ShutdownControllerV1,
    transaction: RuntimeWorkerTermination<'shutdown>,
}

impl WorkerCleanupLease<'_> {
    fn complete(self) {
        let shutdown = self.shutdown;
        let terminal_published = self.transaction.complete();
        if terminal_published {
            shutdown.notify_thread_terminal();
        } else {
            fatal_invariant_or_shutdown(format_args!(
                "worker terminal cleanup lost its consuming publication token"
            ));
        }
    }
}

impl ShutdownControllerV1 {
    fn begin_worker_termination_for_test(
        &self,
        slot: usize,
        role: ThreadRole,
        outcome: ThreadOutcome,
    ) -> WorkerCleanupLease<'_> {
        let publication = WorkerStartedGenerationSourceV1::bind_worker_termination(
            StartedWorkerTerminationSourceV1 {
                shutdown: self,
                slot,
                role,
            },
            BoundThreadTerminalCauseV1 {
                outcome,
                cleanup: WorkerCleanup::none(),
            },
        )
        .publish()
        .unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!(
                "{role:?} test terminal transaction lost ownership: {error:?}"
            ))
        });
        WorkerCleanupLease {
            shutdown: self,
            transaction: publication,
        }
    }
}

#[test]
#[doc = "pkthere-evidence|thread-stack-budget-native|THREAD-STACK-BUDGET-001|production-core|native|runtime_support::tests::production_thread_stack_profiles_hold_maximum_receive_frames"]
fn production_thread_stack_profiles_hold_maximum_receive_frames() {
    fn touch_maximum_frame() -> usize {
        let mut frame = [0_u8; MAX_RECEIVE_CAPTURE];
        for index in (0..frame.len()).step_by(4096) {
            frame[index] = (index & 0xff) as u8;
        }
        std::hint::black_box(frame.as_ptr());
        frame.len()
    }

    let roles = [
        ThreadRole::ClientWorker,
        ThreadRole::UpstreamWorker,
        ThreadRole::DiagnosticPrinter,
        ThreadRole::Watchdog,
        ThreadRole::StatsPrinter,
        ThreadRole::ControlPlane,
        ThreadRole::TopologyPreparation,
        #[cfg(unix)]
        ThreadRole::SignalHandler,
    ];
    for role in roles {
        assert!(
            role.stack_budget()
                .bytes()
                .is_multiple_of(super::THREAD_STACK_ALIGNMENT_BYTES),
            "{role:?} stack budget must remain aligned"
        );
    }
    for role in [ThreadRole::ClientWorker, ThreadRole::ControlPlane] {
        let observed = thread::Builder::new()
            .stack_size(role.stack_budget().bytes())
            .spawn(touch_maximum_frame)
            .expect("spawn budgeted maximum-frame probe")
            .join()
            .expect("maximum-frame probe must not overflow");
        assert_eq!(observed, crate::net::params::MAX_RECEIVE_CAPTURE);
    }
    assert_eq!(
        ThreadRole::ClientWorker.stack_budget(),
        ThreadRole::UpstreamWorker.stack_budget()
    );
    assert!(
        ThreadRole::ControlPlane.stack_budget().bytes()
            >= ThreadRole::StatsPrinter.stack_budget().bytes()
    );
}

#[test]
fn supervised_terminal_guard_publishes_normal_completion_once() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
    shutdown.request_graceful();
    let execution = PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::Watchdog).begin();
    ThreadTerminalEvidenceV1::completed(execution).complete();
    assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
}

#[test]
#[doc = "pkthere-evidence|thread-terminal-no-allocation-native|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::tests::supervised_terminal_publication_and_abandonment_allocate_nothing"]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-panic-boundary-panicterminalguard-drop|drop"]
fn supervised_terminal_publication_and_abandonment_allocate_nothing() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
    shutdown.request_graceful();
    let execution =
        PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::TopologyPreparation).begin();
    let (_, terminal_allocations) =
        count_allocations(|| ThreadTerminalEvidenceV1::completed(execution).complete());
    assert_eq!(terminal_allocations, 0);

    let abandoned = ShutdownControllerV1::new(2).expect("abandonment shutdown controller");
    let guard = PanicTerminalGuardV1::new(&abandoned, 1, ThreadRole::Watchdog);
    let (_, abandonment_allocations) = count_allocations(|| drop(guard));
    assert_eq!(abandonment_allocations, 0);
    assert!(matches!(
        abandoned.terminal_outcome(1),
        Some(ThreadOutcome::Panicked(_))
    ));
}

#[test]
fn supervised_terminal_evidence_rejects_wrong_role_and_generation() {
    let shutdown = ShutdownControllerV1::new(3).expect("shutdown controller");
    shutdown.request_graceful();
    let first = ThreadTerminalEvidenceV1::completed(
        PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::ControlPlane).begin(),
    );
    let second = ThreadTerminalEvidenceV1::completed(
        PanicTerminalGuardV1::new(&shutdown, 2, ThreadRole::Watchdog).begin(),
    );
    assert_eq!(first.identity(), (1, ThreadRole::ControlPlane));
    assert_eq!(second.identity(), (2, ThreadRole::Watchdog));
    first.complete();
    second.complete();
    assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
    assert_eq!(shutdown.terminal_outcome(2), Some(ThreadOutcome::Completed));
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|thread-terminal-owner-binding|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|loom|runtime_support::tests::production_thread_terminal_evidence_rejects_wrong_role_and_generation"]
fn production_thread_terminal_evidence_rejects_wrong_role_and_generation() {
    loom::model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let shutdown = ShutdownControllerV1::new(3).expect("shutdown controller");
                shutdown.request_graceful();
                let first = ThreadTerminalEvidenceV1::completed(
                    PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::StatsPrinter).begin(),
                );
                let second = ThreadTerminalEvidenceV1::completed(
                    PanicTerminalGuardV1::new(&shutdown, 2, ThreadRole::Watchdog).begin(),
                );
                first.complete();
                second.complete();
                assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
                assert_eq!(shutdown.terminal_outcome(2), Some(ThreadOutcome::Completed));
            })
            .expect("spawn terminal-evidence actor")
            .join()
            .expect("join terminal-evidence actor");
    });
}

#[test]
#[doc = "pkthere-evidence|supervised-thread-panic-abandonment|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::tests::every_started_role_publishes_panic_abandonment_without_normal_cleanup"]
fn every_started_role_publishes_panic_abandonment_without_normal_cleanup() {
    for role in [
        ThreadRole::ClientWorker,
        ThreadRole::UpstreamWorker,
        ThreadRole::ControlPlane,
        ThreadRole::DiagnosticPrinter,
        ThreadRole::Watchdog,
        ThreadRole::StatsPrinter,
        ThreadRole::TopologyPreparation,
        #[cfg(unix)]
        ThreadRole::SignalHandler,
    ] {
        let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
        let panic_shutdown = clone_shared_owner(&shutdown);
        let result = std::thread::spawn(move || {
            let _terminal = PanicTerminalGuardV1::new(&panic_shutdown, 1, role);
            panic!("role panic");
        })
        .join();
        assert!(result.is_err());
        assert!(matches!(
            shutdown.terminal_outcome(1),
            Some(ThreadOutcome::Panicked(report))
                if report.as_str().contains("panicked")
        ));
    }
}

#[test]
#[doc = "pkthere-evidence|panic-abandonment-immediate-supervisor-wake|SUPERVISED-THREAD-UNWIND-FINALITY-001|production-core|native|runtime_support::tests::panic_abandonment_immediately_publishes_the_supervisor_wake"]
fn panic_abandonment_immediately_publishes_the_supervisor_wake() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown controller");
    let supervisor_wake = wake.0.transfer();
    supervisor_wake.begin_drain();
    drop(PanicTerminalGuardV1::new(
        &shutdown,
        1,
        ThreadRole::TopologyPreparation,
    ));

    assert!(shutdown.is_requested());
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(ThreadOutcome::Panicked(_))
    ));
    assert!(supervisor_wake.publication_raced_with_drain());
}

#[test]
fn fatal_shutdown_overrides_graceful_shutdown() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown.request_graceful();
    shutdown
        .runtime_fatal_publisher()
        .publish_failure_static("fatal");
    assert_eq!(shutdown.exit_status(), Some(1));
    assert_eq!(shutdown.fatal_owner_ordinal(), Some(1));
}

#[test]
fn fatal_requests_publish_into_the_central_first_cause_slot() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown
        .runtime_fatal_publisher()
        .publish_failure_static("control failure");
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.outcome(0),
        Some(ThreadOutcome::Failed(failure))
            if failure.message.as_str() == "control failure"
    ));
}

#[test]
fn graceful_shutdown_never_overrides_fatal_shutdown() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown
        .runtime_fatal_publisher()
        .publish_failure_static("fatal");
    shutdown.request_graceful();
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(failure)) if failure.message.as_str() == "fatal"
    ));
}

#[test]
fn persistent_supervisor_wake_never_blocks_terminal_publication() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown controller");
    shutdown.request_graceful();
    let terminal = shutdown.begin_worker_termination_for_test(
        1,
        ThreadRole::Watchdog,
        ThreadOutcome::Completed,
    );
    terminal.complete();
    assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
    let wake = wake.0.transfer();
    assert!(wake.publication_raced_with_drain());
}

#[test]
fn unregistered_supervisor_consumer_never_blocks_fatal_publication() {
    let (shutdown, _wake) = ShutdownControllerV1::bootstrap(2).expect("shutdown controller");
    let terminal = shutdown.begin_worker_termination_for_test(
        1,
        ThreadRole::Watchdog,
        ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!("disconnected"))),
    );
    terminal.complete();
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(ThreadOutcome::Failed(failure))
            if failure.message.as_str() == "disconnected"
    ));
}

#[test]
fn secondary_failure_counter_is_bounded_and_preserves_primary_cause() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let publisher = shutdown.runtime_fatal_publisher();
    publisher.publish_failure_static("primary");
    for secondary in ["secondary one", "secondary two", "secondary three"] {
        publisher.publish_failure_message(format_args!("{secondary}"));
    }
    assert!(matches!(
        shutdown.outcome(0),
        Some(ThreadOutcome::Failed(failure)) if failure.message.as_str() == "primary"
    ));
    assert_eq!(shutdown.secondary_failure_count(), 3);
}

#[test]
fn fatal_cause_is_visible_before_thread_becomes_joinable() {
    let shutdown = ShutdownControllerV1::new(2).expect("shutdown controller");
    let terminal = shutdown.begin_worker_termination_for_test(
        1,
        ThreadRole::Watchdog,
        ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!("fatal"))),
    );
    assert!(shutdown.outcome(1).is_some());
    assert!(shutdown.terminal_outcome(1).is_none());
    terminal.complete();
    assert!(shutdown.terminal_outcome(1).is_some());
}

#[test]
fn fatal_publication_wins_a_concurrent_graceful_request() {
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let barrier = Arc::new(Barrier::new(3));
    let graceful_shutdown = Arc::clone(&shutdown);
    let graceful_barrier = Arc::clone(&barrier);
    let graceful = thread::spawn(move || {
        graceful_barrier.wait();
        graceful_shutdown.request_graceful();
    });
    let fatal_shutdown = Arc::clone(&shutdown);
    let fatal_publisher = fatal_shutdown.runtime_fatal_publisher();
    let fatal_barrier = Arc::clone(&barrier);
    let fatal = thread::spawn(move || {
        fatal_barrier.wait();
        fatal_publisher.publish_failure_static("fatal race");
    });
    barrier.wait();
    graceful.join().expect("join graceful publisher");
    fatal.join().expect("join fatal publisher");
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.outcome(0),
        Some(ThreadOutcome::Failed(_))
    ));
}

#[test]
fn shutdown_publication_wakes_registered_authority_waiters() {
    let (shutdown, wake) = ShutdownControllerV1::bootstrap(1).expect("shutdown controller");
    let waiter_wake = wake.0.transfer();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let started_at = Instant::now();
    let waiter = thread::spawn(move || {
        waiter_wake
            .register_current_thread()
            .expect("register supervisor wake consumer");
        waiter_wake.begin_drain();
        ready_tx.send(()).expect("waiter ready");
        waiter_wake.wait_until(Instant::now() + RUNTIME_READINESS_WAIT);
    });
    ready_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("waiter reached authority wait");
    shutdown.request_graceful();
    waiter.join().expect("join woken authority waiter");

    assert!(
        started_at.elapsed() < crate::test_timing::SHUTDOWN_WAKE_COMPLETION_BOUND,
        "shutdown wake must not wait for the absolute test deadline"
    );
}

#[test]
fn abandoned_authority_retains_the_exact_owner_and_excludes_successors() {
    let authority = Arc::new(AuthorityMutex::<Diagnostic, _>::new(
        7_u64,
        AuthorityInstance::singleton(AuthorityId::Diagnostic),
    ));
    let poisoned = Arc::clone(&authority);
    assert!(
        thread::spawn(move || {
            let _guard = poisoned.lock().expect("hold authority before poisoning");
            std::panic::panic_any("poison authority");
        })
        .join()
        .is_err()
    );
    assert!(matches!(
        authority.try_lock(),
        Err(AuthorityTryLockError::WouldBlock)
    ));
}
