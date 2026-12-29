use super::{
    BoundedFailureMessage, RuntimeFailure, ShutdownController, ThreadOutcome, ThreadRole,
    ThreadSupervisor, WaitAuthorityWake, lock_authority,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
enum AuditSealFailureProbe {
    Failure,
    Panic,
    Success,
}

fn assert_audit_seal_failure_preserves_worker_terminal(probe: AuditSealFailureProbe) {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).expect("shutdown controller");
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    let recorder = crate::stats::Stats::new(1, false)
        .expect("disabled stats")
        .try_recorder(0)
        .expect("worker recorder");
    let worker_shutdown = Arc::clone(&shutdown);
    supervisor
        .spawn_forwarder_with_stats(
            ThreadRole::ClientWorker,
            "audit-seal-fault".to_owned(),
            crate::authority::WorkerAuditIdentity {
                worker: 0,
                direction: crate::authority::AuditDirection::ClientToUpstream,
            },
            recorder,
            move |_| {
                // The real audit registry is sealed once in the running worker.
                // The supervisor's subsequent seal must therefore fail.
                worker_shutdown
                    .audit_workers
                    .seal(1)
                    .expect("first actual audit seal");
                match probe {
                    AuditSealFailureProbe::Failure => {
                        Err(RuntimeFailure::fatal(format_args!("exact worker failure")))
                    }
                    AuditSealFailureProbe::Panic => panic!("exact worker panic"),
                    AuditSealFailureProbe::Success => Ok(()),
                }
            },
        )
        .expect("spawn audited worker");
    // The slot becomes visible before global fatal publication. Join the
    // supervised worker before asserting both sides of that transition.
    assert!(supervisor.finish(Instant::now() + Duration::from_secs(2)));
    let outcome = shutdown.outcome(1).expect("worker outcome");
    match probe {
        AuditSealFailureProbe::Failure => assert!(
            matches!(outcome, ThreadOutcome::Failed(failure) if failure.message.as_str() == "exact worker failure")
        ),
        AuditSealFailureProbe::Panic => assert!(
            matches!(outcome, ThreadOutcome::Panicked(message) if message.as_str() == "exact worker panic")
        ),
        AuditSealFailureProbe::Success => assert!(
            matches!(outcome, ThreadOutcome::Failed(failure) if failure.message.as_str() == "ClientWorker worker audit publication failed: worker audit thread was not registered")
        ),
    }
    assert_eq!(shutdown.primary_fatal_outcome(), Some(outcome));
    if matches!(probe, AuditSealFailureProbe::Success) {
        assert_eq!(shutdown.secondary_failure_count(), 0);
    } else {
        let secondary = shutdown
            .secondary_failures
            .pop()
            .expect("audit failure recorded as secondary");
        assert_eq!(secondary.slot, 1);
        assert!(
            matches!(secondary.outcome, ThreadOutcome::Failed(failure) if failure.message.as_str() == "ClientWorker worker audit publication failed: worker audit thread was not registered")
        );
        assert_eq!(shutdown.secondary_failure_count(), 0);
    }
}

#[test]
fn audit_seal_failure_preserves_worker_failure() {
    assert_audit_seal_failure_preserves_worker_terminal(AuditSealFailureProbe::Failure);
}

#[test]
fn audit_seal_failure_preserves_worker_panic() {
    assert_audit_seal_failure_preserves_worker_terminal(AuditSealFailureProbe::Panic);
}

#[test]
fn audit_seal_failure_after_success_is_fatal() {
    assert_audit_seal_failure_preserves_worker_terminal(AuditSealFailureProbe::Success);
}

#[test]
fn fatal_shutdown_overrides_graceful_shutdown() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    shutdown.request_graceful(0);
    shutdown.request_fatal(RuntimeFailure::fatal(format_args!("fatal")));
    assert_eq!(shutdown.exit_status(), Some(1));
}

#[test]
fn fatal_requests_publish_into_the_control_outcome_slot() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    shutdown.request_fatal(RuntimeFailure::fatal(format_args!("control failure")));
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.outcome(0),
        Some(ThreadOutcome::Failed(failure))
            if failure.message.as_str() == "control failure"
    ));
}

#[test]
fn graceful_shutdown_never_overrides_fatal_shutdown() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    shutdown.request_fatal(RuntimeFailure::fatal(format_args!("fatal")));
    shutdown.request_graceful(0);
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(failure)) if failure.message.as_str() == "fatal"
    ));
}

#[test]
fn unexpected_normal_thread_completion_publishes_a_fatal_cause() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).expect("shutdown controller");
    let mut supervisor = ThreadSupervisor::new(shutdown.clone(), events);
    supervisor
        .spawn(ThreadRole::Watchdog, "early-exit".to_string(), || Ok(()))
        .expect("spawn");
    while shutdown.exit_status().is_none() {
        shutdown.wait_for_change(Instant::now() + Duration::from_millis(50));
    }
    assert!(matches!(
        shutdown.outcome(1),
        Some(ThreadOutcome::Failed(_))
    ));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(_))
    ));
    shutdown.request_graceful(0);
    assert!(supervisor.finish(Instant::now() + Duration::from_secs(1)));
}

#[test]
fn unknown_panic_payload_is_reported_before_terminal_notification() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).expect("shutdown controller");
    let mut supervisor = ThreadSupervisor::new(shutdown.clone(), events);
    supervisor
        .spawn(ThreadRole::Watchdog, "panic".to_string(), || {
            std::panic::panic_any(7_u8)
        })
        .expect("spawn");
    while shutdown.exit_status().is_none() {
        shutdown.wait_for_change(Instant::now() + Duration::from_millis(50));
    }
    assert_eq!(
        shutdown.outcome(1),
        Some(ThreadOutcome::Panicked(BoundedFailureMessage::from_text(
            "thread panicked with a non-string payload"
        )))
    );
    assert!(supervisor.finish(Instant::now() + Duration::from_secs(1)));
}

#[test]
fn full_supervisor_event_channel_never_blocks_terminal_publication() {
    let (shutdown, _events) =
        ShutdownController::bootstrap_with_event_capacity(2, 1, None).expect("shutdown controller");
    shutdown.request_graceful(0);
    let terminal =
        shutdown.begin_worker_termination(1, ThreadRole::Watchdog, ThreadOutcome::Completed);
    terminal.complete(&mut (), |_| {});
    assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
}

#[test]
fn disconnected_supervisor_event_channel_never_blocks_fatal_publication() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).expect("shutdown controller");
    drop(events);
    let terminal = shutdown.begin_worker_termination(
        1,
        ThreadRole::Watchdog,
        ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!("disconnected"))),
    );
    terminal.complete(&mut (), |_| {});
    assert_eq!(shutdown.exit_status(), Some(1));
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(ThreadOutcome::Failed(failure))
            if failure.message.as_str() == "disconnected"
    ));
}

#[test]
fn secondary_failure_queue_is_bounded_and_preserves_primary_cause() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    shutdown.request_fatal(RuntimeFailure::fatal(format_args!("primary")));
    for secondary in ["secondary one", "secondary two", "secondary three"] {
        shutdown.request_fatal(RuntimeFailure::fatal(format_args!("{secondary}")));
    }
    assert!(matches!(
        shutdown.outcome(0),
        Some(ThreadOutcome::Failed(failure)) if failure.message.as_str() == "primary"
    ));
    assert_eq!(shutdown.secondary_failure_count(), 2);
    assert_eq!(shutdown.secondary_failure_overflow(), 1);
}

#[test]
fn fatal_cause_is_visible_before_thread_becomes_joinable() {
    let shutdown = ShutdownController::new(2).expect("shutdown controller");
    let terminal = shutdown.begin_worker_termination(
        1,
        ThreadRole::Watchdog,
        ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!("fatal"))),
    );
    assert!(shutdown.outcome(1).is_some());
    assert!(shutdown.terminal_outcome(1).is_none());
    terminal.complete(&mut (), |_| {});
    assert!(shutdown.terminal_outcome(1).is_some());
}

#[test]
fn fatal_publication_wins_a_concurrent_graceful_request() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    let barrier = Arc::new(Barrier::new(3));
    let graceful_shutdown = Arc::clone(&shutdown);
    let graceful_barrier = Arc::clone(&barrier);
    let graceful = thread::spawn(move || {
        graceful_barrier.wait();
        graceful_shutdown.request_graceful(0);
    });
    let fatal_shutdown = Arc::clone(&shutdown);
    let fatal_barrier = Arc::clone(&barrier);
    let fatal = thread::spawn(move || {
        fatal_barrier.wait();
        fatal_shutdown.request_fatal(RuntimeFailure::fatal(format_args!("fatal race")));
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
fn every_partial_startup_capacity_failure_index_shuts_down_started_threads() {
    for started_count in 1..=4 {
        let (shutdown, events) =
            ShutdownController::bootstrap(started_count + 1, None).expect("shutdown controller");
        let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
        for worker_index in 0..started_count {
            let worker_shutdown = Arc::clone(&shutdown);
            supervisor
                .spawn(
                    ThreadRole::Watchdog,
                    format!("started-{worker_index}"),
                    move || {
                        while !worker_shutdown.is_requested() {
                            worker_shutdown
                                .wait_for_change(Instant::now() + Duration::from_millis(10));
                        }
                        Ok(())
                    },
                )
                .expect("spawn thread before injected capacity failure");
        }
        assert!(
            supervisor
                .spawn(
                    ThreadRole::StatsPrinter,
                    format!("over-capacity-{started_count}"),
                    || Ok(()),
                )
                .is_err()
        );
        assert_eq!(shutdown.exit_status(), Some(1));
        assert!(supervisor.finish(Instant::now() + Duration::from_secs(1)));
    }
}

#[test]
fn shutdown_publication_wakes_registered_authority_waiters() {
    let shutdown = ShutdownController::new(1).expect("shutdown controller");
    let wake = WaitAuthorityWake::new(crate::authority::WaitId::SupervisorTerminal);
    let waiter_wake = Arc::clone(&wake);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let started_at = Instant::now();
    let waiter = thread::spawn(move || {
        let guard = waiter_wake.coordination_guard();
        ready_tx.send(()).expect("waiter ready");
        waiter_wake.wait_timeout(guard, Duration::from_secs(1));
    });
    ready_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("waiter reached authority wait");
    let coordination_guard = loop {
        match wake.coordination.try_lock() {
            Ok(guard) => break guard,
            Err(crate::authority::AuthorityTryLockError::WouldBlock) => thread::yield_now(),
            Err(crate::authority::AuthorityTryLockError::Authority(error)) => {
                panic!("coordination authority failed while waiting for wake: {error:?}")
            }
        }
    };

    shutdown.request_graceful(0);
    drop(coordination_guard);
    waiter.join().expect("join woken authority waiter");

    assert!(
        started_at.elapsed() < Duration::from_millis(250),
        "shutdown wake must not wait for the one-second authority fallback"
    );
}

#[test]
fn poisoned_authority_returns_typed_error_without_recovered_mutation() {
    let authority = Arc::new(crate::authority::AuthorityMutex::<
        crate::authority::tags::Diagnostic,
        _,
    >::new(
        7_u64,
        crate::authority::AuthorityInstance::singleton(crate::authority::AuthorityId::Diagnostic),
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
    assert!(lock_authority(&authority, "test authority").is_err());
}

#[test]
fn expired_supervisor_deadline_overrides_graceful_status() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).unwrap();
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    let release = Arc::new(Barrier::new(2));
    let worker = Arc::clone(&release);
    supervisor
        .spawn(ThreadRole::Watchdog, "deadline".into(), move || {
            worker.wait();
            Ok(())
        })
        .unwrap();
    shutdown.request_graceful(0);
    let transaction = shutdown.begin_supervision().unwrap();
    let result = transaction.complete(|| supervisor.finish(Instant::now()));
    release.wait();
    assert_eq!(result, (false, 1));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(_))
    ));
}

struct ObserveTerminalOnDrop(Arc<ShutdownController>, Arc<AtomicBool>);

impl Drop for ObserveTerminalOnDrop {
    fn drop(&mut self) {
        self.1
            .store(self.0.terminal_outcome(1).is_some(), Ordering::Release);
    }
}

#[test]
fn panic_payload_retirement_observes_published_worker_terminal() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).unwrap();
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    let retired = Arc::new(AtomicBool::new(false));
    let payload = ObserveTerminalOnDrop(Arc::clone(&shutdown), Arc::clone(&retired));
    supervisor
        .spawn(
            ThreadRole::Watchdog,
            "payload-retirement".into(),
            move || std::panic::panic_any(payload),
        )
        .unwrap();
    assert!(supervisor.finish(Instant::now() + Duration::from_secs(1)));
    assert!(retired.load(Ordering::Acquire));
    assert!(matches!(
        shutdown.terminal_outcome(1),
        Some(ThreadOutcome::Panicked(_))
    ));
    assert_eq!(shutdown.exit_status(), Some(1));
}

#[test]
fn cleanup_panic_payload_retires_after_terminal_and_overrides_graceful_status() {
    let shutdown = ShutdownController::new(2).unwrap();
    shutdown.request_graceful(0);
    let retired = Arc::new(AtomicBool::new(false));
    let payload = ObserveTerminalOnDrop(Arc::clone(&shutdown), Arc::clone(&retired));
    let worker =
        shutdown.begin_worker_termination(1, ThreadRole::Watchdog, ThreadOutcome::Completed);
    worker.complete(&mut (), |_| std::panic::panic_any(payload));
    assert!(retired.load(Ordering::Acquire));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Panicked(_))
    ));
    assert_eq!(shutdown.exit_status(), Some(1));
}

#[test]
fn supervisor_does_not_run_a_post_terminal_panic_destructor() {
    struct JoinPanicProbe;

    impl Drop for JoinPanicProbe {
        fn drop(&mut self) {
            panic!("post-terminal destructor executed on supervisor");
        }
    }

    let (shutdown, events) = ShutdownController::bootstrap(2, None).unwrap();
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    shutdown.request_graceful(0);
    let worker = Arc::clone(&shutdown);
    let role = ThreadRole::Watchdog;
    supervisor.threads.push(super::SupervisedThread {
        slot: 1,
        role,
        handle: Some(thread::spawn(move || {
            worker
                .begin_worker_termination(1, role, ThreadOutcome::Completed)
                .complete(&mut (), |_| {});
            std::panic::panic_any(JoinPanicProbe);
        })),
    });
    assert!(supervisor.finish(Instant::now() + Duration::from_secs(1)));
    assert_eq!(shutdown.exit_status(), Some(1));
}

struct EmergencyLatch(std::sync::atomic::AtomicU64);

impl crate::shutdown_publication::EmergencyFailureSource for EmergencyLatch {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

#[test]
fn supervisor_reloads_emergency_after_worker_terminal_on_graceful_exit() {
    let (shutdown, events) = ShutdownController::bootstrap(2, None).unwrap();
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    let emergency = Arc::new(EmergencyLatch(std::sync::atomic::AtomicU64::new(0)));
    shutdown.request_graceful(0);
    let transaction = shutdown.begin_supervision().unwrap();
    let worker = Arc::clone(&shutdown);
    let signal = Arc::clone(&emergency);
    let role = ThreadRole::Watchdog;
    supervisor.threads.push(super::SupervisedThread {
        slot: 1,
        role,
        handle: Some(thread::spawn(move || {
            worker
                .begin_worker_termination(1, role, ThreadOutcome::Completed)
                .complete(&mut (), |_| {});
            signal.0.store(2, Ordering::Release);
        })),
    });
    let outcome = transaction.complete(|| {
        supervisor.finish_with_emergency(Instant::now() + Duration::from_secs(2), &*emergency)
    });
    assert_eq!(shutdown.terminal_outcome(1), Some(ThreadOutcome::Completed));
    assert_eq!(outcome, (true, 1));
    assert!(matches!(
        shutdown.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(failure))
            if failure.message.as_str().contains("operation release mismatch")
    ));
    assert_eq!(shutdown.secondary_failure_count(), 0);
}

#[test]
fn emergency_observation_wakes_running_supervision_once_and_preserves_first_failure() {
    let emergency = EmergencyLatch(std::sync::atomic::AtomicU64::new(2));
    let shutdown = ShutdownController::new(1).unwrap();
    assert!(shutdown.begin_supervision().is_none());
    shutdown.observe_emergency(&emergency);
    let transaction = shutdown.begin_supervision().expect("fatal supervision");
    shutdown.observe_emergency(&emergency);
    assert_eq!(transaction.complete(|| ()).1, 1);
    assert_eq!(shutdown.secondary_failure_count(), 0);

    let failed = ShutdownController::new(1).unwrap();
    let primary = RuntimeFailure::fatal(format_args!("first failure"));
    failed.request_fatal(primary);
    failed.observe_emergency(&emergency);
    assert_eq!(
        failed.primary_fatal_outcome(),
        Some(ThreadOutcome::Failed(primary))
    );
}

#[test]
fn concurrent_emergency_observers_publish_one_control_cause() {
    let shutdown = ShutdownController::new(1).unwrap();
    let start = Arc::new(Barrier::new(2));
    let emergency = Arc::new(EmergencyLatch(std::sync::atomic::AtomicU64::new(2)));
    let observe = || {
        let emergency = Arc::clone(&emergency);
        let shutdown = Arc::clone(&shutdown);
        let start = Arc::clone(&start);
        thread::spawn(move || {
            start.wait();
            shutdown.observe_emergency(&*emergency);
        })
    };
    let first = observe();
    let second = observe();
    first.join().unwrap();
    second.join().unwrap();
    assert_eq!(shutdown.exit_status(), Some(1));
    assert_eq!(shutdown.secondary_failure_count(), 0);
    shutdown.request_fatal(RuntimeFailure::fatal(format_args!("distinct failure")));
    assert_eq!(shutdown.secondary_failure_count(), 1);
}

#[test]
fn supervisor_checks_emergency_again_at_finalization() {
    struct LateEmergency(AtomicBool);

    impl crate::shutdown_publication::EmergencyFailureSource for LateEmergency {
        fn load_acquire(&self) -> u64 {
            if self.0.swap(true, Ordering::AcqRel) {
                2
            } else {
                0
            }
        }
    }

    let (shutdown, events) = ShutdownController::bootstrap(1, None).unwrap();
    let supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    shutdown.request_graceful(130);
    let transaction = shutdown.begin_supervision().unwrap();
    let source = LateEmergency(AtomicBool::new(false));
    let result = transaction.complete(|| {
        supervisor.finish_with_emergency(Instant::now() + Duration::from_secs(1), &source)
    });
    assert_eq!(result, (true, 1));
}

#[test]
fn panic_report_keeps_the_utf8_prefix_without_invoking_payload_formatters() {
    const TEXT: &str = concat!(
        "012345678901234567890123456789012345678901234567890123456789",
        "01234567890123456789012345678901234567890123456789012345678",
        "🌐tail"
    );
    let prefix = &TEXT[..119];
    assert_eq!(BoundedFailureMessage::from_text(TEXT).as_str(), prefix);
    assert_eq!(super::panic_report(&TEXT).as_str(), prefix);
    assert_eq!(super::panic_report(&TEXT.to_owned()).as_str(), prefix);
    let suffix = "ignored";
    assert_eq!(
        BoundedFailureMessage::new(format_args!("{TEXT}{suffix}")).as_str(),
        prefix
    );
    assert_eq!(
        super::panic_report(&42_u32).as_str(),
        "thread panicked with a non-string payload"
    );
}

#[test]
fn shutdown_wait_preserves_deadline_across_fallback() {
    let shutdown = ShutdownController::new(1).unwrap();
    let deadline = Instant::now() + super::RUNTIME_WAIT_FALLBACK * 3;
    shutdown.wait_for_change(deadline);
    assert!(!shutdown.is_requested());
    assert!(
        Instant::now() >= deadline,
        "fallback triggered early periodic work"
    );
}

#[test]
fn shutdown_wait_returns_on_publication_before_or_during_a_long_interval() {
    for publish_first in [false, true] {
        let shutdown = ShutdownController::new(1).unwrap();
        if publish_first {
            shutdown.request_graceful(130);
        }
        let controller = Arc::clone(&shutdown);
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        let waiter = thread::spawn(move || {
            tx.send(()).unwrap();
            controller.wait_for_change(Instant::now() + Duration::from_secs(5));
            controller.exit_status()
        });
        rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let before = Instant::now();
        if !publish_first {
            shutdown.request_graceful(130);
        }
        assert_eq!(waiter.join().unwrap(), Some(130));
        assert!(before.elapsed() < Duration::from_secs(1));
    }
}
