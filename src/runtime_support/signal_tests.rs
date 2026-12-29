use crate::runtime_support::{
    RuntimeFailure, ShutdownController, ShutdownSignals, ThreadSupervisor,
};
use crate::stats::Stats;
use pkthere_test_support::managed_child::{ChildIdentity, ChildLimits, ManagedChild};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::low_level::raise;
use std::env;
use std::process::{self, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PROBE: &str = "PKTHERE_UNIT_SIGNAL_PROBE";

#[test]
fn unix_signal_status() {
    let selector = [
        "--nocapture",
        "--exact",
        "runtime_support::signal_tests::unix_signal_status",
    ];
    if let Ok(case) = env::var(PROBE) {
        assert!(env::args().skip(1).eq(selector));
        run_probe(&case);
    }
    let mut results = Vec::new();
    let mut expected = Vec::new();
    for stats in [false, true] {
        for (signal, status) in [
            ("interrupt", 130),
            ("terminate", 143),
            ("hangup", 129),
            ("repeat", 143),
            ("fatal", 1),
            ("normal", 0),
            ("startup-error", 1),
            ("blocked", 1),
            ("blocked-error", 1),
            ("blocked-audit", 1),
            ("audit", 0),
            ("report", 0),
            ("watchdog-panic", 1),
        ] {
            let case = format!("{signal}:{stats}");
            let mut command = Command::new(env::current_exe().unwrap());
            command.args(selector).env(PROBE, &case);
            let child = ManagedChild::spawn(
                &mut command,
                ChildIdentity::new(case),
                ChildLimits::default(),
            )
            .unwrap();
            let result = child
                .wait_until(Instant::now() + Duration::from_secs(5))
                .unwrap();
            if signal == "report" {
                assert!(
                    result
                        .output
                        .stdout_lossy()
                        .contains("[INFO] Exiting, uptime")
                );
            }
            if signal == "blocked" {
                assert!(result.output.stderr_lossy().contains("deadline enforced"));
            }
            if signal == "audit" {
                let stderr = result.output.stderr_lossy();
                assert_eq!(
                    stderr
                        .matches("authority-worker-evidence worker=0 direction=ClientToUpstream ")
                        .count(),
                    1
                );
            }
            if matches!(signal, "blocked-error" | "blocked-audit") {
                assert!(result.output.stdout_lossy().contains("deadline enforced"));
            }
            if signal == "watchdog-panic" {
                let diagnostic = result.output.stderr_lossy();
                assert!(diagnostic.contains("Fatal shutdown cause: Panicked"));
                assert!(diagnostic.contains("watchdog failure"));
            }
            results.push(result.exit.code);
            expected.push(Some(status));
        }
    }
    assert_eq!(results, expected);
}

fn run_probe(case: &str) -> ! {
    let (signal, stats) = case.split_once(':').unwrap();
    let (stats, _consumer) = Stats::bootstrap(1, stats.parse().unwrap()).unwrap();
    let (shutdown, events) = ShutdownController::bootstrap(2, stats.shutdown_wake()).unwrap();
    if matches!(signal, "audit" | "blocked-audit") {
        run_audit_probe(
            ThreadSupervisor::new(Arc::clone(&shutdown), events),
            shutdown,
            stats.try_recorder(0).unwrap(),
            signal == "blocked-audit",
        );
    }
    if matches!(
        signal,
        "blocked" | "blocked-error" | "report" | "watchdog-panic"
    ) {
        let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
        let blocked = matches!(signal, "blocked" | "blocked-error");
        let panic = signal == "watchdog-panic";
        // Hold the stream through the join. Only the worker may block on the lock.
        let _output = (signal == "blocked").then(|| std::io::stdout().lock());
        let _error = (signal == "blocked-error").then(|| std::io::stderr().lock());
        if signal == "blocked-error" {
            shutdown.request_fatal(RuntimeFailure::fatal(format_args!("blocked diagnostic")));
        } else if !panic {
            shutdown.request_graceful(0);
        }
        let (ready, worker) = std::sync::mpsc::sync_channel(0);
        supervisor
            .spawn_watchdog(Instant::now(), move |_| {
                crate::logging::STREAM_ATTEMPT.with(|observer| observer.set(ready).unwrap());
                assert!(!panic, "watchdog failure");
            })
            .unwrap();
        let receive = || worker.recv_timeout(Duration::from_secs(2)).unwrap();
        if signal == "blocked-error" || panic {
            assert_eq!(receive(), "stderr");
        }
        if signal != "blocked-error" {
            assert_eq!(receive(), "stdout");
        }
        let budget = if blocked {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(2)
        };
        let (joined, status) = shutdown
            .begin_supervision()
            .unwrap()
            .complete(|| supervisor.finish(Instant::now() + budget));
        assert_eq!(joined, !blocked);
        if blocked {
            assert!(shutdown.primary_fatal_outcome().is_some());
            if signal == "blocked-error" {
                println!("deadline enforced");
            } else {
                eprintln!("deadline enforced");
            }
            super::immediate_exit(status);
        }
        process::exit(status);
    }
    let signals = ShutdownSignals::register().unwrap();
    // Signals arriving after registration but before thread startup must survive.
    match signal {
        "interrupt" => raise(SIGINT).unwrap(),
        "terminate" => raise(SIGTERM).unwrap(),
        "hangup" => raise(SIGHUP).unwrap(),
        "normal" | "startup-error" | "repeat" | "fatal" => {}
        _ => panic!("unknown probe"),
    }
    let mut supervisor = ThreadSupervisor::new(Arc::clone(&shutdown), events);
    supervisor.spawn_signal_listener(signals).unwrap();
    match signal {
        "normal" => shutdown.request_graceful(0),
        "startup-error" => {
            // Force a real partial-startup failure by exhausting supervision slots.
            assert!(
                supervisor
                    .spawn(
                        crate::runtime_support::ThreadRole::Watchdog,
                        "overflow".to_owned(),
                        || Ok(())
                    )
                    .is_err()
            );
            assert!(shutdown.primary_fatal_outcome().is_some());
        }
        "repeat" | "fatal" => raise(SIGTERM).unwrap(),
        _ => {}
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !shutdown.is_requested() {
        assert!(Instant::now() < deadline);
        shutdown.wait_for_change(deadline);
    }
    if matches!(signal, "repeat" | "fatal") {
        assert_eq!(shutdown.exit_status(), Some(143));
        raise(SIGINT).unwrap();
        if signal == "fatal" {
            shutdown.request_fatal(RuntimeFailure::fatal(format_args!("late failure")));
        }
    }
    let transaction = shutdown.begin_supervision().unwrap();
    let (joined, status) = transaction.complete(|| supervisor.finish(deadline));
    assert!(joined);
    assert_eq!(
        shutdown.terminal_outcome(1),
        Some(crate::runtime_support::ThreadOutcome::Completed)
    );
    process::exit(status);
}

fn run_audit_probe(
    mut supervisor: ThreadSupervisor,
    shutdown: Arc<ShutdownController>,
    recorder: crate::stats::StatsRecorder,
    blocked: bool,
) -> ! {
    // Only the supervised worker can rendezvous with this thread. A
    // delayed worker must not count as evidence of a blocked audit write.
    let _stream = blocked.then(|| std::io::stderr().lock());
    let (attempt, observed) = std::sync::mpsc::sync_channel(0);
    shutdown.request_graceful(0);
    supervisor
        .spawn_forwarder_with_stats(
            super::ThreadRole::ClientWorker,
            "audit-probe".to_owned(),
            crate::authority::WorkerAuditIdentity {
                worker: 0,
                direction: crate::authority::AuditDirection::ClientToUpstream,
            },
            recorder,
            move |_| {
                crate::logging::STREAM_ATTEMPT.with(|observer| observer.set(attempt).unwrap());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        observed.recv_timeout(Duration::from_secs(2)).unwrap(),
        "audit-stderr"
    );
    assert_eq!(
        shutdown.terminal_outcome(1),
        Some(super::ThreadOutcome::Completed)
    );
    let (joined, status) = shutdown
        .begin_supervision()
        .unwrap()
        .complete(|| supervisor.finish(Instant::now() + Duration::from_secs(1)));
    assert_eq!(joined, !blocked);
    if blocked {
        assert!(matches!(
            shutdown.primary_fatal_outcome(),
            Some(super::ThreadOutcome::Failed(failure))
                if failure.message.as_str() == "supervised ClientWorker thread did not stop before shutdown deadline"
        ));
        println!("deadline enforced");
        super::immediate_exit(status);
    }
    process::exit(status);
}
