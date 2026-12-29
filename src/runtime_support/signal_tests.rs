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
    if let Ok(case) = env::var(PROBE) {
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
        ] {
            let case = format!("{signal}:{stats}");
            let mut command = Command::new(env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "runtime_support::signal_tests::unix_signal_status",
                ])
                .env(PROBE, &case);
            let child = ManagedChild::spawn(
                &mut command,
                ChildIdentity::new(case),
                ChildLimits::default(),
            )
            .unwrap();
            let result = child
                .wait_until(Instant::now() + Duration::from_secs(5))
                .unwrap();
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
