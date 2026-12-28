use pkthere_test_support::managed_child::{
    ChildIdentity, ChildLimits, DetachedFixtureChildV1, ManagedChild,
};
use pkthere_test_support::raw_icmp::acquire_raw_icmp_lock;
use pkthere_test_support::timing::{
    CAPTURE_DRAIN_WAIT, HARNESS_EVENT_WAIT, RAW_ICMP_LOCK_WAIT, TEST_POLL_INTERVAL,
    TEST_RETRY_INTERVAL,
};

use std::io::{self, Write};
use std::process::Command;
use std::time::Instant;

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| panic!("missing harness-child mode"));
    match mode.as_str() {
        "pipe-flood" => pipe_flood(),
        "final-line-on-term" => final_line_on_term(),
        "hold-raw-lock" => hold_raw_lock(),
        "spawn-descendant" => spawn_descendant(),
        "spawn-escaped-pipe" => spawn_escaped_pipe(),
        "escaped-pipe-descendant" => {
            std::thread::sleep(CAPTURE_DRAIN_WAIT * 3);
        }
        "json-record" => json_record(),
        "two-json-records" => two_json_records(),
        "delayed-exit" => {
            std::thread::sleep(TEST_RETRY_INTERVAL * 2);
            println!("delayed-final");
        }
        "ignore-term" => ignore_term(),
        "exit-error" => std::process::exit(23),
        "abandon-exited-child" => abandon_exited_child(),
        "sleep" => loop {
            println!("pid={}", std::process::id());
            io::stdout().flush().expect("flush sleeping pid");
            std::thread::park();
        },
        _ => panic!("unknown harness-child mode {mode}"),
    }
}

fn abandon_exited_child() {
    let mut command = Command::new(std::env::current_exe().expect("fixture executable"));
    command.arg("exit-error");
    let child = ManagedChild::spawn(
        &mut command,
        ChildIdentity::new("unobserved exited child"),
        ChildLimits::default(),
    )
    .expect("spawn exiting child");
    let deadline = Instant::now() + HARNESS_EVENT_WAIT;
    loop {
        // Inspect capture only: the lifecycle under test has not called
        // try_status or reaped the exited process before abandonment.
        let output = child.output_snapshot();
        assert!(output.capture_errors.is_empty(), "capture must complete");
        if output.stdout_closed && output.stderr_closed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "exiting child's pipes stayed open"
        );
        std::thread::sleep(TEST_POLL_INTERVAL);
    }
    drop(child);
    println!("exited-child-abandonment-complete");
}

fn pipe_flood() {
    const OUTPUT_BYTES: usize = 256 * 1024;
    let stdout_payload = vec![b'o'; OUTPUT_BYTES];
    let stderr_payload = vec![b'e'; OUTPUT_BYTES];
    io::stdout()
        .write_all(&stdout_payload)
        .expect("write stdout flood");
    io::stderr()
        .write_all(&stderr_payload)
        .expect("write stderr flood");
}

fn final_line_on_term() {
    ctrlc::set_handler(|| {
        eprintln!("final-line-during-termination");
        std::process::exit(0);
    })
    .expect("install termination handler");
    println!("ready");
    io::stdout().flush().expect("flush ready line");
    loop {
        std::thread::park();
    }
}

fn hold_raw_lock() {
    let _guard = acquire_raw_icmp_lock(
        Instant::now() + RAW_ICMP_LOCK_WAIT,
        "harness_child_lock_holder",
    )
    .expect("acquire harness-child RAW ICMP lock");
    println!("lock-ready");
    io::stdout().flush().expect("flush lock-ready line");
    loop {
        std::thread::park();
    }
}

fn spawn_descendant() {
    let descendant = DetachedFixtureChildV1::spawn_current("sleep").expect("spawn descendant");
    println!("descendant={}", descendant.detach());
    io::stdout().flush().expect("flush descendant pid");
    loop {
        std::thread::park();
    }
}

#[cfg(unix)]
fn spawn_escaped_pipe() {
    let descendant =
        DetachedFixtureChildV1::spawn_current_in_new_process_group("escaped-pipe-descendant")
            .expect("spawn escaped pipe descendant");
    println!("escaped={}", descendant.detach());
    io::stdout().flush().expect("flush escaped descendant pid");
    loop {
        std::thread::park();
    }
}

#[cfg(not(unix))]
fn spawn_escaped_pipe() {
    panic!("escaped pipe helper is Unix-only");
}

fn json_record() {
    println!("not-json");
    println!(r#"{{"ready":true,"sequence":7}}"#);
    io::stdout().flush().expect("flush JSON record");
    loop {
        std::thread::park();
    }
}

fn two_json_records() {
    println!(r#"{{"ready":true,"sequence":1}}"#);
    println!(r#"{{"ready":true,"sequence":2}}"#);
    eprintln!(r#"{{"ready":true,"sequence":1}}"#);
    eprintln!(r#"{{"ready":true,"sequence":2}}"#);
    io::stdout().flush().expect("flush JSON records");
    io::stderr().flush().expect("flush stderr JSON records");
    loop {
        std::thread::park();
    }
}

fn ignore_term() {
    ctrlc::set_handler(|| {}).expect("install ignored termination handler");
    println!("pid={}", std::process::id());
    io::stdout().flush().expect("flush ignored-termination pid");
    loop {
        std::thread::park();
    }
}
