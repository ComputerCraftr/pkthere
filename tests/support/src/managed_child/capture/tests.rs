use super::{CaptureBuffer, StreamKind};
use crate::managed_child::{
    ChildHarnessError, ChildIdentity, ChildLimits, ManagedChild, ProcessExit,
};
use crate::timing::MAX_WAIT_SECS;
use std::time::Instant;

fn exited_child(capture: CaptureBuffer) -> ManagedChild {
    ManagedChild {
        child: None,
        identity: ChildIdentity::new("exited child with capture in flight"),
        limits: ChildLimits::default(),
        capture,
        capture_threads: Vec::new(),
        exit: Some(ProcessExit {
            success: true,
            code: Some(0),
            #[cfg(unix)]
            signal: None,
        }),
        process_tree: None,
    }
}

#[test]
fn snapshot_observes_output_published_during_exit_detection() {
    let capture = CaptureBuffer::default();
    let mut child = exited_child(capture.clone());
    let result = child.wait_for_output_snapshot(
        Instant::now() + MAX_WAIT_SECS,
        "final output",
        |snapshot| {
            if snapshot.stderr.is_empty() {
                capture.push(StreamKind::Stderr, b"final");
                capture.close(StreamKind::Stderr, None);
                capture.close(StreamKind::Stdout, None);
            }
            snapshot.stderr == b"final"
        },
    );
    assert_eq!(
        result.expect("final bytes before exit verdict").stderr,
        b"final"
    );
}

#[test]
fn stderr_wait_drains_its_own_stream_after_stdout_closes() {
    let capture = CaptureBuffer::default();
    capture.close(StreamKind::Stdout, None);
    capture.push(StreamKind::Stderr, b"first\n");
    let mut child = exited_child(capture.clone());
    let mut cursor = child.stderr_cursor();
    // Advance the real capture buffer between reads without relying on
    // thread scheduling. EOF must also deliver the unterminated tail.
    let result = child.wait_for_line(
        &mut cursor,
        Instant::now() + MAX_WAIT_SECS,
        "stderr tail",
        |line| {
            match line.trim() {
                "first" => capture.push(StreamKind::Stderr, b"second\n"),
                "second" => {
                    capture.push(StreamKind::Stderr, b"tail");
                    capture.close(StreamKind::Stderr, None);
                }
                "tail" => return Some(()),
                _ => panic!("unexpected line {line}"),
            }
            None
        },
    );
    result.expect("stderr tail before exit verdict");
}

#[test]
fn matching_partial_output_cannot_mask_a_reader_failure() {
    let capture = CaptureBuffer::default();
    capture.push(StreamKind::Stdout, b"ready\n");
    capture.close(StreamKind::Stdout, Some("read failed".to_string()));
    capture.close(StreamKind::Stderr, None);
    let mut child = exited_child(capture);
    let result =
        child.wait_for_output_snapshot(Instant::now() + MAX_WAIT_SECS, "readiness", |snapshot| {
            snapshot.stdout.starts_with(b"ready")
        });
    assert!(
        matches!(result, Err(ChildHarnessError::CaptureIncomplete { output, .. })
        if output.capture_errors == ["read failed"])
    );
}

#[test]
fn exited_child_with_an_open_pipe_does_not_extend_the_caller_deadline() {
    let mut child = exited_child(CaptureBuffer::default());
    child.limits.poll_interval = MAX_WAIT_SECS;
    child.limits.capture_drain_wait = MAX_WAIT_SECS;
    let now = Instant::now();
    let result = child.wait_for_output_change(child.output_generation(), now);
    assert!(matches!(
        result,
        Err(ChildHarnessError::UnexpectedExit { .. })
    ));
    assert!(now.elapsed() < MAX_WAIT_SECS);
}
