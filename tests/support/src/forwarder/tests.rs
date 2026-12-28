use super::{CapturedOutput, CompletedChild, ProcessExit, render_session_diagnostics};

#[test]
fn diagnostics_include_latest_stats_and_both_output_tails() {
    let rendered = render_session_diagnostics(
        "node-a",
        "pkthere --here UDP:127.0.0.1:0",
        None,
        "boot\n[INFO] {\"locked\":true}\nlast stdout",
        "first stderr\nlast stderr",
        2,
    );
    assert!(rendered.contains("node-a"));
    assert!(rendered.contains("{\"locked\":true}"));
    assert!(rendered.contains("last stdout"));
    assert!(rendered.contains("last stderr"));
}

#[test]
fn completed_stats_require_the_last_report_even_when_an_earlier_one_was_complete() {
    let mut child = CompletedChild {
        exit: ProcessExit {
            success: true,
            code: Some(0),
            #[cfg(unix)]
            signal: None,
        },
        output: CapturedOutput {
            stdout: br#"[INFO] {"c2u_pkts":1,"stats_final_flush_incomplete":false}
[INFO] {"c2u_pkts":2,"stats_final_flush_incomplete":false}
"#
            .to_vec(),
            ..CapturedOutput::default()
        },
    };
    assert!(child.completed_stats().is_none());
    child.output.stdout_closed = true;
    child.output.stderr_closed = true;
    assert_eq!(
        child.completed_stats().expect("completed stats")["c2u_pkts"],
        2
    );
    child.output.stdout.extend_from_slice(
        br#"{"stats_final_flush_incomplete":true}
"#,
    );
    assert!(child.completed_stats().is_none());
}
