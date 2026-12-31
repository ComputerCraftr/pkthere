"""Bounded command-runner tests."""

from __future__ import annotations

import _thread
import contextlib
import io
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from verified_tooling.process import process_group

from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandRunner,
    CommandTimeoutError,
    console_output,
    exception_details,
    exception_exit_code,
    report_failure,
    run_with_build_evidence,
)

TEST_COMMAND_TIMEOUT_SECONDS = 0.1
TEST_COMMAND_BOUND_SECONDS = 2.0
TEST_INTERRUPT_DELAY_SECONDS = 0.2
TEST_PROCESS_POLL_SECONDS = 0.02
TEST_PROCESS_START_TIMEOUT_SECONDS = 1.0
TEST_LONG_SLEEP_SECONDS = 30


def fixture_command(scenario: str, *arguments: str) -> list[str]:
    return [
        sys.executable,
        "-B",
        str(Path(__file__).with_name("process_fixture.py")),
        scenario,
        "--sleep",
        str(TEST_LONG_SLEEP_SECONDS),
        *arguments,
    ]


class CommandRunnerTests(unittest.TestCase):
    def test_rejected_start_preserves_previous_log_and_creates_no_empty_log(
        self,
    ) -> None:
        from ci.pkthere_ci.runner import TestRunner

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        previous = root / "previous.log"
        previous.write_bytes(b"prior run")
        fresh = root / "unused" / "new.log"
        for path in (previous, fresh):
            with (
                patch.dict(os.environ, {}, clear=True),
                self.assertRaisesRegex(RuntimeError, "GITHUB_OUTPUT"),
            ):
                TestRunner(path).ci_tool_outputs()
        self.assertEqual(previous.read_bytes(), b"prior run")
        self.assertFalse(fresh.parent.exists())

    def test_new_run_replaces_old_log_only_on_first_record(self) -> None:
        from ci.pkthere_ci.runner import TestRunner

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        log = root / "run.log"
        log.write_bytes(b"stale")
        runner = TestRunner(log)
        self.assertEqual(log.read_bytes(), b"stale")
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(root / "output")}):
            runner.ci_tool_outputs()
            runner.ci_tool_outputs()
        current = log.read_text(encoding="utf-8")
        self.assertNotIn("stale", current)
        self.assertEqual(current.count("Published non-secret CI tool versions"), 2)

    def test_console_output_hides_discovery_inventory(self) -> None:
        result = CommandResult(("cargo",), 0, "test a\ntest b\n", "", 0.1)

        stdout, stderr = console_output("Discover workspace tests", result)

        self.assertNotIn("test a", stdout)
        self.assertIn("retained in the CI log", stdout)
        self.assertEqual(stderr, "")

    def test_console_output_compacts_successful_test_case_lists(self) -> None:
        tests = "\n".join(f"test_case_{index} (...) ... ok" for index in range(20))
        result = CommandResult(
            ("python", "-m", "unittest"),
            0,
            "node output remains visible",
            f"{tests}\nRan 20 tests in 0.1s\n\nOK\n",
            0.1,
        )

        stdout, stderr = console_output("Run tests", result)

        self.assertEqual(stdout, "node output remains visible")
        self.assertNotIn("test_case_0", stderr)
        self.assertIn("Ran 20 tests", stderr)
        self.assertIn("OK", stderr)
        self.assertIn("successful output compacted", stderr)

    def test_console_output_extracts_failure_context_and_bounds_long_lines(
        self,
    ) -> None:
        noise = "\n".join(f"manifest row {index}" for index in range(300))
        long_failure = f"error: {'x' * 3_000}"
        result = CommandResult(
            ("cargo", "test"),
            101,
            f"{noise}\n{long_failure}\nnode diagnostic\n",
            "",
            0.1,
        )

        stdout, _ = console_output("Rust tests", result)

        self.assertNotIn("manifest row 0", stdout)
        self.assertIn("error:", stdout)
        self.assertIn("line truncated in console", stdout)
        self.assertIn("node diagnostic", stdout)
        self.assertIn("full failure output retained", stdout)

    def test_console_output_ignores_failure_words_inside_reality_json(self) -> None:
        evidence = "\n".join(
            f'socket-reality {{"sequence":{index},"message":"connection failed"}}'
            for index in range(100)
        )
        result = CommandResult(
            ("socket-reality",),
            101,
            f"{evidence}\nthread 'reality' panicked at test.rs:1\npolicy mismatch\n",
            "",
            0.1,
        )

        stdout, _ = console_output("Socket reality", result)

        self.assertNotIn('"sequence":0', stdout)
        self.assertIn("panicked at", stdout)
        self.assertIn("policy mismatch", stdout)

    def test_console_output_finds_structured_rust_failure_without_rendering_full_log(
        self,
    ) -> None:
        noise = "\n".join(f"cargo noise {index}" for index in range(100_000))
        marker = (
            'pkthere-test-failure {"schema":1,"event":"forwarder-wait",'
            '"expected":"handshake-reset-drop"}'
        )
        result = CommandResult(("cargo", "test"), 101, f"{noise}\n{marker}\n", "", 0.1)

        stdout, _ = console_output("Rust tests", result)

        self.assertNotIn("cargo noise 0", stdout)
        self.assertIn("handshake-reset-drop", stdout)

    def test_intentional_panics_cannot_hide_the_terminal_rust_failure(self) -> None:
        expected = (
            "test net::sock_mgr::grouped_clear_visibility ... FAILED\n"
            "\nfailures:\n    net::sock_mgr::grouped_clear_visibility\n"
            "test result: FAILED. 640 passed; 1 failed\n"
        )
        intentional = "\n".join(
            f"thread 'negative-{index}' panicked at negative.rs:{index}:1"
            for index in range(100)
        )
        result = CommandResult(
            ("cargo", "test"),
            101,
            f"{intentional}\n{expected}",
            "",
            0.1,
        )

        stdout, _ = console_output("Workspace tests", result)

        self.assertNotIn("negative-0", stdout)
        self.assertIn("grouped_clear_visibility", stdout)
        self.assertIn("test result: FAILED", stdout)

    def test_failure_report_is_annotated_and_added_to_step_summary(self) -> None:
        result = CommandResult(
            ("ruff", "check"),
            1,
            "I001 Import block is un-sorted\n  --> ci/example.py:3:1\n",
            "",
            0.1,
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary:
            summary = Path(temporary) / "summary.md"
            with (
                contextlib.redirect_stdout(output),
                patch.dict(
                    os.environ,
                    {"GITHUB_STEP_SUMMARY": str(summary)},
                ),
            ):
                report_failure("Check Python lint", result)
            summary_text = summary.read_text(encoding="utf-8")

        rendered = output.getvalue()
        self.assertIn("::error title=Check Python lint::I001", rendered)
        self.assertIn("Check Python lint FAILED", rendered)
        self.assertIn("I001 Import block is un-sorted", summary_text)

    def test_child_output_cannot_emit_workflow_commands(self) -> None:
        result = CommandResult(
            ("check",), 1, "error: broken\n::warning::fake\n##[error]fake", "", 0.1
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.dict(os.environ, {}, clear=True):
            report_failure("lint: 10%,phase", result)
        text = output.getvalue()
        self.assertIn("::error title=lint%3A 10%25%2Cphase::", text)
        self.assertNotIn("::warning::", text)
        self.assertNotIn("##[error]", text)
        self.assertIn("fake", text)

    def test_colored_clippy_failure_survives_a_long_tail(self) -> None:
        raw = "\x1b[1m\x1b[91merror\x1b[0m: invalid ownership\n" + "context\n" * 300
        result = CommandResult(("cargo", "clippy"), 101, "", raw, 0.1)
        _, stderr = console_output("Clippy", result)
        self.assertIn("error: invalid ownership", stderr)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.dict(os.environ, {}, clear=True):
            report_failure("Clippy", result)
        self.assertIn(
            "::error title=Clippy::error: invalid ownership", output.getvalue()
        )
        self.assertEqual(result.stderr, raw)

    def test_failure_priority_precedes_stream_preference(self) -> None:
        for stderr, expected in (
            ("error: stderr", "error: stderr"),
            ("thread panicked at line 7", "error: stdout"),
        ):
            result = CommandResult(("check",), 1, "error: stdout", stderr, 0.1)
            output = io.StringIO()
            with (
                contextlib.redirect_stdout(output),
                patch.dict(os.environ, {}, clear=True),
            ):
                report_failure("check", result)
            self.assertEqual(
                output.getvalue().splitlines()[0], f"::error title=check::{expected}"
            )
            self.assertIn(stderr, output.getvalue())
            self.assertIn("error: stdout", output.getvalue())

    def test_deep_command_failure_preserves_order_and_status(self) -> None:
        error: BaseException = subprocess.CalledProcessError(37, ["example"])
        for _ in range(2000):
            error = BaseExceptionGroup[BaseException]("parent", [error])
        self.assertEqual(exception_exit_code(error), 37)
        self.assertEqual(
            exception_details(error), ["CalledProcessError exit=37 command=example"]
        )
        timeout = CommandTimeoutError(CommandResult(("late",), -1, "", "", 3.0), 3.0)
        group = BaseExceptionGroup("suite", [RuntimeError("first"), error, timeout])
        self.assertEqual(exception_exit_code(group), 124)
        self.assertEqual(
            exception_details(group),
            [
                "RuntimeError: first",
                "CalledProcessError exit=37 command=example",
                "CommandTimeoutError deadline=3.000s command=late",
            ],
        )

    def test_exception_detail_bounds_large_file_inventories(self) -> None:
        command = ("ruff", "check", *(f"source-{index}.py" for index in range(100)))
        details = exception_details(subprocess.CalledProcessError(1, command))

        self.assertEqual(len(details), 1)
        self.assertIn("92 more arguments", details[0])
        self.assertNotIn("source-99.py", details[0])

    def test_exception_group_exit_code_preserves_child_failure(self) -> None:
        error = ExceptionGroup(
            "native failures",
            [subprocess.CalledProcessError(101, ("cargo", "test"))],
        )

        self.assertEqual(exception_exit_code(error), 101)

    def test_failed_report_preserves_status_and_raw_streams(self) -> None:
        from ci.pkthere_ci.runner import TestRunner

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        completed = CommandResult(("probe",), 37, "raw\x00text", "error: failed", 0.1)
        for log, summary in ((root, root / "summary"), (root / "log", root)):
            for failure in (None, CommandTimeoutError(completed, 2)):
                with (
                    contextlib.redirect_stdout(io.StringIO()),
                    patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                    patch.object(
                        CommandRunner,
                        "run",
                        return_value=completed,
                        side_effect=failure,
                    ) as execute,
                    self.assertRaises(
                        (CommandTimeoutError, subprocess.CalledProcessError)
                    ) as raised,
                ):
                    TestRunner(log).msrv()
                self.assertEqual(execute.call_count, 1)
                error = raised.exception
                if failure is None:
                    self.assertIsInstance(error, subprocess.CalledProcessError)
                    self.assertEqual(exception_exit_code(error), 37)
                else:
                    self.assertIs(error, failure)
                    self.assertEqual(exception_exit_code(error), 124)
                self.assertIn("Could not write", exception_details(error)[-1])
                if log == root:
                    self.assertIn("error: failed", summary.read_text(encoding="utf-8"))
                if log != root:
                    self.assertIn(completed.stdout, log.read_text(encoding="utf-8"))

    def test_binary_diagnostic_cannot_break_the_summary(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "summary"
        completed = CommandResult(("probe",), 1, "", "error: a\x00b", 0.1)
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(path)}),
        ):
            report_failure("Probe", completed)
        summary = path.read_text(encoding="utf-8")
        self.assertIn("error: a", summary)
        self.assertNotIn("\x00", summary)
        self.assertEqual(completed.stderr, "error: a\x00b")

    def test_group_retirement_failure_is_not_a_timeout(self) -> None:
        unverified = process_group.GroupUnverified("still live")
        with (
            patch.object(process_group, "run_group", side_effect=unverified),
            self.assertRaises(process_group.GroupUnverified) as caught,
        ):
            CommandRunner().run(
                ("probe",),
                timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
                capture_output=True,
            )
        self.assertIs(caught.exception, unverified)

    def test_timeout_preserves_partial_output_and_returns_boundedly(self) -> None:
        runner = CommandRunner()
        with tempfile.TemporaryDirectory() as temporary:
            prefix = Path(temporary) / "probe"
            with self.assertRaises(CommandTimeoutError) as raised:
                run_with_build_evidence(
                    runner,
                    fixture_command("partial"),
                    cwd=Path(temporary),
                    environment=None,
                    evidence_prefix=prefix,
                    timeout_seconds=TEST_COMMAND_TIMEOUT_SECONDS,
                )
            self.assertEqual(
                prefix.with_suffix(".out").read_text(), raised.exception.result.stdout
            )
            self.assertFalse(prefix.with_suffix(".err").exists())
        self.assertIn("before-timeout", raised.exception.result.stdout)
        self.assertLess(
            raised.exception.result.duration_seconds, TEST_COMMAND_BOUND_SECONDS
        )

    @unittest.skipUnless(hasattr(os, "fork"), "POSIX process-group regression")
    def test_timeout_terminates_descendants_that_retain_capture_pipes(self) -> None:
        with self.assertRaises(CommandTimeoutError) as raised:
            CommandRunner().run(
                fixture_command("fork"),
                timeout_seconds=TEST_PROCESS_START_TIMEOUT_SECONDS,
                capture_output=True,
            )

        descendant_line = next(
            line
            for line in raised.exception.result.stdout.splitlines()
            if line.startswith("descendant=")
        )
        descendant_pid = int(descendant_line.removeprefix("descendant="))
        deadline = time.monotonic() + TEST_COMMAND_BOUND_SECONDS
        while time.monotonic() < deadline:
            try:
                os.kill(descendant_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(TEST_PROCESS_POLL_SECONDS)
        else:
            self.fail(f"timed-out descendant {descendant_pid} remained alive")

    @unittest.skipUnless(hasattr(os, "fork"), "POSIX process-group regression")
    def test_timeout_kills_term_ignoring_descendant_with_closed_pipes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "pid"
            # On a regression the temporary directory disappears and releases
            # the fixture. Never signal a numeric PID after its owner was reaped.
            with self.assertRaises(CommandTimeoutError):
                CommandRunner().run(
                    fixture_command(
                        "ignore-parent",
                        "--path",
                        str(marker),
                        "--poll",
                        str(TEST_PROCESS_POLL_SECONDS),
                    ),
                    timeout_seconds=TEST_PROCESS_START_TIMEOUT_SECONDS,
                    capture_output=True,
                )
            pid = int(marker.read_text(encoding="utf-8"))
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_capture_preserves_text_mode_newlines(self) -> None:
        result = CommandRunner().run(
            fixture_command("newlines"),
            timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
            capture_output=True,
        )
        self.assertEqual(result.stdout, "a\nb\nc\n")
        self.assertEqual(result.stderr, "diagnostic:\ufffd\n")

    def test_inherited_streams_keep_explicit_empty_environment(self) -> None:
        command = fixture_command("exit")
        with patch.object(process_group, "run_group", return_value=7) as launch:
            result = CommandRunner().run(
                command,
                timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
                cwd=Path.cwd(),
                env={},
                check=False,
            )
        self.assertEqual(result.argv, tuple(command))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (7, "", ""))
        self.assertEqual(launch.call_count, 1)
        options = launch.call_args.kwargs
        self.assertEqual(options["cwd"], Path.cwd())
        self.assertEqual(options["env"], {})
        self.assertIsNone(options["stdout"])
        self.assertIsNone(options["stderr"])

    def test_termination_does_not_become_an_ordinary_command_failure(self) -> None:
        with (
            patch.object(
                process_group,
                "run_group",
                side_effect=process_group.GroupInterrupted(signal.SIGTERM),
            ),
            self.assertRaises(SystemExit) as stopped,
        ):
            CommandRunner().run(
                [sys.executable, "-V"], timeout_seconds=TEST_COMMAND_BOUND_SECONDS
            )
        self.assertEqual(stopped.exception.code, 128 + signal.SIGTERM)

    def test_nonzero_result_is_returned_when_check_is_disabled(self) -> None:
        result = CommandRunner().run(
            fixture_command("exit"),
            timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
            check=False,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 7)

    def test_interruption_terminates_and_reaps_the_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            pid_path = Path(temporary_directory) / "child.pid"
            timer = threading.Timer(
                TEST_INTERRUPT_DELAY_SECONDS, _thread.interrupt_main
            )
            timer.start()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    CommandRunner().run(
                        fixture_command("write-pid", "--path", str(pid_path)),
                        timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
                        capture_output=True,
                    )
            finally:
                timer.cancel()
                timer.join()

            child_pid = int(pid_path.read_text(encoding="utf-8"))
            deadline = time.monotonic() + TEST_COMMAND_BOUND_SECONDS
            while time.monotonic() < deadline:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(TEST_PROCESS_POLL_SECONDS)
            else:
                self.fail(f"interrupted child {child_pid} remained alive")


if __name__ == "__main__":
    unittest.main()
