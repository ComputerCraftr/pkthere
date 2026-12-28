"""Bounded command-runner tests."""

from __future__ import annotations

import _thread
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandRunner,
    CommandTimeoutError,
    ObservedCalledProcessError,
    console_output,
    exception_details,
    exception_exit_code,
    report_failure,
)
from verified_tooling.process.python_process import set_process_observer

TEST_COMMAND_TIMEOUT_SECONDS = 0.1
TEST_COMMAND_BOUND_SECONDS = 2.0
TEST_INTERRUPT_DELAY_SECONDS = 0.2
TEST_PROCESS_POLL_SECONDS = 0.02
TEST_PROCESS_START_TIMEOUT_SECONDS = 1.0
TEST_LONG_SLEEP_SECONDS = 30


class ChildObserver:
    def __init__(self) -> None:
        self.started = False
        self.child: subprocess.Popen[str] | None = None

    def begin_process(self, compatible: bool) -> None:
        self.started = True

    def finish_process(self, fd: int | None, child: object | None) -> None:
        assert isinstance(child, subprocess.Popen)
        self.child = child


def test_shared_process_observer_and_environment_are_used() -> None:
    observer = ChildObserver()
    previous = set_process_observer(observer)
    try:
        result = CommandRunner().run(
            (
                sys.executable,
                "-c",
                "import os; print(os.environ['PYTHONDONTWRITEBYTECODE'])",
            ),
            timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
            env={},
            capture_output=True,
        )
    finally:
        set_process_observer(previous)
    assert observer.started
    assert observer.child is not None
    assert result.stdout.strip() == "1"


def test_isolated_pytest_does_not_write_shared_module_bytecode(tmp_path: Path) -> None:
    tooling = tmp_path / "verified_tooling/process"
    tooling.mkdir(parents=True)
    original = (
        Path(__file__).resolve().parents[2]
        / "verified_tooling/process/python_process.py"
    )
    (tooling / "python_process.py").write_bytes(original.read_bytes())
    (tmp_path / "test_shared.py").write_text(
        "from verified_tooling.process.python_process import python_argv\n"
        "def test_shared():\n    assert python_argv('source', 'x')[-1] == 'x'\n",
        encoding="utf-8",
    )
    result = CommandRunner().run(
        (
            sys.executable,
            "-I",
            "-B",
            "-m",
            "pytest",
            "-q",
            "test_shared.py",
            "-p",
            "no:cacheprovider",
        ),
        cwd=tmp_path,
        timeout_seconds=TEST_COMMAND_BOUND_SECONDS * 5,
        capture_output=True,
    )
    assert "1 passed" in result.stdout
    assert not list(tmp_path.rglob("__pycache__"))


def test_binary_git_output_round_trips_without_loss() -> None:
    result = CommandRunner().run(
        (
            sys.executable,
            "-c",
            "import os; os.write(1, b'notes/\\xff.bin\\x00src/cr\\r\\nlf.rs\\x00')",
        ),
        timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
        capture_output=True,
        output_errors="surrogateescape",
    )
    assert (
        result.stdout.encode("utf-8", errors="surrogateescape")
        == b"notes/\xff.bin\0src/cr\r\nlf.rs\0"
    )


def test_console_output_hides_discovery_inventory() -> None:
    result = CommandResult(("cargo",), 0, "test a\ntest b\n", "", 0.1)
    stdout, stderr = console_output("Discover workspace tests", result)
    assert "test a" not in stdout
    assert "retained in the CI log" in stdout
    assert stderr == ""


def test_console_output_compacts_successful_test_case_lists() -> None:
    tests = "\n".join(f"test_case_{index} (...) ... ok" for index in range(20))
    result = CommandResult(
        ("python", "-m", "unittest"),
        0,
        "node output remains visible",
        f"{tests}\nRan 20 tests in 0.1s\n\nOK\n",
        0.1,
    )
    stdout, stderr = console_output("Run tests", result)
    assert stdout == "node output remains visible"
    assert "test_case_0" not in stderr
    assert "Ran 20 tests" in stderr
    assert "OK" in stderr
    assert "successful output compacted" in stderr


def test_console_output_extracts_failure_context_and_bounds_long_lines() -> None:
    noise = "\n".join(f"manifest row {index}" for index in range(300))
    long_failure = f"error: {'x' * 3000}"
    result = CommandResult(
        ("cargo", "test"), 101, f"{noise}\n{long_failure}\nnode diagnostic\n", "", 0.1
    )
    stdout, _ = console_output("Rust tests", result)
    assert "manifest row 0" not in stdout
    assert "error:" in stdout
    assert "line truncated in console" in stdout
    assert "node diagnostic" in stdout
    assert "full failure output retained" in stdout


def test_console_output_ignores_failure_words_inside_reality_json() -> None:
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
    assert '"sequence":0' not in stdout
    assert "panicked at" in stdout
    assert "policy mismatch" in stdout


def test_console_output_finds_structured_rust_failure_without_rendering_full_log() -> (
    None
):
    noise = "\n".join(f"cargo noise {index}" for index in range(100000))
    marker = 'pkthere-test-failure {"schema":1,"event":"forwarder-wait","expected":"handshake-reset-drop"}'
    result = CommandResult(("cargo", "test"), 101, f"{noise}\n{marker}\n", "", 0.1)
    stdout, _ = console_output("Rust tests", result)
    assert "cargo noise 0" not in stdout
    assert "handshake-reset-drop" in stdout


def test_intentional_panics_cannot_hide_the_terminal_rust_failure() -> None:
    expected = "test net::sock_mgr::grouped_clear_visibility ... FAILED\n\nfailures:\n    net::sock_mgr::grouped_clear_visibility\ntest result: FAILED. 640 passed; 1 failed\n"
    intentional = "\n".join(
        f"thread 'negative-{index}' panicked at negative.rs:{index}:1"
        for index in range(100)
    )
    result = CommandResult(
        ("cargo", "test"), 101, f"{intentional}\n{expected}", "", 0.1
    )
    stdout, _ = console_output("Workspace tests", result)
    assert "negative-0" not in stdout
    assert "grouped_clear_visibility" in stdout
    assert "test result: FAILED" in stdout


def test_failure_report_is_annotated_and_added_to_step_summary() -> None:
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
            patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
        ):
            report_failure("Check Python lint", result)
        summary_text = summary.read_text(encoding="utf-8")
    rendered = output.getvalue()
    assert "::error title=Check Python lint::I001" in rendered
    assert "Check Python lint FAILED" in rendered
    assert "I001 Import block is un-sorted" in summary_text


def test_exception_detail_bounds_large_file_inventories() -> None:
    command = ("ruff", "check", *(f"source-{index}.py" for index in range(100)))
    details = exception_details(subprocess.CalledProcessError(1, command))
    assert len(details) == 1
    assert "92 more arguments" in details[0]
    assert "source-99.py" not in details[0]


def test_exception_group_exit_code_preserves_child_failure() -> None:
    error = ExceptionGroup(
        "native failures", [subprocess.CalledProcessError(101, ("cargo", "test"))]
    )
    assert exception_exit_code(error) == 101


def test_nested_base_exception_group_preserves_details_and_exit_code() -> None:
    error = BaseExceptionGroup(
        "outer",
        [
            KeyboardInterrupt(),
            ExceptionGroup(
                "inner", [subprocess.CalledProcessError(23, ("cargo", "test"))]
            ),
        ],
    )
    assert exception_exit_code(error) == 23
    details = exception_details(error)
    assert len(details) == 2
    assert details[0].startswith("KeyboardInterrupt:")
    assert details[1] == "CalledProcessError exit=23 command=cargo test"


def test_timeout_preserves_partial_output_and_returns_boundedly() -> None:
    runner = CommandRunner()
    with pytest.raises(CommandTimeoutError) as raised:
        runner.run(
            [
                sys.executable,
                "-c",
                f"import time; print('before-timeout', flush=True); time.sleep({TEST_LONG_SLEEP_SECONDS})",
            ],
            # Allow the interpreter to start even while the native suite is
            # saturating the host; this case certifies post-start pipe
            # preservation, not process-start latency.
            timeout_seconds=TEST_PROCESS_START_TIMEOUT_SECONDS,
            capture_output=True,
        )
    assert "before-timeout" in raised.value.result.stdout
    assert raised.value.result.duration_seconds < TEST_COMMAND_BOUND_SECONDS


@pytest.mark.parametrize(
    "failure",
    [RuntimeError("invalid identity"), subprocess.TimeoutExpired("identity", 1)],
)
def test_process_identity_failure_terminates_started_child(failure: Exception) -> None:
    observer = ChildObserver()
    previous = set_process_observer(observer)
    try:
        with (
            patch(
                "ci.pkthere_ci.command_runner.linux_process_start_ticks",
                side_effect=failure,
            ),
            pytest.raises(type(failure)) as raised,
        ):
            CommandRunner().run(
                [
                    sys.executable,
                    "-c",
                    f"import time; time.sleep({TEST_LONG_SLEEP_SECONDS})",
                ],
                timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
                capture_output=True,
            )
    finally:
        set_process_observer(previous)
    assert raised.value is failure
    assert observer.child is not None
    assert observer.child.poll() is not None


def test_timeout_with_invalid_utf8_still_terminates_started_child() -> None:
    observer = ChildObserver()
    previous = set_process_observer(observer)
    try:
        with pytest.raises(UnicodeDecodeError):
            CommandRunner().run(
                [
                    sys.executable,
                    "-c",
                    f"import os,time; os.write(1, b'\\xff'); time.sleep({TEST_LONG_SLEEP_SECONDS})",
                ],
                timeout_seconds=TEST_PROCESS_START_TIMEOUT_SECONDS,
                capture_output=True,
            )
    finally:
        set_process_observer(previous)
    assert observer.child is not None
    assert observer.child.poll() is not None


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX process-group regression")
def test_timeout_terminates_descendants_that_retain_capture_pipes() -> None:
    script = f"import os,time; child=os.fork(); print(f'descendant={{child}}', flush=True) if child else None; time.sleep({TEST_LONG_SLEEP_SECONDS})"
    with pytest.raises(CommandTimeoutError) as raised:
        CommandRunner().run(
            [sys.executable, "-c", script],
            timeout_seconds=TEST_PROCESS_START_TIMEOUT_SECONDS,
            capture_output=True,
        )
    descendant_line = next(
        line
        for line in raised.value.result.stdout.splitlines()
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
        pytest.fail(f"timed-out descendant {descendant_pid} remained alive")


def test_nonzero_result_is_returned_when_check_is_disabled() -> None:
    result = CommandRunner().run(
        [sys.executable, "-c", "raise SystemExit(7)"],
        timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
        check=False,
        capture_output=True,
    )
    assert result.returncode == 7


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux PID identity")
def test_command_result_binds_linux_process_start_identity_on_success_and_failure() -> (
    None
):
    success = CommandRunner().run(
        [sys.executable, "-c", "pass"],
        timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
        capture_output=True,
    )
    assert success.process_id is not None
    assert success.process_start_ticks is not None
    with pytest.raises(ObservedCalledProcessError) as raised:
        CommandRunner().run(
            [sys.executable, "-c", "raise SystemExit(7)"],
            timeout_seconds=TEST_COMMAND_BOUND_SECONDS,
            capture_output=True,
        )
    assert raised.value.result.process_id is not None
    assert raised.value.result.process_start_ticks is not None


def test_interruption_terminates_and_reaps_the_process_group() -> None:
    with tempfile.TemporaryDirectory() as temporary_directory:
        pid_path = Path(temporary_directory) / "child.pid"
        timer = threading.Timer(TEST_INTERRUPT_DELAY_SECONDS, _thread.interrupt_main)
        timer.start()
        try:
            with pytest.raises(KeyboardInterrupt):
                CommandRunner().run(
                    [
                        sys.executable,
                        "-c",
                        f"import os,time,pathlib; pathlib.Path({str(pid_path)!r}).write_text(str(os.getpid())); time.sleep({TEST_LONG_SLEEP_SECONDS})",
                    ],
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
            pytest.fail(f"interrupted child {child_pid} remained alive")


def test_colored_clippy_error_precedes_long_diagnostic_tail() -> None:
    raw = "\x1b[1m\x1b[91merror\x1b[0m: invalid ownership\n" + "context\n" * 300
    result = CommandResult(("cargo", "clippy"), 101, "", raw, 0.1)
    stdout, stderr = console_output("Clippy", result)
    assert "error: invalid ownership" in stdout + stderr
    assert result.stderr == raw


def test_deep_command_failure_preserves_exit_code_without_recursion() -> None:
    error: BaseException = subprocess.CalledProcessError(37, ["example"])
    for _ in range(2000):
        error = BaseExceptionGroup[BaseException]("parent", (error,))
    assert exception_exit_code(error) == 37
    assert exception_details(error) == ["CalledProcessError exit=37 command=example"]
