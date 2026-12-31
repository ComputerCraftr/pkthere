"""Bounded subprocess execution for repository CI tooling."""

from __future__ import annotations

import html
import os
import re
import signal
import subprocess
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from verified_tooling.process import capture, process_group, reporting

from .timing import COMMAND_TERMINATION_GRACE_SECONDS

MAX_CONSOLE_OUTPUT_CHARACTERS = 12_000
_SUCCESS_SUMMARY_PATTERN = re.compile(
    r"(?m)^[ \t]*(?:All checks passed!|Discovered |Finished |OK(?:$| )|Ran |Success:|running |test result:)[^\r\n]*"
)
_TEST_DETAIL_PATTERN = re.compile(
    r"(?m)^[ \t]*(?:test (?!result:)|test_)[^\r\n]* \.\.\. [^\r\n]*$"
)
_PRIMARY_FAILURE_MARKER_PATTERN = re.compile(
    r"(?im)^(?:"
    r"[ \t]*(?:##\[error\]|error(?::|\[)|failures:|runtimeerror:|"
    r"test result:[ \t]*failed|traceback \(most recent call last\)|"
    r"pkthere-test-failure\b|[A-Z][0-9]{3}\b)[^\r\n]*"
    r"|[^\r\n]+:[0-9]+(?::[0-9]+)?:[ \t]*(?:error|fatal)\b[^\r\n]*"
    r"|[^\r\n]*[ \t]\.\.\.[ \t]+failed[ \t]*"
    r")$"
)
_SECONDARY_FAILURE_MARKER_PATTERN = re.compile(
    r"(?im)^[^\r\n]*(?:panicked at|assertion `|calledprocesserror)[^\r\n]*$"
)


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float


class CommandTimeoutError(RuntimeError):
    def __init__(self, result: CommandResult, timeout_seconds: float) -> None:
        self.result = result
        self.timeout_seconds = timeout_seconds
        super().__init__(
            f"command exceeded {timeout_seconds:.3f}s: {' '.join(result.argv)}\n"
            f"partial stdout:\n{result.stdout}\npartial stderr:\n{result.stderr}"
        )


class CommandRunner:
    def run(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        capture_output: bool = False,
        windows_restricted: bool = False,
    ) -> CommandResult:
        if windows_restricted:
            from .windows_restricted import run_restricted_windows

            return run_restricted_windows(
                command,
                timeout_seconds=timeout_seconds,
                cwd=cwd,
                env=env,
                check=check,
                capture_output=capture_output,
            )
        argv = tuple(command)
        try:
            text = capture.run_text(
                argv,
                cwd=cwd,
                env=env,
                timeout=timeout_seconds,
                cleanup_seconds=COMMAND_TERMINATION_GRACE_SECONDS,
                capture_output=capture_output,
            )
        except process_group.GroupInterrupted as interrupted:
            if interrupted.signum == signal.SIGINT:
                raise KeyboardInterrupt from interrupted
            raise SystemExit(128 + interrupted.signum) from interrupted
        except capture.CaptureTimeout as timeout:
            result = CommandResult(
                argv, -1, timeout.stdout or "", timeout.stderr or "", timeout.duration
            )
            raise CommandTimeoutError(result, timeout_seconds) from timeout
        result = CommandResult(
            argv, text.returncode, text.stdout or "", text.stderr or "", text.duration
        )
        if check and result.returncode != 0:
            raise subprocess.CalledProcessError(
                result.returncode,
                result.argv,
                output=result.stdout,
                stderr=result.stderr,
            )
        return result


def run_with_build_evidence(
    runner: CommandRunner,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str] | None,
    timeout_seconds: float,
    evidence_prefix: Path | None,
) -> CommandResult:
    """Record build diagnostics before the caller interprets status or Cargo JSON."""

    def record(result: CommandResult) -> None:
        if evidence_prefix is None:
            return
        for suffix, text in ((".out", result.stdout), (".err", result.stderr)):
            path = evidence_prefix.with_suffix(suffix)
            if text:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            else:
                path.unlink(missing_ok=True)

    try:
        completed = runner.run(
            command,
            timeout_seconds=timeout_seconds,
            cwd=cwd,
            env=environment,
            check=False,
            capture_output=True,
        )
    except CommandTimeoutError as error:
        try:
            record(error.result)
        except OSError as failure:
            error.add_note(f"Could not record build evidence: {failure}")
        raise
    record(completed)
    return completed


def console_output(label: str, completed: CommandResult) -> tuple[str, str]:
    if completed.returncode == 0:
        if label.startswith("Discover "):
            return ("[discovery output retained in the CI log]\n", "")
        return (
            _bounded_success_output(completed.stdout),
            _bounded_success_output(completed.stderr),
        )
    stdout, stderr, _ = _failure_output(completed)
    return stdout, stderr


def _failure_leaves(error: BaseException) -> Iterator[BaseException]:
    pending = [error]
    while pending:
        current = pending.pop()
        if isinstance(current, BaseExceptionGroup):
            group = cast(BaseExceptionGroup[BaseException], current)
            pending.extend(reversed(group.exceptions))
        else:
            yield current


def exception_details(error: BaseException) -> list[str]:
    details: list[str] = []
    for leaf in _failure_leaves(error):
        details.append(_failure_detail(leaf))
        for note in getattr(leaf, "__notes__", ()):
            if isinstance(note, str) and note.startswith("Could not write "):
                details.append(ascii(note[:256])[1:-1])
    return details


def _failure_detail(error: BaseException) -> str:
    if isinstance(error, subprocess.CalledProcessError):
        command = _bounded_command(tuple(str(argument) for argument in error.cmd))
        return f"CalledProcessError exit={error.returncode} command={command}"
    if isinstance(error, CommandTimeoutError):
        command = _bounded_command(error.result.argv)
        return f"CommandTimeoutError deadline={error.timeout_seconds:.3f}s command={command}"
    return f"{type(error).__name__}: {error}"


def exception_exit_code(error: BaseException) -> int:
    return max((_failure_code(leaf) for leaf in _failure_leaves(error)), default=1)


def _failure_code(error: BaseException) -> int:
    if isinstance(error, subprocess.CalledProcessError):
        return error.returncode if error.returncode > 0 else 1
    if isinstance(error, CommandTimeoutError):
        return 124
    return 1


def _bounded_success_output(output: str) -> str:
    test_detail_count = sum(
        1 for _ in zip(_TEST_DETAIL_PATTERN.finditer(output), range(5), strict=False)
    )
    if len(output) <= MAX_CONSOLE_OUTPUT_CHARACTERS and test_detail_count < 5:
        return output
    summaries = reporting.success_summaries(output, _SUCCESS_SUMMARY_PATTERN)
    rendered = "\n".join(summaries)
    suffix = "\n[successful output compacted; full output retained in the CI log]\n"
    return f"{rendered}\n{suffix}" if rendered else suffix


def _failure_output(completed: CommandResult) -> tuple[str, str, str]:
    markers = (_PRIMARY_FAILURE_MARKER_PATTERN, _SECONDARY_FAILURE_MARKER_PATTERN)
    stderr = reporting.failure_context(completed.stderr, markers)
    stdout = reporting.failure_context(completed.stdout, markers)
    headline = f"command exited with status {completed.returncode}"
    for priority in range(len(markers)):
        for stream in (stderr, stdout):
            if stream.priority == priority and stream.headline:
                return _render(stdout), _render(stderr), stream.headline
    return _render(stdout), _render(stderr), headline


def _render(selection: reporting.ConsoleSelection) -> str:
    if not selection.lines:
        return ""
    return (
        "\n".join(selection.lines) + "\n[full failure output retained in the CI log]\n"
    )


def record_failure(
    label: str,
    completed: CommandResult,
    error: BaseException,
    record: Callable[[str, CommandResult], None],
) -> None:
    """Keep the original failure even if either diagnostic sink is unavailable."""
    for sink, write in (("CI log", record), ("failure report", report_failure)):
        try:
            write(label, completed)
        except (OSError, ValueError) as failure:
            error.add_note(f"Could not write {sink}: {type(failure).__name__}")


def report_failure(label: str, completed: CommandResult) -> None:
    console_stdout, console_stderr, headline = _failure_output(completed)
    excerpt = (console_stdout + console_stderr).strip()
    reporting.error(label, headline)
    reporting.excerpt(f"=== {label} FAILED (exit {completed.returncode}) ===")
    reporting.excerpt(excerpt)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        summary = (
            f"### Failed: {html.escape(label)}\n\n"
            f"Exit code: `{completed.returncode}`\n\n"
            f"<pre>{html.escape(excerpt or headline)}</pre>\n\n"
        )
        for line in summary.splitlines():
            reporting.append_action_file("GITHUB_STEP_SUMMARY", line)


def _bounded_command(arguments: tuple[str, ...]) -> str:
    maximum_arguments = 10
    if len(arguments) <= maximum_arguments:
        return " ".join(arguments)
    shown = " ".join(arguments[:maximum_arguments])
    return f"{shown} … ({len(arguments) - maximum_arguments} more arguments)"
