"""Bounded subprocess execution for repository CI tooling."""

from __future__ import annotations

import html
import os
import re
import signal
import subprocess
import tempfile
import time
from collections import deque
from contextlib import ExitStack
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

from verified_tooling.process import process_group, reporting

from .timing import COMMAND_TERMINATION_GRACE_SECONDS

MAX_CONSOLE_OUTPUT_CHARACTERS = 12_000
MAX_FAILURE_CONTEXT_LINES = 160
MAX_FAILURE_MARKERS = 40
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
        started = time.monotonic()
        with ExitStack() as stack:
            stdout_file = (
                stack.enter_context(tempfile.TemporaryFile())
                if capture_output
                else None
            )
            stderr_file = (
                stack.enter_context(tempfile.TemporaryFile())
                if capture_output
                else None
            )

            def output(file: BinaryIO | None) -> str:
                if file is None:
                    return ""
                file.seek(0)
                return (
                    file.read()
                    .decode("utf-8", errors="replace")
                    .replace("\r\n", "\n")
                    .replace("\r", "\n")
                )

            try:
                returncode = process_group.run_group(
                    argv,
                    cwd=cwd,
                    env=env,
                    timeout=timeout_seconds,
                    cleanup_seconds=COMMAND_TERMINATION_GRACE_SECONDS,
                    stdout=stdout_file.fileno() if stdout_file else None,
                    stderr=stderr_file.fileno() if stderr_file else None,
                )
            except process_group.GroupInterrupted as interrupted:
                if interrupted.signum == signal.SIGINT:
                    raise KeyboardInterrupt from interrupted
                raise SystemExit(128 + interrupted.signum) from interrupted
            except TimeoutError as timeout:
                result = CommandResult(
                    argv,
                    -1,
                    output(stdout_file),
                    output(stderr_file),
                    time.monotonic() - started,
                )
                raise CommandTimeoutError(result, timeout_seconds) from timeout
            result = CommandResult(
                argv,
                returncode,
                output(stdout_file),
                output(stderr_file),
                time.monotonic() - started,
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
    return (
        _failure_excerpt(completed.stdout),
        _failure_excerpt(completed.stderr),
    )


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
                details.append(_bounded_console_line(ascii(note)[1:-1]))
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
    summaries = deque(
        (match.group(0).strip() for match in _SUCCESS_SUMMARY_PATTERN.finditer(output)),
        maxlen=20,
    )
    rendered = "\n".join(summaries)
    suffix = "\n[successful output compacted; full output retained in the CI log]\n"
    return f"{rendered}\n{suffix}" if rendered else suffix


def _diagnostic_text(output: str) -> str:
    # Cargo can color individual tokens. Preserve the original stream in the log.
    return re.sub(r"\x1b\[[0-9;]*m", "", output)


def _failure_excerpt(output: str) -> str:
    output = _diagnostic_text(output)
    if not output:
        return output
    matches = list(
        zip(
            _PRIMARY_FAILURE_MARKER_PATTERN.finditer(output),
            range(MAX_FAILURE_MARKERS),
            strict=False,
        )
    )
    if not matches:
        matches = list(
            zip(
                _SECONDARY_FAILURE_MARKER_PATTERN.finditer(output),
                range(MAX_FAILURE_MARKERS),
                strict=False,
            )
        )
    ranges = [
        _line_context_range(output, match.start(), match.end(), before=6, after=8)
        for match, _ in matches
    ]
    if not ranges:
        ranges = [(_tail_start(output, 40), len(output))]
    rendered_lines: list[str] = []
    for start, end in _merge_ranges(ranges):
        for line in output[start:end].splitlines():
            rendered_lines.append(_bounded_console_line(line))
            if len(rendered_lines) == MAX_FAILURE_CONTEXT_LINES:
                break
        if len(rendered_lines) == MAX_FAILURE_CONTEXT_LINES:
            break
    rendered = "\n".join(rendered_lines)
    return f"{rendered}\n[full failure output retained in the CI log]\n"


def _line_context_range(
    output: str,
    match_start: int,
    match_end: int,
    *,
    before: int,
    after: int,
) -> tuple[int, int]:
    start = match_start
    for _ in range(before + 1):
        previous = output.rfind("\n", 0, max(0, start - 1))
        if previous < 0:
            start = 0
            break
        start = previous + 1
    end = match_end
    for _ in range(after + 1):
        following = output.find("\n", end)
        if following < 0:
            end = len(output)
            break
        end = following + 1
    return start, end


def _tail_start(output: str, lines: int) -> int:
    start = len(output)
    for _ in range(lines):
        previous = output.rfind("\n", 0, max(0, start - 1))
        if previous < 0:
            return 0
        start = previous + 1
    return start


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _bounded_console_line(line: str) -> str:
    if len(line) <= 2_000:
        return line
    return f"{line[:2_000]}… [line truncated in console]"


def failure_headline(completed: CommandResult) -> str:
    streams = (_diagnostic_text(completed.stderr), _diagnostic_text(completed.stdout))
    for pattern in (
        _PRIMARY_FAILURE_MARKER_PATTERN,
        _SECONDARY_FAILURE_MARKER_PATTERN,
    ):
        for output in streams:
            if match := pattern.search(output):
                return _bounded_console_line(match.group(0).strip())
    return f"command exited with status {completed.returncode}"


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
    console_stdout, console_stderr = console_output(label, completed)
    excerpt = "".join((console_stdout, console_stderr)).strip()
    excerpt = excerpt.replace("\x00", "\ufffd")
    headline = failure_headline(completed).replace("\x00", "\ufffd")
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
