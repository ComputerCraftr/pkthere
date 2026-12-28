"""Bounded subprocess execution for repository CI tooling."""

from __future__ import annotations

import html
import os
import re
import signal
import subprocess
import sys
import time
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from ci.pkthere_ci.timing import COMMAND_TERMINATION_GRACE_SECONDS
from verified_tooling.process.python_process import Popen

WINDOWS_PROCESS_HOST = os.name == "nt"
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
    process_id: int | None = None
    process_start_ticks: int | None = None


class CommandTimeoutError(RuntimeError):
    def __init__(self, result: CommandResult, timeout_seconds: float) -> None:
        self.result = result
        self.timeout_seconds = timeout_seconds
        super().__init__(
            f"command exceeded {timeout_seconds:.3f}s: {' '.join(result.argv)}\n"
            f"partial stdout:\n{result.stdout}\npartial stderr:\n{result.stderr}"
        )


class ObservedCalledProcessError(subprocess.CalledProcessError):
    def __init__(self, result: CommandResult) -> None:
        self.result = result
        super().__init__(
            result.returncode,
            result.argv,
            output=result.stdout,
            stderr=result.stderr,
        )


from ci.pkthere_ci.windows_restricted import run_restricted_windows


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
        output_errors: Literal["strict", "surrogateescape"] = "strict",
    ) -> CommandResult:
        if windows_restricted:
            if output_errors != "strict":
                raise ValueError(
                    "restricted execution does not transport binary Git paths"
                )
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
        creation_flags = (
            int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            if WINDOWS_PROCESS_HOST
            else 0
        )
        process = Popen(
            argv,
            cwd=cwd,
            env=env,
            # Git's NUL protocol must preserve CR/LF inside binary paths too;
            # text-mode universal-newline conversion would silently alter them.
            text=output_errors == "strict",
            encoding="utf-8" if output_errors == "strict" else None,
            errors=output_errors if output_errors == "strict" else None,
            stdout=subprocess.PIPE if capture_output else None,
            stderr=subprocess.PIPE if capture_output else None,
            start_new_session=not WINDOWS_PROCESS_HOST,
            creationflags=creation_flags,
        )
        try:
            process_start_ticks = linux_process_start_ticks(process.pid)
        except BaseException:
            self._stop_and_reap(process)
            raise
        try:
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as timeout:
            timeout_stdout, timeout_stderr = self._stop_and_reap(process)
            partial_stdout = _text(timeout.stdout, errors=output_errors)
            partial_stderr = _text(timeout.stderr, errors=output_errors)
            partial_stdout = _merge_output(
                partial_stdout, _text(timeout_stdout, errors=output_errors)
            )
            partial_stderr = _merge_output(
                partial_stderr, _text(timeout_stderr, errors=output_errors)
            )
            returncode = process.poll()
            result = CommandResult(
                argv=argv,
                returncode=returncode if returncode is not None else -1,
                stdout=partial_stdout,
                stderr=partial_stderr,
                duration_seconds=time.monotonic() - started,
                process_id=process.pid,
                process_start_ticks=process_start_ticks,
            )
            raise CommandTimeoutError(result, timeout_seconds) from timeout
        except BaseException:
            self._stop_and_reap(process)
            raise

        result = CommandResult(
            argv=argv,
            returncode=process.returncode,
            stdout=_text(stdout, errors=output_errors),
            stderr=_text(stderr, errors=output_errors),
            duration_seconds=time.monotonic() - started,
            process_id=process.pid,
            process_start_ticks=process_start_ticks,
        )
        if check and result.returncode != 0:
            raise ObservedCalledProcessError(result)
        return result

    def _stop_and_reap(
        self, process: subprocess.Popen[str] | subprocess.Popen[bytes]
    ) -> tuple[str | bytes | None, str | bytes | None]:
        self._terminate_process_tree(process)
        try:
            return process.communicate(timeout=COMMAND_TERMINATION_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            self._kill_process_tree(process)
            try:
                return process.communicate(timeout=COMMAND_TERMINATION_GRACE_SECONDS)
            except subprocess.TimeoutExpired as forced_timeout:
                return forced_timeout.stdout, forced_timeout.stderr

    @staticmethod
    def _terminate_process_tree(
        process: subprocess.Popen[str] | subprocess.Popen[bytes],
    ) -> None:
        if WINDOWS_PROCESS_HOST:
            process.kill()
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return

    @staticmethod
    def _kill_process_tree(
        process: subprocess.Popen[str] | subprocess.Popen[bytes],
    ) -> None:
        if WINDOWS_PROCESS_HOST:
            process.kill()
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return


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
    return [_failure_detail(leaf) for leaf in _failure_leaves(error)]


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


def _failure_excerpt(output: str) -> str:
    if not output:
        return output
    # Cargo can color individual tokens, including the error prefix. Strip
    # SGR only for console selection and keep the captured output untouched.
    output = re.sub(r"\x1b\[[0-9;]*m", "", output)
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
    for pattern in (
        _PRIMARY_FAILURE_MARKER_PATTERN,
        _SECONDARY_FAILURE_MARKER_PATTERN,
    ):
        for output in (completed.stderr, completed.stdout):
            if match := pattern.search(output):
                return _bounded_console_line(match.group(0).strip())
    return f"command exited with status {completed.returncode}"


def report_failure(label: str, completed: CommandResult) -> None:
    console_stdout, console_stderr = console_output(label, completed)
    excerpt = f"{console_stdout}{console_stderr}".strip()
    headline = failure_headline(completed)
    title = _github_command_property(label)
    message = _github_command_message(headline)
    print(f"::error title={title}::{message}", file=sys.stdout, flush=True)
    print(
        f"=== {label} FAILED (exit {completed.returncode}) ===",
        file=sys.stdout,
    )
    if excerpt:
        print(excerpt, file=sys.stdout)
    sys.stdout.flush()
    summary_name = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_name is None:
        return
    with Path(summary_name).open("a", encoding="utf-8") as summary:
        summary.write(
            f"### Failed: {html.escape(label)}\n\n"
            f"Exit code: `{completed.returncode}`\n\n"
            f"<pre>{html.escape(excerpt or headline)}</pre>\n\n"
        )


def run_ci_command(
    runner: CommandRunner,
    label: str,
    command: tuple[str, ...],
    *,
    log_file: Path,
    root: Path,
    platform_environment: Mapping[str, str],
    timeout_seconds: float,
    environment_overrides: Mapping[str, str] | None = None,
    environment: Mapping[str, str] | None = None,
    windows_restricted: bool = False,
) -> CommandResult:
    if environment is not None and environment_overrides is not None:
        raise ValueError("use either a complete environment or environment overrides")
    command_environment = (
        os.environ.copy() if environment is None else dict(environment)
    )
    command_environment.update(platform_environment)
    if environment_overrides is not None:
        command_environment.update(environment_overrides)
    print(f"::group::{label}", flush=True)
    try:
        completed = runner.run(
            command,
            timeout_seconds=timeout_seconds,
            cwd=root,
            env=command_environment,
            check=False,
            capture_output=True,
            windows_restricted=windows_restricted,
        )
    except CommandTimeoutError as error:
        record_ci_command(log_file, label, error.result)
        print("::endgroup::", flush=True)
        report_failure(label, error.result)
        raise
    except BaseException:
        print("::endgroup::", flush=True)
        raise
    record_ci_command(log_file, label, completed)
    print("::endgroup::", flush=True)
    if completed.returncode != 0:
        report_failure(label, completed)
        raise subprocess.CalledProcessError(
            completed.returncode,
            completed.argv,
            output=completed.stdout,
            stderr=completed.stderr,
        )
    return completed


def record_ci_command(log_file: Path, label: str, completed: CommandResult) -> None:
    rendered = (
        f"\n=== {label} ===\n"
        f"command: {' '.join(completed.argv)}\n"
        f"exit: {completed.returncode}\n"
        f"duration_seconds: {completed.duration_seconds:.3f}\n"
        f"--- stdout ---\n{completed.stdout}"
        f"--- stderr ---\n{completed.stderr}"
    )
    with log_file.open("a", encoding="utf-8") as stream:
        stream.write(rendered)
    if completed.returncode != 0:
        return
    console_stdout, console_stderr = console_output(label, completed)
    sys.stdout.write(console_stdout)
    sys.stderr.write(console_stderr)
    sys.stdout.flush()
    sys.stderr.flush()


def _bounded_command(arguments: tuple[str, ...]) -> str:
    maximum_arguments = 10
    if len(arguments) <= maximum_arguments:
        return " ".join(arguments)
    shown = " ".join(arguments[:maximum_arguments])
    return f"{shown} … ({len(arguments) - maximum_arguments} more arguments)"


def _github_command_message(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _github_command_property(value: str) -> str:
    return _github_command_message(value).replace(":", "%3A").replace(",", "%2C")


def _text(value: str | bytes | None, *, errors: str = "replace") -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors=errors)
    return value


def linux_process_start_ticks(
    process_id: int, thread_id: int | None = None
) -> int | None:
    """Capture Linux's non-reused process start identity at Popen publication."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        stat_path = (
            Path(f"/proc/{process_id}/stat")
            if thread_id is None
            else Path(f"/proc/{process_id}/task/{thread_id}/stat")
        )
        raw = stat_path.read_text(encoding="ascii").strip()
    except OSError:
        return None
    closing = raw.rfind(")")
    fields = raw[closing + 2 :].split() if closing > 1 else []
    if len(fields) < 20:
        raise RuntimeError("launched process exposed malformed Linux start identity")
    return int(fields[19])


def _merge_output(initial: str, final: str) -> str:
    if final.startswith(initial):
        return final
    if initial.startswith(final):
        return initial
    return initial + final
