"""Cargo JSON artifact discovery for CI and portable artifact staging."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import cast

from ci.pkthere_ci.command_runner import CommandRunner
from ci.pkthere_ci.timing import ARTIFACT_BUILD_TIMEOUT_SECONDS

_RUSTUP_TOOLCHAIN_STATUS = re.compile(
    r"\s*(?:stable|beta|nightly)(?:-[A-Za-z0-9_.-]+)?\s+"
    r"(?:installed|unchanged|updated)\s+-\s+.+"
)


def cargo_executables(
    arguments: Sequence[str],
    target_names: set[str],
    *,
    root: Path,
    runner: CommandRunner,
    environment: Mapping[str, str] | None = None,
    cargo_command: Sequence[str] = ("cargo",),
    evidence_prefix: Path | None = None,
    container_target_dir: Path | None = None,
) -> dict[str, Path]:
    if "--locked" not in arguments:
        raise ValueError("portable and CI Cargo invocations must use --locked")
    if not cargo_command:
        raise ValueError("Cargo command must not be empty")
    command = [
        *cargo_command,
        *arguments,
        "--message-format=json-render-diagnostics",
    ]
    completed = runner.run(
        command,
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
        cwd=root,
        env=environment,
        check=False,
        capture_output=True,
    )
    if evidence_prefix is not None:
        evidence_prefix.parent.mkdir(parents=True, exist_ok=True)
        evidence_prefix.with_suffix(".out").write_text(
            completed.stdout, encoding="utf-8"
        )
        evidence_prefix.with_suffix(".err").write_text(
            completed.stderr, encoding="utf-8"
        )
    sys.stderr.write(completed.stderr)
    if "Falling back to `cargo` on the host." in (completed.stdout + completed.stderr):
        raise RuntimeError(
            "Cross refused container execution and attempted host Cargo; "
            f"command was {' '.join(command)}"
        )
    try:
        messages = cargo_messages(
            completed.stdout,
            allow_rustup_status=Path(cargo_command[0]).name == "cross",
        )
    except ValueError as error:
        raise RuntimeError(
            f"{' '.join(command)} emitted invalid Cargo JSON: {error}"
        ) from error
    if evidence_prefix is not None:
        artifacts = [
            message
            for message in messages
            if message.get("reason") == "compiler-artifact"
        ]
        evidence_prefix.with_suffix(".build.json").write_text(
            json.dumps(
                {
                    "kind": "compilation-telemetry",
                    "behavioral_credit": False,
                    "command": command,
                    "duration_seconds": completed.duration_seconds,
                    "exit_code": completed.returncode,
                    "compiler_artifacts": len(artifacts),
                    "fresh_artifacts": sum(
                        message.get("fresh") is True for message in artifacts
                    ),
                    "rebuilt_artifacts": sum(
                        message.get("fresh") is False for message in artifacts
                    ),
                    "unknown_freshness": sum(
                        not isinstance(message.get("fresh"), bool)
                        for message in artifacts
                    ),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    if completed.returncode != 0:
        for diagnostic in rendered_diagnostics(messages):
            sys.stderr.write(diagnostic)
        raise RuntimeError(
            f"{' '.join(command)} exited with status {completed.returncode}"
        )
    terminals = [
        message for message in messages if message.get("reason") == "build-finished"
    ]
    if len(terminals) != 1 or terminals[0].get("success") is not True:
        raise RuntimeError("Cargo output lacks exactly one successful build terminal")

    found: dict[str, Path] = {}
    for message in messages:
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target")
        executable = message.get("executable")
        if not isinstance(target, dict) or not isinstance(executable, str):
            continue
        name = cast(dict[str, object], target).get("name")
        if isinstance(name, str) and name in target_names:
            if name in found:
                raise RuntimeError(
                    f"Cargo emitted duplicate requested executable: {name}"
                )
            executable_path = Path(executable)
            if container_target_dir is not None:
                container_path = PurePosixPath(executable)
                if not container_path.is_absolute() or ".." in container_path.parts:
                    raise RuntimeError(
                        f"Cargo emitted an invalid container executable path for {name}"
                    )
                try:
                    relative = container_path.relative_to("/target")
                except ValueError as error:
                    raise RuntimeError(
                        f"Cargo container executable escaped the target mount: {name}"
                    ) from error
                executable_path = container_target_dir / relative
            elif not executable_path.is_absolute() or ".." in executable_path.parts:
                raise RuntimeError(
                    f"Cargo emitted an invalid executable path for {name}"
                )
            found[name] = executable_path

    missing = target_names.difference(found)
    if missing:
        raise RuntimeError(f"Cargo omitted requested executables: {sorted(missing)}")
    return found


def resolve_test_executable(
    package: str,
    test_name: str,
    *,
    root: Path,
    runner: CommandRunner,
    environment: Mapping[str, str] | None = None,
    target_flag: str = "--test",
) -> Path:
    if target_flag not in {"--test", "--bin"}:
        raise ValueError(f"unsupported executable test target {target_flag}")
    executables = cargo_executables(
        [
            "test",
            "--locked",
            "-p",
            package,
            target_flag,
            test_name,
            "--no-run",
        ],
        {test_name},
        root=root,
        runner=runner,
        environment=environment,
    )
    return executables[test_name]


def cargo_messages(
    output: str,
    *,
    allow_rustup_status: bool = False,
) -> list[dict[str, object]]:
    messages: list[dict[str, object]] = []
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        if allow_rustup_status and _RUSTUP_TOOLCHAIN_STATUS.fullmatch(line):
            continue
        try:
            value: object = json.loads(line)
        except json.JSONDecodeError as error:
            preview = line if len(line) <= 200 else f"{line[:197]}..."
            raise ValueError(f"line {line_number} was not JSON: {preview!r}") from error
        if not isinstance(value, dict):
            raise TypeError(
                f"line {line_number} was a JSON value that was not an object"
            )
        messages.append(
            {str(key): item for key, item in cast(dict[str, object], value).items()}
        )
    return messages


def rendered_diagnostics(messages: Iterable[dict[str, object]]) -> Iterable[str]:
    for message in messages:
        compiler_message = message.get("message")
        if not isinstance(compiler_message, dict):
            continue
        rendered = cast(dict[str, object], compiler_message).get("rendered")
        if isinstance(rendered, str):
            yield rendered


def cargo_benchmark_targets(metadata: str) -> tuple[tuple[str, str], ...]:
    """Select explicit benchmark targets, not lib/bin targets with bench=true."""
    value: object = json.loads(metadata)
    if not isinstance(value, dict):
        raise TypeError("Cargo benchmark metadata is not an object")
    value = cast(dict[str, object], value)
    packages, members = value.get("packages"), value.get("workspace_members")
    if not isinstance(packages, list) or not isinstance(members, list):
        raise TypeError("Cargo benchmark metadata lacks workspace packages")
    result: set[tuple[str, str]] = set()
    for item in cast(list[object], packages):
        if not isinstance(item, dict):
            raise TypeError("Cargo benchmark package is not an object")
        package = cast(dict[str, object], item)
        if package.get("id") not in cast(list[object], members):
            continue
        name, targets = package.get("name"), package.get("targets")
        if not isinstance(name, str) or not isinstance(targets, list):
            raise TypeError("Cargo benchmark package lacks target identities")
        for item in cast(list[object], targets):
            if not isinstance(item, dict):
                raise TypeError("Cargo benchmark target has no kind")
            target = cast(dict[str, object], item)
            kind = target.get("kind")
            if not isinstance(kind, list):
                raise TypeError("Cargo benchmark target has no kind")
            if "bench" not in cast(list[object], kind):
                continue
            target_name = target.get("name")
            if not isinstance(target_name, str) or not target_name:
                raise TypeError("Cargo benchmark target has no name")
            identity = (name, target_name)
            if identity in result:
                raise RuntimeError(f"duplicate Cargo benchmark target: {identity}")
            result.add(identity)
    return tuple(sorted(result))
