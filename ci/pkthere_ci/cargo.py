"""Cargo JSON artifact discovery for CI and portable artifact staging."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import cast

from verified_tooling.ci_plan.libtest import libtest_inventory
from verified_tooling.ci_plan.workspace import cargo_harness, verify_binary

from .command_runner import CommandResult, CommandRunner, run_with_build_evidence
from .evidence_types import DiscoveredTestEvidence
from .selection_arguments import CargoTestSelection
from .timing import ARTIFACT_BUILD_TIMEOUT_SECONDS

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
    completed = run_with_build_evidence(
        runner,
        command,
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
        cwd=root,
        environment=environment,
        evidence_prefix=evidence_prefix,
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
    if completed.returncode != 0:
        for diagnostic in rendered_diagnostics(messages):
            sys.stderr.write(diagnostic)
        raise RuntimeError(
            f"{' '.join(command)} exited with status {completed.returncode}"
        )

    found: dict[str, Path] = {}
    for message in messages:
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target")
        executable = message.get("executable")
        if not isinstance(target, dict) or not isinstance(executable, str):
            continue
        name = cast(Mapping[str, object], target).get("name")
        if isinstance(name, str) and name in target_names:
            executable_path = Path(executable)
            if container_target_dir is not None:
                try:
                    relative = executable_path.relative_to("/target")
                except ValueError:
                    pass
                else:
                    executable_path = container_target_dir / relative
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
) -> Path:
    executables = cargo_executables(
        [
            "test",
            "--locked",
            "-p",
            package,
            "--test",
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
        # JSON object keys are strings by construction.
        messages.append(cast(dict[str, object], value))
    return messages


def rendered_diagnostics(messages: Iterable[dict[str, object]]) -> Iterable[str]:
    for message in messages:
        compiler_message = message.get("message")
        if not isinstance(compiler_message, dict):
            continue
        rendered = cast(Mapping[str, object], compiler_message).get("rendered")
        if isinstance(rendered, str):
            yield rendered


def verify_selected_execution(
    selection: CargoTestSelection,
    result: CommandResult,
    *,
    cargo_listing: CommandResult | None = None,
) -> None:
    """Bind one platform result to the selected case and its Cargo harness."""
    try:
        if cargo_listing is not None:
            listed = cargo_harness(
                cargo_listing.stdout, cargo_listing.stderr, cargo_listing.returncode
            )
            executed = cargo_harness(result.stdout, result.stderr, result.returncode)
            if listed.partition("\n")[0].strip() != executed.partition("\n")[0].strip():
                raise ValueError("Cargo harness changed after discovery")
        verify_binary(
            result.stdout, result.returncode, frozenset({selection.test_name})
        )
    except (RuntimeError, ValueError) as error:
        raise RuntimeError(
            f"invalid execution evidence for {selection.test_name}: {error}"
        ) from error


def bind_selected_inventory(
    executable: Path,
    listing: CommandResult,
    owners: tuple[CargoTestSelection, ...],
    *,
    ignored: CommandResult | None = None,
) -> tuple[DiscoveredTestEvidence, ...]:
    """Bind every required owner before recording evidence or starting a case."""
    if not owners or len({owner.test_name for owner in owners}) != len(owners):
        raise ValueError("empty or duplicate executable test owners")
    if listing.returncode or (ignored is not None and ignored.returncode):
        raise ValueError("failed executable inventory")
    runnable = libtest_inventory(listing.stdout)
    if ignored is not None:
        excluded = libtest_inventory(ignored.stdout)
        if not excluded <= runnable:
            raise ValueError("ignored tests missing from inventory")
        runnable -= excluded
    return tuple(owner.bind_inventory(runnable, str(executable)) for owner in owners)


def bind_authority_inventory(
    root: Path,
    executable: Path,
    listing: CommandResult,
    ignored: CommandResult,
    positive: tuple[CargoTestSelection, ...],
    negative: tuple[CargoTestSelection, ...],
) -> tuple[str, str, tuple[DiscoveredTestEvidence, ...]]:
    """Require distinct positive and negative owners in the exact built harness."""
    if not positive or not negative:
        raise ValueError("missing authority owners")
    bindings = bind_selected_inventory(
        executable, listing, (*positive, *negative), ignored=ignored
    )
    inventory = cargo_harness(listing.stdout, listing.stderr, listing.returncode)
    header = inventory.splitlines()[0]
    if not header.endswith(")"):
        raise ValueError("missing authority executable")
    path = header.removesuffix(")").partition(" (")[2]
    if not path or (root / path).resolve() != (root / executable).resolve():
        raise ValueError("authority listing does not match the built executable")
    excluded = cargo_harness(ignored.stdout, ignored.stderr, ignored.returncode)
    return inventory, excluded, bindings
