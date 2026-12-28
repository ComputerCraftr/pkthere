"""Cargo artifact discovery tests."""

from __future__ import annotations

import io
import json
import tempfile
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock

import pytest

from ci.pkthere_ci.cargo import (
    cargo_benchmark_targets,
    cargo_executables,
    cargo_messages,
    resolve_test_executable,
)
from ci.pkthere_ci.ci_commands import QualityInventory, quality_commands
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.runner import TestRunner


def test_build_telemetry_uses_cargo_freshness_not_candidate_cache_labels(
    tmp_path: Path,
) -> None:
    executable = tmp_path / "renamed-target"
    messages = [
        {"reason": "compiler-artifact", "fresh": True},
        {"reason": "compiler-artifact", "fresh": False},
        {
            "reason": "compiler-artifact",
            "target": {"name": "renamed-target"},
            "executable": str(executable),
        },
        {"reason": "build-finished", "success": True},
    ]
    runner = Mock(spec=CommandRunner)
    runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="\n".join(map(json.dumps, messages)),
        stderr="",
        duration_seconds=12.25,
    )
    prefix = tmp_path / "one-owner"
    assert cargo_executables(
        ["build", "--locked"],
        {"renamed-target"},
        root=tmp_path,
        runner=runner,
        evidence_prefix=prefix,
    ) == {"renamed-target": executable}
    report = json.loads(prefix.with_suffix(".build.json").read_text())
    assert report["duration_seconds"] == 12.25
    assert report["compiler_artifacts"] == 3
    assert report["fresh_artifacts"] == 1
    assert report["rebuilt_artifacts"] == 1
    assert report["unknown_freshness"] == 1
    assert report["behavioral_credit"] is False


@pytest.mark.parametrize("target_flag", ("--test", "--bin"))
def test_test_executable_resolution_preserves_platform_environment(
    target_flag: str,
) -> None:
    runner = Mock(spec=CommandRunner)
    with tempfile.TemporaryDirectory() as temporary_directory:
        target = Path(temporary_directory) / "platform-target"
        expected = target / "socket-reality"
        runner.run.return_value = CommandResult(
            argv=("cargo", "test"),
            returncode=0,
            stdout=(
                f'{{"reason":"compiler-artifact","target":{{"name":"socket_reality"}},"executable":"{expected}"}}\n'
                '{"reason":"build-finished","success":true}\n'
            ),
            stderr="",
            duration_seconds=0.1,
        )
        environment = {"CARGO_TARGET_DIR": str(target)}
        executable = resolve_test_executable(
            "pkthere",
            "socket_reality",
            target_flag=target_flag,
            root=Path(temporary_directory),
            runner=runner,
            environment=environment,
        )
    assert executable == expected
    assert runner.run.call_args.kwargs["env"] == environment
    assert target_flag in runner.run.call_args.args[0]


def test_non_json_stdout_reports_the_exact_line() -> None:
    with pytest.raises(ValueError, match="line 2 was not JSON: 'cross status text'"):
        cargo_messages('{"reason":"build-finished"}\ncross status text\n')


def test_cross_rustup_status_can_precede_cargo_json() -> None:
    messages = cargo_messages(
        '  stable-x86_64-unknown-linux-gnu installed - (error reading rustc version)\n{"reason":"build-finished","success":true}\n',
        allow_rustup_status=True,
    )
    assert messages == [{"reason": "build-finished", "success": True}]


def test_cross_host_fallback_is_rejected_with_preserved_stderr() -> None:
    runner = Mock(spec=CommandRunner)
    runner.run.return_value = CommandResult(
        argv=("cross", "build"),
        returncode=0,
        stdout="[cross] note: Falling back to `cargo` on the host.\n",
        stderr="cross configuration warning\n",
        duration_seconds=0.1,
    )
    captured_stderr = io.StringIO()
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        redirect_stderr(captured_stderr),
        pytest.raises(RuntimeError, match="refused container execution"),
    ):
        cargo_executables(
            ["build", "--locked"],
            {"pkthere"},
            root=Path(temporary_directory),
            runner=runner,
            cargo_command=("cross",),
        )
    assert captured_stderr.getvalue() == "cross configuration warning\n"


def test_cross_container_artifact_path_maps_to_host_target_mount() -> None:
    runner = Mock(spec=CommandRunner)
    runner.run.return_value = CommandResult(
        argv=("cross", "build"),
        returncode=0,
        stdout=(
            '{"reason":"compiler-artifact","target":{"name":"pkthere"},"executable":"/target/aarch64-unknown-linux-musl/release/pkthere"}\n'
            '{"reason":"build-finished","success":true}\n'
        ),
        stderr="",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary_directory:
        root = Path(temporary_directory)
        host_target = root / "target/cross-aarch64-musl"
        executables = cargo_executables(
            ["build", "--locked"],
            {"pkthere"},
            root=root,
            runner=runner,
            cargo_command=("cross",),
            container_target_dir=host_target,
        )
    assert (
        executables["pkthere"]
        == host_target / "aarch64-unknown-linux-musl/release/pkthere"
    )


@pytest.mark.parametrize(
    "case",
    (
        "missing-terminal",
        "duplicate-terminal",
        "failed-terminal",
        "numeric-terminal",
        "duplicate-artifact",
        "relative-path",
        "parent-path",
        "outside-container-mount",
    ),
)
def test_ambiguous_or_incomplete_cargo_artifacts_are_rejected(
    tmp_path: Path,
    case: str,
) -> None:
    executable = {
        "relative-path": "target/renamed",
        "parent-path": "/target/../renamed",
        "outside-container-mount": "/host/target/renamed",
    }.get(case, "/target/debug/renamed")
    artifact: dict[str, object] = {
        "reason": "compiler-artifact",
        "target": {"name": "renamed"},
        "executable": executable,
    }
    terminal: dict[str, object] = {"reason": "build-finished", "success": True}
    messages: list[dict[str, object]] = [artifact, terminal]
    if case == "missing-terminal":
        messages.pop()
    elif case == "duplicate-terminal":
        messages.append(terminal)
    elif case == "failed-terminal":
        terminal["success"] = False
    elif case == "numeric-terminal":
        terminal["success"] = 1
    elif case == "duplicate-artifact":
        messages.insert(1, artifact)
    runner = Mock(spec=CommandRunner)
    runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="\n".join(json.dumps(message) for message in messages),
        stderr="",
        duration_seconds=0.1,
    )
    with pytest.raises(RuntimeError, match="Cargo"):
        cargo_executables(
            ["build", "--locked"],
            {"renamed"},
            root=tmp_path,
            runner=runner,
            container_target_dir=tmp_path / "container-target",
        )


@pytest.mark.parametrize("kind", ("bench", "lib", "bin", "test"))
def test_benchmark_discovery_uses_workspace_target_kind_not_bench_boolean(
    kind: str,
) -> None:
    package = {
        "id": "renamed-member",
        "name": "renamed-package",
        "targets": [{"name": "deep-benchmark", "kind": [kind], "bench": True}],
    }
    metadata = json.dumps(
        {
            "workspace_members": [package["id"]],
            "packages": [
                package,
                {
                    "id": "external-dependency",
                    "name": "unrelated",
                    "targets": [{"name": "excluded", "kind": ["bench"]}],
                },
            ],
        }
    )
    assert cargo_benchmark_targets(metadata) == (
        (("renamed-package", "deep-benchmark"),) if kind == "bench" else ()
    )


def test_benchmark_discovery_rejects_duplicate_target_identity() -> None:
    target = {"name": "renamed", "kind": ["bench"]}
    metadata = json.dumps(
        {
            "workspace_members": ["member"],
            "packages": [
                {"id": "member", "name": "package", "targets": [target, target]}
            ],
        }
    )
    with pytest.raises(RuntimeError, match="duplicate Cargo benchmark"):
        cargo_benchmark_targets(metadata)


def test_production_lints_cover_each_shipped_target_with_shared_strict_policy() -> None:
    root = Path(__file__).resolve().parents[2]
    commands = [
        spec.arguments
        for spec in quality_commands(root, QualityInventory((), (), ()))
        if "clippy" in spec.arguments and "-p" in spec.arguments
    ]
    assert len(commands) == 3
    targets: set[tuple[str, str | None]] = set()
    for argv in commands:
        package = argv[argv.index("-p") + 1]
        target = argv[argv.index("--bin") + 1] if "--bin" in argv else None
        assert target or "--lib" in argv
        targets.add((package, target))
        assert {"--locked", "--all-features", "--no-deps"} <= set(argv)
        flags = argv[argv.index("--") + 1 :]
        levels = dict(zip(flags[1::2], flags[::2], strict=True))
        assert levels["warnings"] == "-D"
        assert levels["clippy::panic"] == "-D"
        assert levels["clippy::cast_possible_truncation"] == "-D"
        assert levels["clippy::undocumented_unsafe_blocks"] == "-F"
    assert targets == {
        ("pkthere", "pkthere"),
        ("pkthere-socket-policy", None),
        ("pkthere-wire", None),
    }


@pytest.mark.parametrize(
    "override", ["CLIPPY_ARGS", "CARGO_TARGET_FAKE_RUSTFLAGS", "RUSTC_WRAPPER"]
)
def test_quality_rejects_inherited_lint_bypass_before_discovery(
    override: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(override, "--cap-lints=allow")
    process = Mock(spec=CommandRunner)
    with pytest.raises(ValueError, match="unreviewed inherited Rust lint override"):
        TestRunner(tmp_path / "quality.log", process).quality()
    process.run.assert_not_called()
