"""Canonical process and workflow ownership tests."""

from __future__ import annotations

import argparse
import ast
import hashlib
import inspect
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import zipfile
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import cast
from unittest.mock import MagicMock, Mock, PropertyMock, patch

import pytest

from ci.pkthere_ci import __main__ as runner_module
from ci.pkthere_ci.build_environment import quality_bootstrap_environment
from ci.pkthere_ci.candidate_plan import (
    candidate_plan_path,
    load_catalog,
    local_execution_operations,
)
from ci.pkthere_ci.ci_commands import (
    WORKSPACE_TARGETS,
    CommandSpec,
    QualityInventory,
    aarch64_musl_commands,
    alpine_build_commands,
    alpine_runtime_commands,
    miri_setup_commands,
    quality_bootstrap_commands,
    quality_commands,
    workspace_test_command,
)
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.miri_manifest import MiriBoundarySelection
from ci.pkthere_ci.platform_result import verify_platform_ci_result
from ci.pkthere_ci.platform_selection import NativePlatform, native_platform
from ci.pkthere_ci.provenance import sha256_file
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.selection_arguments import CargoTestSelection, ExecutionIsolation
from ci.pkthere_ci.test_manifest import (
    catalog_owned_test_names,
    privileged_icmp_tests,
    raw_socket_reality_test,
    unprivileged_socket_reality_tests,
)
from ci.pkthere_ci.timing import load_ci_tool_versions
from docker.alpine.ci import Orchestrator

ROOT = Path(__file__).resolve().parents[2]


def _ignore_call(*_args: object, **_kwargs: object) -> None:
    return None


def _active_phase(*_args: object) -> bool:
    return True


def _event_callback(events: list[str], value: str) -> Callable[..., None]:
    def record(*_args: object, **_kwargs: object) -> None:
        events.append(value)

    return record


def local_commit_plan() -> dict[str, object]:
    source = textwrap.dedent(inspect.getsource(TestRunner.local_commit_ready))
    tree = ast.parse(source)
    schedule = next(
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "operations"
            for target in node.targets
        )
    )
    assert isinstance(schedule, ast.Tuple)
    rows: list[dict[str, object]] = []
    for ordinal, entry in enumerate(schedule.elts):
        assert isinstance(entry, ast.Tuple) and len(entry.elts) == 2
        label, target = entry.elts
        assert isinstance(label, ast.Constant) and isinstance(label.value, str)
        assert isinstance(target, ast.Attribute)
        rows.append(
            {
                "ordinal": ordinal,
                "operation_id": label.value,
                "callable_module": TestRunner.__module__,
                "callable_scope": [TestRunner.__qualname__, target.attr],
            }
        )
    return {"candidate_tree": "tree", "local_execution_operations": rows}


def _public_local_plan_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    plan: dict[str, object],
    executor: str | None,
    runner: TestRunner | None = None,
) -> TestRunner:
    plan_path = tmp_path / "candidate-plan.json"
    plan_path.write_text("candidate-plan", encoding="utf-8")
    if runner is None:
        runner = TestRunner(tmp_path / "local-plan.log", platform=NativePlatform.MACOS)
    monkeypatch.setattr(
        "ci.pkthere_ci.runner.candidate_execution_is_claimed", Mock(return_value=True)
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.runner.candidate_plan_path", Mock(return_value=plan_path)
    )
    monkeypatch.setattr("ci.pkthere_ci.runner.load_catalog", Mock(return_value=plan))
    monkeypatch.setattr("ci.pkthere_ci.runner.require_isolated_candidate_root", Mock())
    monkeypatch.setattr(runner, "_local_execution_owner_report", Mock(return_value=[]))
    if executor is not None:
        monkeypatch.setattr(
            runner,
            "_local_commit_owner_projection",
            Mock(
                return_value=(
                    frozenset({("renamed-owner", "macos", executor)}),
                    frozenset(),
                )
            ),
        )
    monkeypatch.setattr(
        runner,
        "_guarded_commands",
        Mock(side_effect=RuntimeError("selected operation reached")),
    )
    return runner


def _project_via_public_entrypoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runner: TestRunner,
    owners: Mapping[str, object],
) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
    plan = {**local_commit_plan(), **owners}
    _public_local_plan_runner(tmp_path, monkeypatch, plan, None, runner)
    try:
        runner.local_commit_ready()
    except RuntimeError as error:
        if str(error) != "selected operation reached":
            raise
    else:
        raise AssertionError("fixture did not reach its first selected operation")
    report = json.loads((tmp_path / "local-commit-ready.json").read_text())
    missing = cast(list[list[str]], report["receipt_missing"])
    assert all(len(row) == 3 for row in missing)
    return (
        frozenset((row[0], row[1], row[2]) for row in missing),
        frozenset(cast(list[str], report["future_ci_platforms"])),
    )


@pytest.mark.parametrize("defect", ["none", "rename", "extra", "missing", "swap"])
def test_local_operation_plan_binds_exact_callable_identities(
    defect: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = local_commit_plan()
    rows = cast(list[dict[str, object]], plan["local_execution_operations"])
    if defect == "rename":
        rows[0]["operation_id"] = "renamed-operation"
    elif defect == "extra":
        rows.append(
            {
                "ordinal": len(rows),
                "operation_id": "extra-operation",
                "callable_module": TestRunner.__module__,
                "callable_scope": [TestRunner.__qualname__, "extra_operation"],
            }
        )
    elif defect == "missing":
        rows.pop()
    elif defect == "swap":
        rows[0]["callable_scope"], rows[1]["callable_scope"] = (
            rows[1]["callable_scope"],
            rows[0]["callable_scope"],
        )
    runner = _public_local_plan_runner(tmp_path, monkeypatch, plan, "platform-native")
    reason = (
        "selected operation reached"
        if defect == "none"
        else "differs from candidate plan"
    )
    with pytest.raises(RuntimeError, match=reason):
        runner.local_commit_ready()


@pytest.mark.parametrize("missing", [False, True])
def test_local_schedule_covers_independently_selected_workflow_owners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: bool
) -> None:
    runner = _public_local_plan_runner(
        tmp_path,
        monkeypatch,
        local_commit_plan(),
        "missing-executor" if missing else "platform-native",
    )
    reason = (
        "omits required evidence owners: missing-executor"
        if missing
        else "selected operation reached"
    )
    with pytest.raises(RuntimeError, match=reason):
        runner.local_commit_ready()


@pytest.mark.parametrize("fails", [False, True])
def test_quality_reuses_bootstrapped_interpreter_despite_inherited_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    runner = TestRunner(tmp_path / "quality.log", platform=NativePlatform.MACOS)
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "foreign-home"))
    monkeypatch.setenv("PIPX_SHARED_LIBS", str(tmp_path / "foreign-shared"))
    monkeypatch.setenv("PIPX_GLOBAL_HOME", str(tmp_path / "foreign-global"))

    def inactive_phase(*_args: object) -> bool:
        return False

    def no_op(*_args: object, **_kwargs: object) -> None:
        return None

    def metadata_result(*_args: object, **_kwargs: object) -> CommandResult:
        return CommandResult(("cargo",), 0, "{}", "", 0.0)

    def no_files(*_args: object) -> tuple[str, ...]:
        return ()

    def no_benchmarks(_metadata: str) -> tuple[tuple[str, str], ...]:
        return ()

    monkeypatch.setattr(runner, "_begin_behavioral_phase", inactive_phase)
    monkeypatch.setattr(runner, "_finish_behavioral_phase", no_op)
    monkeypatch.setattr(runner, "_record_candidate_cargo_invocation", no_op)
    monkeypatch.setattr(runner, "_run", metadata_result)
    monkeypatch.setattr(runner, "_candidate_files", no_files)
    monkeypatch.setattr("ci.pkthere_ci.runner.cargo_benchmark_targets", no_benchmarks)
    captured: list[str] = []
    bootstrap = quality_bootstrap_commands(ROOT)
    interpreter = next(
        spec.arguments[0] for spec in bootstrap if "pip" in spec.arguments
    )

    def inspect(phase: str, commands: tuple[CommandSpec, ...]) -> None:
        captured.append(phase)
        modules = [spec.arguments for spec in commands if "-m" in spec.arguments]
        assert all("pipx" not in argv for argv in modules)
        assert [argv[4] for argv in modules if argv[4] in {"ruff", "yamllint"}] == [
            "ruff",
            "ruff",
            "yamllint",
        ]
        assert all(argv[:4] == (interpreter, "-I", "-B", "-m") for argv in modules)
        if fails:
            raise RuntimeError("controlled quality failure")

    monkeypatch.setattr(runner, "_guarded_commands", inspect)
    if fails:
        with pytest.raises(RuntimeError, match="controlled quality failure"):
            runner.quality()
    else:
        runner.quality()
    assert captured == ["quality"]


@pytest.fixture
def local_commit_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, TestRunner]:
    plan = tmp_path / "sha1-tree/candidate-plan.json"
    plan.parent.mkdir()
    plan.write_text("candidate-plan-v1\n", encoding="utf-8")
    runner = TestRunner(tmp_path / "local-ready.log", platform=NativePlatform.MACOS)
    monkeypatch.setattr(
        "ci.pkthere_ci.runner.candidate_execution_is_claimed", lambda: True
    )

    def plan_path(_root: Path) -> Path:
        return plan

    def no_op(*_args: object) -> None:
        return None

    def catalog(_path: Path) -> dict[str, object]:
        return local_commit_plan()

    def no_owner_report(*_args: object) -> list[dict[str, str]]:
        return []

    monkeypatch.setattr("ci.pkthere_ci.runner.candidate_plan_path", plan_path)
    monkeypatch.setattr("ci.pkthere_ci.runner.require_isolated_candidate_root", no_op)
    monkeypatch.setattr("ci.pkthere_ci.runner.load_catalog", catalog)
    monkeypatch.setattr(runner, "_local_execution_owner_report", no_owner_report)
    monkeypatch.setattr("ci.pkthere_ci.runner._validate_local_operations", no_op)
    return plan, runner


def copy_artifact(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def local_allocation_owner(platform: str = "windows") -> dict[str, object]:
    return {
        "owner_id": "allocation-owner",
        "ci_phase": "allocation",
        "execution_domain": "authority-model",
        "required_platforms": [platform],
    }


@pytest.mark.parametrize(
    "defect",
    [
        "none",
        "missing",
        "duplicate",
        "foreign",
        "stale",
        "wrong-selector",
        "wrong-panic",
        "zero-execution",
        "wrong-plan",
        "forged",
    ],
)
def test_authority_operation_requires_exact_replayable_sealed_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str
) -> None:
    monkeypatch.setattr("ci.pkthere_ci.runner.ROOT", tmp_path)
    monkeypatch.setattr("ci.pkthere_ci.runner_support.ROOT", tmp_path)
    monkeypatch.setattr(
        "ci.pkthere_ci.runner_support.candidate_execution_is_claimed", lambda: True
    )
    runner = TestRunner(tmp_path / "runner.log", platform=NativePlatform.MACOS)
    plan_path = tmp_path / "candidate-plan.json"
    plan_bytes = b"candidate plan"
    plan_path.write_bytes(plan_bytes)
    artifact = tmp_path / "target/candidate-execution/authority-owner/sealed/fixture"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"exact executable")
    test = "fixture::exact"
    plan = {
        "evidence": [
            {
                "evidence_id": "owner",
                "test_name": test,
                "expected_failure": None,
                "ignored": False,
            }
        ]
    }
    owners = frozenset({("owner", "macos", "authority")})
    output = f"running 1 test\ntest {test} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    runner._active_candidate_phase = "authority"
    runner._candidate_plan_identity = (
        plan_path,
        hashlib.sha256(plan_bytes).hexdigest(),
    )
    runner._candidate_sealed_root = artifact.parent
    command = (str(artifact), test, "--exact", "--nocapture")
    result = CommandResult(command, 0, output, "", 0.1)
    with patch("ci.pkthere_ci.runner_support.run_ci_command", return_value=result):
        result = runner._run("fixture execution", command)
    runner._record_execution_receipt(
        result,
        (test,),
        "owner",
        expected_failure=None,
    )
    receipt = runner._candidate_execution_receipts[0]
    if defect == "forged":
        receipt = dict(receipt)
    if defect == "foreign":
        receipt["owner"] = "other"
    elif defect == "stale":
        artifact.write_bytes(b"changed")
    elif defect == "wrong-selector":
        receipt["selected"] = ["fixture::other"]
    elif defect == "wrong-panic":
        receipt["expected_failure"] = "invented"
    elif defect == "zero-execution":
        receipt["stdout"] = (
            "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
    elif defect == "wrong-plan":
        receipt["candidate_plan_sha256"] = "0" * 64
    if defect not in {"forged", "none"}:
        runner._issued_execution_receipts[id(receipt)] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode("utf-8")
        ).hexdigest()
    receipts = (
        []
        if defect == "missing"
        else [receipt, receipt]
        if defect == "duplicate"
        else [receipt]
    )
    if defect == "none":
        assert runner._verified_libtest_operation(
            "authority", owners, plan, plan_path, plan_bytes, receipts
        )
    elif defect == "missing":
        assert not runner._verified_libtest_operation(
            "authority", owners, plan, plan_path, plan_bytes, receipts
        )
    else:
        with pytest.raises(RuntimeError):
            runner._verified_libtest_operation(
                "authority", owners, plan, plan_path, plan_bytes, receipts
            )


@pytest.mark.skipif(os.name == "nt", reason="fixture uses a Unix executable script")
def test_candidate_receipt_requires_current_runner_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ci.pkthere_ci.runner_support.ROOT", tmp_path)
    monkeypatch.setattr(
        "ci.pkthere_ci.runner_support.candidate_execution_is_claimed", lambda: True
    )
    runner = TestRunner(tmp_path / "runner.log", platform=NativePlatform.MACOS)
    artifact = tmp_path / "sealed" / "probe"
    artifact.parent.mkdir()
    output = "running 1 test\ntest example::case ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    artifact.write_text(
        f"#!{sys.executable}\nprint({output!r}, end='')\n", encoding="utf-8"
    )
    artifact.chmod(0o700)
    plan = tmp_path / "candidate-plan.json"
    plan.write_text("candidate", encoding="utf-8")
    runner._active_candidate_phase = "authority"
    runner._candidate_sealed_root = artifact.parent
    runner._candidate_plan_identity = (plan, sha256_file(plan))
    completed = runner._run(
        "execute real fixture",
        (str(artifact), "example::case", "--exact", "--nocapture"),
    )
    forged = CommandResult(
        completed.argv,
        completed.returncode,
        completed.stdout,
        completed.stderr,
        completed.duration_seconds,
    )
    with pytest.raises(RuntimeError, match="not issued by the active command runner"):
        runner._record_execution_receipt(
            forged, ("example::case",), "forged", expected_failure=None
        )
    runner._record_execution_receipt(
        completed, ("example::case",), "actual", expected_failure=None
    )
    object.__setattr__(completed, "stdout", "tampered")
    with pytest.raises(RuntimeError, match="not issued by the active command runner"):
        runner._record_execution_receipt(
            completed, ("example::case",), "mutated", expected_failure=None
        )
    object.__setattr__(completed, "stdout", output)
    runner._active_candidate_phase = "stress"
    with pytest.raises(RuntimeError, match="not issued by the active command runner"):
        runner._record_execution_receipt(
            completed, ("example::case",), "stale", expected_failure=None
        )


@pytest.mark.parametrize(
    "defect",
    [
        "none",
        "missing",
        "duplicate",
        "forged",
        "wrong-plan",
        "wrong-target",
        "wrong-batch",
        "wrong-owner",
        "zero",
        "expected-failure",
        "stale-config",
    ],
)
def test_miri_operation_requires_runner_issued_exact_batch_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str
) -> None:
    monkeypatch.setattr(
        "ci.pkthere_ci.runner_support.candidate_execution_is_claimed", lambda: True
    )

    def miri_versions(_root: Path) -> Mock:
        return Mock(miri_toolchain="nightly-test")

    monkeypatch.setattr("ci.pkthere_ci.runner.load_ci_tool_versions", miri_versions)
    runner = TestRunner(tmp_path / "miri.log", platform=NativePlatform.MACOS)
    plan_path = tmp_path / "candidate-plan.json"
    plan_bytes = b"fixture plan"
    plan_path.write_bytes(plan_bytes)
    one = MiriBoundarySelection(
        "owner-one", "fixture", "--bin", "fixture", "scope::one"
    )
    two = MiriBoundarySelection(
        "owner-two", "fixture", "--bin", "fixture", "scope::two"
    )
    selected = (one.test_name, two.test_name)
    command = one.miri_batch_arguments("nightly-test", selected)
    output = "running 2 tests\ntest scope::one ... ok\ntest scope::two ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    result = CommandResult(command, 0, output, "", 0.1)
    runner._active_candidate_phase = "miri"
    runner._candidate_plan_identity = (
        plan_path,
        hashlib.sha256(plan_bytes).hexdigest(),
    )
    runner._candidate_cache_state = (
        tmp_path / "cache",
        {},
        {"cargo_invocations": json.dumps([list(command)])},
    )
    with patch("ci.pkthere_ci.runner_support.run_ci_command", return_value=result):
        result = runner._run("Miri batch", command)
    for selection in (one, two):
        runner._record_cargo_execution_receipt(
            result,
            selected,
            selection.label,
            expected_failure=None,
            owner_selected=(selection.test_name,),
        )
    receipts = runner._candidate_execution_receipts.copy()
    plan = {
        "miri_evidence": [
            {
                "label": item.label,
                "package": item.package,
                "target_flag": item.target_flag,
                "target_name": item.target_name,
                "test_name": item.test_name,
            }
            for item in (one, two)
        ]
    }
    if defect == "missing":
        receipts.pop()
    elif defect == "duplicate":
        receipts.append(receipts[0])
    elif defect == "forged":
        receipts[0] = dict(receipts[0])
    elif defect == "wrong-plan":
        receipts[0]["candidate_plan_sha256"] = "0" * 64
    elif defect == "wrong-target":
        receipts[0]["cargo_invocation"] = ["cargo", "test"]
    elif defect == "wrong-batch":
        receipts[0]["selected"] = [one.test_name]
    elif defect == "wrong-owner":
        receipts[0]["owner_selected"] = [two.test_name]
    elif defect == "zero":
        receipts[0]["stdout"] = (
            "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
    elif defect == "expected-failure":
        receipts[0]["expected_failure"] = "forged"
    elif defect == "stale-config":
        receipts[0]["cargo_configuration_sha256"] = "0" * 64
    if defect not in {"none", "missing", "duplicate", "forged"}:
        receipt = receipts[0]
        runner._issued_execution_receipts[id(receipt)] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode("utf-8")
        ).hexdigest()
    if defect == "none":
        assert runner._verified_miri_operation(plan, plan_path, plan_bytes, receipts)
    elif defect == "missing":
        assert not runner._verified_miri_operation(
            plan, plan_path, plan_bytes, receipts
        )
    else:
        with pytest.raises(RuntimeError):
            runner._verified_miri_operation(plan, plan_path, plan_bytes, receipts)


def test_local_commit_ready_runs_each_local_phase_once_but_requires_operation_receipts(
    local_commit_context: tuple[Path, TestRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, runner = local_commit_context
    executed: list[str] = []
    planned = local_execution_operations(local_commit_plan())
    phase_methods = {row.callable_scope[-1]: row.operation_id for row in planned}
    for method, phase in phase_methods.items():

        def execute(*_: object, phase: str = phase, **__: object) -> None:
            executed.append(phase)
            if phase == "platform-native":
                runner._candidate_execution_receipts.append(
                    {"owner": "owner", "phase": phase, "platform": "macos"}
                )

        monkeypatch.setattr(
            runner,
            method,
            execute,
        )

    def owners(_plan: object) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
        return frozenset({("owner", "macos", "platform-native")}), frozenset(
            {"windows", "freebsd"}
        )

    monkeypatch.setattr(runner, "_local_commit_owner_projection", owners)

    with pytest.raises(RuntimeError, match="operation receipts"):
        runner.local_commit_ready()

    assert executed == list(phase_methods.values())
    report = json.loads((plan.parent / "local-commit-ready.json").read_text())
    assert report["complete"] is False
    assert report["execution_receipts"] == [
        {"owner": "owner", "phase": "platform-native", "platform": "macos"}
    ]
    assert report["future_ci_platforms"] == ["freebsd", "windows"]
    assert report["operation_receipt_missing"] == sorted(
        row.operation_id for row in planned
    )
    assert "development-evidence" not in report["completed_phases"]


def test_local_commit_ready_plan_mutation_cannot_produce_complete_report(
    local_commit_context: tuple[Path, TestRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, runner = local_commit_context

    def owners(_plan: object) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
        return frozenset({("owner", "macos", "platform-native")}), frozenset()

    monkeypatch.setattr(runner, "_local_commit_owner_projection", owners)
    monkeypatch.setattr(
        runner,
        "quality_bootstrap",
        lambda: plan.write_text("candidate-plan-v2\n", encoding="utf-8"),
    )
    for method in (
        "quality",
        "platform_ci",
        "authority_audit",
        "release_stress",
        "allocation_audit",
        "miri_boundaries",
        "msrv",
        "record_dependencies",
        "aarch64_musl",
        "_build_local_candidate_image",
        "alpine_runtime",
    ):
        monkeypatch.setattr(runner, method, _ignore_call)
    monkeypatch.setattr(
        runner,
        "platform_ci",
        lambda: runner._candidate_execution_receipts.append(
            {"owner": "owner", "phase": "platform-native", "platform": "macos"}
        ),
    )

    with pytest.raises(RuntimeError, match="candidate plan changed"):
        runner.local_commit_ready()
    report = json.loads((plan.parent / "local-commit-ready.json").read_text())
    assert report["complete"] is False


def test_local_commit_ready_owner_failure_writes_incomplete_report(
    local_commit_context: tuple[Path, TestRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, runner = local_commit_context

    def reject_owners(
        _plan: object,
    ) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
        raise RuntimeError("duplicate owner")

    monkeypatch.setattr(
        runner,
        "_local_commit_owner_projection",
        reject_owners,
    )
    with pytest.raises(RuntimeError, match="duplicate owner"):
        runner.local_commit_ready()
    report = json.loads((plan.parent / "local-commit-ready.json").read_text())
    assert report["complete"] is False
    assert report["completed_phases"] == []


def test_local_commit_ready_phase_success_without_owner_receipt_is_incomplete(
    local_commit_context: tuple[Path, TestRunner],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, runner = local_commit_context

    def owners(_plan: object) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
        return frozenset({("missing-owner", "macos", "authority")}), frozenset()

    monkeypatch.setattr(runner, "_local_commit_owner_projection", owners)
    for method in (
        "quality_bootstrap",
        "quality",
        "platform_ci",
        "authority_audit",
        "release_stress",
        "allocation_audit",
        "miri_boundaries",
        "msrv",
        "record_dependencies",
        "aarch64_musl",
        "_build_local_candidate_image",
        "alpine_runtime",
    ):
        monkeypatch.setattr(runner, method, _ignore_call)

    with pytest.raises(RuntimeError, match="receipts do not equal"):
        runner.local_commit_ready()
    report = json.loads((plan.parent / "local-commit-ready.json").read_text())
    assert report["complete"] is False
    assert report["receipt_missing"] == [["missing-owner", "macos", "authority"]]


def test_cargo_owned_receipt_requires_the_prebound_invocation_and_exact_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "cargo-receipt.log", platform=NativePlatform.MACOS)
    command = ("cargo", "+nightly", "miri", "test", "--", "exact::owner")
    result = CommandResult(
        command,
        0,
        "running 1 test\ntest exact::owner ... ok\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        "",
        0.1,
    )
    plan = tmp_path / "candidate-plan.json"
    plan.write_text("candidate", encoding="utf-8")
    runner._active_candidate_phase = "miri"
    runner._candidate_plan_identity = (plan, hashlib.sha256(b"candidate").hexdigest())
    runner._candidate_cache_state = (
        tmp_path / "cache-state.json",
        {},
        {"cargo_invocations": json.dumps([list(command)])},
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.runner_support.candidate_execution_is_claimed", lambda: True
    )

    with patch("ci.pkthere_ci.runner_support.run_ci_command", return_value=result):
        result = runner._run("fixture cargo", command)
    runner._require_cargo_test_execution(result, ("exact::owner",), "miri-owner")

    receipt = runner._candidate_execution_receipts[0]
    assert receipt["cargo_invocation"] == list(command)
    assert receipt["receipt_kind"] == "cargo-libtest-v1"
    assert receipt["selected"] == ["exact::owner"]
    assert receipt["owner_selected"] == ["exact::owner"]
    with pytest.raises(RuntimeError, match="not issued by the active command runner"):
        runner._require_cargo_test_execution(
            CommandResult(("cargo", "test"), 0, result.stdout, "", 0.1),
            ("exact::owner",),
            "forged-owner",
        )

    with pytest.raises(RuntimeError, match="exact subset"):
        runner._record_cargo_execution_receipt(
            result,
            ("exact::owner",),
            "misattributed-owner",
            expected_failure=None,
            owner_selected=("other::owner",),
        )


def test_local_commit_owner_projection_rejects_zero_duplicate_and_unmapped_owners(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "projection.log", platform=NativePlatform.MACOS)

    def owner_platforms(_plan: object, row: dict[str, object]) -> frozenset[str]:
        return frozenset(cast(list[str], row["required_platforms"]))

    def workflow_owner(*_args: object) -> str:
        return "job"

    monkeypatch.setattr(
        "ci.pkthere_ci.runner.execution_owner_platforms", owner_platforms
    )
    monkeypatch.setattr(runner, "_workflow_owner_for_execution", workflow_owner)
    with pytest.raises(RuntimeError, match="zero evidence owners"):
        _project_via_public_entrypoint(
            tmp_path, monkeypatch, runner, {"evidence": [], "allocation_evidence": []}
        )
    duplicate = {
        "evidence_id": "same-owner",
        "ci_phase": "authority",
        "execution_isolation": "native-base",
        "execution_domain": "authority-model",
        "required_platforms": ["macos"],
    }
    with pytest.raises(RuntimeError, match="duplicate execution owners"):
        _project_via_public_entrypoint(
            tmp_path,
            monkeypatch,
            runner,
            {
                "evidence": [duplicate, duplicate],
                "allocation_evidence": [local_allocation_owner()],
            },
        )
    with pytest.raises(RuntimeError, match="unmapped phase"):
        _project_via_public_entrypoint(
            tmp_path,
            monkeypatch,
            runner,
            {
                "evidence": [
                    {
                        **duplicate,
                        "evidence_id": "unknown-owner",
                        "ci_phase": "renamed-unowned-phase",
                    }
                ],
                "allocation_evidence": [local_allocation_owner()],
            },
        )
    with pytest.raises(RuntimeError, match="no post-commit runner for android"):
        _project_via_public_entrypoint(
            tmp_path,
            monkeypatch,
            runner,
            {
                "evidence": [{**duplicate, "required_platforms": ["android"]}],
                "allocation_evidence": [local_allocation_owner()],
            },
        )


def test_local_owner_projection_requires_one_generated_workflow_owner_per_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "projection.log", platform=NativePlatform.MACOS)
    evidence = {
        "evidence_id": "renamed-owner",
        "ci_phase": "authority",
        "execution_domain": "authority-model",
        "execution_isolation": "native-base",
        "required_platforms": ["macos"],
    }
    owner = {
        "execution_domain": "authority-model",
        "ci_phase": "authority",
        "workflow_owner": "renamed-workflow",
        "required_platforms": ["macos"],
    }
    with pytest.raises(RuntimeError, match="exactly one workflow owner"):
        _project_via_public_entrypoint(
            tmp_path,
            monkeypatch,
            runner,
            {
                "evidence": [evidence],
                "allocation_evidence": [local_allocation_owner()],
                "execution_domain_owners": [],
            },
        )
    with pytest.raises(RuntimeError, match="exactly one workflow owner"):
        _project_via_public_entrypoint(
            tmp_path,
            monkeypatch,
            runner,
            {
                "evidence": [evidence],
                "allocation_evidence": [local_allocation_owner()],
                "execution_domain_owners": [
                    owner,
                    {**owner, "workflow_owner": "conflicting-workflow"},
                ],
            },
        )
    projected, future = _project_via_public_entrypoint(
        tmp_path,
        monkeypatch,
        runner,
        {
            "evidence": [evidence],
            "allocation_evidence": [local_allocation_owner()],
            "execution_domain_owners": [
                owner,
                {
                    "execution_domain": "authority-model",
                    "ci_phase": "allocation",
                    "workflow_owner": "allocation-workflow",
                    "required_platforms": ["windows"],
                },
            ],
        },
    )
    assert projected == {("renamed-owner", "macos", "authority")}
    assert future == {"windows"}


def test_local_owner_projection_uses_standalone_allocation_domain_owner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "projection.log", platform=NativePlatform.MACOS)
    evidence = {
        "evidence_id": "future-authority-owner",
        "ci_phase": "authority",
        "execution_domain": "authority-model",
        "execution_isolation": "native-base",
        "required_platforms": ["windows"],
    }
    allocation = local_allocation_owner("macos")
    plan = {
        "evidence": [evidence],
        "allocation_evidence": [allocation],
        "execution_domain_owners": [
            {
                "execution_domain": "authority-model",
                "ci_phase": "authority",
                "workflow_owner": "future-authority-workflow",
                "required_platforms": ["windows"],
            },
            {
                "execution_domain": "authority-model",
                "ci_phase": "allocation",
                "workflow_owner": "local-allocation-workflow",
                "required_platforms": ["macos"],
            },
        ],
    }
    projected, future = _project_via_public_entrypoint(
        tmp_path, monkeypatch, runner, plan
    )
    assert projected == {("allocation-owner", "macos", "allocation")}
    assert future == {"windows"}


def test_local_owner_projection_accepts_generated_quality_phase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "projection.log", platform=NativePlatform.MACOS)
    quality = {
        "evidence_id": "renamed-structural-owner",
        "ci_phase": "quality",
        "execution_domain": "quality-structural",
        "execution_isolation": "native-base",
        "evidence_class": "structural-policy",
        "required_platforms": ["macos"],
    }
    plan = {
        "evidence": [quality],
        "allocation_evidence": [local_allocation_owner()],
        "execution_domain_owners": [
            {
                "execution_domain": "quality-structural",
                "ci_phase": "quality",
                "workflow_owner": "quality-workflow",
                "required_platforms": ["macos"],
            },
            {
                "execution_domain": "authority-model",
                "ci_phase": "allocation",
                "workflow_owner": "allocation-workflow",
                "required_platforms": ["windows"],
            },
        ],
    }
    projected, future = _project_via_public_entrypoint(
        tmp_path, monkeypatch, runner, plan
    )
    assert projected == {("renamed-structural-owner", "macos", "quality")}
    assert future == {"windows"}


def test_local_owner_projection_does_not_infer_native_linux_from_alpine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "projection.log", platform=NativePlatform.MACOS)
    native_linux = local_allocation_owner("linux")
    alpine = {
        "evidence_id": "alpine-owner",
        "ci_phase": "stress",
        "execution_domain": "linux-musl-certification",
        "execution_isolation": "alpine-musl",
        "required_platforms": ["linux"],
    }
    workflow = [
        {
            "execution_domain": "authority-model",
            "ci_phase": "allocation",
            "workflow_owner": "native-linux-workflow",
            "required_platforms": ["linux"],
        },
        {
            "execution_domain": "linux-musl-certification",
            "ci_phase": "stress",
            "workflow_owner": "alpine-workflow",
            "required_platforms": ["linux"],
        },
    ]
    projected, future = _project_via_public_entrypoint(
        tmp_path,
        monkeypatch,
        runner,
        {
            "evidence": [alpine],
            "allocation_evidence": [native_linux],
            "execution_domain_owners": workflow,
        },
    )
    assert projected == {("alpine-owner", "linux", "alpine-runtime")}
    assert future == {"linux"}


def test_local_candidate_image_build_requires_canonical_staged_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "image.log", platform=NativePlatform.MACOS)
    finished: list[bool] = []
    monkeypatch.setattr("ci.pkthere_ci.runner.ROOT", tmp_path)
    monkeypatch.setattr(runner, "_begin_behavioral_phase", _active_phase)

    def finish(_claimed: bool, *, succeeded: bool = False) -> None:
        finished.append(succeeded)

    monkeypatch.setattr(runner, "_finish_behavioral_phase", finish)
    with pytest.raises(FileNotFoundError):
        runner._build_local_candidate_image()
    assert finished == [False]


def test_local_candidate_image_build_uses_tree_bound_content_addressed_tag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = tmp_path / ".artifacts/alpine/portable-artifact-evidence.json"
    manifest.parent.mkdir(parents=True)
    identities = {
        "candidate_tree": "tree-v83",
        "runtime_tree": "runtime-v83",
        "object_format": "sha1",
    }
    manifest.write_text(json.dumps(identities), encoding="utf-8")
    plan = tmp_path / "audit/candidate-plan.json"
    plan.parent.mkdir()
    plan.write_text("plan\n", encoding="utf-8")
    runner = TestRunner(tmp_path / "image.log", platform=NativePlatform.MACOS)
    commands: list[tuple[str, ...]] = []
    verified: list[Path] = []
    monkeypatch.setattr("ci.pkthere_ci.runner.ROOT", tmp_path)
    monkeypatch.setattr(runner, "_begin_behavioral_phase", _active_phase)
    monkeypatch.setattr(runner, "_finish_behavioral_phase", _ignore_call)

    def record_command(
        _label: str, command: tuple[str, ...], **_kwargs: object
    ) -> None:
        commands.append(command)

    def plan_path(_root: Path) -> Path:
        return plan

    def catalog(_path: Path) -> dict[str, str]:
        return identities

    def verify_image(orchestrator: object) -> None:
        assert isinstance(orchestrator, Orchestrator)
        verified.append(orchestrator.artifact_dir)

    monkeypatch.setattr(runner, "_run", record_command)
    monkeypatch.setattr("ci.pkthere_ci.runner.candidate_plan_path", plan_path)
    monkeypatch.setattr("ci.pkthere_ci.runner.load_catalog", catalog)
    monkeypatch.setattr(
        "docker.alpine.ci.Orchestrator.require_staged_candidate_image", verify_image
    )

    runner._build_local_candidate_image()

    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert commands == [
        (
            "docker",
            "buildx",
            "build",
            "--load",
            "--file",
            "docker/alpine/Dockerfile",
            "--tag",
            f"pkthere-alpine-reality:{digest}",
            "--build-arg",
            f"PKTHERE_CANDIDATE_MANIFEST_SHA256={digest}",
            "--build-arg",
            "PKTHERE_CANDIDATE_TREE=tree-v83",
            "--build-arg",
            "PKTHERE_GIT_OBJECT_FORMAT=sha1",
            "--build-arg",
            "PKTHERE_RUNTIME_TREE=runtime-v83",
            ".",
        )
    ]
    assert verified == [(plan.parent / "image-check").resolve()]


def test_candidate_platform_phase_rejects_preexisting_external_artifact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(
        tmp_path / "candidate-platform.log", platform=NativePlatform.MACOS
    )
    external = tmp_path / "shared-target/pkthere"
    external.parent.mkdir(parents=True)
    external.write_bytes(b"substituted-before-seal")
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))
    finished: list[bool] = []

    def finish(claimed: bool, **_kwargs: object) -> None:
        finished.append(claimed)

    with (
        patch.object(runner, "_begin_behavioral_phase", return_value=True),
        patch.object(runner, "_finish_behavioral_phase", side_effect=finish),
        patch.object(runner, "_run") as execute,
        pytest.raises(RuntimeError, match="candidate-private Cargo target"),
    ):
        runner.platform_ci(app_bin=external)
    execute.assert_not_called()
    assert finished == [True]


def test_candidate_phase_replaces_ambient_target_and_recaptures_after_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = TestRunner(tmp_path / "candidate-phase.log", platform=NativePlatform.MACOS)
    runner.platform_environment["CARGO_TARGET_DIR"] = str(tmp_path / "shared-target")
    private = tmp_path / "isolated/target/candidate-execution"
    shared = tmp_path / "checkout/.artifacts/build-cache"
    plan = tmp_path / "candidate-plan.json"
    plan.write_text("candidate-plan-v1", encoding="utf-8")
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(plan))
    recaptured: list[Path] = []
    runner.runner = Mock(spec=CommandRunner)
    runner.runner.run.return_value = CommandResult(
        argv=("tool", "--version"),
        returncode=0,
        stdout="exact-toolchain-v1",
        stderr="",
        duration_seconds=0.01,
    )

    def cache_state(
        _root: Path, _target: Path, identity: Mapping[str, str]
    ) -> tuple[Path, dict[str, str], Mapping[str, str]]:
        return shared / "authority/state.json", {"candidate_tree": "tree"}, identity

    with (
        patch(
            "ci.pkthere_ci.runner_support.candidate_phase_target",
            return_value=private,
        ),
        patch(
            "ci.pkthere_ci.runner_support.candidate_shared_cache_root",
            return_value=shared,
        ),
        patch(
            "ci.pkthere_ci.runner_support.candidate_plan_path",
            return_value=plan,
        ),
        patch(
            "ci.pkthere_ci.runner_support.exclusive_target_cache_lock",
            return_value=nullcontext(),
        ),
        patch(
            "ci.pkthere_ci.runner_support.prepare_source_aware_target_cache",
            side_effect=cache_state,
        ),
        patch(
            "ci.pkthere_ci.runner_support.require_isolated_candidate_root",
            side_effect=recaptured.append,
        ),
    ):
        assert runner._begin_behavioral_phase(
            "authority", (("cargo", "test", "--locked"),)
        )
        runner._record_candidate_cargo_invocation(("cargo", "test", "--locked"))
        with pytest.raises(RuntimeError, match="precomputed cache identity"):
            runner._record_candidate_cargo_invocation(
                ("cargo", "test", "--all-features")
            )
        runner._finish_behavioral_phase(True)
    target = Path(runner.platform_environment["CARGO_TARGET_DIR"])
    assert target.parent == shared / "authority"
    assert runner.platform_environment["PKTHERE_AUTHORITY_TARGET_DIR"] == str(target)
    assert recaptured == [ROOT]


def test_rejected_runner_preserves_logs_and_separate_phase_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prior = tmp_path / "prior.log"
    prior.write_bytes(b"prior receipt")
    first = TestRunner(prior, platform=NativePlatform.MACOS)
    second = TestRunner(tmp_path / "unopened.log", platform=NativePlatform.MACOS)
    plan = tmp_path / "plan.json"
    plan.write_bytes(b"plan")
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(plan))
    with (
        patch(
            "ci.pkthere_ci.runner_support.candidate_phase_target",
            return_value=tmp_path / "execution",
        ),
        patch("ci.pkthere_ci.runner_support.candidate_plan_path", return_value=plan),
        patch("ci.pkthere_ci.runner_support.require_isolated_candidate_root"),
    ):
        for runner in (first, second):
            assert runner._begin_behavioral_phase("native", ())
        with pytest.raises(RuntimeError, match="cannot overlap"):
            first._begin_behavioral_phase("native", ())
        assert first._candidate_sealed_root != second._candidate_sealed_root
        assert prior.read_bytes() == b"prior receipt"
        assert not second.log_file.exists()
        for runner in (first, second):
            runner._finish_behavioral_phase(True, succeeded=False)


def test_candidate_artifact_mutation_during_sealing_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "target/debug/pkthere"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"compiled-candidate")
    runner = TestRunner(tmp_path / "candidate-seal.log", platform=NativePlatform.MACOS)
    runner.platform_environment["CARGO_TARGET_DIR"] = str(tmp_path / "private-target")
    runner._candidate_sealed_root = tmp_path / "isolated/sealed"
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))

    def copy_then_replace(source_path: Path, destination: Path) -> None:
        shutil.copyfile(source_path, destination)
        source_path.write_bytes(b"substituted-after-build")

    with (
        patch(
            "ci.pkthere_ci.runner_support.shutil.copy2", side_effect=copy_then_replace
        ),
        pytest.raises(RuntimeError, match="changed while it was sealed"),
    ):
        runner._seal_candidate_artifact(source, "application")


def test_failed_candidate_recapture_releases_cache_without_committing_state(
    tmp_path: Path,
) -> None:
    runner = TestRunner(
        tmp_path / "candidate-finish.log", platform=NativePlatform.MACOS
    )
    lease = MagicMock()
    runner._candidate_cache_lease = lease
    runner._candidate_cache_state = (
        tmp_path / "state.json",
        {"candidate_tree": "tree-v1"},
        {"toolchain_identity": "toolchain-v1"},
    )
    plan = tmp_path / "candidate-plan.json"
    plan.write_bytes(b"candidate-plan-v1")
    runner._candidate_plan_identity = (plan, sha256_file(plan))
    with (
        patch(
            "ci.pkthere_ci.runner_support.require_isolated_candidate_root",
            side_effect=RuntimeError("tree changed"),
        ),
        patch(
            "ci.pkthere_ci.runner_support.commit_source_aware_target_cache"
        ) as commit,
        pytest.raises(RuntimeError, match="tree changed"),
    ):
        runner._finish_behavioral_phase(True, succeeded=True)
    commit.assert_not_called()
    lease.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("failure", [None, RuntimeError, KeyboardInterrupt])
def test_cargo_driven_candidate_tests_use_private_behavior_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: type[BaseException] | None,
) -> None:
    runner = TestRunner(tmp_path / "candidate-tests.log", platform=NativePlatform.MACOS)
    shared = tmp_path / "checkout/.artifacts/build-cache/native"
    runner.platform_environment["CARGO_TARGET_DIR"] = str(shared)
    sealed = tmp_path / "isolated/sealed"
    sealed.mkdir(parents=True)
    receipt_input = sealed / "test"
    receipt_input.write_bytes(b"sealed")
    monkeypatch.setattr(runner, "_candidate_sealed_root", sealed)
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))
    with (
        pytest.raises(failure) if failure else nullcontext(),
        runner.documentation_environment({"TEST_APP_BIN": "app"}) as env,
    ):
        assert env is not None and env["TEST_APP_BIN"] == "app"
        private = Path(env["CARGO_TARGET_DIR"])
        assert private.parent == sealed.parent and private != sealed
        (private / "build").write_bytes(b"reproducible")
        if failure:
            raise failure()
    assert not private.exists()
    assert receipt_input.read_bytes() == b"sealed"
    assert runner.platform_environment["CARGO_TARGET_DIR"] == str(shared)


@pytest.mark.parametrize(
    ("summary", "stderr"),
    [
        ("1 test, 0 benchmarks", ""),
        ("", "1 test, 0 benchmarks"),
        ("2 tests, 0 benchmarks", ""),
        ("renamed::required_fixture: test\n2 tests, 0 benchmarks", ""),
    ],
)
def test_candidate_workspace_discovery_seals_every_cargo_test_artifact(
    summary: str,
    stderr: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable = tmp_path / "target/deps/renamed-test"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"harness")
    build_output = "\n".join(
        (
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "target": {"name": "renamed_target"},
                    "profile": {"test": True},
                    "executable": str(executable),
                }
            ),
            json.dumps({"reason": "build-finished", "success": True}),
        )
    )
    runner = TestRunner(tmp_path / "candidate-discovery.log")
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))
    workspace_compile = (
        "cargo",
        "test",
        "--locked",
        "--no-fail-fast",
        *WORKSPACE_TARGETS,
        "--no-run",
        "--message-format=json-render-diagnostics",
    )
    runner._candidate_cache_state = (
        tmp_path / "cache-state.json",
        {"candidate_tree": "tree"},
        {"cargo_invocations": json.dumps((workspace_compile,))},
    )
    expected = Mock(test_name="renamed::required_fixture")
    with (
        patch.object(
            runner,
            "_run",
            side_effect=(
                CommandResult(("cargo",), 0, build_output, "", 0.1),
                CommandResult(
                    (str(executable), "--list"),
                    0,
                    f"renamed::required_fixture: test\n\n{summary}\n",
                    stderr,
                    0.01,
                ),
            ),
        ),
        patch.object(
            runner, "_seal_candidate_artifact", return_value=executable
        ) as seal,
        patch("ci.pkthere_ci.runner_support.privileged_icmp_tests", return_value=()),
        patch(
            "ci.pkthere_ci.runner_support.raw_socket_reality_test",
            return_value=expected,
        ),
    ):
        if summary != "1 test, 0 benchmarks":
            with pytest.raises(RuntimeError, match="invalid test listing"):
                runner._discover_sealed_candidate_workspace_tests()
            assert not runner._candidate_workspace_tests
            return
        assert runner._discover_sealed_candidate_workspace_tests() == frozenset(
            {"renamed::required_fixture"}
        )
    seal.assert_called_once_with(executable, "workspace-test-0-renamed_target")
    assert runner._candidate_workspace_tests == (executable,)


def test_candidate_workspace_execution_continues_after_one_harness_fails(
    tmp_path: Path,
) -> None:
    first = tmp_path / "sealed/first"
    second = tmp_path / "sealed/second"
    runner = TestRunner(tmp_path / "candidate-execution.log")
    runner._candidate_workspace_tests = (first, second)
    failure = subprocess.CalledProcessError(
        101,
        (str(first),),
        output="first failed",
        stderr="failure detail",
    )
    success = CommandResult(
        (str(second),),
        0,
        "test renamed::second ... ok\n",
        "",
        0.01,
    )
    with (
        patch.object(runner, "_run", side_effect=(failure, success)) as execute,
        pytest.raises(subprocess.CalledProcessError),
    ):
        runner._run_sealed_candidate_workspace_tests(frozenset(), None)
    assert execute.call_count == 2


def test_explicit_empty_native_discovery_cannot_fall_back_to_another_inventory(
    tmp_path: Path,
) -> None:
    runner = TestRunner(tmp_path / "empty-native.log", platform=NativePlatform.MACOS)
    with (
        patch.object(runner, "_discover_workspace_tests") as discover,
        patch.object(runner, "_run") as execute,
        pytest.raises(RuntimeError, match="zero tests"),
    ):
        runner.native(discovered=frozenset())
    discover.assert_not_called()
    execute.assert_not_called()


@pytest.mark.parametrize("object_format", ("sha1", "sha256", None))
def test_alpine_candidate_output_publishes_exact_manifest_digest(
    object_format: str | None,
    noncandidate_runner_environment: None,
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        runner = TestRunner(root / "candidate-output.log")
        output = root / "github-output.txt"
        manifest = root / ".artifacts/alpine/portable-artifact-evidence.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(
            json.dumps(
                {
                    "candidate_tree": "candidate-tree-v9",
                    "runtime_tree": "runtime-tree-v9",
                    "object_format": object_format,
                }
            ),
            encoding="utf-8",
        )
        with (
            patch("ci.pkthere_ci.runner.ROOT", root),
            patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
        ):
            if object_format is None:
                with pytest.raises(TypeError, match="Git object format"):
                    runner.alpine_candidate_output()
                assert not output.exists()
                return
            runner.alpine_candidate_output()
        expected = sha256_file(manifest)
        assert output.read_text(encoding="utf-8") == (
            f"manifest_sha256={expected}\n"
            "candidate_tree=candidate-tree-v9\n"
            "runtime_tree=runtime-tree-v9\n"
            f"object_format={object_format}\n"
        )


def test_python_tooling_covers_every_workspace_source() -> None:
    configuration = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    plan = load_catalog(candidate_plan_path(ROOT))
    assert "python_sources" not in plan
    assert configuration["tool"]["mypy"]["files"] == ["ci", "docker"]
    assert configuration["tool"]["pytest"]["ini_options"]["testpaths"] == [
        "ci/tests",
        "docker/alpine/tests",
    ]
    inventory = QualityInventory(
        python=("sample.py",),
        toml=("Cargo.toml",),
        shell=("sample.sh",),
        benchmarks=(("renamed-package", "deep-benchmark"),),
    )
    planned_commands = (
        *quality_bootstrap_commands(ROOT),
        *quality_commands(ROOT, inventory),
    )
    planned = tuple(
        argument for command in planned_commands for argument in command.arguments
    )
    formatting = tuple(
        command.arguments
        for command in planned_commands
        if command.arguments[0] == "rustfmt"
        or command.arguments[:2] == ("cargo", "fmt")
    )
    assert formatting == (("cargo", "fmt", "--all", "--", "--check"),)
    tools = load_ci_tool_versions(ROOT)
    assert f"ruff=={tools.ruff}" in planned
    assert f"mypy=={tools.mypy}" in planned
    assert "pytest" in planned
    assert "sample.py" in planned
    benchmarks = tuple(
        command.arguments
        for command in planned_commands
        if command.arguments[:2] == ("cargo", "bench")
    )
    assert benchmarks == (
        (
            "cargo",
            "bench",
            "--locked",
            "-p",
            "renamed-package",
            "--bench",
            "deep-benchmark",
            "--all-features",
            "--no-run",
        ),
    )


def test_ci_tool_versions_have_one_toml_authority() -> None:
    tools = load_ci_tool_versions(ROOT)
    inventory = QualityInventory(
        python=("sample.py",),
        toml=("Cargo.toml",),
        shell=("sample.sh",),
    )
    quality = tuple(
        argument
        for command in quality_commands(ROOT, inventory)
        for argument in command.arguments
    )
    bootstrap = tuple(
        argument
        for command in quality_bootstrap_commands(ROOT)
        for argument in command.arguments
    )
    aarch64 = tuple(
        argument
        for command in aarch64_musl_commands(ROOT)
        for argument in command.arguments
    )
    miri = tuple(
        argument
        for command in miri_setup_commands(ROOT)
        for argument in command.arguments
    )
    alpine = tuple(
        argument
        for command in (*alpine_build_commands(), *alpine_runtime_commands())
        for argument in command.arguments
    )
    assert f"ruff=={tools.ruff}" in bootstrap
    assert f"pytest=={tools.pytest}" in bootstrap
    assert tools.taplo_cli in bootstrap
    assert f"prettier@{tools.prettier}" in quality
    assert f"yamllint=={tools.yamllint}" in bootstrap
    assert tools.shellcheck_image in quality
    assert tools.shfmt_image in quality
    assert tools.actionlint_image in quality
    assert tools.cross_revision in aarch64
    assert f"+{tools.miri_toolchain}" in miri
    assert (
        "rustup",
        "component",
        "add",
        "miri",
        "--toolchain",
        tools.miri_toolchain,
    ) in {command.arguments for command in miri_setup_commands(ROOT)}
    assert "docker.alpine.portable_build" in aarch64
    assert "--output" not in aarch64
    assert "--archive-output" in aarch64
    assert "cross-artifacts/alpine" in aarch64
    assert "docker.alpine.portable_build" in alpine
    assert "docker.alpine.ci" in alpine
    synthetic = {
        "actionlint_image": "example/actionlint:9.8.7",
        "cross_revision": "0123456789abcdef",
        "mypy": "9.8.6",
        "miri_toolchain": "nightly-2099-01-01",
        "prettier": "9.8.4",
        "pytest": "9.8.8",
        "ruff": "9.8.3",
        "shellcheck_image": "example/shellcheck:9.8.9",
        "shfmt_image": "example/shfmt:9.8.2",
        "taplo_cli": "9.8.1",
        "yamllint": "9.8.0",
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        entries = "\n".join(
            (f'{name} = "{value}"' for name, value in synthetic.items())
        )
        (root / "pyproject.toml").write_text(
            f"[tool.pkthere.ci-tools]\n{entries}\n", encoding="utf-8"
        )
        synthetic_quality = tuple(
            argument
            for command in quality_commands(root, inventory)
            for argument in command.arguments
        )
        synthetic_bootstrap = tuple(
            argument
            for command in quality_bootstrap_commands(root)
            for argument in command.arguments
        )
        synthetic_aarch64 = tuple(
            argument
            for command in aarch64_musl_commands(root)
            for argument in command.arguments
        )
        synthetic_miri = tuple(
            argument
            for command in miri_setup_commands(root)
            for argument in command.arguments
        )
        synthetic_tools = load_ci_tool_versions(root)
    assert synthetic_tools.miri_toolchain == synthetic["miri_toolchain"]
    for name, value in synthetic.items():
        planned = (
            synthetic_aarch64
            if name == "cross_revision"
            else synthetic_miri
            if name == "miri_toolchain"
            else synthetic_bootstrap
            if name in {"mypy", "ruff", "yamllint", "pytest", "taplo_cli"}
            else synthetic_quality
        )
        assert any(value in argument for argument in planned)


def test_shell_quality_runs_only_when_candidate_contains_shell_sources() -> None:
    empty = QualityInventory(python=("sample.py",), toml=("Cargo.toml",), shell=())
    present = QualityInventory(
        python=("sample.py",), toml=("Cargo.toml",), shell=("renamed.sh",)
    )
    assert not any(
        "shell" in item.label.lower() for item in quality_commands(ROOT, empty)
    )
    shell = tuple(
        item
        for item in quality_commands(ROOT, present)
        if "shell" in item.label.lower()
    )
    assert len(shell) == 2
    assert all("renamed.sh" in item.arguments for item in shell)


def test_quality_bootstrap_removes_ambient_pip_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = TestRunner(tmp_path / "quality.log", platform=NativePlatform.MACOS)
    monkeypatch.setenv("PIP_NO_COMPILE", "0")
    monkeypatch.setenv("pip_compile", "1")
    monkeypatch.setenv("PIP_CONFIG_FILE", str(tmp_path / "foreign.conf"))
    monkeypatch.setenv("PIP_INDEX_URL", "https://example.invalid/simple")
    with patch.object(runner, "_guarded_commands") as execute:
        runner.quality_bootstrap()
    environment = execute.call_args.kwargs["environment"]
    assert not any(
        key.upper() in {"PIP_NO_COMPILE", "PIP_COMPILE"} for key in environment
    )
    assert environment["PIP_CONFIG_FILE"] == os.devnull
    assert environment["PYTHONDONTWRITEBYTECODE"] == "1"
    assert environment["PIP_INDEX_URL"] == "https://example.invalid/simple"
    pip = next(
        item.arguments for item in execute.call_args.args[1] if "pip" in item.arguments
    )
    assert pip[1:4] == ("-I", "-B", "-m")
    assert "--no-compile" in pip


def test_quality_bootstrap_rejects_platform_pip_override(tmp_path: Path) -> None:
    runner = TestRunner(tmp_path / "quality.log", platform=NativePlatform.MACOS)
    runner.platform_environment["pip_compile"] = "1"
    with pytest.raises(RuntimeError, match="pip bootstrap override"):
        runner.quality_bootstrap()


def test_quality_pip_install_avoids_bytecode_under_poisoned_ambient_config(
    tmp_path: Path,
) -> None:
    wheel = tmp_path / "bootstrap_fixture-1.0-py3-none-any.whl"
    members = {
        "bootstrap_fixture/__init__.py": "VALUE = 1\n",
        "bootstrap_fixture-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: bootstrap-fixture\nVersion: 1.0\n",
        "bootstrap_fixture-1.0.dist-info/WHEEL": "Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = "bootstrap_fixture-1.0.dist-info/RECORD"
    members[record] = "".join(f"{name},,\n" for name in (*members, record))
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, contents in members.items():
            archive.writestr(name, contents)
    configuration = tmp_path / "foreign-pip.conf"
    configuration.write_text("[install]\ncompile = true\n", encoding="utf-8")
    environment = quality_bootstrap_environment(
        {
            "PATH": os.environ.get("PATH", ""),
            "PIP_COMPILE": "1",
            "PIP_NO_COMPILE": "0",
            "PIP_CONFIG_FILE": str(configuration),
        }
    )
    target = tmp_path / "installed"
    result = CommandRunner().run(
        (
            sys.executable,
            "-I",
            "-B",
            "-m",
            "pip",
            "install",
            "--no-compile",
            "--no-index",
            "--no-deps",
            "--target",
            str(target),
            str(wheel),
        ),
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        timeout_seconds=30,
    )
    assert result.returncode == 0
    assert (target / "bootstrap_fixture/__init__.py").is_file()
    assert not tuple(target.rglob("*.pyc"))


def test_quality_python_commands_disable_bytecode_in_isolated_mode() -> None:
    inventory = QualityInventory(python=("sample.py",), toml=(), shell=())
    commands = (*quality_bootstrap_commands(ROOT), *quality_commands(ROOT, inventory))
    required = {"pip", "ruff", "yamllint", "mypy", "pytest", "venv"}
    observed: set[str] = set()
    for command in commands:
        arguments = command.arguments
        if "-m" not in arguments:
            continue
        module = arguments[arguments.index("-m") + 1]
        if module in required:
            observed.add(module)
            assert arguments[1:4] == ("-I", "-B", "-m")
        if module == "pip":
            assert "--no-compile" in arguments
    assert observed == required


def test_ci_launcher_propagates_command_failure_to_its_process() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        result = CommandRunner().run(
            [
                sys.executable,
                "-m",
                "ci.pkthere_ci",
                "not-a-valid-command",
                "--log",
                str(Path(temporary) / "runner.log"),
            ],
            timeout_seconds=5.0,
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
    assert result.returncode != 0
    assert "invalid choice" in result.stderr


def test_ci_module_does_not_swallow_runner_failure() -> None:
    arguments = argparse.Namespace(
        command="quality",
        log=Path("quality.log"),
        cpu_policy="portable",
        target=None,
        app_bin=None,
        privileged_app_bin=None,
        result=None,
        evidence_dir=Path("evidence"),
    )
    with (
        patch.object(runner_module, "parse_args", return_value=arguments),
        patch.object(
            TestRunner,
            "quality",
            side_effect=subprocess.CalledProcessError(101, ("cargo", "test")),
        ),
        pytest.raises(subprocess.CalledProcessError),
    ):
        runner_module.main()


def test_ci_runner_rejects_a_failed_selected_test_command() -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("cargo", "test"),
        returncode=101,
        stdout="test selected_case ... FAILED\n",
        stderr="error: test failed\n",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "runner.log", runner=cast(CommandRunner, mocked_runner)
        )
        with pytest.raises(
            subprocess.CalledProcessError, match="returned non-zero exit status 101"
        ):
            runner.quality_bootstrap()


def test_ordinary_native_command_excludes_every_generated_phase_owner_exactly() -> None:
    command = workspace_test_command(excluded_tests=catalog_owned_test_names())
    harness = command[command.index("--") + 1 :]
    assert "--exact" in harness
    skips = tuple(
        harness[index + 1]
        for index, argument in enumerate(harness[:-1])
        if argument == "--skip"
    )
    assert set(skips) == catalog_owned_test_names()
    assert len(skips) == len(catalog_owned_test_names())


@pytest.mark.parametrize("listing_valid", [True, False])
def test_raw_semantic_listing_uses_resolved_executable_before_grant(
    tmp_path: Path, listing_valid: bool
) -> None:
    selection = CargoTestSelection(
        evidence_id="renamed-raw-owner",
        package="renamed-package",
        target_flag="--bin",
        target_name="renamed-target",
        test_name="deep::renamed_case",
        staged_executable="renamed-test",
        required_platforms=frozenset({"linux"}),
        ignored=True,
        evidence_class="capability-semantic",
        ci_phase="platform-reality-native",
        execution_isolation=ExecutionIsolation.NATIVE_RAW,
    )
    base = tmp_path / "renamed-target"
    base.write_bytes(b"binary")
    runner = TestRunner(tmp_path / "raw.log", platform=NativePlatform.LINUX)
    listing = CommandResult(
        (str(base), "--list"),
        0,
        ("deep::renamed_case: test\n" if listing_valid else "foreign::case: test\n")
        + "\n1 test, 0 benchmarks\n",
        "",
        0.1,
    )
    completed = CommandResult(("privileged",), 0, "", "", 0.1)
    with (
        patch(
            "ci.pkthere_ci.reality_runner.resolve_test_executable", return_value=base
        ) as resolve,
        patch.object(
            CargoTestSelection,
            "invariant_id",
            new_callable=PropertyMock,
            return_value="renamed-invariant",
        ),
        patch.object(runner, "_prepare_privileged_copy") as grant,
        patch.object(runner, "_destroy_privileged_copy") as cleanup,
        patch.object(runner, "_run", side_effect=[listing, completed]) as run,
    ):
        if listing_valid:
            assert runner._run_privileged_selection(selection, {}) is completed
            grant.assert_called_once()
            cleanup.assert_called_once()
            assert len(run.call_args_list) == 2
            assert run.call_args_list[1].args[1][0].endswith("-semantic-priv")
        else:
            with pytest.raises(RuntimeError, match="must be listed once"):
                runner._run_privileged_selection(selection, {})
            grant.assert_not_called()
            cleanup.assert_not_called()
            assert len(run.call_args_list) == 1
    assert run.call_args_list[0].args[1] == (str(base), "--list")
    assert run.call_args_list[0].kwargs["timeout_seconds"] > 0
    assert resolve.call_args.kwargs["target_flag"] == "--bin"
    assert resolve.call_args.args == ("renamed-package", "renamed-target")


def test_raw_native_base_runs_its_exact_cargo_target_without_inventory_compile(
    tmp_path: Path,
) -> None:
    selection = CargoTestSelection(
        evidence_id="renamed-base-owner",
        package="renamed-package",
        target_flag="--lib",
        target_name=None,
        test_name="deep::renamed_case",
        staged_executable="renamed-test",
        required_platforms=frozenset({"linux"}),
        ignored=True,
        evidence_class="platform-reality",
        ci_phase="platform-reality-native",
        execution_isolation=ExecutionIsolation.NATIVE_BASE,
    )
    runner = TestRunner(tmp_path / "raw.log", platform=NativePlatform.LINUX)
    with (
        patch("ci.pkthere_ci.reality_runner.resolve_test_executable") as resolve,
        patch.object(runner, "_run") as run,
    ):
        runner._run_privileged_selection(selection, {"TEST_APP_BIN": "app"})
    resolve.assert_not_called()
    assert run.call_count == 1
    assert run.call_args.args[1] == selection.cargo_arguments()
    assert "--list" not in run.call_args.args[1]
    assert run.call_args.kwargs["environment_overrides"] == {"TEST_APP_BIN": "app"}


def test_raw_reality_failure_cannot_unlock_privileged_semantic_tests() -> None:
    mocked_runner = Mock(spec=CommandRunner)
    listing = CommandResult(
        argv=("socket-reality-test", "--list"),
        returncode=0,
        stdout=f"{raw_socket_reality_test().test_name}: test\n\n1 test, 0 benchmarks\n",
        stderr="",
        duration_seconds=0.1,
    )
    failure = subprocess.CalledProcessError(1, ("socket-reality-test",))
    mocked_runner.run.side_effect = (listing, failure)
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "raw.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.LINUX,
        )
        with pytest.raises(subprocess.CalledProcessError):
            runner.raw_reality(
                test_app_bin=Path(temporary) / "pkthere-priv",
                test_executable=Path(temporary) / "socket-reality-priv",
                discovered=frozenset(
                    selection.test_name for selection in privileged_icmp_tests()
                ),
            )
    assert mocked_runner.run.call_count == 2


def test_native_suite_runs_every_test_target_and_docs_before_failing(
    noncandidate_runner_environment: None,
) -> None:
    command = workspace_test_command()
    assert "--no-fail-fast" in command
    mocked_runner = Mock(spec=CommandRunner)
    calls = 0

    def native_result(command: tuple[str, ...], **_: object) -> CommandResult:
        nonlocal calls
        calls += 1
        return CommandResult(
            argv=tuple(command),
            returncode=101 if calls == 1 else 0,
            stdout="test result: FAILED\n" if calls == 1 else "test result: ok\n",
            stderr="",
            duration_seconds=0.1,
        )

    mocked_runner.run.side_effect = native_result
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "native.log", runner=cast(CommandRunner, mocked_runner)
        )
        with pytest.raises(ExceptionGroup, match="native Rust test failures"):
            runner.native(discovered=frozenset({"already-discovered"}))
    assert calls == 2
    first, second = mocked_runner.run.call_args_list
    assert "--no-fail-fast" in first.args[0]
    assert "--doc" in second.args[0]


def test_artifact_profiles_execute_only_their_canonical_command_plans(
    noncandidate_runner_environment: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("placeholder",), returncode=0, stdout="", stderr="", duration_seconds=0.1
    )
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "artifact.log", runner=cast(CommandRunner, mocked_runner)
        )
        for method, commands in (
            (runner.aarch64_musl, aarch64_musl_commands(ROOT)),
            (runner.alpine_build, alpine_build_commands()),
            (runner.alpine_runtime, alpine_runtime_commands()),
        ):
            mocked_runner.reset_mock()
            method()
            assert [
                tuple(call.args[0]) for call in mocked_runner.run.call_args_list
            ] == [command.arguments for command in commands]


def test_ci_tool_output_profile_uses_the_toml_authority() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        output = root / "github-output"
        runner = TestRunner(root / "profile.log")
        with patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
            runner.ci_tool_outputs()
        published = dict(
            line.split("=", 1)
            for line in output.read_text(encoding="utf-8").splitlines()
        )
    version = published.pop("rust_quality_toolchain")
    production = [
        command.arguments
        for command in quality_commands(ROOT, QualityInventory((), (), ()))
        if "clippy" in command.arguments and "-p" in command.arguments
    ]
    assert production and all(args[1] == f"+{version}" for args in production)
    assert published == vars(load_ci_tool_versions(ROOT))


@pytest.fixture
def mocked_platform_boundary(
    noncandidate_runner_environment: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Isolate mocked orchestration; live-plan behavior has its own tests."""

    def reject_live_plan(_repository: Path) -> tuple[Path | None, str]:
        raise AssertionError("mocked platform test invoked live candidate discovery")

    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan._generated_candidate_plan_result",
        reject_live_plan,
    )

    def scoped_phase(_root: Path) -> object:
        return nullcontext()

    def remove_copy(_runner: TestRunner, path: Path) -> None:
        path.unlink(missing_ok=True)

    monkeypatch.setattr("ci.pkthere_ci.runner.candidate_plan_phase", scoped_phase)
    monkeypatch.setattr(TestRunner, "_destroy_privileged_copy", remove_copy)


def test_mocked_platform_boundary_rejects_live_candidate_discovery(
    mocked_platform_boundary: None,
) -> None:
    with pytest.raises(AssertionError, match="invoked live candidate discovery"):
        candidate_plan_path(ROOT)


def test_native_platform_profile_owns_the_complete_fail_fast_lifecycle(
    mocked_platform_boundary: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary:
        app = Path(temporary) / "pkthere"
        app.write_bytes(b"test executable")
        reality = Path(temporary) / "socket-reality"
        reality.write_bytes(b"test reality executable")
        platform = native_platform()
        privileged = Path(temporary) / "pkthere-priv"
        runner = TestRunner(
            Path(temporary) / "platform.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=platform,
        )
        discovered = frozenset({"owned_test"})
        with (
            patch.object(runner, "_discover_workspace_tests", return_value=discovered),
            patch.object(
                runner, "_resolve_socket_reality_executable", return_value=reality
            ),
            patch.object(runner, "unprivileged_reality") as unprivileged,
            patch.object(runner, "native") as native,
            patch.object(runner, "authority_audit") as authority,
            patch.object(runner, "_prepare_privileged_copy", side_effect=copy_artifact),
            patch.object(runner, "raw_reality") as raw,
        ):
            runner.platform_ci(app_bin=app, privileged_app_bin=privileged)
    native.assert_called_once_with(test_app_bin=app, discovered=discovered)
    authority.assert_not_called()
    unprivileged.assert_called_once_with(test_app_bin=app, executable=reality)
    raw.assert_called_once_with(
        test_app_bin=privileged,
        test_executable=reality.with_name("socket-reality-priv"),
        discovered=discovered,
    )


def test_windows_and_freebsd_use_the_same_privilege_isolated_order(
    mocked_platform_boundary: None,
) -> None:
    for platform in (NativePlatform.WINDOWS, NativePlatform.FREEBSD):
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "build"),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            suffix = ".exe" if platform is NativePlatform.WINDOWS else ""
            app = Path(temporary) / f"pkthere{suffix}"
            privileged = Path(temporary) / f"pkthere-priv{suffix}"
            reality = Path(temporary) / f"socket-reality{suffix}"
            app.write_bytes(b"test executable")
            reality.write_bytes(b"test reality executable")
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=platform,
            )
            events: list[str] = []

            def prepare_copy(
                source: Path, destination: Path, event_log: list[str] = events
            ) -> None:
                event_log.append("prepare")
                copy_artifact(source, destination)

            def unprivileged(
                *, event_log: list[str] = events, **_kwargs: object
            ) -> None:
                event_log.append("unprivileged")

            def raw(*, event_log: list[str] = events, **_kwargs: object) -> None:
                event_log.append("raw-reality")

            def native(*, event_log: list[str] = events, **_kwargs: object) -> None:
                event_log.append("native")

            def authority(event_log: list[str] = events) -> None:
                event_log.append("authority-audit")

            with (
                patch.object(runner, "_configure_freebsd_privilege_drop"),
                patch.object(
                    runner,
                    "_discover_workspace_tests",
                    return_value=frozenset({"owned_test"}),
                ),
                patch.object(
                    runner, "_resolve_socket_reality_executable", return_value=reality
                ),
                patch.object(
                    runner,
                    "unprivileged_reality",
                    side_effect=unprivileged,
                ),
                patch.object(
                    runner,
                    "raw_reality",
                    side_effect=raw,
                ),
                patch.object(
                    runner,
                    "native",
                    side_effect=native,
                ),
                patch.object(
                    runner,
                    "authority_audit",
                    side_effect=authority,
                ),
                patch.object(
                    runner, "_prepare_privileged_copy", side_effect=prepare_copy
                ),
            ):
                runner.platform_ci(app_bin=app, privileged_app_bin=privileged)
        assert events == ["unprivileged", "prepare", "prepare", "raw-reality", "native"]


def test_windows_unprivileged_reality_uses_restricted_child_token(
    tmp_path: Path,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    selection = Mock(spec=CargoTestSelection)
    selection.evidence_id = "restricted-reality"
    selection.test_name = "nested::restricted_reality"
    selection.execution_isolation = ExecutionIsolation.WINDOWS_RESTRICTED
    selection.executable_arguments.return_value = (
        "socket-reality.exe",
        "nested::restricted_reality",
        "--exact",
    )
    mocked_runner.run.side_effect = [
        CommandResult(("socket-reality.exe", "--list"), 0, "", "", 0.1),
        CommandResult(
            ("socket-reality.exe",),
            0,
            "running 1 test\ntest nested::restricted_reality ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
            "",
            0.1,
        ),
    ]
    app = tmp_path / "app.exe"
    reality = tmp_path / "socket-reality.exe"
    app.write_bytes(b"app")
    reality.write_bytes(b"reality")
    runner = TestRunner(
        tmp_path / "platform.log",
        runner=cast(CommandRunner, mocked_runner),
        platform=NativePlatform.WINDOWS,
    )
    with (
        patch(
            "ci.pkthere_ci.reality_runner.unprivileged_socket_reality_tests",
            return_value=(selection,),
        ),
        patch(
            "ci.pkthere_ci.reality_runner.parse_socket_capability_terminals",
            return_value=(),
        ),
        patch(
            "ci.pkthere_ci.reality_runner.capability_owned_semantic_tests",
            return_value=(),
        ),
        patch.object(runner, "_run_runtime_capability_probes", return_value=((), [])),
        patch.object(runner, "_run_capability_owned_semantic_tests"),
    ):
        runner.unprivileged_reality(test_app_bin=app, executable=reality)
    calls = mocked_runner.run.call_args_list
    assert len(calls) == 2
    assert not calls[0].kwargs["windows_restricted"]
    assert calls[1].kwargs["windows_restricted"]


def test_runtime_capability_probe_uses_typed_terminal_not_test_exit_as_proof(
    tmp_path: Path,
) -> None:
    executable = tmp_path / "worker-modes"
    executable.write_bytes(b"probe")
    selection = Mock()
    selection.evidence_id = "renamed-ready-publication-probe"
    selection.capabilities = frozenset({"renamed-ready-publication-capability"})
    selection.target_name = "worker_modes"
    selection.package = "pkthere"
    selection.target_flag = "--test"
    selection.test_name = "deep::renamed_ready_publication_probe"
    selection.executable_arguments.return_value = (
        str(executable),
        selection.test_name,
        "--exact",
        "--ignored",
    )
    listing = CommandResult(
        argv=(str(executable), "--list"),
        returncode=0,
        stdout=f"{selection.test_name}: test\n",
        stderr="",
        duration_seconds=0.01,
    )
    terminal = {
        "capability": "renamed-ready-publication-capability",
        "terminal_result": {
            "kind": "Unavailable",
            "reason": "MissingFixture",
            "failed_stage": "peer-fixture-discovery",
        },
        "execution_fingerprint": {
            "os": "test-os",
            "architecture": "test-arch",
            "fixture_kind": "renamed-peer-v1",
            "probe": "renamed-consumer-visible-publication-v1",
        },
    }
    executed = CommandResult(
        argv=selection.executable_arguments.return_value,
        returncode=0,
        stdout="test result: ok. 1 passed; 0 failed\n",
        stderr="runtime-capability " + json.dumps(terminal, sort_keys=True),
        duration_seconds=0.01,
    )
    runner = TestRunner(tmp_path / "probe.log", platform=NativePlatform.MACOS)
    with (
        patch(
            "ci.pkthere_ci.reality_runner.runtime_capability_probe_tests",
            return_value=(selection,),
        ),
        patch("ci.pkthere_ci.reality_runner.require_realized_execution_owner"),
        patch(
            "ci.pkthere_ci.reality_runner.resolve_test_executable",
            return_value=executable,
        ),
        patch.object(runner, "_run_unprivileged", side_effect=(listing, executed)),
        patch.object(runner, "_require_test_execution") as require_execution,
    ):
        terminals, failures = runner._run_runtime_capability_probes(
            tmp_path / "pkthere", tmp_path / "sealed"
        )
    assert not failures
    assert len(terminals) == 1
    assert terminals[0].result.value == "Unavailable"
    fingerprint = dict(terminals[0].execution_fingerprint)
    assert fingerprint["artifact_sha256"] == sha256_file(executable)
    assert fingerprint["test_identity"] == selection.test_name
    require_execution.assert_called_once()


def test_unprivileged_behavior_uses_private_artifacts_when_cargo_outputs_change(
    tmp_path: Path,
) -> None:
    app = tmp_path / "target" / "debug" / "pkthere"
    reality = tmp_path / "target" / "debug" / "socket-reality"
    app.parent.mkdir(parents=True)
    app.write_bytes(b"candidate-app")
    reality.write_bytes(b"candidate-reality")
    runner = TestRunner(tmp_path / "sealed.log", platform=NativePlatform.MACOS)

    def mutate_shared_outputs(**arguments: object) -> None:
        sealed_app = cast(Path, arguments["test_app_bin"])
        sealed_reality = cast(Path, arguments["executable"])
        assert sealed_app != app
        assert sealed_reality != reality
        app.write_bytes(b"later-cargo-app")
        reality.write_bytes(b"later-cargo-reality")
        assert sealed_app.read_bytes() == b"candidate-app"
        assert sealed_reality.read_bytes() == b"candidate-reality"

    with patch.object(
        runner, "_unprivileged_reality_sealed", side_effect=mutate_shared_outputs
    ) as execute:
        runner.unprivileged_reality(test_app_bin=app, executable=reality)
    execute.assert_called_once()


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        (NativePlatform.LINUX, (("sudo", "setcap", "cap_net_raw+ep"), ("getcap",))),
        (NativePlatform.MACOS, (("sudo", "chown", "root"), ("sudo", "chmod", "u+s"))),
        (
            NativePlatform.FREEBSD,
            (("sudo", "chown", "root:wheel"), ("sudo", "chmod", "u+s")),
        ),
    ],
)
def test_raw_capability_grant_uses_bounded_direct_commands(
    tmp_path: Path, platform: NativePlatform, expected: tuple[tuple[str, ...], ...]
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"candidate")
    source.chmod(0o755)
    destination = tmp_path / "privileged"
    runner = TestRunner(tmp_path / "grant.log", platform=platform)
    with (
        patch("ci.pkthere_ci.runner_support.os.geteuid", return_value=501, create=True),
        patch.object(runner, "_run") as invoke,
    ):
        runner._grant_raw_capability(source, destination)
    assert destination.read_bytes() == source.read_bytes()
    assert [call.args[1] for call in invoke.call_args_list] == [
        (*prefix, str(destination)) for prefix in expected
    ]
    assert all(call.kwargs["timeout_seconds"] > 0 for call in invoke.call_args_list)
    assert source.stat().st_mode & 0o6000 == 0


def test_raw_capability_refuses_alias_and_unexecutable_source(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"candidate")
    runner = TestRunner(tmp_path / "grant.log", platform=NativePlatform.LINUX)
    with pytest.raises(RuntimeError, match="cannot mutate"):
        runner._grant_raw_capability(source, source)
    with pytest.raises(RuntimeError, match="not executable"):
        runner._grant_raw_capability(source, tmp_path / "privileged")


def test_privileged_cleanup_verifies_removal(tmp_path: Path) -> None:
    target = tmp_path / "privileged"
    target.touch()
    runner = TestRunner(tmp_path / "grant.log", platform=NativePlatform.LINUX)
    with (
        patch("ci.pkthere_ci.runner_support.os.geteuid", return_value=501, create=True),
        patch.object(runner, "_run") as invoke,
        pytest.raises(RuntimeError, match="remains after removal"),
    ):
        runner._destroy_privileged_copy(target)
    assert invoke.call_args.args[1] == ("sudo", "rm", "-f", "--", str(target))


def test_freebsd_unprivileged_reality_grants_only_group_read_and_traversal(
    tmp_path: Path,
) -> None:
    app, reality = tmp_path / "app", tmp_path / "reality"
    app.write_bytes(b"app")
    reality.write_bytes(b"reality")
    runner = TestRunner(tmp_path / "sealed.log", platform=NativePlatform.FREEBSD)
    runner._freebsd_unprivileged_gid = 1234
    ownership: list[tuple[Path, int, int]] = []

    def observe_ownership(path: Path, uid: int, gid: int) -> None:
        ownership.append((path, uid, gid))

    def inspect(**arguments: object) -> None:
        directory = cast(Path, arguments["sealed_root"])
        assert directory.stat().st_mode & 0o777 == 0o750
        for key in ("test_app_bin", "executable"):
            assert cast(Path, arguments[key]).stat().st_mode & 0o777 == 0o550

    with (
        patch("ci.pkthere_ci.reality_runner.os.chown", side_effect=observe_ownership),
        patch.object(runner, "_unprivileged_reality_sealed", side_effect=inspect),
    ):
        runner.unprivileged_reality(test_app_bin=app, executable=reality)
    assert len(ownership) == 3
    assert all((uid, gid) == (0, 1234) for _, uid, gid in ownership)


def test_windows_reality_manifest_restricts_only_direct_socket_probes() -> None:
    isolation = {
        selection.test_name: selection.execution_isolation
        for selection in unprivileged_socket_reality_tests()
    }
    assert (
        isolation["udp_lifecycle_reality_matches_policy"]
        == ExecutionIsolation.NATIVE_BASE
    )
    for direct_test in (
        "unprivileged_raw_privilege_boundary_is_enforced",
        "udp_reality_matches_policy",
        "icmp_dgram_reality_matches_policy",
    ):
        assert isolation[direct_test] == ExecutionIsolation.WINDOWS_RESTRICTED


def test_platform_ci_runs_every_phase_before_reporting_failures(
    mocked_platform_boundary: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary:
        app = Path(temporary) / "pkthere"
        privileged = Path(temporary) / "pkthere-priv"
        app.write_bytes(b"test executable")
        reality = Path(temporary) / "socket-reality"
        reality.write_bytes(b"test reality executable")
        runner = TestRunner(
            Path(temporary) / "platform.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.FREEBSD,
        )
        events: list[str] = []

        def fail_raw(**_: object) -> None:
            events.append("raw-reality")
            raise subprocess.CalledProcessError(101, ("raw-reality",))

        with (
            patch.object(runner, "_configure_freebsd_privilege_drop"),
            patch.object(
                runner,
                "_discover_workspace_tests",
                return_value=frozenset({"owned_test"}),
            ),
            patch.object(
                runner, "_resolve_socket_reality_executable", return_value=reality
            ),
            patch.object(
                runner,
                "unprivileged_reality",
                side_effect=_event_callback(events, "unprivileged"),
            ),
            patch.object(runner, "_prepare_privileged_copy", side_effect=copy_artifact),
            patch.object(runner, "raw_reality", side_effect=fail_raw),
            patch.object(
                runner, "native", side_effect=_event_callback(events, "native")
            ),
            patch.object(
                runner,
                "authority_audit",
                side_effect=_event_callback(events, "authority-audit"),
            ),
            pytest.raises(ExceptionGroup, match="native platform CI failures"),
        ):
            runner.platform_ci(app_bin=app, privileged_app_bin=privileged)
    assert events == ["unprivileged", "raw-reality", "native"]


def test_freebsd_capability_failure_does_not_mask_unprivileged_suites(
    mocked_platform_boundary: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary:
        app = Path(temporary) / "pkthere"
        privileged = Path(temporary) / "pkthere-priv"
        app.write_bytes(b"test executable")
        reality = Path(temporary) / "socket-reality"
        reality.write_bytes(b"test reality executable")
        runner = TestRunner(
            Path(temporary) / "platform.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.FREEBSD,
        )
        events: list[str] = []
        with (
            patch.object(runner, "_configure_freebsd_privilege_drop"),
            patch.object(
                runner,
                "_discover_workspace_tests",
                return_value=frozenset({"owned_test"}),
            ),
            patch.object(
                runner, "_resolve_socket_reality_executable", return_value=reality
            ),
            patch.object(
                runner,
                "unprivileged_reality",
                side_effect=_event_callback(events, "unprivileged"),
            ),
            patch.object(
                runner,
                "_prepare_privileged_copy",
                side_effect=subprocess.CalledProcessError(1, ("grant",)),
            ),
            patch.object(runner, "raw_reality") as raw,
            patch.object(
                runner, "native", side_effect=_event_callback(events, "native")
            ),
            patch.object(
                runner,
                "authority_audit",
                side_effect=_event_callback(events, "authority-audit"),
            ),
            pytest.raises(ExceptionGroup, match="native platform CI failures"),
        ):
            runner.platform_ci(app_bin=app, privileged_app_bin=privileged)
    assert events == ["unprivileged", "native"]
    raw.assert_not_called()


def test_vm_platform_result_is_verified_by_the_host() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        result = Path(temporary) / "platform-result.json"
        runner = TestRunner(Path(temporary) / "platform.log")
        failure = subprocess.CalledProcessError(101, ("cargo", "test"))
        with patch.object(runner, "platform_ci", side_effect=failure):
            runner.platform_ci_vm(result)
        with pytest.raises(RuntimeError, match="CalledProcessError"):
            verify_platform_ci_result(result, ROOT)
        nested = ExceptionGroup(
            "native failures",
            [RuntimeError("authority stress owner missing for freebsd")],
        )
        with patch.object(runner, "platform_ci", side_effect=nested):
            runner.platform_ci_vm(result)
        with pytest.raises(
            RuntimeError, match="authority stress owner missing for freebsd"
        ):
            verify_platform_ci_result(result, ROOT)
        with patch.object(runner, "platform_ci"):
            runner.platform_ci_vm(result)
        verify_platform_ci_result(result, ROOT)


@pytest.mark.parametrize(
    "field,value",
    [
        ("success", 1),
        ("schema", True),
        ("status", "CLOSED"),
        ("failure_type", "RuntimeError"),
        ("message", "incomplete execution"),
        ("failures", ["required owner failed"]),
    ],
)
def test_vm_success_cannot_hide_malformed_or_failed_execution(
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    payload: dict[str, object] = {
        "schema": 2,
        "success": True,
        "failure_type": None,
        "message": "",
        "failures": [],
    }
    payload[field] = value
    result = tmp_path / "vm-result.json"
    result.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(RuntimeError, match="schema|contradicts"):
        verify_platform_ci_result(result, tmp_path)


def test_vm_platform_lifecycle_never_executes_the_distinct_stress_phase() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        result = Path(temporary) / "platform-result.json"
        runner = TestRunner(Path(temporary) / "platform.log")
        with (
            patch.object(runner, "platform_ci"),
            patch.object(runner, "release_stress") as release_stress,
        ):
            runner.platform_ci_vm(result)
        release_stress.assert_not_called()


def test_freebsd_platform_defaults_are_outside_the_synced_workspace(
    mocked_platform_boundary: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    mocked_runner.run.return_value = CommandResult(
        argv=("cargo", "build"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.1,
    )
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "platform.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.FREEBSD,
        )
        target = Path(runner.platform_environment["CARGO_TARGET_DIR"])
        app = target / "debug" / "pkthere"
        reality = Path(temporary) / "socket-reality"
        reality.write_bytes(b"test reality executable")
        with (
            patch.object(runner, "_configure_freebsd_privilege_drop"),
            patch.object(runner, "_run") as run,
            patch.object(
                runner,
                "_discover_workspace_tests",
                return_value=frozenset({"owned_test"}),
            ),
            patch.object(
                runner, "_resolve_socket_reality_executable", return_value=reality
            ),
            patch.object(runner, "unprivileged_reality"),
            patch.object(runner, "native"),
            patch.object(runner, "authority_audit"),
            patch.object(runner, "_prepare_privileged_copy", side_effect=copy_artifact),
            patch.object(runner, "_destroy_privileged_copy"),
            patch.object(runner, "raw_reality"),
        ):
            run.side_effect = [
                CommandResult(
                    argv=("cargo", "build"),
                    returncode=0,
                    stdout="",
                    stderr="",
                    duration_seconds=0.1,
                )
            ]
            app.parent.mkdir(parents=True, exist_ok=True)
            app.write_bytes(b"test executable")
            runner.platform_ci()
    assert not target.is_relative_to(ROOT)


def test_freebsd_privilege_drop_identity_is_typed_and_non_root(
    tmp_path: Path, mocked_platform_boundary: None
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    runner = TestRunner(
        tmp_path / "platform.log",
        runner=cast(CommandRunner, mocked_runner),
        platform=NativePlatform.FREEBSD,
    )

    def identity_result(identity: str) -> CommandResult:
        return CommandResult(
            argv=("id", "-u", "pkthere-ci"),
            returncode=0,
            stdout=f"{identity}\n",
            stderr="",
            duration_seconds=0.1,
        )

    for identity in ("", "not-a-uid", "0"):
        mocked_runner.run.return_value = identity_result(identity)
        with pytest.raises(RuntimeError):
            runner.platform_ci(app_bin=tmp_path / "missing-app")

    mocked_runner.run.side_effect = [identity_result("1001"), identity_result("0")]
    with pytest.raises(RuntimeError):
        runner.platform_ci(app_bin=tmp_path / "missing-app")

    mocked_runner.run.side_effect = None
    mocked_runner.run.return_value = identity_result("1001")
    with pytest.raises(RuntimeError, match="native Cargo build omitted"):
        runner.platform_ci(app_bin=tmp_path / "missing-app")
    assert runner.platform_environment["SUDO_UID"] == "1001"
