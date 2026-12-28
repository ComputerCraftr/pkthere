"""Candidate-plan schema and execution-ownership tests."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import cast
from unittest.mock import Mock

import pytest

from ci.pkthere_ci import candidate_plan as candidate_plan_module
from ci.pkthere_ci.candidate_plan import (
    SCHEMA,
    CatalogEvidenceRecord,
    _require_configured_plan_binding,
    candidate_execution_is_claimed,
    candidate_phase_target,
    candidate_plan_path,
    candidate_plan_phase,
    candidate_shared_cache_root,
    current_plan,
    evidence_records,
    load_catalog,
    local_execution_operation_ids,
    realized_native_platforms,
    require_isolated_candidate_root,
    runtime_staged_executables,
)
from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandRunner,
    CommandTimeoutError,
)
from ci.pkthere_ci.miri_manifest import miri_boundary_tests
from ci.pkthere_ci.timing import ARTIFACT_BUILD_TIMEOUT_SECONDS
from ci.tests.conftest import _scoped_noncandidate_catalog, _verified_immutable_catalog


def test_noncandidate_runner_fixture_does_not_discard_verified_catalog(
    noncandidate_runner_environment: None,
    immutable_candidate_catalog_session: tuple[Path, str] | None,
) -> None:
    assert not candidate_execution_is_claimed()
    if immutable_candidate_catalog_session is not None:
        path, _digest = immutable_candidate_catalog_session
        assert candidate_plan_path() == path
        first = candidate_plan_module.current_plan()
        first.pop("evidence")
        assert "evidence" in candidate_plan_module.current_plan()


def test_scoped_noncandidate_catalog_is_isolated_and_delegates_other_roots(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "candidate"
    other = tmp_path / "other"
    delegated: list[Path | None] = []

    def original(root: Path | None = None) -> dict[str, object]:
        delegated.append(root)
        return {"source": "original"}

    current = _scoped_noncandidate_catalog(
        repository, {"source": "verified", "rows": ["retained"]}, original
    )
    first = current(repository)
    first["rows"] = []
    assert current() == {"source": "verified", "rows": ["retained"]}
    assert current(other) == {"source": "original"}
    assert delegated == [other]


def test_immutable_catalog_rejects_the_wrong_root_before_test_body(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "candidate-plan.json"
    path.write_text("{}", encoding="utf-8")
    configured = str(path)
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", configured)
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.candidate_plan_path",
        Mock(return_value=path),
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.load_catalog", Mock(return_value={})
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.require_isolated_candidate_root",
        Mock(side_effect=RuntimeError("wrong root")),
    )
    session = _verified_immutable_catalog(tmp_path, configured)
    with pytest.raises(RuntimeError, match="wrong root"):
        next(session)


def test_immutable_catalog_rejects_leaked_plan_authority_before_restoring_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "candidate-plan.json"
    path.write_text("{}", encoding="utf-8")
    configured = str(path)
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", configured)
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.candidate_plan_path",
        Mock(return_value=path),
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.load_catalog", Mock(return_value={})
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.require_isolated_candidate_root",
        Mock(return_value=None),
    )
    session = _verified_immutable_catalog(tmp_path, configured)
    assert next(session)[0] == path
    os.environ["PKTHERE_CANDIDATE_PLAN"] = str(tmp_path / "leaked.json")
    with pytest.raises(RuntimeError, match="authority changed"):
        next(session)
    assert os.environ["PKTHERE_CANDIDATE_PLAN"] == configured


def test_candidate_phase_target_requires_explicit_claim_and_canonical_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    assert candidate_phase_target(tmp_path, "platform-native") is None

    observed: list[Path] = []
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.require_isolated_candidate_root",
        observed.append,
    )
    assert candidate_phase_target(tmp_path, "platform-native") == (
        tmp_path / "target/candidate-execution"
    )
    assert observed == [tmp_path.resolve()]


def _catalog_from_parent(path: Path) -> dict[str, str]:
    return {"candidate_tree": path.parent.name}


def test_configured_plan_switch_changes_path_and_loaded_plan_cache_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = tmp_path / "first/candidate-plan.json"
    second = tmp_path / "second/candidate-plan.json"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_text('{"candidate_tree":"tree-first"}\n', encoding="utf-8")
    second.write_text('{"candidate_tree":"tree-second"}\n', encoding="utf-8")
    observed: list[Path] = []

    def record_binding(path: Path, _repository: Path) -> None:
        observed.append(path)

    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan._require_configured_plan_binding",
        record_binding,
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.load_catalog",
        _catalog_from_parent,
    )

    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(first))
    assert candidate_plan_path(tmp_path) == first.resolve()
    assert current_plan(tmp_path)["candidate_tree"] == "first"
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(second))
    assert candidate_plan_path(tmp_path) == second.resolve()
    assert current_plan(tmp_path)["candidate_tree"] == "second"
    assert observed == [first.resolve(), second.resolve()]


def test_mutable_plan_query_observes_a_new_tree_in_the_same_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = tmp_path / "sha1-first/candidate-plan.json"
    second = tmp_path / "sha1-second/candidate-plan.json"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_text("first\n", encoding="utf-8")
    second.write_text("second\n", encoding="utf-8")
    plans = iter((first, second))
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan._generated_candidate_plan_result",
        Mock(side_effect=((path, "") for path in plans)),
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.load_catalog",
        _catalog_from_parent,
    )

    assert current_plan(tmp_path)["candidate_tree"] == "sha1-first"
    assert current_plan(tmp_path)["candidate_tree"] == "sha1-second"


@pytest.mark.parametrize("lazy", [False, True])
def test_mutable_phase_reuses_plan_only_between_exact_recaptures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lazy: bool
) -> None:
    plan = tmp_path / "sha1-tree/candidate-plan.json"
    plan.parent.mkdir()
    plan.write_text("stable", encoding="utf-8")
    captures: list[Path] = []
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)

    def capture(root: Path) -> tuple[Path, str]:
        captures.append(root)
        return plan, ""

    monkeypatch.setattr(
        candidate_plan_module, "_generated_candidate_plan_result", capture
    )
    with candidate_plan_phase(tmp_path, lazy=True):
        pass
    assert not captures
    with candidate_plan_phase(tmp_path, lazy=lazy):
        assert len(captures) == (0 if lazy else 1)
        for _ in range(12):
            assert candidate_plan_path(tmp_path) == plan
        assert captures == [tmp_path.resolve()]
    assert captures == [tmp_path.resolve(), tmp_path.resolve()]
    assert candidate_plan_path(tmp_path) == plan
    assert len(captures) == 3


@pytest.mark.parametrize("defect", ["plan", "tree", "mode"])
def test_mutable_phase_rejects_changed_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str
) -> None:
    first = tmp_path / "first/candidate-plan.json"
    second = tmp_path / "second/candidate-plan.json"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_text("first", encoding="utf-8")
    second.write_text("second", encoding="utf-8")
    calls = 0
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)

    def capture(_root: Path) -> tuple[Path, str]:
        nonlocal calls
        calls += 1
        return (second if defect == "tree" and calls > 1 else first), ""

    monkeypatch.setattr(
        candidate_plan_module, "_generated_candidate_plan_result", capture
    )
    with (
        pytest.raises(RuntimeError, match="candidate (plan|tree).*(changed|mode)"),
        candidate_plan_phase(tmp_path),
    ):
        if defect == "plan":
            first.write_text("tampered", encoding="utf-8")
        elif defect == "mode":
            monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(first))
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    assert candidate_plan_path(tmp_path) in (first, second)


def test_mutable_phase_rejects_changed_plan_during_a_query(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = tmp_path / "candidate-plan.json"
    plan.write_text("original", encoding="utf-8")
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    monkeypatch.setattr(
        candidate_plan_module,
        "_generated_candidate_plan_result",
        Mock(return_value=(plan, "")),
    )
    with (
        pytest.raises(RuntimeError, match="candidate plan changed during phase"),
        candidate_plan_phase(tmp_path),
    ):
        plan.write_text("changed", encoding="utf-8")
        candidate_plan_path(tmp_path)


@pytest.mark.parametrize("phase", ("", "platform_native", "../authority"))
def test_candidate_phase_target_rejects_unstable_phase_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    monkeypatch.setenv("PKTHERE_CANDIDATE_PLAN", str(tmp_path / "candidate-plan.json"))
    with pytest.raises(ValueError, match="invalid identity"):
        candidate_phase_target(tmp_path, phase)


def test_candidate_shared_cache_is_ignored_checkout_storage_not_archive_storage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkout = tmp_path / "checkout"
    isolated = tmp_path / "isolated-tree"
    plan = checkout / ".artifacts/release-audit/sha1-tree/candidate-plan.json"
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.candidate_plan_path",
        Mock(return_value=plan),
    )
    assert candidate_shared_cache_root(isolated) == checkout / ".artifacts/build-cache"


@pytest.mark.parametrize(
    "failure", ["exit", "timeout", "launch", "ambiguous", "missing"]
)
def test_mutable_plan_discovery_never_reuses_a_prior_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    calls: list[tuple[str, ...]] = []

    def run(
        _self: CommandRunner,
        arguments: tuple[str, ...],
        *,
        timeout_seconds: float,
        **_kwargs: object,
    ) -> CommandResult:
        calls.append(arguments)
        assert timeout_seconds == ARTIFACT_BUILD_TIMEOUT_SECONDS
        assert "--locked" in arguments
        assert arguments[-1] == str(tmp_path)
        result = CommandResult(arguments, 1, "", "source gate remains open", 0.01)
        if failure == "timeout":
            raise CommandTimeoutError(result, timeout_seconds)
        if failure == "launch":
            raise OSError("generator unavailable")
        if failure == "ambiguous":
            return CommandResult(arguments, 0, "first\nsecond\n", "", 0.01)
        if failure == "missing":
            return CommandResult(arguments, 0, str(tmp_path / "absent.json"), "", 0.01)
        return result

    monkeypatch.setattr(CommandRunner, "run", run)
    failures: list[str] = []
    for _ in range(3):
        with pytest.raises(RuntimeError, match="canonical candidate-plan") as caught:
            candidate_plan_path(tmp_path)
        failures.append(str(caught.value))
    assert len(calls) == 3, "mutable source must be recaptured for every query"
    logs = tuple(tmp_path.glob(".artifacts/release-audit/development/*.log"))
    if failure in {"exit", "timeout", "launch"}:
        assert len(logs) == 3, "each failed capture must retain its own diagnostics"
        detail = (
            "generator unavailable"
            if failure == "launch"
            else "source gate remains open"
        )
        assert all(detail in log.read_text(encoding="utf-8") for log in logs)
        assert detail not in failures[0], (
            "dependent failures must not repeat full output"
        )
        assert len(set(failures)) == 3
    else:
        assert not logs


def test_plan_failure_is_preserved_when_diagnostic_storage_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    (tmp_path / ".artifacts").write_text("not a directory", encoding="utf-8")
    calls: list[tuple[str, ...]] = []

    def run(
        _self: CommandRunner,
        arguments: tuple[str, ...],
        **_kwargs: object,
    ) -> CommandResult:
        calls.append(arguments)
        return CommandResult(arguments, 1, "", "original source defect", 0.01)

    monkeypatch.setattr(CommandRunner, "run", run)
    for _ in range(2):
        with pytest.raises(
            RuntimeError, match="could not retain diagnostics.*"
        ) as caught:
            candidate_plan_path(tmp_path)
        assert "original source defect" in str(caught.value)
    assert len(calls) == 2


def test_current_candidate_plan_is_semantic_and_non_inventory() -> None:
    with candidate_plan_phase(Path.cwd()):
        _assert_semantic_plan()


def _assert_semantic_plan() -> None:
    plan = load_catalog(candidate_plan_path())
    assert plan["evidence"]
    assert plan["candidate_tree"]
    assert plan["runtime_tree"]
    assert evidence_records()
    assert realized_native_platforms()
    assert runtime_staged_executables(Path.cwd())
    portable_builds = plan["portable_builds"]
    assert isinstance(portable_builds, list)
    assert all(
        "repository-policy-tests" not in row["features"]
        for row in cast(list[dict[str, list[str]]], portable_builds)
    )
    assert (
        not {
            "candidate_regular_files",
            "governed_sources",
            "python_sources",
            "repository_records",
            "runtime_source_paths",
            "rust_callables",
            "source_hashes",
            "workspace_hash",
        }
        & plan.keys()
    )


def test_runner_and_harness_imports_never_launch_candidate_analysis() -> None:
    # Fresh interpreter: prior imports or cached plans must not conceal eager
    # subprocesses during pytest collection or container harness startup.
    script = """
import importlib
import subprocess

def forbidden(*arguments, **keywords):
    raise AssertionError("import attempted an external process")

subprocess.Popen = forbidden
for name in ("ci.pkthere_ci.runner", "docker.alpine.pkthere_harness.reality",
             "docker.alpine.pkthere_harness.topology"):
    importlib.import_module(name)
from ci.pkthere_ci.evidence.registry import authority_evidence_records
try:
    authority_evidence_records()
except AssertionError as error:
    assert str(error) == "import attempted an external process"
else:
    raise AssertionError("an explicit query must not invent a candidate plan")
"""
    result = subprocess.run(
        (sys.executable, "-B", "-c", script),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_duplicate_evidence_identity_fails(
    synthetic_candidate_plan: Path,
) -> None:
    plan = load_catalog(synthetic_candidate_plan)
    evidence = plan["evidence"]
    assert isinstance(evidence, list)
    plan["evidence"] = [*evidence, evidence[0]]
    path = synthetic_candidate_plan
    path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="duplicate evidence"):
        load_catalog(path)


@pytest.mark.parametrize("nested", [False, True])
def test_unknown_inventory_alias_fails(
    synthetic_candidate_plan: Path, nested: bool
) -> None:
    plan = load_catalog(synthetic_candidate_plan)
    if nested:
        evidence = plan["evidence"]
        assert isinstance(evidence, list) and isinstance(evidence[0], dict)
        evidence[0]["renamed_blob_map"] = {"src/x.rs": "deadbeef"}
    else:
        plan["nested_source_inventory"] = {"files": ["src/x.rs"]}
    path = synthetic_candidate_plan
    path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="schema mismatch"):
        load_catalog(path)


@pytest.mark.parametrize("family", ["evidence", "allocation_evidence", "miri_evidence"])
@pytest.mark.parametrize("field", ["source", "test_source"])
def test_nested_evidence_paths_are_not_execution_plan_fields(
    synthetic_candidate_plan: Path,
    family: str,
    field: str,
) -> None:
    plan = load_catalog(synthetic_candidate_plan)
    rows = plan[family]
    assert isinstance(rows, list) and isinstance(rows[0], dict)
    rows[0][field] = "renamed/deep/sibling/hidden.rs"
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="schema mismatch"):
        load_catalog(synthetic_candidate_plan)


_OPERATION_MUTATIONS: list[tuple[Callable[[list[dict[str, object]]], None], str]] = [
    (lambda rows: rows.clear(), "no local execution operations"),
    (
        lambda rows: rows.append({**rows[0], "ordinal": 1}),
        "duplicate local execution operations",
    ),
    (
        lambda rows: rows[0].__setitem__("ordinal", True),
        "local execution operation is malformed",
    ),
    (
        lambda rows: rows[0].__setitem__("callable_scope", []),
        "local execution operation is malformed",
    ),
]


@pytest.mark.parametrize(("mutation", "message"), _OPERATION_MUTATIONS)
def test_local_execution_operations_are_exact_ordered_and_unique(
    synthetic_candidate_plan: Path,
    mutation: Callable[[list[dict[str, object]]], None],
    message: str,
) -> None:
    plan = json.loads(synthetic_candidate_plan.read_bytes())
    rows = plan["local_execution_operations"]
    assert isinstance(rows, list)
    mutation(cast(list[dict[str, object]], rows))
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match=message):
        load_catalog(synthetic_candidate_plan)


def test_local_execution_operation_ids_preserve_generated_source_order(
    synthetic_candidate_plan: Path,
) -> None:
    assert local_execution_operation_ids(load_catalog(synthetic_candidate_plan)) == (
        "renamed-operation",
    )


def test_execution_domain_workflow_join_is_exact_and_nonoverlapping(
    synthetic_candidate_plan: Path,
) -> None:
    plan = json.loads(synthetic_candidate_plan.read_text(encoding="utf-8"))
    owners = plan["execution_domain_owners"]
    owners.append(
        {
            **owners[0],
            "workflow_owner": "conflicting-workflow-owner",
        }
    )
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="overlapping execution-domain"):
        load_catalog(synthetic_candidate_plan)


def test_evidence_cannot_escape_its_generated_workflow_platforms(
    synthetic_candidate_plan: Path,
) -> None:
    plan = json.loads(synthetic_candidate_plan.read_text(encoding="utf-8"))
    plan["evidence"][0]["required_platforms"] = ["unowned-platform"]
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="escapes its execution-domain"):
        load_catalog(synthetic_candidate_plan)


def test_retired_handwritten_findings_are_not_candidate_plan_fields(
    synthetic_candidate_plan: Path,
) -> None:
    plan = json.loads(synthetic_candidate_plan.read_bytes())
    plan["findings"] = [
        {"notes": "historical review, not source membership or test authority"}
    ]
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="unknown=findings"):
        load_catalog(synthetic_candidate_plan)


def test_generated_expected_failure_reaches_the_direct_test_selection(
    synthetic_candidate_plan: Path,
) -> None:
    plan = json.loads(synthetic_candidate_plan.read_bytes())
    plan["evidence"][0]["expected_failure"] = "renamed exact invariant"
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    rows = load_catalog(synthetic_candidate_plan)["evidence"]
    assert isinstance(rows, list)
    record = CatalogEvidenceRecord(cast(list[dict[str, object]], rows)[0])
    assert record.selection().expected_failure == "renamed exact invariant"


def test_replaced_plan_bytes_fail_the_bound_artifact_identity(
    synthetic_candidate_plan: Path,
) -> None:
    original = synthetic_candidate_plan.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    load_catalog(synthetic_candidate_plan, expected_sha256=digest)
    synthetic_candidate_plan.write_bytes(original + b"\n")
    with pytest.raises(RuntimeError, match="reconciled artifact identity"):
        load_catalog(synthetic_candidate_plan, expected_sha256=digest)


def test_legacy_schema_cannot_be_rebound_to_path_free_plan(
    synthetic_candidate_plan: Path,
) -> None:
    plan = load_catalog(synthetic_candidate_plan)
    plan["schema"] = SCHEMA - 1
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(RuntimeError, match="schema"):
        load_catalog(synthetic_candidate_plan)


def test_miri_execution_uses_only_semantic_boundary_identity(
    synthetic_candidate_plan: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan = load_catalog(synthetic_candidate_plan)
    rows = plan["miri_evidence"]
    assert isinstance(rows, list) and isinstance(rows[0], dict)
    rows[0]["target_name"] = "-"
    synthetic_candidate_plan.write_text(json.dumps(plan), encoding="utf-8")
    monkeypatch.setattr(
        "ci.pkthere_ci.miri_manifest.candidate_plan_path",
        lambda: synthetic_candidate_plan,
    )
    (selection,) = miri_boundary_tests()
    assert selection.test_name == rows[0]["test_name"]
    assert selection.target_name is None


@pytest.mark.parametrize("nested", [False, True])
def test_configured_plan_cannot_authorize_mutable_checkout(
    tmp_path: Path,
    nested: bool,
) -> None:
    checkout = tmp_path / "checkout"
    plan = checkout / ".artifacts/release-audit/sha256-opaque-tree/candidate-plan.json"
    plan.parent.mkdir(parents=True)
    plan.write_text(
        json.dumps({"object_format": "sha256", "candidate_tree": "opaque-tree"}),
        encoding="utf-8",
    )
    repository = checkout / "nested" if nested else checkout
    with pytest.raises(RuntimeError, match="isolated archive"):
        _require_configured_plan_binding(plan, repository)


def test_portable_phase_rechecks_cached_plan_through_canonical_capture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan = (
        tmp_path
        / "checkout/.artifacts/release-audit/sha256-opaque-tree/candidate-plan.json"
    )
    plan.parent.mkdir(parents=True)
    plan.write_text(
        json.dumps({"object_format": "sha256", "candidate_tree": "opaque-tree"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan.candidate_plan_path", Mock(return_value=plan)
    )
    invoked: list[tuple[str, ...]] = []

    def run(
        _self: CommandRunner,
        arguments: tuple[str, ...],
        *,
        timeout_seconds: float,
        **_kwargs: object,
    ) -> CommandResult:
        assert timeout_seconds == ARTIFACT_BUILD_TIMEOUT_SECONDS
        invoked.append(arguments)
        tree = "opaque-tree" if len(invoked) == 1 else "changed-tree"
        return CommandResult(
            arguments, 0, f"VERIFIED_EXECUTION_TREE sha256 {tree}", "", 0.01
        )

    monkeypatch.setattr(CommandRunner, "run", run)
    isolated = tmp_path / "isolated"
    require_isolated_candidate_root(isolated)
    with pytest.raises(RuntimeError, match="exact Git verification"):
        require_isolated_candidate_root(isolated)
    assert len(invoked) == 2
    assert all(
        "verify-root" in arguments and "--locked" in arguments for arguments in invoked
    )


@pytest.mark.parametrize(
    "reply", ["VERIFIED_EXECUTION_TREE sha256 other-tree", "tree exists"]
)
def test_configured_plan_rejects_object_existence_or_other_root_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reply: str,
) -> None:
    plan = (
        tmp_path
        / "checkout/.artifacts/release-audit/sha256-opaque-tree/candidate-plan.json"
    )
    plan.parent.mkdir(parents=True)
    plan.write_text(
        json.dumps({"object_format": "sha256", "candidate_tree": "opaque-tree"}),
        encoding="utf-8",
    )
    invoked: list[tuple[str, ...]] = []

    def run(
        _self: CommandRunner, arguments: tuple[str, ...], **_kwargs: object
    ) -> CommandResult:
        invoked.append(arguments)
        return CommandResult(arguments, 0, reply, "", 0.01)

    monkeypatch.setattr(CommandRunner, "run", run)
    with pytest.raises(RuntimeError, match="exact Git verification"):
        _require_configured_plan_binding(plan, tmp_path / "isolated")
    assert len(invoked) == 1
    assert "verify-root" in invoked[0]
    assert "cat-file" not in invoked[0]


def test_hosted_discovery_fetches_all_locked_targets_once_per_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)
    monkeypatch.setattr(candidate_plan_module, "_repository_root", lambda: tmp_path)
    commands: list[tuple[str, ...]] = []

    def run(
        _runner: CommandRunner, command: tuple[str, ...], **_kwargs: object
    ) -> CommandResult:
        commands.append(command)
        if command == ("cargo", "fetch", "--locked"):
            return CommandResult(command, 0, "", "", 0.01)
        return CommandResult(
            command, 1, "", "old detail\n" * 300 + "::error::offline failure", 0.01
        )

    monkeypatch.setattr(CommandRunner, "run", run)
    for lock in ("first", "first", "second"):
        (tmp_path / "Cargo.lock").write_text(lock, encoding="utf-8")
        candidate_plan_module.prepare_hosted_metadata(tmp_path)
        with pytest.raises(RuntimeError, match="candidate-plan generation failed"):
            candidate_plan_path(tmp_path)
        lines = capsys.readouterr().err.splitlines()
        assert len(lines) <= 12
        assert lines[-1] == "candidate diagnostic | ::error::offline failure"
    assert [cmd[1] for cmd in commands] == ["fetch", "run", "run", "fetch", "run"]
