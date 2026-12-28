"""Synthetic schema fixtures; these never stand in for a candidate-source gate."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Callable, Iterator
from copy import deepcopy
from pathlib import Path
from typing import Protocol

import pytest

from ci.pkthere_ci import candidate_plan
from ci.pkthere_ci.candidate_plan import SCHEMA, load_catalog
from ci.pkthere_ci.selection_arguments import ExecutionIsolation, TestScheduler

ROOT = Path(__file__).resolve().parents[2]


class _CurrentPlanProvider(Protocol):
    def __call__(self, root: Path | None = None) -> dict[str, object]: ...


def _scoped_noncandidate_catalog(
    repository_root: Path,
    catalog: dict[str, object],
    original: Callable[[Path | None], dict[str, object]],
) -> _CurrentPlanProvider:
    def current_plan(root: Path | None = None) -> dict[str, object]:
        repository = repository_root if root is None else root.resolve()
        if repository != repository_root:
            return original(root)
        return deepcopy(catalog)

    return current_plan


def _verified_immutable_catalog(
    repository: Path,
    configured: str,
) -> Iterator[tuple[Path, str]]:
    path = candidate_plan.candidate_plan_path(repository).resolve()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    candidate_plan.load_catalog(path, expected_sha256=digest)
    candidate_plan.require_isolated_candidate_root(repository)
    try:
        yield path, digest
    finally:
        current = os.environ.get("PKTHERE_CANDIDATE_PLAN")
        try:
            if current != configured:
                raise RuntimeError(
                    "candidate-plan authority changed during the configured test session"
                )
            if candidate_plan.candidate_plan_path(repository).resolve() != path:
                raise RuntimeError(
                    "candidate-plan identity changed during the configured test session"
                )
            candidate_plan.load_catalog(path, expected_sha256=digest)
            candidate_plan.require_isolated_candidate_root(repository)
        finally:
            os.environ["PKTHERE_CANDIDATE_PLAN"] = configured


@pytest.fixture(scope="session", autouse=True)
def immutable_candidate_catalog_session() -> Iterator[tuple[Path, str] | None]:
    """Share verified catalog analysis without granting execution authority."""
    configured = os.environ.get("PKTHERE_CANDIDATE_PLAN")
    if configured is None:
        yield None
        return
    yield from _verified_immutable_catalog(ROOT, configured)


@pytest.fixture
def noncandidate_runner_environment(
    monkeypatch: pytest.MonkeyPatch,
    immutable_candidate_catalog_session: tuple[Path, str] | None,
) -> None:
    """Keep mocked runner units from claiming candidate-bound behavior."""
    if immutable_candidate_catalog_session is not None:
        path, digest = immutable_candidate_catalog_session
        original = candidate_plan._generated_candidate_plan_result
        original_current_plan = candidate_plan.current_plan
        catalog = candidate_plan.load_catalog(path, expected_sha256=digest)

        def verified_catalog(repository: Path) -> tuple[Path | None, str]:
            if repository.resolve() != ROOT:
                return original(repository)
            candidate_plan.load_catalog(path, expected_sha256=digest)
            return path, ""

        monkeypatch.setattr(
            candidate_plan, "_generated_candidate_plan_result", verified_catalog
        )
        monkeypatch.setattr(
            candidate_plan,
            "current_plan",
            _scoped_noncandidate_catalog(ROOT, catalog, original_current_plan),
        )
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)


@pytest.fixture
def synthetic_candidate_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """One deliberately renamed owner, not a repository/test inventory.

    Validator unit tests mutate this self-contained document. Tests of current
    source discovery still call the real generator and fail if it rejects source.
    """

    def forbidden_process(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("synthetic schema validation must not launch a process")

    monkeypatch.setattr(subprocess, "Popen", forbidden_process)
    selector = "renamed_domain::probe"
    executable = "renamed-probe"
    plan: dict[str, object] = {
        "schema": SCHEMA,
        "object_format": "sha256",
        "base_commit": "fixture-base-commit",
        "base_tree": "fixture-base-tree",
        "candidate_tree": "fixture-candidate-tree",
        "differs_from_head": True,
        "cargo_lock_blob": "fixture-lock-blob",
        "runtime_tree": "fixture-runtime-tree",
        "local_execution_operations": [
            {
                "ordinal": 0,
                "operation_id": "renamed-operation",
                "callable_module": "renamed.runner",
                "callable_scope": ["RenamedRunner", "renamed_operation"],
            }
        ],
        "execution_domain_owners": [
            {
                "execution_domain": "authority-model",
                "ci_phase": phase,
                "workflow_owner": f"renamed-{phase}-workflow-owner",
                "required_platforms": ["macos", "renamed-platform", "windows"],
            }
            for phase in ("allocation", "authority")
        ],
        "evidence": [
            {
                "family": "authority",
                "evidence_id": "renamed-evidence",
                "invariant_id": "renamed-invariant",
                "evidence_class": "production-core",
                "scheduler": TestScheduler.NATIVE.value,
                "test_name": selector,
                "package": "renamed-package",
                "target_flag": "--lib",
                "target_name": None,
                "staged_executable": executable,
                "execution_domain": "authority-model",
                "required_platforms": ["renamed-platform"],
                "ignored": False,
                "execution_isolation": ExecutionIsolation.NATIVE_BASE.value,
                "ci_phase": "authority",
                "capabilities": [],
                "expected_failure": None,
            }
        ],
        "allocation_evidence": [
            {
                "owner_id": "renamed-owner",
                "platform": "all",
                "owner": "RenamedOwner::serve",
                "owner_ast_hash": "sha256:" + "a" * 64,
                "binding": "invoke",
                "kind": "hot",
                "test": selector,
                "test_ast_hash": "sha256:" + "b" * 64,
                "execution_domain": "authority-model",
                "ci_phase": "allocation",
                "required_platforms": ["macos", "renamed-platform", "windows"],
            }
        ],
        "miri_evidence": [
            {
                "label": "renamed-boundary",
                "package": "renamed-package",
                "target_flag": "--lib",
                "target_name": None,
                "test_name": selector,
            }
        ],
        "staged_executables": [executable],
        "runtime_staged_executables": [executable],
        "portable_builds": [
            {
                "artifact_name": executable,
                "package": "renamed-package",
                "target_flag": "--lib",
                "target_name": None,
                "cargo_mode": "test",
                "features": [],
                "staged_executable": executable,
            }
        ],
    }
    path = tmp_path / "candidate-plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    # Ensure every negative starts from a valid schema, not a second error.
    load_catalog(path)
    return path
