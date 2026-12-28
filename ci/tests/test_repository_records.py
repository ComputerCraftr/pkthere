from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.evidence.records import regenerate_repository_records
from ci.pkthere_ci.platform_selection import NativePlatform
from ci.pkthere_ci.runner import TestRunner


def _workspace(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    evidence = root / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "portable-artifact-evidence.json").write_text(
        json.dumps(
            {
                "artifact_source_contract": "git-candidate-tree",
                "candidate_tree": "tree-v9",
                "cargo_lock_blob": "lock-v9",
                "object_format": "sha1",
                "runtime_tree": "runtime-v9",
            }
        ),
        encoding="utf-8",
    )
    plan = {
        "object_format": "sha1",
        "candidate_tree": "tree-v9",
        "runtime_tree": "runtime-v9",
        "cargo_lock_blob": "lock-v9",
    }
    monkeypatch.setattr(
        "ci.pkthere_ci.evidence.records.candidate_plan_path",
        Mock(return_value=root / "plan.json"),
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.evidence.records.load_catalog", Mock(return_value=plan)
    )
    return evidence


def _regenerate(root: Path, evidence: Path) -> Path:
    return regenerate_repository_records(
        root,
        evidence,
        cargo_metadata=json.dumps(
            {"packages": [{"name": "pkthere", "version": "1.0.0", "source": None}]}
        ),
        cargo_tree="pkthere v1.0.0\n",
    )


def test_dependency_records_have_no_handwritten_findings_or_receipt_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evidence = _workspace(tmp_path, monkeypatch)
    manifest_path = _regenerate(tmp_path, evidence)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert set(manifest) == {
        "candidate_manifest_sha256",
        "candidate_provenance",
        "records",
        "schema",
    }
    assert manifest["schema"] == 4
    assert set(manifest["records"]) == {"dependency-inventory.json"}
    monkeypatch.setenv("PKTHERE_COMPLETED_PHASES", "full-release")
    manifest_path = _regenerate(tmp_path, evidence)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "completed_phases" not in manifest
    dependency = json.loads(
        (evidence / "repository-records/dependency-inventory.json").read_text(
            encoding="utf-8"
        )
    )
    assert dependency["candidate_tree"] == "tree-v9"
    assert dependency["packages"] == [
        {"name": "pkthere", "version": "1.0.0", "source": "workspace"}
    ]


def test_dependency_records_preserve_and_do_not_consume_historical_notes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evidence = _workspace(tmp_path, monkeypatch)
    output = evidence / "repository-records"
    output.mkdir()
    historical = output / "historical-findings.json"
    historical.write_text('{"notes":"not execution authority"}', encoding="utf-8")
    manifest = json.loads(_regenerate(tmp_path, evidence).read_bytes())
    assert (
        historical.read_text(encoding="utf-8") == '{"notes":"not execution authority"}'
    )
    assert historical.name not in manifest["records"]


def test_dependency_runner_ignores_retired_closure_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    noncandidate_runner_environment: None,
) -> None:
    evidence = _workspace(tmp_path, monkeypatch)
    (evidence / "evidence-validity.json").write_text(
        '{"closure_credit":false}',
        encoding="utf-8",
    )
    runner = TestRunner(tmp_path / "dependencies.log", platform=NativePlatform.MACOS)

    def execute(label: str, command: tuple[str, ...]) -> CommandResult:
        assert command[0] == "cargo" and "--locked" in command
        output = (
            json.dumps(
                {"packages": [{"name": "pkthere", "version": "1.0.0", "source": None}]}
            )
            if command[1] == "metadata"
            else "pkthere v1.0.0\n"
        )
        return CommandResult(command, 0, output, "", 0.1)

    monkeypatch.setattr("ci.pkthere_ci.runner.ROOT", tmp_path)
    monkeypatch.setattr(runner, "_run", execute)
    runner.record_dependencies(evidence)
    manifest = json.loads(
        (evidence / "repository-records/repository-record-manifest.json").read_bytes()
    )
    assert set(manifest["records"]) == {"dependency-inventory.json"}
    assert "closure_credit" not in manifest


def test_dependency_records_reject_another_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evidence = _workspace(tmp_path, monkeypatch)
    candidate = evidence / "portable-artifact-evidence.json"
    raw = json.loads(candidate.read_bytes())
    raw["candidate_tree"] = "different-tree"
    candidate.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(RuntimeError, match="another portable candidate"):
        _regenerate(tmp_path, evidence)
