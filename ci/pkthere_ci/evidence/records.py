"""Record locked Cargo dependencies for the exact portable Git candidate."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from ci.pkthere_ci.candidate_plan import (
    candidate_plan_path,
    load_catalog,
)
from ci.pkthere_ci.evidence.types import sha256_file


def regenerate_repository_records(
    root: Path,
    evidence_dir: Path,
    *,
    cargo_metadata: str,
    cargo_tree: str,
) -> Path:
    candidate_path = evidence_dir / "portable-artifact-evidence.json"
    candidate = _candidate(candidate_path)
    plan = load_catalog(candidate_plan_path(root))
    for field in ("candidate_tree", "runtime_tree", "object_format", "cargo_lock_blob"):
        if plan.get(field) != candidate[field]:
            raise RuntimeError("dependency plan belongs to another portable candidate")
    output = evidence_dir / "repository-records"
    output.mkdir(parents=True, exist_ok=True)
    dependency_inventory = _dependency_inventory(candidate, cargo_metadata, cargo_tree)
    dependency_path = output / "dependency-inventory.json"
    _write_json(dependency_path, dependency_inventory)
    manifest = {
        "candidate_manifest_sha256": sha256_file(candidate_path),
        "candidate_provenance": {
            name: candidate[name]
            for name in (
                "candidate_tree",
                "cargo_lock_blob",
                "object_format",
                "runtime_tree",
            )
        },
        "records": _record_identities(output, (dependency_path,)),
        "schema": 4,
    }
    manifest_path = output / "repository-record-manifest.json"
    _write_json(manifest_path, manifest)
    return manifest_path


def _candidate(path: Path) -> dict[str, object]:
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("portable candidate evidence is not an object")
    candidate = {str(key): value for key, value in cast(dict[str, object], raw).items()}
    for field in (
        "candidate_tree",
        "cargo_lock_blob",
        "object_format",
        "runtime_tree",
    ):
        if not isinstance(candidate.get(field), str) or not candidate[field]:
            raise RuntimeError(f"portable candidate evidence has no {field}")
    if candidate.get("artifact_source_contract") != "git-candidate-tree":
        raise RuntimeError("portable evidence is not bound to a Git candidate tree")
    return candidate


def _dependency_inventory(
    candidate: Mapping[str, object], cargo_metadata: str, cargo_tree: str
) -> dict[str, object]:
    raw: object = json.loads(cargo_metadata)
    if not isinstance(raw, dict):
        raise TypeError("locked Cargo metadata is malformed")
    payload = cast(dict[str, object], raw)
    entries = payload.get("packages")
    if not isinstance(entries, list):
        raise TypeError("locked Cargo metadata is malformed")
    packages: list[dict[str, str]] = []
    for entry in cast(list[object], entries):
        if not isinstance(entry, dict):
            raise TypeError("locked Cargo metadata package is malformed")
        package = cast(dict[str, object], entry)
        name, version, source = (
            package.get("name"),
            package.get("version"),
            package.get("source"),
        )
        if not isinstance(name, str) or not isinstance(version, str):
            raise TypeError("locked Cargo metadata package is unnamed")
        packages.append(
            {
                "name": name,
                "source": "workspace" if source is None else str(source),
                "version": version,
            }
        )
    if not packages or not cargo_tree.strip():
        raise RuntimeError("locked dependency evidence is empty")
    return {
        "candidate_tree": candidate["candidate_tree"],
        "cargo_lock_blob": candidate["cargo_lock_blob"],
        "cargo_tree": cargo_tree.rstrip(),
        "object_format": candidate["object_format"],
        "packages": sorted(
            packages, key=lambda row: (row["name"], row["version"], row["source"])
        ),
        "schema": 2,
    }


def _record_identities(base: Path, paths: tuple[Path, ...]) -> dict[str, object]:
    return {
        path.relative_to(base).as_posix(): {
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for path in paths
    }


def _write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
