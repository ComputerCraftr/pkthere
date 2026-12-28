"""Git-tree and external-boundary provenance for candidate evidence."""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Mapping
from pathlib import Path

from ci.pkthere_ci import candidate_runtime
from ci.pkthere_ci.build_environment import stored_git_environment
from ci.pkthere_ci.candidate_plan import candidate_plan_path, load_catalog
from ci.pkthere_ci.command_runner import CommandRunner
from ci.pkthere_ci.evidence.types import sha256_file
from ci.pkthere_ci.timing import ARTIFACT_BUILD_TIMEOUT_SECONDS

__all__ = ["sha256_file", "stored_git_environment"]


def workspace_source_identity(root: Path) -> str:
    """Return the opaque Git tree identity used for candidate caches."""
    value = load_catalog(candidate_plan_path(root))["candidate_tree"]
    if not isinstance(value, str) or not value:
        raise RuntimeError("candidate plan has no candidate tree")
    return value


def candidate_file_paths(
    root: Path,
    patterns: tuple[str, ...],
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> tuple[str, ...]:
    """Query names from the exact candidate Git tree for lexical tool adapters."""
    tree = workspace_source_identity(root)
    result = runner.run(
        ("git", "ls-tree", "-rz", "--name-only", tree),
        cwd=root,
        env=stored_git_environment(environment),
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
        capture_output=True,
        output_errors="surrogateescape",
    )
    names = result.stdout.encode("utf-8", errors="surrogateescape").split(b"\0")
    if names.pop() != b"":
        raise RuntimeError("Git candidate path response is not NUL terminated")
    selected: list[str] = []
    for name in names:
        if not name:
            raise RuntimeError("Git candidate path response contains an empty entry")
        if not any(
            fnmatch.fnmatchcase(name.rsplit(b"/", 1)[-1], pattern.encode("utf-8"))
            for pattern in patterns
        ):
            continue
        try:
            selected.append(name.decode("utf-8"))
        except UnicodeDecodeError as error:
            raise RuntimeError("governed candidate source path is not UTF-8") from error
    if len(set(selected)) != len(selected):
        raise RuntimeError("Git candidate path response contains duplicate sources")
    return tuple(selected)


def record_source_provenance(
    root: Path,
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> dict[str, object]:
    """Record one candidate tree and its boundary archive, never live-file hashes."""
    del runner, environment
    plan_path = candidate_plan_path(root)
    plan = load_catalog(plan_path)
    source_archive = plan_path.parent / "candidate-tree.tar"
    candidate_tree = str(plan["candidate_tree"])
    object_format = str(plan["object_format"])
    archive_bytes = candidate_runtime.verified_git_tree_archive_bytes(
        source_archive, candidate_tree, object_format, candidate_root=root
    )
    evidence_dir.mkdir(parents=True, exist_ok=True)
    archived = evidence_dir / "candidate-tree.tar"
    archived.write_bytes(archive_bytes)
    evidence: dict[str, object] = {
        "artifact_source_contract": "git-candidate-tree",
        "base_commit": plan["base_commit"],
        "base_tree": plan["base_tree"],
        "candidate_tree": candidate_tree,
        "candidate_tree_archive": str(archived),
        "candidate_tree_archive_sha256": sha256_file(archived),
        "cargo_lock_blob": plan["cargo_lock_blob"],
        "differs_from_head": plan["differs_from_head"],
        "object_format": object_format,
        "runtime_tree": plan["runtime_tree"],
        "schema": 2,
    }
    (evidence_dir / "source-provenance.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return evidence
