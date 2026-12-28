"""Stage and verify the Git runtime tree without per-source hash inventories."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from ci.pkthere_ci.build_environment import stored_git_environment
from ci.pkthere_ci.candidate_plan import (
    candidate_plan_path,
    load_catalog,
    planned_runtime_executables,
    runtime_staged_executables,
)
from ci.pkthere_ci.evidence.types import sha256_file
from ci.pkthere_ci.timing import DOCKER_CONTROL_TIMEOUT_SECONDS
from verified_tooling.source_ast.python_source import parse_source

RUNTIME_SOURCE_DIRECTORY = "runtime-source"
_OPEN_ARCHIVE = os.open
RUNTIME_ARCHIVE_NAME = "runtime-tree.tar"
PORTABLE_MANIFEST_NAME = "portable-artifact-evidence.json"
CANDIDATE_PLAN_NAME = "candidate-plan.json"
RUNTIME_EXECUTABLE_DIRECTORY = "/usr/local/libexec/pkthere/"


def runtime_executable_catalog(root: Path) -> frozenset[str]:
    return runtime_staged_executables(root)


def stage_runtime_sources(root: Path, output: Path) -> tuple[str, str]:
    """Extract the canonical runtime Git-tree archive into the portable stage."""
    plan_path = candidate_plan_path(root)
    plan = load_catalog(plan_path)
    runtime_tree = _string_field(plan, "runtime_tree")
    source_archive = plan_path.parent / RUNTIME_ARCHIVE_NAME
    if not source_archive.is_file():
        raise RuntimeError("candidate plan has no runtime-tree archive")
    staged_archive = output / RUNTIME_ARCHIVE_NAME
    payload = verified_git_tree_archive_bytes(
        source_archive, runtime_tree, _string_field(plan, "object_format")
    )
    # Read the same authenticated archive that supplies the portable runtime.
    # Reject invalid Python before replacing an existing staged directory.
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as source:
        for member in _checked_archive_members(source):
            if member.isfile() and member.name.endswith((".py", ".pyi")):
                stream = source.extractfile(member)
                if stream is None:
                    raise RuntimeError("runtime Python source has no contents")
                with stream:
                    parse_source(member.name, stream.read())
    staged_archive.write_bytes(payload)
    destination = output / RUNTIME_SOURCE_DIRECTORY
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    _extract_checked(staged_archive, destination)
    _verify_extraction(staged_archive, destination)
    return sha256_file(staged_archive), runtime_tree


def verify_runtime_candidate(
    manifest_path: Path,
    executable_root: Path,
    runtime_root: Path,
) -> dict[str, object]:
    manifest_sha256 = sha256_file(manifest_path)
    raw: object = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("portable candidate manifest is not an object")
    manifest = {str(key): value for key, value in cast(dict[str, object], raw).items()}
    candidate_tree = _string_field(manifest, "candidate_tree")
    runtime_tree = _string_field(manifest, "runtime_tree")
    object_format = _string_field(manifest, "object_format")
    target_triple = _string_field(manifest, "target_triple")
    source_contract = _string_field(manifest, "artifact_source_contract")
    if source_contract != "git-candidate-tree":
        raise RuntimeError(
            "portable candidate is not sourced from a Git candidate tree"
        )
    artifact_hashes = _string_map(manifest.get("artifact_sha256"), "artifact_sha256")
    for name in artifact_hashes:
        if (executable_root / name).is_symlink():
            raise RuntimeError("runtime executable is a symlink")
    observed_artifacts = {
        name: sha256_file(executable_root / name) for name in sorted(artifact_hashes)
    }
    if observed_artifacts != artifact_hashes:
        raise RuntimeError("runtime executable hashes differ from candidate manifest")
    candidate_plan_path = executable_root / CANDIDATE_PLAN_NAME
    observed_plan_sha256 = sha256_file(candidate_plan_path)
    if observed_plan_sha256 != _digest_field(manifest, "candidate_plan_sha256"):
        raise RuntimeError("runtime candidate plan differs from candidate manifest")
    raw_plan: object = json.loads(candidate_plan_path.read_text(encoding="utf-8"))
    if not isinstance(raw_plan, dict):
        raise TypeError("runtime candidate plan is not an object")
    plan = {str(key): value for key, value in cast(dict[str, object], raw_plan).items()}
    if frozenset(artifact_hashes) != planned_runtime_executables(plan):
        raise RuntimeError("runtime executable set differs from candidate plan")
    if (
        _string_field(plan, "candidate_tree") != candidate_tree
        or _string_field(plan, "runtime_tree") != runtime_tree
        or _string_field(plan, "object_format") != object_format
    ):
        raise RuntimeError("runtime candidate plan identity differs from manifest")
    runtime_archive = executable_root / RUNTIME_ARCHIVE_NAME
    observed_archive_sha256 = sha256_file(runtime_archive)
    if observed_archive_sha256 != _digest_field(manifest, "runtime_archive_sha256"):
        raise RuntimeError("runtime-tree archive differs from candidate manifest")
    _verify_extraction(runtime_archive, runtime_root)
    return {
        "artifact_sha256": observed_artifacts,
        "artifact_source_contract": source_contract,
        "candidate_tree": candidate_tree,
        "candidate_plan_sha256": observed_plan_sha256,
        "manifest_sha256": manifest_sha256,
        "object_format": object_format,
        "runtime_archive_sha256": observed_archive_sha256,
        "runtime_tree": runtime_tree,
        "schema": 2,
        "target_triple": target_triple,
    }


def _extract_checked(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, mode="r:") as source:
        members = _checked_archive_members(source)
        source.extractall(destination, members=members, filter="data")


def _checked_archive_members(source: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members = source.getmembers()
    paths: dict[Path, bool] = {}
    for member in members:
        relative = Path(member.name)
        if relative.is_absolute() or ".." in relative.parts or relative == Path("."):
            raise RuntimeError("runtime-tree archive contains an escaping path")
        if not (member.isfile() or member.isdir()):
            raise RuntimeError("runtime-tree archive contains a non-regular entry")
        if relative in paths:
            raise RuntimeError("runtime-tree archive contains a duplicate entry")
        paths[relative] = member.isdir()
    for relative in paths:
        if any(parent in paths and not paths[parent] for parent in relative.parents):
            raise RuntimeError("runtime-tree archive contains a non-directory parent")
    return members


def _verify_extraction(archive: Path, destination: Path) -> None:
    if destination.is_symlink() or not destination.is_dir():
        raise RuntimeError("runtime tree root is not a physical directory")
    expected: set[Path] = set()
    with tarfile.open(archive, mode="r:") as source:
        for member in _checked_archive_members(source):
            relative = Path(member.name)
            extracted = destination / relative
            if any(
                (destination / parent).is_symlink()
                for parent in (relative, *relative.parents)
            ):
                raise RuntimeError(f"runtime tree contains a symlink at {relative}")
            if member.isdir():
                if not extracted.is_dir():
                    raise RuntimeError(f"runtime tree is missing directory {relative}")
                continue
            expected.add(relative)
            mode = extracted.lstat().st_mode if extracted.exists() else 0
            if not stat.S_ISREG(mode):
                raise RuntimeError(f"runtime tree is missing {relative}")
            if mode & 0o111 != member.mode & 0o111:
                raise RuntimeError(
                    f"runtime tree executable mode differs at {relative}"
                )
            stream = source.extractfile(member)
            if stream is None or stream.read() != extracted.read_bytes():
                raise RuntimeError(f"runtime tree differs at {relative}")
    observed: set[Path] = set()
    for path in destination.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise RuntimeError("runtime tree contains a non-regular entry")
        if path.is_file():
            observed.add(path.relative_to(destination))
    if observed != expected:
        raise RuntimeError("runtime tree has missing or extra source files")


def _candidate_gitlinks(candidate_root: Path, expected_tree: str) -> dict[bytes, bytes]:
    gitlinks: dict[bytes, bytes] = {}
    listing = subprocess.run(
        ("git", "ls-tree", "-rz", "--full-tree", expected_tree),
        cwd=candidate_root,
        env=stored_git_environment(os.environ),
        timeout=DOCKER_CONTROL_TIMEOUT_SECONDS,
        check=True,
        capture_output=True,
    ).stdout
    if listing and not listing.endswith(b"\0"):
        raise RuntimeError("candidate tree listing is not NUL terminated")
    for record in listing.split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        mode, kind, oid = header.split(b" ")
        if mode == b"160000":
            if kind != b"commit" or name != b"verified_tooling" or gitlinks:
                raise RuntimeError("candidate tree contains an unsupported gitlink")
            gitlinks[name] = oid
    return gitlinks


def verify_git_tree_archive(
    archive: Path,
    expected_tree: str,
    object_format: str,
    *,
    candidate_root: Path | None = None,
) -> None:
    """Reconstruct stored bytes and authenticated gitlinks in a private index."""
    gitlinks = (
        _candidate_gitlinks(candidate_root, expected_tree) if candidate_root else {}
    )

    with tempfile.TemporaryDirectory(prefix="pkthere-runtime-tree-") as temporary:
        root = Path(temporary)
        templates = root / "empty-templates"
        templates.mkdir()
        environment = stored_git_environment(os.environ)
        command = (
            "git",
            f"--git-dir={root / 'objects.git'}",
            "-c",
            f"core.hooksPath={templates}",
            "-c",
            "core.fsmonitor=false",
        )

        def run(*arguments: str, payload: bytes | None = None) -> bytes:
            return subprocess.run(
                (*command, *arguments),
                input=payload,
                cwd=root,
                env=environment,
                timeout=DOCKER_CONTROL_TIMEOUT_SECONDS,
                check=True,
                capture_output=True,
            ).stdout

        run(
            "init",
            "--bare",
            "--quiet",
            f"--object-format={object_format}",
            f"--template={templates}",
        )
        entries = bytearray()
        members: list[tuple[bytes, bytes]] = []
        seen_gitlinks: set[bytes] = set()
        with tarfile.open(archive, mode="r:") as source:
            for member in _checked_archive_members(source):
                name = member.name.encode("utf-8", errors="surrogateescape")
                if name in gitlinks:
                    if not member.isdir():
                        raise RuntimeError(
                            "candidate gitlink archive entry is not a directory"
                        )
                    seen_gitlinks.add(name)
                    continue
                if any(name.startswith(path + b"/") for path in gitlinks):
                    raise RuntimeError(
                        "candidate parent archive contains gitlink contents"
                    )
                if member.isdir():
                    continue
                stream = source.extractfile(member)
                if stream is None:
                    raise RuntimeError("runtime archive lacks regular blob bytes")
                # Only generated names enter Git's line protocol. Archive paths
                # stay binary and NUL-delimited, including names with newlines.
                with stream, (root / str(len(members))).open("xb") as target:
                    shutil.copyfileobj(stream, target)
                mode = b"100755" if member.mode & 0o111 else b"100644"
                members.append((mode, name))
        blobs = run(
            "hash-object",
            "-w",
            "--stdin-paths",
            "--no-filters",
            payload=b"".join(f"{i}\n".encode("ascii") for i in range(len(members))),
        ).splitlines()
        if len(blobs) != len(members):
            raise RuntimeError("Git returned an incomplete archive blob batch")
        for (mode, name), blob in zip(members, blobs, strict=True):
            entries.extend(mode + b" " + blob + b"\t" + name + b"\0")
        if seen_gitlinks != set(gitlinks):
            raise RuntimeError("candidate archive is missing a gitlink directory")
        for name, oid in gitlinks.items():
            entries.extend(b"160000 " + oid + b"\t" + name + b"\0")
        run("update-index", "-z", "--index-info", payload=bytes(entries))
        observed = run("write-tree").decode("ascii").strip()
        if observed != expected_tree:
            raise RuntimeError(
                f"runtime archive tree {observed} differs from declared {expected_tree}"
            )


def verified_git_tree_archive_bytes(
    archive: Path,
    expected_tree: str,
    object_format: str,
    *,
    candidate_root: Path | None = None,
) -> bytes:
    """Pin and verify archive bytes before any copy or extraction."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = _OPEN_ARCHIVE(archive, flags)
    except OSError as error:
        raise RuntimeError(
            "candidate archive could not be opened without links"
        ) from error
    with os.fdopen(descriptor, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise RuntimeError("candidate archive descriptor is not a regular file")
        payload = source.read()
    with tempfile.TemporaryDirectory(prefix="pkthere-verified-tree-") as temporary:
        pinned = Path(temporary) / "candidate-tree.tar"
        pinned.write_bytes(payload)
        verify_git_tree_archive(
            pinned, expected_tree, object_format, candidate_root=candidate_root
        )
    return payload


def verified_tooling_archive_bytes(candidate_root: Path, candidate_tree: str) -> bytes:
    """Archive the exact submodule commit selected by the parent candidate tree."""
    gitlinks = _candidate_gitlinks(candidate_root, candidate_tree)
    oid = gitlinks.get(b"verified_tooling")
    if oid is None:
        raise RuntimeError("candidate tree has no verified tooling gitlink")
    nested = candidate_root / "verified_tooling"
    environment = stored_git_environment(os.environ)

    def git(*arguments: str) -> bytes:
        return subprocess.run(
            ("git", *arguments),
            cwd=nested,
            env=environment,
            timeout=DOCKER_CONTROL_TIMEOUT_SECONDS,
            check=True,
            capture_output=True,
        ).stdout

    commit = oid.decode("ascii")
    if git("rev-parse", "--verify", "HEAD").strip() != oid:
        raise RuntimeError("verified tooling checkout differs from candidate gitlink")
    tree = git("rev-parse", "--verify", f"{commit}^{{tree}}").decode("ascii").strip()
    object_format = git("rev-parse", "--show-object-format").decode("ascii").strip()
    payload = git("archive", "--format=tar", commit)
    with tempfile.TemporaryDirectory(prefix="pkthere-verified-tooling-") as temporary:
        archive = Path(temporary) / "tooling.tar"
        archive.write_bytes(payload)
        verify_git_tree_archive(archive, tree, object_format)
    return payload


def _string_field(manifest: Mapping[str, object], field: str) -> str:
    value = manifest.get(field)
    if not isinstance(value, str) or not value:
        raise RuntimeError(f"portable candidate manifest has invalid {field}")
    return value


def _digest_field(manifest: Mapping[str, object], field: str) -> str:
    value = _string_field(manifest, field)
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise RuntimeError(
            f"portable candidate manifest has invalid {field}"
        ) from error
    if len(decoded) != 32:
        raise RuntimeError(f"portable candidate manifest has invalid {field}")
    return value


def _string_map(value: object, field: str) -> dict[str, str]:
    if not isinstance(value, Mapping) or not value:
        raise RuntimeError(f"portable candidate manifest has no {field}")
    result: dict[str, str] = {}
    for key, item in cast(Mapping[object, object], value).items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise TypeError(f"portable candidate manifest has invalid {field}")
        if (
            key in {"", ".", ".."}
            or Path(key).name != key
            or "\\" in key
            or "\x00" in key
        ):
            raise RuntimeError("portable candidate manifest has an escaping executable")
        if len(item) != 64:
            raise RuntimeError(f"portable candidate manifest has invalid {field}")
        result[key] = item
    return result
