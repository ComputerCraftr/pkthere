from __future__ import annotations

import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from ci.pkthere_ci.candidate_runtime import (
    RUNTIME_ARCHIVE_NAME,
    stage_runtime_sources,
    verified_git_tree_archive_bytes,
    verified_tooling_archive_bytes,
    verify_git_tree_archive,
    verify_runtime_candidate,
)
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.evidence.types import sha256_file
from docker.alpine import portable_build


@pytest.mark.parametrize("checkout_changed", ["never", "before", "after"])
def test_hosted_portable_build_executes_isolated_and_recaptures_before_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checkout_changed: str
) -> None:
    checkout = tmp_path / "checkout"
    isolated = tmp_path / "isolated"
    checkout.mkdir()
    isolated.mkdir()
    plan = checkout / ".artifacts/release-audit/sha1-tree/candidate-plan.json"
    plan.parent.mkdir(parents=True)
    plan.write_text('{"candidate_tree":"tree"}', encoding="utf-8")
    canonical = checkout / ".artifacts/alpine"
    monkeypatch.setattr(portable_build, "ROOT", checkout)
    monkeypatch.setattr(portable_build, "DEFAULT_STAGE", canonical)
    monkeypatch.setattr(portable_build, "candidate_plan_path", Mock(return_value=plan))
    monkeypatch.setattr(
        portable_build, "load_catalog", Mock(return_value={"candidate_tree": "tree"})
    )
    verified = Mock(return_value={"candidate_tree": "tree"})
    monkeypatch.setattr(portable_build, "verify_runtime_candidate", verified)
    runner = Mock(spec=CommandRunner)
    invocations: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def run(command: tuple[str, ...], **kwargs: object) -> CommandResult:
        invocations.append((command, kwargs))
        if command[0] == "cargo":
            if (checkout_changed, len(invocations)) in {("before", 3), ("after", 4)}:
                raise RuntimeError("candidate checkout changed")
            return CommandResult(command, 0, f"{isolated}\n", "", 0.0)
        stage = isolated / ".artifacts/alpine"
        stage.mkdir(parents=True)
        (stage / "candidate-plan.json").write_bytes(plan.read_bytes())
        (stage / "executable").write_text("candidate", encoding="utf-8")
        return CommandResult(command, 0, "", "", 0.0)

    runner.run.side_effect = run
    args = Namespace(architecture="x86_64", backend="host", require_clean_source=True)
    if checkout_changed != "never":
        with pytest.raises(RuntimeError, match="checkout changed"):
            portable_build._execute_from_candidate(
                args, runner, checkout / "evidence", None
            )
        assert canonical.exists() == (checkout_changed == "after")
    else:
        portable_build._execute_from_candidate(
            args, runner, checkout / "evidence", None
        )
        assert (canonical / "executable").read_text() == "candidate"
        verified.assert_called_once()
    assert len(invocations) == (3 if checkout_changed == "before" else 4)
    child, options = invocations[1]
    assert options["cwd"] == isolated
    child_environment = options["env"]
    assert isinstance(child_environment, dict)
    assert child_environment["PKTHERE_CANDIDATE_PLAN"] == str(plan)
    assert child[-3:] == (
        "--evidence-dir",
        str(checkout / "evidence"),
        "--require-clean-source",
    )


def _archive(directory: Path, destination: Path) -> None:
    with tarfile.open(destination, mode="w") as output:
        for path in sorted(directory.rglob("*")):
            output.add(path, arcname=path.relative_to(directory), recursive=False)


def _tree_oid(directory: Path, scratch: Path) -> str:
    scratch.mkdir(parents=True)
    checkout = scratch / "tree-checkout"
    shutil.copytree(directory, checkout)
    subprocess.run(("git", "init", "--quiet"), cwd=checkout, check=True)
    subprocess.run(("git", "add", "-A"), cwd=checkout, check=True)
    return subprocess.run(
        ("git", "write-tree"),
        cwd=checkout,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.mark.parametrize("count", [1, 100, 1000])
@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_archive_git_calls_are_constant_for_binary_blobs(
    tmp_path: Path, count: int, object_format: str
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    for index in range(count):
        name = f"entry {index}" if os.name == "nt" else f"entry {index}\nwith\ttab"
        (source / name).write_bytes(index.to_bytes(4) + b"\x00\xff")
        if os.name != "nt" and index == count - 1:
            (source / name).chmod(0o755)
    archive = tmp_path / "tree.tar"
    _archive(source, archive)
    subprocess.run(
        ("git", "init", "--quiet", f"--object-format={object_format}"),
        cwd=source,
        check=True,
        timeout=10,
    )
    subprocess.run(("git", "add", "-A"), cwd=source, check=True, timeout=10)
    tree = (
        subprocess.run(
            ("git", "write-tree"),
            cwd=source,
            check=True,
            capture_output=True,
            timeout=10,
        )
        .stdout.decode("ascii")
        .strip()
    )
    with patch.object(subprocess, "run", wraps=subprocess.run) as invoked:
        verify_git_tree_archive(archive, tree, object_format)
    assert invoked.call_count == 4
    assert sum("hash-object" in call.args[0] for call in invoked.call_args_list) == 1


def _fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    executables = tmp_path / "executables"
    runtime = tmp_path / "runtime"
    executables.mkdir()
    runtime.mkdir()
    (runtime / "harness.py").write_text("candidate = True\n", encoding="utf-8")
    nested = runtime / "nested" / "domain"
    nested.mkdir(parents=True)
    (nested / "peer.py").write_text("ordinal_zero_passes = True\n", encoding="utf-8")
    (executables / "pkthere").write_text("binary", encoding="utf-8")
    archive = executables / RUNTIME_ARCHIVE_NAME
    _archive(runtime, archive)
    runtime_tree = _tree_oid(runtime, tmp_path / "runtime-tree-id")
    candidate_plan = executables / "candidate-plan.json"
    candidate_plan.write_text(
        json.dumps(
            {
                "candidate_tree": "candidate-tree-v9",
                "object_format": "sha1",
                "runtime_tree": runtime_tree,
                "runtime_staged_executables": ["pkthere"],
            }
        ),
        encoding="utf-8",
    )
    manifest = {
        "artifact_sha256": {"pkthere": sha256_file(executables / "pkthere")},
        "artifact_source_contract": "git-candidate-tree",
        "candidate_plan_sha256": sha256_file(candidate_plan),
        "candidate_tree": "candidate-tree-v9",
        "object_format": "sha1",
        "runtime_archive_sha256": sha256_file(archive),
        "runtime_tree": runtime_tree,
        "target_triple": "x86_64-unknown-linux-musl",
    }
    manifest_path = executables / "portable-artifact-evidence.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return executables, runtime, manifest_path


def test_complete_candidate_verifies_binary_and_runtime_tree(tmp_path: Path) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    identity = verify_runtime_candidate(manifest, executables, runtime)
    assert identity["candidate_tree"] == "candidate-tree-v9"
    assert identity["runtime_tree"]
    (runtime / "harness.py").write_text("candidate = False\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="differs"):
        verify_runtime_candidate(manifest, executables, runtime)


def test_runtime_tree_reconstruction_ignores_ambient_git_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "stored-source"
    source.mkdir()
    (source / ".gitignore").write_text("*.py\n", encoding="utf-8")
    # These are tracked bytes, even though the candidate now ignores them.
    (source / "renamed.py").write_bytes(b"pass\n")
    checkout = tmp_path / "expected"
    shutil.copytree(source, checkout)
    subprocess.run(("git", "init", "--quiet"), cwd=checkout, check=True)
    subprocess.run(("git", "add", "--force", "-A"), cwd=checkout, check=True)
    expected = subprocess.run(
        ("git", "write-tree"),
        cwd=checkout,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    original_index = (checkout / ".git/index").read_bytes()
    archive = tmp_path / "stored.tar"
    _archive(source, archive)
    monkeypatch.setenv("GIT_DIR", str(checkout / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(checkout))
    monkeypatch.setenv("GIT_INDEX_FILE", str(checkout / ".git/index"))
    verify_git_tree_archive(archive, expected, "sha1")
    assert (checkout / ".git/index").read_bytes() == original_index
    assert (checkout / "renamed.py").read_bytes() == b"pass\n"


def test_candidate_archive_reconstructs_gitlink_from_authenticated_parent_tree(
    tmp_path: Path,
) -> None:
    checkout = tmp_path / "parent"
    checkout.mkdir()
    subprocess.run(("git", "init", "--quiet"), cwd=checkout, check=True)
    (checkout / "source.py").write_text("pass\n", encoding="utf-8")
    subprocess.run(("git", "add", "source.py"), cwd=checkout, check=True)
    gitlink_oid = "a" * 40
    subprocess.run(
        (
            "git",
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{gitlink_oid},verified_tooling",
        ),
        cwd=checkout,
        check=True,
    )
    tree = subprocess.run(
        ("git", "write-tree"), cwd=checkout, check=True, capture_output=True, text=True
    ).stdout.strip()
    archive = tmp_path / "candidate.tar"
    with archive.open("wb") as output:
        subprocess.run(
            ("git", "archive", tree), cwd=checkout, check=True, stdout=output
        )
    verify_git_tree_archive(archive, tree, "sha1", candidate_root=checkout)
    with pytest.raises(RuntimeError, match="differs"):
        verify_git_tree_archive(archive, tree, "sha1")

    tampered = tmp_path / "tampered.tar"
    with tarfile.open(archive, "r:") as source, tarfile.open(tampered, "w") as target:
        for member in source.getmembers():
            target.addfile(
                member, source.extractfile(member) if member.isfile() else None
            )
        injected = tarfile.TarInfo("verified_tooling/injected.py")
        injected.size = 4
        target.addfile(injected, io.BytesIO(b"evil"))
    with pytest.raises(RuntimeError, match="gitlink contents"):
        verify_git_tree_archive(tampered, tree, "sha1", candidate_root=checkout)


def test_tooling_archive_is_bound_to_parent_gitlink(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    subprocess.run(("git", "init", "--quiet"), cwd=parent, check=True)
    nested = parent / "verified_tooling"
    nested.mkdir()
    subprocess.run(("git", "init", "--quiet"), cwd=nested, check=True)
    (nested / "python_process.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(("git", "add", "-A"), cwd=nested, check=True)
    subprocess.run(
        (
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "fixture",
        ),
        cwd=nested,
        check=True,
    )
    commit = subprocess.run(
        ("git", "rev-parse", "HEAD"),
        cwd=nested,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(
        (
            "git",
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{commit},verified_tooling",
        ),
        cwd=parent,
        check=True,
    )
    tree = subprocess.run(
        ("git", "write-tree"), cwd=parent, check=True, capture_output=True, text=True
    ).stdout.strip()
    (nested / "python_process.py").write_text("VALUE = 2\n", encoding="utf-8")
    payload = verified_tooling_archive_bytes(parent, tree)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        member = archive.extractfile("python_process.py")
        assert member is not None and member.read() == b"VALUE = 1\n"
    subprocess.run(("git", "add", "-A"), cwd=nested, check=True)
    subprocess.run(
        (
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "different",
        ),
        cwd=nested,
        check=True,
    )
    with pytest.raises(RuntimeError, match="differs from candidate gitlink"):
        verified_tooling_archive_bytes(parent, tree)


def test_verified_archive_uses_open_descriptor_when_path_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "member.py").write_text("candidate = True\n", encoding="utf-8")
    expected = _tree_oid(source, tmp_path / "expected")
    archive = tmp_path / "candidate-tree.tar"
    _archive(source, archive)
    expected_bytes = archive.read_bytes()
    real_open = os.open

    def open_then_replace(path: os.PathLike[str] | str, flags: int) -> int:
        descriptor = real_open(path, flags)
        replacement = archive.with_suffix(".replacement")
        replacement.write_bytes(b"substituted-path")
        os.replace(replacement, archive)
        return descriptor

    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_runtime._OPEN_ARCHIVE", open_then_replace
    )
    assert verified_git_tree_archive_bytes(archive, expected, "sha1") == expected_bytes


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX executable-filter fixture uses /bin/sh"
)
def test_runtime_tree_never_executes_active_global_filter_or_templates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / ".gitattributes").write_text("*.py filter=renamed\n", encoding="utf-8")
    (source / "renamed.py").write_bytes(b"pass\n")
    expected = _tree_oid(source, tmp_path / "expected")
    archive = tmp_path / "stored.tar"
    _archive(source, archive)
    marker = tmp_path / "filter-executed"
    driver = tmp_path / "driver.sh"
    driver.write_text(
        f"#!/bin/sh\nprintf executed > {shlex.quote(str(marker))}\ncat\n",
        encoding="utf-8",
    )
    driver.chmod(0o755)
    config = tmp_path / "global-config"
    subprocess.run(
        (
            "git",
            "config",
            "--file",
            str(config),
            "filter.renamed.clean",
            shlex.quote(str(driver)),
        ),
        check=True,
    )
    templates = tmp_path / "hostile-templates"
    templates.mkdir()
    (templates / "config").write_text(
        "this is invalid Git configuration\n", encoding="utf-8"
    )
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    # Establish that this exact executable filter works, then remove only its
    # fixture marker. Verification must not execute it a second time.
    _tree_oid(source, tmp_path / "positive-control")
    assert marker.read_text(encoding="utf-8") == "executed"
    marker.unlink()
    monkeypatch.setenv("GIT_TEMPLATE_DIR", str(templates))
    verify_git_tree_archive(archive, expected, "sha1")
    assert not marker.exists()


def test_runtime_tree_stored_line_endings_and_modes_are_not_renormalized(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    executable = source / "renamed.py"
    executable.write_bytes(b"print('stored')\r\n")
    expected = _tree_oid(source, tmp_path / "expected")
    archive = tmp_path / "stored.tar"
    _archive(source, archive)
    verify_git_tree_archive(archive, expected, "sha1")
    # Mutate the archive's semantic executable bit, independent of whether
    # the fixture filesystem implements Unix chmod (including Windows CI).
    with tarfile.open(archive, mode="w") as output:
        info = tarfile.TarInfo("renamed.py")
        payload = executable.read_bytes()
        info.size = len(payload)
        info.mode = 0o755
        output.addfile(info, io.BytesIO(payload))
    with pytest.raises(RuntimeError, match="differs from declared"):
        verify_git_tree_archive(archive, expected, "sha1")


def test_candidate_rejects_missing_binary(tmp_path: Path) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    (executables / "pkthere").unlink()
    with pytest.raises(FileNotFoundError):
        verify_runtime_candidate(manifest, executables, runtime)


@pytest.mark.parametrize("destination", ["../outside", "/outside", "nested\\outside"])
def test_manifest_executable_cannot_escape_staged_directory(
    tmp_path: Path, destination: str
) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["artifact_sha256"] = {destination: "0" * 64}
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(RuntimeError, match="escaping executable"):
        verify_runtime_candidate(manifest, executables, runtime)


def test_identical_executable_symlink_is_not_the_staged_file(tmp_path: Path) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    binary = executables / "pkthere"
    outside = tmp_path / "identical-executable"
    binary.rename(outside)
    binary.symlink_to(outside)
    with pytest.raises(RuntimeError, match="executable is a symlink"):
        verify_runtime_candidate(manifest, executables, runtime)


@pytest.mark.parametrize(
    "destinations", [["pkthere", "omitted"], ["pkthere", "pkthere"], ["../pkthere"]]
)
def test_runtime_executable_membership_comes_from_generated_plan(
    tmp_path: Path, destinations: list[str]
) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    plan_path = executables / "candidate-plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["runtime_staged_executables"] = destinations
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["candidate_plan_sha256"] = sha256_file(plan_path)
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(RuntimeError, match="executable set"):
        verify_runtime_candidate(manifest, executables, runtime)


def test_runtime_stage_extracts_the_plan_bound_git_archive(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "harness.py").write_text("VALUE = 9\n", encoding="utf-8")
    (source / "harness.py").chmod(0o755)
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    archive = plan_dir / RUNTIME_ARCHIVE_NAME
    _archive(source, archive)
    runtime_tree = _tree_oid(source, tmp_path / "stage-tree-id")
    plan = plan_dir / "candidate-plan.json"
    plan.write_text("{}", encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    with (
        patch("ci.pkthere_ci.candidate_runtime.candidate_plan_path", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.load_catalog",
            return_value={"runtime_tree": runtime_tree, "object_format": "sha1"},
        ),
    ):
        digest, runtime_tree = stage_runtime_sources(tmp_path, output)
    assert digest == sha256_file(output / RUNTIME_ARCHIVE_NAME)
    assert runtime_tree
    assert (output / "runtime-source/harness.py").read_text(
        encoding="utf-8"
    ) == "VALUE = 9\n"
    assert (output / "runtime-source/harness.py").stat().st_mode & 0o111 == 0o111
    (source / "harness.py").write_bytes(b"def broken(:\n")
    _archive(source, archive)
    invalid = _tree_oid(source, tmp_path / "invalid-stage-tree")
    with (
        patch("ci.pkthere_ci.candidate_runtime.candidate_plan_path", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.load_catalog",
            return_value={"runtime_tree": invalid, "object_format": "sha1"},
        ),
        pytest.raises(SyntaxError, match="harness.py"),
    ):
        stage_runtime_sources(tmp_path, output)
    assert (output / "runtime-source/harness.py").read_bytes() == b"VALUE = 9\n"
    assert sha256_file(output / RUNTIME_ARCHIVE_NAME) == digest


def test_runtime_stage_includes_the_exact_shared_process_module(tmp_path: Path) -> None:
    source = tmp_path / "source"
    tooling = source / "verified_tooling/process"
    tooling.mkdir(parents=True)
    original = (
        Path(__file__).resolve().parents[2]
        / "verified_tooling/process/python_process.py"
    )
    shutil.copyfile(original, tooling / "python_process.py")
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    archive = plan_dir / RUNTIME_ARCHIVE_NAME
    _archive(source, archive)
    tree = _tree_oid(source, tmp_path / "tree-id")
    plan = plan_dir / "candidate-plan.json"
    plan.write_text("{}", encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    with (
        patch("ci.pkthere_ci.candidate_runtime.candidate_plan_path", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.load_catalog",
            return_value={"runtime_tree": tree, "object_format": "sha1"},
        ),
    ):
        stage_runtime_sources(tmp_path, output)
    staged = output / "runtime-source"
    assert (
        staged / "verified_tooling/process/python_process.py"
    ).read_bytes() == original.read_bytes()
    result = CommandRunner().run(
        (
            sys.executable,
            "-B",
            "-s",
            "-E",
            "-c",
            "import verified_tooling.process.python_process as module; print(module.__file__)",
        ),
        cwd=staged,
        capture_output=True,
        timeout_seconds=10,
    )
    assert (
        Path(result.stdout.strip()).resolve()
        == staged / "verified_tooling/process/python_process.py"
    )
    assert not list(staged.rglob("__pycache__"))
    (tooling / "python_process.py").write_text("tampered = True\n", encoding="utf-8")
    _archive(source, archive)
    with pytest.raises(RuntimeError, match="differs from declared"):
        verify_git_tree_archive(archive, tree, "sha1")


def test_runtime_archive_rejects_path_escape(tmp_path: Path) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    archive = executables / RUNTIME_ARCHIVE_NAME
    with tarfile.open(archive, mode="w") as output:
        info = tarfile.TarInfo("../escape.py")
        payload = b"escape\n"
        info.size = len(payload)
        output.addfile(info, io.BytesIO(payload))
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["runtime_archive_sha256"] = sha256_file(archive)
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(RuntimeError, match="escaping"):
        verify_runtime_candidate(manifest, executables, runtime)


@pytest.mark.parametrize(
    "mutation",
    ["executable", "symlink", "parent_symlink", "root_symlink", "extra", "missing"],
)
def test_runtime_verification_rejects_changed_tree_shape(
    tmp_path: Path, mutation: str
) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    source = runtime / "harness.py"
    if mutation == "executable":
        source.chmod(0o755)
    elif mutation == "symlink":
        identical = tmp_path / "identical.py"
        source.rename(identical)
        source.symlink_to(identical)
    elif mutation == "parent_symlink":
        original = runtime / "nested"
        identical = tmp_path / "identical-directory"
        original.rename(identical)
        original.symlink_to(identical, target_is_directory=True)
    elif mutation == "root_symlink":
        identical = tmp_path / "identical-root"
        runtime.rename(identical)
        runtime.symlink_to(identical, target_is_directory=True)
    elif mutation == "extra":
        (runtime / "extra.py").write_text("pass\n", encoding="utf-8")
    else:
        source.unlink()
    with pytest.raises(RuntimeError, match="mode|symlink|extra|missing|physical"):
        verify_runtime_candidate(manifest, executables, runtime)


@pytest.mark.parametrize("entry_kind", ["duplicate", "symlink", "hardlink"])
def test_runtime_verification_rejects_ambiguous_archive_members(
    tmp_path: Path, entry_kind: str
) -> None:
    executables, runtime, manifest = _fixture(tmp_path)
    archive = executables / RUNTIME_ARCHIVE_NAME
    with tarfile.open(archive, mode="a") as output:
        info = tarfile.TarInfo("harness.py")
        if entry_kind == "duplicate":
            payload = (runtime / "harness.py").read_bytes()
            info.size = len(payload)
            output.addfile(info, io.BytesIO(payload))
        else:
            info.name = "alias.py"
            info.type = tarfile.SYMTYPE if entry_kind == "symlink" else tarfile.LNKTYPE
            info.linkname = "harness.py"
            output.addfile(info)
    raw = json.loads(manifest.read_text(encoding="utf-8"))
    raw["runtime_archive_sha256"] = sha256_file(archive)
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(RuntimeError, match="duplicate|non-regular"):
        verify_runtime_candidate(manifest, executables, runtime)
