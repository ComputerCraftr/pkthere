"""Git-candidate provenance tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from ci.pkthere_ci.__main__ import ROOT, check_commit_range, prepare_vm_checkout
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.provenance import (
    candidate_file_paths,
    record_source_provenance,
    stored_git_environment,
)


@pytest.mark.parametrize(
    "payload,expected",
    [
        (b"notes/\xff.bin\0deep/renamed.py\0", ("deep/renamed.py",)),
        (b"deep/line\nbreak.py\0", ("deep/line\nbreak.py",)),
        (b"", ()),
        (b"deep/\xff.py\0", None),
        (b"deep/probe.py", None),
        (b"deep/probe.py\0\0", None),
        (b"deep/probe.py\0deep/probe.py\0", None),
    ],
)
def test_candidate_lexical_paths_preserve_binary_git_protocol(
    tmp_path: Path,
    payload: bytes,
    expected: tuple[str, ...] | None,
) -> None:
    runner = Mock(spec=CommandRunner)
    runner.run.return_value = CommandResult(
        ("git",),
        0,
        payload.decode("utf-8", errors="surrogateescape"),
        "",
        0.1,
    )
    with patch(
        "ci.pkthere_ci.provenance.workspace_source_identity", return_value="opaque-tree"
    ):
        if expected is None:
            with pytest.raises(RuntimeError, match="candidate"):
                candidate_file_paths(tmp_path, ("*.py",), runner=runner, environment={})
        else:
            assert (
                candidate_file_paths(
                    tmp_path,
                    ("*.py",),
                    runner=runner,
                    environment={},
                )
                == expected
            )
    assert runner.run.call_args.kwargs["output_errors"] == "surrogateescape"
    assert runner.run.call_args.kwargs["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"
    assert runner.run.call_args.kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1"


def test_stored_git_object_environment_has_no_ambient_metadata_or_config() -> None:
    source = {
        "PATH": "retained",
        "GIT_DIR": "foreign",
        "GIT_CONFIG": "foreign",
        "GIT_CONFIG_GLOBAL": "foreign",
        "GIT_TEMPLATE_DIR": "foreign",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": "foreign",
        "GIT_EXEC_PATH": "foreign",
        "GIT_NO_REPLACE_OBJECTS": "0",
        "GIT_NO_LAZY_FETCH": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.fsmonitor",
        "GIT_CONFIG_VALUE_0": "external-program",
        "git_work_tree": "foreign",
        "Git_Index_File": "foreign",
    }
    environment = stored_git_environment(source)
    assert environment["PATH"] == "retained"
    assert environment["GIT_NO_REPLACE_OBJECTS"] == "1"
    assert environment["GIT_NO_LAZY_FETCH"] == "1"
    assert "foreign" not in environment.values()
    assert "external-program" not in environment.values()
    assert "GIT_DIR" not in environment
    assert source["GIT_DIR"] == "foreign"


def test_candidate_archive_and_git_identities_are_recorded(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    archive = plan_dir / "candidate-tree.tar"
    archive.write_bytes(b"candidate archive")
    plan_path = plan_dir / "candidate-plan.json"
    plan_path.write_text("{}", encoding="utf-8")
    plan = {
        "base_commit": "base-commit-v9",
        "base_tree": "base-tree-v9",
        "candidate_tree": "candidate-tree-v9",
        "cargo_lock_blob": "lock-blob-v9",
        "differs_from_head": True,
        "object_format": "sha1",
        "runtime_tree": "runtime-tree-v9",
    }
    with (
        patch("ci.pkthere_ci.provenance.candidate_plan_path", return_value=plan_path),
        patch("ci.pkthere_ci.provenance.load_catalog", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.verified_git_tree_archive_bytes",
            return_value=archive.read_bytes(),
        ),
    ):
        evidence = record_source_provenance(
            tmp_path,
            tmp_path / "evidence",
            runner=CommandRunner(),
            environment={},
        )
    assert evidence["artifact_source_contract"] == "git-candidate-tree"
    assert evidence["candidate_tree"] == "candidate-tree-v9"
    assert evidence["cargo_lock_blob"] == "lock-blob-v9"
    assert len(str(evidence["candidate_tree_archive_sha256"])) == 64
    on_disk = json.loads(
        (tmp_path / "evidence/source-provenance.json").read_text(encoding="utf-8")
    )
    assert on_disk == evidence


def test_provenance_never_emits_per_source_or_workspace_hashes(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    (plan_dir / "candidate-tree.tar").write_bytes(b"candidate archive")
    plan_path = plan_dir / "candidate-plan.json"
    plan_path.write_text("{}", encoding="utf-8")
    plan = {
        "base_commit": "base",
        "base_tree": "base-tree",
        "candidate_tree": "candidate-tree",
        "cargo_lock_blob": "lock-blob",
        "differs_from_head": False,
        "object_format": "sha1",
        "runtime_tree": "runtime-tree",
    }
    with (
        patch("ci.pkthere_ci.provenance.candidate_plan_path", return_value=plan_path),
        patch("ci.pkthere_ci.provenance.load_catalog", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.verified_git_tree_archive_bytes",
            return_value=(plan_dir / "candidate-tree.tar").read_bytes(),
        ),
    ):
        evidence = record_source_provenance(
            tmp_path, tmp_path / "evidence", runner=CommandRunner(), environment={}
        )
    assert "workspace_input_sha256" not in evidence
    assert "source_hashes" not in evidence
    assert "cargo_lock_sha256" not in evidence


def test_provenance_copies_only_the_pinned_verified_archive_bytes(
    tmp_path: Path,
) -> None:
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    archive = plan_dir / "candidate-tree.tar"
    archive.write_bytes(b"verified-tree-bytes")
    plan_path = plan_dir / "candidate-plan.json"
    plan_path.write_text("{}", encoding="utf-8")
    plan = {
        "base_commit": "base",
        "base_tree": "base-tree",
        "candidate_tree": "candidate-tree",
        "cargo_lock_blob": "lock-blob",
        "differs_from_head": True,
        "object_format": "sha1",
        "runtime_tree": "runtime-tree",
    }

    def verify_then_replace(*_arguments: object, **_kwargs: object) -> bytes:
        pinned = archive.read_bytes()
        archive.write_bytes(b"substituted-after-verification")
        return pinned

    with (
        patch("ci.pkthere_ci.provenance.candidate_plan_path", return_value=plan_path),
        patch("ci.pkthere_ci.provenance.load_catalog", return_value=plan),
        patch(
            "ci.pkthere_ci.candidate_runtime.verified_git_tree_archive_bytes",
            side_effect=verify_then_replace,
        ),
    ):
        record_source_provenance(
            tmp_path, tmp_path / "evidence", runner=CommandRunner(), environment={}
        )
    assert (
        tmp_path / "evidence/candidate-tree.tar"
    ).read_bytes() == b"verified-tree-bytes"


def test_ci_requires_exact_commit_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.delenv("PKTHERE_COMMIT_BASE", raising=False)
    monkeypatch.delenv("PKTHERE_COMMIT_HEAD", raising=False)
    with pytest.raises(SystemExit, match="both commit range endpoints"):
        check_commit_range()
    monkeypatch.setenv("PKTHERE_COMMIT_BASE", "old")
    monkeypatch.setenv("PKTHERE_COMMIT_HEAD", "new")
    with patch("ci.pkthere_ci.__main__.violations", return_value=[]) as validate:
        check_commit_range()
        validate.assert_called_once_with(ROOT, "old", "new")
        validate.return_value = ["adjacent duplicate"]
        with pytest.raises(SystemExit, match="adjacent duplicate"):
            check_commit_range()


def test_new_validation_branch_uses_actual_main_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    head = "a" * 40
    monkeypatch.setenv("PKTHERE_COMMIT_BASE", "0" * len(head))
    monkeypatch.setenv("PKTHERE_COMMIT_HEAD", head)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    with pytest.raises(SystemExit, match="unexpected empty"):
        check_commit_range()
    monkeypatch.setenv("GITHUB_REF", "refs/heads/codex/validate-v1")
    with (
        patch("ci.pkthere_ci.__main__.CommandRunner.run") as run,
        patch("ci.pkthere_ci.__main__.violations", return_value=[]) as validate,
    ):
        run.return_value.stdout = "b" * 40 + "\n"
        check_commit_range()
        assert run.call_args.args[0] == (
            "git",
            "--no-replace-objects",
            "merge-base",
            "refs/remotes/origin/main",
            head,
        )
        validate.assert_called_once_with(ROOT, "b" * 40, head)
        run.return_value.stdout = head
        with pytest.raises(SystemExit, match="requires a new commit"):
            check_commit_range()


def test_vm_checkout_only_claims_guest_git_roots(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    (root / ".git/modules/verified_tooling").mkdir(parents=True)
    (root / "verified_tooling").mkdir()
    link = root / "verified_tooling/.git"
    link.write_text("gitdir: ../.git/modules/verified_tooling\n", encoding="utf-8")
    with (
        patch.dict(os.environ, {"CARGO_HOME": ".freebsd-cache/guest/cargo-home"}),
        patch("ci.pkthere_ci.__main__.sys.platform", "freebsd14"),
        patch("ci.pkthere_ci.__main__.os.geteuid", return_value=0, create=True),
        patch("ci.pkthere_ci.__main__.os.chown", create=True) as chown,
        patch("pwd.getpwnam", return_value=object()),
        patch("ci.pkthere_ci.__main__.prepare_hosted_metadata") as fetch,
    ):
        prepare_vm_checkout(root)
        assert {call.args[0] for call in chown.call_args_list} == {
            root,
            root / ".git",
            root / "verified_tooling",
            link,
            root / ".git/modules/verified_tooling",
        }
        assert all(
            call.kwargs == {"follow_symlinks": False} for call in chown.call_args_list
        )
        fetch.assert_called_once_with(root, vm=True)
        assert (
            Path(os.environ["CARGO_HOME"]) == root / ".freebsd-cache/guest/cargo-home"
        )
        chown.reset_mock()
        link.unlink()
        replacement = root / "outside"
        replacement.touch()
        link.hardlink_to(replacement)
        with pytest.raises(RuntimeError, match="unexpected VM Git checkout"):
            prepare_vm_checkout(root)
        chown.assert_not_called()


def test_vm_checkout_creates_missing_unprivileged_account(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    (root / ".git/modules/verified_tooling").mkdir(parents=True)
    (root / "verified_tooling").mkdir()
    (root / "verified_tooling/.git").write_text(
        "gitdir: ../.git/modules/verified_tooling\n", encoding="utf-8"
    )
    with (
        patch("ci.pkthere_ci.__main__.sys.platform", "freebsd14"),
        patch("ci.pkthere_ci.__main__.os.geteuid", return_value=0, create=True),
        patch("ci.pkthere_ci.__main__.os.chown", create=True),
        patch("pwd.getpwnam", side_effect=[KeyError("missing"), object()]) as lookup,
        patch("ci.pkthere_ci.__main__.CommandRunner.run") as run,
        patch("ci.pkthere_ci.__main__.prepare_hosted_metadata"),
    ):
        prepare_vm_checkout(root)
    assert lookup.call_count == 2
    assert run.call_args.args[0] == (
        "pw",
        "useradd",
        "pkthere-ci",
        "-m",
        "-s",
        "/bin/sh",
    )
    assert run.call_args.kwargs["cwd"] == root
    assert run.call_args.kwargs["timeout_seconds"] > 0
