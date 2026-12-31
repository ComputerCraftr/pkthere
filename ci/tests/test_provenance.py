"""Source and artifact provenance tests."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.pkthere_ci.command_runner import CommandRunner
from ci.pkthere_ci.provenance import record_source_provenance
from ci.pkthere_ci.source_cache import (
    SOURCE_CACHE_STATE_NAME,
    prepare_source_aware_target_cache,
)

ROOT = Path(__file__).resolve().parents[2]


class SourceProvenanceTests(unittest.TestCase):
    def test_cache_prunes_outputs_before_scan_and_hashes_raw_inputs(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "target"
        source = root / "nested"
        source.mkdir()
        hidden = source / ".artifacts"
        hidden.mkdir()
        for name in ("targeted", "verified_tooling"):
            (root / name).mkdir()
            (root / name / "input").write_bytes(b"untracked\r\n")
        path = source / "dirty.txt"
        path.write_bytes(b"one\r\n")
        with patch.object(os, "scandir", wraps=os.scandir) as scan:
            _, inputs, _ = prepare_source_aware_target_cache(root, target)
        visited = {Path(call.args[0]) for call in scan.call_args_list}
        self.assertEqual(
            visited, {root, source, root / "targeted", root / "verified_tooling"}
        )
        self.assertEqual(
            set(inputs),
            {"nested/dirty.txt", "targeted/input", "verified_tooling/input"},
        )
        self.assertEqual(
            inputs["nested/dirty.txt"], hashlib.sha256(b"one\r\n").hexdigest()
        )
        path.write_bytes(b"one\n")
        _, changed, _ = prepare_source_aware_target_cache(root, target)
        self.assertNotEqual(inputs["nested/dirty.txt"], changed["nested/dirty.txt"])

    @unittest.skipUnless(os.name == "posix", "POSIX directory symlink")
    def test_cache_hashes_link_text_without_descending_into_target(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "target"
        target.mkdir()
        (target / "output").write_bytes(b"excluded")
        (root / "alias").symlink_to("target", target_is_directory=True)
        _, inputs, _ = prepare_source_aware_target_cache(root, target)
        self.assertEqual(inputs, {"alias": hashlib.sha256(b"target").hexdigest()})

    def test_cache_rejects_an_incomplete_source_scan(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "target"
        with (
            patch.object(os, "scandir", side_effect=PermissionError("denied")),
            self.assertRaises(PermissionError),
        ):
            prepare_source_aware_target_cache(root, target)
        self.assertFalse((target / SOURCE_CACHE_STATE_NAME).exists())

    def test_malformed_target_cache_never_reuses_untyped_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            target.mkdir()
            (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            cases: tuple[object, ...] = (
                [],
                {"completed_at_ns": True, "inputs": {}},
                {"completed_at_ns": 1, "inputs": {"Cargo.toml": 42}},
                {"completed_at_ns": 1, "inputs": {}, "cache_identity": {"a": []}},
            )
            for invalid in cases:
                with self.subTest(state=invalid):
                    (target / SOURCE_CACHE_STATE_NAME).write_text(
                        json.dumps(invalid), encoding="utf-8"
                    )
                    _, inputs, result = prepare_source_aware_target_cache(root, target)
                    self.assertIn("Cargo.toml", inputs)
                    self.assertIs(result["cold_cache"], True)
                    self.assertEqual(result["changed_input_count"], len(inputs))

    def test_dirty_worktree_is_recorded_in_build_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            repository, runner = self._repository(temporary_root)
            (repository / "source.txt").write_text("dirty fixture\n", encoding="utf-8")

            evidence = record_source_provenance(
                repository,
                temporary_root / "evidence",
                runner=runner,
                environment={},
            )

            self.assertIs(evidence["dirty_worktree"], True)
            self.assertIs(evidence["release_eligible"], False)
            self.assertEqual(
                evidence["artifact_source_contract"],
                "dirty-worktree-development-build",
            )
            self.assertEqual(len(str(evidence["workspace_input_sha256"])), 64)

    def test_canonical_archive_is_hash_bound_to_commit_tree_and_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            repository, runner = self._repository(temporary_root)
            evidence_dir = temporary_root / "evidence"
            first = record_source_provenance(
                repository,
                evidence_dir,
                runner=runner,
                environment={},
            )
            second = record_source_provenance(
                repository,
                evidence_dir,
                runner=runner,
                environment={},
            )

            self.assertEqual(
                first["canonical_source_tar_sha256"],
                second["canonical_source_tar_sha256"],
            )
            self.assertEqual(len(str(first["commit_sha"])), 40)
            self.assertEqual(len(str(first["tree_sha"])), 40)
            self.assertEqual(len(str(first["cargo_lock_sha256"])), 64)
            self.assertIs(first["release_eligible"], True)
            self.assertEqual(first["artifact_source_contract"], "canonical-commit-tree")
            self.assertEqual(len(str(first["workspace_input_sha256"])), 64)
            on_disk = json.loads(
                (evidence_dir / "source-provenance.json").read_text(encoding="utf-8")
            )
            self.assertEqual(on_disk, second)

    @staticmethod
    def _repository(temporary_root: Path) -> tuple[Path, CommandRunner]:
        repository = temporary_root / "repository"
        repository.mkdir()
        (repository / "Cargo.lock").write_text(
            "# provenance fixture\n",
            encoding="utf-8",
        )
        (repository / "source.txt").write_text("fixture\n", encoding="utf-8")
        runner = CommandRunner()
        for command in (
            ("git", "init", "--quiet"),
            ("git", "add", "Cargo.lock", "source.txt"),
            (
                "git",
                "-c",
                "user.name=pkthere tests",
                "-c",
                "user.email=tests@pkthere.invalid",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "--quiet",
                "-m",
                "provenance fixture",
            ),
        ):
            runner.run(command, cwd=repository, env={}, timeout_seconds=10)
        return repository, runner


if __name__ == "__main__":
    unittest.main()
