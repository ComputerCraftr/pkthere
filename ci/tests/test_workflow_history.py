"""Validation branch history and cache ownership controls."""

import os
import sys
import unittest
from pathlib import Path
from typing import cast
from unittest.mock import patch

from ci.pkthere_ci import __main__ as cli
from verified_tooling.git_support import commit_policy
from verified_tooling.git_support.workflow_preflight import workflow_document

ROOT = Path(__file__).resolve().parents[2]


class WorkflowHistoryTests(unittest.TestCase):
    def test_named_push_checks_nonempty_history_with_shared_hook_policy(self) -> None:
        workflow = workflow_document((ROOT / ".github/workflows/rust.yml").read_bytes())
        jobs = cast(dict[str, dict[str, object]], workflow["jobs"])
        steps = cast(list[dict[str, object]], jobs["quality"]["steps"])
        (history,) = [s for s in steps if s.get("name") == "Validate pushed commits"]
        self.assertEqual(
            workflow["on"],
            {
                "push": {"branches": ["main", "codex/validate-v2"]},
                "pull_request": {"branches": ["main"]},
            },
        )
        self.assertEqual(history["if"], "github.event_name == 'push'")
        self.assertEqual(history["env"], {"BEFORE": "${{ github.event.before }}"})
        self.assertEqual(history["run"], "python -m ci.pkthere_ci commit-range")
        self.assertNotIn("continue-on-error", history)
        for old, new in (("", ""), ("a", ""), ("a", "a")):
            with (
                patch.object(sys, "argv", ["pkthere-ci", "commit-range"]),
                patch.dict(os.environ, BEFORE=old, GITHUB_SHA=new),
                self.assertRaisesRegex(RuntimeError, "distinct"),
            ):
                cli.main()

    def test_validation_cache_names_and_writers(self) -> None:
        workflow = workflow_document((ROOT / ".github/workflows/rust.yml").read_bytes())
        env = cast(dict[str, str], workflow["env"])
        self.assertEqual(
            env["CACHE_SCOPE"],
            "${{ github.ref == 'refs/heads/main' && 'main' || 'validation' }}",
        )
        jobs = cast(dict[str, dict[str, object]], workflow["jobs"])
        caches = [
            step
            for job in jobs.values()
            for step in cast(list[dict[str, object]], job["steps"])
            if step.get("uses") == "Swatinem/rust-cache@v2"
        ]
        self.assertTrue(caches)
        for step in caches:
            inputs = cast(dict[str, str], step["with"])
            self.assertEqual(inputs["prefix-key"], "pkthere-${{ env.CACHE_SCOPE }}")
            self.assertEqual(
                inputs["save-if"],
                "${{ github.event_name == 'push' && github.repository == 'ComputerCraftr/pkthere' }}",
            )

    def test_validation_push_checks_first_and_incremental_boundaries(self) -> None:
        tip = "a" * 40
        for ref, old, expected in (
            ("codex/validate-v2", "0" * 40, "b" * 40),
            ("codex/validate-v2", "c" * 40, "c" * 40),
            ("main", "0" * 40, "0" * 40),
        ):
            with (
                self.subTest(ref=ref, old=old),
                patch.object(sys, "argv", ["pkthere-ci", "commit-range"]),
                patch.dict(
                    os.environ,
                    BEFORE=old,
                    GITHUB_SHA=tip,
                    GITHUB_EVENT_NAME="push",
                    GITHUB_REF=f"refs/heads/{ref}",
                ),
                patch.object(
                    commit_policy, "event_range", return_value=("b" * 40, tip)
                ) as event,
                patch.object(commit_policy, "main") as check,
            ):
                cli.main()
                self.assertEqual(event.call_count, int(old != expected))
                check.assert_called_once_with(["check", expected, tip])

    def test_commit_range_propagates_shared_policy_failure(self) -> None:
        with (
            patch.object(sys, "argv", ["pkthere-ci", "commit-range"]),
            patch.dict(os.environ, BEFORE="old", GITHUB_SHA="new"),
            patch(
                "verified_tooling.git_support.commit_policy.main",
                side_effect=ValueError("invalid history"),
            ) as check,
            self.assertRaisesRegex(ValueError, "invalid history"),
        ):
            cli.main()
        check.assert_called_once_with(["check", "old", "new"])
