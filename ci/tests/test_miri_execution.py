"""Exercise the Miri planner and the pinned shared execution verifier."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.pkthere_ci.ci_tool_versions import load_ci_tool_versions
from ci.pkthere_ci.miri_manifest import MiriBoundarySelection, run_boundaries
from ci.pkthere_ci.runner import ROOT, TestRunner


class MiriExecutionTests(unittest.TestCase):
    first = MiriBoundarySelection("first", "fixture", "--lib", None, "nested::first")
    second = MiriBoundarySelection("second", "fixture", "--lib", None, "nested::second")

    def test_compatible_cases_share_exact_execution_but_other_targets_do_not(
        self,
    ) -> None:
        separate = MiriBoundarySelection("binary", "fixture", "--bin", "app", "other")
        with patch(
            "ci.pkthere_ci.miri_manifest.run_workspace", side_effect=[2, 1]
        ) as run:
            run_boundaries((self.first, separate, self.second))
        self.assertEqual(run.call_count, 2)
        commands = [call.args[0] for call in run.call_args_list]
        prefix = ["cargo", "miri", "test", "--locked", "-p", "fixture"]
        self.assertEqual(
            commands,
            [
                [*prefix, "--lib", "--", "--exact", "nested::first", "nested::second"],
                [*prefix, "--bin", "app", "--", "--exact", "other"],
            ],
        )

    def test_plan_rejects_empty_and_duplicate_ownership_before_execution(self) -> None:
        renamed = MiriBoundarySelection(
            "alias", "fixture", "--lib", None, self.first.test_name
        )
        with patch("ci.pkthere_ci.miri_manifest.run_workspace") as run:
            for plan in ((), (self.first, self.second, renamed)):
                with self.subTest(plan=plan), self.assertRaises(ValueError):
                    run_boundaries(plan)
            run.assert_not_called()

    def test_partial_batch_fails(self) -> None:
        with patch("ci.pkthere_ci.miri_manifest.run_workspace", return_value=1):
            with self.assertRaisesRegex(RuntimeError, "passed 1 of 2"):
                run_boundaries((self.first, self.second))

    def test_shared_verifier_checks_the_owner_even_when_cargo_exits_zero(self) -> None:
        header = "Running unittests src/lib.rs (target/fixture)\n"
        empty = header + "0 tests, 0 benchmarks\n"
        for name in ("nested::first", "other"):
            listing = header + f"{name}: test\n1 test, 0 benchmarks\n"
            result = (
                header
                + f"running 1 test\ntest {name} ... ok\n"
                + (
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                    "1 filtered out; finished in 0.01s\n"
                )
            )
            with (
                self.subTest(name=name),
                patch(
                    "verified_tooling.ci_plan.workspace._phase",
                    side_effect=[(listing, 0), (empty, 0), (result, 0)],
                ),
            ):
                if name == self.first.test_name:
                    run_boundaries((self.first,))
                else:
                    with self.assertRaisesRegex(ValueError, "filter"):
                        run_boundaries((self.first,))

    def test_runner_pins_child_without_mutating_parent(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict(os.environ, {"RUSTUP_TOOLCHAIN": "other"}),
        ):
            runner = TestRunner(Path(temp) / "fixture.log")
            with patch.object(runner, "_run") as run:
                runner.miri_boundaries()
            pin = load_ci_tool_versions(ROOT).miri_toolchain
            self.assertIn(f"+{pin}", run.call_args_list[0].args[1])
            self.assertEqual(
                run.call_args.args[1],
                (sys.executable, "-B", "-m", "ci.pkthere_ci.miri_manifest"),
            )
            self.assertEqual(
                run.call_args.kwargs["environment_overrides"], {"RUSTUP_TOOLCHAIN": pin}
            )
            self.assertEqual(os.environ["RUSTUP_TOOLCHAIN"], "other")
