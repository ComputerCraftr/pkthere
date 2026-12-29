"""Exercise exact Miri ownership with the shared execution verifier."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ci.pkthere_ci.ci_tool_versions import load_ci_tool_versions
from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.miri_manifest import MiriBoundarySelection, run_boundaries
from ci.pkthere_ci.runner import ROOT, TestRunner


def output(text: str, harness: str = "src/lib.rs", code: int = 0) -> CommandResult:
    diagnostics = (
        f"    Running unittests {harness} (target/fixture)\n"
        "warning: function is never used\nwarning: 1 warning emitted\n"
    )
    return CommandResult(("cargo",), code, text, diagnostics, 0.1)


def batch(*names: str) -> list[CommandResult]:
    n = len(names)
    return [
        output(
            "".join(f"{name}: test\n" for name in names) + f"{n} tests, 0 benchmarks\n"
        ),
        output("0 tests, 0 benchmarks\n"),
        output(
            f"running {n} tests\n"
            + "".join(f"test {name} ... ok\n" for name in names)
            + f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n"
        ),
    ]


class MiriExecutionTests(unittest.TestCase):
    first = MiriBoundarySelection("first", "fixture", "--lib", None, "nested::first")
    second = MiriBoundarySelection("second", "fixture", "--lib", None, "nested::second")

    def test_compatible_cases_share_exact_execution_but_other_targets_do_not(
        self,
    ) -> None:
        separate = MiriBoundarySelection("binary", "fixture", "--bin", "app", "other")
        run = Mock(
            side_effect=batch("nested::first", "nested::second") + batch("other")
        )
        run_boundaries((self.first, separate, self.second), run, "nightly")
        commands = [call.args[1] for call in run.call_args_list]
        prefix = (
            "cargo",
            "+nightly",
            "miri",
            "test",
            "--color=never",
            "--locked",
            "-p",
            "fixture",
        )
        self.assertEqual(
            commands,
            [
                (*prefix, *target, *extra)
                for target in (
                    ("--lib", "--", "--exact", "nested::first", "nested::second"),
                    ("--bin", "app", "--", "--exact", "other"),
                )
                for extra in (("--list",), ("--ignored", "--list"), ())
            ],
        )

    def test_plan_rejects_empty_and_duplicate_ownership_before_execution(self) -> None:
        renamed = MiriBoundarySelection(
            "alias", "fixture", "--lib", None, self.first.test_name
        )
        run = Mock()
        for plan in ((), (self.first, self.second, renamed)):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                run_boundaries(plan, run, "nightly")
        run.assert_not_called()

    def test_shared_verifier_rejects_wrong_partial_empty_and_duplicate_batches(
        self,
    ) -> None:
        for names in (
            ("other",),
            ("nested::first",),
            (),
            ("nested::first", "nested::first"),
        ):
            with self.subTest(names=names), self.assertRaises(ValueError):
                run_boundaries(
                    (self.first, self.second),
                    Mock(side_effect=batch(*names)),
                    "nightly",
                )

    def test_failure_or_swapped_harness_cannot_pass(self) -> None:
        listing, ignored, passed = batch("nested::first")
        for bad in (
            output(passed.stdout, "src/main.rs"),
            output(passed.stdout, code=1),
            output(passed.stdout + "warning: unexpected stdout\n"),
            CommandResult(
                (), 0, passed.stdout, passed.stderr + "Doc-tests other\n", 0.1
            ),
            CommandResult(
                (), 0, passed.stdout, passed.stderr + "running 0 tests\n", 0.1
            ),
            CommandResult((), 0, passed.stdout, "", 0.1),
            CommandResult((), 0, passed.stdout, passed.stderr * 2, 0.1),
        ):
            with (
                self.subTest(result=bad),
                self.assertRaises((ValueError, RuntimeError)),
            ):
                run_boundaries(
                    (self.first,), Mock(side_effect=[listing, ignored, bad]), "nightly"
                )

    def test_runner_pins_setup_and_all_three_phases(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            runner = TestRunner(Path(temp) / "fixture.log")
            with (
                patch("ci.pkthere_ci.runner.MIRI_BOUNDARY_TESTS", (self.first,)),
                patch.object(
                    runner, "_run", side_effect=[output(""), *batch("nested::first")]
                ) as run,
            ):
                runner.miri_boundaries()
            pin = load_ci_tool_versions(ROOT).miri_toolchain
            self.assertEqual(run.call_count, 4)
            for call in run.call_args_list:
                self.assertEqual(call.args[1][:3], ("cargo", f"+{pin}", "miri"))
