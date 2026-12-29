"""Authority process-policy tests."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from ci.pkthere_ci.ci_commands import AUTHORITY_PROFILE_NAME, release_stress_commands
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.platform_selection import NativePlatform, native_platform
from ci.pkthere_ci.provenance import workspace_source_identity
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.test_manifest import (
    ALPINE_CONCURRENCY_TESTS,
    CORE_AUTHORITY_TESTS,
    NATIVE_AUTHORITY_STRESS_TESTS,
    NEGATIVE_AUTHORITY_SMOKE_TESTS,
)

ROOT = Path(__file__).resolve().parents[2]
STRESS_OUTPUT = "running 1 test\ntest stress_test_ipv4 ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.01s\n"
STRESS_HEADER = "    Running tests/stress.rs (target/release-debug/deps/stress-abc)\n"


def authority_result_for(
    app_executable: str, test_executable: str, stress_executable: str, fault: str = ""
) -> Callable[..., CommandResult]:
    def listing(names: set[str]) -> str:
        return (
            "".join(f"{name}: test\n" for name in sorted(names))
            + f"{len(names)} tests, 0 benchmarks\n"
        )

    def authority_result(command: tuple[str, ...], **_: object) -> CommandResult:
        command = tuple(command)
        stderr = ""
        if "--message-format=json-render-diagnostics" in command:
            if "--test" in command and command[command.index("--test") + 1] == "stress":
                target_name = "stress"
                executable = stress_executable
            else:
                target_name = "pkthere"
                executable = (
                    app_executable if command[1] == "build" else test_executable
                )
            stdout = json.dumps(
                {
                    "reason": "compiler-artifact",
                    "target": {"name": target_name},
                    "executable": executable,
                }
            )
        elif command[:2] == ("cargo", "test") and "--bin" in command:
            stderr = f"    Running unittests src/main.rs ({test_executable})\n"
            names = {
                selection.test_name
                for selection in (
                    *CORE_AUTHORITY_TESTS,
                    *NEGATIVE_AUTHORITY_SMOKE_TESTS,
                )
            }
            if fault == "wrong-target":
                stderr = "    Running unittests src/main.rs (other)\n"
            negative = NEGATIVE_AUTHORITY_SMOKE_TESTS[0].test_name
            if "--list" in command:
                if "--ignored" in command:
                    names = {negative} if fault == "ignored" else set[str]()
                stdout = listing(names)
            else:
                if fault == "missing":
                    names.remove(negative)
                if fault == "zero":
                    names.clear()
                count = len(names)
                stdout = f"running {count} tests\n" + "".join(
                    f"test {name} ... ok\n" for name in sorted(names)
                )
                if fault == "duplicate":
                    stdout += f"test {negative} ... ok\n"
                stdout += f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
                if fault == "wrong-binary":
                    stderr = "    Running unittests src/main.rs (other)\n"
                if fault == "summary-only":
                    stdout = "test result: ok\n"
        elif command == (stress_executable, "--list", "--ignored"):
            stdout = listing(
                {
                    selection.test_name
                    for selection in (
                        *ALPINE_CONCURRENCY_TESTS,
                        *NATIVE_AUTHORITY_STRESS_TESTS,
                    )
                    if selection.staged_executable == "stress-test"
                }
            )
        elif command[0] == stress_executable:
            name = "other" if fault == "stress-wrong-owner" else command[1]
            stdout = (
                f"running 1 test\ntest {name} ... ok\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n"
            )
            if fault == "stress-empty":
                stdout = ""
            elif fault == "stress-duplicate":
                stdout += stdout
        else:
            stdout = "test result: ok\n"
        return CommandResult(
            argv=command,
            returncode=0,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=0.1,
        )

    return authority_result


class AuthorityProcessPolicyTests(unittest.TestCase):
    def test_freebsd_authority_listing_uses_the_compiled_model_directory(self) -> None:
        def cargo(command: tuple[str, ...], **kwargs: object) -> CommandResult:
            env = cast(dict[str, str], kwargs["env"])
            target = Path(env["CARGO_TARGET_DIR"])
            return authority_result_for(
                str(target / "app"), str(target / "model-test"), "stress-test"
            )(command)

        mocked = Mock(spec=CommandRunner)
        mocked.run.side_effect = cargo
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "runner.log",
                runner=cast(CommandRunner, mocked),
                platform=NativePlatform.FREEBSD,
            )
            runner.platform_environment["CARGO_TARGET_DIR"] = str(
                Path(temporary) / "ordinary"
            )
            guest_target = Path(temporary) / "guest" / "authority-target"
            runner.platform_environment["PKTHERE_AUTHORITY_TARGET_DIR"] = str(
                guest_target
            )
            with patch.dict(
                os.environ,
                {"PKTHERE_AUTHORITY_TARGET_DIR": str(Path(temporary) / "inherited")},
            ):
                runner.authority_audit()
            expected_root = guest_target / workspace_source_identity(ROOT)[:16]
            for call in mocked.run.call_args_list:
                command = call.args[0]
                target = Path(call.kwargs["env"]["CARGO_TARGET_DIR"])
                model = command[1] == "test" and "--bin" in command
                self.assertEqual(
                    target, expected_root / ("model" if model else "runtime")
                )

    def test_authority_audit_uses_the_feature_and_an_isolated_target(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary:
            app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
            test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
            stress_executable = str(Path(temporary) / "stress-authority-audit-test")
            mocked_runner.run.side_effect = authority_result_for(
                app_executable, test_executable, stress_executable
            )
            runner = TestRunner(
                Path(temporary) / "runner.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.LINUX,
            )
            runner.authority_audit()

        calls = mocked_runner.run.call_args_list
        negative_commands = {
            selection.executable_arguments(test_executable)
            for selection in NEGATIVE_AUTHORITY_SMOKE_TESTS
        }
        observed_commands = {tuple(call.args[0]) for call in calls}
        self.assertTrue(negative_commands.isdisjoint(observed_commands))
        executions = [
            call
            for call in calls
            if call.args[0][:2] == ("cargo", "test")
            and "--bin" in call.args[0]
            and "--no-run" not in call.args[0]
            and "--list" not in call.args[0]
        ]
        self.assertEqual(len(executions), 1)
        stress_selections = tuple(
            selection
            for selection in ALPINE_CONCURRENCY_TESTS
            if selection.staged_executable == "stress-test"
        )
        self.assertTrue(
            {
                (stress_executable, selection.test_name, "--exact", "--ignored")
                for selection in stress_selections
            }.issubset(observed_commands)
        )
        for call in calls:
            if tuple(call.args[0]) in {
                (stress_executable, selection.test_name, "--exact", "--ignored")
                for selection in stress_selections
            }:
                self.assertNotIn("RUSTFLAGS", call.kwargs["env"])
                self.assertEqual(call.kwargs["env"]["TEST_APP_BIN"], app_executable)

        build_calls = [
            call
            for call in calls
            if "--message-format=json-render-diagnostics" in call.args[0]
        ]
        runtime_build = next(call for call in build_calls if call.args[0][1] == "build")
        model_build = next(
            call
            for call in build_calls
            if call.args[0][1] == "test"
            and "--bin" in call.args[0]
            and call.args[0][call.args[0].index("--bin") + 1] == "pkthere"
        )
        self.assertNotIn("RUSTFLAGS", runtime_build.kwargs["env"])
        self.assertEqual(
            Path(runtime_build.kwargs["env"]["CARGO_TARGET_DIR"]),
            ROOT
            / "target"
            / "authority-audit"
            / workspace_source_identity(ROOT)[:16]
            / "runtime",
        )
        self.assertEqual(model_build.kwargs["env"]["RUSTFLAGS"], "--cfg loom")
        self.assertEqual(
            Path(model_build.kwargs["env"]["CARGO_TARGET_DIR"]),
            ROOT
            / "target"
            / "authority-audit"
            / workspace_source_identity(ROOT)[:16]
            / "model",
        )

        arguments = mocked_runner.run.call_args
        command = arguments.args[0]
        environment = arguments.kwargs["env"]
        self.assertIn("authority-audit", command)
        self.assertEqual(
            command[command.index("--profile") + 1], AUTHORITY_PROFILE_NAME
        )
        self.assertEqual(
            command[command.index("--bin") + 1],
            "pkthere",
        )
        self.assertNotIn("--tests", command)
        self.assertEqual(environment["TEST_APP_BIN"], app_executable)
        self.assertEqual(environment["RUSTFLAGS"], "--cfg loom")
        self.assertIn("--color=never", command)
        self.assertNotIn("--skip", command)
        self.assertNotIn("--nocapture", command)
        self.assertEqual(
            Path(environment["CARGO_TARGET_DIR"]),
            ROOT
            / "target"
            / "authority-audit"
            / workspace_source_identity(ROOT)[:16]
            / "model",
        )

    def test_successful_exit_cannot_substitute_for_executed_authority_owners(
        self,
    ) -> None:
        for fault in (
            "stress-empty",
            "stress-duplicate",
            "stress-wrong-owner",
            "summary-only",
            "zero",
            "ignored",
            "missing",
            "duplicate",
            "wrong-binary",
            "wrong-target",
        ):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                mocked = Mock(spec=CommandRunner)
                mocked.run.side_effect = authority_result_for(
                    "app", "model", "stress", fault
                )
                runner = TestRunner(
                    Path(tmp) / "runner.log",
                    runner=cast(CommandRunner, mocked),
                    platform=NativePlatform.LINUX,
                )
                with self.assertRaises(ValueError):
                    runner.authority_audit()

    def test_authority_audit_accepts_an_external_target_directory(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "authority-target"
            app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
            test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
            stress_executable = str(Path(temporary) / "stress-authority-audit-test")
            mocked_runner.run.side_effect = authority_result_for(
                app_executable, test_executable, stress_executable
            )
            runner = TestRunner(
                Path(temporary) / "runner.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.LINUX,
            )
            with patch.dict(
                os.environ,
                {"PKTHERE_AUTHORITY_TARGET_DIR": str(target)},
            ):
                runner.authority_audit()

        self.assertEqual(
            {
                call.kwargs["env"]["CARGO_TARGET_DIR"]
                for call in mocked_runner.run.call_args_list
            },
            {
                str(target / workspace_source_identity(ROOT)[:16] / "runtime"),
                str(target / workspace_source_identity(ROOT)[:16] / "model"),
            },
        )

    def test_freebsd_authority_audit_runs_native_worker_pair_stress(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary:
            app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
            test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
            stress_executable = str(Path(temporary) / "stress-authority-audit-test")
            mocked_runner.run.side_effect = authority_result_for(
                app_executable, test_executable, stress_executable
            )
            runner = TestRunner(
                Path(temporary) / "runner.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.FREEBSD,
            )
            runner.authority_audit()

        selection = NATIVE_AUTHORITY_STRESS_TESTS[0]
        observed = {tuple(call.args[0]) for call in mocked_runner.run.call_args_list}
        self.assertIn(
            (stress_executable, selection.test_name, "--exact", "--ignored"), observed
        )

    def test_release_stress_build_and_execution_enable_authority_audit(self) -> None:
        commands = release_stress_commands()
        self.assertEqual(len(commands), 2)
        self.assertTrue(
            all(
                ("--features", "authority-audit")
                == command.arguments[
                    command.arguments.index("--features") : command.arguments.index(
                        "--features"
                    )
                    + 2
                ]
                for command in commands
            )
        )
        self.assertTrue(
            all(
                ("--profile", AUTHORITY_PROFILE_NAME)
                == command.arguments[
                    command.arguments.index("--profile") : command.arguments.index(
                        "--profile"
                    )
                    + 2
                ]
                for command in commands
            )
        )
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.side_effect = [
            CommandResult(commands[0].arguments, 0, "", "", 0.1),
            CommandResult(commands[1].arguments, 0, STRESS_OUTPUT, STRESS_HEADER, 0.1),
        ]
        self.assertNotIn("--nocapture", commands[1].arguments)
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "stress.log",
                runner=cast(CommandRunner, mocked_runner),
            )
            runner.release_stress()
        expected_name = native_platform().executable_name("pkthere")
        for invocation in mocked_runner.run.call_args_list:
            self.assertEqual(
                invocation.kwargs["env"]["TEST_APP_BIN"],
                str(ROOT / "target" / AUTHORITY_PROFILE_NAME / expected_name),
            )

    def test_release_stress_rejects_unproven_zero_exit(self) -> None:
        valid, header = STRESS_OUTPUT, STRESS_HEADER
        for stdout, stderr in (
            ("", header),
            (valid, ""),
            (valid, header * 2),
            (valid, header.replace("stress.rs", "other.rs")),
            (valid.replace("stress_test_ipv4", "decoy"), header),
            (valid.replace("... ok", "... ignored"), header),
            (valid.replace("1 passed", "0 passed"), header),
            (
                valid.replace(
                    "test result:", "test stress_test_ipv4 ... ok\ntest result:"
                ),
                header,
            ),
        ):
            with (
                self.subTest(stdout=stdout, stderr=stderr),
                tempfile.TemporaryDirectory() as folder,
            ):
                mock = Mock(spec=CommandRunner)
                mock.run.return_value = CommandResult(
                    ("cargo", "test"), 0, stdout, stderr, 0.1
                )
                runner = TestRunner(
                    Path(folder) / "log", runner=cast(CommandRunner, mock)
                )
                with self.assertRaises(ValueError):
                    runner.release_stress()
