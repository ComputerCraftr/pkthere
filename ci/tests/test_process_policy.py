"""Canonical process and workflow ownership tests."""

from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from ci.pkthere_ci import __main__ as cli
from ci.pkthere_ci.ci_commands import (
    CommandSpec,
    aarch64_musl_commands,
    alpine_build_commands,
    alpine_runtime_commands,
    workspace_test_command,
)
from ci.pkthere_ci.ci_tool_versions import load_ci_tool_versions
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.platform_selection import (
    NativePlatform,
    native_platform,
)
from ci.pkthere_ci.provenance import candidate_file_paths
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.selection_arguments import ExecutionIsolation
from ci.pkthere_ci.test_manifest import UNPRIVILEGED_SOCKET_REALITY_TESTS
from verified_tooling.git_support.workflow_preflight import workflow_document

ROOT = Path(__file__).resolve().parents[2]
PYTHON_ROOTS = (ROOT / "ci", ROOT / "docker/alpine", ROOT / ".github/scripts")


def record_event(events: list[str], name: str) -> Callable[..., None]:
    def record(**_: object) -> None:
        events.append(name)

    return record


def copy_artifact(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


class ProcessBoundaryPolicyTests(unittest.TestCase):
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
                    cli.commit_policy, "event_range", return_value=("b" * 40, tip)
                ) as event,
                patch.object(cli.commit_policy, "main") as check,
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

    def test_alpine_runtime_artifacts_remain_in_docker_context(self) -> None:
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        self.assertIn(".artifacts/*", dockerignore)
        self.assertIn("!.artifacts/alpine", dockerignore)
        self.assertIn("!.artifacts/alpine/**", dockerignore)
        self.assertNotIn(".artifacts", dockerignore)

        runtime_dockerfile = (ROOT / "docker/alpine/Dockerfile").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "COPY .artifacts/alpine/ /usr/local/libexec/pkthere/",
            runtime_dockerfile,
        )
        self.assertNotIn("PKTHERE_ALLOW_RAW_ICMP", runtime_dockerfile)

    def test_python_sources_use_platform_temporary_directories(self) -> None:
        temporary_root = "/" + "tmp"
        private_temporary_root = "/private/" + "tmp"
        violations: list[str] = []
        for relative in candidate_file_paths(
            ROOT, ("*.py", "*.pyi"), runner=CommandRunner(), environment=os.environ
        ):
            path = ROOT / relative
            syntax = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(syntax):
                if not isinstance(node, ast.Constant) or not isinstance(
                    node.value, str
                ):
                    continue
                value = node.value
                if value in {
                    temporary_root,
                    private_temporary_root,
                } or value.startswith(
                    (temporary_root + "/", private_temporary_root + "/")
                ):
                    violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(violations, [])

    def test_subprocess_execution_is_centralized_and_runner_calls_are_bounded(
        self,
    ) -> None:
        violations: list[str] = []
        for root in PYTHON_ROOTS:
            for path in sorted(root.rglob("*.py")):
                relative = path.relative_to(ROOT).as_posix()
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    dotted = _dotted_name(node.func)
                    if (
                        dotted
                        in {
                            "subprocess.Popen",
                            "subprocess.call",
                            "subprocess.check_call",
                            "subprocess.check_output",
                            "subprocess.run",
                        }
                        and relative != "ci/pkthere_ci/command_runner.py"
                    ):
                        violations.append(f"{relative}: direct {dotted}")
                    if (
                        dotted is not None
                        and dotted.startswith("os.exec")
                        and relative != "docker/alpine/pkthere_harness/processes.py"
                    ):
                        violations.append(
                            f"{relative}: {dotted} outside service replacement"
                        )
                    timeout_key = (
                        "timeout"
                        if dotted == "python_process.run"
                        else "timeout_seconds"
                    )
                    if (
                        dotted is not None
                        and dotted.endswith(".run")
                        and not any(
                            keyword.arg == timeout_key
                            and not (
                                isinstance(keyword.value, ast.Constant)
                                and keyword.value.value is None
                            )
                            for keyword in node.keywords
                        )
                    ):
                        violations.append(
                            f"{relative}: command runner call lacks {timeout_key}"
                        )
        self.assertEqual(violations, [])

    def test_ci_launcher_propagates_command_failure_to_its_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = CommandRunner().run(
                [
                    sys.executable,
                    "-m",
                    "ci.pkthere_ci",
                    "not-a-valid-command",
                    "--log",
                    str(Path(temporary) / "runner.log"),
                ],
                timeout_seconds=5.0,
                cwd=ROOT,
                check=False,
                capture_output=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid choice", result.stderr)

    def test_ci_module_does_not_swallow_runner_failure(self) -> None:
        from ci.pkthere_ci import __main__ as runner_module

        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        arguments = argparse.Namespace(
            command="quality",
            log=scratch / "quality.log",
            cpu_policy="portable",
            target=None,
            app_bin=None,
            privileged_app_bin=None,
            result=None,
            evidence_dir=Path("evidence"),
        )
        with (
            patch.object(runner_module, "parse_args", return_value=arguments),
            patch.object(
                TestRunner,
                "quality",
                side_effect=subprocess.CalledProcessError(101, ("cargo", "test")),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            runner_module.main()

    def test_quality_rejects_lint_overrides_before_discovery(self) -> None:
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        commands = Mock(spec=CommandRunner)
        runner = TestRunner(
            scratch / "quality.log", runner=cast(CommandRunner, commands)
        )
        with patch(
            "ci.pkthere_ci.runner.candidate_file_paths",
            side_effect=AssertionError("discovery ran before lint validation"),
        ) as discover:
            for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER"):
                with (
                    self.subTest(key=key),
                    patch.dict(os.environ, {key: "--cap-lints=allow"}, clear=True),
                    self.assertRaisesRegex(
                        ValueError, f"unreviewed inherited Rust lint override: {key}"
                    ),
                ):
                    runner.quality()
            target = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
            with (
                patch.dict(os.environ, {}, clear=True),
                patch.dict(runner.platform_environment, {target: "--cap-lints=allow"}),
                self.assertRaisesRegex(ValueError, target),
            ):
                runner.quality()
        discover.assert_not_called()
        commands.run.assert_not_called()

    def test_ci_runner_rejects_a_failed_selected_test_command(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "test"),
            returncode=101,
            stdout="test selected_case ... FAILED\n",
            stderr="error: test failed\n",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "runner.log",
                runner=cast(CommandRunner, mocked_runner),
            )
            with (
                patch(
                    "ci.pkthere_ci.runner.candidate_file_paths",
                    return_value=("a.rs", "a.py", "a.toml", "a.yaml", "a.sh"),
                ) as discover,
                patch(
                    "ci.pkthere_ci.runner.quality_bootstrap.setup",
                    return_value=(Path(sys.executable), Path("pip.whl")),
                ) as setup,
                patch("ci.pkthere_ci.runner.python_process.run") as install,
                patch(
                    "ci.pkthere_ci.runner.quality_commands",
                    return_value=(
                        CommandSpec(
                            "Injected selected-test failure", ("cargo", "test")
                        ),
                    ),
                ),
                self.assertRaisesRegex(
                    subprocess.CalledProcessError,
                    "returned non-zero exit status 101",
                ),
            ):
                runner.quality()
            discover.assert_called_once()
            self.assertEqual(discover.call_args.args, (ROOT, ("*",)))
            self.assertEqual(
                setup.call_args.args[1],
                ROOT / "verified_tooling/requirements-quality.txt",
            )
            self.assertFalse(setup.call_args.args[0].exists())
            self.assertIn("--no-compile", install.call_args.args[0])
            self.assertIn(
                f"yamllint=={load_ci_tool_versions(ROOT).yamllint}",
                install.call_args.args[0],
            )

    def test_native_suite_runs_every_test_target_and_docs_before_failing(self) -> None:
        command = workspace_test_command()
        self.assertIn("--no-fail-fast", command)
        mocked_runner = Mock(spec=CommandRunner)
        calls = 0

        def native_result(command: tuple[str, ...], **_: object) -> CommandResult:
            nonlocal calls
            calls += 1
            return CommandResult(
                argv=tuple(command),
                returncode=101 if calls == 1 else 0,
                stdout="test result: FAILED\n" if calls == 1 else "test result: ok\n",
                stderr="",
                duration_seconds=0.1,
            )

        mocked_runner.run.side_effect = native_result
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "native.log",
                runner=cast(CommandRunner, mocked_runner),
            )
            with self.assertRaisesRegex(ExceptionGroup, "native Rust test failures"):
                runner.native(discovered=frozenset({"already-discovered"}))

        self.assertEqual(calls, 2)
        first, second = mocked_runner.run.call_args_list
        self.assertIn("--no-fail-fast", first.args[0])
        self.assertIn("--doc", second.args[0])

    def test_artifact_profiles_execute_only_their_canonical_command_plans(
        self,
    ) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("placeholder",),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "artifact.log",
                runner=cast(CommandRunner, mocked_runner),
            )
            for method, commands in (
                (runner.aarch64_musl, aarch64_musl_commands(ROOT)),
                (runner.alpine_build, alpine_build_commands()),
                (runner.alpine_runtime, alpine_runtime_commands()),
            ):
                mocked_runner.reset_mock()
                method()
                self.assertEqual(
                    [tuple(call.args[0]) for call in mocked_runner.run.call_args_list],
                    [command.arguments for command in commands],
                )

    def test_ci_tool_output_profile_uses_the_toml_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "github-output"
            runner = TestRunner(root / "profile.log")
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                runner.ci_tool_outputs()
            published = dict(
                line.split("=", 1)
                for line in output.read_text(encoding="utf-8").splitlines()
            )
        self.assertEqual(published, vars(load_ci_tool_versions(ROOT)))

    def test_native_platform_profile_owns_the_complete_fail_fast_lifecycle(
        self,
    ) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "build"),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / "pkthere"
            app.write_bytes(b"test executable")
            reality = Path(temporary) / "socket-reality"
            reality.write_bytes(b"test reality executable")
            platform = native_platform()
            privileged = Path(temporary) / "pkthere-priv"
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=platform,
            )
            discovered = frozenset({"owned_test"})
            with (
                patch.object(
                    runner, "_discover_workspace_tests", return_value=discovered
                ),
                patch.object(
                    runner,
                    "_resolve_socket_reality_executable",
                    return_value=reality,
                ),
                patch.object(runner, "unprivileged_reality") as unprivileged,
                patch.object(runner, "native") as native,
                patch.object(runner, "authority_audit") as authority,
                patch.object(
                    runner, "_prepare_privileged_copy", side_effect=copy_artifact
                ),
                patch.object(
                    runner, "_destroy_privileged_copy", side_effect=Path.unlink
                ),
                patch.object(runner, "raw_reality") as raw,
            ):
                runner.platform_ci(app_bin=app, privileged_app_bin=privileged)
            self.assertFalse(privileged.exists())
            self.assertFalse(reality.with_name("socket-reality-priv").exists())

        native.assert_called_once_with(test_app_bin=app, discovered=discovered)
        authority.assert_called_once_with()
        unprivileged.assert_called_once_with(test_app_bin=app, executable=reality)
        raw.assert_called_once_with(
            test_app_bin=privileged,
            test_executable=reality.with_name("socket-reality-priv"),
            discovered=discovered,
        )

    def test_windows_and_freebsd_use_the_same_privilege_isolated_order(self) -> None:
        for platform in (NativePlatform.WINDOWS, NativePlatform.FREEBSD):
            with self.subTest(platform=platform):
                mocked_runner = Mock(spec=CommandRunner)
                mocked_runner.run.return_value = CommandResult(
                    argv=("cargo", "build"),
                    returncode=0,
                    stdout="",
                    stderr="",
                    duration_seconds=0.1,
                )

                with tempfile.TemporaryDirectory() as temporary:
                    suffix = ".exe" if platform is NativePlatform.WINDOWS else ""
                    app = Path(temporary) / f"pkthere{suffix}"
                    privileged = Path(temporary) / f"pkthere-priv{suffix}"
                    reality = Path(temporary) / f"socket-reality{suffix}"
                    app.write_bytes(b"test executable")
                    reality.write_bytes(b"test reality executable")
                    runner = TestRunner(
                        Path(temporary) / "platform.log",
                        runner=cast(CommandRunner, mocked_runner),
                        platform=platform,
                    )
                    events: list[str] = []

                    def prepare_copy(
                        source: Path,
                        destination: Path,
                        event_log: list[str] = events,
                    ) -> None:
                        event_log.append("prepare")
                        copy_artifact(source, destination)

                    with (
                        patch.object(runner, "_configure_freebsd_privilege_drop"),
                        patch.object(
                            runner,
                            "_discover_workspace_tests",
                            return_value=frozenset({"owned_test"}),
                        ),
                        patch.object(
                            runner,
                            "_resolve_socket_reality_executable",
                            return_value=reality,
                        ),
                        patch.object(
                            runner,
                            "unprivileged_reality",
                            side_effect=record_event(events, "unprivileged"),
                        ),
                        patch.object(
                            runner,
                            "raw_reality",
                            side_effect=record_event(events, "raw-reality"),
                        ),
                        patch.object(
                            runner,
                            "native",
                            side_effect=record_event(events, "native"),
                        ),
                        patch.object(
                            runner,
                            "authority_audit",
                            side_effect=record_event(events, "authority-audit"),
                        ),
                        patch.object(
                            runner,
                            "_prepare_privileged_copy",
                            side_effect=prepare_copy,
                        ),
                        patch.object(
                            runner, "_destroy_privileged_copy", side_effect=Path.unlink
                        ),
                    ):
                        runner.platform_ci(
                            app_bin=app,
                            privileged_app_bin=privileged,
                        )

                self.assertEqual(
                    events,
                    [
                        "unprivileged",
                        "prepare",
                        "prepare",
                        "raw-reality",
                        "native",
                        "authority-audit",
                    ],
                )

    def test_windows_unprivileged_reality_uses_restricted_child_token(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.WINDOWS,
            )
            listing = (
                "".join(
                    f"{selection.test_name}: test\n"
                    for selection in UNPRIVILEGED_SOCKET_REALITY_TESTS
                )
                + f"{len(UNPRIVILEGED_SOCKET_REALITY_TESTS)} tests, 0 benchmarks\n"
            )

            def execute(command: tuple[str, ...], **_: object) -> CommandResult:
                output = listing
                if "--exact" in command:
                    output = (
                        f"running 1 test\ntest {command[1]} ... ok\n"
                        "test result: ok. 1 passed; 0 failed; 0 ignored; "
                        "0 measured; 4 filtered out; finished in 0.01s\n"
                    )
                return CommandResult(command, 0, output, "", 0.1)

            def probe() -> None:
                runner.unprivileged_reality(
                    test_app_bin=Path("pkthere.exe"),
                    executable=Path("socket-reality.exe"),
                )

            with patch("os.geteuid", return_value=1000, create=True):
                mocked_runner.run.return_value = execute(
                    ("socket-reality.exe", "--list")
                )
                with self.assertRaisesRegex(RuntimeError, "invalid execution evidence"):
                    probe()
                mocked_runner.reset_mock()
                mocked_runner.run.side_effect = execute
                probe()

        restricted = [
            call.kwargs["windows_restricted"]
            for call in mocked_runner.run.call_args_list
        ]
        self.assertIn(True, restricted)
        self.assertIn(False, restricted)

    def test_windows_reality_manifest_restricts_only_direct_socket_probes(self) -> None:
        isolation = {
            selection.test_name: selection.execution_isolation
            for selection in UNPRIVILEGED_SOCKET_REALITY_TESTS
        }
        self.assertEqual(
            isolation["udp_lifecycle_reality_matches_policy"],
            ExecutionIsolation.NATIVE_BASE,
        )
        for direct_test in (
            "unprivileged_raw_privilege_boundary_is_enforced",
            "udp_reality_matches_policy",
            "icmp_dgram_reality_matches_policy",
        ):
            self.assertEqual(
                isolation[direct_test], ExecutionIsolation.WINDOWS_RESTRICTED
            )

    def test_platform_ci_runs_every_phase_before_reporting_failures(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "build"),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / "pkthere"
            privileged = Path(temporary) / "pkthere-priv"
            app.write_bytes(b"test executable")
            reality = Path(temporary) / "socket-reality"
            reality.write_bytes(b"test reality executable")
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.FREEBSD,
            )
            events: list[str] = []

            def fail_raw(**_: object) -> None:
                events.append("raw-reality")
                raise subprocess.CalledProcessError(101, ("raw-reality",))

            with (
                patch.object(runner, "_configure_freebsd_privilege_drop"),
                patch.object(
                    runner,
                    "_discover_workspace_tests",
                    return_value=frozenset({"owned_test"}),
                ),
                patch.object(
                    runner,
                    "_resolve_socket_reality_executable",
                    return_value=reality,
                ),
                patch.object(
                    runner,
                    "unprivileged_reality",
                    side_effect=record_event(events, "unprivileged"),
                ),
                patch.object(
                    runner, "_prepare_privileged_copy", side_effect=copy_artifact
                ),
                patch.object(
                    runner, "_destroy_privileged_copy", side_effect=Path.unlink
                ),
                patch.object(runner, "raw_reality", side_effect=fail_raw),
                patch.object(
                    runner,
                    "native",
                    side_effect=record_event(events, "native"),
                ),
                patch.object(
                    runner,
                    "authority_audit",
                    side_effect=lambda: events.append("authority-audit"),
                ),
                self.assertRaisesRegex(
                    ExceptionGroup,
                    "native platform CI failures",
                ),
            ):
                runner.platform_ci(
                    app_bin=app,
                    privileged_app_bin=privileged,
                )

        self.assertEqual(
            events,
            ["unprivileged", "raw-reality", "native", "authority-audit"],
        )

    def test_freebsd_capability_failure_does_not_mask_unprivileged_suites(
        self,
    ) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "build"),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / "pkthere"
            privileged = Path(temporary) / "pkthere-priv"
            app.write_bytes(b"test executable")
            reality = Path(temporary) / "socket-reality"
            reality.write_bytes(b"test reality executable")
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.FREEBSD,
            )
            events: list[str] = []
            with (
                patch.object(runner, "_configure_freebsd_privilege_drop"),
                patch.object(
                    runner,
                    "_discover_workspace_tests",
                    return_value=frozenset({"owned_test"}),
                ),
                patch.object(
                    runner,
                    "_resolve_socket_reality_executable",
                    return_value=reality,
                ),
                patch.object(
                    runner,
                    "unprivileged_reality",
                    side_effect=record_event(events, "unprivileged"),
                ),
                patch.object(
                    runner,
                    "_prepare_privileged_copy",
                    side_effect=subprocess.CalledProcessError(1, ("grant",)),
                ),
                patch.object(runner, "raw_reality") as raw,
                patch.object(
                    runner,
                    "native",
                    side_effect=record_event(events, "native"),
                ),
                patch.object(
                    runner,
                    "authority_audit",
                    side_effect=lambda: events.append("authority-audit"),
                ),
                self.assertRaisesRegex(
                    ExceptionGroup,
                    "native platform CI failures",
                ),
            ):
                runner.platform_ci(
                    app_bin=app,
                    privileged_app_bin=privileged,
                )

        self.assertEqual(events, ["unprivileged", "native", "authority-audit"])
        raw.assert_not_called()

    def test_vm_platform_result_is_verified_by_the_host(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = Path(temporary) / "platform-result.json"
            runner = TestRunner(Path(temporary) / "platform.log")
            failure = subprocess.CalledProcessError(101, ("cargo", "test"))
            with patch.object(runner, "platform_ci", side_effect=failure):
                runner.platform_ci_vm(result)

            with self.assertRaisesRegex(RuntimeError, "CalledProcessError"):
                runner.verify_platform_ci_result(result)

            nested = ExceptionGroup(
                "native failures",
                [RuntimeError("authority stress owner missing for freebsd")],
            )
            with patch.object(runner, "platform_ci", side_effect=nested):
                runner.platform_ci_vm(result)
            with self.assertRaisesRegex(
                RuntimeError, "authority stress owner missing for freebsd"
            ):
                runner.verify_platform_ci_result(result)

            with patch.object(runner, "platform_ci"):
                runner.platform_ci_vm(result)

            runner.verify_platform_ci_result(result)

    def test_freebsd_platform_defaults_are_outside_the_synced_workspace(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.return_value = CommandResult(
            argv=("cargo", "build"),
            returncode=0,
            stdout="",
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.FREEBSD,
            )
            target = Path(runner.platform_environment["CARGO_TARGET_DIR"])
            app = target / "debug" / "pkthere"
            reality = Path(temporary) / "socket-reality"
            reality.write_bytes(b"test reality executable")
            with (
                patch.object(runner, "_configure_freebsd_privilege_drop"),
                patch.object(runner, "_run") as run,
                patch.object(
                    runner,
                    "_discover_workspace_tests",
                    return_value=frozenset({"owned_test"}),
                ),
                patch.object(
                    runner,
                    "_resolve_socket_reality_executable",
                    return_value=reality,
                ),
                patch.object(runner, "unprivileged_reality"),
                patch.object(runner, "native"),
                patch.object(runner, "authority_audit"),
                patch.object(
                    runner, "_prepare_privileged_copy", side_effect=copy_artifact
                ),
                patch.object(runner, "_destroy_privileged_copy"),
                patch.object(runner, "raw_reality"),
            ):
                run.side_effect = [
                    CommandResult(
                        argv=("cargo", "build"),
                        returncode=0,
                        stdout="",
                        stderr="",
                        duration_seconds=0.1,
                    )
                ]
                app.parent.mkdir(parents=True, exist_ok=True)
                app.write_bytes(b"test executable")
                runner.platform_ci()

        self.assertFalse(target.is_relative_to(ROOT))

    def test_freebsd_privilege_drop_identity_is_typed_and_non_root(self) -> None:
        mocked_runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary:
            runner = TestRunner(
                Path(temporary) / "platform.log",
                runner=cast(CommandRunner, mocked_runner),
                platform=NativePlatform.FREEBSD,
            )
            for identity in ("", "not-a-uid", "0"):
                with self.subTest(identity=identity):
                    mocked_runner.run.return_value = CommandResult(
                        argv=("id", "-u", "pkthere-ci"),
                        returncode=0,
                        stdout=f"{identity}\n",
                        stderr="",
                        duration_seconds=0.1,
                    )
                    with self.assertRaises(RuntimeError):
                        runner.platform_ci()

            mocked_runner.run.return_value = CommandResult(
                argv=("id", "-u", "pkthere-ci"),
                returncode=0,
                stdout="1001\n",
                stderr="",
                duration_seconds=0.1,
            )
            with (
                patch.object(
                    runner,
                    "_discover_workspace_tests",
                    side_effect=RuntimeError("identity accepted"),
                ),
                tempfile.TemporaryDirectory() as workspace,
            ):
                app = Path(workspace) / "pkthere"
                app.write_bytes(b"test executable")
                with self.assertRaisesRegex(RuntimeError, "identity accepted"):
                    runner.platform_ci(app_bin=app)

        self.assertEqual(runner.platform_environment["SUDO_UID"], "1001")

    def test_workflow_delegates_command_plans_without_reconstructing_them(self) -> None:
        workflow = (ROOT / ".github/workflows/rust.yml").read_text(encoding="utf-8")
        for profile in (
            "aarch64-musl",
            "alpine-build",
            "alpine-runtime",
            "ci-tool-outputs",
            "commit-range",
            "selection",
            "quality",
            "bootstrap-quality-tools",
            "msrv",
            "platform-ci",
            "release-stress",
        ):
            self.assertEqual(
                len(
                    re.findall(
                        rf"-m ci\.pkthere_ci {re.escape(profile)}(?=\s|$)",
                        workflow,
                    )
                ),
                1,
            )
        for duplicate in (
            "git ls-files",
            ".github/scripts/grant_raw_capability.sh",
            "run: cargo check --locked",
            "run: cargo clippy --locked",
            "run: cargo fmt",
            "run: cargo test --locked",
            "python3 -m docker.alpine",
            "cargo miri setup",
            "cargo install cross",
            "sudo apt-get",
        ):
            self.assertNotIn(duplicate, workflow)

    def test_literal_ci_command_definitions_are_not_duplicated(self) -> None:
        executables = {
            "bash",
            "cargo",
            "docker",
            "npx",
            "python",
            "python3",
            "rustfmt",
            "shellcheck",
            "taplo",
        }
        definitions: Counter[tuple[str, ...]] = Counter()
        for root in PYTHON_ROOTS:
            for path in root.rglob("*.py"):
                if "tests" in path.parts:
                    continue
                syntax = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(syntax):
                    if (
                        not isinstance(node, (ast.List, ast.Tuple))
                        or len(node.elts) < 3
                    ):
                        continue
                    if not all(
                        isinstance(element, ast.Constant)
                        and isinstance(element.value, str)
                        for element in node.elts
                    ):
                        continue
                    command = tuple(
                        cast(ast.Constant, element).value for element in node.elts
                    )
                    if command[0] in executables:
                        definitions[cast(tuple[str, ...], command)] += 1
        duplicates = {
            command: count for command, count in definitions.items() if count > 1
        }
        self.assertEqual(duplicates, {})

    def test_ordinary_icmp_integration_keeps_default_parallelism(self) -> None:
        source = (ROOT / "docker/alpine/pkthere_harness/reality.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"--test-threads=1"', source)

    def test_privileged_test_names_have_one_authoritative_manifest(self) -> None:
        manifest = ROOT / "ci/pkthere_ci/test_manifest.py"
        names = (
            "icmp_sync_multihop_bridge_preserves_payload_through_pure_icmp_node",
            "raw_icmp_locked_flow_rejects_wrong_source_id",
            "test_raw_icmp_independent_ids",
            "raw_icmp_wildcard_upstream_locks_on_localhost",
            "raw_icmp_forwarder_packet_dump_matches_policy",
        )
        governed = (
            ROOT / ".github/scripts",
            ROOT / "ci/pkthere_ci",
        )
        violations: list[str] = []
        for name in names:
            owners: list[str] = []
            for root in governed:
                for path in root.rglob("*.py"):
                    if name in path.read_text(encoding="utf-8"):
                        owners.append(path.relative_to(ROOT).as_posix())
            if owners != [manifest.relative_to(ROOT).as_posix()]:
                violations.append(f"{name}: {owners}")
        self.assertEqual(violations, [])


def _dotted_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


if __name__ == "__main__":
    unittest.main()
