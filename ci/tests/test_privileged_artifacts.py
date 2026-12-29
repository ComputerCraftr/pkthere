"""Platform privilege-copy lifecycle tests."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.platform_selection import NativePlatform, validate_privileged_paths
from ci.pkthere_ci.runner import TestRunner


class PrivilegedArtifactTests(unittest.TestCase):
    def test_privileged_artifacts_are_copied_granted_and_removed(self) -> None:
        for platform, expected in (
            (NativePlatform.LINUX, ("setcap", "cap_net_raw+ep")),
            (NativePlatform.MACOS, ("chown", "root")),
            (NativePlatform.FREEBSD, ("chown", "root:wheel")),
        ):
            with (
                self.subTest(platform=platform),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                app, test = root / "pkthere", root / "socket-reality"
                for path in (app, test):
                    path.write_bytes(b"original executable")
                    path.chmod(0o755)
                commands: list[tuple[str, ...]] = []
                process = Mock(spec=CommandRunner)

                def execute(command: tuple[str, ...], **_: object) -> CommandResult:
                    commands.append(command)
                    if "rm" in command:
                        Path(command[-1]).unlink()
                    return CommandResult(command, 0, "", "", 0.0)

                process.run.side_effect = execute
                runner = TestRunner(
                    root / "runner.log",
                    runner=cast(CommandRunner, process),
                    platform=platform,
                )

                def verify_copies(**paths: Path) -> None:
                    self.assertEqual(
                        paths["test_app_bin"].read_bytes(), app.read_bytes()
                    )
                    self.assertEqual(
                        paths["test_executable"].read_bytes(), test.read_bytes()
                    )

                with (
                    patch.dict(os.environ, {"TEST_APP_BIN": str(app)}),
                    patch(
                        "ci.pkthere_ci.runner.resolve_test_executable",
                        return_value=test,
                    ),
                    patch.object(runner, "raw_reality", side_effect=verify_copies),
                ):
                    runner.standalone_raw_reality()
                self.assertTrue(
                    any(
                        all(part in command for part in expected)
                        for command in commands
                    )
                )
                self.assertFalse((root / "pkthere-priv").exists())
                self.assertFalse((root / "socket-reality-priv").exists())
                self.assertEqual(app.read_bytes(), b"original executable")
                self.assertEqual(test.read_bytes(), b"original executable")

    def test_privileged_paths_reject_linked_source_and_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, alias, destination = root / "app", root / "alias", root / "out"
            source.write_bytes(b"test")
            source.chmod(0o755)
            alias.symlink_to(source)
            with self.assertRaisesRegex(RuntimeError, "symlinks"):
                validate_privileged_paths(alias, destination)
            destination.symlink_to(root / "missing")
            with self.assertRaisesRegex(RuntimeError, "symlinks"):
                validate_privileged_paths(source, destination)
            destination.unlink()
            with self.assertRaisesRegex(RuntimeError, "distinct"):
                validate_privileged_paths(source, source)
            os.link(source, destination)
            with self.assertRaisesRegex(RuntimeError, "distinct"):
                validate_privileged_paths(source, destination)

    def test_existing_destination_hardlink_is_not_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app, test, destination = (
                root / "pkthere",
                root / "socket-reality",
                root / "pkthere-priv",
            )
            for path in (app, test):
                path.write_bytes(b"original")
                path.chmod(0o755)
            os.link(app, destination)
            process = Mock(spec=CommandRunner)
            runner = TestRunner(
                root / "runner.log",
                runner=cast(CommandRunner, process),
                platform=NativePlatform.LINUX,
            )
            with (
                patch.dict(os.environ, {"TEST_APP_BIN": str(app)}),
                patch(
                    "ci.pkthere_ci.runner.resolve_test_executable", return_value=test
                ),
                self.assertRaisesRegex(RuntimeError, "distinct"),
            ):
                runner.standalone_raw_reality()
            self.assertTrue(destination.samefile(app))
            process.run.assert_not_called()

    def test_privilege_grant_failure_removes_partial_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app, test = root / "pkthere", root / "socket-reality"
            for path in (app, test):
                path.write_bytes(b"original")
                path.chmod(0o755)
            process = Mock(spec=CommandRunner)

            def execute(command: tuple[str, ...], **_: object) -> CommandResult:
                if "rm" in command:
                    Path(command[-1]).unlink()
                return CommandResult(
                    command, 1 if "setcap" in command else 0, "", "", 0.0
                )

            process.run.side_effect = execute
            runner = TestRunner(
                root / "runner.log",
                runner=cast(CommandRunner, process),
                platform=NativePlatform.LINUX,
            )
            with (
                patch.dict(os.environ, {"TEST_APP_BIN": str(app)}),
                patch(
                    "ci.pkthere_ci.runner.resolve_test_executable", return_value=test
                ),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                runner.standalone_raw_reality()
            self.assertFalse((root / "pkthere-priv").exists())
            self.assertEqual(app.read_bytes(), b"original")

    def test_first_removal_failure_still_retires_other_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app, test = root / "pkthere", root / "socket-reality"
            for path in (app, test):
                path.write_bytes(b"original")
                path.chmod(0o755)
            process = Mock(spec=CommandRunner)

            def execute(command: tuple[str, ...], **_: object) -> CommandResult:
                if "rm" in command:
                    if Path(command[-1]).name == "socket-reality-priv":
                        return CommandResult(command, 1, "", "", 0.0)
                    Path(command[-1]).unlink()
                return CommandResult(command, 0, "", "", 0.0)

            process.run.side_effect = execute
            runner = TestRunner(
                root / "runner.log",
                runner=cast(CommandRunner, process),
                platform=NativePlatform.LINUX,
            )
            with (
                patch.dict(os.environ, {"TEST_APP_BIN": str(app)}),
                patch(
                    "ci.pkthere_ci.runner.resolve_test_executable", return_value=test
                ),
                patch.object(runner, "raw_reality"),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                runner.standalone_raw_reality()
            self.assertFalse((root / "pkthere-priv").exists())
            self.assertTrue((root / "socket-reality-priv").exists())
