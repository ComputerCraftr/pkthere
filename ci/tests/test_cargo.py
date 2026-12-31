"""Cargo artifact discovery tests."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

from ci.pkthere_ci.cargo import (
    bind_selected_inventory,
    cargo_executables,
    resolve_test_executable,
    verify_selected_execution,
)
from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandRunner,
    CommandTimeoutError,
    exception_exit_code,
)
from ci.pkthere_ci.selection_arguments import platform_reality_test
from ci.pkthere_ci.test_manifest import UNPRIVILEGED_SOCKET_REALITY_TESTS
from verified_tooling.ci_plan.libtest import libtest_inventory


class SelectedExecutionTests(unittest.TestCase):
    def test_multiple_owners_share_one_verified_inventory(self) -> None:
        owners = UNPRIVILEGED_SOCKET_REALITY_TESTS
        self.assertGreater(len(owners), 1)
        text = "".join(f"{item.test_name}: test\n" for item in owners)
        text += f"{len(owners)} tests, 0 benchmarks\n"
        listing = CommandResult(("fixture", "--list"), 0, text, "", 0.1)
        with patch(
            "ci.pkthere_ci.cargo.libtest_inventory", wraps=libtest_inventory
        ) as parse:
            bindings = bind_selected_inventory(Path("fixture"), listing, owners)
            parse.assert_called_once_with(text)
        self.assertEqual(
            [item.test_name for item in bindings],
            [item.test_name for item in owners],
        )
        for invalid in ((), (*owners, owners[0])):
            with self.assertRaisesRegex(ValueError, "empty or duplicate"):
                bind_selected_inventory(Path("fixture"), listing, invalid)
        unknown = CommandResult((), 0, "foreign: test\n1 test, 0 benchmarks\n", "", 0.1)
        with self.assertRaisesRegex(ValueError, "ignored tests missing"):
            bind_selected_inventory(Path("fixture"), listing, owners, ignored=unknown)
        failed = CommandResult((), 1, text, "", 0.1)
        with self.assertRaisesRegex(ValueError, "failed executable inventory"):
            bind_selected_inventory(Path("fixture"), failed, owners)

    def test_platform_execution_requires_the_exact_nonempty_terminal(self) -> None:
        selection = platform_reality_test("synthetic-owner", "nested::case")
        header = "    Running tests/fixture.rs (target/debug/deps/fixture-abc)\n"
        listing = CommandResult(
            ("cargo", "test", "--", "--list"),
            0,
            "nested::case: test\n1 test, 0 benchmarks\n",
            header,
            0.2,
        )
        passed = (
            "running 1 test\ntest nested::case ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; "
            "0 measured; 3 filtered out; finished in 0.01s\n"
        )
        argv = ("cargo", "test", "--", "nested::case", "--exact")
        result = CommandResult(argv, 0, passed, header, 0.2)
        verify_selected_execution(selection, result, cargo_listing=listing)
        for output, diagnostic in (
            ("", header),
            (listing.stdout, header),
            (passed.replace("nested::case", "other::case"), header),
            (passed.replace("... ok", "... ignored"), header),
            (passed.replace("1 passed", "0 passed"), header),
            (passed + passed, header),
            (passed, header.replace("abc", "different")),
            (passed, header + header),
            (passed, ""),
        ):
            with self.subTest(output=output, diagnostic=diagnostic):
                with self.assertRaisesRegex(RuntimeError, "nested::case"):
                    verify_selected_execution(
                        selection,
                        CommandResult(argv, 0, output, diagnostic, 0.2),
                        cargo_listing=listing,
                    )


class CargoArtifactDiscoveryTests(unittest.TestCase):
    def test_timeout_preserves_partial_cargo_json_without_parsing_it(self) -> None:
        runner = Mock(spec=CommandRunner)
        result = CommandResult(("cargo", "build"), -1, '{"reason":', "interrupted", 3.0)
        timeout = CommandTimeoutError(result, 3.0)
        runner.run.side_effect = timeout
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            prefix = root / "evidence" / "cargo"
            with self.assertRaises(CommandTimeoutError) as raised:
                cargo_executables(
                    ["build", "--locked"],
                    {"app"},
                    root=root,
                    runner=runner,
                    evidence_prefix=prefix,
                )
            self.assertIs(raised.exception, timeout)
            self.assertEqual(exception_exit_code(raised.exception), 124)
            self.assertEqual(prefix.with_suffix(".out").read_text(), result.stdout)
            self.assertEqual(prefix.with_suffix(".err").read_text(), result.stderr)

    def test_recording_failure_cannot_replace_the_timeout(self) -> None:
        runner = Mock(spec=CommandRunner)
        timeout = CommandTimeoutError(
            CommandResult(("cargo",), -1, "", "failure", 3.0), 3.0
        )
        runner.run.side_effect = timeout
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            blocked = root / "file"
            blocked.touch()
            with self.assertRaises(CommandTimeoutError) as raised:
                cargo_executables(
                    ["build", "--locked"],
                    {"app"},
                    root=root,
                    runner=runner,
                    evidence_prefix=blocked / "cargo",
                )
            self.assertIs(raised.exception, timeout)
            self.assertIn("evidence", " ".join(getattr(timeout, "__notes__", ())))

    def test_test_executable_resolution_preserves_platform_environment(self) -> None:
        runner = Mock(spec=CommandRunner)
        with tempfile.TemporaryDirectory() as temporary_directory:
            target = Path(temporary_directory) / "platform-target"
            expected = target / "socket-reality"
            runner.run.return_value = CommandResult(
                argv=("cargo", "test"),
                returncode=0,
                stdout=(
                    '{"reason":"compiler-artifact",'
                    '"target":{"name":"socket_reality"},'
                    f'"executable":"{expected}"}}\n'
                ),
                stderr="",
                duration_seconds=0.1,
            )
            environment = {"CARGO_TARGET_DIR": str(target)}
            executable = resolve_test_executable(
                "pkthere",
                "socket_reality",
                root=Path(temporary_directory),
                runner=runner,
                environment=environment,
            )

        self.assertEqual(executable, expected)
        self.assertEqual(runner.run.call_args.kwargs["env"], environment)

    def test_invalid_artifact_records_never_select_a_binary(self) -> None:
        for record in (
            '{"reason":"compiler-artifact","target":{"name":"old","name":"app"},"executable":"replacement"}',
            '{"reason":"compiler-artifact","target":{"name":"app"},"executable":"old","executable":"new"}',
            '["not an object"]',
        ):
            runner = Mock(spec=CommandRunner)
            runner.run.return_value = CommandResult(
                ("cargo",), 0, "{}\n" + record, "", 0.1
            )
            with (
                self.subTest(record=record),
                self.assertRaisesRegex(RuntimeError, "invalid Cargo JSON: line 2"),
            ):
                cargo_executables(
                    ["build", "--locked"], {"app"}, root=Path.cwd(), runner=runner
                )

    def test_failure_preserves_unicode_diagnostic_and_cargo_status(self) -> None:
        runner = Mock(spec=CommandRunner)
        runner.run.return_value = CommandResult(
            ("cargo",),
            101,
            '{"reason":"compiler-message","message":{"rendered":"first\u2028second"}}\r\n',
            "cargo stderr\n",
            0.1,
        )
        captured = io.StringIO()
        with (
            redirect_stderr(captured),
            self.assertRaisesRegex(RuntimeError, "exited with status 101"),
        ):
            cargo_executables(
                ["build", "--locked"], {"app"}, root=Path.cwd(), runner=runner
            )
        self.assertEqual(captured.getvalue(), "cargo stderr\nfirst\u2028second")

    def test_non_json_stdout_reports_the_exact_line(self) -> None:
        runner = Mock(spec=CommandRunner)
        runner.run.return_value = CommandResult(
            ("cargo",), 0, '{"reason":"build-finished"}\ncross status text\n', "", 0.1
        )
        with self.assertRaisesRegex(
            RuntimeError, r"line 2 was not JSON: 'cross status text'"
        ):
            cargo_executables(
                ["build", "--locked"], {"app"}, root=Path.cwd(), runner=runner
            )

    def test_cross_rustup_status_can_precede_cargo_json(self) -> None:
        output = (
            "  stable-x86_64-unknown-linux-gnu installed "
            "- (error reading rustc version)\n"
            '{"reason":"compiler-artifact","target":{"name":"app"},"executable":"binary"}\n'
            '{"reason":"build-finished","success":true}\n'
        )
        runner = Mock(spec=CommandRunner)
        runner.run.return_value = CommandResult(("cross",), 0, output, "", 0.1)
        with self.assertRaisesRegex(RuntimeError, "line 1 was not JSON"):
            cargo_executables(
                ["build", "--locked"], {"app"}, root=Path.cwd(), runner=runner
            )
        binaries = cargo_executables(
            ["build", "--locked"],
            {"app"},
            root=Path.cwd(),
            runner=runner,
            cargo_command=("cross",),
        )
        self.assertEqual(binaries, {"app": Path("binary")})

    def test_cross_host_fallback_is_rejected_with_preserved_stderr(self) -> None:
        runner = Mock(spec=CommandRunner)
        runner.run.return_value = CommandResult(
            argv=("cross", "build"),
            returncode=0,
            stdout="[cross] note: Falling back to `cargo` on the host.\n",
            stderr="cross configuration warning\n",
            duration_seconds=0.1,
        )
        captured_stderr = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as temporary_directory,
            redirect_stderr(captured_stderr),
            self.assertRaisesRegex(RuntimeError, "refused container execution"),
        ):
            cargo_executables(
                ["build", "--locked"],
                {"pkthere"},
                root=Path(temporary_directory),
                runner=runner,
                cargo_command=("cross",),
            )

        self.assertEqual(captured_stderr.getvalue(), "cross configuration warning\n")

    def test_cross_container_artifact_path_maps_to_host_target_mount(self) -> None:
        runner = Mock(spec=CommandRunner)
        runner.run.return_value = CommandResult(
            argv=("cross", "build"),
            returncode=0,
            stdout=(
                '{"reason":"compiler-artifact",'
                '"target":{"name":"pkthere"},'
                '"executable":"/target/aarch64-unknown-linux-musl/release/pkthere"}\n'
            ),
            stderr="",
            duration_seconds=0.1,
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            host_target = root / "target/cross-aarch64-musl"
            executables = cargo_executables(
                ["build", "--locked"],
                {"pkthere"},
                root=root,
                runner=runner,
                cargo_command=("cross",),
                container_target_dir=host_target,
            )

        self.assertEqual(
            executables["pkthere"],
            host_target / "aarch64-unknown-linux-musl/release/pkthere",
        )


if __name__ == "__main__":
    unittest.main()
