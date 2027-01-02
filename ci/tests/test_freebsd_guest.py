"""FreeBSD archive exchange and guest result controls."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from ci.pkthere_ci import freebsd_guest, freebsd_transport
from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.platform_selection import NativePlatform
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.timing import DOCKER_CONTROL_TIMEOUT_SECONDS
from verified_tooling.ci_plan import guest_cache_session, guest_transport
from verified_tooling.ci_plan.guest_identity import GuestIdentity, lock_digest
from verified_tooling.process.role_accounts import GuestRole

ARCHIVE = Path(
    "cargo/registry/cache/index.crates.io-0123456789abcdef/example-1.0.0.crate"
)


class GuestCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.base / "source"
        (self.root / ".git").mkdir(parents=True)
        (self.root / ".git/pkthere-release").write_text("14.5")
        (self.root / ".git/pkthere-scope").write_text("main")
        lock = self.root / "Cargo.lock"
        lock.write_text(
            'version = 4\n[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{hashlib.sha256(b"locked").hexdigest()}"\n',
            encoding="utf-8",
        )
        (self.root / ".cargo").mkdir()
        (self.root / ".cargo/config.toml").touch()
        self.identity = GuestIdentity(
            "FreeBSD",
            "14.5-RELEASE-p1",
            "amd64",
            "x86_64-unknown-freebsd",
            "rustc",
            "cargo",
            "cc",
            "3.13.1",
            "platform-ci-vm",
            "0" * 64,
            lock_digest(lock),
        )
        self.enterContext(patch.object(freebsd_guest, "sys", platform="freebsd14"))
        self.guest_os = self.enterContext(patch.object(freebsd_guest, "os"))
        self.guest_os.geteuid.return_value = 0
        self.account = self.enterContext(
            patch.object(freebsd_guest, "create_guest", return_value=1001)
        )
        self.enterContext(
            patch.object(
                guest_cache_session, "observe_guest", return_value=self.identity
            )
        )
        self.enterContext(patch.object(guest_transport, "verify_staged_source"))
        self.enterContext(patch.object(freebsd_guest, "inputs", return_value="0" * 64))
        self.exchange = self.base / "outgoing"
        self.key = str(freebsd_guest.transfer(self.root, "identify"))

    def collect(self) -> None:
        with freebsd_guest.guest_build(
            self.root, Mock(), "14.5", cache_hit=False
        ) as env:
            archive = Path(env["CARGO_HOME"]).parent / ARCHIVE
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"locked")
            target = Path(env["CARGO_TARGET_DIR"])
            target.mkdir()
            (target / "binary").touch()
        (self.base / "passed").touch()
        freebsd_guest.cache_command(self.root, "stage-cache")

    def verify(self, key: str) -> None:
        guest_cache_session.verify_copyback(
            freebsd_transport.platform("14.5"),
            self.root / "Cargo.lock",
            self.exchange,
            scope="main",
            dependency_sha256="0" * 64,
            expected_key=key,
            build_flags_sha256="0" * 64,
        )

    def test_cold_then_warm_never_transfers_executables_or_cargo_config(self) -> None:
        self.collect()
        self.account.assert_called_once()
        self.account.reset_mock()
        self.assertFalse((self.exchange / "target").exists())
        self.verify(self.key)
        config = self.exchange / "cargo/config.toml"
        config.touch()
        with self.assertRaisesRegex(ValueError, "unlisted"):
            self.verify(self.key)
        config.unlink()
        (self.base / "build").rename(self.base / "previous")
        self.exchange.rename(self.base / "incoming")
        with freebsd_guest.guest_build(
            self.root, Mock(), "14.5", cache_hit=True
        ) as warm:
            self.account.assert_called_once()
            self.assertEqual(warm["SUDO_UID"], "1001")
            cargo = Path(warm["CARGO_HOME"])
            self.assertEqual((cargo.parent / ARCHIVE).read_bytes(), b"locked")
            self.assertFalse((cargo / "config.toml").exists())
            self.assertFalse(Path(warm["CARGO_TARGET_DIR"]).exists())
        self.assertEqual(self.base.stat().st_mode & 0o777, 0o700)

    def test_mismatched_guest_or_tampered_archive_fails_before_build(self) -> None:
        self.collect()
        self.account.reset_mock()
        with self.assertRaisesRegex(ValueError, "staged key"):
            self.verify(self.key + "stale")
        (self.exchange / ARCHIVE).write_bytes(b"wrong!")
        with self.assertRaisesRegex(ValueError, "cache file mismatch"):
            self.verify(self.key)
        with (
            self.assertRaisesRegex(ValueError, "guest release changed"),
            freebsd_guest.guest_build(self.root, Mock(), "15.1", cache_hit=True),
        ):
            self.fail("mismatched release reached suite")
        self.account.assert_not_called()

    def test_previous_minor_guest_cannot_restore_the_staged_cache(self) -> None:
        self.collect()
        self.account.reset_mock()
        self.exchange.rename(self.base / "incoming")
        (self.base / "build").rename(self.base / "previous")
        previous = replace(self.identity, release="14.4-RELEASE-p1")
        with (
            patch.object(guest_cache_session, "observe_guest", return_value=previous),
            self.assertRaisesRegex(ValueError, "guest identity mismatch"),
            freebsd_guest.guest_build(self.root, Mock(), "14.5", cache_hit=True),
        ):
            self.fail("previous minor release reached suite")
        self.account.assert_not_called()

    def test_failed_suite_keeps_diagnostics_and_cannot_publish(self) -> None:
        result = self.root / "result.json"
        runner = TestRunner(self.root / "test.log")
        with (
            freebsd_guest.guest_build(
                self.root, runner.runner, "14.5", cache_hit=False
            ),
            patch.object(
                runner, "platform_ci", side_effect=RuntimeError("suite failed")
            ),
        ):
            self.assertFalse(runner.platform_ci_vm(result))
        with self.assertRaisesRegex(ValueError, "missing successful"):
            freebsd_guest.cache_command(self.root, "stage-cache")
        self.assertFalse(self.exchange.exists())
        with self.assertRaises(RuntimeError):
            runner.verify_platform_ci_result(result)
        report = json.loads(result.read_text(encoding="utf-8"))
        report["success"] = True
        result.write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "conflicting"):
            runner.verify_platform_ci_result(result)

    def test_invalid_execution_evidence_replaces_stale_success_with_failure(
        self,
    ) -> None:
        result = self.root / "result.json"
        log = self.root / "guest.log"
        runner = TestRunner(log)
        with patch.object(runner, "platform_ci"):
            self.assertTrue(runner.platform_ci_vm(result))
        with patch.object(
            runner, "platform_ci", side_effect=ValueError("missing harness")
        ):
            self.assertFalse(runner.platform_ci_vm(result))
        self.assertIn("missing harness", log.read_text(encoding="utf-8"))
        with self.assertRaisesRegex(RuntimeError, "missing harness"):
            runner.verify_platform_ci_result(result)

    def test_changed_guest_uid_stops_before_build(self) -> None:
        commands = Mock()
        commands.run.return_value = CommandResult(
            ("id", "-u", "pkthere-ci"), 0, "1002\n", "", 0.1
        )
        runner = TestRunner(
            self.root / "run.log", runner=commands, platform=NativePlatform.FREEBSD
        )

        def create(role: GuestRole, invoke: Callable[[tuple[str, ...]], object]) -> int:
            self.assertIs(role, GuestRole.PKTHERE_CI)
            invoke(("inert-fixture",))
            return 1001

        self.account.side_effect = create
        with freebsd_guest.guest_build(
            self.root, commands, "14.5", cache_hit=False
        ) as guest:
            runner.platform_environment.update(guest)
        commands.run.assert_called_once_with(
            ("inert-fixture",), timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS
        )
        commands.reset_mock()
        with (
            patch.object(runner, "_discover_workspace_tests") as discover,
            self.assertRaisesRegex(RuntimeError, "guest UID changed"),
        ):
            runner.platform_ci(app_bin=self.root / "fixture")
        commands.run.assert_called_once()
        self.assertEqual(commands.run.call_args.args[0], ("id", "-u", "pkthere-ci"))
        discover.assert_not_called()
        self.assertEqual(runner.platform_environment["SUDO_UID"], "1001")

    def test_account_setup_failure_keeps_the_guest_workspace_private(self) -> None:
        self.base.chmod(0o700)
        self.account.side_effect = RuntimeError("account rejected")
        with (
            self.assertRaisesRegex(RuntimeError, "account rejected"),
            freebsd_guest.guest_build(self.root, Mock(), "14.5", cache_hit=False),
        ):
            self.fail("rejected guest account reached suite")
        self.account.assert_called_once()
        self.assertEqual(self.base.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.base / "build/cargo").stat().st_mode & 0o777, 0o700)

    def test_nonroot_guest_fails_before_staging_or_account_setup(self) -> None:
        self.guest_os.geteuid.return_value = 1001
        with (
            patch.object(guest_transport, "verify_staged_source") as verify,
            self.assertRaisesRegex(RuntimeError, "FreeBSD root guest"),
            freebsd_guest.guest_build(self.root, Mock(), "14.5", cache_hit=False),
        ):
            self.fail("nonroot guest reached suite")
        verify.assert_not_called()
        self.account.assert_not_called()
        self.assertFalse((self.base / "build").exists())

    def test_unverified_source_cannot_trigger_guest_account_setup(self) -> None:
        with (
            patch.object(
                guest_transport, "verify_staged_source", side_effect=ValueError("stale")
            ),
            self.assertRaisesRegex(ValueError, "stale"),
            freebsd_guest.guest_build(self.root, Mock(), "14.5", cache_hit=False),
        ):
            self.fail("unverified guest reached suite")
        self.account.assert_not_called()

    def test_missing_host_restore_is_not_a_cold_start(self) -> None:
        with (
            self.assertRaisesRegex(ValueError, "missing guest cache directory"),
            freebsd_guest.guest_build(self.root, Mock(), "14.5", cache_hit=True),
        ):
            self.fail("missing cache reached suite")
        self.account.assert_not_called()


class HostBoundaryTests(unittest.TestCase):
    def test_host_requires_matching_restore_and_collects_both_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Mock()
            host = freebsd_transport.FreeBSDHost(Path(tmp), runner, "15.1")
            with self.assertRaisesRegex(ValueError, "missing guest cache directory"):
                host.execute(True)
            runner.run.assert_not_called()
            host.cache.touch()
            with self.assertRaisesRegex(ValueError, "cache path disagrees"):
                host.execute(True)
            runner.run.assert_not_called()
            host.cache.unlink()
            runner.run.side_effect = [RuntimeError("guest failed"), None]
            with self.assertRaisesRegex(RuntimeError, "guest failed"):
                host.execute(False)
            run, copy = (call.args[0] for call in runner.run.call_args_list)
            self.assertIn("platform-ci-vm", run)
            self.assertIn("miss", run)
            self.assertEqual(copy[0], "rsync")
            for suffix in (".log", ".result.json"):
                self.assertIn(
                    f"freebsd:/var/pkthere-ci/source/.artifacts/freebsd-15.1{suffix}",
                    copy,
                )

    def test_guest_failure_survives_diagnostic_copy_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Mock()
            host = freebsd_transport.FreeBSDHost(Path(tmp), runner, "15.1")
            guest = subprocess.CalledProcessError(101, ("ssh",))
            copy = subprocess.CalledProcessError(23, ("rsync",))
            runner.run.side_effect = [guest, copy]
            with self.assertRaises(ExceptionGroup) as failed:
                host.execute(False)
            self.assertEqual(failed.exception.exceptions, (guest, copy))

    def test_guest_interruption_remains_primary_when_copy_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Mock()
            host = freebsd_transport.FreeBSDHost(Path(tmp), runner, "14.5")
            interrupted = SystemExit(143)
            runner.run.side_effect = [interrupted, RuntimeError("copy refused")]
            with self.assertRaises(SystemExit) as failed:
                host.execute(False)
            self.assertIs(failed.exception, interrupted)
            self.assertEqual(failed.exception.code, 143)
            self.assertIn("copy refused", failed.exception.__notes__[0])

    def test_copy_failure_alone_fails_guest_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Mock()
            host = freebsd_transport.FreeBSDHost(Path(tmp), runner, "15.1")
            runner.run.side_effect = [None, RuntimeError("copy incomplete")]
            with self.assertRaisesRegex(RuntimeError, "copy incomplete"):
                host.execute(False)

    def test_validation_cannot_publish_cache(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict("os.environ", GITHUB_EVENT_NAME="pull_request"),
        ):
            runner = Mock()
            host = freebsd_transport.FreeBSDHost(Path(tmp), runner, "14.5")
            with self.assertRaisesRegex(ValueError, "cold main"):
                host.collect("key", "digest")
            runner.run.assert_not_called()

    def test_missing_source_marker_blocks_key_generation(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            self.assertRaisesRegex(ValueError, "source authority"),
        ):
            freebsd_guest.cache_command(Path(tmp), "archive-key")
