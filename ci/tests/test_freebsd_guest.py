"""FreeBSD archive exchange and guest result controls."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ci.pkthere_ci import freebsd_guest
from ci.pkthere_ci.runner import TestRunner
from verified_tooling.ci_plan.guest_identity import GuestIdentity, lock_digest

ARCHIVE = Path(
    "cargo/registry/cache/index.crates.io-0123456789abcdef/example-1.0.0.crate"
)


class GuestCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        lock = self.root / "Cargo.lock"
        lock.write_text(
            'version = 4\n[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{hashlib.sha256(b"locked").hexdigest()}"\n',
            encoding="utf-8",
        )
        (self.root / ".cargo").mkdir()
        (self.root / ".cargo/config.toml").touch()
        identity = GuestIdentity(
            "FreeBSD",
            "14.4-RELEASE-p1",
            "amd64",
            "x86_64-unknown-freebsd",
            "rustc",
            "cargo",
            "cc",
            "python",
            "platform-ci-vm",
            "0" * 64,
            lock_digest(lock),
        )
        self.enterContext(patch.object(freebsd_guest, "ensure_guest_account"))
        self.enterContext(
            patch.object(freebsd_guest, "observe_guest", return_value=identity)
        )
        self.exchange = self.root / ".freebsd-cache"

    def test_cold_then_warm_never_transfers_executables_or_cargo_config(self) -> None:
        with freebsd_guest.guest_build(
            self.root, Mock(), "14.4", cache_hit=False
        ) as cold:
            archive = cold.build / ARCHIVE
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"locked")
            (cold.build / "target").mkdir()
            (cold.build / "target/binary").touch()
            cold.collect()
        self.assertFalse(cold.build.parent.exists())
        self.assertFalse((self.exchange / "target").exists())
        freebsd_guest.verify_copyback(self.root, "14.4")
        (self.exchange / "cargo/config.toml").touch()
        with self.assertRaisesRegex(ValueError, "unlisted"):
            freebsd_guest.verify_copyback(self.root, "14.4")
        with freebsd_guest.guest_build(
            self.root, Mock(), "14.4", cache_hit=True
        ) as warm:
            self.assertEqual((warm.build / ARCHIVE).read_bytes(), b"locked")
            self.assertFalse((warm.build / "cargo/config.toml").exists())
            self.assertFalse(Path(warm.environment["CARGO_TARGET_DIR"]).exists())
        self.assertFalse(warm.build.parent.exists())

    def test_mismatched_guest_or_tampered_archive_fails_before_build(self) -> None:
        archive = self.exchange / ARCHIVE
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"corrupt")
        for release, reason in (
            ("15.1", "identity mismatch"),
            ("14.4", "invalid locked archive"),
        ):
            with (
                self.subTest(release=release),
                self.assertRaisesRegex(ValueError, reason),
            ):
                with freebsd_guest.guest_build(
                    self.root, Mock(), release, cache_hit=True
                ):
                    self.fail("invalid input reached build")

    def test_failed_suite_keeps_diagnostics_and_cannot_publish(self) -> None:
        result = self.root / "result.json"
        runner = TestRunner(self.root / "test.log")
        with freebsd_guest.guest_build(
            self.root, runner.runner, "14.4", cache_hit=False
        ) as guest:
            with patch.object(
                runner, "platform_ci", side_effect=RuntimeError("suite failed")
            ):
                self.assertFalse(runner.platform_ci_vm(result))
        self.assertFalse(guest.build.parent.exists())
        self.assertFalse(self.exchange.exists())
        with self.assertRaises(RuntimeError):
            runner.verify_platform_ci_result(result)
        report = json.loads(result.read_text(encoding="utf-8"))
        report["success"] = True
        result.write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "conflicting"):
            runner.verify_platform_ci_result(result)

    def test_missing_host_restore_is_not_a_cold_start(self) -> None:
        with self.assertRaisesRegex(ValueError, "disagrees"):
            with freebsd_guest.guest_build(self.root, Mock(), "14.4", cache_hit=True):
                self.fail("missing cache reached suite")
