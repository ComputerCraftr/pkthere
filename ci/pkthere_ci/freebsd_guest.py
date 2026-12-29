"""FreeBSD guest bootstrap and locked archive checks for the hosted VM lane."""

from __future__ import annotations

import importlib
import json
import os
import sys
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from verified_tooling.ci_plan.guest_cache import create_bundle, restore_bundle
from verified_tooling.ci_plan.guest_identity import (
    GuestIdentity,
    lock_digest,
    observe_guest,
)
from verified_tooling.ci_plan.platform_matrix import Platform, archive_key

from .command_runner import CommandRunner
from .timing import DOCKER_CONTROL_TIMEOUT_SECONDS


def ensure_guest_account(runner: CommandRunner) -> None:
    if not sys.platform.startswith("freebsd") or os.geteuid() != 0:
        raise RuntimeError("platform-ci-vm requires the FreeBSD root guest")
    accounts = importlib.import_module("pwd")
    try:
        accounts.getpwnam("pkthere-ci")
    except KeyError:
        runner.run(
            ("pw", "useradd", "pkthere-ci", "-m", "-s", "/bin/sh"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        accounts.getpwnam("pkthere-ci")


@dataclass(frozen=True)
class GuestBuild:
    lock: Path
    guest: GuestIdentity
    build: Path
    exchange: Path

    @property
    def environment(self) -> dict[str, str]:
        return {
            "CARGO_HOME": str(self.build / "cargo"),
            "CARGO_TARGET_DIR": str(self.build / "target"),
            "PKTHERE_AUTHORITY_TARGET_DIR": str(self.build / "authority-target"),
        }

    def collect(self) -> None:
        if not self.exchange.exists():
            count, size = create_bundle(
                self.lock, self.build, self.exchange, self.guest, trusted_compiled=False
            )
            print(f"Collected {count} locked archives ({size} bytes)")


@contextmanager
def guest_build(
    root: Path, runner: CommandRunner, release: str, *, cache_hit: bool
) -> Generator[GuestBuild, None, None]:
    """Only raw, checksum-verified registry sources cross the VM boundary."""
    ensure_guest_account(runner)
    lock = root / "Cargo.lock"
    guest = observe_guest(
        lock,
        "x86_64-unknown-freebsd",
        "platform-ci-vm",
        build_flags_sha256=lock_digest(root / ".cargo/config.toml"),
    )
    platform = Platform("freebsd", release, "3.13", "pkg", "platform-ci-vm")
    key = archive_key(platform, guest, "validation", guest.lock_sha256)
    print(f"Validated FreeBSD guest {key}")
    exchange = root / ".freebsd-cache"
    if exchange.is_symlink():
        raise ValueError("indirect archive exchange")
    if exchange.exists() != cache_hit:
        raise ValueError("FreeBSD cache restore disagrees with host")
    with tempfile.TemporaryDirectory(prefix="pkthere-vm-") as temporary:
        scratch = Path(temporary).resolve()
        build = scratch / "build"
        if exchange.exists():
            count, size = create_bundle(
                lock, exchange, build, guest, trusted_compiled=False
            )
            print(f"Restored {count} locked archives ({size} bytes)")
        else:
            build.mkdir()
            (build / "cargo").mkdir()
        # The unprivileged test account needs traversal to executables only.
        (build / "cargo").chmod(0o700)
        build.chmod(0o711)
        scratch.chmod(0o711)
        yield GuestBuild(lock, guest, build, exchange)


def verify_copyback(root: Path, release: str) -> None:
    """On a cold run authenticate the exported files before actions/cache saves them."""
    exchange = root / ".freebsd-cache"
    manifest = exchange / "manifest.json"
    if (
        exchange.is_symlink()
        or manifest.is_symlink()
        or manifest.stat().st_size > 1024 * 1024
    ):
        raise ValueError("invalid FreeBSD archive manifest")
    identity = json.loads(manifest.read_text(encoding="utf-8"))["identity"]
    guest = GuestIdentity(
        **{key: value for key, value in identity.items() if key != "schema"}
    )
    platform = Platform("freebsd", release, "3.13", "pkg", "platform-ci-vm")
    archive_key(platform, guest, "validation", guest.lock_sha256)
    with tempfile.TemporaryDirectory(prefix="pkthere-copyback-") as temp:
        count, size = restore_bundle(
            root / "Cargo.lock",
            exchange,
            Path(temp) / "verified",
            guest,
            trusted_compiled=False,
        )
        print(f"Verified {count} copied archives ({size} bytes)")
