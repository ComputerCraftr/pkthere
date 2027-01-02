"""FreeBSD guest bootstrap and locked archive checks for the hosted VM lane."""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from verified_tooling.ci_plan import guest_cache_session, guest_transport
from verified_tooling.ci_plan.platform_matrix import ArchiveReceipt

from .command_runner import CommandRunner
from .freebsd_transport import LINKS, PIN, inputs, platform
from .timing import DOCKER_CONTROL_TIMEOUT_SECONDS


def _require_root_guest() -> None:
    if not sys.platform.startswith("freebsd") or os.geteuid() != 0:
        raise RuntimeError("platform-ci-vm requires the FreeBSD root guest")


def ensure_guest_account(runner: CommandRunner) -> None:
    _require_root_guest()
    accounts = importlib.import_module("pwd")
    try:
        accounts.getpwnam("pkthere-ci")
    except KeyError:
        runner.run(
            ("pw", "useradd", "pkthere-ci", "-m", "-s", "/bin/sh"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        accounts.getpwnam("pkthere-ci")


def transfer(
    root: Path, mode: Literal["identify", "stage", "restore"]
) -> str | ArchiveReceipt:
    identity = guest_transport.verify_staged_source(root, PIN, LINKS)
    digest = inputs(root, identity)
    release = (root / ".git/pkthere-release").read_text(encoding="ascii")
    scope = (root / ".git/pkthere-scope").read_text(encoding="ascii")
    if mode == "stage" and scope != "main":
        raise ValueError("only main publishes locked archives")
    base = root.parent
    return guest_cache_session.transfer(
        platform(release),
        root / "Cargo.lock",
        base / "key",
        base / "build",
        base / "incoming",
        base / "outgoing",
        mode=mode,
        target="x86_64-unknown-freebsd",
        profile="platform-ci-vm",
        scope=scope,
        dependency_sha256=digest,
    )


def cache_command(root: Path, action: str) -> None:
    if action == "archive-key":
        print(transfer(root, "identify"))
    elif action == "stage-cache":
        if not (root.parent / "passed").is_file():
            raise ValueError("missing successful guest result")
        transfer(root, "stage")
    else:
        raise ValueError("unknown guest action")


@contextmanager
def guest_build(
    root: Path, runner: CommandRunner, release: str, *, cache_hit: bool
) -> Generator[dict[str, str], None, None]:
    _require_root_guest()
    if (root / ".git/pkthere-release").read_text(encoding="ascii") != release:
        raise ValueError("guest release changed")
    base = root.parent
    build = base / "build"
    incoming = base / "incoming"
    if incoming.is_symlink() or incoming.exists() != cache_hit:
        raise ValueError("FreeBSD cache restore disagrees with host")
    if cache_hit:
        transfer(root, "restore")
    else:
        guest_transport.verify_staged_source(root, PIN, LINKS)
        build.mkdir()
        (build / "cargo").mkdir()
    # The unprivileged test user needs traversal to executables only.
    (build / "cargo").chmod(0o700)
    ensure_guest_account(runner)
    build.chmod(0o711)
    base.chmod(0o711)
    try:
        yield {
            "CARGO_HOME": str(build / "cargo"),
            "CARGO_TARGET_DIR": str(build / "target"),
            "PKTHERE_AUTHORITY_TARGET_DIR": str(build / "authority-target"),
        }
    finally:
        base.chmod(0o700)
