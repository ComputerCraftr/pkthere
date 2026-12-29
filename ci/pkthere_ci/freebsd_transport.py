"""Bind the shared VM transport to PKthere's supported guest and Cargo inputs."""

from __future__ import annotations

import os
from pathlib import Path

from verified_tooling.ci_plan import guest, guest_cache_session, guest_transport
from verified_tooling.ci_plan.guest_identity import dependency_input_digest
from verified_tooling.ci_plan.plan import Identity
from verified_tooling.ci_plan.platform_matrix import Platform
from verified_tooling.process.reporting import append_action_file

from .command_runner import CommandRunner

# Dedicated one-job FreeBSD VM. The shared stage creates this private root
# exclusively after VM caching. It must not exist in the prepared image.
GUEST = "/var/pkthere-ci"
SOURCE = GUEST + "/source"
TRANSPORT = guest_transport.Transport(
    "freebsd", GUEST, SOURCE, SOURCE + "/ci/freebsd.py", python="3.13"
)
LINKS = frozenset({"verified_tooling"})
PIN = "pkthere-source"


def platform(release: str) -> Platform:
    row = Platform("freebsd", release, TRANSPORT.python, "pkg", "platform-ci-vm")
    row.row()
    return row


def inputs(root: Path, identity: Identity) -> str:
    return dependency_input_digest(
        root,
        identity,
        required=frozenset({"Cargo.lock", "Cargo.toml", ".cargo/config.toml"}),
        exact=frozenset(),
        suffixes=(),
        basenames=("Cargo.toml", "build.rs"),
    )


def scope() -> str:
    if (
        os.environ["GITHUB_EVENT_NAME"] == "push"
        and os.environ["GITHUB_REF"] == "refs/heads/main"
    ):
        return "main"
    return "validation"


class FreeBSDHost:
    def __init__(self, root: Path, runner: CommandRunner, release: str):
        self.root = root
        self.runner = runner
        self.row = platform(release)
        self.cache = root / ".freebsd-cache"

    def run(self, argv: list[str]) -> None:
        self.runner.run(argv, timeout_seconds=300)

    def capture(self, argv: list[str]) -> bytes:
        return self.runner.run(
            argv, timeout_seconds=120, capture_output=True
        ).stdout.encode("ascii")

    def stage(self) -> None:
        identity = guest.source_identity(self.root, os.environ["GITHUB_SHA"], LINKS)
        digest = inputs(self.root, identity)

        def validate(root: Path) -> None:
            if inputs(root, identity) != digest:
                raise ValueError("staged Cargo inputs changed")

        guest_transport.stage(
            self.root,
            identity,
            TRANSPORT,
            pin_marker=PIN,
            markers={
                "pkthere-release": self.row.release.encode("ascii"),
                "pkthere-scope": scope().encode("ascii"),
            },
            validate_inputs=validate,
            run=self.run,
        )
        key = guest_transport.archive_key(TRANSPORT, self.capture)
        append_action_file("GITHUB_OUTPUT", f"key={key}")
        append_action_file("GITHUB_OUTPUT", f"digest={digest}")

    def execute(self, hit: bool) -> None:
        if self.cache.is_symlink() or self.cache.exists() != hit:
            raise ValueError("FreeBSD cache restore disagrees with host")
        if hit:
            guest_transport.send_cache(TRANSPORT, str(self.cache), self.run)
        stem = f".artifacts/freebsd-{self.row.release}"
        command = [
            "ssh",
            TRANSPORT.peer,
            "cd",
            SOURCE,
            "&&",
            "/usr/local/bin/python3.13",
            "-B",
            "-m",
            "ci.pkthere_ci",
            "platform-ci-vm",
            "--guest-release",
            self.row.release,
            "--cache-state",
            "hit" if hit else "miss",
            "--log",
            stem + ".log",
            "--result",
            stem + ".result.json",
        ]

        def copy_results() -> None:
            self.runner.run(
                [
                    "rsync",
                    TRANSPORT.rsync_arg(),
                    "-rt",
                    *(
                        f"{TRANSPORT.peer}:{SOURCE}/{stem}{suffix}"
                        for suffix in (".log", ".result.json")
                    ),
                    str(self.root) + "/",
                ],
                timeout_seconds=300,
            )

        try:
            self.runner.run(command, timeout_seconds=3600)
        except BaseException as guest_error:
            try:
                copy_results()
            except Exception as copy_error:
                if isinstance(guest_error, Exception):
                    raise ExceptionGroup(
                        "FreeBSD execution and copyback failed",
                        [guest_error, copy_error],
                    ) from None
                guest_error.add_note(f"FreeBSD copyback also failed: {copy_error}")
            raise
        copy_results()

    def collect(self, key: str, digest: str) -> None:
        if scope() != "main" or self.cache.exists() or self.cache.is_symlink():
            raise ValueError("cache publication requires a cold main build")
        guest_transport.collect(TRANSPORT, str(self.cache), self.run)
        guest_cache_session.verify_copyback(
            self.row,
            self.root / "Cargo.lock",
            self.cache,
            scope=scope(),
            dependency_sha256=digest,
            expected_key=key,
            build_flags_sha256=digest,
        )
