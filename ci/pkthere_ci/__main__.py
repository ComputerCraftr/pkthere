"""Command-line dispatch for the canonical cross-platform CI runner."""

from __future__ import annotations

import argparse
import importlib
import os
import subprocess
import sys
from pathlib import Path

from ci.pkthere_ci.build_environment import sanitize_environment
from ci.pkthere_ci.candidate_plan import prepare_hosted_metadata
from ci.pkthere_ci.command_runner import (
    CommandRunner,
    exception_details,
    exception_exit_code,
)
from ci.pkthere_ci.macos_profile import SUPPORTED_TARGETS
from ci.pkthere_ci.platform_result import verify_platform_ci_result
from ci.pkthere_ci.timing import DOCKER_CONTROL_TIMEOUT_SECONDS
from verified_tooling.git_support.commit_policy import violations

ROOT = Path(__file__).resolve().parents[2]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        choices=(
            "aarch64-musl",
            "alpine-build",
            "alpine-candidate-output",
            "alpine-runtime",
            "allocation-audit",
            "authority-audit",
            "authority-audit-deep",
            "ci-tool-outputs",
            "macos-profile",
            "local-commit-ready",
            "miri-boundaries",
            "msrv",
            "native",
            "platform-ci",
            "platform-ci-result",
            "platform-ci-vm",
            "quality",
            "bootstrap-quality-tools",
            "raw-reality",
            "record-dependencies",
            "release-stress",
        ),
    )
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument(
        "--cpu-policy",
        choices=("portable", "native"),
        default="portable",
    )
    parser.add_argument("--target", choices=sorted(SUPPORTED_TARGETS))
    parser.add_argument("--app-bin", type=Path)
    parser.add_argument("--privileged-app-bin", type=Path)
    parser.add_argument("--result", type=Path)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path("macos-profile-artifacts"),
    )
    return parser.parse_args()


def check_commit_range() -> None:
    before = os.environ.get("PKTHERE_COMMIT_BASE")
    after = os.environ.get("PKTHERE_COMMIT_HEAD")
    if before is None and after is None and os.environ.get("GITHUB_ACTIONS") != "true":
        return
    if not before or not after:
        raise SystemExit("quality requires both commit range endpoints")
    if set(before) == {"0"}:
        if (
            os.environ.get("GITHUB_EVENT_NAME") != "push"
            or os.environ.get("GITHUB_REF") != "refs/heads/codex/validate-v1"
            or len(before) != len(after)
            or not all(character in "0123456789abcdef" for character in after)
        ):
            raise SystemExit("unexpected empty commit boundary")
        before = (
            CommandRunner()
            .run(
                (
                    "git",
                    "--no-replace-objects",
                    "merge-base",
                    "refs/remotes/origin/main",
                    after,
                ),
                cwd=ROOT,
                capture_output=True,
                timeout_seconds=30,
            )
            .stdout.strip()
        )
        if not before or before == after:
            raise SystemExit("validation branch requires a new commit range")
    failures = violations(ROOT, before, after)
    if failures:
        raise SystemExit("\n".join(failures))


def prepare_vm_checkout(root: Path) -> None:
    """Align just the rsynced VM Git roots with the guest builder's UID."""
    if not sys.platform.startswith("freebsd") or os.geteuid() != 0:
        raise RuntimeError("platform-ci-vm requires the FreeBSD root guest")
    tooling = root / "verified_tooling"
    entries = (
        root,
        root / ".git",
        tooling,
        tooling / ".git",
        root / ".git/modules/verified_tooling",
    )
    for entry in entries:
        if entry.resolve(strict=True) != entry or (
            entry.is_file() and entry.stat().st_nlink != 1
        ):
            raise RuntimeError("unexpected VM Git checkout path")
    account_database = importlib.import_module("pwd")
    try:
        account_database.getpwnam("pkthere-ci")
    except KeyError:
        CommandRunner().run(
            ("pw", "useradd", "pkthere-ci", "-m", "-s", "/bin/sh"),
            cwd=root,
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        account_database.getpwnam("pkthere-ci")
    for entry in entries:
        os.chown(entry, os.geteuid(), -1, follow_symlinks=False)
    # Cargo resolves a relative home against each command's working directory.
    # The isolated archive must use the exact cache populated in the guest.
    for name in ("CARGO_HOME", "CARGO_TARGET_DIR", "PKTHERE_AUTHORITY_TARGET_DIR"):
        if value := os.environ.get(name):
            os.environ[name] = str((root / value).resolve())
    prepare_hosted_metadata(root, vm=True)


def main() -> None:
    args = parse_args()
    # Sanitize before lazy source discovery or any compiler invocation. Child
    # execution owners add their explicit Loom/target flags afterwards.
    environment, removed = sanitize_environment(os.environ)
    os.environ.clear()
    os.environ.update(environment)
    if removed:
        print("Removed ambient build overrides: " + ", ".join(removed), file=sys.stderr)
    if args.command == "quality":
        check_commit_range()
    if args.command == "platform-ci-vm":
        prepare_vm_checkout(ROOT)
    if args.command in {
        "quality",
        "allocation-audit",
        "authority-audit",
        "authority-audit-deep",
        "native",
        "platform-ci",
    }:
        prepare_hosted_metadata(ROOT)
    # Candidate-plan discovery is intentionally lazy: importing the runner
    # executes semantic-plan resolution, while argparse failures must remain a
    # lightweight, bounded launcher operation.
    runner_type = importlib.import_module("ci.pkthere_ci.runner").TestRunner
    runner = runner_type(args.log.resolve())
    if args.command == "quality":
        runner.quality()
    elif args.command == "local-commit-ready":
        runner.local_commit_ready()
    elif args.command == "ci-tool-outputs":
        runner.ci_tool_outputs()
    elif args.command == "aarch64-musl":
        runner.aarch64_musl()
    elif args.command == "alpine-build":
        runner.alpine_build()
    elif args.command == "alpine-candidate-output":
        runner.alpine_candidate_output()
    elif args.command == "alpine-runtime":
        runner.alpine_runtime()
    elif args.command == "bootstrap-quality-tools":
        runner.quality_bootstrap()
    elif args.command == "msrv":
        runner.msrv()
    elif args.command == "release-stress":
        runner.release_stress()
    elif args.command == "platform-ci":
        runner.platform_ci(
            app_bin=args.app_bin,
            privileged_app_bin=args.privileged_app_bin,
        )
    elif args.command == "platform-ci-vm":
        if args.result is None:
            raise RuntimeError("platform-ci-vm requires --result")
        runner.platform_ci_vm(
            args.result,
            app_bin=args.app_bin,
            privileged_app_bin=args.privileged_app_bin,
        )
    elif args.command == "platform-ci-result":
        if args.result is None:
            raise RuntimeError("platform-ci-result requires --result")
        verify_platform_ci_result(args.result, ROOT)
    elif args.command == "native":
        runner.native()
    elif args.command == "authority-audit":
        runner.authority_audit()
    elif args.command == "authority-audit-deep":
        runner.authority_audit(deep=True)
    elif args.command == "allocation-audit":
        runner.allocation_audit()
    elif args.command == "miri-boundaries":
        runner.miri_boundaries()
    elif args.command == "macos-profile":
        runner.macos_profile(
            cpu_policy=args.cpu_policy,
            target=args.target,
            evidence_root=args.evidence_dir,
        )
    elif args.command == "record-dependencies":
        runner.record_dependencies(args.evidence_dir)
    else:
        runner.standalone_raw_reality()


if __name__ == "__main__":
    try:
        main()
    except (
        subprocess.CalledProcessError,
        ExceptionGroup,
        RuntimeError,
        OSError,
    ) as error:
        for detail in exception_details(error):
            print(f"CI failure: {detail}", file=sys.stderr)
        raise SystemExit(exception_exit_code(error)) from None
