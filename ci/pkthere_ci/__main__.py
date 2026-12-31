"""Command-line dispatch for the canonical cross-platform CI runner."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from verified_tooling.git_support import commit_policy
from verified_tooling.process import python_process

from .command_runner import exception_details, exception_exit_code
from .freebsd_guest import guest_build
from .freebsd_transport import FreeBSDHost
from .macos_profile import SUPPORTED_TARGETS
from .runner import CI_PHASE_FAILURES, ROOT, TestRunner


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        choices=(
            "aarch64-musl",
            "alpine-build",
            "alpine-runtime",
            "authority-audit",
            "ci-tool-outputs",
            "commit-range",
            "freebsd-stage",
            "freebsd-collect",
            "selection",
            "macos-profile",
            "miri-boundaries",
            "msrv",
            "native",
            "platform-ci",
            "platform-ci-result",
            "platform-ci-vm",
            "quality",
            "bootstrap-quality-tools",
            "raw-reality",
            "release-stress",
        ),
    )
    parser.add_argument("--log", type=Path)
    parser.add_argument(
        "--cpu-policy",
        choices=("portable", "native"),
        default="portable",
    )
    parser.add_argument("--target", choices=sorted(SUPPORTED_TARGETS))
    parser.add_argument("--app-bin", type=Path)
    parser.add_argument("--privileged-app-bin", type=Path)
    parser.add_argument("--guest-release")
    parser.add_argument("--archive-key")
    parser.add_argument("--dependency-digest")
    parser.add_argument("--cache-state", choices=("hit", "miss"))
    parser.add_argument("--result", type=Path)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path("macos-profile-artifacts"),
    )
    args = parser.parse_args()
    if args.command not in {"commit-range", "selection"} and args.log is None:
        parser.error("--log is required for this command")
    return args


def main() -> None:
    args = parse_args()
    if args.command == "commit-range":
        before, after = os.environ.get("BEFORE"), os.environ.get("GITHUB_SHA")
        # A branch creation has no previous tip. Verify the push payload and
        # use the fetched main boundary only for our named validation branch.
        if (
            after
            and before == "0" * len(after)
            and os.environ.get("GITHUB_REF") == "refs/heads/codex/validate-v2"
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
        ):
            before, after = commit_policy.event_range(ROOT, dict(os.environ))
        if not before or not after or before == after:
            raise RuntimeError("commit-range requires distinct push boundaries")
        commit_policy.main(["check", before, after])
        return
    if args.command == "selection":
        python_process.run(
            python_process.pip_install_argv(
                "--no-deps",
                "--only-binary=:all:",
                "--constraint",
                "verified_tooling/requirements-quality.txt",
                "PyYAML",
            ),
            check=True,
            timeout=120,
        )
        from . import landing_source

        landing_source.main()
        return
    runner = TestRunner(args.log.resolve())
    if args.command in {"freebsd-stage", "freebsd-collect"}:
        if not args.guest_release:
            raise RuntimeError("missing guest release")
        host = FreeBSDHost(ROOT, runner.runner, args.guest_release)
        if args.command == "freebsd-stage":
            host.stage()
        else:
            if not args.archive_key or not args.dependency_digest:
                raise RuntimeError("missing staged guest identity")
            runner.verify_platform_ci_result(
                Path(f"freebsd-{args.guest_release}.result.json")
            )
            host.collect(args.archive_key, args.dependency_digest)
    elif args.command == "quality":
        runner.quality()
    elif args.command == "ci-tool-outputs":
        runner.ci_tool_outputs()
    elif args.command == "aarch64-musl":
        runner.aarch64_musl()
    elif args.command == "alpine-build":
        runner.alpine_build()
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
        if not args.guest_release or not args.cache_state:
            raise RuntimeError(
                "platform-ci-vm requires --guest-release and --cache-state"
            )
        if not sys.platform.startswith("freebsd"):
            FreeBSDHost(ROOT, runner.runner, args.guest_release).execute(
                args.cache_state == "hit"
            )
            return
        with guest_build(
            ROOT, runner.runner, args.guest_release, cache_hit=args.cache_state == "hit"
        ) as guest:
            runner.platform_environment.update(guest)
            if runner.platform_ci_vm(
                args.result,
                app_bin=args.app_bin,
                privileged_app_bin=args.privileged_app_bin,
            ):
                (ROOT.parent / "passed").touch(exist_ok=False)
    elif args.command == "platform-ci-result":
        if args.result is None:
            raise RuntimeError("platform-ci-result requires --result")
        runner.verify_platform_ci_result(args.result)
    elif args.command == "native":
        runner.native()
    elif args.command == "authority-audit":
        runner.authority_audit()
    elif args.command == "miri-boundaries":
        runner.miri_boundaries()
    elif args.command == "macos-profile":
        runner.macos_profile(
            cpu_policy=args.cpu_policy,
            target=args.target,
            evidence_root=args.evidence_dir,
        )
    else:
        runner.standalone_raw_reality()


if __name__ == "__main__":
    try:
        main()
    except CI_PHASE_FAILURES as error:
        for detail in exception_details(error):
            print(f"CI failure: {detail}", file=sys.stderr)
        raise SystemExit(exception_exit_code(error)) from None
