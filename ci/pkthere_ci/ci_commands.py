"""Canonical command plans for all repository CI profiles."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ci.pkthere_ci.timing import ARTIFACT_BUILD_TIMEOUT_SECONDS, load_ci_tool_versions
from verified_tooling.process.python_process import python_argv

WORKSPACE_TARGETS = ("--workspace", "--lib", "--bins", "--tests")
WORKSPACE_CHECK_COMMAND = (
    "cargo",
    "check",
    "--locked",
    "--workspace",
    "--all-targets",
)
AUTHORITY_PROFILE_NAME = "release-debug"
AUTHORITY_PROFILE = ("--profile", AUTHORITY_PROFILE_NAME, "-p", "pkthere")
AUTHORITY_FEATURE = ("--features", "authority-audit")
REPOSITORY_POLICY_FEATURE = ("--features", "repository-policy-tests")
QUALITY_VENV_DIRECTORY = ".artifacts/quality-tools"


@dataclass(frozen=True)
class CommandSpec:
    label: str
    arguments: tuple[str, ...]
    timeout_seconds: float = ARTIFACT_BUILD_TIMEOUT_SECONDS


@dataclass(frozen=True)
class QualityInventory:
    python: tuple[str, ...]
    toml: tuple[str, ...]
    shell: tuple[str, ...]
    benchmarks: tuple[tuple[str, str], ...] = ()


def workspace_test_command(
    *, list_only: bool = False, excluded_tests: Iterable[str] = ()
) -> tuple[str, ...]:
    skip_arguments = tuple(
        argument
        for test_name in sorted(set(excluded_tests))
        for argument in ("--skip", test_name)
    )
    test_arguments = (
        ("--list",) if list_only else ("--exact", "--nocapture", *skip_arguments)
    )
    return (
        "cargo",
        "test",
        "--locked",
        "--no-fail-fast",
        *WORKSPACE_TARGETS,
        "--",
        *test_arguments,
    )


def msrv_commands() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            "Check locked workspace at MSRV",
            WORKSPACE_CHECK_COMMAND,
        ),
        CommandSpec(
            "Compile locked workspace tests at MSRV",
            ("cargo", "test", "--locked", "--workspace", "--no-run"),
        ),
    )


def miri_setup_commands(root: Path) -> tuple[CommandSpec, ...]:
    toolchain = load_ci_tool_versions(root).miri_toolchain
    return (
        CommandSpec(
            "Install pinned Miri component",
            ("rustup", "component", "add", "miri", "--toolchain", toolchain),
        ),
        CommandSpec(
            "Prepare Miri",
            ("cargo", f"+{toolchain}", "miri", "setup"),
        ),
    )


def aarch64_musl_commands(root: Path) -> tuple[CommandSpec, ...]:
    tools = load_ci_tool_versions(root)
    return (
        CommandSpec(
            "Install pinned cross",
            (
                "cargo",
                "install",
                "cross",
                "--git",
                "https://github.com/cross-rs/cross",
                "--rev",
                tools.cross_revision,
                "--locked",
            ),
        ),
        CommandSpec(
            "Build and inspect native-preferred AArch64 musl artifact",
            (
                *python_argv("source", "-m", "docker.alpine.portable_build"),
                "aarch64",
                "--backend",
                "auto",
                "--require-clean-source",
                "--evidence-dir",
                "cross-artifacts",
                "--archive-output",
                "cross-artifacts/alpine",
            ),
        ),
    )


def alpine_build_commands() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            "Refresh package metadata for musl tools",
            ("sudo", "apt-get", "update"),
        ),
        CommandSpec(
            "Install musl linker",
            ("sudo", "apt-get", "install", "--yes", "musl-tools"),
        ),
        CommandSpec(
            "Build exact Alpine executables",
            (
                *python_argv("source", "-m", "docker.alpine.portable_build"),
                "x86_64",
                "--require-clean-source",
                "--evidence-dir",
                "docker-artifacts",
            ),
        ),
    )


def alpine_runtime_commands() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            "Run privileged Alpine profiles",
            (
                *python_argv("source", "-m", "docker.alpine.ci"),
                "all",
                "--artifact-dir",
                ".artifacts/alpine",
            ),
        ),
    )


def authority_build_arguments(*, tests: bool) -> tuple[str, ...]:
    operation = "test" if tests else "build"
    target = ("--bin", "pkthere", "--no-run") if tests else ("--bin", "pkthere")
    return (
        operation,
        "--locked",
        *AUTHORITY_PROFILE,
        *AUTHORITY_FEATURE,
        *target,
    )


def authority_evidence_build_arguments(
    package: str, target_flag: str, target_name: str | None
) -> tuple[str, ...]:
    target = (target_flag, target_name) if target_name is not None else (target_flag,)
    feature = AUTHORITY_FEATURE if package == "pkthere" else ()
    return (
        "test",
        "--locked",
        "--profile",
        AUTHORITY_PROFILE_NAME,
        "-p",
        package,
        *feature,
        *target,
        "--no-run",
    )


def quality_commands(
    root: Path, inventory: QualityInventory
) -> tuple[CommandSpec, ...]:
    tools = load_ci_tool_versions(root)
    quality_python = _quality_venv_python(root)
    isolated = python_argv("isolated", "-m", executable=quality_python)
    strict = (
        "-D",
        "warnings",
        "-D",
        "clippy::unwrap_used",
        "-D",
        "clippy::expect_used",
        "-D",
        "clippy::panic",
        "-D",
        "clippy::unreachable",
        "-D",
        "clippy::todo",
        "-D",
        "clippy::unimplemented",
        "-D",
        "clippy::large_enum_variant",
    )
    commands = [
        CommandSpec(
            "Check Rust formatting", ("cargo", "fmt", "--all", "--", "--check")
        ),
        CommandSpec(
            "Check Rust workspace",
            WORKSPACE_CHECK_COMMAND,
        ),
        CommandSpec(
            "Check Rust lints",
            (
                "cargo",
                "clippy",
                "--locked",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ),
        ),
    ]
    for package, target in (
        ("pkthere", ("--bin", "pkthere")),
        ("pkthere-socket-policy", ("--lib",)),
        ("pkthere-wire", ("--lib",)),
    ):
        commands.append(
            CommandSpec(
                f"Deny production panic surfaces in {package}",
                (
                    "cargo",
                    "clippy",
                    "--locked",
                    "-p",
                    package,
                    *target,
                    "--all-features",
                    "--no-deps",
                    "--",
                    *strict,
                ),
            )
        )
    commands.extend(
        (
            CommandSpec(
                "Check Python formatting",
                (
                    *isolated,
                    "ruff",
                    "format",
                    "--check",
                    *inventory.python,
                ),
            ),
            CommandSpec(
                "Check Python lint",
                (
                    *isolated,
                    "ruff",
                    "check",
                    *inventory.python,
                ),
            ),
            CommandSpec(
                "Check Python types",
                tuple(
                    python_argv(
                        "isolated", "-m", "mypy", "--strict", executable=quality_python
                    )
                ),
            ),
            CommandSpec(
                "Check TOML formatting",
                ("taplo", "fmt", "--check", *inventory.toml),
            ),
            CommandSpec("Validate TOML", ("taplo", "check", *inventory.toml)),
            CommandSpec(
                "Check YAML formatting",
                (
                    "npx",
                    "--yes",
                    f"prettier@{tools.prettier}",
                    "--check",
                    "**/*.{yml,yaml}",
                ),
            ),
            *(
                (
                    CommandSpec(
                        "Check shell scripts",
                        (
                            "docker",
                            "run",
                            "--rm",
                            "-v",
                            f"{root}:/work",
                            "-w",
                            "/work",
                            tools.shellcheck_image,
                            "-x",
                            *inventory.shell,
                        ),
                    ),
                    CommandSpec(
                        "Check shell formatting",
                        (
                            "docker",
                            "run",
                            "--rm",
                            "-v",
                            f"{root}:/work",
                            "-w",
                            "/work",
                            tools.shfmt_image,
                            "-d",
                            "-ci",
                            *inventory.shell,
                        ),
                    ),
                )
                if inventory.shell
                else ()
            ),
            CommandSpec(
                "Enforce complete repository policy",
                (
                    "cargo",
                    "test",
                    "--locked",
                    *REPOSITORY_POLICY_FEATURE,
                    "--test",
                    "policy",
                    "--",
                    "--nocapture",
                ),
            ),
            CommandSpec(
                "Check workflow YAML style",
                (
                    *isolated,
                    "yamllint",
                    "-d",
                    "{extends: default, rules: {line-length: disable, truthy: disable, document-start: disable}}",
                    ".github/workflows",
                ),
            ),
            CommandSpec(
                "Validate GitHub Actions semantics",
                (
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{root}:/repo",
                    "-w",
                    "/repo",
                    tools.actionlint_image,
                    "-color",
                ),
            ),
            CommandSpec(
                "Run Python unit tests",
                (
                    *python_argv(
                        "isolated", "-m", "pytest", "-v", executable=quality_python
                    ),
                ),
            ),
        )
    )
    commands.extend(
        CommandSpec(
            f"Compile benchmark without running it: {package}::{target}",
            (
                "cargo",
                "bench",
                "--locked",
                "-p",
                package,
                "--bench",
                target,
                "--all-features",
                "--no-run",
            ),
        )
        for package, target in inventory.benchmarks
    )
    return tuple(commands)


def quality_bootstrap_commands(root: Path) -> tuple[CommandSpec, ...]:
    tools = load_ci_tool_versions(root)
    quality_python = _quality_venv_python(root)
    return (
        CommandSpec(
            "Create isolated Python quality environment",
            (*python_argv("isolated", "-m", "venv", str(_quality_venv_root(root))),),
        ),
        CommandSpec(
            "Install pinned Python check runner",
            (
                *python_argv(
                    "isolated", "-m", "pip", "install", executable=quality_python
                ),
                "--no-compile",
                "--disable-pip-version-check",
                f"ruff=={tools.ruff}",
                f"yamllint=={tools.yamllint}",
                f"mypy=={tools.mypy}",
                f"pytest=={tools.pytest}",
            ),
        ),
        CommandSpec(
            "Install pinned TOML formatter and validator",
            (
                "cargo",
                "install",
                "taplo-cli",
                "--version",
                tools.taplo_cli,
                "--locked",
            ),
        ),
    )


def _quality_venv_python(root: Path) -> str:
    executable = "python.exe" if sys.platform == "win32" else "python"
    directory = "Scripts" if sys.platform == "win32" else "bin"
    return str(_quality_venv_root(root) / directory / executable)


def _quality_venv_root(root: Path) -> Path:
    configured = os.environ.get("PKTHERE_QUALITY_VENV")
    return Path(configured) if configured is not None else root / QUALITY_VENV_DIRECTORY
