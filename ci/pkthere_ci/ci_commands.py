"""Canonical command plans for all repository CI profiles."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from verified_tooling.ci_plan.workspace import cargo_harness, verify_binary
from verified_tooling.process import python_process

from .ci_tool_versions import load_ci_tool_versions
from .command_runner import CommandResult
from .test_manifest import NATIVE_AUTHORITY_STRESS_TESTS
from .timing import ARTIFACT_BUILD_TIMEOUT_SECONDS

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


@dataclass(frozen=True)
class CommandSpec:
    label: str
    arguments: tuple[str, ...]
    timeout_seconds: float = ARTIFACT_BUILD_TIMEOUT_SECONDS
    exact_test: tuple[str, str] | None = None

    def verify_execution(self, result: CommandResult) -> None:
        if self.exact_test is None:
            return
        source, case = self.exact_test
        output = cargo_harness(result.stdout, result.stderr, result.returncode)
        header = output.partition("\n")[0].lstrip().replace("\\", "/")
        if not header.startswith(f"Running {source} ("):
            raise ValueError(f"unexpected Cargo harness for {case}")
        verify_binary(result.stdout, result.returncode, frozenset({case}))

    @classmethod
    def integration_test(
        cls,
        label: str,
        prefix: tuple[str, ...],
        target: str,
        case: str,
        *,
        ignored: bool = False,
    ) -> CommandSpec:
        # The two selected integration targets use Cargo's tests/<target>.rs convention.
        flags = ("--ignored",) if ignored else ()
        return cls(
            label,
            (*prefix, "--color=never", "--test", target, "--", case, "--exact", *flags),
            exact_test=(f"tests/{target}.rs", case),
        )


@dataclass(frozen=True)
class QualityInventory:
    rust: tuple[str, ...]
    python: tuple[str, ...]
    toml: tuple[str, ...]
    yaml: tuple[str, ...]
    shell: tuple[str, ...]

    @classmethod
    def from_paths(cls, paths: tuple[str, ...]) -> QualityInventory:
        """Partition one Git result while preserving the order of each tool's inputs."""

        def select(
            label: str, *extensions: str, optional: bool = False
        ) -> tuple[str, ...]:
            files = tuple(path for path in paths if path.endswith(extensions))
            if not files and not optional:
                raise RuntimeError(f"candidate {label} inventory is empty")
            if len(set(files)) != len(files):
                raise RuntimeError(f"duplicate candidate {label} input")
            return files

        return cls(
            rust=select("Rust", ".rs"),
            python=select("Python", ".py", ".pyi"),
            toml=select("TOML", ".toml"),
            yaml=select("YAML", ".yml", ".yaml"),
            shell=select(
                "shell", ".sh", ".bash", ".dash", ".ksh", ".zsh", optional=True
            ),
        )


def workspace_test_command(*, list_only: bool = False) -> tuple[str, ...]:
    test_arguments = ("--list",) if list_only else ("--nocapture",)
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
        CommandSpec("Test locked workspace at MSRV", workspace_test_command()),
    )


def miri_setup_commands(root: Path) -> tuple[CommandSpec, ...]:
    toolchain = load_ci_tool_versions(root).miri_toolchain
    return (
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
            "Build and inspect AArch64 musl artifact",
            (
                sys.executable,
                "-m",
                "docker.alpine.portable_build",
                "aarch64",
                "--backend",
                "cross",
                "--require-clean-source",
                "--evidence-dir",
                "cross-artifacts",
                "--output",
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
                sys.executable,
                "-m",
                "docker.alpine.portable_build",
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
                sys.executable,
                "-m",
                "docker.alpine.ci",
                "all",
                "--artifact-dir",
                "docker-artifacts",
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


def authority_stress_build_arguments() -> tuple[str, ...]:
    return (
        "test",
        "--locked",
        *AUTHORITY_PROFILE,
        *AUTHORITY_FEATURE,
        "--test",
        "stress",
        "--no-run",
    )


def authority_test_command() -> tuple[str, ...]:
    return (
        "cargo",
        "test",
        "--color=never",
        "--locked",
        *AUTHORITY_PROFILE,
        *AUTHORITY_FEATURE,
        "--bin",
        "pkthere",
        "--",
        "--format",
        "pretty",
    )


def release_stress_commands() -> tuple[CommandSpec, ...]:
    (owner,) = NATIVE_AUTHORITY_STRESS_TESTS
    if owner.target_flag != "--test" or not owner.target_name or not owner.ignored:
        raise ValueError(
            "release stress requires an explicit ignored integration owner"
        )
    return (
        CommandSpec(
            "Build release authority stress target",
            ("cargo", *authority_stress_build_arguments()),
        ),
        CommandSpec.integration_test(
            "Execute release authority stress owner",
            ("cargo", "test", "--locked", *AUTHORITY_PROFILE, *AUTHORITY_FEATURE),
            owner.target_name,
            owner.test_name,
            ignored=owner.ignored,
        ),
    )


def quality_commands(
    root: Path, inventory: QualityInventory, *, python: str
) -> tuple[CommandSpec, ...]:
    tools = load_ci_tool_versions(root)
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
    )
    commands = [
        CommandSpec(
            "Check Rust formatting", ("cargo", "fmt", "--all", "--", "--check")
        ),
        CommandSpec(
            "Check tracked Rust formatting inventory",
            ("rustfmt", "--check", "--edition", "2024", *inventory.rust),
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
                    "--",
                    *strict,
                ),
            )
        )
    if inventory.shell:
        commands.extend(
            (
                CommandSpec(
                    "Check shell scripts", ("shellcheck", "-x", *inventory.shell)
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
        )
    commands.extend(
        (
            CommandSpec(
                "Check Python with pinned shared quality tools",
                (
                    python,
                    "-B",
                    "-m",
                    "ci.pkthere_ci.python_quality",
                    *inventory.python,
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
                    "--",
                    *inventory.yaml,
                ),
            ),
            CommandSpec.integration_test(
                "Enforce repository-wide source layout",
                ("cargo", "test", "--locked"),
                "policy",
                "source_layout_policy_engine_is_self_consistent",
            ),
            CommandSpec(
                "Check workflow YAML style",
                (
                    python,
                    "-B",
                    "-m",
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
            *(
                CommandSpec(
                    f"Run {directory} unit tests",
                    (python, "-B", "-m", "unittest", "discover", "-s", directory, "-v"),
                )
                for directory in ("ci/tests", "docker/alpine/tests")
            ),
            CommandSpec(
                "Compile benchmarks without running them",
                ("cargo", "bench", "--locked", "--workspace", "--no-run"),
            ),
        )
    )
    return tuple(commands)


def quality_yaml_install(root: Path, python: str) -> list[str]:
    return python_process.pip_install_argv(
        "--no-cache-dir",
        f"yamllint=={load_ci_tool_versions(root).yamllint}",
        executable=python,
    )


def quality_bootstrap_commands(root: Path) -> tuple[CommandSpec, ...]:
    tools = load_ci_tool_versions(root)
    return (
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
