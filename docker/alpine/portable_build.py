"""Authoritative portable artifact build, staging, and ELF verification."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal, cast

from ci.pkthere_ci.build_environment import (
    sanitize_environment,
)
from ci.pkthere_ci.candidate_plan import (
    candidate_execution_is_claimed,
    candidate_plan_path,
    load_catalog,
    portable_build_catalog,
    require_isolated_candidate_root,
)
from ci.pkthere_ci.candidate_runtime import (
    PORTABLE_MANIFEST_NAME,
    runtime_executable_catalog,
    stage_runtime_sources,
    verified_git_tree_archive_bytes,
    verified_tooling_archive_bytes,
    verify_runtime_candidate,
)
from ci.pkthere_ci.cargo import cargo_executables
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.provenance import record_source_provenance, sha256_file
from ci.pkthere_ci.source_cache import (
    exclusive_target_cache_lock,
    prepare_source_aware_target_cache,
    target_cache_identity,
)
from ci.pkthere_ci.timing import (
    ARTIFACT_BUILD_TIMEOUT_SECONDS,
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    VERIFIER_TIMEOUT_SECONDS,
)

__all__ = ("sanitize_environment",)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STAGE = ROOT / ".artifacts/alpine"
X86_TARGET = "x86_64-unknown-linux-musl"
AARCH64_TARGET = "aarch64-unknown-linux-musl"
AARCH64_NATIVE_PLATFORM = "linux/arm64"
X86_NATIVE_PLATFORM = "linux/amd64"
X86_TARGET_DIR = ROOT / "target/portable-x86_64-musl"
AARCH64_CROSS_TARGET_DIR = ROOT / "target/cross-aarch64-musl"
AARCH64_NATIVE_TARGET_DIR = ROOT / "target/portable-aarch64-native-musl"
CROSS_IMAGE = (
    "ghcr.io/cross-rs/aarch64-unknown-linux-musl@"
    "sha256:53a761857a806b4f73b209a15bf71eacc38a82d5a02e05b166300c4794d7ad83"
)
NATIVE_CONTAINER_DOCKERFILE = ROOT / "docker/alpine/portable_builder.Dockerfile"
NATIVE_CONTAINER_MARKER = "PKTHERE_PORTABLE_NATIVE_CONTAINER"
NATIVE_CONTAINER_RUSTFLAGS = "-C target-feature=+crt-static -C target-cpu=generic"
# Two concurrent compiler jobs fit the four-GiB portable builder domain.
# This controlled setting overrides inherited host Cargo job counts.
PORTABLE_CARGO_BUILD_JOBS = "2"
Aarch64Backend = Literal["auto", "cross", "native-container"]
X86Backend = Literal["host", "native-container"]


def verify_static_elf(
    binary: Path,
    expected_machine: str,
    evidence_prefix: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> None:
    evidence_prefix.parent.mkdir(parents=True, exist_ok=True)
    file_result = _recorded_command(
        ["file", str(binary)],
        evidence_prefix.with_name(f"{evidence_prefix.name}-file"),
        runner=runner,
        environment=environment,
        timeout_seconds=VERIFIER_TIMEOUT_SECONDS,
    )
    header = _recorded_command(
        ["readelf", "-hW", str(binary)],
        evidence_prefix.with_name(f"{evidence_prefix.name}-elf-header"),
        runner=runner,
        environment=environment,
        timeout_seconds=VERIFIER_TIMEOUT_SECONDS,
    )
    program_headers = _recorded_command(
        ["readelf", "-lW", str(binary)],
        evidence_prefix.with_name(f"{evidence_prefix.name}-program-headers"),
        runner=runner,
        environment=environment,
        timeout_seconds=VERIFIER_TIMEOUT_SECONDS,
    )
    dynamic = _recorded_command(
        ["readelf", "-dW", str(binary)],
        evidence_prefix.with_name(f"{evidence_prefix.name}-dynamic"),
        runner=runner,
        environment=environment,
        timeout_seconds=VERIFIER_TIMEOUT_SECONDS,
    )

    machine_match = re.search(r"^\s*Machine:\s*(.+?)\s*$", header.stdout, re.MULTILINE)
    actual_machine = machine_match.group(1) if machine_match is not None else None
    if actual_machine != expected_machine:
        raise RuntimeError(
            f"expected ELF machine {expected_machine!r}, found {actual_machine!r}"
        )
    if re.search(r"(?:^|\s)INTERP(?:\s|$)", program_headers.stdout):
        raise RuntimeError("portable musl artifact contains a PT_INTERP entry")
    if "(NEEDED)" in dynamic.stdout:
        raise RuntimeError("portable musl artifact contains a DT_NEEDED dependency")
    if not re.search(r"statically linked|static-pie linked", file_result.stdout):
        raise RuntimeError(
            "file did not identify the portable musl artifact as static or static PIE"
        )


def build_x86_64(
    evidence_dir: Path,
    output: Path,
    *,
    runner: CommandRunner,
    source_environment: Mapping[str, str],
    backend: X86Backend = "host",
) -> None:
    environment = _portable_environment(source_environment, evidence_dir)
    inside_native_container = environment.get(NATIVE_CONTAINER_MARKER) == "1"
    if backend == "native-container" and not inside_native_container:
        _run_native_container(
            "x86_64",
            X86_NATIVE_PLATFORM,
            evidence_dir,
            output,
            runner=runner,
            environment=environment,
        )
        return
    toolchain: tuple[tuple[str, ...], ...]
    if inside_native_container and backend == "native-container":
        environment["RUSTFLAGS"] = NATIVE_CONTAINER_RUSTFLAGS
        environment["CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"] = "cc"
        _require_tools(("cargo", "rustc", "cc", "file", "readelf"), environment)
        toolchain = (
            ("rustc", "-vV"),
            ("cargo", "-V"),
            ("cc", "--version"),
        )
    else:
        _require_tools(("cargo", "rustc", "musl-gcc", "file", "readelf"), environment)
        toolchain = (
            ("rustc", "-vV"),
            ("cargo", "-V"),
            ("musl-gcc", "--version"),
        )
    environment["PKTHERE_TOOLCHAIN_IDENTITY"] = _record_toolchain(
        toolchain,
        evidence_dir,
        runner=runner,
        environment=environment,
    )
    _build_alpine_executables_with_cache(
        X86_TARGET,
        ("cargo",),
        evidence_dir,
        runner=runner,
        environment=environment,
        target_dir=X86_TARGET_DIR,
        validate_and_stage=lambda executables: _stage_alpine_executables(
            executables,
            output,
            expected_machine="Advanced Micro Devices X86-64",
            evidence_name="x86_64-musl",
            evidence_dir=evidence_dir,
            runner=runner,
            environment=environment,
        ),
    )


def _build_alpine_executables(
    target: str | None,
    cargo_command: Sequence[str],
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
    target_dir: Path | None = None,
    container_target_dir: Path | None = None,
) -> dict[str, Path]:
    common = ["--locked"]
    if target is not None:
        common.extend(("--target", target))
    if target_dir is not None:
        common.extend(("--target-dir", str(target_dir)))
    preserved_dir = evidence_dir / "staged-executables"
    preserved_dir.mkdir(parents=True, exist_ok=True)
    executables: dict[str, Path] = {}
    compiled: dict[tuple[tuple[str, ...], tuple[str, ...], str], Path] = {}
    for plan in portable_build_catalog(ROOT):
        mode = str(plan["cargo_mode"])
        package = str(plan["package"])
        target_flag = str(plan["target_flag"])
        target_name = plan.get("target_name")
        artifact_name = str(plan["artifact_name"])
        destination_name = str(plan["staged_executable"])
        if destination_name in executables:
            raise RuntimeError(
                f"duplicate portable executable destination {destination_name}"
            )
        arguments = [mode, *common]
        if mode == "build":
            arguments.append("--release")
        elif mode == "test":
            arguments.extend(("--profile", "release-debug"))
        else:
            raise RuntimeError(f"unsupported portable Cargo mode {mode}")
        features = plan["features"]
        if not isinstance(features, list) or not all(
            isinstance(feature, str) for feature in cast(list[object], features)
        ):
            raise TypeError("generated portable build feature set is malformed")
        if features:
            arguments.extend(("--features", ",".join(cast(list[str], features))))
        arguments.extend(("-p", package, target_flag))
        if target_name is not None:
            arguments.append(str(target_name))
        if mode == "test":
            arguments.append("--no-run")
        preserved = preserved_dir / destination_name
        invocation = (tuple(cargo_command), tuple(arguments), artifact_name)
        previous = compiled.get(invocation)
        if previous is None:
            built = cargo_executables(
                arguments,
                {artifact_name},
                root=ROOT,
                runner=runner,
                environment=environment,
                cargo_command=cargo_command,
                evidence_prefix=evidence_dir / f"cargo-{mode}-{destination_name}",
                container_target_dir=container_target_dir,
            )
            shutil.copy2(built[artifact_name], preserved)
            compiled[invocation] = preserved
        else:
            # A later feature/profile build may overwrite Cargo's artifact path.
            # Reuse the preserved first copy, only within this exact build call.
            shutil.copy2(previous, preserved)
        executables[destination_name] = preserved
    return executables


def _build_alpine_executables_with_cache(
    target: str | None,
    cargo_command: Sequence[str],
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
    target_dir: Path,
    validate_and_stage: Callable[[Mapping[str, Path]], None],
    container_target_dir: Path | None = None,
) -> None:
    with exclusive_target_cache_lock(
        target_dir / ".pkthere-source-cache.lock",
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
    ):
        generated_invocations = json.dumps(
            portable_build_catalog(ROOT), separators=(",", ":"), sort_keys=True
        )
        cache_identity = target_cache_identity(
            target,
            (*cargo_command, f"generated-portable-invocations={generated_invocations}"),
            environment,
        )
        cache_identity["target_dir"] = str(target_dir)
        state_path, current_inputs, refresh = prepare_source_aware_target_cache(
            ROOT,
            target_dir,
            cache_identity,
        )
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / "source-cache-refresh.json").write_text(
            json.dumps(
                {
                    **refresh,
                    "validation_state": "compile-cache-hint-unvalidated",
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        executables = _build_alpine_executables(
            target,
            cargo_command,
            evidence_dir,
            runner=runner,
            environment=environment,
            target_dir=target_dir,
            container_target_dir=container_target_dir,
        )
        validate_and_stage(executables)
        # Cargo objects remain reusable as an unvalidated compile hint. This
        # helper cannot publish a success record: complete candidate validation
        # and the final source recapture occur in the outer atomic publisher.
        del state_path, current_inputs


def _stage_alpine_executables(
    executables: Mapping[str, Path],
    output: Path,
    *,
    expected_machine: str,
    evidence_name: str,
    evidence_dir: Path,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> None:
    expected_runtime_executables = runtime_executable_catalog(ROOT)
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    if expected_runtime_executables != frozenset(executables):
        raise RuntimeError(
            "portable build outputs differ from the generated execution catalog"
        )
    for destination_name, source in sorted(executables.items()):
        if not source.is_absolute():
            source = ROOT / source
        destination = output / destination_name
        shutil.copy2(source, destination)
        destination.chmod(0o755)
        verify_static_elf(
            destination,
            expected_machine,
            evidence_dir / f"{evidence_name}-{destination_name}",
            runner=runner,
            environment=environment,
        )


def build_aarch64(
    evidence_dir: Path,
    output: Path,
    *,
    runner: CommandRunner,
    source_environment: Mapping[str, str],
    backend: Aarch64Backend = "cross",
) -> None:
    environment = _portable_environment(source_environment, evidence_dir)
    inside_native_container = environment.get(NATIVE_CONTAINER_MARKER) == "1"
    selected_backend = (
        "native-container"
        if inside_native_container and backend == "native-container"
        else _select_aarch64_backend(
            backend,
            evidence_dir,
            runner=runner,
            environment=environment,
        )
    )
    if selected_backend == "native-container":
        if inside_native_container:
            _build_aarch64_in_native_container(
                evidence_dir,
                output,
                runner=runner,
                environment=environment,
            )
        else:
            _run_native_container(
                "aarch64",
                AARCH64_NATIVE_PLATFORM,
                evidence_dir,
                output,
                runner=runner,
                environment=environment,
            )
        return

    _build_aarch64_with_cross(
        evidence_dir,
        output,
        runner=runner,
        environment=environment,
    )


def _select_aarch64_backend(
    requested: Aarch64Backend,
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> Literal["cross", "native-container"]:
    if requested == "cross":
        return "cross"

    architecture = _docker_server_architecture(
        evidence_dir,
        runner=runner,
        environment=environment,
    )
    native = architecture in {"aarch64", "arm64"}
    if requested == "native-container" and not native:
        raise RuntimeError(
            "native-container AArch64 builds require an AArch64 Docker server; "
            f"found {architecture!r}"
        )
    return "native-container" if native else "cross"


def _docker_server_architecture(
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> str:
    _require_tools(("docker",), environment)
    result = _recorded_command(
        ["docker", "version", "--format", "{{.Server.Arch}}"],
        evidence_dir / "docker-server-architecture",
        runner=runner,
        environment=environment,
        timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
    )
    architecture = result.stdout.strip().lower()
    if not architecture:
        raise RuntimeError("Docker did not report its server architecture")
    return architecture


def _build_aarch64_with_cross(
    evidence_dir: Path,
    output: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> None:
    build_environment = dict(environment)
    _require_tools(
        ("cargo", "cross", "docker", "file", "readelf", "rustc"), build_environment
    )
    _recorded_command(
        ["docker", "pull", CROSS_IMAGE],
        evidence_dir / "cross-image-pull",
        runner=runner,
        environment=build_environment,
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
    )
    build_environment["PKTHERE_TOOLCHAIN_IDENTITY"] = _record_toolchain(
        (
            ("rustc", "-vV"),
            ("cargo", "-V"),
            ("cross", "--version"),
            ("docker", "version"),
            (
                "docker",
                "image",
                "inspect",
                CROSS_IMAGE,
                "--format",
                "{{json .RepoDigests}}",
            ),
        ),
        evidence_dir,
        runner=runner,
        environment=build_environment,
    )
    _build_alpine_executables_with_cache(
        AARCH64_TARGET,
        ("cross",),
        evidence_dir,
        runner=runner,
        environment=build_environment,
        target_dir=AARCH64_CROSS_TARGET_DIR,
        container_target_dir=AARCH64_CROSS_TARGET_DIR,
        validate_and_stage=lambda executables: _stage_alpine_executables(
            executables,
            output,
            expected_machine="AArch64",
            evidence_name="aarch64-musl",
            evidence_dir=evidence_dir,
            runner=runner,
            environment=build_environment,
        ),
    )


def _run_native_container(
    architecture: str,
    platform_name: str,
    evidence_dir: Path,
    output: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> None:
    with tempfile.TemporaryDirectory(
        prefix=f"pkthere-{architecture}-native-"
    ) as temporary:
        export_root = Path(temporary)
        plan = candidate_plan_path(ROOT)
        plan_context = export_root / "candidate-plan-context"
        plan_context.mkdir()
        shutil.copy2(plan, plan_context / "candidate-plan.json")
        plan_identity = json.loads(plan.read_text(encoding="utf-8"))
        candidate_tree = str(plan_identity["candidate_tree"])
        object_format = str(plan_identity["object_format"])
        # Docker must consume the archived candidate, never a live checkout
        # filtered a second time by .dockerignore. In particular, ignored build
        # products cannot enter the context and tracked inputs cannot disappear.
        source_context = export_root / "candidate-source-context"
        source_context.mkdir()
        source_archive = source_context / "candidate-tree.tar"
        source_archive.write_bytes(
            verified_git_tree_archive_bytes(
                plan.parent / "candidate-tree.tar",
                candidate_tree,
                object_format,
                candidate_root=ROOT,
            )
        )
        (source_context / "verified-tooling.tar").write_bytes(
            verified_tooling_archive_bytes(ROOT, candidate_tree)
        )
        dockerfile_name = NATIVE_CONTAINER_DOCKERFILE.relative_to(ROOT)
        with tarfile.open(source_archive) as archive:
            member = archive.getmember(dockerfile_name.as_posix())
            if not member.isfile():
                raise RuntimeError("candidate portable builder is not a regular file")
            stream = archive.extractfile(member)
            if stream is None:
                raise RuntimeError("candidate archive has no portable builder bytes")
            with stream:
                (source_context / "Dockerfile").write_bytes(stream.read())
        _recorded_command(
            [
                "docker",
                "buildx",
                "build",
                "--progress=plain",
                "--platform",
                platform_name,
                "--build-context",
                f"pkthere_candidate_plan={plan_context}",
                "--build-arg",
                f"PKTHERE_IMPORTED_CANDIDATE_TREE={candidate_tree}",
                "--build-arg",
                f"PKTHERE_IMPORTED_GIT_OBJECT_FORMAT={object_format}",
                "--build-arg",
                f"PORTABLE_ARCHITECTURE={architecture}",
                "--file",
                str(source_context / "Dockerfile"),
                "--target",
                "export",
                "--output",
                f"type=local,dest={export_root}",
                str(source_context),
            ],
            evidence_dir / "native-container-build",
            runner=runner,
            environment=environment,
            timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
        )
        exported_artifacts = export_root / "alpine"
        exported_evidence = export_root / "evidence"
        if not exported_artifacts.is_dir() or not exported_evidence.is_dir():
            raise RuntimeError(
                f"native {architecture} container did not export Alpine artifacts and evidence"
            )
        _replace_directory(exported_artifacts, output)
        shutil.copytree(exported_evidence, evidence_dir, dirs_exist_ok=True)


def _build_aarch64_in_native_container(
    evidence_dir: Path,
    output: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> None:
    machine = platform.machine().lower()
    if platform.system() != "Linux" or machine not in {"aarch64", "arm64"}:
        raise RuntimeError(
            "native-container inner build requires AArch64 Linux; "
            f"found {platform.system()} {machine}"
        )
    native_environment = dict(environment)
    native_environment["RUSTFLAGS"] = NATIVE_CONTAINER_RUSTFLAGS
    native_environment["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"] = "cc"
    _require_tools(
        ("cargo", "cc", "file", "readelf", "rustc"),
        native_environment,
    )
    native_environment["PKTHERE_TOOLCHAIN_IDENTITY"] = _record_toolchain(
        (
            ("rustc", "-vV"),
            ("cargo", "-V"),
            ("cc", "--version"),
        ),
        evidence_dir,
        runner=runner,
        environment=native_environment,
    )
    _build_alpine_executables_with_cache(
        AARCH64_TARGET,
        ("cargo",),
        evidence_dir,
        runner=runner,
        environment=native_environment,
        target_dir=AARCH64_NATIVE_TARGET_DIR,
        validate_and_stage=lambda executables: _stage_alpine_executables(
            executables,
            output,
            expected_machine="AArch64",
            evidence_name="aarch64-native-musl",
            evidence_dir=evidence_dir,
            runner=runner,
            environment=native_environment,
        ),
    )


def _replace_directory(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    token = f"{os.getpid()}-{uuid.uuid4().hex}"
    staging = destination.parent / f".{destination.name}.staging-{token}"
    backup = destination.parent / f".{destination.name}.backup-{token}"
    lock_path = destination.parent / f".{destination.name}.publish.lock"
    shutil.copytree(source, staging)
    try:
        with exclusive_target_cache_lock(lock_path, DOCKER_CONTROL_TIMEOUT_SECONDS):
            if destination.exists():
                os.replace(destination, backup)
            try:
                os.replace(staging, destination)
            except BaseException:
                if backup.exists() and not destination.exists():
                    try:
                        os.replace(backup, destination)
                    except OSError as error:
                        raise RuntimeError(
                            "candidate publication rollback failed; "
                            f"the previous candidate is retained at {backup}"
                        ) from error
                raise
            if backup.exists():
                shutil.rmtree(backup)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
        # A failed rollback must retain the only copy of the previous stage.
        # Backups are removed above only after successful publication.


def _validate_complete_candidate(stage: Path, *, require_manifest: bool) -> None:
    expected = runtime_executable_catalog(ROOT)
    missing = sorted(name for name in expected if not (stage / name).is_file())
    if missing:
        raise RuntimeError(
            "portable candidate stage is incomplete; missing executables: "
            + ", ".join(missing)
        )
    if not require_manifest:
        return
    manifest = stage / PORTABLE_MANIFEST_NAME
    runtime_root = stage / "runtime-source"
    if not manifest.is_file() or not runtime_root.is_dir():
        raise RuntimeError(
            "portable candidate stage lacks its manifest or runtime source closure"
        )
    verify_runtime_candidate(manifest, stage, runtime_root)


def _construct_and_publish_candidate(
    canonical: Path,
    archive: Path | None,
    constructor: Callable[[Path], None],
    *,
    require_manifest: bool,
) -> None:
    canonical.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=f".{canonical.name}.candidate-", dir=canonical.parent
    ) as temporary:
        private_stage = Path(temporary) / canonical.name
        constructor(private_stage)
        _validate_complete_candidate(private_stage, require_manifest=require_manifest)
        _replace_directory(private_stage, canonical)
    if archive is not None and archive != canonical:
        _replace_directory(canonical, archive)


def _portable_environment(
    source: Mapping[str, str], evidence_dir: Path
) -> dict[str, str]:
    environment, removed = sanitize_environment(source)
    environment["CARGO_BUILD_JOBS"] = PORTABLE_CARGO_BUILD_JOBS
    evidence_dir.mkdir(parents=True, exist_ok=True)
    rendered = "".join(f"portable build: cleared {name}\n" for name in removed)
    rendered += f"portable build: set CARGO_BUILD_JOBS={PORTABLE_CARGO_BUILD_JOBS}\n"
    (evidence_dir / "sanitized-environment.txt").write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return environment


def _require_tools(tools: Sequence[str], environment: Mapping[str, str]) -> None:
    path = environment.get("PATH")
    for tool in tools:
        if shutil.which(tool, path=path) is None:
            raise RuntimeError(f"portable build requires {tool!r} in PATH")


def _record_toolchain(
    commands: Sequence[Sequence[str]],
    evidence_dir: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
) -> str:
    output: list[str] = []
    for index, command in enumerate(commands):
        result = _recorded_command(
            command,
            evidence_dir / f"toolchain-{index}",
            runner=runner,
            environment=environment,
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        output.extend((result.stdout, result.stderr))
    path = evidence_dir / "toolchain.txt"
    path.write_text("".join(output), encoding="utf-8")
    return sha256_file(path)


def _recorded_command(
    command: Sequence[str],
    evidence_prefix: Path,
    *,
    runner: CommandRunner,
    environment: Mapping[str, str],
    timeout_seconds: float,
) -> CommandResult:
    completed = runner.run(
        command,
        timeout_seconds=timeout_seconds,
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
    )
    evidence_prefix.parent.mkdir(parents=True, exist_ok=True)
    evidence_prefix.with_suffix(".out").write_text(completed.stdout, encoding="utf-8")
    evidence_prefix.with_suffix(".err").write_text(completed.stderr, encoding="utf-8")
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    if completed.returncode != 0:
        raise subprocess.CalledProcessError(
            completed.returncode,
            completed.argv,
            output=completed.stdout,
            stderr=completed.stderr,
        )
    return completed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="architecture", required=True)
    x86 = subparsers.add_parser("x86_64")
    x86.add_argument("--evidence-dir", type=Path, required=True)
    x86.add_argument(
        "--archive-output",
        dest="archive_output",
        type=Path,
        help="optional post-publication copy; never used as the runtime image input",
    )
    x86.add_argument("--require-clean-source", action="store_true")
    x86.add_argument(
        "--backend",
        choices=("host", "native-container"),
        default="host",
    )
    arm = subparsers.add_parser("aarch64")
    arm.add_argument("--evidence-dir", type=Path, required=True)
    arm.add_argument(
        "--archive-output",
        dest="archive_output",
        type=Path,
        help="optional post-publication copy; never used as the runtime image input",
    )
    arm.add_argument("--require-clean-source", action="store_true")
    arm.add_argument(
        "--backend",
        choices=("auto", "cross", "native-container"),
        default="auto",
    )
    return parser.parse_args()


def _execute_from_candidate(
    args: argparse.Namespace,
    runner: CommandRunner,
    evidence_dir: Path,
    archive: Path | None,
) -> None:
    """Build from the captured tree, then publish only after checkout recapture."""
    plan_path = candidate_plan_path(ROOT).resolve()
    plan = load_catalog(plan_path)
    tree = plan.get("candidate_tree")
    if not isinstance(tree, str) or not tree:
        raise RuntimeError("candidate plan has no Git tree")
    command = (
        "cargo",
        "run",
        "--locked",
        "--quiet",
        "-p",
        "pkthere-repository-policy",
        "--",
        "candidate",
        "execution-root",
        "--tree",
        tree,
        str(ROOT),
    )

    def execution_root() -> Path:
        result = runner.run(
            command,
            cwd=ROOT,
            timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
            capture_output=True,
        )
        lines = result.stdout.splitlines()
        if len(lines) != 1 or not lines[0]:
            raise RuntimeError("candidate execution root is ambiguous")
        return Path(lines[0]).resolve()

    isolated = execution_root()
    environment = dict(os.environ)
    environment["PKTHERE_CANDIDATE_PLAN"] = str(plan_path)
    child: tuple[str, ...] = (
        sys.executable,
        "-B",
        "-m",
        "docker.alpine.portable_build",
        args.architecture,
        "--backend",
        args.backend,
        "--evidence-dir",
        str(evidence_dir),
    )
    if args.require_clean_source:
        child += ("--require-clean-source",)
    runner.run(
        child,
        cwd=isolated,
        env=environment,
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
    )
    if execution_root() != isolated:
        raise RuntimeError("candidate execution root changed before publication")
    staged = isolated / ".artifacts/alpine"
    identity = verify_runtime_candidate(
        staged / PORTABLE_MANIFEST_NAME, staged, staged / "runtime-source"
    )
    if (
        identity.get("candidate_tree") != tree
        or (staged / "candidate-plan.json").read_bytes() != plan_path.read_bytes()
    ):
        raise RuntimeError("portable output is not bound to the captured candidate")
    _replace_directory(staged, DEFAULT_STAGE.resolve())
    if archive is not None and archive != DEFAULT_STAGE.resolve():
        _replace_directory(DEFAULT_STAGE.resolve(), archive)
    if execution_root() != isolated:
        raise RuntimeError("candidate execution root changed during publication")


def main() -> None:
    args = parse_args()
    runner = CommandRunner()
    evidence_dir = args.evidence_dir.resolve()
    canonical = DEFAULT_STAGE.resolve()
    archive = args.archive_output.resolve() if args.archive_output is not None else None
    if (
        not candidate_execution_is_claimed()
        and os.environ.get(NATIVE_CONTAINER_MARKER) != "1"
    ):
        _execute_from_candidate(args, runner, evidence_dir, archive)
        return
    source_evidence: dict[str, object] = {}
    # Provenance is mandatory for every portable build, not an opt-in CLI
    # promise. Recording an archive while compiling ROOT would otherwise let a
    # dirty checkout manufacture artifacts attributed to different source bytes.
    require_isolated_candidate_root(ROOT)
    if os.environ.get(NATIVE_CONTAINER_MARKER) != "1":
        source_evidence = record_source_provenance(
            ROOT,
            evidence_dir,
            runner=runner,
            environment=os.environ,
        )
    target = X86_TARGET if args.architecture == "x86_64" else AARCH64_TARGET
    builder = args.backend

    def construct(private_stage: Path) -> None:
        if args.architecture == "x86_64":
            build_x86_64(
                evidence_dir,
                private_stage,
                runner=runner,
                source_environment=os.environ,
                backend=args.backend,
            )
        else:
            build_aarch64(
                evidence_dir,
                private_stage,
                runner=runner,
                source_environment=os.environ,
                backend=args.backend,
            )
        # Reject mutation before publishing any output from this build. The
        # imported container plan is bound by the outer isolated build context;
        # the outer invocation recaptures that context here as well.
        require_isolated_candidate_root(ROOT)
        if source_evidence:
            candidate_plan = candidate_plan_path(ROOT)
            staged_candidate_plan = private_stage / "candidate-plan.json"
            shutil.copy2(candidate_plan, staged_candidate_plan)
            artifact_evidence = {
                name: sha256_file(private_stage / name)
                for name in sorted(runtime_executable_catalog(ROOT))
            }
            runtime_archive_sha256, runtime_tree = stage_runtime_sources(
                ROOT, private_stage
            )
            manifest = {
                **source_evidence,
                "artifact_sha256": artifact_evidence,
                "candidate_plan_sha256": sha256_file(staged_candidate_plan),
                "builder_identity": {
                    "backend": builder,
                    "cache_identity_sha256": sha256_file(
                        evidence_dir / "source-cache-refresh.json"
                    ),
                    "cross_image": CROSS_IMAGE if builder == "cross" else None,
                    "portable_builder_dockerfile_sha256": sha256_file(
                        NATIVE_CONTAINER_DOCKERFILE
                    ),
                    "toolchain_sha256": sha256_file(evidence_dir / "toolchain.txt"),
                },
                "target_triple": target,
                "runtime_archive_sha256": runtime_archive_sha256,
                "runtime_tree": runtime_tree,
            }
            rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            (evidence_dir / PORTABLE_MANIFEST_NAME).write_text(
                rendered, encoding="utf-8"
            )
            (private_stage / PORTABLE_MANIFEST_NAME).write_text(
                rendered, encoding="utf-8"
            )

    _construct_and_publish_candidate(
        canonical,
        archive,
        construct,
        require_manifest=bool(source_evidence),
    )


if __name__ == "__main__":
    main()
