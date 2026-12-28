"""Portable artifact plan tests."""

from __future__ import annotations

import io
import json
import os
import platform
import shutil
import tarfile
import tempfile
from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from ci.pkthere_ci import __main__ as ci_entrypoint
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.source_cache import (
    commit_source_aware_target_cache,
    exclusive_target_cache_lock,
    prepare_source_aware_target_cache,
    target_cache_identity,
)
from docker.alpine import portable_build
from docker.alpine.portable_build import (
    AARCH64_TARGET,
    NATIVE_CONTAINER_MARKER,
    PORTABLE_CARGO_BUILD_JOBS,
    X86_TARGET,
    _build_alpine_executables,
    _construct_and_publish_candidate,
    _replace_directory,
    _select_aarch64_backend,
    build_aarch64,
    build_x86_64,
    sanitize_environment,
    verify_static_elf,
)


@pytest.fixture
def synthetic_build_catalog(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[dict[str, object], ...]:
    """Exercise orchestration, not source discovery, with renamed target facts.

    Real candidate/module/catalog parity has its own Git fixtures. A mocked
    compiler test must not invoke Cargo metadata or capture the live checkout.
    """
    rows: tuple[dict[str, object], ...] = tuple(
        {
            "cargo_mode": mode,
            "package": "fixture-package",
            "target_flag": "--bin",
            "target_name": f"renamed-{mode}",
            "artifact_name": f"renamed-{mode}",
            "staged_executable": f"staged-{mode}",
            "features": [],
        }
        for mode in ("build", "test")
    )
    destinations = frozenset(str(row["staged_executable"]) for row in rows)
    monkeypatch.setattr(
        portable_build, "portable_build_catalog", Mock(return_value=rows)
    )
    monkeypatch.setattr(
        portable_build, "runtime_executable_catalog", Mock(return_value=destinations)
    )
    return rows


def catalog_build_outputs(rows: tuple[dict[str, object], ...]) -> dict[str, Path]:
    return {
        str(row["staged_executable"]): Path(f"/artifacts/{row['staged_executable']}")
        for row in rows
    }


def test_portable_aliases_share_only_exact_invocation_local_builds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base: dict[str, object] = {
        "cargo_mode": "test",
        "package": "renamed-package",
        "target_flag": "--bin",
        "target_name": "renamed-runtime",
        "artifact_name": "renamed-runtime",
        "staged_executable": "first-owner",
        "features": [],
    }
    rows = (
        base,
        {**base, "staged_executable": "feature-owner", "features": ["extra"]},
        {**base, "staged_executable": "second-owner"},
    )
    monkeypatch.setattr(
        portable_build, "portable_build_catalog", Mock(return_value=rows)
    )
    cargo_output = tmp_path / "cargo-output"

    def compile_artifact(
        arguments: list[str], names: set[str], **_kwargs: object
    ) -> dict[str, Path]:
        cargo_output.write_bytes(b"feature" if "--features" in arguments else b"base")
        return {name: cargo_output for name in names}

    compiler = Mock(side_effect=compile_artifact)
    monkeypatch.setattr(portable_build, "cargo_executables", compiler)
    for run in range(2):
        outputs = _build_alpine_executables(
            AARCH64_TARGET,
            ("cargo",),
            tmp_path / str(run),
            runner=Mock(spec=CommandRunner),
            environment={"PATH": "/tools"},
        )
        assert {name: path.read_bytes() for name, path in outputs.items()} == {
            "first-owner": b"base",
            "feature-owner": b"feature",
            "second-owner": b"base",
        }
        assert compiler.call_count == 2 * (run + 1)


def test_portable_catalog_cannot_overwrite_an_existing_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    duplicate = synthetic_build_catalog[0]
    monkeypatch.setattr(
        portable_build,
        "portable_build_catalog",
        Mock(return_value=(duplicate, duplicate)),
    )
    source = tmp_path / "compiled"
    source.write_bytes(b"original")
    compiler = Mock(return_value={str(duplicate["artifact_name"]): source})
    monkeypatch.setattr(portable_build, "cargo_executables", compiler)
    with pytest.raises(RuntimeError, match="duplicate portable executable destination"):
        _build_alpine_executables(
            AARCH64_TARGET,
            ("cargo",),
            tmp_path / "evidence",
            runner=Mock(spec=CommandRunner),
            environment={"PATH": "/tools"},
        )
    compiler.assert_called_once()
    preserved = (
        tmp_path
        / "evidence"
        / "staged-executables"
        / str(duplicate["staged_executable"])
    )
    assert preserved.read_bytes() == b"original"


def construct_candidate_stage(stage: Path) -> None:
    stage.mkdir(parents=True)
    (stage / "pkthere").write_text("candidate", encoding="utf-8")


def test_native_container_context_comes_only_from_archived_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkout = tmp_path / "mutable"
    builder_path = checkout / "renamed/deep/builder.Dockerfile"
    builder_path.parent.mkdir(parents=True)
    builder_path.write_bytes(b"wrong live Dockerfile")
    monkeypatch.setattr(portable_build, "ROOT", checkout)
    monkeypatch.setattr(portable_build, "NATIVE_CONTAINER_DOCKERFILE", builder_path)
    plan = tmp_path / "candidate-plan.json"
    plan.write_text(
        json.dumps({"candidate_tree": "opaque-tree", "object_format": "future"})
    )
    archived_builder = b"FROM scratch\nADD candidate-tree.tar /workspace/\n"
    source_archive = tmp_path / "candidate-tree.tar"
    with tarfile.open(source_archive, "w") as archive:
        member = tarfile.TarInfo(builder_path.relative_to(checkout).as_posix())
        member.size = len(archived_builder)
        archive.addfile(member, io.BytesIO(archived_builder))
    monkeypatch.setattr(portable_build, "candidate_plan_path", Mock(return_value=plan))

    def archive_bytes(
        archive: Path, _tree: str, _format: str, **_kwargs: object
    ) -> bytes:
        return archive.read_bytes()

    monkeypatch.setattr(
        portable_build, "verified_git_tree_archive_bytes", archive_bytes
    )
    monkeypatch.setattr(
        portable_build,
        "verified_tooling_archive_bytes",
        Mock(return_value=b"tooling"),
    )

    def build(command: list[str], _log: Path, **_kwargs: object) -> None:
        context = Path(command[-1])
        assert context != checkout
        assert (
            Path(command[command.index("--file") + 1]).read_bytes() == archived_builder
        )
        assert (
            context / "candidate-tree.tar"
        ).read_bytes() == source_archive.read_bytes()
        assert (context / "verified-tooling.tar").read_bytes() == b"tooling"
        destination = Path(
            command[command.index("--output") + 1].removeprefix("type=local,dest=")
        )
        (destination / "alpine").mkdir()
        (destination / "alpine/executable").write_bytes(b"compiled")
        (destination / "evidence").mkdir()

    compiler = Mock(side_effect=build)
    monkeypatch.setattr(portable_build, "_recorded_command", compiler)
    output = tmp_path / "output"
    portable_build._run_native_container(
        "aarch64",
        "linux/arm64",
        tmp_path / "evidence",
        output,
        runner=Mock(spec=CommandRunner),
        environment={},
    )
    compiler.assert_called_once()
    assert (output / "executable").read_bytes() == b"compiled"


@pytest.mark.parametrize("mutation_after_build", [False, True])
def test_portable_provenance_is_mandatory_before_build_and_publication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation_after_build: bool,
) -> None:
    canonical = tmp_path / "canonical"
    canonical.mkdir()
    (canonical / "previous").write_bytes(b"preserve last complete candidate")
    monkeypatch.setattr(portable_build, "DEFAULT_STAGE", canonical)
    monkeypatch.setattr(
        portable_build,
        "parse_args",
        lambda: Namespace(
            architecture="aarch64",
            backend="native-container",
            archive_output=None,
            evidence_dir=tmp_path / "evidence",
            require_clean_source=False,
        ),
    )
    monkeypatch.setenv(NATIVE_CONTAINER_MARKER, "1")
    rejected = RuntimeError("candidate execution tree changed")
    validator = Mock(
        side_effect=[None, rejected] if mutation_after_build else [rejected]
    )
    monkeypatch.setattr(portable_build, "require_isolated_candidate_root", validator)
    builder = Mock()
    monkeypatch.setattr(portable_build, "build_aarch64", builder)
    publication = Mock()
    monkeypatch.setattr(portable_build, "_replace_directory", publication)
    with pytest.raises(RuntimeError, match="candidate execution tree changed"):
        portable_build.main()
    assert validator.call_count == (2 if mutation_after_build else 1)
    assert builder.call_count == int(mutation_after_build)
    publication.assert_not_called()
    assert (canonical / "previous").read_bytes() == b"preserve last complete candidate"


def test_sanitizer_removes_host_and_target_build_overrides_without_values() -> None:
    secret = "do-not-print-this-value"
    injected = {
        "RUSTFLAGS": "-Ctarget-cpu=" + "native",
        "CARGO_ENCODED_RUSTFLAGS": secret,
        "CARGO_BUILD_RUSTDOCFLAGS": secret,
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER": secret,
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUNNER": secret,
        "CC_aarch64_unknown_linux_musl": secret,
        "AR_AARCH64_UNKNOWN_LINUX_MUSL": secret,
        "CFLAGS_x86_64_unknown_linux_musl": secret,
        "RETAINED_BUILD_CONTEXT": "expected",
    }
    environment, removed = sanitize_environment(injected)
    assert environment == {"RETAINED_BUILD_CONTEXT": "expected"}
    assert "RETAINED_BUILD_CONTEXT" not in removed
    assert set(removed) == set(injected).difference({"RETAINED_BUILD_CONTEXT"})


@pytest.mark.parametrize(
    "name",
    [
        "CARGO_PROFILE_RELEASE_OPT_LEVEL",
        "CARGO_PROFILE_RENAMED_PANIC",
        "RUSTC_BOOTSTRAP",
        "CPATH",
        "DYLD_INSERT_LIBRARIES",
        "PKG_CONFIG_PATH",
    ],
)
def test_sanitizer_removes_profile_header_and_loader_injection(name: str) -> None:
    environment, removed = sanitize_environment({"PATH": "/usr/bin", name: "secret"})
    assert environment == {"PATH": "/usr/bin"}
    assert removed == (name,)


@pytest.mark.parametrize(
    "name", ["CARGO_BUILD_UNREVIEWED", "CARGO_TARGET_UNKNOWN_EXTRA", "RUSTC_NEW_POLICY"]
)
def test_sanitizer_rejects_unknown_build_namespace_without_disclosing_value(
    name: str,
) -> None:
    with pytest.raises(RuntimeError, match="unclassified build environment") as raised:
        sanitize_environment({name: "do-not-disclose"})
    assert name in str(raised.value)
    assert "do-not-disclose" not in str(raised.value)


def test_ci_sanitizes_before_source_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ci_entrypoint, "parse_args", lambda: Namespace(command="quality")
    )
    observed: dict[str, str] = {}

    def discover(_module: str) -> None:
        observed.update(os.environ)
        raise RuntimeError("bounded discovery sentinel")

    monkeypatch.setattr("ci.pkthere_ci.__main__.importlib.import_module", discover)
    with (
        patch.dict(
            os.environ,
            {
                "PATH": "/tools",
                "RUSTFLAGS": "do-not-disclose",
                "CARGO_TARGET_DIR": "/cache",
            },
            clear=True,
        ),
        pytest.raises(RuntimeError, match="bounded discovery sentinel"),
    ):
        ci_entrypoint.main()
    assert observed == {"PATH": "/tools", "CARGO_TARGET_DIR": "/cache"}


def test_ci_unknown_build_setting_rejects_before_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        ci_entrypoint, "parse_args", lambda: Namespace(command="quality")
    )
    discovery = Mock()
    monkeypatch.setattr("ci.pkthere_ci.__main__.importlib.import_module", discovery)
    with (
        patch.dict(
            os.environ, {"CARGO_NEW_UNREVIEWED_SETTING": "do-not-disclose"}, clear=True
        ),
        pytest.raises(RuntimeError, match="unclassified build environment"),
    ):
        ci_entrypoint.main()
    discovery.assert_not_called()


def test_portable_environment_caps_cargo_for_bounded_builder_memory() -> None:
    with tempfile.TemporaryDirectory() as temporary_directory:
        evidence = Path(temporary_directory)
        environment = portable_build._portable_environment(
            {"PATH": "/usr/bin", "CARGO_BUILD_JOBS": "99"}, evidence
        )
        assert environment["CARGO_BUILD_JOBS"] == PORTABLE_CARGO_BUILD_JOBS
        assert f"set CARGO_BUILD_JOBS={PORTABLE_CARGO_BUILD_JOBS}" in (
            evidence / "sanitized-environment.txt"
        ).read_text(encoding="utf-8")


def test_artifact_pipeline_preserves_the_incremental_cargo_target_cache(
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    runner = Mock(spec=CommandRunner)

    def compile_outputs(
        _arguments: object, names: set[str], **_kwargs: object
    ) -> dict[str, Path]:
        return {name: Path(f"/target/{name}") for name in names}

    def touch_copy(_source: object, destination: str | Path) -> None:
        Path(destination).touch()

    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(portable_build, "_recorded_command") as recorded_command,
        patch.object(
            portable_build,
            "cargo_executables",
            side_effect=compile_outputs,
        ) as cargo_executables,
        patch.object(
            shutil,
            "copy2",
            side_effect=touch_copy,
        ),
    ):
        temporary = Path(temporary_directory)
        evidence_directory = temporary / "evidence"
        executables = _build_alpine_executables(
            AARCH64_TARGET,
            ("cross",),
            evidence_directory,
            runner=runner,
            environment={"PATH": "/usr/bin"},
        )
    destinations = {str(row["staged_executable"]) for row in synthetic_build_catalog}
    assert set(executables) == destinations
    for call in cargo_executables.call_args_list:
        arguments = call.args[0]
        if arguments[0] == "build":
            assert "--release" in arguments
            assert "--profile" not in arguments
        else:
            assert arguments[0] == "test"
            assert "--release" not in arguments
            assert arguments[arguments.index("--profile") + 1] == "release-debug"
    recorded_command.assert_not_called()


def test_catalog_renamed_target_fails_before_staging_stale_build_output() -> None:
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build,
            "runtime_executable_catalog",
            return_value=frozenset({"renamed-deep-test"}),
        ),
    ):
        temporary = Path(temporary_directory)
        with pytest.raises(RuntimeError, match="generated execution catalog"):
            portable_build._stage_alpine_executables(
                {"old-target": temporary / "old-target"},
                temporary / "stage",
                expected_machine="AArch64",
                evidence_name="renamed",
                evidence_dir=temporary / "evidence",
                runner=Mock(spec=CommandRunner),
                environment={},
            )


def test_changed_candidate_retains_compatible_compilation_cache_but_not_evidence() -> (
    None
):
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary = Path(temporary_directory)
        root = temporary / "workspace"
        target = temporary / "target"
        root.mkdir()
        first = {
            "object_format": "sha1",
            "candidate_tree": "tree-a",
            "cargo_lock_blob": "lock-a",
        }
        second = {**first, "candidate_tree": "tree-b"}
        with (
            patch("ci.pkthere_ci.source_cache.candidate_plan_path"),
            patch("ci.pkthere_ci.source_cache.load_catalog", return_value=first),
        ):
            state_path, inputs, initial = prepare_source_aware_target_cache(
                root, target
            )
            assert initial["cache_metadata_missing_or_changed"]
            commit_source_aware_target_cache(state_path, inputs)
            _, _, unchanged = prepare_source_aware_target_cache(root, target)
            assert not unchanged["cache_metadata_missing_or_changed"]
        with (
            patch("ci.pkthere_ci.source_cache.candidate_plan_path"),
            patch("ci.pkthere_ci.source_cache.load_catalog", return_value=second),
        ):
            _, _, changed = prepare_source_aware_target_cache(root, target)
            assert not changed["cache_metadata_missing_or_changed"]
            assert changed["candidate_identity_changed"]
            assert changed["candidate_identity"] == second


def test_builder_identity_change_rebuilds_workspace_without_cargo_clean() -> None:
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary = Path(temporary_directory)
        root = temporary / "workspace"
        target = temporary / "target"
        root.mkdir()
        old_identity = {"target": "host", "builder": "glibc-2.39"}
        new_identity = {"target": "host", "builder": "glibc-2.36"}
        plan = {
            "object_format": "sha1",
            "candidate_tree": "tree-a",
            "cargo_lock_blob": "lock-a",
        }
        with (
            patch("ci.pkthere_ci.source_cache.candidate_plan_path"),
            patch("ci.pkthere_ci.source_cache.load_catalog", return_value=plan),
        ):
            state_path, inputs, _ = prepare_source_aware_target_cache(
                root, target, old_identity
            )
            commit_source_aware_target_cache(state_path, inputs, old_identity)
            _, _, refresh = prepare_source_aware_target_cache(
                root, target, new_identity
            )
        assert refresh["cache_identity_changed"]
        assert not any(path.name == ".cargo-clean" for path in target.iterdir())


def test_target_cache_identity_separates_toolchain_flags_and_cargo_driver() -> None:
    base = {
        "PKTHERE_TOOLCHAIN_IDENTITY": "rustc-v1\ncargo-v1",
        "RUSTFLAGS": "-C target-cpu=generic",
    }
    identity = target_cache_identity("host", ("cargo",), base)
    assert (
        target_cache_identity(
            "host", ("cargo",), {**base, "RUSTFLAGS": "-C target-cpu=native"}
        )
        != identity
    )
    assert (
        target_cache_identity(
            "host", ("cargo",), {**base, "PKTHERE_TOOLCHAIN_IDENTITY": "rustc-v2"}
        )
        != identity
    )
    assert target_cache_identity("host", ("cross",), base) != identity
    assert target_cache_identity(
        "host",
        ("cargo", "test", "--profile", "release-debug", "--features", "loom"),
        base,
    ) != target_cache_identity(
        "host", ("cargo", "build", "--release", "-p", "pkthere"), base
    )


def test_target_cache_lease_rejects_a_concurrent_compile_owner(tmp_path: Path) -> None:
    lock = tmp_path / "target/.pkthere-source-cache.lock"
    with (
        exclusive_target_cache_lock(lock, 0.1),
        pytest.raises(RuntimeError, match="timed out acquiring"),
        exclusive_target_cache_lock(lock, 0.01),
    ):
        raise AssertionError("a second compile owner acquired the target")


def test_artifact_publication_replaces_a_complete_directory() -> None:
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary = Path(temporary_directory)
        source = temporary / "source"
        destination = temporary / "published"
        source.mkdir()
        destination.mkdir()
        (source / "new").write_text("new", encoding="utf-8")
        (destination / "old").write_text("old", encoding="utf-8")
        _replace_directory(source, destination)
        assert sorted(path.name for path in destination.iterdir()) == ["new"]
        assert not any(
            path.name.startswith(".published.staging-")
            or path.name.startswith(".published.backup-")
            for path in temporary.iterdir()
        )


def test_partial_candidate_never_replaces_the_canonical_stage() -> None:
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build,
            "runtime_executable_catalog",
            return_value=frozenset({"pkthere", "socket-reality-test"}),
        ),
    ):
        temporary = Path(temporary_directory)
        canonical = temporary / ".artifacts/alpine"
        canonical.mkdir(parents=True)
        (canonical / "prior-candidate").write_text("stable", encoding="utf-8")

        def construct_partial(stage: Path) -> None:
            stage.mkdir(parents=True)
            (stage / "pkthere").write_text("partial", encoding="utf-8")

        with pytest.raises(RuntimeError, match="missing executables"):
            _construct_and_publish_candidate(
                canonical,
                None,
                construct_partial,
                require_manifest=False,
            )
        assert sorted(path.name for path in canonical.iterdir()) == ["prior-candidate"]


@pytest.mark.parametrize("rollback_fails", [False, True])
def test_failed_stage_publication_preserves_the_previous_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rollback_fails: bool,
) -> None:
    source = tmp_path / "new-candidate"
    destination = tmp_path / "canonical"
    source.mkdir()
    destination.mkdir()
    (source / "new").write_bytes(b"new candidate")
    (destination / "old").write_bytes(b"prior verified candidate")
    replace = os.replace

    def fail_publication(source_path: Path, target_path: Path) -> None:
        if source_path.name.startswith(".canonical.staging-"):
            raise OSError("injected publication failure")
        if rollback_fails and source_path.name.startswith(".canonical.backup-"):
            raise OSError("injected rollback failure")
        replace(source_path, target_path)

    monkeypatch.setattr(os, "replace", fail_publication)
    expected = (
        "previous candidate is retained" if rollback_fails else "publication failure"
    )
    with pytest.raises((OSError, RuntimeError), match=expected):
        _replace_directory(source, destination)
    backups = tuple(tmp_path.glob(".canonical.backup-*"))
    if rollback_fails:
        assert not destination.exists()
        assert len(backups) == 1
        recovered = backups[0]
    else:
        assert not backups
        recovered = destination
    assert (recovered / "old").read_bytes() == b"prior verified candidate"
    assert (source / "new").read_bytes() == b"new candidate"
    assert not tuple(tmp_path.glob(".canonical.staging-*"))


def test_failed_candidate_construction_retains_canonical_and_archive() -> None:
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build,
            "runtime_executable_catalog",
            return_value=frozenset({"pkthere"}),
        ),
    ):
        temporary = Path(temporary_directory)
        canonical = temporary / ".artifacts/alpine"
        archive = temporary / "cross-artifacts/alpine"
        canonical.mkdir(parents=True)
        archive.mkdir(parents=True)
        (canonical / "prior").write_text("canonical", encoding="utf-8")
        (archive / "prior").write_text("archive", encoding="utf-8")

        def fail_after_partial_write(stage: Path) -> None:
            stage.mkdir(parents=True)
            (stage / "pkthere").write_text("partial", encoding="utf-8")
            raise RuntimeError("synthetic build failure")

        with pytest.raises(RuntimeError, match="synthetic build failure"):
            _construct_and_publish_candidate(
                canonical,
                archive,
                fail_after_partial_write,
                require_manifest=False,
            )
        assert (canonical / "prior").read_text(encoding="utf-8") == "canonical"
        assert (archive / "prior").read_text(encoding="utf-8") == "archive"


def test_manifest_is_required_before_canonical_publication() -> None:
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build,
            "runtime_executable_catalog",
            return_value=frozenset({"pkthere"}),
        ),
    ):
        temporary = Path(temporary_directory)
        canonical = temporary / ".artifacts/alpine"
        canonical.mkdir(parents=True)
        (canonical / "prior").write_text("stable", encoding="utf-8")

        with pytest.raises(RuntimeError, match="lacks its manifest"):
            _construct_and_publish_candidate(
                canonical,
                None,
                construct_candidate_stage,
                require_manifest=True,
            )
        assert sorted(path.name for path in canonical.iterdir()) == ["prior"]


def test_requested_output_is_copied_only_after_canonical_publication() -> None:
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build,
            "runtime_executable_catalog",
            return_value=frozenset({"pkthere"}),
        ),
    ):
        temporary = Path(temporary_directory)
        canonical = temporary / ".artifacts/alpine"
        archive = temporary / "cross-artifacts/alpine"

        _construct_and_publish_candidate(
            canonical,
            archive,
            construct_candidate_stage,
            require_manifest=False,
        )
        assert (canonical / "pkthere").read_text(encoding="utf-8") == "candidate"
        assert (archive / "pkthere").read_text(encoding="utf-8") == "candidate"


def test_aarch64_uses_shared_complete_alpine_artifact_pipeline(
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    runner = Mock(spec=CommandRunner)
    executables = catalog_build_outputs(synthetic_build_catalog)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(portable_build, "_require_tools"),
        patch.object(portable_build, "_recorded_command"),
        patch.object(portable_build, "_record_toolchain"),
        patch.object(
            portable_build,
            "prepare_source_aware_target_cache",
            return_value=(Path("/") / "tmp" / "catalog-test-state", {}, {}),
        ),
        patch.object(
            portable_build, "_build_alpine_executables", return_value=executables
        ) as build_executables,
        patch.object(portable_build, "_stage_alpine_executables") as stage_executables,
    ):
        temporary = Path(temporary_directory)
        output = temporary / "alpine"
        build_aarch64(
            temporary / "evidence",
            output,
            runner=runner,
            source_environment={},
            backend="cross",
        )
    build_executables.assert_called_once()
    assert build_executables.call_args.args[:2] == (AARCH64_TARGET, ("cross",))
    stage_executables.assert_called_once()
    assert stage_executables.call_args.args == (executables, output)
    assert stage_executables.call_args.kwargs["expected_machine"] == "AArch64"


def test_x86_64_uses_the_same_complete_alpine_artifact_pipeline(
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    runner = Mock(spec=CommandRunner)
    executables = catalog_build_outputs(synthetic_build_catalog)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(portable_build, "_require_tools"),
        patch.object(portable_build, "_record_toolchain"),
        patch.object(
            portable_build,
            "prepare_source_aware_target_cache",
            return_value=(Path("/") / "tmp" / "catalog-test-state", {}, {}),
        ),
        patch.object(
            portable_build, "_build_alpine_executables", return_value=executables
        ) as build_executables,
        patch.object(portable_build, "_stage_alpine_executables") as stage_executables,
    ):
        temporary = Path(temporary_directory)
        output = temporary / "alpine"
        build_x86_64(
            temporary / "evidence", output, runner=runner, source_environment={}
        )
    build_executables.assert_called_once()
    assert build_executables.call_args.args[:2] == (X86_TARGET, ("cargo",))
    stage_executables.assert_called_once()
    assert stage_executables.call_args.args == (executables, output)
    assert (
        stage_executables.call_args.kwargs["expected_machine"]
        == "Advanced Micro Devices X86-64"
    )


def test_portable_cache_success_is_not_committed_before_staging_validation(
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    runner = Mock(spec=CommandRunner)
    executables = catalog_build_outputs(synthetic_build_catalog)
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary = Path(temporary_directory)
        state = temporary / "target/cache-state.json"
        with (
            patch.object(portable_build, "_require_tools"),
            patch.object(portable_build, "_record_toolchain"),
            patch.object(
                portable_build,
                "prepare_source_aware_target_cache",
                return_value=(state, {}, {}),
            ),
            patch.object(
                portable_build, "_build_alpine_executables", return_value=executables
            ),
            patch.object(
                portable_build,
                "_stage_alpine_executables",
                side_effect=RuntimeError("ELF validation rejected staged output"),
            ),
            pytest.raises(RuntimeError, match="ELF validation"),
        ):
            build_x86_64(
                temporary / "evidence",
                temporary / "alpine",
                runner=runner,
                source_environment={},
            )
        assert not state.exists()
        refresh = json.loads(
            (temporary / "evidence/source-cache-refresh.json").read_text(
                encoding="utf-8"
            )
        )
        assert refresh["validation_state"] == "compile-cache-hint-unvalidated"


def test_x86_64_native_container_uses_explicit_amd64_platform() -> None:
    runner = Mock(spec=CommandRunner)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(portable_build, "_run_native_container") as native_build,
    ):
        temporary = Path(temporary_directory)
        build_x86_64(
            temporary / "evidence",
            temporary / "alpine",
            runner=runner,
            source_environment={},
            backend="native-container",
        )
    assert native_build.call_args.args[:2] == ("x86_64", "linux/amd64")


def test_auto_backend_uses_native_container_on_aarch64_docker() -> None:
    runner = Mock(spec=CommandRunner)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build, "_docker_server_architecture", return_value="arm64"
        ),
    ):
        selected = _select_aarch64_backend(
            "auto", Path(temporary_directory), runner=runner, environment={}
        )
    assert selected == "native-container"


def test_auto_backend_keeps_cross_on_non_aarch64_docker() -> None:
    runner = Mock(spec=CommandRunner)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build, "_docker_server_architecture", return_value="amd64"
        ),
    ):
        selected = _select_aarch64_backend(
            "auto", Path(temporary_directory), runner=runner, environment={}
        )
    assert selected == "cross"


def test_native_container_inner_build_does_not_require_docker_socket() -> None:
    runner = Mock(spec=CommandRunner)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build, "_build_aarch64_in_native_container"
        ) as native_build,
        patch.object(
            portable_build, "_docker_server_architecture"
        ) as docker_architecture,
    ):
        temporary = Path(temporary_directory)
        build_aarch64(
            temporary / "evidence",
            temporary / "alpine",
            runner=runner,
            source_environment={NATIVE_CONTAINER_MARKER: "1"},
            backend="native-container",
        )
    native_build.assert_called_once()
    docker_architecture.assert_not_called()


def test_native_container_uses_explicit_target_to_isolate_target_flags(
    synthetic_build_catalog: tuple[dict[str, object], ...],
) -> None:
    runner = Mock(spec=CommandRunner)
    executables = catalog_build_outputs(synthetic_build_catalog)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(platform, "system", return_value="Linux"),
        patch.object(platform, "machine", return_value="aarch64"),
        patch.object(portable_build, "_require_tools"),
        patch.object(portable_build, "_record_toolchain"),
        patch.object(
            portable_build,
            "prepare_source_aware_target_cache",
            return_value=(Path("/") / "tmp" / "catalog-test-state", {}, {}),
        ),
        patch.object(
            portable_build, "_build_alpine_executables", return_value=executables
        ) as build_executables,
        patch.object(portable_build, "_stage_alpine_executables"),
    ):
        temporary = Path(temporary_directory)
        portable_build._build_aarch64_in_native_container(
            temporary / "evidence", temporary / "alpine", runner=runner, environment={}
        )
    assert build_executables.call_args.args[:2] == (AARCH64_TARGET, ("cargo",))
    native_environment = build_executables.call_args.kwargs["environment"]
    assert "-C target-feature=+crt-static" in native_environment["RUSTFLAGS"]
    assert "-C target-cpu=generic" in native_environment["RUSTFLAGS"]
    assert native_environment["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"] == "cc"
    assert "linker=clang" not in native_environment["RUSTFLAGS"]
    assert "fuse-ld=lld" not in native_environment["RUSTFLAGS"]
    assert "-static-pie" not in native_environment["RUSTFLAGS"]


def test_explicit_native_container_rejects_non_aarch64_docker() -> None:
    runner = Mock(spec=CommandRunner)
    with (
        tempfile.TemporaryDirectory() as temporary_directory,
        patch.object(
            portable_build, "_docker_server_architecture", return_value="amd64"
        ),
        pytest.raises(RuntimeError, match="AArch64 Docker server"),
    ):
        _select_aarch64_backend(
            "native-container", Path(temporary_directory), runner=runner, environment={}
        )


def test_accepts_ordinary_static_executable() -> None:
    assert _static_elf_verifier_run_verifier() is None


def test_accepts_static_pie_relocation_metadata() -> None:
    error = _static_elf_verifier_run_verifier(
        machine="AArch64",
        file_description="ELF 64-bit LSB pie executable, static-pie linked",
        program_headers="LOAD 0x000000",
        dynamic_entries="(RELA) 0x1234\n(RELACOUNT) 3",
    )
    assert error is None


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"machine": "Advanced Micro Devices X86-64"}, "expected ELF machine"),
        ({"program_headers": "INTERP 0x000000"}, "PT_INTERP"),
        ({"dynamic_entries": "(NEEDED) Shared library: [libc.so]"}, "DT_NEEDED"),
        (
            {"file_description": "ELF 64-bit LSB executable, dynamically linked"},
            "static or static PIE",
        ),
    ],
)
def test_rejects_wrong_machine_or_program_interpreter(
    kwargs: dict[str, str], expected: str
) -> None:
    error = _static_elf_verifier_run_verifier(**kwargs)
    assert error is not None
    assert expected in error


def _static_elf_verifier_run_verifier(
    *,
    machine: str = "AArch64",
    file_description: str = "ELF 64-bit LSB executable, statically linked",
    program_headers: str = "LOAD 0x000000",
    dynamic_entries: str = "There is no dynamic section in this file.",
) -> str | None:
    with tempfile.TemporaryDirectory() as temporary_directory:
        temporary = Path(temporary_directory)
        binary = temporary / "pkthere"
        binary.write_bytes(b"fixture")
        outputs = {
            "file": f"{binary}: {file_description}\n",
            "-hW": f"  Machine: {machine}\n",
            "-lW": f"{program_headers}\n",
            "-dW": f"{dynamic_entries}\n",
        }
        runner = Mock(spec=CommandRunner)

        def run(command: list[str], **_kwargs: object) -> CommandResult:
            selector = command[0] if command[0] == "file" else command[1]
            return CommandResult(tuple(command), 0, outputs[selector], "", 0.0)

        runner.run.side_effect = run
        try:
            verify_static_elf(
                binary,
                "AArch64",
                temporary / "evidence",
                runner=runner,
                environment={},
            )
        except RuntimeError as error:
            return str(error)
        return None
