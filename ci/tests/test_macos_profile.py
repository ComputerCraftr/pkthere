"""macOS profiling policy tests."""

import tempfile
from pathlib import Path

import pytest

from ci.pkthere_ci.macos_profile import (
    ENCODED_FLAG_SEPARATOR,
    deterministic_bundle_manifest,
    intentional_flags,
    parse_dwarfdump_uuids,
    parse_rustc_host,
    profiling_environment,
    profiling_paths,
    resolve_dwarf_payload,
)


def test_complete_encoded_flags_preserve_cpu_policy_and_frame_pointers() -> None:
    source = {
        "PATH": "/tools",
        "RUSTFLAGS": "secret-host-flags",
        "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS": "secret-target-flags",
    }
    with tempfile.TemporaryDirectory() as directory:
        target_dir = Path(directory) / "profile-target"
        environment, removed, flags = profiling_environment(
            source, cpu_policy="portable", target_dir=target_dir
        )
    assert flags == ("-C", "target-cpu=generic", "-C", "force-frame-pointers=yes")
    assert environment["CARGO_ENCODED_RUSTFLAGS"] == ENCODED_FLAG_SEPARATOR.join(flags)
    assert environment["CARGO_TARGET_DIR"] == str(target_dir)
    assert removed == ("CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS", "RUSTFLAGS")
    assert "secret-host-flags" not in repr(environment)
    assert "secret-target-flags" not in repr(environment)


def test_portable_and_native_artifacts_use_separate_target_directories() -> None:
    root = Path("/repo")
    evidence = Path("/evidence")
    portable = profiling_paths(root, evidence, "aarch64-apple-darwin", "portable")
    native = profiling_paths(root, evidence, "aarch64-apple-darwin", "native")
    assert portable.target_dir != native.target_dir
    assert (
        portable.binary
        == root
        / "target/macos_profile/aarch64-apple-darwin/portable"
        / "aarch64-apple-darwin/profiling/pkthere"
    )
    assert portable.dwarf_directory == portable.dsym / "Contents/Resources/DWARF"


def test_host_and_uuid_parsers_fail_closed() -> None:
    assert (
        parse_rustc_host("rustc 1.98.0\nhost: aarch64-apple-darwin\n")
        == "aarch64-apple-darwin"
    )
    with pytest.raises(ValueError, match="omitted"):
        parse_rustc_host("rustc 1.98.0\n")
    temporary_binary = Path(tempfile.gettempdir()) / "pkthere"
    assert parse_dwarfdump_uuids(
        f"UUID: 12345678-1234-1234-1234-123456789abc (arm64) {temporary_binary}\n"
    ) == frozenset({"12345678-1234-1234-1234-123456789ABC"})


def test_bundle_manifest_is_sorted_and_content_addressed() -> None:
    with tempfile.TemporaryDirectory() as directory:
        bundle = Path(directory)
        (bundle / "z").write_bytes(b"last")
        (bundle / "a").write_bytes(b"first")
        first, first_digest = deterministic_bundle_manifest(bundle)
        second, second_digest = deterministic_bundle_manifest(bundle)
    assert first == second
    assert first_digest == second_digest
    assert first.index('"path": "a"') < first.index('"path": "z"')
    assert intentional_flags("native") == (
        "-C",
        "target-cpu=native",
        "-C",
        "force-frame-pointers=yes",
    )


def test_dwarf_payload_resolution_requires_exactly_one_file() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = profiling_paths(
            root, root / "evidence", "aarch64-apple-darwin", "portable"
        )
        paths.dwarf_directory.mkdir(parents=True)
        with pytest.raises(ValueError, match="exactly one"):
            resolve_dwarf_payload(paths)
        payload = paths.dwarf_directory / "pkthere-hash"
        payload.write_bytes(b"dwarf")
        assert resolve_dwarf_payload(paths) == payload
        (paths.dwarf_directory / "other").write_bytes(b"dwarf")
        with pytest.raises(ValueError, match="exactly one"):
            resolve_dwarf_payload(paths)
