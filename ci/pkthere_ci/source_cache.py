"""Compilation-cache telemetry, separate from candidate behavioral evidence."""

from __future__ import annotations

import errno
import importlib
import json
import os
import platform
import time
import uuid
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, cast

from ci.pkthere_ci.candidate_plan import candidate_plan_path, load_catalog

SOURCE_CACHE_STATE_NAME = ".pkthere-candidate-cache-v3.json"


@contextmanager
def exclusive_target_cache_lock(
    path: Path,
    timeout_seconds: float,
) -> Generator[None]:
    """Serialize compile-through-seal use of a reusable Cargo target."""
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout_seconds
    with path.open("a+b") as lock_file:
        if os.name == "nt":
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
        while True:
            try:
                _set_file_lock(lock_file, acquire=True)
                break
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"timed out acquiring Cargo target cache {path}"
                    ) from error
                time.sleep(0.05)
        try:
            yield
        finally:
            _set_file_lock(lock_file, acquire=False)


def _set_file_lock(lock_file: BinaryIO, *, acquire: bool) -> None:
    if os.name == "nt":
        module = importlib.import_module("msvcrt")
        locking = cast(Callable[[int, int, int], None], module.locking)
        mode_name = "LK_NBLCK" if acquire else "LK_UNLCK"
        lock_file.seek(0)
        locking(lock_file.fileno(), cast(int, getattr(module, mode_name)), 1)
        return
    module = importlib.import_module("fcntl")
    flock = cast(Callable[[int, int], None], module.flock)
    mode = cast(int, module.LOCK_EX)
    if acquire:
        mode |= cast(int, module.LOCK_NB)
    else:
        mode = cast(int, module.LOCK_UN)
    flock(lock_file.fileno(), mode)


def prepare_source_aware_target_cache(
    root: Path,
    target_dir: Path,
    cache_identity: Mapping[str, str] | None = None,
) -> tuple[Path, dict[str, str], dict[str, object]]:
    target_dir.mkdir(parents=True, exist_ok=True)
    state_path = target_dir / SOURCE_CACHE_STATE_NAME
    plan = load_catalog(candidate_plan_path(root))
    candidate_identity = {
        "object_format": _field(plan, "object_format"),
        "candidate_tree": _field(plan, "candidate_tree"),
        "cargo_lock_blob": _field(plan, "cargo_lock_blob"),
    }
    requested_identity = dict(sorted((cache_identity or {}).items()))
    previous: object = None
    if state_path.is_file():
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (
            OSError,
            ValueError,
            TypeError,
        ):
            previous = None
    previous_mapping = (
        cast(dict[str, object], previous) if isinstance(previous, dict) else {}
    )
    candidate_changed = previous_mapping.get("candidate_identity") != candidate_identity
    changed_environment = previous_mapping.get("cache_identity") != requested_identity
    # A new candidate invalidates behavioral evidence, not every compatible
    # dependency object. Cargo still checks source, lockfile and invocation.
    refresh: dict[str, object] = {
        "cache_identity": requested_identity,
        "cache_identity_changed": changed_environment,
        "candidate_identity": candidate_identity,
        "candidate_identity_changed": candidate_changed,
        # Metadata absence does not imply cold Cargo objects (for example after
        # an interrupted build). Actual hit/miss counts come from Cargo JSON.
        "cache_metadata_missing_or_changed": not previous_mapping
        or changed_environment,
    }
    return state_path, candidate_identity, refresh


def commit_source_aware_target_cache(
    state_path: Path,
    inputs: Mapping[str, str],
    cache_identity: Mapping[str, str] | None = None,
) -> None:
    state = {
        "cache_identity": dict(sorted((cache_identity or {}).items())),
        "candidate_identity": dict(sorted(inputs.items())),
        "version": 3,
    }
    temporary = state_path.with_name(f"{state_path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(
        json.dumps(state, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, state_path)


def target_cache_identity(
    target: str | None,
    cargo_command: Sequence[str],
    environment: Mapping[str, str],
) -> dict[str, str]:
    return {
        "cargo_command": "\x1f".join(cargo_command),
        "cargo_encoded_rustflags": environment.get("CARGO_ENCODED_RUSTFLAGS", ""),
        "cargo_profile": environment.get("CARGO_PROFILE", ""),
        "host_machine": platform.machine().lower(),
        "host_system": platform.system().lower(),
        "rustflags": environment.get("RUSTFLAGS", ""),
        "target": target or "host",
        "toolchain_identity": environment.get("PKTHERE_TOOLCHAIN_IDENTITY", ""),
    }


def _field(plan: Mapping[str, object], name: str) -> str:
    value = plan.get(name)
    if not isinstance(value, str) or not value:
        raise RuntimeError(f"candidate plan has invalid {name}")
    return value
