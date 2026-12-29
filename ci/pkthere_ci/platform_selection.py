"""Platform normalization and immutable CI test selection."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class PlatformSelection(Protocol):
    @property
    def platforms(self) -> frozenset[str]: ...


class NativePlatform(StrEnum):
    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    FREEBSD = "freebsd"

    @property
    def requires_raw_capability_grant(self) -> bool:
        return self is not NativePlatform.WINDOWS

    def executable_name(self, stem: str) -> str:
        suffix = ".exe" if self is NativePlatform.WINDOWS else ""
        return f"{stem}{suffix}"


def native_platform(sys_platform: str | None = None) -> NativePlatform:
    candidate = sys.platform if sys_platform is None else sys_platform
    if candidate.startswith("linux"):
        return NativePlatform.LINUX
    if candidate in {"win32", "cygwin"}:
        return NativePlatform.WINDOWS
    if candidate == "darwin":
        return NativePlatform.MACOS
    if candidate.startswith("freebsd"):
        return NativePlatform.FREEBSD
    raise RuntimeError(f"unsupported native CI platform: {candidate}")


def selections_for_platform[Selection: PlatformSelection](
    selections: Iterable[Selection], platform: str | NativePlatform
) -> tuple[Selection, ...]:
    normalized = (
        platform.value if isinstance(platform, NativePlatform) else platform.lower()
    )
    return tuple(
        selection for selection in selections if normalized in selection.platforms
    )


def validate_privileged_paths(source: Path, destination: Path) -> None:
    """Reject linked endpoints and aliases before touching either artifact."""
    if source.is_symlink() or destination.is_symlink():
        raise RuntimeError("privileged artifact endpoints must not be symlinks")
    if not source.is_file() or not os.access(source, os.X_OK):
        raise RuntimeError(f"RAW capability source is not executable: {source}")
    if source.resolve() == destination.resolve() or (
        destination.exists() and os.path.samefile(source, destination)
    ):
        raise RuntimeError("privileged artifact must use a distinct path")


def privileged_command(*arguments: str) -> tuple[str, ...]:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return arguments
    return ("sudo", *arguments)


def privilege_commands(
    platform: NativePlatform, destination: Path
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Return exact least-privilege platform operations for an isolated copy."""

    path = str(destination)
    if platform is NativePlatform.LINUX:
        return (
            (
                "Grant RAW capability",
                privileged_command("setcap", "cap_net_raw+ep", path),
            ),
            ("Inspect RAW capability", ("getcap", path)),
        )
    if platform in {NativePlatform.MACOS, NativePlatform.FREEBSD}:
        owner = "root:wheel" if platform is NativePlatform.FREEBSD else "root"
        return (
            ("Set privileged artifact owner", privileged_command("chown", owner, path)),
            ("Set privileged artifact mode", privileged_command("chmod", "u+s", path)),
        )
    raise RuntimeError(f"RAW capability installation is unsupported on {platform}")


def copy_privileged_artifact(source: Path, destination: Path) -> None:
    """Create a new copy without opening an existing destination or source symlink."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(destination, flags, 0o600)
    try:
        source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(descriptor, "wb") as output:
            source_descriptor = os.open(source, source_flags)
            with os.fdopen(source_descriptor, "rb") as input_file:
                shutil.copyfileobj(input_file, output)
                if hasattr(os, "fchmod"):
                    os.fchmod(
                        output.fileno(), os.fstat(input_file.fileno()).st_mode & 0o777
                    )
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
