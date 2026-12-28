"""Platform normalization and immutable CI test selection."""

from __future__ import annotations

import sys
from collections.abc import Iterable
from enum import StrEnum
from typing import Protocol

from ci.pkthere_ci.candidate_plan import CAPABILITY_SELECTED_EVIDENCE_CLASSES
from ci.pkthere_ci.evidence.registry import negative_authority_smoke_tests
from ci.pkthere_ci.selection_arguments import CargoTestSelection, TestScheduler
from ci.pkthere_ci.test_manifest import (
    alpine_concurrency_tests,
    loom_authority_tests,
    native_authority_stress_tests,
    native_authority_tests,
    privileged_icmp_tests,
)


class PlatformSelection(Protocol):
    @property
    def required_platforms(self) -> frozenset[str]: ...

    @property
    def evidence_class(self) -> str: ...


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
    """Schedule owners from generated workflow domains, never socket availability."""
    selections = tuple(selections)
    dynamic = tuple(
        selection
        for selection in selections
        if selection.evidence_class in CAPABILITY_SELECTED_EVIDENCE_CLASSES
    )
    if dynamic:
        identities = ", ".join(
            sorted(
                getattr(selection, "evidence_id", "<unknown>") for selection in dynamic
            )
        )
        raise RuntimeError(
            f"capability-selected tests cannot be filtered by OS metadata: {identities}"
        )
    normalized = (
        platform.value if isinstance(platform, NativePlatform) else platform.lower()
    )
    return tuple(
        selection
        for selection in selections
        if normalized in selection.required_platforms
    )


def privileged_icmp_tests_after_raw_capability() -> tuple[CargoTestSelection, ...]:
    """Return cases unlocked by successful exact RAW-socket reality evidence."""
    return privileged_icmp_tests()


def alpine_concurrency_tests_for_platform(
    platform: str,
) -> tuple[CargoTestSelection, ...]:
    return selections_for_platform(alpine_concurrency_tests(), platform)


def authority_stress_tests_for_platform(
    platform: str,
) -> tuple[CargoTestSelection, ...]:
    return selections_for_platform(native_authority_stress_tests(), platform)


def authority_tests_for_platform(
    platform: NativePlatform, scheduler: TestScheduler
) -> tuple[tuple[CargoTestSelection, ...], tuple[CargoTestSelection, ...]]:
    positives = (
        native_authority_tests()
        if scheduler is TestScheduler.NATIVE
        else loom_authority_tests()
    )
    negatives = tuple(
        selection
        for selection in selections_for_platform(
            negative_authority_smoke_tests(), platform
        )
        if selection.scheduler is scheduler
    )
    return (
        selections_for_platform(
            (selection for selection in positives if selection.ci_phase == "authority"),
            platform,
        ),
        tuple(
            selection for selection in negatives if selection.ci_phase == "authority"
        ),
    )
