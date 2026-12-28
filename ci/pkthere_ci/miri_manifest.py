"""Exact Miri boundary-test ownership for local and CI runners."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import batched
from typing import cast

from ci.pkthere_ci.candidate_plan import candidate_plan_path, catalog_rows


def exact_miri_batch_tests(expected: tuple[str, ...]) -> tuple[str, ...]:
    if not expected or any(not test for test in expected):
        raise RuntimeError("Miri batch selected zero or empty manifest tests")
    if len(set(expected)) != len(expected):
        raise RuntimeError("Miri batch selected a test more than once")
    return tuple(sorted(expected))


@dataclass(frozen=True)
class MiriBoundarySelection:
    label: str
    package: str
    target_flag: str
    target_name: str | None
    test_name: str

    def target_arguments(self) -> tuple[str, ...]:
        if self.target_name is None:
            return (self.target_flag,)
        return (self.target_flag, self.target_name)

    def miri_arguments(self, toolchain: str) -> tuple[str, ...]:
        return (
            "cargo",
            f"+{toolchain}",
            "miri",
            "test",
            "--locked",
            "-p",
            self.package,
            *self.target_arguments(),
            self.test_name,
            "--",
            "--exact",
            "--nocapture",
        )

    def miri_batch_arguments(
        self, toolchain: str, selected_tests: tuple[str, ...]
    ) -> tuple[str, ...]:
        return (
            "cargo",
            f"+{toolchain}",
            "miri",
            "test",
            "--locked",
            "-p",
            self.package,
            *self.target_arguments(),
            "--",
            "--exact",
            "--nocapture",
            *selected_tests,
        )


def miri_batches(
    selections: tuple[MiriBoundarySelection, ...],
) -> tuple[tuple[MiriBoundarySelection, ...], ...]:
    """Bound each interpreter process while sharing the prepared sysroot."""
    if not selections:
        raise RuntimeError("Miri plan selected zero tests")
    labels = tuple(selection.label for selection in selections)
    if any(not label for label in labels) or len(set(labels)) != len(labels):
        raise RuntimeError("Miri plan has missing or duplicate owner identities")
    targets: dict[tuple[str, str, str | None], list[MiriBoundarySelection]] = {}
    for selection in selections:
        key = (selection.package, selection.target_flag, selection.target_name)
        targets.setdefault(key, []).append(selection)
    batches: list[tuple[MiriBoundarySelection, ...]] = []
    for group in targets.values():
        # Check the entire target before partitioning. A duplicate across a
        # process boundary must fail before any receipt is emitted.
        names = exact_miri_batch_tests(tuple(item.test_name for item in group))
        by_name = {item.test_name: item for item in group}
        # The hosted binary exhausted 180s at case 40. Keep headroom for
        # slower schedules without extending the per-process deadline.
        batches.extend(batched((by_name[name] for name in names), 16))
    return tuple(batches)


def miri_boundary_tests() -> tuple[MiriBoundarySelection, ...]:
    registry = candidate_plan_path()
    selections: list[MiriBoundarySelection] = []
    for value in catalog_rows(registry, "miri_evidence"):
        expected = {
            "label",
            "package",
            "target_flag",
            "target_name",
            "test_name",
        }
        if set(value) != expected or any(
            not isinstance(value[field], str) or not value[field] for field in expected
        ):
            raise RuntimeError(f"{registry}: malformed Miri record")
        row = cast(dict[str, str], dict(value))
        label = row["label"]
        package = row["package"]
        target_flag = row["target_flag"]
        target_name = row["target_name"]
        test_name = row["test_name"]
        if target_flag not in {"--bin", "--lib", "--test"}:
            raise RuntimeError(f"{registry}: unsupported target flag {target_flag}")
        selections.append(
            MiriBoundarySelection(
                label,
                package,
                target_flag,
                None if target_name == "-" else target_name,
                test_name,
            )
        )
    if not selections:
        raise RuntimeError("generated Miri registry is empty")
    identities = [
        (
            selection.package,
            selection.target_flag,
            selection.target_name,
            selection.test_name,
        )
        for selection in selections
    ]
    if len(set(identities)) != len(identities):
        raise RuntimeError("generated Miri test identities are not unique")
    return tuple(selections)
