"""Fail-closed parsing of Rust test-harness listings."""

from collections.abc import Set
from pathlib import Path

from verified_tooling.ci_plan.libtest import libtest_inventory
from verified_tooling.ci_plan.workspace import cargo_harness

from .command_runner import CommandResult
from .evidence_types import DiscoveredTestEvidence
from .selection_arguments import CargoTestSelection


def listed_rust_tests(
    output: str, *, require_unique: Set[str] = frozenset()
) -> frozenset[str]:
    """Cargo concatenates listings on stdout and prints harness names on stderr."""
    names: set[str] = set()
    section: list[str] = []
    try:
        for line in output.splitlines():
            if not line:
                continue
            section.append(line)
            if line.endswith((" benchmark", " benchmarks")):
                harness = libtest_inventory("\n".join(section))
                ambiguous = names.intersection(harness, require_unique)
                if ambiguous:
                    raise ValueError(f"multiple harness owners for {sorted(ambiguous)}")
                names.update(harness)
                section.clear()
    except ValueError as error:
        raise RuntimeError(f"invalid workspace inventory: {error}") from error
    if section:
        raise RuntimeError("incomplete workspace inventory")
    if missing := require_unique - names:
        raise RuntimeError(f"required exact test was not discovered: {sorted(missing)}")
    return frozenset(names)


def require_listed_rust_test(discovered: frozenset[str], test_name: str) -> None:
    if test_name not in discovered:
        raise RuntimeError(f"required exact test was not discovered: {test_name}")


def require_exactly_one_listed_rust_test(output: str, test_name: str) -> None:
    try:
        discovered = libtest_inventory(output)
    except ValueError as error:
        raise RuntimeError(f"invalid inventory for {test_name}: {error}") from error
    if test_name not in discovered:
        raise RuntimeError(
            f"required exact test must be listed once: {test_name} (found 0)"
        )


def require_nonempty_rust_tests(discovered: frozenset[str], owner: str) -> None:
    if not discovered:
        raise RuntimeError(f"{owner} contains zero tests")


def bind_authority_inventory(
    root: Path,
    executable: Path,
    listing: CommandResult,
    ignored: CommandResult,
    positive: tuple[CargoTestSelection, ...],
    negative: tuple[CargoTestSelection, ...],
) -> tuple[str, str, tuple[DiscoveredTestEvidence, ...]]:
    """Require distinct positive and negative owners in the exact built harness."""
    owners = (*positive, *negative)
    names = {owner.test_name for owner in owners}
    if not positive or not negative or len(names) != len(owners):
        raise ValueError("missing or duplicate authority owners")
    runnable = libtest_inventory(listing.stdout) - libtest_inventory(ignored.stdout)
    bindings = tuple(
        owner.bind_inventory(runnable, str(executable)) for owner in owners
    )
    inventory = cargo_harness(listing.stdout, listing.stderr, listing.returncode)
    header = inventory.splitlines()[0]
    if not header.endswith(")"):
        raise ValueError("missing authority executable")
    path = header.removesuffix(")").partition(" (")[2]
    if not path or (root / path).resolve() != (root / executable).resolve():
        raise ValueError("authority listing does not match the built executable")
    excluded = cargo_harness(ignored.stdout, ignored.stderr, ignored.returncode)
    return inventory, excluded, bindings
