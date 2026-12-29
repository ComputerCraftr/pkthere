"""Fail-closed parsing of Rust test-harness listings."""

from collections.abc import Set

from verified_tooling.ci_plan.libtest import libtest_inventory

from .command_runner import CommandResult


def cargo_harness(result: CommandResult) -> str:
    # Miri emits diagnostics on stderr even after the libtest summary.
    # Keep the actual Cargo boundary, never manufacture one from the plan.
    if result.returncode:
        raise RuntimeError(f"Cargo command failed with exit {result.returncode}")
    headers = [
        line
        for line in result.stderr.splitlines()
        if line.lstrip().startswith("Running ")
    ]
    if len(headers) != 1:
        raise ValueError("expected one Cargo harness per target")
    return headers[0] + "\n" + result.stdout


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
