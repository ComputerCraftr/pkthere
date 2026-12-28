"""Fail-closed parsing of Rust test-harness discovery and execution output."""

import re
from collections import Counter

from verified_tooling.ci_plan.libtest import libtest_inventory

_RUST_TEST_COMPLETION = re.compile(
    r"(?m)^test (?P<name>.+?)(?: - should panic)? "
    r"\.\.\. (?P<status>ok|FAILED|ignored)$"
)
_RUST_TEST_SUMMARY = re.compile(
    r"(?m)^test result: (?P<status>ok|FAILED)\. "
    r"(?P<passed>\d+) passed; (?P<failed>\d+) failed; "
    r"(?P<ignored>\d+) ignored; (?P<measured>\d+) measured; "
    r"(?P<filtered>\d+) filtered out(?:; finished in [^\r\n]+)?$"
)
_RUST_TEST_RUNNING = re.compile(r"(?m)^running (?P<count>\d+) tests?$")
_RUST_PANIC_MESSAGE = re.compile(
    r"(?m)^thread '(?P<name>[^'\r\n]+)'(?: \(\d+\))? "
    r"panicked at [^\r\n]+:\r?\n(?P<message>[^\r\n]+)"
)


def require_selected_panic_message(output: str, test: str, expected: str) -> None:
    """Bind a weakened control to its selected test's actual panic message.

    This is the pinned libtest/panic-hook lexical protocol, not Rust source
    analysis. An expected-invariant label elsewhere in logs is not a panic.
    The assertion message may have libtest's assertion prefix, as with the
    source's should_panic(expected) substring contract. Unknown formatting or
    multiple selected panic headers fail closed instead of donating credit.
    """
    messages = [
        match.group("message")
        for match in _RUST_PANIC_MESSAGE.finditer(output)
        if match.group("name") == test
    ]
    if (
        not expected
        or "\n" in expected
        or "\r" in expected
        or len(messages) != 1
        or expected not in messages[0]
        or [
            match.group(0)
            for match in _RUST_TEST_COMPLETION.finditer(output)
            if match.group("name") == test
        ]
        != [f"test {test} - should panic ... ok"]
    ):
        raise RuntimeError("test execution lacks its exact weakened-control failure")


def _require_harness_boundaries(output: str, owner: str) -> None:
    """Reconcile each lexical libtest transaction, not compensating totals.

    Cargo may emit an empty harness beside nonempty ones. It still needs its
    own start/terminal pair; completions cannot migrate across those pairs.
    """
    events = sorted(
        (match.start(), kind, match)
        for kind, pattern in (
            ("start", _RUST_TEST_RUNNING),
            ("completion", _RUST_TEST_COMPLETION),
            ("summary", _RUST_TEST_SUMMARY),
        )
        for match in pattern.finditer(output)
    )
    started: int | None = None
    completed: Counter[str] = Counter()
    for _, kind, match in events:
        if kind == "start":
            if started is not None:
                raise RuntimeError(f"{owner} nested harness start before terminal")
            started = int(match.group("count"))
            completed.clear()
        elif kind == "completion":
            if started is None:
                raise RuntimeError(f"{owner} completion outside a started harness")
            completed[match.group("status")] += 1
        else:
            if started is None:
                raise RuntimeError(f"{owner} summary outside a started harness")
            counts = {
                status: int(match.group(field))
                for status, field in (
                    ("ok", "passed"),
                    ("FAILED", "failed"),
                    ("ignored", "ignored"),
                )
            }
            if (
                started != sum(completed.values())
                or any(completed[status] != count for status, count in counts.items())
                or int(match.group("measured")) != 0
            ):
                raise RuntimeError(f"{owner} individual harness cardinality differs")
            started = None
    if started is not None:
        raise RuntimeError(f"{owner} started harness has no terminal summary")


def listed_rust_tests(output: str) -> frozenset[str]:
    return frozenset(listed_rust_test_counts(output))


def listed_rust_test_counts(output: str) -> Counter[str]:
    suffix = ": test"
    return Counter(
        line.removesuffix(suffix).strip()
        for line in output.splitlines()
        if line.strip().endswith(suffix)
    )


def require_listed_rust_test(discovered: frozenset[str], test_name: str) -> None:
    if test_name not in discovered:
        raise RuntimeError(f"required exact test was not discovered: {test_name}")


def require_exactly_one_listed_rust_test(output: str, test_name: str) -> None:
    try:
        inventory = libtest_inventory(output)
    except ValueError as error:
        raise RuntimeError(
            f"required exact test must be listed once in a complete inventory: {test_name}: {error}"
        ) from error
    if test_name not in inventory:
        raise RuntimeError(
            f"required exact test must be listed once: {test_name} (found 0)"
        )


def require_nonempty_rust_tests(discovered: frozenset[str], owner: str) -> None:
    if not discovered:
        raise RuntimeError(f"{owner} contains zero tests")


def require_complete_rust_test_family(
    listing_output: str,
    selected_tests: tuple[str, ...],
    module_prefix: str,
    owner: str,
) -> None:
    """Require the manifest to select every discovered test in one owned family."""
    discovered_counts = listed_rust_test_counts(listing_output)
    discovered = {name for name in discovered_counts if name.startswith(module_prefix)}
    selected_counts = Counter(selected_tests)
    selected = set(selected_counts)
    duplicates = sorted(name for name in discovered if discovered_counts[name] != 1)
    if duplicates:
        raise RuntimeError(f"{owner} discovered duplicate tests: {duplicates}")
    selected_duplicates = sorted(
        name for name, count in selected_counts.items() if count != 1
    )
    if selected_duplicates:
        raise RuntimeError(f"{owner} selected duplicate tests: {selected_duplicates}")
    if discovered != selected:
        raise RuntimeError(
            f"{owner} discovery and canonical selections differ: "
            f"unselected={sorted(discovered - selected)}, "
            f"missing={sorted(selected - discovered)}"
        )
    if not discovered:
        raise RuntimeError(f"{owner} contains zero tests")


def require_executed_rust_tests(
    output: str, expected_tests: tuple[str, ...], owner: str
) -> None:
    """Require exact successful completion evidence for every selected Rust test."""
    if not expected_tests:
        raise RuntimeError(f"{owner} selected zero tests")
    expected = Counter(expected_tests)
    if any(count != 1 for count in expected.values()):
        duplicates = sorted(name for name, count in expected.items() if count != 1)
        raise RuntimeError(f"{owner} selected duplicate tests: {duplicates}")

    all_completions = tuple(_RUST_TEST_COMPLETION.finditer(output))
    successful = Counter(
        match.group("name")
        for match in all_completions
        if match.group("status") == "ok"
    )
    completed_names = set(successful)
    expected_names = set(expected)
    missing = sorted(expected_names - completed_names)
    extra = sorted(completed_names - expected_names)
    duplicated = sorted(name for name, count in successful.items() if count != 1)
    non_success = sorted(
        match.group("name")
        for match in all_completions
        if match.group("status") != "ok"
    )
    if (
        missing
        or extra
        or duplicated
        or non_success
        or len(all_completions) != len(expected_tests)
    ):
        observed = sum(successful.values())
        raise RuntimeError(
            f"{owner} executed set differs from the exact selected set: "
            f"missing={missing}, extra={extra}, duplicated={duplicated}, "
            f"non_success={non_success}, successful_completions={observed}"
        )

    running = tuple(_RUST_TEST_RUNNING.finditer(output))
    if len(running) != 1 or int(running[0].group("count")) != len(expected_tests):
        harness_counts = [int(match.group("count")) for match in running]
        raise RuntimeError(
            f"{owner} harness start differs from exact selected cardinality: "
            f"expected={len(expected_tests)}, observed={harness_counts}"
        )

    summaries = tuple(_RUST_TEST_SUMMARY.finditer(output))
    if len(summaries) != 1:
        raise RuntimeError(
            f"{owner} must report exactly one Rust test summary; found {len(summaries)}"
        )
    summary = summaries[0]
    passed = int(summary.group("passed"))
    failed = int(summary.group("failed"))
    ignored = int(summary.group("ignored"))
    measured = int(summary.group("measured"))
    if passed == 0:
        raise RuntimeError(f"{owner} reported zero executed tests")
    if summary.group("status") != "ok" or failed != 0:
        raise RuntimeError(f"{owner} reported a failing Rust test summary")
    if failed != 0 or ignored != 0 or measured != 0 or passed != len(expected_tests):
        raise RuntimeError(
            f"{owner} summary differs from exact selected cardinality: "
            f"expected={len(expected_tests)}, passed={passed}, failed={failed}, "
            f"ignored={ignored}, measured={measured}"
        )
    _require_harness_boundaries(output, owner)


def require_executed_rust_test_suite(
    output: str, expected_tests: tuple[str, ...], owner: str
) -> None:
    """Require one exact test set across every harness in a Cargo workspace run."""
    if not expected_tests:
        raise RuntimeError(f"{owner} selected zero tests")
    expected = Counter(expected_tests)
    duplicate_expected = sorted(name for name, count in expected.items() if count != 1)
    if duplicate_expected:
        raise RuntimeError(f"{owner} selected duplicate tests: {duplicate_expected}")

    completions = tuple(_RUST_TEST_COMPLETION.finditer(output))
    successful = Counter(
        match.group("name") for match in completions if match.group("status") == "ok"
    )
    non_success = sorted(
        match.group("name") for match in completions if match.group("status") != "ok"
    )
    missing = sorted(set(expected) - set(successful))
    extra = sorted(set(successful) - set(expected))
    duplicated = sorted(name for name, count in successful.items() if count != 1)
    if (
        missing
        or extra
        or duplicated
        or non_success
        or len(completions) != len(expected)
    ):
        raise RuntimeError(
            f"{owner} executed set differs from the exact discovered set: "
            f"missing={missing}, extra={extra}, duplicated={duplicated}, "
            f"non_success={non_success}"
        )

    running = tuple(_RUST_TEST_RUNNING.finditer(output))
    summaries = tuple(_RUST_TEST_SUMMARY.finditer(output))
    if not running or len(running) != len(summaries):
        raise RuntimeError(
            f"{owner} must retain one summary for every workspace test harness"
        )
    started = sum(int(match.group("count")) for match in running)
    passed = sum(int(match.group("passed")) for match in summaries)
    failed = sum(int(match.group("failed")) for match in summaries)
    ignored = sum(int(match.group("ignored")) for match in summaries)
    measured = sum(int(match.group("measured")) for match in summaries)
    failed_summaries = [
        match.group("status") for match in summaries if match.group("status") != "ok"
    ]
    if (
        started != len(expected)
        or passed != len(expected)
        or failed != 0
        or ignored != 0
        or measured != 0
        or failed_summaries
    ):
        raise RuntimeError(
            f"{owner} aggregate harness cardinality differs: expected={len(expected)}, "
            f"started={started}, passed={passed}, failed={failed}, ignored={ignored}, "
            f"measured={measured}, failed_summaries={failed_summaries}"
        )
    _require_harness_boundaries(output, owner)
