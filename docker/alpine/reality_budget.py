"""Compose the reality watchdog from the source-selected sequential work.

This is a watchdog budget, not permission to extend an individual test. Local
file I/O and third-party sniffer teardown remain bounded by this outer watchdog.
"""

from __future__ import annotations

from dataclasses import dataclass

from ci.pkthere_ci.platform_selection import (
    alpine_concurrency_tests_for_platform,
    privileged_icmp_tests_after_raw_capability,
)
from ci.pkthere_ci.selection_arguments import CargoTestSelection, ExecutionIsolation
from ci.pkthere_ci.test_manifest import (
    capability_owned_semantic_tests,
    raw_socket_reality_test,
    unprivileged_socket_reality_tests,
)
from ci.pkthere_ci.timing import (
    COMMAND_TERMINATION_GRACE_SECONDS,
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    DOCKER_EXACT_TEST_TIMEOUT_SECONDS,
    DOCKER_LONG_STRESS_TIMEOUT_SECONDS,
    DOCKER_SUITE_TIMEOUT_SECONDS,
    DOCKER_TEARDOWN_TIMEOUT_SECONDS,
    LOSSY_PEER_READY_TIMEOUT_SECONDS,
    PROCESS_LIFECYCLE_CLEANUP_TIMEOUT_SECONDS,
)


def privileged_test_timeout_seconds(selection: CargoTestSelection) -> float:
    return (
        DOCKER_SUITE_TIMEOUT_SECONDS
        if selection.evidence_id == "linux-icmp-multihop"
        else DOCKER_EXACT_TEST_TIMEOUT_SECONDS
    )


def alpine_test_timeout_seconds(selection: CargoTestSelection) -> float:
    fixture_capabilities = {"icmp_peer_ready_reserve", "icmp_peer_lossy_reserve"}
    if selection.capabilities - fixture_capabilities or len(selection.capabilities) > 1:
        raise RuntimeError(
            f"unsupported or conflicting Alpine fixture capabilities: {selection.capabilities}"
        )
    return (
        DOCKER_LONG_STRESS_TIMEOUT_SECONDS
        if "icmp_peer_lossy_reserve" in selection.capabilities
        else DOCKER_SUITE_TIMEOUT_SECONDS
        if selection.staged_executable == "stress-test"
        else DOCKER_EXACT_TEST_TIMEOUT_SECONDS
    )


def development_evidence_budget(
    selection: CargoTestSelection,
    runtime_probes: tuple[CargoTestSelection, ...],
) -> RealityProfileBudget:
    """Compose every bounded operation enclosing one development child."""
    if selection.capabilities and not runtime_probes:
        raise RuntimeError("development evidence selected no runtime capability probe")
    identities = tuple(probe.evidence_id for probe in runtime_probes)
    if len(set(identities)) != len(identities):
        raise RuntimeError("development evidence selected duplicate capability probes")
    child_execution = alpine_test_timeout_seconds(selection)
    fixture_count = int(bool(selection.capabilities))
    executed_count = 1 + len(runtime_probes)
    return RealityProfileBudget(
        test_execution_seconds=child_execution
        + len(runtime_probes) * DOCKER_SUITE_TIMEOUT_SECONDS,
        listing_seconds=executed_count * DOCKER_CONTROL_TIMEOUT_SECONDS,
        command_cleanup_seconds=executed_count * 2 * COMMAND_TERMINATION_GRACE_SECONDS,
        lifecycle_cleanup_seconds=executed_count
        * 2
        * PROCESS_LIFECYCLE_CLEANUP_TIMEOUT_SECONDS,
        fixture_seconds=fixture_count
        * (2 * DOCKER_CONTROL_TIMEOUT_SECONDS + LOSSY_PEER_READY_TIMEOUT_SECONDS),
        privilege_seconds=0.0,
        # Candidate verification/report flush, both sampler joins, and outer removal.
        orchestration_seconds=4 * DOCKER_CONTROL_TIMEOUT_SECONDS
        + DOCKER_TEARDOWN_TIMEOUT_SECONDS,
    )


@dataclass(frozen=True)
class RealityProfileBudget:
    test_execution_seconds: float
    listing_seconds: float
    command_cleanup_seconds: float
    lifecycle_cleanup_seconds: float
    fixture_seconds: float
    privilege_seconds: float
    orchestration_seconds: float

    @property
    def timeout_seconds(self) -> float:
        return (
            self.test_execution_seconds
            + self.listing_seconds
            + self.command_cleanup_seconds
            + self.lifecycle_cleanup_seconds
            + self.fixture_seconds
            + self.privilege_seconds
            + self.orchestration_seconds
        )


def reality_profile_budget() -> RealityProfileBudget:
    return selected_reality_profile_budget(
        unprivileged_socket_reality_tests(),
        raw_socket_reality_test(),
        privileged_icmp_tests_after_raw_capability(),
        capability_owned_semantic_tests(),
        alpine_concurrency_tests_for_platform("linux"),
    )


def selected_reality_profile_budget(
    unprivileged: tuple[CargoTestSelection, ...],
    raw: CargoTestSelection,
    privileged: tuple[CargoTestSelection, ...],
    semantic: tuple[CargoTestSelection, ...],
    alpine: tuple[CargoTestSelection, ...],
) -> RealityProfileBudget:
    exact = (*unprivileged, raw, *privileged, *semantic, *alpine)
    identities = tuple(selection.evidence_id for selection in exact)
    if len(set(identities)) != len(identities):
        raise RuntimeError("reality budget contains duplicate execution owners")
    # The two ordinary-suite calls (worker modes and ICMP integration) each
    # perform two listings plus at most one execution, all with the suite limit.
    ordinary_suites = 2
    test_execution = (
        (len(unprivileged) + len(semantic) + ordinary_suites)
        * DOCKER_SUITE_TIMEOUT_SECONDS
        + DOCKER_EXACT_TEST_TIMEOUT_SECONDS
        + sum(privileged_test_timeout_seconds(item) for item in privileged)
        + sum(alpine_test_timeout_seconds(item) for item in alpine)
    )
    # Every exact owner lists once; each ordinary suite lists full and ignored.
    command_count = 2 * len(exact) + 3 * ordinary_suites
    # One ready peer encloses capability semantics/worker modes; selected peer
    # owners each install/remove their own rule and wait for sniffer readiness.
    fixtures = 1 + sum(bool(item.capabilities) for item in alpine)
    privilege_copies = 2 + sum(
        item.execution_isolation is ExecutionIsolation.NATIVE_RAW for item in privileged
    )
    fixture_commands = 2 * fixtures
    privilege_commands = 2 * privilege_copies
    return RealityProfileBudget(
        test_execution_seconds=test_execution,
        listing_seconds=(
            len(exact) * DOCKER_CONTROL_TIMEOUT_SECONDS
            + 2 * ordinary_suites * DOCKER_SUITE_TIMEOUT_SECONDS
        ),
        command_cleanup_seconds=(command_count + fixture_commands + privilege_commands)
        * 2
        * COMMAND_TERMINATION_GRACE_SECONDS,
        lifecycle_cleanup_seconds=(len(exact) + ordinary_suites)
        * 2
        * PROCESS_LIFECYCLE_CLEANUP_TIMEOUT_SECONDS,
        fixture_seconds=fixtures
        * (2 * DOCKER_CONTROL_TIMEOUT_SECONDS + LOSSY_PEER_READY_TIMEOUT_SECONDS),
        privilege_seconds=privilege_commands * DOCKER_CONTROL_TIMEOUT_SECONDS,
        orchestration_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS
        + DOCKER_TEARDOWN_TIMEOUT_SECONDS,
    )
