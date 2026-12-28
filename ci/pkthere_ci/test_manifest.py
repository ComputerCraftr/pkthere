"""Lazy semantic ownership queries; importing a runner never builds a plan."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from ci.pkthere_ci.evidence.manifest_validation import validate_manifest
from ci.pkthere_ci.evidence.registry import (
    all_positive_authority_tests,
    authority_evidence_contracts,
    negative_authority_smoke_tests,
    production_core_authority_tests,
    release_evidence_contracts,
    release_evidence_tests,
    selection_by_id,
    selections_by_executable,
)
from ci.pkthere_ci.evidence.types import EvidenceContract
from ci.pkthere_ci.selection_arguments import (
    CargoTestSelection,
    ExecutionIsolation,
    TestScheduler,
)

RAW_ICMP_TEST_ENVIRONMENT = MappingProxyType({"PKTHERE_ALLOW_RAW_ICMP": "1"})


def evidence_contracts() -> Mapping[str, EvidenceContract]:
    return MappingProxyType(
        {**authority_evidence_contracts(), **release_evidence_contracts()}
    )


def privileged_icmp_tests() -> tuple[CargoTestSelection, ...]:
    return (
        *(
            selection
            for selection in selections_by_executable("icmp-integration-test")
            if selection.evidence_class == "platform-reality"
            and selection.ci_phase == "platform-reality-native"
        ),
        *selections_by_executable("pkthere-test-support-test"),
        *(
            selection
            for selection in release_evidence_tests()
            if selection.execution_isolation is ExecutionIsolation.NATIVE_RAW
        ),
    )


def raw_socket_reality_test() -> CargoTestSelection:
    return selection_by_id("raw-socket-reality")


def unprivileged_socket_reality_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in selections_by_executable("socket-reality-test")
        if selection.evidence_id != "raw-socket-reality"
    )


def runtime_capability_probe_tests() -> tuple[CargoTestSelection, ...]:
    """Source-derived end-to-end probes that publish the capabilities they name."""
    probes = tuple(
        selection
        for selection in release_evidence_tests()
        if selection.evidence_class == "platform-reality"
        and selection.capabilities
        and selection.staged_executable != "socket-reality-test"
    )
    published: set[str] = set()
    for selection in probes:
        if len(selection.capabilities) != 1:
            raise RuntimeError(
                f"runtime capability probe {selection.evidence_id} must publish one identity"
            )
        capability = next(iter(selection.capabilities))
        if capability in published:
            raise RuntimeError(
                f"runtime capability {capability} has duplicate execution owners"
            )
        published.add(capability)
    return probes


def capability_owned_semantic_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in release_evidence_tests()
        if selection.evidence_class == "capability-semantic"
        and selection.execution_isolation is not ExecutionIsolation.NATIVE_RAW
    )


def alpine_concurrency_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in release_evidence_tests()
        if selection.execution_isolation is ExecutionIsolation.ALPINE_MUSL
    )


def native_authority_stress_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in selections_by_executable("stress-test")
        if selection not in alpine_concurrency_tests()
    )


def core_authority_tests() -> tuple[CargoTestSelection, ...]:
    return production_core_authority_tests()


def positive_authority_tests() -> tuple[CargoTestSelection, ...]:
    return all_positive_authority_tests()


def native_authority_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in positive_authority_tests()
        if selection.scheduler is TestScheduler.NATIVE
    )


def loom_authority_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in positive_authority_tests()
        if selection.scheduler is TestScheduler.LOOM
    )


def structural_authority_tests() -> tuple[CargoTestSelection, ...]:
    return selections_by_executable("policy-test")


def all_release_test_selections() -> tuple[CargoTestSelection, ...]:
    return (
        *positive_authority_tests(),
        *negative_authority_smoke_tests(),
        *structural_authority_tests(),
        *privileged_icmp_tests(),
        *unprivileged_socket_reality_tests(),
        *runtime_capability_probe_tests(),
        *capability_owned_semantic_tests(),
        raw_socket_reality_test(),
        *alpine_concurrency_tests(),
        *native_authority_stress_tests(),
    )


def catalog_owned_test_names() -> frozenset[str]:
    return frozenset(selection.test_name for selection in all_release_test_selections())


def validate_release_test_manifest() -> None:
    validate_manifest(all_release_test_selections(), evidence_contracts())
