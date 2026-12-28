"""Canonical test manifest tests."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator
from copy import deepcopy
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock

import pytest

from ci.pkthere_ci import miri_manifest, test_manifest
from ci.pkthere_ci.candidate_plan import candidate_plan_phase
from ci.pkthere_ci.evidence.registry import (
    authority_evidence_records,
    negative_authority_smoke_tests,
    release_evidence_records,
    release_evidence_tests,
)
from ci.pkthere_ci.miri_manifest import MiriBoundarySelection, exact_miri_batch_tests
from ci.pkthere_ci.platform_selection import (
    NativePlatform,
    alpine_concurrency_tests_for_platform,
    authority_stress_tests_for_platform,
    native_platform,
    privileged_icmp_tests_after_raw_capability,
    selections_for_platform,
)
from ci.pkthere_ci.runner_support import (
    CapabilityTerminalKind,
    capability_requirement_terminal,
    parse_runtime_capability_terminals,
    parse_socket_capability_terminals,
    require_capability_terminal_coverage,
)
from ci.pkthere_ci.selection_arguments import (
    CargoTestSelection,
    ExecutionIsolation,
    TestScheduler,
)
from ci.pkthere_ci.test_discovery import (
    listed_rust_tests,
    require_complete_rust_test_family,
    require_exactly_one_listed_rust_test,
    require_executed_rust_test_suite,
    require_executed_rust_tests,
    require_listed_rust_test,
    require_nonempty_rust_tests,
    require_selected_panic_message,
)
from ci.pkthere_ci.test_manifest import (
    RAW_ICMP_TEST_ENVIRONMENT,
    all_release_test_selections,
    alpine_concurrency_tests,
    capability_owned_semantic_tests,
    core_authority_tests,
    evidence_contracts,
    loom_authority_tests,
    native_authority_stress_tests,
    native_authority_tests,
    positive_authority_tests,
    privileged_icmp_tests,
    raw_socket_reality_test,
    runtime_capability_probe_tests,
    structural_authority_tests,
    validate_release_test_manifest,
)


@pytest.fixture(scope="module", autouse=True)
def manifest_query_phase() -> Iterator[None]:
    """Pure parser selectors need no Cargo. Real queries share one verified tree."""
    with candidate_plan_phase(Path(__file__).resolve().parents[2], lazy=True):
        yield


def test_release_evidence_contracts_are_complete_and_unique() -> None:
    validate_release_test_manifest()
    assert {
        selection.evidence_id for selection in all_release_test_selections()
    } == set(evidence_contracts())
    for selection in all_release_test_selections():
        assert selection.invariant_id


def test_core_authority_manifest_covers_required_invariant_classes() -> None:
    expected = {
        record.evidence_id: record.invariant_id
        for record in authority_evidence_records()
        if record.evidence_class == "production-core"
    }
    covered = {
        selection.evidence_id: selection.invariant_id
        for selection in core_authority_tests()
    }
    assert covered == expected
    evidence_ids = [selection.evidence_id for selection in core_authority_tests()]
    test_names = [selection.test_name for selection in core_authority_tests()]
    assert len(evidence_ids) == len(set(evidence_ids))
    assert len(test_names) == len(set(test_names))
    expected_owners = {
        record.evidence_id: (
            record.package,
            record.target_flag,
            record.target_name,
            record.staged_executable,
        )
        for record in authority_evidence_records()
        if record.evidence_class == "production-core"
    }
    assert {selection.staged_executable for selection in core_authority_tests()} == {
        owner[3] for owner in expected_owners.values()
    }
    for selection in core_authority_tests():
        assert (
            selection.package,
            selection.target_flag,
            selection.target_name,
            selection.staged_executable,
        ) == expected_owners[selection.evidence_id]
        assert not selection.ignored
        assert selection.evidence_class == "production-core"


def test_native_and_loom_authority_schedulers_are_disjoint_and_complete() -> None:
    native = set(native_authority_tests())
    loom = set(loom_authority_tests())
    assert not native & loom
    assert native | loom == set(positive_authority_tests())
    assert native
    assert loom
    assert all(selection.scheduler is TestScheduler.NATIVE for selection in native)
    assert all(selection.scheduler is TestScheduler.LOOM for selection in loom)
    complete_pipeline = {
        selection
        for selection in core_authority_tests()
        if selection.invariant_id in {"BARRIER-ICMP-001", "BARRIER-UDP-001"}
    }
    assert complete_pipeline
    assert complete_pipeline <= native


def test_negative_controls_are_exactly_allowlisted_and_not_positive_evidence() -> None:
    expected = {
        record.evidence_id: record.staged_executable
        for record in authority_evidence_records()
        if record.evidence_class == "negative-control"
    }
    assert {
        selection.evidence_id for selection in negative_authority_smoke_tests()
    } == set(expected)
    assert all(
        selection.evidence_class == "negative-control"
        and selection.staged_executable == expected[selection.evidence_id]
        and (not selection.ignored)
        for selection in negative_authority_smoke_tests()
    )
    assert set(expected).isdisjoint(
        selection.evidence_id for selection in core_authority_tests()
    )


def test_evidence_binding_requires_the_exact_discovered_target_test() -> None:
    selection = raw_socket_reality_test()
    executable = str(Path(tempfile.gettempdir()) / "socket-reality-test")
    binding = selection.bind_discovered_test(
        f"{selection.test_name}: test\n\n1 test, 0 benchmarks\n", executable
    )
    assert binding.evidence_id == selection.evidence_id
    assert binding.invariant_id == selection.invariant_id
    assert binding.test_name == selection.test_name
    assert binding.executable == executable
    for listing in (
        "",
        "renamed_test: test\n",
        f"{selection.test_name}: test\n{selection.test_name}: test\n",
    ):
        with pytest.raises(RuntimeError, match=selection.test_name):
            selection.bind_discovered_test(listing, executable)


def test_structural_authority_rows_execute_exact_policy_tests() -> None:
    assert structural_authority_tests()
    evidence_ids = {selection.evidence_id for selection in structural_authority_tests()}
    assert len(evidence_ids) == len(structural_authority_tests()), (
        "source-generated structural evidence IDs must remain unique"
    )
    for selection in structural_authority_tests():
        assert selection.target_flag == "--test"
        assert selection.target_name == "policy"
        assert selection.evidence_class == "structural-policy"


def test_unknown_or_misclassified_evidence_cannot_bind() -> None:
    original = raw_socket_reality_test()
    executable = str(Path(tempfile.gettempdir()) / "socket-reality-test")
    unknown = CargoTestSelection(
        evidence_id="uncontracted",
        package=original.package,
        target_flag=original.target_flag,
        target_name=original.target_name,
        test_name=original.test_name,
        staged_executable=original.staged_executable,
        required_platforms=original.required_platforms,
        ignored=original.ignored,
        evidence_class=original.evidence_class,
        ci_phase=original.ci_phase,
    )
    with pytest.raises(RuntimeError, match="unknown release evidence ID"):
        unknown.bind_discovered_test(
            f"{unknown.test_name}: test\n\n1 test, 0 benchmarks\n", executable
        )
    wrong_class = CargoTestSelection(
        evidence_id=original.evidence_id,
        package=original.package,
        target_flag=original.target_flag,
        target_name=original.target_name,
        test_name=original.test_name,
        staged_executable=original.staged_executable,
        required_platforms=original.required_platforms,
        ignored=original.ignored,
        evidence_class="synthetic-boundary",
        ci_phase=original.ci_phase,
    )
    with pytest.raises(RuntimeError, match="evidence class mismatch"):
        wrong_class.bind_discovered_test(
            f"{wrong_class.test_name}: test\n\n1 test, 0 benchmarks\n", executable
        )


def test_every_selection_has_a_release_evidence_class() -> None:
    allowed = {
        "bounded-model",
        "capability-semantic",
        "negative-control",
        "primitive-only",
        "production-core",
        "platform-reality",
        "structural-policy",
        "synthetic-boundary",
        "explanatory-model",
    }
    selections = all_release_test_selections()
    assert selections
    for selection in selections:
        assert selection.evidence_class in allowed


def test_low_level_receive_fixture_cannot_close_pipeline_rows() -> None:
    selection = next(
        selection
        for selection in alpine_concurrency_tests()
        if selection.evidence_id == "alpine-receive-boundary"
    )
    assert selection.evidence_class == "synthetic-boundary"


def test_raw_enablement_environment_has_one_manifest_authority() -> None:
    assert dict(RAW_ICMP_TEST_ENVIRONMENT) == {"PKTHERE_ALLOW_RAW_ICMP": "1"}


def test_rust_test_discovery_fails_closed_for_zero_or_missing_selections() -> None:
    discovered = listed_rust_tests(
        "alpha::works: test\nignored chatter\nbeta::works: test\n"
    )
    assert discovered == {"alpha::works", "beta::works"}
    require_nonempty_rust_tests(discovered, "fixture executable")
    require_listed_rust_test(discovered, "alpha::works")
    with pytest.raises(RuntimeError, match="fixture executable"):
        require_nonempty_rust_tests(frozenset(), "fixture executable")
    with pytest.raises(RuntimeError, match="missing::test"):
        require_listed_rust_test(discovered, "missing::test")
    require_exactly_one_listed_rust_test(
        "alpha::works: test\n\n1 test, 0 benchmarks\n", "alpha::works"
    )
    for output in (
        "",
        "alpha::works: test\n",
        "alpha::works: test\n\n2 tests, 0 benchmarks\n",
        "alpha::works: test\nalpha::works: test\n\n2 tests, 0 benchmarks\n",
        "alpha::works: test\nother::case: test\nother::case: test\n\n3 tests, 0 benchmarks\n",
        "alpha::works: test\n\n1 test, 0 benchmarks\nforeign trailing output\n",
    ):
        with pytest.raises(RuntimeError, match="alpha::works"):
            require_exactly_one_listed_rust_test(output, "alpha::works")


def test_rust_test_execution_rejects_fake_green_zero_test_runs() -> None:
    zero_test_success = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.00s\n"
    with pytest.raises(RuntimeError, match="alpha::works"):
        require_executed_rust_tests(
            zero_test_success, ("alpha::works",), "authority selection"
        )


def test_rust_test_execution_binds_identity_and_nonzero_summary() -> None:
    successful = "running 1 test\ntest alpha::works ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 18 filtered out; finished in 0.01s\n"
    require_executed_rust_tests(successful, ("alpha::works",), "authority selection")
    with pytest.raises(RuntimeError, match="beta::missing"):
        require_executed_rust_tests(
            successful, ("alpha::works", "beta::missing"), "authority selection"
        )
    with pytest.raises(RuntimeError, match="selected duplicate"):
        require_executed_rust_tests(
            successful, ("alpha::works", "alpha::works"), "authority selection"
        )


def test_rust_test_execution_rejects_extra_ignored_and_count_mismatch() -> None:
    extra = "running 2 tests\ntest alpha::works ... ok\ntest beta::unexpected ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    with pytest.raises(RuntimeError, match="extra=.*beta::unexpected"):
        require_executed_rust_tests(extra, ("alpha::works",), "authority selection")
    ignored_only = "running 1 test\ntest alpha::works ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    with pytest.raises(RuntimeError, match="non_success|zero executed"):
        require_executed_rust_tests(
            ignored_only, ("alpha::works",), "authority selection"
        )
    mismatched_summary = "running 1 test\ntest alpha::works ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    with pytest.raises(RuntimeError, match="cardinality"):
        require_executed_rust_tests(
            mismatched_summary, ("alpha::works",), "authority selection"
        )


def test_rust_test_execution_accepts_only_the_should_panic_annotation() -> None:
    output = "running 1 test\ntest alpha::negative_control - should panic ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    require_executed_rust_tests(
        output, ("alpha::negative_control",), "negative control"
    )
    with pytest.raises(RuntimeError, match="executed set differs"):
        require_executed_rust_tests(
            output.replace("should panic", "unexpected annotation"),
            ("alpha::negative_control",),
            "negative control",
        )


@pytest.mark.parametrize(
    "panic_name,message,duplicate,accepted",
    [
        ("renamed::negative", "exact weakened invariant", False, True),
        (
            "renamed::negative",
            "assertion `left == right` failed: exact weakened invariant",
            False,
            True,
        ),
        ("other::negative", "exact weakened invariant", False, False),
        ("renamed::negative", "unrelated assertion", False, False),
        ("renamed::negative", "", False, False),
        ("renamed::negative", "exact weakened invariant", True, False),
    ],
)
def test_source_expected_panic_is_checked_directly_without_a_receipt_gate(
    panic_name: str,
    message: str,
    duplicate: bool,
    accepted: bool,
) -> None:
    panic = f"thread '{panic_name}' (1234) panicked at fixture.rs:1:1:\n{message}\n"
    output = (
        "informational text: exact weakened invariant\n"
        + panic * (2 if duplicate else 1)
        + "running 1 test\ntest renamed::negative - should panic ... ok\n"
        + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    )
    require_executed_rust_tests(output, ("renamed::negative",), "fixture")
    if accepted:
        require_selected_panic_message(
            output, "renamed::negative", "exact weakened invariant"
        )
    else:
        with pytest.raises(RuntimeError, match="exact weakened-control failure"):
            require_selected_panic_message(
                output, "renamed::negative", "exact weakened invariant"
            )


def test_owned_loom_family_cannot_omit_a_discovered_model() -> None:
    listing = "atomic_core::deferred_publication_loom::production_publish: test\natomic_core::deferred_publication_loom::weakened_wake: test\nunrelated::test: test\n"
    selected = (
        "atomic_core::deferred_publication_loom::production_publish",
        "atomic_core::deferred_publication_loom::weakened_wake",
    )
    require_complete_rust_test_family(
        listing,
        selected,
        "atomic_core::deferred_publication_loom::",
        "diagnostic Loom family",
    )
    with pytest.raises(RuntimeError, match="unselected"):
        require_complete_rust_test_family(
            listing,
            selected[:1],
            "atomic_core::deferred_publication_loom::",
            "diagnostic Loom family",
        )
    with pytest.raises(RuntimeError, match="selected duplicate"):
        require_complete_rust_test_family(
            listing,
            (*selected, selected[0]),
            "atomic_core::deferred_publication_loom::",
            "diagnostic Loom family",
        )


def test_rust_test_execution_rejects_split_or_mismatched_harness_runs() -> None:
    split_summary = "running 1 test\ntest alpha::works ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s\n"
    with pytest.raises(RuntimeError, match="harness start|exactly one"):
        require_executed_rust_tests(
            split_summary, ("alpha::works",), "authority selection"
        )
    mismatched_start = split_summary.split("running 0 tests", maxsplit=1)[0]
    with pytest.raises(RuntimeError, match="harness start"):
        require_executed_rust_tests(
            mismatched_start.replace("running 1 test", "running 2 tests"),
            ("alpha::works",),
            "authority selection",
        )


def test_workspace_execution_cardinality_spans_every_harness_exactly() -> None:
    first = "running 1 test\ntest alpha::works ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    second = "running 1 test\ntest beta::works ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    expected = ("alpha::works", "beta::works")
    require_executed_rust_test_suite(
        first + second, expected, "ordinary native workspace tests"
    )
    with pytest.raises(RuntimeError, match="missing=.*beta::works"):
        require_executed_rust_test_suite(
            first, expected, "ordinary native workspace tests"
        )
    ignored = second.replace("... ok", "... ignored").replace(
        "1 passed; 0 failed; 0 ignored", "0 passed; 0 failed; 1 ignored"
    )
    with pytest.raises(RuntimeError, match="non_success=.*beta::works"):
        require_executed_rust_test_suite(
            first + ignored, expected, "ordinary native workspace tests"
        )


@pytest.mark.parametrize(
    "events",
    [
        ("a", "b", "start", "summary"),
        ("summary", "start", "a", "b"),
        ("start", "summary", "a", "b"),
        ("start", "a", "summary", "b"),
    ],
)
def test_exact_execution_cannot_reorder_harness_transaction(
    events: tuple[str, ...],
) -> None:
    lines = {
        "start": "running 2 tests\n",
        "a": "test renamed::a ... ok\n",
        "b": "test deep::renamed::b ... ok\n",
        "summary": "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
    }
    output = "".join(lines[event] for event in events)
    for validator in (require_executed_rust_tests, require_executed_rust_test_suite):
        with pytest.raises(RuntimeError, match="harness"):
            validator(output, ("renamed::a", "deep::renamed::b"), "fixture")


@pytest.mark.parametrize(
    "starts,passes,nested",
    [
        ((1, 1), (2, 0), False),
        ((2, 0), (1, 1), False),
        ((2, 0), (2, 0), False),
        ((1, 1), (1, 1), True),
    ],
)
def test_workspace_harness_errors_cannot_cancel_in_aggregate(
    starts: tuple[int, int],
    passes: tuple[int, int],
    nested: bool,
) -> None:
    def start(count: int) -> str:
        return f"running {count} tests\n"

    def summary(count: int) -> str:
        return f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"

    first = "test renamed::a ... ok\n"
    second = "test deep::renamed::b ... ok\n"
    if nested:
        output = (
            start(starts[0])
            + start(starts[1])
            + first
            + summary(passes[0])
            + second
            + summary(passes[1])
        )
    else:
        output = (
            start(starts[0])
            + first
            + summary(passes[0])
            + start(starts[1])
            + second
            + summary(passes[1])
        )
    with pytest.raises(RuntimeError, match="harness"):
        require_executed_rust_test_suite(
            output,
            ("renamed::a", "deep::renamed::b"),
            "fixture",
        )


def test_workspace_empty_harness_retains_its_own_start_and_terminal() -> None:
    empty = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    nonempty = "running 1 test\ntest renamed::a ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    require_executed_rust_test_suite(empty + nonempty, ("renamed::a",), "fixture")
    with pytest.raises(RuntimeError, match="zero tests"):
        require_executed_rust_test_suite(empty, (), "fixture")


def test_generated_registry_is_the_authority_selection_source() -> None:
    selected = {
        (selection.evidence_id, selection.test_name)
        for selection in (
            *positive_authority_tests(),
            *negative_authority_smoke_tests(),
        )
    }
    generated = {
        (record.evidence_id, record.test_name)
        for record in authority_evidence_records()
    }
    assert selected == generated


def test_generated_registry_is_the_special_release_selection_source() -> None:
    selected = {
        selection
        for selection in all_release_test_selections()
        if selection in release_evidence_tests()
    }
    assert selected == set(release_evidence_tests())


def test_privileged_manifest_is_unique_and_complete() -> None:
    actual = {selection.test_name for selection in privileged_icmp_tests()}
    assert set(privileged_icmp_tests()) == {
        selection
        for selection in release_evidence_tests()
        if (
            selection.staged_executable
            in {"icmp-integration-test", "pkthere-test-support-test"}
            and selection.evidence_class != "capability-semantic"
        )
        or selection.execution_isolation is ExecutionIsolation.NATIVE_RAW
    }
    assert len(privileged_icmp_tests()) == len(actual)


def test_capability_semantics_are_disjoint_from_privileged_raw_owners() -> None:
    assert capability_owned_semantic_tests()
    assert set(capability_owned_semantic_tests()).isdisjoint(privileged_icmp_tests())
    assert all(
        selection.ignored and selection.capabilities
        for selection in capability_owned_semantic_tests()
    )


def test_runtime_capability_probes_are_source_derived_and_publish_one_identity() -> (
    None
):
    probes = runtime_capability_probe_tests()
    assert probes
    assert all(
        selection.evidence_class == "platform-reality"
        and selection.ignored
        and len(selection.capabilities) == 1
        for selection in probes
    )
    assert set(probes).isdisjoint(capability_owned_semantic_tests())


def test_runtime_capability_probe_rejects_duplicate_execution_owners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def probe(identity: str) -> CargoTestSelection:
        return CargoTestSelection(
            evidence_id=identity,
            package="renamed-package",
            target_flag="--test",
            target_name="renamed-target",
            test_name=f"deep::{identity}",
            staged_executable="renamed-test",
            required_platforms=frozenset({"macos"}),
            ignored=True,
            evidence_class="platform-reality",
            ci_phase="platform-reality-native",
            capabilities=frozenset({"same-runtime-capability"}),
        )

    monkeypatch.setattr(
        test_manifest,
        "release_evidence_tests",
        lambda: (probe("first-owner"), probe("second-owner")),
    )
    with pytest.raises(RuntimeError, match="duplicate execution owners"):
        test_manifest.runtime_capability_probe_tests()


def test_every_privileged_cargo_invocation_is_locked_exact_and_ignored() -> None:
    for selection in (*privileged_icmp_tests(), raw_socket_reality_test()):
        arguments = selection.cargo_arguments()
        assert "--locked" in arguments
        assert arguments[-3:] == ("--exact", "--ignored", "--nocapture")
        assert arguments.count(selection.test_name) == 1


def test_alpine_concurrency_manifest_is_exact_unique_and_complete() -> None:
    assert alpine_concurrency_tests()
    assert set(alpine_concurrency_tests()) == {
        selection
        for selection in release_evidence_tests()
        if selection.execution_isolation is ExecutionIsolation.ALPINE_MUSL
    }
    for selection in alpine_concurrency_tests():
        if selection.staged_executable == "stress-test":
            assert selection.ignored
            assert selection.harness_arguments()[-3:] == (
                "--exact",
                "--ignored",
                "--nocapture",
            )
        else:
            assert not selection.ignored
            assert selection.staged_executable == "pkthere-unit-test"
            assert selection.harness_arguments()[-2:] == ("--exact", "--nocapture")
    assert len(
        {selection.evidence_id for selection in alpine_concurrency_tests()}
    ) == len(alpine_concurrency_tests())
    assert alpine_concurrency_tests_for_platform("linux") == alpine_concurrency_tests()
    assert alpine_concurrency_tests_for_platform("macos") == ()


def test_native_authority_stress_uses_its_generated_workflow_domain() -> None:
    assert len(native_authority_stress_tests()) == 1
    selection = native_authority_stress_tests()[0]
    assert selection.required_platforms
    linux_stress = tuple(
        selected
        for selected in alpine_concurrency_tests()
        if selected.staged_executable == "stress-test"
    )
    assert linux_stress
    assert authority_stress_tests_for_platform("linux") == ()
    for platform in NativePlatform:
        expected = (
            (selection,) if platform.value in selection.required_platforms else ()
        )
        assert authority_stress_tests_for_platform(platform.value) == expected


def test_staged_manifest_names_match_container_artifact_contract() -> None:
    for selection in (*privileged_icmp_tests(), raw_socket_reality_test()):
        discovered = tuple(
            row
            for row in release_evidence_tests()
            if row.evidence_id == selection.evidence_id
        )
        assert discovered == (selection,)
        assert selection.staged_executable


def test_raw_reality_not_platform_metadata_selects_privileged_topologies() -> None:
    all_tests = {selection.test_name for selection in privileged_icmp_tests()}
    assert {
        selection.test_name
        for selection in privileged_icmp_tests_after_raw_capability()
    } == all_tests
    assert privileged_icmp_tests_after_raw_capability() == privileged_icmp_tests()
    assert raw_socket_reality_test().required_platforms


def test_native_platform_names_match_ci_runners() -> None:
    assert native_platform("linux") is NativePlatform.LINUX
    assert native_platform("win32") is NativePlatform.WINDOWS
    assert native_platform("darwin") is NativePlatform.MACOS
    assert native_platform("freebsd14") is NativePlatform.FREEBSD


def _socket_terminal(
    capability: str, terminal: CapabilityTerminalKind, domain: str
) -> str:
    requested_case = {
        "connection_scenario": "direct-connected",
        "domain": domain,
        "operation": "icmp-dgram-receive-id",
        "policy_role": "upstream",
        "protocol": "icmp",
        "socket_path": "Datagram",
        "socket_type": "dgram",
        "target_domain": None,
    }
    payload = {
        "capability": capability,
        "terminal_result": {
            CapabilityTerminalKind.EXECUTED_PASS: {"kind": terminal.value},
            CapabilityTerminalKind.EXECUTED_FAIL: {
                "kind": terminal.value,
                "failed_stage": "renamed-stage-v1",
            },
            CapabilityTerminalKind.UNAVAILABLE: {
                "kind": terminal.value,
                "failure_class": "UnsupportedCandidate",
                "os_code": 91,
                "failed_stage": "socket-create-primary",
            },
            CapabilityTerminalKind.FALLBACK_EXECUTED: {
                "kind": terminal.value,
                "primary_failure": "UnsupportedCandidate",
                "primary_os_code": 91,
                "fallback_spec": {"path": "renamed-fallback-v1"},
                "fallback_evidence": "renamed-evidence-v1",
            },
        }[terminal],
        "requested_case": requested_case,
        "execution_fingerprint": {
            "architecture": "aarch64",
            "kernel_release": "test-kernel",
            "os": "test-os",
            "requested_case": requested_case,
            "requested_socket": {
                "domain": domain,
                "path": "Datagram",
                "protocol": 1,
                "socket_type": "dgram",
            },
        },
    }
    return "socket-reality " + json.dumps(payload, sort_keys=True)


def test_capability_semantics_require_source_derived_exact_capabilities() -> None:
    assert capability_owned_semantic_tests()
    for selection in capability_owned_semantic_tests():
        assert selection.capabilities
        assert "socket-reality" not in selection.capabilities
    source_capabilities = {
        record.evidence_id: record.capabilities for record in release_evidence_records()
    }
    for selection in release_evidence_tests():
        assert selection.capabilities == source_capabilities[selection.evidence_id]
        assert "socket-reality" not in selection.capabilities


def test_miri_batch_positive_filters_are_exact_for_colliding_test_names() -> None:
    selection = MiriBoundarySelection(
        label="collision",
        package="pkthere",
        target_flag="--lib",
        target_name=None,
        test_name="boundary::case_extra",
    )
    selected = exact_miri_batch_tests((selection.test_name,))
    assert selected == (selection.test_name,)
    arguments = selection.miri_batch_arguments("nightly", selected)
    harness_arguments = arguments[arguments.index("--") + 1 :]
    assert harness_arguments == (
        "--exact",
        "--nocapture",
        selection.test_name,
    )


@pytest.mark.parametrize(
    ("second_package", "second_target", "duplicate"),
    [
        ("sibling", "probe", False),
        ("first", "renamed", False),
        ("first", "probe", True),
    ],
)
def test_miri_identity_includes_exact_package_and_target(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    second_package: str,
    second_target: str,
    duplicate: bool,
) -> None:
    rows = tuple(
        {
            "label": f"owner-{ordinal}",
            "package": package,
            "target_flag": "--bin",
            "target_name": target,
            "test_name": "deep::sibling::same_case",
        }
        for ordinal, (package, target) in enumerate(
            [("first", "probe"), (second_package, second_target)]
        )
    )
    monkeypatch.setattr(
        miri_manifest, "candidate_plan_path", lambda: tmp_path / "plan.json"
    )
    monkeypatch.setattr(miri_manifest, "catalog_rows", Mock(return_value=rows))
    if duplicate:
        with pytest.raises(RuntimeError, match="identities are not unique"):
            miri_manifest.miri_boundary_tests()
    else:
        selections = miri_manifest.miri_boundary_tests()
        assert len(selections) == 2
        assert selections[0].test_name == selections[1].test_name


def test_socket_capability_terminal_parser_requires_exact_fingerprinted_cases() -> None:
    capability = "icmp_dgram_realized_echo_id"
    terminals = parse_socket_capability_terminals(
        "\n".join(
            (
                _socket_terminal(
                    capability, CapabilityTerminalKind.EXECUTED_PASS, "ipv4"
                ),
                _socket_terminal(
                    capability, CapabilityTerminalKind.FALLBACK_EXECUTED, "ipv6"
                ),
            )
        )
    )
    assert (
        capability_requirement_terminal(frozenset({capability}), terminals)
        is CapabilityTerminalKind.FALLBACK_EXECUTED
    )
    with pytest.raises(RuntimeError, match="omitted required capability"):
        capability_requirement_terminal(frozenset({"missing"}), terminals)
    with pytest.raises(RuntimeError, match="omitted required capability"):
        capability_requirement_terminal(
            frozenset({capability, "icmp_dgram_shared_fixed_id_reuse"}), terminals
        )


def test_runtime_capability_parser_requires_sealed_exact_probe_terminal() -> None:
    payload = {
        "capability": "renamed_peer_publication_v1",
        "terminal_result": {"kind": "ExecutedPass"},
        "execution_fingerprint": {
            "os": "linux",
            "architecture": "aarch64",
            "kernel_release": "test-kernel",
            "requested_case": {
                "domain": "ipv4",
                "target_domain": None,
                "operation": "icmp-dgram-shared-id",
                "protocol": "ICMP",
                "socket_type": "dgram",
                "policy_role": "upstream",
                "connection_scenario": "direct-connected",
                "socket_path": "Datagram",
            },
            "requested_socket": {
                "domain": "ipv4",
                "socket_type": "dgram",
                "protocol": 1,
                "path": "Datagram",
            },
            "configured_peer": "127.0.0.2",
            "worker_pairs": 1,
            "observed_socket_topology": [
                {
                    "flow_key": "flow-v1",
                    "listen_socket_evidence": {
                        "process_id": 7,
                        "role": "listener",
                        "domain": "ipv4",
                        "socket_slot": 0,
                        "generation": 1,
                    },
                    "upstream_socket_evidence": {
                        "process_id": 7,
                        "role": "upstream",
                        "domain": "ipv4",
                        "socket_slot": 0,
                        "generation": 1,
                    },
                    "upstream_local_filter": "local-v1",
                    "upstream_remote_filter": "remote-v1",
                }
            ],
            "timing_execution_domains": [
                {
                    "worker": 0,
                    "execution_domain_identity": 1,
                    "execution_domain_classified": 1,
                    "kernel_identity": 2,
                    "architecture_identity": 3,
                    "clock_backend_identity": 4,
                    "cpu_affinity_identity": 5,
                    "scheduler_policy_identity": 6,
                    "virtualization_identity": 7,
                    "ownership_topology_identity": 8,
                    "wait_strategy_identity": 9,
                    "timing_evidence_overflow": 0,
                }
            ],
            "stats_final_flush_incomplete": False,
            "stats_accounting_overflowed": False,
            "probe": "consumer-visible-publication-v1",
        },
    }
    terminals = parse_runtime_capability_terminals(
        "runtime-capability " + json.dumps(payload, sort_keys=True)
    )
    assert len(terminals) == 1
    assert terminals[0].result is CapabilityTerminalKind.EXECUTED_PASS

    fingerprint = cast(dict[str, Any], payload["execution_fingerprint"])
    requested_case = cast(dict[str, Any], fingerprint["requested_case"])
    timing_domain = cast(list[dict[str, Any]], fingerprint["timing_execution_domains"])[
        0
    ]
    socket_identity = cast(
        list[dict[str, Any]], fingerprint["observed_socket_topology"]
    )[0]["listen_socket_evidence"]

    shared = deepcopy(payload)
    shared_fp = cast(dict[str, Any], shared["execution_fingerprint"])
    shared_fp["worker_pairs"] = 2
    owners = shared_fp["observed_socket_topology"]
    owners.append(deepcopy(owners[0]))
    for field in ("listen_socket_evidence", "upstream_socket_evidence"):
        owners[1][field]["socket_slot"] = 1
    shared_fp["timing_execution_domains"].append(dict(timing_domain, worker=1))
    assert (
        len(
            parse_runtime_capability_terminals(
                "runtime-capability " + json.dumps(shared)
            )
        )
        == 1
    )
    owners[1]["flow_key"] = "foreign"
    with pytest.raises(RuntimeError, match="incomplete socket topology"):
        parse_runtime_capability_terminals("runtime-capability " + json.dumps(shared))
    owners[1]["flow_key"] = owners[0]["flow_key"]
    owners[1]["upstream_socket_evidence"]["socket_slot"] = 0
    with pytest.raises(RuntimeError, match="invalid socket identity"):
        parse_runtime_capability_terminals("runtime-capability " + json.dumps(shared))
    requested_case["protocol"] = "icmp"
    with pytest.raises(RuntimeError, match="wrong socket operation"):
        parse_runtime_capability_terminals("runtime-capability " + json.dumps(payload))
    requested_case["protocol"] = "ICMP"
    requested_case["operation"] = "icmp-dgram-fixed-id"
    with pytest.raises(RuntimeError, match="wrong socket operation"):
        parse_runtime_capability_terminals(
            "runtime-capability " + json.dumps(payload, sort_keys=True)
        )
    requested_case["operation"] = "icmp-dgram-shared-id"

    timing_domain["timing_evidence_overflow"] = 1
    with pytest.raises(RuntimeError, match="incomplete diagnostics"):
        parse_runtime_capability_terminals(
            "runtime-capability " + json.dumps(payload, sort_keys=True)
        )
    timing_domain["timing_evidence_overflow"] = 0

    socket_identity["role"] = "upstream"
    with pytest.raises(RuntimeError, match="invalid socket identity"):
        parse_runtime_capability_terminals(
            "runtime-capability " + json.dumps(payload, sort_keys=True)
        )
    socket_identity["role"] = "listener"

    line = "runtime-capability " + json.dumps(payload, sort_keys=True)
    with pytest.raises(RuntimeError, match="duplicate terminal"):
        parse_runtime_capability_terminals(f"{line}\n{line}")

    payload["terminal_result"] = {"kind": "ExecutedPass", "reason": "caller-selected"}
    with pytest.raises(RuntimeError, match="unsealed fields"):
        parse_runtime_capability_terminals(
            "runtime-capability " + json.dumps(payload, sort_keys=True)
        )

    payload["terminal_result"] = {
        "kind": "Unavailable",
        "reason": "PermissionDenied",
        "failed_stage": "peer-fixture-discovery",
    }
    with pytest.raises(RuntimeError, match="invalid fixture unavailability"):
        parse_runtime_capability_terminals(
            "runtime-capability " + json.dumps(payload, sort_keys=True)
        )


def test_unavailable_or_failed_socket_reality_never_becomes_behavioral_pass() -> None:
    capability = "icmp_dgram_shared_fixed_id_reuse"
    unavailable = parse_socket_capability_terminals(
        _socket_terminal(capability, CapabilityTerminalKind.UNAVAILABLE, "ipv4")
    )
    assert (
        capability_requirement_terminal(frozenset({capability}), unavailable)
        is CapabilityTerminalKind.UNAVAILABLE
    )
    failed = parse_socket_capability_terminals(
        _socket_terminal(capability, CapabilityTerminalKind.EXECUTED_FAIL, "ipv4")
    )
    assert (
        capability_requirement_terminal(frozenset({capability}), failed)
        is CapabilityTerminalKind.EXECUTED_FAIL
    )


def test_generic_udp_socket_truth_cannot_select_kernel_affinity_semantics() -> None:
    generic = parse_socket_capability_terminals(
        _socket_terminal(
            "udp_source_metadata_and_port_truth",
            CapabilityTerminalKind.EXECUTED_PASS,
            "ipv4",
        )
    )
    with pytest.raises(RuntimeError, match="omitted required capability"):
        capability_requirement_terminal(
            frozenset({"udp_kernel_flow_affinity_distribution"}), generic
        )


def test_os_filter_rejects_capability_selected_evidence_even_with_matching_metadata() -> (
    None
):
    selection = capability_owned_semantic_tests()[0]
    with pytest.raises(RuntimeError, match="cannot be filtered by OS metadata"):
        selections_for_platform(
            (selection,), next(iter(selection.required_platforms), "linux")
        )


def test_socket_terminal_rejects_debug_strings_and_incomplete_typed_variants() -> None:
    capability = "renamed_deep_socket_capability_v71"
    encoded = _socket_terminal(
        capability, CapabilityTerminalKind.EXECUTED_PASS, "ipv4"
    ).removeprefix("socket-reality ")
    payload = json.loads(encoded)
    payload["terminal_result"] = "ExecutedPass"
    with pytest.raises(TypeError, match="omitted terminal result"):
        parse_socket_capability_terminals(
            "socket-reality " + json.dumps(payload, sort_keys=True)
        )
    payload["terminal_result"] = {"kind": "Unavailable"}
    with pytest.raises(RuntimeError, match="terminal fields do not match Unavailable"):
        parse_socket_capability_terminals(
            "socket-reality " + json.dumps(payload, sort_keys=True)
        )


def test_semantic_selection_requires_complete_early_capability_binding() -> None:
    capability = "renamed_bound_capability_v73"
    terminals = parse_socket_capability_terminals(
        _socket_terminal(capability, CapabilityTerminalKind.EXECUTED_PASS, "ipv4")
    )
    require_capability_terminal_coverage(frozenset({capability}), terminals)
    with pytest.raises(RuntimeError, match="incomplete before semantic selection"):
        require_capability_terminal_coverage(
            frozenset({capability, "missing_deep_capability_v73"}), terminals
        )


def test_embedded_panic_completion_cannot_upgrade_ordinary_success() -> None:
    output = (
        "thread 'deep::renamed' panicked at nested.rs:9:2:\nexact invalidation\n"
        "diagnostic: test deep::renamed - should panic ... ok\n"
        "running 1 test\ntest deep::renamed ... ok\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    )
    require_executed_rust_tests(output, ("deep::renamed",), "fixture")
    with pytest.raises(RuntimeError, match="exact weakened-control failure"):
        require_selected_panic_message(output, "deep::renamed", "exact invalidation")
