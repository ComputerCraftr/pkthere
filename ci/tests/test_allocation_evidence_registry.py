from __future__ import annotations

import json
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from ci.pkthere_ci import candidate_plan
from ci.pkthere_ci import runner as runner_module
from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.evidence.allocation_registry import (
    AllocationEvidenceOutcome,
    allocation_evidence_outcomes,
    bind_allocation_evidence_tests,
    load_allocation_evidence_records,
    require_exact_allocation_evidence_execution,
)
from ci.pkthere_ci.platform_selection import (
    NativePlatform,
    authority_tests_for_platform,
)
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.runner_support import ROOT
from ci.pkthere_ci.selection_arguments import CargoTestSelection, TestScheduler


def _row(
    owner_id: str = "hot-owner-v9",
    test: str = "scope::probe_v9",
    platform: str = "all",
    owner: str = "HotV9::serve_v9",
) -> dict[str, object]:
    return {
        "owner_id": owner_id,
        "kind": "hot",
        "platform": platform,
        "owner": owner,
        "owner_ast_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "test": test,
        "test_ast_hash": "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        "binding": "invoke",
        "execution_domain": "authority-model",
        "ci_phase": "allocation",
        "required_platforms": (
            ["macos", "renamed-platform", "windows"]
            if platform == "all"
            else [platform]
        ),
    }


def _allocation_selection(
    evidence_id: str,
    test_name: str,
    *,
    required_platforms: frozenset[str] = frozenset({"macos"}),
    scheduler: TestScheduler = TestScheduler.NATIVE,
    expected_failure: str | None = None,
) -> CargoTestSelection:
    return CargoTestSelection(
        evidence_id=evidence_id,
        package="pkthere",
        target_flag="--bin",
        target_name="pkthere",
        test_name=test_name,
        staged_executable="pkthere-test",
        required_platforms=required_platforms,
        ignored=False,
        evidence_class="production-core",
        ci_phase="allocation",
        scheduler=scheduler,
        expected_failure=expected_failure,
    )


def test_allocation_evidence_binding_is_exact_and_cfg_scoped() -> None:
    selected = _allocation_selection("measured-owner", "source::measured")
    windows_only = _allocation_selection(
        "windows-owner",
        "source::not-built-on-macos",
        required_platforms=frozenset({"windows"}),
    )
    assert runner_module._bind_allocation_evidence_selections(
        (selected, windows_only), "macos", {"source::measured": "bound::measured"}
    ) == {"source::measured": selected}

    for selections in (
        (_allocation_selection("renamed-owner", "renamed::missing"),),
        (
            _allocation_selection("first-owner", "source::measured"),
            _allocation_selection("duplicate-owner", "source::measured"),
        ),
        (
            _allocation_selection(
                "loom-owner", "source::measured", scheduler=TestScheduler.LOOM
            ),
        ),
        (
            _allocation_selection(
                "failure-owner",
                "source::measured",
                expected_failure="expected failure",
            ),
        ),
    ):
        with pytest.raises(RuntimeError, match="bind uniquely"):
            runner_module._bind_allocation_evidence_selections(
                selections, "macos", {"source::measured": "bound::measured"}
            )


def shared_authority_selection() -> CargoTestSelection:
    return CargoTestSelection(
        "shared-proof",
        "renamed-package",
        "--bin",
        "renamed-binary",
        "scope::probe_v9",
        "renamed-test",
        frozenset({"macos"}),
        False,
        "production-core",
        "allocation",
    )


def test_generated_allocation_authority_partition_preserves_union_without_double_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allocation = shared_authority_selection()
    authority = replace(
        allocation,
        evidence_id="distinct-authority",
        test_name="scope::other",
        ci_phase="authority",
    )
    before = (allocation, authority)
    monkeypatch.setattr(
        "ci.pkthere_ci.platform_selection.native_authority_tests", lambda: before
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.platform_selection.negative_authority_smoke_tests", lambda: ()
    )
    actual, negatives = authority_tests_for_platform(
        NativePlatform.MACOS, TestScheduler.NATIVE
    )
    assert not negatives
    allocation_tests = {allocation.test_name}
    authority_tests = {selection.test_name for selection in actual}
    assert not allocation_tests & authority_tests
    assert allocation_tests | authority_tests == {
        selection.test_name for selection in before
    }


@pytest.mark.parametrize("policy_result", ["failure", "zero-selected", "passed"])
def test_allocation_execution_requires_strict_policy_before_loading_discovery_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    policy_result: str,
    noncandidate_runner_environment: None,
) -> None:
    runner = TestRunner(tmp_path / "allocation-policy-order.log")
    monkeypatch.setattr(
        runner_module, "candidate_plan_phase", Mock(return_value=nullcontext())
    )
    events: list[str] = []

    def policy(
        _label: str, command: tuple[str, ...], **_kwargs: object
    ) -> CommandResult:
        events.append("strict-policy")
        assert "--exact" in command and "--locked" in command
        if policy_result == "failure":
            raise RuntimeError("structural allocation proof remains invalid")
        selected = command[command.index("--") - 1]
        output = (
            f"running 1 test\ntest {selected} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            if policy_result == "passed"
            else "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        return CommandResult(command, 0, output, "", 0.01)

    def discovery() -> None:
        events.append("discovery")
        raise RuntimeError("bounded fixture stops before building allocation tests")

    monkeypatch.setattr(runner, "_run", policy)
    monkeypatch.setattr(runner_module, "load_allocation_evidence_records", discovery)
    with pytest.raises(RuntimeError):
        runner.allocation_audit()
    assert events == (
        ["strict-policy", "discovery"]
        if policy_result == "passed"
        else ["strict-policy"]
    )


def test_candidate_allocation_failure_cannot_commit_phase_success(
    tmp_path: Path,
) -> None:
    runner = TestRunner(tmp_path / "allocation-candidate-failure.log")
    with (
        patch.object(runner_module, "candidate_plan_phase", return_value=nullcontext()),
        patch.object(runner, "_begin_behavioral_phase", return_value=True),
        patch.object(
            runner,
            "_allocation_audit_bound",
            side_effect=RuntimeError("measured executable failed"),
        ),
        patch.object(runner, "_finish_behavioral_phase") as finish,
        pytest.raises(RuntimeError, match="measured executable"),
    ):
        runner.allocation_audit()
    finish.assert_called_once_with(True, succeeded=False)


def test_allocation_listing_and_measurement_use_only_the_sealed_executable(
    tmp_path: Path,
    noncandidate_runner_environment: None,
) -> None:
    runner = TestRunner(tmp_path / "allocation-sealed.log")
    built = tmp_path / "shared-target/pkthere"
    sealed = tmp_path / "isolated/sealed/pkthere"
    record = Mock(owner_id="owner-v1", test="source::case")
    record.supported_on.return_value = True
    evidence_selection = Mock(
        scheduler=TestScheduler.NATIVE,
        expected_failure=None,
        test_name="source::case",
        evidence_id="evidence-owner-v1",
        required_platforms=frozenset({"macos"}),
    )
    evidence_record = Mock(
        ci_phase="allocation", required_platforms=frozenset({"macos"})
    )
    evidence_record.selection.return_value = evidence_selection
    commands: list[tuple[str, ...]] = []

    def execute(
        _label: str, command: tuple[str, ...], **_kwargs: object
    ) -> CommandResult:
        commands.append(command)
        return CommandResult(command, 0, "test source::case ... ok\n", "", 0.01)

    policy_command = ("cargo", "test", "--locked", "policy-case")
    build_arguments = ("test", "--locked", "-p", "pkthere", "--bin", "pkthere")
    with (
        patch.object(runner, "_run", side_effect=execute),
        patch.object(runner, "_validate_test_execution") as validate_execution,
        patch.object(runner, "_record_execution_receipt") as record_receipt,
        patch.object(runner, "_seal_candidate_artifact", return_value=sealed) as seal,
        patch(
            "ci.pkthere_ci.runner.load_allocation_evidence_records",
            return_value=(record,),
        ),
        patch(
            "ci.pkthere_ci.runner.authority_evidence_records",
            return_value=(evidence_record,),
        ),
        patch(
            "ci.pkthere_ci.runner.cargo_executables", return_value={"pkthere": built}
        ),
        patch(
            "ci.pkthere_ci.runner.bind_allocation_evidence_tests",
            return_value=("source::case",),
        ),
        patch("ci.pkthere_ci.runner.allocation_evidence_outcomes", return_value=()),
        patch("ci.pkthere_ci.runner.require_exact_allocation_evidence_execution"),
        patch("ci.pkthere_ci.runner.record_evidence_bindings"),
    ):
        runner._allocation_audit_bound(
            "allocation-policy", policy_command, build_arguments
        )
    seal.assert_called_once_with(built, "allocation-measured-application")
    assert commands[1][0] == str(sealed)
    assert commands[2][0] == str(sealed)
    assert validate_execution.call_args_list[0].args == (
        CommandResult(commands[0], 0, "test source::case ... ok\n", "", 0.01),
        ("allocation-policy",),
        "allocation-policy",
    )
    assert record_receipt.call_args_list[-2].args == (
        CommandResult(commands[2], 0, "test source::case ... ok\n", "", 0.01),
        ("source::case",),
        "owner-v1",
    )
    assert record_receipt.call_args_list[-1].args == (
        CommandResult(commands[2], 0, "test source::case ... ok\n", "", 0.01),
        ("source::case",),
        "evidence-owner-v1",
    )


def _allocation_registry(body: list[dict[str, object]], path: Path) -> Path:
    catalog = json.loads(path.read_text(encoding="utf-8"))
    catalog["allocation_evidence"] = body
    path.write_text(json.dumps(catalog), encoding="utf-8")
    return path


def test_default_registry_is_the_canonical_generated_catalog() -> None:
    assert load_allocation_evidence_records()


def test_registry_rejects_zero_duplicate_and_malformed_hash_rows(
    synthetic_candidate_plan: Path,
) -> None:
    for body, message in (
        ([], "empty"),
        ([_row(), _row()], "unique"),
        ([{**_row(), "owner_ast_hash": "decoy"}], "AST hash"),
        ([_row(platform="unowned-platform")], "escapes generated domain"),
        ([{**_row(), "execution_domain": "renamed-domain"}], "invalid execution"),
        ([{**_row(), "ci_phase": "authority"}], "invalid execution"),
        ([{**_row(), "required_platforms": ["macos", "macos"]}], "malformed"),
        (
            [{**_row(platform="windows"), "required_platforms": ["macos"]}],
            "projection differs",
        ),
    ):
        with pytest.raises(RuntimeError, match=message):
            load_allocation_evidence_records(
                _allocation_registry(body, synthetic_candidate_plan)
            )


def test_exact_execution_accepts_one_source_bound_owner(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry([_row()], synthetic_candidate_plan)
    )
    listing = "scope::probe_v9: test\n"
    execution = "running 1 test\ntest scope::probe_v9 ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    require_exact_allocation_evidence_execution(
        records, ("hot-owner-v9",), listing, ("scope::probe_v9",), execution
    )
    require_exact_allocation_evidence_execution(
        records,
        ("hot-owner-v9",),
        listing,
        ("scope::probe_v9",),
        {"scope::probe_v9": execution},
    )


def test_distinct_semantic_owners_may_share_local_display_names(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry(
            [_row("first-module-owner"), _row("second-module-owner")],
            synthetic_candidate_plan,
        )
    )
    assert len(records) == 2
    assert records[0].owner == records[1].owner
    assert records[0].owner_id != records[1].owner_id


def test_exact_execution_runs_one_composite_selector_once_for_every_owner(
    synthetic_candidate_plan: Path,
) -> None:
    registry = _allocation_registry(
        [
            _row("first-owner-v9"),
            _row(
                "second-owner-v9",
                owner="SecondV9::serve_v9",
            ),
        ],
        synthetic_candidate_plan,
    )
    records = load_allocation_evidence_records(registry)
    listing = "scope::probe_v9: test\n"
    execution = "running 1 test\ntest scope::probe_v9 ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
    require_exact_allocation_evidence_execution(
        records,
        ("first-owner-v9", "second-owner-v9"),
        listing,
        ("scope::probe_v9",),
        {"scope::probe_v9": execution},
    )


def test_source_test_binds_one_fully_qualified_executable_selector(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry([_row()], synthetic_candidate_plan)
    )
    listing = "deep::scope::probe_v9: test\n"
    assert bind_allocation_evidence_tests(records, listing) == (
        "deep::scope::probe_v9",
    )
    with pytest.raises(RuntimeError, match="bind one exact"):
        bind_allocation_evidence_tests(
            records, listing + "other::scope::probe_v9: test\n"
        )


def test_nonselected_cfg_owner_has_no_availability_terminal(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry(
            [
                _row("portable-owner-v9"),
                _row(
                    "windows-owner-v9",
                    "windows_probe_v9",
                    "windows",
                    "WindowsV9::drop",
                ),
            ],
            synthetic_candidate_plan,
        )
    )
    listing = "scope::probe_v9: test\n"
    selected = bind_allocation_evidence_tests(records, listing, "macos")
    outcomes = allocation_evidence_outcomes(
        records, "macos", {"scope::probe_v9": "scope::probe_v9"}
    )
    assert selected == ("scope::probe_v9",)
    assert len(outcomes) == 1
    assert outcomes[0].terminal_result == "ExecutedPass"


def test_cfg_excluded_owner_cannot_forge_an_unavailable_terminal(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry(
            [
                _row("portable-owner-v9"),
                _row(
                    "windows-owner-v9",
                    "windows_probe_v9",
                    "windows",
                    "WindowsV9::drop",
                ),
            ],
            synthetic_candidate_plan,
        )
    )
    execution = "running 1 test\ntest scope::probe_v9 ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    outcomes = allocation_evidence_outcomes(
        records, "macos", {"scope::probe_v9": "scope::probe_v9"}
    ) + (
        AllocationEvidenceOutcome(
            "windows-owner-v9",
            "macos",
            "Unavailable",
            "windows_probe_v9",
            None,
        ),
    )
    with pytest.raises(RuntimeError, match="every selected owner"):
        require_exact_allocation_evidence_execution(
            records,
            ("portable-owner-v9", "windows-owner-v9"),
            "scope::probe_v9: test\n",
            ("scope::probe_v9",),
            {"scope::probe_v9": execution},
            "macos",
            outcomes,
        )


def test_allocation_outcomes_cannot_swap_distinct_owner_selectors(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry(
            [
                _row("first-owner", "nested::first"),
                _row("second-owner", "nested::second"),
            ],
            synthetic_candidate_plan,
        )
    )
    selected = ("deep::nested::first", "deep::nested::second")
    listing = "".join(f"{name}: test\n" for name in selected)
    executions = {
        name: f"running 1 test\ntest {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        for name in selected
    }
    outcomes = allocation_evidence_outcomes(
        records, "macos", {"nested::first": selected[0], "nested::second": selected[1]}
    )
    require_exact_allocation_evidence_execution(
        records,
        ("first-owner", "second-owner"),
        listing,
        selected,
        executions,
        "macos",
        outcomes,
    )
    swapped = (
        replace(outcomes[0], selector=selected[1]),
        replace(outcomes[1], selector=selected[0]),
    )
    with pytest.raises(RuntimeError, match="exact ExecutedPass"):
        require_exact_allocation_evidence_execution(
            records,
            ("first-owner", "second-owner"),
            listing,
            selected,
            executions,
            "macos",
            swapped,
        )


def test_exact_execution_rejects_missing_per_test_output(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry([_row()], synthetic_candidate_plan)
    )
    with pytest.raises(RuntimeError, match="execution outputs"):
        require_exact_allocation_evidence_execution(
            records,
            ("hot-owner-v9",),
            "scope::probe_v9: test\n",
            ("scope::probe_v9",),
            {},
        )


def test_exact_execution_rejects_decoy_duplicate_ignored_and_failure(
    synthetic_candidate_plan: Path,
) -> None:
    records = load_allocation_evidence_records(
        _allocation_registry([_row()], synthetic_candidate_plan)
    )
    valid_listing = "scope::probe_v9: test\n"
    valid_execution = "running 1 test\ntest scope::probe_v9 ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    cases = (
        (("decoy-v9",), valid_listing, ("scope::probe_v9",), valid_execution),
        (
            ("hot-owner-v9",),
            valid_listing + "scope::probe_v9: test\n",
            ("scope::probe_v9",),
            valid_execution,
        ),
        (
            ("hot-owner-v9",),
            valid_listing,
            ("scope::probe_v9",),
            valid_execution.replace("... ok", "... ignored").replace(
                "1 passed; 0 failed; 0 ignored", "0 passed; 0 failed; 1 ignored"
            ),
        ),
        (
            ("hot-owner-v9",),
            valid_listing,
            ("scope::probe_v9",),
            valid_execution.replace("... ok", "... FAILED").replace(
                "test result: ok. 1 passed; 0 failed",
                "test result: FAILED. 0 passed; 1 failed",
            ),
        ),
    )
    for source_ids, listing, selections, execution in cases:
        with pytest.raises(RuntimeError):
            require_exact_allocation_evidence_execution(
                records, source_ids, listing, selections, execution
            )


@pytest.mark.parametrize("phase", ["authority", "allocation"])
@pytest.mark.parametrize("defect", ["none", "plan", "tree"])
def test_behavioral_phase_reuses_only_its_recaptured_candidate_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, defect: str
) -> None:
    plan = tmp_path / "first/candidate-plan.json"
    other = tmp_path / "second/candidate-plan.json"
    plan.parent.mkdir()
    other.parent.mkdir()
    plan.write_text("first", encoding="utf-8")
    other.write_text("second", encoding="utf-8")
    captures: list[Path] = []
    observed: list[Path] = []
    monkeypatch.delenv("PKTHERE_CANDIDATE_PLAN", raising=False)

    def capture(repository: Path) -> tuple[Path, str]:
        captures.append(repository)
        return (other if defect == "tree" and len(captures) > 1 else plan), ""

    def query() -> None:
        observed.append(candidate_plan.candidate_plan_path(ROOT))

    def authority_selection(
        _platform: NativePlatform, _scheduler: TestScheduler
    ) -> tuple[tuple[CargoTestSelection, ...], tuple[CargoTestSelection, ...]]:
        query()
        selection = _allocation_selection(
            f"owner-{_scheduler.value}",
            f"scope::{_scheduler.value}",
            scheduler=_scheduler,
        )
        return (selection,), ()

    def begin(_phase: str, _commands: tuple[tuple[str, ...], ...]) -> bool:
        query()
        return False

    def finish(_claimed: bool, *, succeeded: bool = False) -> None:
        assert succeeded
        query()

    def execute(*_args: object, **_kwargs: object) -> None:
        query()
        if defect == "plan":
            plan.write_text("changed", encoding="utf-8")

    runner = TestRunner(tmp_path / "phase.log", platform=NativePlatform.MACOS)
    monkeypatch.setattr(candidate_plan, "_generated_candidate_plan_result", capture)
    monkeypatch.setattr(
        runner_module, "authority_tests_for_platform", authority_selection
    )
    monkeypatch.setattr(runner, "_begin_behavioral_phase", begin)
    monkeypatch.setattr(runner, "_finish_behavioral_phase", finish)
    monkeypatch.setattr(runner, "_authority_audit_bound", execute)
    monkeypatch.setattr(runner, "_allocation_audit_bound", execute)
    operation = (
        runner.authority_audit if phase == "authority" else runner.allocation_audit
    )
    if defect == "none":
        operation()
        assert len(captures) == 2
        assert len(observed) == (5 if phase == "authority" else 3)
        assert all(value == plan for value in observed)
    else:
        with pytest.raises(
            RuntimeError, match="candidate (plan|tree) changed during phase"
        ):
            operation()
    assert candidate_plan.candidate_plan_path(ROOT) in (plan, other)
    assert len(captures) == (2 if defect == "plan" else 3)
