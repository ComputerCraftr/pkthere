"""Authority process-policy tests."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

import pytest

from ci.pkthere_ci.ci_commands import AUTHORITY_PROFILE_NAME
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.evidence.registry import negative_authority_smoke_tests
from ci.pkthere_ci.evidence.types import EvidenceContract
from ci.pkthere_ci.miri_manifest import MiriBoundarySelection, miri_batches
from ci.pkthere_ci.platform_selection import NativePlatform
from ci.pkthere_ci.runner import TestRunner
from ci.pkthere_ci.selection_arguments import CargoTestSelection, TestScheduler
from ci.pkthere_ci.test_manifest import (
    alpine_concurrency_tests,
    loom_authority_tests,
    native_authority_stress_tests,
    native_authority_tests,
    positive_authority_tests,
)

ROOT = Path(__file__).resolve().parents[2]


def successful_rust_test_output(test_names: tuple[str, ...]) -> str:
    details = "".join(f"test {name} ... ok\n" for name in test_names)
    count = len(test_names)
    return f"running {count} tests\n{details}\ntest result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"


@pytest.mark.parametrize("omit_completion", [False, True])
def test_miri_runs_each_boundary_once_with_exact_completion(
    tmp_path: Path,
    omit_completion: bool,
    noncandidate_runner_environment: None,
) -> None:
    selections = tuple(
        MiriBoundarySelection(
            f"renamed-boundary-{index}",
            "synthetic-package",
            "--test",
            "first" if index < 33 else "second",
            f"deep::renamed::case_{index}",
        )
        for index in range(35)
    )
    observed: list[tuple[str, ...]] = []

    def execute(_label: str, command: tuple[str, ...], **_: object) -> CommandResult:
        harness = command[command.index("--") + 1 :]
        assert harness[:2] == ("--exact", "--nocapture")
        selected = harness[2:]
        observed.append(selected)
        completed = selected[:-1] if omit_completion else selected
        return CommandResult(
            command, 0, successful_rust_test_output(completed), "", 0.1
        )

    runner = TestRunner(tmp_path / "miri-fixture.log", platform=NativePlatform.MACOS)
    with (
        patch("ci.pkthere_ci.runner.miri_boundary_tests", return_value=selections),
        patch.object(runner, "_run_commands"),
        patch.object(runner, "_run", side_effect=execute),
        patch.object(runner, "_record_cargo_execution_receipt") as record_receipt,
    ):
        if omit_completion:
            with pytest.raises(RuntimeError, match="executed set differs"):
                runner.miri_boundaries()
            record_receipt.assert_not_called()
        else:
            runner.miri_boundaries()
            assert len(observed) == 4
            assert sorted(map(len, observed)) == [1, 2, 16, 16]
            assert sorted(test for target in observed for test in target) == sorted(
                selection.test_name for selection in selections
            )
            assert record_receipt.call_count == len(selections)
            assert {call.args[2] for call in record_receipt.call_args_list} == {
                selection.label for selection in selections
            }
            selected_by_owner = {
                call.args[2]: (
                    call.args[1],
                    call.kwargs["owner_selected"],
                )
                for call in record_receipt.call_args_list
            }
            for selection in selections:
                batch, owner_selected = selected_by_owner[selection.label]
                assert owner_selected == (selection.test_name,)
                assert selection.test_name in batch


def test_miri_duplicate_across_batches_is_rejected_before_execution() -> None:
    cases = tuple(
        MiriBoundarySelection(str(i), "unit", "--bin", "program", f"nested::item{i}")
        for i in range(32)
    )
    with pytest.raises(RuntimeError, match="more than once"):
        miri_batches((*cases, replace(cases[0], label="alternate")))


def test_miri_rejects_duplicate_owner_across_different_targets() -> None:
    first = MiriBoundarySelection("same-owner", "first", "--lib", None, "scope::one")
    second = MiriBoundarySelection("same-owner", "second", "--bin", "app", "scope::two")
    with pytest.raises(RuntimeError, match="duplicate owner"):
        miri_batches((first, second))
    with pytest.raises(RuntimeError, match="missing or duplicate owner"):
        miri_batches((replace(first, label=""),))
    with pytest.raises(RuntimeError, match="zero or empty"):
        miri_batches((replace(first, test_name=""),))


@pytest.mark.parametrize("exit_code", [1, 101, -9])
@pytest.mark.parametrize("cargo_owned", [False, True])
def test_test_completion_cannot_override_nonzero_process_status(
    tmp_path: Path, exit_code: int, cargo_owned: bool
) -> None:
    result = CommandResult(
        ("synthetic-test",),
        exit_code,
        successful_rust_test_output(("nested::case",)),
        "",
        0.1,
    )
    runner = TestRunner(tmp_path / "test.log")
    operation = (
        runner._require_cargo_test_execution
        if cargo_owned
        else runner._require_test_execution
    )
    with (
        patch.object(runner, "_record_cargo_execution_receipt") as cargo_receipt,
        patch.object(runner, "_record_execution_receipt") as direct_receipt,
        pytest.raises(RuntimeError, match="process exited with status"),
    ):
        operation(result, ("nested::case",), "renamed-owner")
    cargo_receipt.assert_not_called()
    direct_receipt.assert_not_called()


@pytest.mark.parametrize("defect", ["empty", "duplicate-id", "duplicate-selector"])
def test_authority_executable_selection_rejects_empty_or_duplicate_owners_before_build(
    tmp_path: Path, defect: str
) -> None:
    first = CargoTestSelection(
        evidence_id="renamed-owner",
        package="renamed-package",
        target_flag="--bin",
        target_name="renamed-target",
        test_name="deep::first",
        staged_executable="renamed-test",
        required_platforms=frozenset({"linux"}),
        ignored=False,
        evidence_class="production-core",
        ci_phase="authority",
    )
    second = replace(first, evidence_id="second-owner", test_name="deep::second")
    selections = {
        "empty": (),
        "duplicate-id": (first, replace(second, evidence_id=first.evidence_id)),
        "duplicate-selector": (first, replace(second, test_name=first.test_name)),
    }[defect]
    runner = TestRunner(tmp_path / "owner.log", platform=NativePlatform.LINUX)
    with (
        patch("ci.pkthere_ci.runner.cargo_executables") as build,
        pytest.raises(RuntimeError, match="zero|duplicate"),
    ):
        runner._authority_evidence_executables(selections, {}, "renamed authority")
    build.assert_not_called()


@pytest.mark.parametrize(
    "defect",
    ["empty-native", "empty-loom", "duplicate-across-schedulers", "wrong-scheduler"],
)
def test_authority_phase_rejects_missing_or_conflicting_owner_groups_before_build(
    tmp_path: Path, defect: str
) -> None:
    native = CargoTestSelection(
        evidence_id="native-owner",
        package="pkthere",
        target_flag="--bin",
        target_name="pkthere",
        test_name="scope::native",
        staged_executable="test-app",
        required_platforms=frozenset({"linux"}),
        ignored=False,
        evidence_class="production-core",
        ci_phase="authority",
    )
    loom = replace(
        native,
        evidence_id="loom-owner",
        test_name="scope::loom",
        scheduler=TestScheduler.LOOM,
    )
    if defect == "duplicate-across-schedulers":
        loom = replace(loom, evidence_id=native.evidence_id)
    elif defect == "wrong-scheduler":
        loom = replace(loom, scheduler=TestScheduler.NATIVE)

    def select(
        _platform: NativePlatform, scheduler: TestScheduler
    ) -> tuple[tuple[CargoTestSelection, ...], tuple[CargoTestSelection, ...]]:
        if (scheduler is TestScheduler.NATIVE and defect == "empty-native") or (
            scheduler is TestScheduler.LOOM and defect == "empty-loom"
        ):
            return (), ()
        return ((native,) if scheduler is TestScheduler.NATIVE else (loom,)), ()

    runner = TestRunner(tmp_path / "authority.log", platform=NativePlatform.LINUX)
    with (
        patch("ci.pkthere_ci.runner.candidate_plan_phase", return_value=nullcontext()),
        patch("ci.pkthere_ci.runner.authority_tests_for_platform", side_effect=select),
        patch.object(runner, "_begin_behavioral_phase") as begin,
        pytest.raises(RuntimeError, match="zero, duplicate, or misclassified"),
    ):
        runner.authority_audit()
    begin.assert_not_called()


def test_candidate_miri_failure_cannot_commit_phase_success(tmp_path: Path) -> None:
    selection = MiriBoundarySelection(
        "renamed-boundary", "synthetic-package", "--test", "owner", "deep::case"
    )
    runner = TestRunner(tmp_path / "miri-candidate-failure.log")
    with (
        patch("ci.pkthere_ci.runner.miri_boundary_tests", return_value=(selection,)),
        patch(
            "ci.pkthere_ci.runner.load_ci_tool_versions",
            return_value=SimpleNamespace(miri_toolchain="nightly-test"),
        ),
        patch.object(runner, "_begin_behavioral_phase", return_value=True),
        patch.object(
            runner,
            "_miri_boundaries_bound",
            side_effect=RuntimeError("Miri boundary failed"),
        ),
        patch.object(runner, "_finish_behavioral_phase") as finish,
        pytest.raises(RuntimeError, match="Miri boundary failed"),
    ):
        runner.miri_boundaries()
    finish.assert_called_once_with(True, succeeded=False)


def authority_result_for(
    app_executable: str, test_executable: str, stress_executable: str
) -> Callable[..., CommandResult]:
    socket_policy_executable = f"{test_executable}-socket-policy"
    authority_selections = (
        *positive_authority_tests(),
        *negative_authority_smoke_tests(),
        *native_authority_stress_tests(),
    )

    def selection_executable(selection: CargoTestSelection) -> str:
        staged = selection.staged_executable
        if staged == "stress-test":
            return stress_executable
        if selection.package == "pkthere-socket-policy":
            return socket_policy_executable
        target_flag = selection.target_flag
        target_name = selection.target_name
        if target_flag == "--test":
            return f"{test_executable}-{str(target_name).replace('_', '-')}"
        return test_executable

    owner_executables = {
        (
            selection.package,
            selection.target_flag,
            selection.target_name,
        ): selection_executable(selection)
        for selection in authority_selections
    }
    selections_by_discovered_executable = {
        executable: tuple(
            selection
            for selection in authority_selections
            if selection_executable(selection) == executable
        )
        for executable in frozenset(owner_executables.values())
    }

    def authority_result(command: tuple[str, ...], **_: object) -> CommandResult:
        command = tuple(command)
        if "--message-format=json-render-diagnostics" in command:
            package = command[command.index("-p") + 1]
            if "--test" in command:
                target_flag = "--test"
                target_name = command[command.index("--test") + 1]
            elif "--bin" in command:
                target_flag = "--bin"
                target_name = command[command.index("--bin") + 1]
            else:
                target_flag = "--lib"
                target_name = None
            if command[1] == "build":
                executable = app_executable
                target_name = "pkthere"
            else:
                executable = owner_executables[package, target_flag, target_name]
            cargo_target_name = (
                package.replace("-", "_") if target_name is None else target_name
            )
            stdout = (
                f'{{"reason":"compiler-artifact","target":{{"name":"{cargo_target_name}"}},"executable":"{executable}"}}\n'
                '{"reason":"build-finished","success":true}\n'
            )
        elif (
            len(command) == 2
            and command[1] == "--list"
            and (command[0] in selections_by_discovered_executable)
        ):
            listed = selections_by_discovered_executable[command[0]]
            stdout = "".join(f"{selection.test_name}: test\n" for selection in listed)
            stdout += f"\n{len(listed)} tests, 0 benchmarks\n"
        elif command == (stress_executable, "--list", "--ignored"):
            stdout = "".join(
                f"{selection.test_name}: test\n"
                for selection in (
                    *alpine_concurrency_tests(),
                    *native_authority_stress_tests(),
                )
                if selection.staged_executable == "stress-test"
            )
        elif command[0] in {*selections_by_discovered_executable, stress_executable}:
            selected = (
                (command[1],)
                if "--exact" in command
                else tuple(
                    selection.test_name for selection in native_authority_tests()
                )
            )
            stdout = successful_rust_test_output(selected)
            for test in selected:
                expectation = next(
                    (
                        selection.expected_failure
                        for selection in authority_selections
                        if selection.test_name == test
                    ),
                    None,
                )
                if expectation is not None:
                    stdout = (
                        f"thread '{test}' panicked at fixture.rs:1:1:\n{expectation}\n"
                        + stdout.replace(
                            f"test {test} ... ok", f"test {test} - should panic ... ok"
                        )
                    )
        else:
            stdout = ""
        return CommandResult(
            argv=command, returncode=0, stdout=stdout, stderr="", duration_seconds=0.1
        )

    return authority_result


@pytest.fixture
def synthetic_authority_selections(
    noncandidate_runner_environment: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise runner orchestration without borrowing source-discovery results."""
    base = CargoTestSelection(
        evidence_id="renamed-native",
        package="pkthere",
        target_flag="--bin",
        target_name="pkthere",
        test_name="renamed::native",
        staged_executable="fixture-test",
        required_platforms=frozenset({"linux"}),
        ignored=False,
        evidence_class="production-core",
        ci_phase="authority",
    )
    native = base
    loom = replace(
        base,
        evidence_id="renamed-loom",
        test_name="renamed::loom",
        scheduler=TestScheduler.LOOM,
    )
    allocation = replace(
        base,
        evidence_id="renamed-allocation",
        test_name="renamed::allocation",
        ci_phase="allocation",
    )
    negative_native = replace(
        base,
        evidence_id="renamed-negative-native",
        test_name="renamed::negative_native",
        evidence_class="negative-control",
        expected_failure="weakened native",
    )
    negative_loom = replace(
        negative_native,
        evidence_id="renamed-negative-loom",
        test_name="renamed::negative_loom",
        scheduler=TestScheduler.LOOM,
        expected_failure="weakened loom",
    )
    negative_allocation = replace(
        negative_native,
        evidence_id="renamed-negative-allocation",
        test_name="renamed::negative_allocation",
        ci_phase="allocation",
    )
    stress = replace(
        base,
        evidence_id="renamed-stress",
        test_name="renamed::stress",
        target_flag="--test",
        target_name="stress",
        staged_executable="stress-test",
        ci_phase="stress",
    )
    positive = (native, loom, allocation)
    negative = (negative_native, negative_loom, negative_allocation)

    def select(
        _platform: NativePlatform, scheduler: TestScheduler
    ) -> tuple[tuple[CargoTestSelection, ...], tuple[CargoTestSelection, ...]]:
        return (
            tuple(
                item
                for item in positive
                if item.scheduler is scheduler and item.ci_phase == "authority"
            ),
            tuple(
                item
                for item in negative
                if item.scheduler is scheduler and item.ci_phase == "authority"
            ),
        )

    def reject_live(_root: Path) -> tuple[Path | None, str]:
        raise AssertionError(
            "synthetic authority unit invoked live candidate discovery"
        )

    monkeypatch.setattr(
        "ci.pkthere_ci.candidate_plan._generated_candidate_plan_result", reject_live
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.runner.candidate_plan_phase", Mock(return_value=nullcontext())
    )
    monkeypatch.setattr("ci.pkthere_ci.runner.authority_tests_for_platform", select)
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.positive_authority_tests",
        Mock(return_value=positive),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.negative_authority_smoke_tests",
        Mock(return_value=negative),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.native_authority_tests",
        Mock(return_value=(native, allocation)),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.loom_authority_tests",
        Mock(return_value=(loom,)),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.native_authority_stress_tests",
        Mock(return_value=(stress,)),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.alpine_concurrency_tests",
        Mock(return_value=(stress,)),
    )
    contracts = {
        item.evidence_id: EvidenceContract("renamed-invariant", item.evidence_class)
        for item in (*positive, *negative)
    }
    monkeypatch.setattr(
        "ci.pkthere_ci.test_manifest.evidence_contracts", Mock(return_value=contracts)
    )


def test_deep_authority_audit_rejects_duration_bounded_partial_evidence(
    noncandidate_runner_environment: None,
) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        runner = TestRunner(
            Path(temporary) / "deep-authority.log", platform=NativePlatform.LINUX
        )
        with (
            patch.dict(os.environ, {"PKTHERE_LOOM_DEEP_DURATION_SECS": "1"}),
            pytest.raises(RuntimeError, match="forbids duration-bounded"),
        ):
            runner.authority_audit(deep=True)


def test_authority_audit_rejects_zero_test_success(
    synthetic_authority_selections: None,
) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
        test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
        stress_executable = str(Path(temporary) / "stress-authority-audit-test")
        normal_result = authority_result_for(
            app_executable, test_executable, stress_executable
        )
        missed = loom_authority_tests()[0]

        def fake_green(command: tuple[str, ...], **kwargs: object) -> CommandResult:
            if tuple(command) == missed.executable_arguments(test_executable):
                return CommandResult(
                    argv=tuple(command),
                    returncode=0,
                    stdout="running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s\n",
                    stderr="",
                    duration_seconds=0.1,
                )
            return normal_result(tuple(command), **kwargs)

        mocked_runner = Mock(spec=CommandRunner)
        mocked_runner.run.side_effect = fake_green
        runner = TestRunner(
            Path(temporary) / "runner.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.LINUX,
        )
        with pytest.raises(RuntimeError, match=missed.test_name):
            runner.authority_audit()


def test_authority_audit_uses_the_feature_and_an_isolated_target(
    synthetic_authority_selections: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    with tempfile.TemporaryDirectory() as temporary:
        app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
        test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
        stress_executable = str(Path(temporary) / "stress-authority-audit-test")
        mocked_runner.run.side_effect = authority_result_for(
            app_executable, test_executable, stress_executable
        )
        runner = TestRunner(
            Path(temporary) / "runner.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.LINUX,
        )
        with patch.dict(os.environ):
            os.environ.pop("PKTHERE_AUTHORITY_TARGET_DIR", None)
            runner.authority_audit()
    calls = mocked_runner.run.call_args_list
    negative_schedulers = {
        selection.executable_arguments(test_executable): selection.scheduler
        for selection in negative_authority_smoke_tests()
        if selection.ci_phase == "authority"
    }
    negative_commands = set(negative_schedulers)
    observed_commands = {tuple(call.args[0]) for call in calls}
    assert negative_commands.issubset(observed_commands)
    shared_allocation_commands = {
        selection.executable_arguments(test_executable)
        for selection in (
            *positive_authority_tests(),
            *negative_authority_smoke_tests(),
        )
        if selection.ci_phase == "allocation"
    }
    assert shared_allocation_commands.isdisjoint(observed_commands), (
        "authority audit must not duplicate allocation-owned native evidence"
    )
    stress_selections = tuple(
        selection
        for selection in alpine_concurrency_tests()
        if selection.staged_executable == "stress-test"
    )
    stress_commands = {
        selection.executable_arguments(stress_executable)
        for selection in stress_selections
    }
    assert stress_commands.isdisjoint(observed_commands), (
        "authority audit must not duplicate release-stress execution ownership"
    )
    for call in calls:
        if tuple(call.args[0]) in negative_commands:
            if negative_schedulers[tuple(call.args[0])] is TestScheduler.LOOM:
                assert call.kwargs["env"]["RUSTFLAGS"] == "--cfg loom"
            else:
                assert "RUSTFLAGS" not in call.kwargs["env"]
    build_calls = [
        call
        for call in calls
        if "--message-format=json-render-diagnostics" in call.args[0]
    ]
    runtime_build = next(call for call in build_calls if call.args[0][1] == "build")
    model_build = next(
        call
        for call in build_calls
        if call.args[0][1] == "test"
        and "--bin" in call.args[0]
        and (call.args[0][call.args[0].index("--bin") + 1] == "pkthere")
        and (call.kwargs["env"].get("RUSTFLAGS") == "--cfg loom")
    )
    assert "RUSTFLAGS" not in runtime_build.kwargs["env"]
    runtime_target = Path(runtime_build.kwargs["env"]["CARGO_TARGET_DIR"])
    model_target = Path(model_build.kwargs["env"]["CARGO_TARGET_DIR"])
    assert runtime_target.parent == model_target.parent
    assert runtime_target.parent == ROOT / "target/authority-audit"
    assert runtime_target.name == "runtime"
    assert model_build.kwargs["env"]["RUSTFLAGS"] == "--cfg loom"
    assert model_target.name == "model"
    arguments = mocked_runner.run.call_args
    command = arguments.args[0]
    environment = arguments.kwargs["env"]
    assert (
        model_build.args[0][model_build.args[0].index("--profile") + 1]
        == AUTHORITY_PROFILE_NAME
    )
    assert command[0] == test_executable
    assert environment["TEST_APP_BIN"] == app_executable
    assert environment["RUSTFLAGS"] == "--cfg loom"
    assert command in {
        selection.executable_arguments(test_executable)
        for selection in loom_authority_tests()
    }
    assert Path(environment["CARGO_TARGET_DIR"]) == model_target


def test_authority_audit_accepts_an_external_target_directory(
    synthetic_authority_selections: None,
) -> None:
    mocked_runner = Mock(spec=CommandRunner)
    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary) / "authority-target"
        app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
        test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
        stress_executable = str(Path(temporary) / "stress-authority-audit-test")
        mocked_runner.run.side_effect = authority_result_for(
            app_executable, test_executable, stress_executable
        )
        runner = TestRunner(
            Path(temporary) / "runner.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.LINUX,
        )
        with patch.dict(os.environ, {"PKTHERE_AUTHORITY_TARGET_DIR": str(target)}):
            runner.authority_audit()
    observed_targets = {
        Path(call.kwargs["env"]["CARGO_TARGET_DIR"])
        for call in mocked_runner.run.call_args_list
    }
    assert {path.name for path in observed_targets} == {"runtime", "model"}
    assert {path.parent for path in observed_targets} == {target}
    assert len({path.parent for path in observed_targets}) == 1


def test_freebsd_authority_audit_does_not_duplicate_release_stress(
    noncandidate_runner_environment: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "ci.pkthere_ci.runner.candidate_plan_phase", Mock(return_value=nullcontext())
    )
    native = CargoTestSelection(
        evidence_id="fixture-native",
        package="pkthere",
        target_flag="--bin",
        target_name="pkthere",
        test_name="fixture::native",
        staged_executable="fixture-native",
        required_platforms=frozenset({"freebsd"}),
        ignored=False,
        evidence_class="production-core",
        ci_phase="authority",
    )
    loom = replace(
        native,
        evidence_id="fixture-loom",
        test_name="fixture::loom",
        scheduler=TestScheduler.LOOM,
    )
    stress = replace(
        native,
        evidence_id="fixture-stress",
        test_name="fixture::stress",
        target_flag="--test",
        target_name="stress",
        staged_executable="stress-test",
        ci_phase="stress",
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.positive_authority_tests",
        lambda: (native, loom),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.negative_authority_smoke_tests",
        lambda: (),
    )
    monkeypatch.setattr(
        "ci.tests.test_authority_process_policy.native_authority_stress_tests",
        lambda: (stress,),
    )

    def authority_for_platform(
        _platform: NativePlatform, scheduler: TestScheduler
    ) -> tuple[tuple[CargoTestSelection, ...], tuple[CargoTestSelection, ...]]:
        return ((native,) if scheduler is TestScheduler.NATIVE else (loom,)), ()

    monkeypatch.setattr(
        "ci.pkthere_ci.runner.authority_tests_for_platform", authority_for_platform
    )
    monkeypatch.setattr(
        "ci.pkthere_ci.test_manifest.evidence_contracts",
        lambda: {
            item.evidence_id: EvidenceContract("fixture-invariant", item.evidence_class)
            for item in (native, loom)
        },
    )
    mocked_runner = Mock(spec=CommandRunner)
    with tempfile.TemporaryDirectory() as temporary:
        app_executable = str(Path(temporary) / "pkthere-authority-audit-app")
        test_executable = str(Path(temporary) / "pkthere-authority-audit-test")
        stress_executable = str(Path(temporary) / "stress-authority-audit-test")
        mocked_runner.run.side_effect = authority_result_for(
            app_executable, test_executable, stress_executable
        )
        runner = TestRunner(
            Path(temporary) / "runner.log",
            runner=cast(CommandRunner, mocked_runner),
            platform=NativePlatform.FREEBSD,
        )
        runner.authority_audit()
    observed = {tuple(call.args[0]) for call in mocked_runner.run.call_args_list}
    assert native.executable_arguments(test_executable) in observed
    assert loom.executable_arguments(test_executable) in observed
    assert stress.executable_arguments(stress_executable) not in observed


def renamed_stress_selections() -> tuple[CargoTestSelection, ...]:
    return tuple(
        CargoTestSelection(
            evidence_id=f"renamed-stress-{index}",
            package="pkthere",
            target_flag="--test",
            target_name="renamed_stress",
            test_name=f"deep::renamed::case_{index}",
            staged_executable="renamed-stress-test",
            required_platforms=frozenset({"macos"}),
            ignored=index != 0,
            evidence_class="negative-control" if index == 2 else "production-core",
            ci_phase="stress",
            expected_failure="exact weakened invariant" if index == 2 else None,
        )
        for index in range(3)
    )


@pytest.mark.parametrize(
    "outcome",
    [
        "pass",
        "missing-listed",
        "duplicate-listed",
        "missing-list-total",
        "wrong-list-total",
        "extra-list-output",
        "zero",
        "wrong-test",
        "ignored",
        "duplicate-completion",
        "wrong-panic",
    ],
)
def test_release_stress_builds_each_target_once_and_checks_direct_execution(
    tmp_path: Path,
    outcome: str,
    noncandidate_runner_environment: None,
) -> None:
    selections = renamed_stress_selections()
    app = tmp_path / "cargo-resolved-forwarder"
    executable = tmp_path / "cargo-resolved-test"
    observed: list[tuple[str, ...]] = []

    def execute(command: tuple[str, ...], **kwargs: object) -> CommandResult:
        command = tuple(command)
        observed.append(command)
        if command[0] == "cargo":
            assert command[1] in {"build", "test"}
            assert "--message-format=json-render-diagnostics" in command
            assert "--locked" in command
            assert command[command.index("--profile") + 1] == AUTHORITY_PROFILE_NAME
            assert command[command.index("--features") + 1] == "authority-audit"
            if command[1] == "build":
                target, path = "pkthere", app
            else:
                assert "--no-run" in command
                target, path = "renamed_stress", executable
                assert command[command.index("--test") + 1] == target
            output = "\n".join(
                map(
                    json.dumps,
                    (
                        {
                            "reason": "compiler-artifact",
                            "target": {"name": target},
                            "executable": str(path),
                        },
                        {"reason": "build-finished", "success": True},
                    ),
                )
            )
        else:
            environment = kwargs["env"]
            assert isinstance(environment, dict)
            assert environment["TEST_APP_BIN"] == str(app)
            assert command[0] == str(executable)
            if command[1:] == ("--list",):
                listed = tuple(selection.test_name for selection in selections)
                if outcome == "missing-listed":
                    listed = listed[:-1]
                elif outcome == "duplicate-listed":
                    listed = (*listed, listed[-1])
                output = "".join(f"{name}: test\n" for name in listed)
                if outcome != "missing-list-total":
                    count = len(listed) + (outcome == "wrong-list-total")
                    output += f"\n{count} tests, 0 benchmarks\n"
                if outcome == "extra-list-output":
                    output += "unexpected trailing output\n"
            else:
                selection = next(
                    item for item in selections if item.test_name == command[1]
                )
                assert command == selection.executable_arguments(str(executable))
                selected: tuple[str, ...] = (selection.test_name,)
                if outcome == "zero":
                    selected = ()
                elif outcome == "wrong-test":
                    selected = ("foreign::test",)
                elif outcome == "duplicate-completion":
                    selected = (*selected, *selected)
                output = successful_rust_test_output(selected)
                if outcome == "ignored":
                    output = output.replace(" ... ok", " ... ignored").replace(
                        "1 passed; 0 failed; 0 ignored", "0 passed; 0 failed; 1 ignored"
                    )
                if selection.expected_failure is not None:
                    message = (
                        "unrelated panic"
                        if outcome == "wrong-panic"
                        else selection.expected_failure
                    )
                    output = (
                        f"thread '{selection.test_name}' panicked at fixture.rs:1:1:\n{message}\n"
                        + output.replace(" ... ok", " - should panic ... ok")
                    )
        return CommandResult(command, 0, output, "", 0.1)

    transport = Mock(spec=CommandRunner)
    transport.run.side_effect = execute
    runner = TestRunner(
        tmp_path / "stress.log", runner=transport, platform=NativePlatform.MACOS
    )
    contracts = {
        selection.evidence_id: EvidenceContract(
            "renamed-invariant", selection.evidence_class
        )
        for selection in selections
    }
    with (
        patch(
            "ci.pkthere_ci.runner.authority_stress_tests_for_platform",
            return_value=selections,
        ),
        patch("ci.pkthere_ci.test_manifest.evidence_contracts", return_value=contracts),
    ):
        if outcome == "pass":
            runner.release_stress()
            assert [command for command in observed if command[0] != "cargo"] == [
                (str(executable), "--list"),
                *(
                    selection.executable_arguments(str(executable))
                    for selection in selections
                ),
            ]
        else:
            with pytest.raises(RuntimeError):
                runner.release_stress()
    assert sum(command[0] == "cargo" for command in observed) == 2
    if outcome in {
        "missing-listed",
        "duplicate-listed",
        "missing-list-total",
        "wrong-list-total",
        "extra-list-output",
    }:
        assert [command for command in observed if command[0] != "cargo"] == [
            (str(executable), "--list")
        ]


@pytest.mark.parametrize("invalid", ["empty", "duplicate-id", "duplicate-selector"])
def test_release_stress_rejects_ambiguous_selection_before_build_and_restores_log(
    tmp_path: Path,
    invalid: str,
    noncandidate_runner_environment: None,
) -> None:
    first, second, _ = renamed_stress_selections()
    selections = {
        "empty": (),
        "duplicate-id": (first, replace(second, evidence_id=first.evidence_id)),
        "duplicate-selector": (first, replace(second, test_name=first.test_name)),
    }[invalid]
    runner = TestRunner(tmp_path / "original.log", platform=NativePlatform.MACOS)
    with (
        patch(
            "ci.pkthere_ci.runner.authority_stress_tests_for_platform",
            return_value=selections,
        ),
        patch("ci.pkthere_ci.runner.cargo_executables") as build,
        pytest.raises(RuntimeError, match="zero|duplicate"),
    ):
        runner.release_stress(log_file=tmp_path / "alternate.log")
    build.assert_not_called()
    assert runner.log_file == tmp_path / "original.log"
