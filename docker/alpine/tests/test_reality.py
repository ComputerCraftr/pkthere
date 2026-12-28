from __future__ import annotations

import io
import json
import subprocess
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Self, cast
from unittest.mock import MagicMock, Mock, patch

import pytest

from ci.pkthere_ci.candidate_plan import candidate_plan_phase
from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.evidence.types import ArtifactIdentity
from ci.pkthere_ci.platform_selection import (
    alpine_concurrency_tests_for_platform,
    privileged_icmp_tests_after_raw_capability,
)
from ci.pkthere_ci.runner_support import (
    CapabilityTerminalKind,
    SocketCapabilityTerminal,
)
from ci.pkthere_ci.selection_arguments import CargoTestSelection, ExecutionIsolation
from ci.pkthere_ci.test_manifest import (
    RAW_ICMP_TEST_ENVIRONMENT,
    raw_socket_reality_test,
    unprivileged_socket_reality_tests,
)
from ci.pkthere_ci.timing import (
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    DOCKER_EXACT_TEST_TIMEOUT_SECONDS,
    DOCKER_LONG_STRESS_TIMEOUT_SECONDS,
    DOCKER_SUITE_TIMEOUT_SECONDS,
)
from docker.alpine.pkthere_harness import config, lossy_icmp_peer, processes, reality
from docker.alpine.pkthere_harness.config import (
    PKTHERE,
    PKTHERE_AUTHORITY_AUDIT,
    SOCKET_REALITY_TEST,
)
from docker.alpine.reality_budget import (
    alpine_test_timeout_seconds,
    development_evidence_budget,
    selected_reality_profile_budget,
)


@pytest.fixture
def renamed_selection(monkeypatch: pytest.MonkeyPatch) -> CargoTestSelection:
    """Unit input only; the full orchestration test still checks the real plan."""

    def forbidden_process(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("synthetic runner validation must not launch a process")

    monkeypatch.setattr(subprocess, "Popen", forbidden_process)
    return CargoTestSelection(
        evidence_id="renamed-capability-owner",
        package="renamed-package",
        target_flag="--test",
        target_name="renamed-target",
        test_name="renamed::deep::capability",
        staged_executable="renamed-tests",
        required_platforms=frozenset({"renamed-platform"}),
        ignored=True,
        evidence_class="capability-semantic",
        ci_phase="platform-native",
        capabilities=frozenset({"renamed-measured-capability"}),
    )


@pytest.fixture
def isolated_reality(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the public reality flow without starting external processes."""
    monkeypatch.setattr(reality, "_artifact_identity", MagicMock())
    monkeypatch.setattr(reality, "_require_unprivileged", MagicMock())
    monkeypatch.setattr(reality, "_require_unchanged", MagicMock())
    monkeypatch.setattr(reality, "_prepare_privileged_copy", MagicMock())
    monkeypatch.setattr(reality, "_destroy_privileged_copy", MagicMock())
    monkeypatch.setattr(reality, "_record_privilege_evidence", MagicMock())
    monkeypatch.setattr(
        reality, "_run_unprivileged_reality", MagicMock(return_value=())
    )
    monkeypatch.setattr(
        reality, "alpine_concurrency_tests_for_platform", MagicMock(return_value=())
    )
    monkeypatch.setattr(reality, "run_complete_reality_suite", MagicMock())
    peer = MagicMock()
    peer.ready_reserve.return_value.__enter__.return_value.environment.return_value = {}
    monkeypatch.setattr(reality, "AlpineLossyIcmpPeerV1", peer)


def test_topology_diagnostics_exclude_full_packet_dumps() -> None:
    assert "packet-dump" not in processes.FORWARDER_DEBUG_LOGS
    assert processes.FORWARDER_DEBUG_LOGS == ("drops", "sockets", "handshake")


def test_reality_budget_tracks_added_selected_work_and_rejects_duplicate_owners(
    renamed_selection: CargoTestSelection,
) -> None:
    raw = replace(renamed_selection, capabilities=frozenset())
    long_owner = replace(
        raw,
        evidence_id="another-deep-owner",
        test_name="deep::nested::lossy",
        capabilities=frozenset({"icmp_peer_lossy_reserve"}),
    )
    before = selected_reality_profile_budget((), raw, (), (), ())
    after = selected_reality_profile_budget((), raw, (), (), (long_owner,))
    assert (
        after.test_execution_seconds - before.test_execution_seconds
        == DOCKER_LONG_STRESS_TIMEOUT_SECONDS
    )
    assert (
        after.timeout_seconds - before.timeout_seconds
        > DOCKER_LONG_STRESS_TIMEOUT_SECONDS
    )
    assert (
        after.listing_seconds - before.listing_seconds == DOCKER_CONTROL_TIMEOUT_SECONDS
    )
    assert after.fixture_seconds > before.fixture_seconds
    # No hand-maintained owner list can silently omit a newly selected sibling.
    sibling = replace(long_owner, evidence_id="sibling", test_name="other::sibling")
    two = selected_reality_profile_budget((), raw, (), (), (long_owner, sibling))
    assert (
        two.timeout_seconds - after.timeout_seconds
        == after.timeout_seconds - before.timeout_seconds
    )
    with pytest.raises(RuntimeError, match="duplicate execution owners"):
        selected_reality_profile_budget((), raw, (), (), (long_owner, long_owner))


def test_development_container_budget_strictly_encloses_its_child_deadline(
    renamed_selection: CargoTestSelection,
) -> None:
    selection = replace(
        renamed_selection,
        capabilities=frozenset({"icmp_peer_ready_reserve"}),
        staged_executable="stress-test",
    )
    child = alpine_test_timeout_seconds(selection)
    probe = replace(
        renamed_selection,
        evidence_id="renamed-runtime-probe-v1",
        capabilities=frozenset({"renamed-runtime-capability-v1"}),
    )
    outer = development_evidence_budget(selection, (probe,)).timeout_seconds
    assert child == DOCKER_SUITE_TIMEOUT_SECONDS
    assert outer > child
    with pytest.raises(RuntimeError, match="selected no runtime capability probe"):
        development_evidence_budget(selection, ())
    with pytest.raises(RuntimeError, match="duplicate capability probes"):
        development_evidence_budget(selection, (probe, probe))


@pytest.mark.parametrize(
    "capabilities",
    [
        frozenset({"renamed-unavailable-peer-capability"}),
        frozenset({"icmp_peer_ready_reserve", "icmp_peer_lossy_reserve"}),
    ],
)
def test_alpine_fixture_requirements_fail_before_execution(
    capabilities: frozenset[str],
    renamed_selection: CargoTestSelection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selection = replace(
        renamed_selection,
        evidence_id="renamed-owner-v71",
        capabilities=capabilities,
    )
    monkeypatch.setenv("PKTHERE_DEVELOPMENT_EVIDENCE_ID", selection.evidence_id)
    with (
        patch.object(
            reality, "alpine_concurrency_tests_for_platform", return_value=(selection,)
        ),
        patch.object(reality, "staged_executable_path", return_value="/unused-test"),
        patch.object(reality, "run_exact_reality_test") as execute,
        pytest.raises(RuntimeError, match="unsupported or conflicting"),
    ):
        reality.development_evidence()
    execute.assert_not_called()


def test_staged_executable_paths_fail_closed_against_candidate_manifest(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "portable-artifact-evidence.json"
    manifest.write_text(
        json.dumps({"artifact_sha256": {"known-test": "0" * 64}}),
        encoding="utf-8",
    )
    with patch.object(config, "MANIFEST", manifest):
        assert config.staged_executable_path("known-test").endswith("/known-test")
        with pytest.raises(RuntimeError, match="absent from candidate manifest"):
            config.staged_executable_path("renamed-unregistered-test-v71")


@pytest.fixture
def bounded_reality_plan(pytestconfig: pytest.Config) -> Iterator[None]:
    """Capture once across all preflights, then recheck the tree on exit."""
    with candidate_plan_phase(pytestconfig.rootpath):
        yield


@pytest.mark.usefixtures("bounded_reality_plan")
def test_suites_and_exact_tests_use_separate_bounded_deadlines() -> None:
    calls: list[tuple[tuple[str, ...], float]] = []
    environments: list[dict[str, str]] = []
    preflight_calls: list[tuple[str, float]] = []
    suite_timeouts: list[float] = []

    def record_run(
        command: Sequence[str],
        *,
        timeout_seconds: float,
        env: Mapping[str, str] | None = None,
        capture_output: bool = False,
    ) -> CommandResult:
        calls.append((tuple(command), timeout_seconds))
        environments.append(dict(env or {}))
        selected = (
            (tuple(command)[tuple(command).index("--exact") - 1],)
            if capture_output and "--exact" in command
            else ()
        )
        details = "".join(f"test {name} ... ok\n" for name in selected)
        count = len(selected)
        return CommandResult(
            argv=tuple(command),
            returncode=0,
            stdout=f"running {count} tests\n{details}\ntest result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n",
            stderr="",
            duration_seconds=0.01,
        )

    def record_preflight(
        executable: str, *, timeout_seconds: float, env: Mapping[str, str] | None = None
    ) -> str:
        del env
        preflight_calls.append((executable, timeout_seconds))
        selections = (
            *unprivileged_socket_reality_tests(),
            raw_socket_reality_test(),
            *alpine_concurrency_tests_for_platform("linux"),
            *privileged_icmp_tests_after_raw_capability(),
        )
        names = tuple(dict.fromkeys(selection.test_name for selection in selections))
        return (
            "".join(f"{name}: test\n" for name in names)
            + f"\n{len(names)} tests, 0 benchmarks\n"
        )

    def record_complete_suite(
        executable: str,
        command: Sequence[str],
        *,
        timeout_seconds: float,
        env: Mapping[str, str] | None = None,
    ) -> int:
        del executable
        suite_timeouts.append(timeout_seconds)
        calls.append((tuple(command), timeout_seconds))
        environments.append(dict(env or {}))
        return 1

    def identity(path: str, *, privileged: bool = False) -> ArtifactIdentity:
        return ArtifactIdentity(
            path=Path(path),
            sha256="same-bytes",
            mode=493,
            uid=0,
            gid=0,
            privilege_metadata="cap_net_raw" if privileged else "",
        )

    identities = {
        PKTHERE: identity(PKTHERE),
        SOCKET_REALITY_TEST: identity(SOCKET_REALITY_TEST),
    }

    def record_identity(path: str) -> ArtifactIdentity:
        return identities[path]

    def prepare_copy(source: str, destination: str) -> ArtifactIdentity:
        del source
        return identity(destination, privileged=True)

    class FakeLossyPeer:
        @staticmethod
        def execution_identity() -> Mock:
            return Mock()

        @classmethod
        def ready_reserve(cls) -> Self:
            return cls()

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *unused: object) -> None:
            del unused

        @staticmethod
        def environment(base: Mapping[str, str]) -> dict[str, str]:
            return {**base, "PKTHERE_LOSSY_ICMP_PEER_IPV4": "127.0.0.2"}

    output = io.StringIO()

    def staged_executable(name: str) -> str:
        return f"/usr/local/libexec/pkthere/{name}"

    with (
        tempfile.TemporaryDirectory() as temporary,
        patch.object(lossy_icmp_peer, "LOG_DIR", Path(temporary)),
        patch.object(reality, "LOG_DIR", Path(temporary)),
        patch.object(reality, "DevelopmentPressureSamplerV1") as sampler_type,
        patch.object(reality, "_artifact_identity", side_effect=record_identity),
        patch.object(reality, "_prepare_privileged_copy", side_effect=prepare_copy),
        patch.object(reality, "_destroy_privileged_copy"),
        patch.object(reality, "_record_privilege_evidence"),
        patch.object(reality, "_run_capability_semantics"),
        patch.object(reality, "_run_runtime_capability_probes", return_value=()),
        patch.object(
            reality,
            "parse_socket_capability_terminals",
            return_value=(
                SocketCapabilityTerminal(
                    "raw_receive_layout_kernel_identity_and_disjoint_ids",
                    CapabilityTerminalKind.EXECUTED_PASS,
                    (),
                    (),
                ),
            ),
        ),
        patch.object(
            reality,
            "staged_executable_path",
            side_effect=staged_executable,
        ),
        patch.object(reality, "AlpineLossyIcmpPeerV1", FakeLossyPeer),
        patch.object(reality, "run", side_effect=record_run),
        patch.object(reality, "audit_forwarder_lifecycle"),
        patch.object(
            reality, "run_complete_rust_suite", side_effect=record_complete_suite
        ),
        patch.object(reality, "rust_test_listing", side_effect=record_preflight),
        redirect_stdout(output),
    ):
        sampler_type.return_value.errors = []
        sampler_type.return_value.report.return_value = {"closure_credit": False}
        reality.reality()
    test_calls = calls
    test_environments = environments
    unprivileged_count = len(unprivileged_socket_reality_tests())
    assert [timeout for _, timeout in test_calls[:unprivileged_count]] == [
        DOCKER_SUITE_TIMEOUT_SECONDS
    ] * unprivileged_count
    raw_index = unprivileged_count
    assert test_calls[raw_index][1] == DOCKER_EXACT_TEST_TIMEOUT_SECONDS
    privileged_tests = privileged_icmp_tests_after_raw_capability()
    privileged_end = raw_index + 1 + len(privileged_tests)
    assert [timeout for _, timeout in test_calls[raw_index:privileged_end]] == [
        DOCKER_EXACT_TEST_TIMEOUT_SECONDS,
        *(
            DOCKER_SUITE_TIMEOUT_SECONDS
            if selection.evidence_id == "linux-icmp-multihop"
            else DOCKER_EXACT_TEST_TIMEOUT_SECONDS
            for selection in privileged_tests
        ),
    ]
    assert test_calls[privileged_end][1] == DOCKER_SUITE_TIMEOUT_SECONDS
    assert (
        test_environments[privileged_end].get("PKTHERE_LOSSY_ICMP_PEER_IPV4")
        == "127.0.0.2"
    )
    concurrency_tests = alpine_concurrency_tests_for_platform("linux")
    concurrency_start = privileged_end + 1
    concurrency_end = concurrency_start + len(concurrency_tests)
    concurrency_environments = test_environments[concurrency_start:concurrency_end]
    assert [
        timeout for _, timeout in test_calls[concurrency_start:concurrency_end]
    ] == [
        DOCKER_LONG_STRESS_TIMEOUT_SECONDS
        if "icmp_peer_lossy_reserve" in selection.capabilities
        else DOCKER_SUITE_TIMEOUT_SECONDS
        if selection.staged_executable == "stress-test"
        else DOCKER_EXACT_TEST_TIMEOUT_SECONDS
        for selection in concurrency_tests
    ]
    for selection, environment in zip(
        concurrency_tests, concurrency_environments, strict=True
    ):
        if selection.staged_executable == "stress-test":
            assert environment.get("TEST_APP_BIN") == PKTHERE_AUTHORITY_AUDIT
        if selection.capabilities & {
            "icmp_peer_lossy_reserve",
            "icmp_peer_ready_reserve",
        }:
            assert environment.get("PKTHERE_LOSSY_ICMP_PEER_IPV4") == "127.0.0.2"
    assert test_calls[concurrency_end][1] == DOCKER_SUITE_TIMEOUT_SECONDS
    raw_variable, raw_value = next(iter(RAW_ICMP_TEST_ENVIRONMENT.items()))
    for environment in test_environments[:unprivileged_count]:
        assert raw_variable not in environment
    for environment in test_environments[raw_index:privileged_end]:
        assert environment.get(raw_variable) == raw_value
    for environment in test_environments[privileged_end:]:
        assert raw_variable not in environment
    for selection in (*concurrency_tests, *privileged_tests):
        assert selection.evidence_id in output.getvalue()
    expected_exact_test_count = (
        unprivileged_count + 1 + len(concurrency_tests) + len(privileged_tests)
    )
    assert len(preflight_calls) == expected_exact_test_count
    assert all(
        (timeout == DOCKER_CONTROL_TIMEOUT_SECONDS for _, timeout in preflight_calls)
    )
    budget = selected_reality_profile_budget(
        unprivileged_socket_reality_tests(),
        raw_socket_reality_test(),
        privileged_tests,
        (),
        concurrency_tests,
    )
    # Capability semantics are mocked out above. Every remaining production
    # call, including ordinary suites, must match the composer's execution sum;
    # adding/removing a suite cannot silently leave the two-call fact stale.
    assert budget.test_execution_seconds == sum(timeout for _, timeout in calls)
    assert budget.listing_seconds == (
        sum(timeout for _, timeout in preflight_calls) + 2 * sum(suite_timeouts)
    )


@pytest.mark.parametrize("ordinary", [False, True])
def test_runtime_evidence_uses_writable_mount_not_image_checkout(
    tmp_path: Path,
    ordinary: bool,
) -> None:
    mounted_logs = tmp_path / "mounted-logs"
    mounted_logs.mkdir()
    inherited = {"PKTHERE_ARTIFACT_DIR": "/host-only-path", "TEST_APP_BIN": "/app"}

    def execute(*_args: object, **kwargs: object) -> CommandResult | int:
        environment = kwargs["env"]
        assert isinstance(environment, dict)
        environment = cast(dict[str, object], environment)
        assert environment["TEST_APP_BIN"] == "/app"
        destination = Path(cast(str, environment["PKTHERE_ARTIFACT_DIR"]))
        assert destination == mounted_logs
        (destination / "timing.log").write_text("actual test output", encoding="utf-8")
        return 1 if ordinary else CommandResult(("test",), 0, "", "", 0.01)

    helper = "run_complete_rust_suite" if ordinary else "run"
    with (
        patch.object(reality, "LOG_DIR", mounted_logs),
        patch.object(reality, helper, side_effect=execute),
        patch.object(reality, "audit_forwarder_lifecycle"),
    ):
        if ordinary:
            reality.run_complete_reality_suite(
                "suite", "test", ["test"], 1.0, inherited
            )
        else:
            reality.run_reality_test("exact", ["test"], 1.0, inherited)
    assert inherited["PKTHERE_ARTIFACT_DIR"] == "/host-only-path"
    assert (mounted_logs / "timing.log").read_text(
        encoding="utf-8"
    ) == "actual test output"


def test_test_failure_remains_primary_when_stale_process_cleanup_fails() -> None:
    test_failure = RuntimeError("test failed")
    lifecycle_failure = RuntimeError("stale pkthere")
    with (
        patch.object(reality, "run", side_effect=test_failure),
        patch.object(
            reality, "audit_forwarder_lifecycle", side_effect=lifecycle_failure
        ),
        pytest.raises(RuntimeError, match="test failed") as raised,
    ):
        reality.run_reality_test("failing test", ["test"], 1.0, {})
    assert (
        "secondary process lifecycle failure: stale pkthere" in raised.value.__notes__
    )


def test_exact_failure_preserves_captured_rust_diagnostics() -> None:
    failure = subprocess.CalledProcessError(
        101, ("test",), output="rust stdout\n", stderr="rust stderr\n"
    )
    stdout = io.StringIO()
    stderr = io.StringIO()
    with (
        patch.object(reality, "run", side_effect=failure),
        patch.object(reality, "audit_forwarder_lifecycle"),
        redirect_stdout(stdout),
        redirect_stderr(stderr),
        pytest.raises(subprocess.CalledProcessError),
    ):
        reality.run_reality_test(
            "failing exact test", ["test"], 1.0, {}, ("selected::test",)
        )
    assert "rust stdout" in stdout.getvalue()
    assert "rust stderr" in stderr.getvalue()


def test_exact_test_preflight_fails_closed_when_selection_is_missing() -> None:
    listed = CommandResult(
        argv=("tests", "--list"),
        returncode=0,
        stdout="present::test: test\n\n1 test, 0 benchmarks\n",
        stderr="",
        duration_seconds=0.01,
    )
    with patch.object(processes.RUNNER, "run", return_value=listed):
        processes.require_rust_test(
            "tests", "present::test", timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS
        )
        with pytest.raises(RuntimeError, match="missing::test"):
            processes.require_rust_test(
                "tests", "missing::test", timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS
            )


@pytest.mark.parametrize(
    "defect", ["missing-total", "wrong-total", "duplicate-other", "trailing-output"]
)
def test_exact_reality_never_runs_after_invalid_harness_inventory(
    renamed_selection: CargoTestSelection, defect: str
) -> None:
    name = renamed_selection.test_name
    listing = f"{name}: test\n"
    if defect == "duplicate-other":
        listing += "other::case: test\nother::case: test\n"
    if defect != "missing-total":
        count = (
            2 if defect == "wrong-total" else 3 if defect == "duplicate-other" else 1
        )
        listing += f"\n{count} tests, 0 benchmarks\n"
    if defect == "trailing-output":
        listing += "unexpected trailing output\n"
    with (
        patch.object(reality, "rust_test_listing", return_value=listing),
        patch.object(reality, "run_reality_test") as execute,
        pytest.raises(RuntimeError, match="complete inventory"),
    ):
        reality.run_exact_reality_test(
            renamed_selection, "renamed-test", ("renamed-test",), 1.0, {}
        )
    execute.assert_not_called()


def test_suite_preflight_fails_closed_when_executable_lists_zero_tests() -> None:
    listed = CommandResult(
        argv=("tests", "--list"),
        returncode=0,
        stdout="",
        stderr="",
        duration_seconds=0.01,
    )
    with (
        patch.object(processes.RUNNER, "run", return_value=listed),
        pytest.raises(RuntimeError, match="contains zero tests"),
    ):
        processes.require_rust_tests(
            "tests", timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS
        )


def test_complete_suite_rejects_duplicate_and_partial_execution() -> None:
    duplicate_listing = CommandResult(
        argv=("tests", "--list"),
        returncode=0,
        stdout="suite::one: test\nsuite::one: test\n",
        stderr="",
        duration_seconds=0.01,
    )
    with (
        patch.object(processes.RUNNER, "run", return_value=duplicate_listing),
        pytest.raises(RuntimeError, match="duplicate tests"),
    ):
        processes.run_complete_rust_suite(
            "tests",
            ("tests", "--nocapture"),
            timeout_seconds=DOCKER_SUITE_TIMEOUT_SECONDS,
        )
    listing = CommandResult(
        argv=("tests", "--list"),
        returncode=0,
        stdout="suite::one: test\nsuite::two: test\n",
        stderr="",
        duration_seconds=0.01,
    )
    partial = CommandResult(
        argv=("tests", "--nocapture"),
        returncode=0,
        stdout="running 1 test\ntest suite::one ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n",
        stderr="",
        duration_seconds=0.01,
    )
    with (
        patch.object(processes, "selections_by_executable", return_value=()),
        patch.object(
            processes.RUNNER,
            "run",
            side_effect=(listing, replace(listing, stdout=""), partial),
        ),
        pytest.raises(RuntimeError, match="executed set differs"),
    ):
        processes.run_complete_rust_suite(
            "tests",
            ("tests", "--nocapture"),
            timeout_seconds=DOCKER_SUITE_TIMEOUT_SECONDS,
        )


@pytest.mark.parametrize("ordinary_present", (True, False))
def test_ordinary_suite_delegates_only_exact_catalog_owned_cases(
    ordinary_present: bool,
    renamed_selection: CargoTestSelection,
) -> None:
    selection = replace(
        renamed_selection,
        test_name="renamed::deep::capability",
        staged_executable="tests",
    )
    listing = CommandResult(
        ("tests", "--list"), 0, f"{selection.test_name}: test\n", "", 0.01
    )
    ordinary = "renamed::ordinary"
    complete = replace(
        listing,
        stdout=listing.stdout + (f"{ordinary}: test\n" if ordinary_present else ""),
    )
    executed = replace(
        listing,
        stdout=f"running 1 test\ntest {ordinary} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n",
    )
    with (
        patch.object(processes, "selections_by_executable", return_value=(selection,)),
        patch.object(
            processes.RUNNER, "run", side_effect=(complete, listing, executed)
        ) as run,
    ):
        count = processes.run_complete_rust_suite(
            "tests",
            ("tests", "--nocapture"),
            timeout_seconds=DOCKER_SUITE_TIMEOUT_SECONDS,
        )
    assert count == int(ordinary_present)
    assert run.call_count == 2 + int(ordinary_present)
    if ordinary_present:
        assert run.call_args.args[0][-3:] == ["--exact", "--skip", selection.test_name]


def test_ordinary_suite_rejects_unowned_ignored_deep_case() -> None:
    listing = CommandResult(
        ("tests", "--list"), 0, "renamed::deep::hidden: test\n", "", 0.01
    )
    with (
        patch.object(processes, "selections_by_executable", return_value=()),
        patch.object(processes.RUNNER, "run", return_value=listing),
        pytest.raises(RuntimeError, match="ignored tests without execution owners"),
    ):
        processes.run_complete_rust_suite(
            "tests",
            ("tests", "--nocapture"),
            timeout_seconds=DOCKER_SUITE_TIMEOUT_SECONDS,
        )


@pytest.mark.parametrize("kind", tuple(CapabilityTerminalKind))
def test_alpine_capability_semantics_preserve_measured_terminal(
    tmp_path: Path,
    kind: CapabilityTerminalKind,
    renamed_selection: CargoTestSelection,
    isolated_reality: None,
) -> None:
    selection = replace(renamed_selection, capabilities=frozenset({"measured"}))
    terminal = SocketCapabilityTerminal("measured", kind, (), (("os", "measured-os"),))
    with (
        patch.object(
            reality, "capability_owned_semantic_tests", return_value=(selection,)
        ),
        patch.object(reality, "LOG_DIR", tmp_path),
        patch.object(reality, "staged_executable_path", return_value="tests"),
        patch.object(reality, "run_exact_reality_test") as run,
        patch.object(reality, "_run_unprivileged_reality", return_value=(terminal,)),
        patch.object(reality, "_run_runtime_capability_probes", return_value=()),
        patch.object(reality, "_run_privileged_reality"),
    ):
        if kind is CapabilityTerminalKind.EXECUTED_FAIL:
            with pytest.raises(ExceptionGroup, match="semantic failures"):
                reality.reality()
        else:
            reality.reality()
    assert run.call_count == int(kind.is_behavioral)
    record = json.loads((tmp_path / "capability-semantic-terminals.json").read_text())[
        0
    ]
    assert record["result"] == kind.value
    assert record["execution_fingerprints"] == [[["os", "measured-os"]]]


def test_alpine_capability_semantics_require_complete_early_reality(
    tmp_path: Path,
    renamed_selection: CargoTestSelection,
    isolated_reality: None,
) -> None:
    with (
        patch.object(
            reality,
            "capability_owned_semantic_tests",
            return_value=(renamed_selection,),
        ),
        patch.object(reality, "LOG_DIR", tmp_path),
        patch.object(reality, "run_exact_reality_test") as run,
        patch.object(reality, "_run_runtime_capability_probes", return_value=()),
        patch.object(reality, "_run_privileged_reality"),
        pytest.raises(RuntimeError, match="collection is incomplete"),
    ):
        reality.reality()
    run.assert_not_called()


@pytest.mark.parametrize("kind", ("ExecutedPass", "Unavailable"))
def test_alpine_runs_runtime_capability_probe_before_dependent_semantics(
    kind: str,
    renamed_selection: CargoTestSelection,
    tmp_path: Path,
    isolated_reality: None,
) -> None:
    selection = replace(
        renamed_selection,
        evidence_class="platform-reality",
        capabilities=frozenset({"renamed-ready-publication"}),
    )
    terminal = (
        {"kind": "ExecutedPass"}
        if kind == "ExecutedPass"
        else {
            "kind": "Unavailable",
            "reason": "MissingFixture",
            "failed_stage": "peer-fixture-discovery",
        }
    )
    executed_fingerprint = {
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
    }
    unavailable_fingerprint = {
        "os": "linux",
        "architecture": "aarch64",
        "fixture_kind": "harness-owned-lossy-icmp-peer-ipv4",
        "probe": "consumer-visible-publication-v1",
    }
    payload = {
        "capability": "renamed-ready-publication",
        "terminal_result": terminal,
        "execution_fingerprint": (
            executed_fingerprint if kind == "ExecutedPass" else unavailable_fingerprint
        ),
    }
    result = CommandResult(
        ("tests",),
        0,
        "",
        "runtime-capability " + json.dumps(payload, sort_keys=True),
        0.01,
    )
    executable = tmp_path / "runtime-capability-tests"
    executable.write_bytes(b"test artifact")
    with (
        patch.object(
            reality, "runtime_capability_probe_tests", return_value=(selection,)
        ),
        patch.object(reality, "staged_executable_path", return_value=str(executable)),
        patch.object(reality, "run_exact_reality_test", return_value=result) as run,
        patch.object(reality, "_run_privileged_reality"),
        patch.object(reality, "_run_capability_semantics") as semantics,
    ):
        if kind == "Unavailable":
            with pytest.raises(RuntimeError, match="with its peer fixture active"):
                reality.reality()
            semantics.assert_not_called()
        else:
            reality.reality()
            terminals = semantics.call_args.args[1]
            assert terminals[0].result is CapabilityTerminalKind.EXECUTED_PASS
    run.assert_called_once()


@pytest.mark.parametrize("fails", (False, True))
def test_direct_raw_semantic_uses_isolated_privileged_copy_and_always_tears_down(
    fails: bool,
    renamed_selection: CargoTestSelection,
    isolated_reality: None,
) -> None:
    selection = replace(
        renamed_selection,
        capabilities=frozenset({"measured-raw"}),
        execution_isolation=ExecutionIsolation.NATIVE_RAW,
    )
    terminal = SocketCapabilityTerminal(
        "measured-raw", CapabilityTerminalKind.EXECUTED_PASS, (), ()
    )
    result = CommandResult(("tests",), 0, "", "", 0.01)
    with (
        patch.object(
            reality, "raw_socket_reality_test", return_value=renamed_selection
        ),
        patch.object(
            reality,
            "privileged_icmp_tests_after_raw_capability",
            return_value=(selection,),
        ),
        patch.object(
            reality, "parse_socket_capability_terminals", return_value=(terminal,)
        ),
        patch.object(reality, "staged_executable_path", return_value="base-tests"),
        patch.object(reality, "_prepare_privileged_copy") as prepare,
        patch.object(reality, "_destroy_privileged_copy") as destroy,
        patch.object(
            reality,
            "run_exact_reality_test",
            side_effect=(
                result,
                RuntimeError("semantic failed") if fails else result,
            ),
        ) as run,
        patch.object(reality, "_run_runtime_capability_probes", return_value=()),
        patch.object(reality, "_run_capability_semantics"),
    ):
        if fails:
            with pytest.raises(
                ExceptionGroup, match="privileged Alpine reality failures"
            ) as error:
                reality.reality()
            assert any(
                "semantic failed" in str(cause) for cause in error.value.exceptions
            )
        else:
            reality.reality()
    prepare.assert_any_call("base-tests", "base-tests-semantic-priv")
    destroy.assert_any_call("base-tests-semantic-priv")
    assert run.call_args.args[1] == "base-tests-semantic-priv"


def test_development_evidence_preserves_exact_generated_owner_and_prerequisites(
    renamed_selection: CargoTestSelection,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    selection = replace(
        renamed_selection,
        evidence_id="renamed-development-owner-v1",
        staged_executable="renamed-staged-owner",
        capabilities=frozenset({"icmp_peer_ready_reserve"}),
    )
    monkeypatch.setenv("PKTHERE_DEVELOPMENT_EVIDENCE_ID", selection.evidence_id)
    with (
        patch.object(
            reality,
            "alpine_concurrency_tests_for_platform",
            return_value=(selection,),
        ),
        patch.object(
            reality,
            "staged_executable_path",
            return_value="/run/renamed-staged-owner",
        ),
        patch.object(reality, "_run_development_evidence_test") as execute,
        patch.object(reality, "LOG_DIR", tmp_path),
        patch.object(reality, "DevelopmentPressureSamplerV1") as sampler_type,
    ):
        sampler_type.return_value.errors = []
        sampler_type.return_value.report.return_value = {
            "closure_credit": False,
            "errors": [],
        }
        reality.development_evidence()
    called_selection, executable, environment, pressure_sampler = execute.call_args.args
    assert called_selection == selection
    assert called_selection.capabilities == frozenset({"icmp_peer_ready_reserve"})
    assert executable == "/run/renamed-staged-owner"
    assert environment["TEST_APP_BIN"] == PKTHERE_AUTHORITY_AUDIT
    assert pressure_sampler is sampler_type.return_value
    sampler_type.return_value.start.assert_called_once_with()
    sampler_type.return_value.finish.assert_called_once_with()
    assert (
        json.loads(
            (tmp_path / "development-evidence-pressure.json").read_text(
                encoding="utf-8"
            )
        )["closure_credit"]
        is False
    )


@pytest.mark.parametrize("catalog_count", (0, 2))
def test_development_evidence_rejects_unknown_or_duplicate_identity(
    catalog_count: int,
    renamed_selection: CargoTestSelection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PKTHERE_DEVELOPMENT_EVIDENCE_ID", renamed_selection.evidence_id)
    catalog = tuple(renamed_selection for _ in range(catalog_count))
    with (
        patch.object(
            reality,
            "alpine_concurrency_tests_for_platform",
            return_value=catalog,
        ),
        patch.object(reality, "_run_development_evidence_test") as execute,
        pytest.raises(RuntimeError, match=f"selected {catalog_count} catalog owners"),
    ):
        reality.development_evidence()
    execute.assert_not_called()


def test_development_evidence_requires_a_real_runtime_capability_probe(
    renamed_selection: CargoTestSelection,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    selection = replace(
        renamed_selection,
        capabilities=frozenset({"icmp_peer_ready_reserve"}),
    )
    monkeypatch.setenv("PKTHERE_DEVELOPMENT_EVIDENCE_ID", selection.evidence_id)
    with (
        patch.object(
            reality, "alpine_concurrency_tests_for_platform", return_value=(selection,)
        ),
        patch.object(reality, "staged_executable_path", return_value="/run/test"),
        patch.object(reality, "LOG_DIR", tmp_path),
        patch.object(reality, "DevelopmentPressureSamplerV1") as sampler,
        patch.object(lossy_icmp_peer.AlpineLossyIcmpPeerV1, "ready_reserve") as ready,
        patch.object(reality, "_run_runtime_capability_probes", return_value=()),
        patch.object(reality, "run_exact_reality_test") as execute,
        pytest.raises(RuntimeError, match="no runtime capability probe terminal"),
    ):
        ready.return_value.__enter__.return_value.environment.return_value = {}
        sampler.return_value.errors = []
        sampler.return_value.report.return_value = {"closure_credit": False}
        reality.development_evidence()
    execute.assert_not_called()


def test_development_pressure_sampler_rejects_duplicate_timestamps() -> None:
    sampler = reality.DevelopmentPressureSamplerV1(1.0)
    sampler.samples = [
        {"monotonic_ns": 17},
        {"monotonic_ns": 17},
    ]
    with (
        patch("docker.alpine.pkthere_harness.reality.threading.Thread"),
        patch.object(sampler, "_ready") as ready,
        patch.object(sampler, "_sample_once"),
    ):
        ready.wait.return_value = True
        sampler.start()
        sampler.finish()
    assert "pressure sampling exceeded its maximum gap" in sampler.errors


def test_development_pressure_records_child_deadline_result_separately() -> None:
    result = CommandResult(
        ("renamed-test",),
        101,
        "",
        "",
        40.125,
        process_id=7,
        process_start_ticks=70,
    )

    def selected_command(*, timed_out: bool) -> object:
        sampler = reality.DevelopmentPressureSamplerV1(1.0)
        return sampler.report(
            capabilities=frozenset(),
            evidence_id="renamed-owner",
            test_name="renamed-test",
            invocation_started_ns=1,
            invocation_terminal_ns=2,
            selected_result=result,
            selected_timed_out=timed_out,
        )["selected_command"]

    assert selected_command(timed_out=False) == {
        "container_expected_returncode": 1,
        "duration_seconds": 40.125,
        "outcome": "exited",
        "returncode": 101,
    }
    assert selected_command(timed_out=True) == {
        "container_expected_returncode": None,
        "duration_seconds": 40.125,
        "outcome": "timed-out",
        "returncode": 101,
    }


def test_behavior_failure_remains_primary_when_pressure_finalization_fails(
    renamed_selection: CargoTestSelection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selection = replace(
        renamed_selection,
        evidence_id="renamed-development-owner-v2",
        capabilities=frozenset(),
    )
    monkeypatch.setenv("PKTHERE_DEVELOPMENT_EVIDENCE_ID", selection.evidence_id)
    with (
        patch.object(
            reality,
            "alpine_concurrency_tests_for_platform",
            return_value=(selection,),
        ),
        patch.object(reality, "staged_executable_path", return_value="/run/test"),
        patch.object(
            reality,
            "_run_development_evidence_test",
            side_effect=RuntimeError("behavior failed"),
        ),
        patch.object(reality, "DevelopmentPressureSamplerV1") as sampler_type,
        pytest.raises(RuntimeError, match="behavior failed") as raised,
    ):
        sampler_type.return_value.finish.side_effect = ValueError(
            "pressure finalization failed"
        )
        reality.development_evidence()
    assert any(
        "secondary pressure evidence failure" in note for note in raised.value.__notes__
    )


def test_release_pressure_survives_primary_failure_without_repeating_probes(
    renamed_selection: CargoTestSelection, tmp_path: Path, isolated_reality: None
) -> None:
    renamed_selection = replace(
        renamed_selection, capabilities=frozenset({"icmp_peer_ready_reserve"})
    )
    sampler = MagicMock()
    with (
        patch.object(reality, "LOG_DIR", tmp_path),
        patch.object(reality, "DevelopmentPressureSamplerV1", return_value=sampler),
        patch.object(
            reality, "_run_runtime_capability_probes", return_value=()
        ) as probe,
        patch.object(reality, "_run_privileged_reality"),
        patch.object(reality, "_run_capability_semantics"),
        patch.object(
            reality,
            "alpine_concurrency_tests_for_platform",
            return_value=(renamed_selection,),
        ),
        patch.object(reality, "staged_executable_path", return_value="/run/test"),
        patch.object(
            reality,
            "_run_alpine_concurrency_test",
            side_effect=RuntimeError("slot miss"),
        ) as execute,
        pytest.raises(RuntimeError, match="slot miss"),
    ):
        sampler.errors = []
        sampler.report.return_value = {"closure_credit": False}
        reality.reality()
    execute.assert_called_once()
    assert execute.call_args.args[0:2] == (renamed_selection, "/run/test")
    assert execute.call_args.args[3] is sampler
    probe.assert_called_once()
    sampler.start.assert_called_once_with()
    sampler.finish.assert_called_once_with()
    assert json.loads((tmp_path / "release-pressure-0.json").read_text()) == {
        "closure_credit": False
    }
