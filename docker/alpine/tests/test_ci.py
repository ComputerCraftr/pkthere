from __future__ import annotations

import hashlib
import io
import json
import tempfile
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, redirect_stderr
from dataclasses import replace
from pathlib import Path
from typing import Literal
from unittest.mock import patch

import pytest

from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.selection_arguments import CargoTestSelection
from ci.pkthere_ci.timing import (
    DOCKER_LONG_STRESS_TIMEOUT_SECONDS,
    DOCKER_PROFILE_TIMEOUT_SECONDS,
    DOCKER_SUITE_TIMEOUT_SECONDS,
)
from docker.alpine.ci import Orchestrator
from docker.alpine.reality_budget import (
    RealityProfileBudget,
    development_evidence_budget,
    selected_reality_profile_budget,
)


@pytest.fixture
def selected_budget(monkeypatch: pytest.MonkeyPatch) -> RealityProfileBudget:
    raw = CargoTestSelection(
        evidence_id="renamed-raw",
        package="renamed",
        target_flag="--test",
        target_name="probe",
        test_name="probe::raw",
        staged_executable="probe-test",
        required_platforms=frozenset({"linux"}),
        ignored=True,
        evidence_class="platform-reality",
        ci_phase="platform-reality-native",
    )
    long_owner = replace(
        raw,
        evidence_id="renamed-lossy",
        test_name="probe::lossy",
        capabilities=frozenset({"icmp_peer_lossy_reserve"}),
    )
    budget = selected_reality_profile_budget((), raw, (), (), (long_owner,))
    monkeypatch.setattr("docker.alpine.ci.reality_profile_budget", lambda: budget)
    return budget


class FakeRunner(CommandRunner):
    def __init__(
        self,
        *,
        verdict: int = 0,
        fail_when_arguments_contain: str | None = None,
        failure: BaseException | None = None,
        service_logs: str = "",
        available_manifest_sha256: str | None = None,
        candidate_tree: str = "candidate-tree-a",
        runtime_tree: str = "runtime-tree-a",
        runtime_identity: dict[str, object] | None = None,
        container_inspection: str = "[]",
    ) -> None:
        self.commands: list[list[str]] = []
        self.timeouts: list[float] = []
        self.verdict = verdict
        self.fail_when_arguments_contain = fail_when_arguments_contain
        self.failure = failure
        self.service_logs = service_logs
        self.available_manifest_sha256 = available_manifest_sha256
        self.candidate_tree = candidate_tree
        self.runtime_tree = runtime_tree
        self.runtime_identity = runtime_identity
        self.container_inspection = container_inspection

    def run(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        capture_output: bool = False,
        windows_restricted: bool = False,
        output_errors: Literal["strict", "surrogateescape"] = "strict",
    ) -> CommandResult:
        del cwd, check, capture_output, windows_restricted, output_errors
        rendered = list(command)
        self.commands.append(rendered)
        self.timeouts.append(timeout_seconds)
        if (
            self.fail_when_arguments_contain is not None
            and self.fail_when_arguments_contain in rendered
        ):
            if self.failure is not None:
                raise self.failure
            raise RuntimeError(f"forced {self.fail_when_arguments_contain} failure")
        if rendered[:2] == ["docker", "wait"]:
            if self.runtime_identity is not None:
                assert env is not None
                runtime = Path(env["PKTHERE_ARTIFACT_DIR"]) / "runtime"
                (runtime / "candidate-runtime-identity-reality.json").write_text(
                    json.dumps(self.runtime_identity), encoding="utf-8"
                )
            stdout = f"{self.verdict}\n"
        elif rendered[:3] == ["docker", "image", "inspect"]:
            manifest_sha256 = rendered[3].rsplit(":", maxsplit=1)[-1]
            if (
                self.available_manifest_sha256 is not None
                and manifest_sha256 != self.available_manifest_sha256
            ):
                raise RuntimeError("candidate image tag was not built")
            stdout = json.dumps(
                [
                    {
                        "Id": "sha256:candidate-image",
                        "Config": {
                            "Labels": {
                                "org.pkthere.candidate-manifest-sha256": manifest_sha256,
                                "org.pkthere.candidate-tree": self.candidate_tree,
                                "org.pkthere.runtime-tree": self.runtime_tree,
                            }
                        },
                    }
                ]
            )
        elif rendered[:2] == ["docker", "run"]:
            stdout = self.service_logs
        elif "ps" in rendered and "-q" in rendered:
            stdout = "container-id\n"
        elif rendered[:2] == ["docker", "inspect"]:
            stdout = self.container_inspection
        elif "logs" in rendered:
            stdout = self.service_logs
        else:
            stdout = ""
        return CommandResult(tuple(rendered), 0, stdout, "", 0.0)


def test_staged_candidate_must_match_the_exact_compose_image() -> None:
    manifest = json.dumps(
        {
            "artifact_source_contract": "git-candidate-tree",
            "runtime_archive_sha256": "2" * 64,
            "runtime_tree": "runtime-tree-a",
            "target_triple": "x86_64-unknown-linux-musl",
            "candidate_tree": "candidate-tree-a",
        }
    ).encode()
    digest = hashlib.sha256(manifest).hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        staged = root / "portable-artifact-evidence.json"
        staged.write_bytes(manifest)
        runner = FakeRunner(service_logs=f"{digest}  manifest\n")
        orchestrator = Orchestrator(root / "evidence", runner=runner)
        with patch("docker.alpine.ci.STAGED_CANDIDATE_MANIFEST", staged):
            orchestrator.require_staged_candidate_image()
        assert (
            orchestrator.environment["PKTHERE_REALITY_IMAGE"]
            == "sha256:candidate-image"
        )
        binding = json.loads(
            (root / "evidence/staged-image-candidate-binding.json").read_text(
                encoding="utf-8"
            )
        )
        assert binding["staged_manifest_sha256"] == digest
        assert binding["image_manifest_sha256"] == digest
        assert any(command[-1] == "image-preflight" for command in runner.commands)
        assert all(
            f"pkthere-alpine-reality:{digest}" not in command
            for command in runner.commands
            if command[:2] == ["docker", "run"]
        )


def test_stale_compose_image_is_rejected_before_profiles_run() -> None:
    manifest = json.dumps(
        {
            "artifact_source_contract": "git-candidate-tree",
            "runtime_archive_sha256": "4" * 64,
            "runtime_tree": "runtime-tree-b",
            "target_triple": "x86_64-unknown-linux-musl",
            "candidate_tree": "candidate-tree-b",
        }
    ).encode()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        staged = root / "portable-artifact-evidence.json"
        staged.write_bytes(manifest)
        runner = FakeRunner(
            service_logs=f"{'0' * 64}  manifest\n",
            candidate_tree="candidate-tree-b",
            runtime_tree="runtime-tree-b",
        )
        orchestrator = Orchestrator(root / "evidence", runner=runner)
        with (
            patch("docker.alpine.ci.STAGED_CANDIDATE_MANIFEST", staged),
            pytest.raises(RuntimeError, match="image is stale"),
        ):
            orchestrator.require_staged_candidate_image()
        assert not any("compose" in command for command in runner.commands)


def test_staging_candidate_b_without_rebuilding_candidate_a_fails_preflight() -> None:
    candidate_a = json.dumps(
        {
            "artifact_source_contract": "git-candidate-tree",
            "runtime_archive_sha256": "6" * 64,
            "runtime_tree": "runtime-tree-c",
            "target_triple": "x86_64-unknown-linux-musl",
            "candidate_tree": "candidate-tree-c",
        }
    ).encode()
    candidate_b = json.dumps(
        {
            "artifact_source_contract": "git-candidate-tree",
            "runtime_archive_sha256": "8" * 64,
            "runtime_tree": "runtime-tree-d",
            "target_triple": "x86_64-unknown-linux-musl",
            "candidate_tree": "candidate-tree-d",
        }
    ).encode()
    digest_a = hashlib.sha256(candidate_a).hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        staged = root / "portable-artifact-evidence.json"
        staged.write_bytes(candidate_a)
        runner = FakeRunner(
            service_logs=f"{digest_a}  manifest\n",
            available_manifest_sha256=digest_a,
            candidate_tree="candidate-tree-c",
            runtime_tree="runtime-tree-c",
        )
        orchestrator = Orchestrator(root / "evidence", runner=runner)
        with patch("docker.alpine.ci.STAGED_CANDIDATE_MANIFEST", staged):
            orchestrator.require_staged_candidate_image()
            staged.write_bytes(candidate_b)
            with pytest.raises(RuntimeError, match="was not built"):
                orchestrator.require_staged_candidate_image()
        assert not any("compose" in command for command in runner.commands)


def test_candidate_manifest_is_bound_to_the_exact_verdict_image(
    selected_budget: RealityProfileBudget,
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        runtime = root / "reality/runtime"
        runtime.mkdir(parents=True)
        (runtime / "candidate-runtime-identity-reality.json").write_text(
            json.dumps(
                {
                    "manifest_sha256": "a" * 64,
                    "runtime_archive_sha256": "b" * 64,
                    "runtime_tree": "runtime-tree-v9",
                    "target_triple": "x86_64-unknown-linux-musl",
                    "candidate_tree": "candidate-tree-v9",
                }
            ),
            encoding="utf-8",
        )
        identity = json.loads(
            (runtime / "candidate-runtime-identity-reality.json").read_text()
        )
        runner = FakeRunner(
            runtime_identity=identity,
            container_inspection=json.dumps([{"Image": "sha256:image"}]),
        )
        orchestrator = Orchestrator(root, runner=runner)
        orchestrator.candidate_image_id = "sha256:image"
        orchestrator.candidate_manifest_sha256 = "a" * 64
        orchestrator.candidate_runtime_archive_sha256 = "b" * 64
        orchestrator.candidate_runtime_tree = "runtime-tree-v9"
        orchestrator.candidate_target_triple = "x86_64-unknown-linux-musl"
        orchestrator.candidate_tree = "candidate-tree-v9"
        with patch.object(Orchestrator, "_require_artifacts"):
            orchestrator.reality()
        binding = json.loads(
            (root / "reality-image-candidate-binding.json").read_text(encoding="utf-8")
        )
        assert binding["container_image_id"] == "sha256:image"
        assert binding["manifest_sha256"] == "a" * 64


def test_candidate_image_binding_rejects_duplicate_container_identity(
    selected_budget: RealityProfileBudget,
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        runtime = root / "reality/runtime"
        runtime.mkdir(parents=True)
        (runtime / "candidate-runtime-identity-reality.json").write_text(
            json.dumps(
                {
                    "manifest_sha256": "a" * 64,
                    "runtime_archive_sha256": "b" * 64,
                    "runtime_tree": "runtime-tree-v9",
                    "target_triple": "x86_64-unknown-linux-musl",
                    "candidate_tree": "candidate-tree-v9",
                }
            ),
            encoding="utf-8",
        )
        identity = json.loads(
            (runtime / "candidate-runtime-identity-reality.json").read_text()
        )
        runner = FakeRunner(
            runtime_identity=identity,
            container_inspection=json.dumps([{"Image": "sha256:image"}]),
        )
        orchestrator = Orchestrator(root, runner=runner)
        orchestrator.candidate_image_id = "sha256:image"
        runner.container_inspection = json.dumps([{"Image": "one"}, {"Image": "two"}])
        with pytest.raises(RuntimeError, match="not unique"):
            orchestrator.reality()


def test_candidate_image_binding_rejects_staged_runtime_identity_mismatch(
    selected_budget: RealityProfileBudget,
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        runtime = root / "reality/runtime"
        runtime.mkdir(parents=True)
        (runtime / "candidate-runtime-identity-reality.json").write_text(
            json.dumps(
                {
                    "manifest_sha256": "d" * 64,
                    "runtime_archive_sha256": "b" * 64,
                    "runtime_tree": "runtime-tree-v9",
                    "target_triple": "x86_64-unknown-linux-musl",
                    "candidate_tree": "candidate-tree-v9",
                }
            ),
            encoding="utf-8",
        )
        identity = json.loads(
            (runtime / "candidate-runtime-identity-reality.json").read_text()
        )
        runner = FakeRunner(
            runtime_identity=identity,
            container_inspection=json.dumps([{"Image": "sha256:image"}]),
        )
        orchestrator = Orchestrator(root, runner=runner)
        orchestrator.candidate_image_id = "sha256:image"
        orchestrator.candidate_manifest_sha256 = "a" * 64
        orchestrator.candidate_runtime_archive_sha256 = "b" * 64
        orchestrator.candidate_runtime_tree = "runtime-tree-v9"
        orchestrator.candidate_target_triple = "x86_64-unknown-linux-musl"
        orchestrator.candidate_tree = "candidate-tree-v9"
        with pytest.raises(RuntimeError, match="manifest differs"):
            orchestrator.reality()


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_driver_exit_is_authoritative_and_teardown_is_last(_artifacts: object) -> None:
    runner = FakeRunner(
        verdict=7, service_logs='timeout-driver | {"ok":false,"error":"missing ack"}\n'
    )
    stderr = io.StringIO()
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="pkthere-test"
        )
        with (
            redirect_stderr(stderr),
            pytest.raises(RuntimeError, match="authoritative status 7"),
        ):
            orchestrator.topology()
    assert runner.commands[-1][-2:] == ["down", "--remove-orphans"]
    assert any(command[:2] == ["docker", "wait"] for command in runner.commands)
    assert "Docker Compose topology out tail" in stderr.getvalue()
    assert "missing ack" in stderr.getvalue()


def test_compose_commands_use_unique_project_name() -> None:
    runner = FakeRunner()
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="stable-project"
        )
        orchestrator.compose(["version"])
    assert "--project-name" in runner.commands[0]
    assert "stable-project" in runner.commands[0]


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_success_collects_artifacts_before_teardown(
    _artifacts: object,
    selected_budget: RealityProfileBudget,
) -> None:
    runner = FakeRunner()
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="pkthere-test"
        )
        orchestrator.reality()
    logs_at = next(
        (index for index, command in enumerate(runner.commands) if "logs" in command)
    )
    teardown_at = next(
        (index for index, command in enumerate(runner.commands) if "down" in command)
    )
    assert logs_at < teardown_at


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_collection_failure_still_tears_down(_artifacts: object) -> None:
    runner = FakeRunner(fail_when_arguments_contain="logs")
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="pkthere-test"
        )
        with pytest.raises(RuntimeError, match="forced logs failure"):
            orchestrator.topology()
    assert "down" in runner.commands[-1]


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_timeout_profile_waits_for_timeout_driver(_artifacts: object) -> None:
    runner = FakeRunner()
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="pkthere-test"
        )
        orchestrator.timeout()
    compose_ps = next(command for command in runner.commands if "ps" in command)
    assert "timeout-driver" in compose_ps
    docker_wait = next(
        command for command in runner.commands if command[:2] == ["docker", "wait"]
    )
    assert docker_wait[-1] == "container-id"


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_reality_profile_has_room_for_measured_suites_but_other_profiles_do_not(
    _artifacts: object,
    selected_budget: RealityProfileBudget,
) -> None:
    # Regression: the old 180s outer watchdog expired before a legal 430s
    # selected owner, even without any other selected exact cases.
    assert selected_budget.timeout_seconds > selected_budget.test_execution_seconds
    assert selected_budget.test_execution_seconds > DOCKER_LONG_STRESS_TIMEOUT_SECONDS
    for profile, expected_timeout in (
        ("reality", selected_budget.timeout_seconds),
        ("topology", DOCKER_PROFILE_TIMEOUT_SECONDS),
    ):
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            if profile == "reality":
                orchestrator.reality()
            else:
                orchestrator.topology()
        wait_index = next(
            (
                index
                for index, command in enumerate(runner.commands)
                if command[:2] == ["docker", "wait"]
            )
        )
        assert runner.timeouts[wait_index] == expected_timeout


@patch.object(Orchestrator, "_require_artifacts", return_value=None)
def test_primary_failure_remains_authoritative_when_teardown_fails(
    _artifacts: object,
) -> None:
    runner = FakeRunner(verdict=9, fail_when_arguments_contain="down")
    with tempfile.TemporaryDirectory() as directory:
        orchestrator = Orchestrator(
            Path(directory), runner=runner, project_name="pkthere-test"
        )
        with pytest.raises(RuntimeError, match="authoritative status 9") as raised:
            orchestrator.topology()
    assert any("secondary teardown failure" in note for note in raised.value.__notes__)


class DevelopmentEvidenceRunner(CommandRunner):
    def __init__(
        self,
        *,
        exit_code: int = 0,
        sampling_failure: bool = False,
    ) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.timeouts: list[float] = []
        self.exit_code = exit_code
        self.sampling_failure = sampling_failure
        self.runtime_dir: Path | None = None

    def run(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        capture_output: bool = False,
        windows_restricted: bool = False,
        output_errors: Literal["strict", "surrogateescape"] = "strict",
    ) -> CommandResult:
        self.timeouts.append(timeout_seconds)
        del cwd, env, check, capture_output, windows_restricted
        del output_errors
        rendered = tuple(command)
        self.commands.append(rendered)
        returncode = 0
        if rendered[:2] == ("docker", "create"):
            stdout = "development-container\n"
            mount = rendered[rendered.index("--mount") + 1]
            source = next(
                field.removeprefix("source=")
                for field in mount.split(",")
                if field.startswith("source=")
            )
            self.runtime_dir = Path(source)
        elif rendered[:2] == ("docker", "wait"):
            if self.runtime_dir is None:
                raise AssertionError(
                    "wait occurred before the runtime mount was recorded"
                )
            selection = development_selection()
            base_processes: list[dict[str, object]] = [
                {
                    "name": "renamed-test",
                    "pid": 7,
                    "processor": 2,
                    "state": "R",
                    "start_ticks": 70,
                    "system_ticks": 2,
                    "thread_id": 7,
                    "user_ticks": 3,
                }
            ]
            sample = {
                "cpu_pressure": {
                    "full": {
                        "avg10": 0.0,
                        "avg60": 0.0,
                        "avg300": 0.0,
                        "total": 1,
                    },
                    "some": {
                        "avg10": 0.0,
                        "avg60": 0.0,
                        "avg300": 0.0,
                        "total": 2,
                    },
                },
                "load_average": [0.1, 0.2, 0.3],
                "memory_current_bytes": 4096,
                "processes": base_processes,
            }
            pressure = {
                "capabilities": sorted(selection.capabilities),
                "closure_credit": False,
                "errors": (
                    ["forced incomplete pressure"] if self.sampling_failure else []
                ),
                "evidence_id": selection.evidence_id,
                "invocation_started_monotonic_ns": 11,
                "invocation_terminal_monotonic_ns": 19,
                "max_sample_gap_ns": 500_000_000,
                "sample_interval_ns": 100_000_000,
                "peer_process": {
                    "generation": 1,
                    "process_id": 8,
                    "profile": "ready-reserve",
                    "start_ticks": 80,
                    "thread_id": 9,
                },
                "samples": [
                    {**sample, "monotonic_ns": 10},
                    {
                        **sample,
                        "monotonic_ns": 15,
                        "processes": [
                            *base_processes,
                            {
                                "name": "peer",
                                "pid": 8,
                                "processor": 3,
                                "state": "S",
                                "start_ticks": 80,
                                "system_ticks": 4,
                                "thread_id": 9,
                                "user_ticks": 5,
                            },
                        ],
                    },
                    {**sample, "monotonic_ns": 20},
                ],
                "selected_command": {
                    "container_expected_returncode": 0 if self.exit_code == 0 else 1,
                    "duration_seconds": 39.875,
                    "outcome": "exited",
                    "returncode": 0 if self.exit_code == 0 else 1,
                },
                "selected_process": {
                    "generation": 1,
                    "process_id": 7,
                    "start_ticks": 70,
                },
                "test_name": selection.test_name,
            }
            (self.runtime_dir / "development-evidence-pressure.json").write_text(
                json.dumps(pressure), encoding="utf-8"
            )
            identity = {
                "candidate_tree": "candidate-tree-v1",
                "manifest_sha256": "a" * 64,
                "runtime_archive_sha256": "b" * 64,
                "runtime_tree": "runtime-tree-v1",
                "runtime_role": "development-evidence",
                "target_triple": "aarch64-unknown-linux-musl",
            }
            (
                self.runtime_dir
                / "candidate-runtime-identity-development-evidence.json"
            ).write_text(json.dumps(identity), encoding="utf-8")
            stdout = f"{self.exit_code}\n"
        elif rendered[:2] == ("docker", "logs"):
            stdout = "selected owner terminalized\n"
        else:
            stdout = ""
        return CommandResult(rendered, returncode, stdout, "", 0.0)


def development_selection() -> CargoTestSelection:
    return CargoTestSelection(
        evidence_id="renamed-development-evidence-v1",
        package="renamed-package",
        target_flag="--test",
        target_name="renamed-target",
        test_name="renamed::owner",
        staged_executable="renamed-test",
        required_platforms=frozenset({"linux"}),
        ignored=True,
        evidence_class="timing-certification",
        ci_phase="stress",
        capabilities=frozenset({"icmp_peer_ready_reserve"}),
    )


def development_probe(selection: CargoTestSelection) -> CargoTestSelection:
    return replace(
        selection,
        evidence_id="renamed-runtime-probe-v1",
        capabilities=frozenset({"renamed-runtime-capability-v1"}),
        evidence_class="platform-reality",
    )


@contextmanager
def selected_development_catalog(
    selection: CargoTestSelection,
) -> Generator[None]:
    with (
        patch(
            "docker.alpine.ci.alpine_concurrency_tests_for_platform",
            return_value=(selection,),
        ),
        patch(
            "docker.alpine.ci.runtime_capability_probe_tests",
            return_value=(development_probe(selection),),
        ),
    ):
        yield


def configured_development_orchestrator(
    root: Path, runner: CommandRunner
) -> Orchestrator:
    orchestrator = Orchestrator(root, runner=runner, project_name="development-test")
    orchestrator.candidate_image_id = "sha256:immutable-development-image"
    orchestrator.candidate_manifest_sha256 = "a" * 64
    orchestrator.candidate_tree = "candidate-tree-v1"
    orchestrator.candidate_runtime_tree = "runtime-tree-v1"
    orchestrator.candidate_runtime_archive_sha256 = "b" * 64
    orchestrator.candidate_target_triple = "aarch64-unknown-linux-musl"
    return orchestrator


def test_development_evidence_samples_the_entire_child_lifetime_without_gate_credit(
    tmp_path: Path,
) -> None:
    runner = DevelopmentEvidenceRunner()
    orchestrator = configured_development_orchestrator(tmp_path, runner)
    selection = development_selection()
    with selected_development_catalog(selection):
        orchestrator.development_evidence(selection.evidence_id)
    pressure = json.loads(
        (
            tmp_path / "development-evidence/runtime/development-evidence-pressure.json"
        ).read_text(encoding="utf-8")
    )
    assert pressure["closure_credit"] is False
    assert pressure["errors"] == []
    assert len(pressure["samples"]) == 3
    assert (
        pressure["samples"][0]["monotonic_ns"]
        <= pressure["invocation_started_monotonic_ns"]
    )
    assert (
        pressure["invocation_terminal_monotonic_ns"]
        <= pressure["samples"][-1]["monotonic_ns"]
    )
    create = next(
        command for command in runner.commands if command[:2] == ("docker", "create")
    )
    assert f"PKTHERE_DEVELOPMENT_EVIDENCE_ID={selection.evidence_id}" in create
    assert create[-2:] == (
        "sha256:immutable-development-image",
        "development-evidence",
    )
    wait_index = next(
        index
        for index, command in enumerate(runner.commands)
        if command[:2] == ("docker", "wait")
    )
    assert (
        runner.timeouts[wait_index]
        == development_evidence_budget(
            selection, (development_probe(selection),)
        ).timeout_seconds
    )
    assert runner.timeouts[wait_index] > DOCKER_SUITE_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    ("exit_code", "sampling_failure", "message"),
    (
        (9, False, "status 9"),
        (0, True, "sampling was incomplete"),
        (9, True, "status 9"),
    ),
)
def test_development_evidence_propagates_child_and_pressure_failures(
    tmp_path: Path,
    exit_code: int,
    sampling_failure: bool,
    message: str,
) -> None:
    runner = DevelopmentEvidenceRunner(
        exit_code=exit_code, sampling_failure=sampling_failure
    )
    orchestrator = configured_development_orchestrator(tmp_path, runner)
    selection = development_selection()
    with (
        selected_development_catalog(selection),
        pytest.raises(RuntimeError, match=message) as raised,
    ):
        orchestrator.development_evidence(selection.evidence_id)
    pressure = json.loads(
        (
            tmp_path / "development-evidence/runtime/development-evidence-pressure.json"
        ).read_text(encoding="utf-8")
    )
    assert pressure["closure_credit"] is False
    assert pressure["errors"] == (
        ["forced incomplete pressure"] if sampling_failure else []
    )
    if exit_code != 0 and sampling_failure:
        assert any(
            "secondary pressure evidence failure" in note
            for note in raised.value.__notes__
        )


@pytest.mark.parametrize(
    ("defect", "message"),
    (
        ("duplicate-time", "does not bracket execution"),
        ("wrong-interval", "invalid span"),
        ("no-interior", "no in-invocation sample"),
        ("wrong-selected-process", "did not observe the selected test"),
        ("wrong-peer-thread", "did not observe its exact peer"),
        ("nan-load", "sample is malformed"),
        ("infinite-pressure", "CPU pressure sample is malformed"),
        ("boolean-timestamp", "sample is malformed"),
        ("boolean-memory", "sample is malformed"),
        ("boolean-process-id", "process pressure sample is malformed"),
        ("boolean-interval", "invalid span"),
        ("boolean-generation", "did not observe the selected test"),
        ("boolean-command-status", "command evidence is malformed"),
        ("nonfinite-command-duration", "command evidence is malformed"),
        ("wrong-container-status", "command evidence is malformed"),
        ("unknown-command-outcome", "command evidence is malformed"),
        ("timeout-status-equivalence", "command evidence is malformed"),
        ("missing-process-samples", "sample is malformed"),
        ("unobserved-gap", "does not bracket execution"),
    ),
)
def test_development_pressure_rejects_forged_coverage(
    tmp_path: Path, defect: str, message: str
) -> None:
    runner = DevelopmentEvidenceRunner()
    orchestrator = configured_development_orchestrator(tmp_path, runner)
    selection = development_selection()
    original_run = runner.run

    def corrupt_after_wait(command: Sequence[str], **kwargs: object) -> CommandResult:
        result = original_run(command, **kwargs)  # type: ignore[arg-type]
        if tuple(command)[:2] != ("docker", "wait"):
            return result
        assert runner.runtime_dir is not None
        path = runner.runtime_dir / "development-evidence-pressure.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        if defect == "duplicate-time":
            payload["samples"][1]["monotonic_ns"] = 10
        elif defect == "wrong-interval":
            payload["sample_interval_ns"] = 99_000_000
        elif defect == "no-interior":
            payload["invocation_started_monotonic_ns"] = 10
            payload["invocation_terminal_monotonic_ns"] = 15
        elif defect == "wrong-selected-process":
            payload["selected_process"]["start_ticks"] = 71
        elif defect == "wrong-peer-thread":
            payload["peer_process"]["thread_id"] = 10
        elif defect == "nan-load":
            payload["samples"][1]["load_average"][0] = float("nan")
        elif defect == "infinite-pressure":
            payload["samples"][1]["cpu_pressure"]["some"]["avg10"] = float("inf")
        elif defect == "boolean-timestamp":
            payload["samples"][1]["monotonic_ns"] = True
        elif defect == "boolean-memory":
            payload["samples"][1]["memory_current_bytes"] = False
        elif defect == "boolean-process-id":
            payload["samples"][1]["processes"][0]["pid"] = True
        elif defect == "boolean-interval":
            payload["sample_interval_ns"] = True
        elif defect == "boolean-generation":
            payload["selected_process"]["generation"] = True
        elif defect == "boolean-command-status":
            payload["selected_command"]["returncode"] = False
        elif defect == "nonfinite-command-duration":
            payload["selected_command"]["duration_seconds"] = float("nan")
        elif defect == "wrong-container-status":
            payload["selected_command"]["container_expected_returncode"] = 7
        elif defect == "unknown-command-outcome":
            payload["selected_command"]["outcome"] = "assumed-success"
        elif defect == "timeout-status-equivalence":
            payload["selected_command"]["outcome"] = "timed-out"
        elif defect == "missing-process-samples":
            payload["samples"][0]["processes"] = []
        elif defect == "unobserved-gap":
            payload["samples"][-1]["monotonic_ns"] = 1_000_000_000
            payload["invocation_terminal_monotonic_ns"] = 999_999_999
        path.write_text(json.dumps(payload), encoding="utf-8")
        return result

    with (
        selected_development_catalog(selection),
        patch.object(runner, "run", side_effect=corrupt_after_wait),
        pytest.raises(RuntimeError, match=message),
    ):
        orchestrator.development_evidence(selection.evidence_id)


@pytest.mark.parametrize("catalog_count", (0, 2))
def test_development_evidence_rejects_unknown_or_duplicate_catalog_identity(
    tmp_path: Path, catalog_count: int
) -> None:
    selection = development_selection()
    catalog = tuple(selection for _ in range(catalog_count))
    runner = DevelopmentEvidenceRunner()
    orchestrator = configured_development_orchestrator(tmp_path, runner)
    with (
        patch(
            "docker.alpine.ci.alpine_concurrency_tests_for_platform",
            return_value=catalog,
        ),
        pytest.raises(RuntimeError, match=f"selected {catalog_count} catalog owners"),
    ):
        orchestrator.development_evidence(selection.evidence_id)
    assert runner.commands == []


def test_development_evidence_preserves_log_failure_over_cleanup_failure(
    tmp_path: Path,
) -> None:
    runner = DevelopmentEvidenceRunner()
    original_run = runner.run

    def fail_logs_then_cleanup(
        command: Sequence[str], **kwargs: object
    ) -> CommandResult:
        if tuple(command)[:2] == ("docker", "logs"):
            raise RuntimeError("exact log collection failed")
        if tuple(command)[:3] == ("docker", "rm", "-f"):
            raise RuntimeError("secondary cleanup failed")
        return original_run(command, **kwargs)  # type: ignore[arg-type]

    orchestrator = configured_development_orchestrator(tmp_path, runner)
    selection = development_selection()
    with (
        selected_development_catalog(selection),
        patch.object(runner, "run", side_effect=fail_logs_then_cleanup),
        pytest.raises(RuntimeError, match="exact log collection failed") as raised,
    ):
        orchestrator.development_evidence(selection.evidence_id)
    assert any(
        "secondary container cleanup failure" in note for note in raised.value.__notes__
    )


@pytest.mark.parametrize(
    ("failed_command", "secondary_note"),
    (
        (("docker", "logs"), "secondary evidence collection failure"),
        (("docker", "rm", "-f"), "secondary container cleanup failure"),
    ),
)
def test_development_behavior_failure_precedes_collection_and_cleanup_failures(
    tmp_path: Path,
    failed_command: tuple[str, ...],
    secondary_note: str,
) -> None:
    runner = DevelopmentEvidenceRunner(exit_code=9)
    original_run = runner.run

    def fail_secondary(command: Sequence[str], **kwargs: object) -> CommandResult:
        if tuple(command)[: len(failed_command)] == failed_command:
            raise RuntimeError("forced secondary failure")
        return original_run(command, **kwargs)  # type: ignore[arg-type]

    orchestrator = configured_development_orchestrator(tmp_path, runner)
    selection = development_selection()
    with (
        selected_development_catalog(selection),
        patch.object(runner, "run", side_effect=fail_secondary),
        pytest.raises(RuntimeError, match="status 9") as raised,
    ):
        orchestrator.development_evidence(selection.evidence_id)
    assert any(secondary_note in note for note in raised.value.__notes__)
