"""Host-side Alpine Compose orchestration with one authoritative lifecycle owner."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Sequence
from itertools import pairwise
from pathlib import Path
from typing import cast

from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandRunner,
)
from ci.pkthere_ci.platform_selection import alpine_concurrency_tests_for_platform
from ci.pkthere_ci.selection_arguments import CargoTestSelection
from ci.pkthere_ci.test_manifest import runtime_capability_probe_tests
from ci.pkthere_ci.timing import (
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    DOCKER_PROFILE_TIMEOUT_SECONDS,
    DOCKER_TEARDOWN_TIMEOUT_SECONDS,
    PRESSURE_MAX_SAMPLE_GAP_SECONDS,
    PRESSURE_SAMPLE_INTERVAL_SECONDS,
)
from docker.alpine.reality_budget import (
    alpine_test_timeout_seconds,
    development_evidence_budget,
    reality_profile_budget,
)

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "compose.yaml"
ENV_FILE = ROOT / "docker/alpine/topology.env"
FAILURE_LOG_TAIL_LINES = 200
REALITY_IMAGE_REPOSITORY = "pkthere-alpine-reality"
STAGED_CANDIDATE_MANIFEST = ROOT / ".artifacts/alpine/portable-artifact-evidence.json"
IMAGE_CANDIDATE_MANIFEST = "/usr/local/libexec/pkthere/portable-artifact-evidence.json"


class Orchestrator:
    def __init__(
        self,
        artifact_dir: Path,
        *,
        runner: CommandRunner | None = None,
        project_name: str | None = None,
    ) -> None:
        self.artifact_dir = artifact_dir.resolve()
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.environment = os.environ.copy()
        self.environment["PKTHERE_ARTIFACT_DIR"] = str(self.artifact_dir)
        self.runner = runner or CommandRunner()
        self.candidate_image_id: str | None = None
        self.candidate_manifest_sha256: str | None = None
        self.candidate_tree: str | None = None
        self.candidate_runtime_tree: str | None = None
        self.candidate_runtime_archive_sha256: str | None = None
        self.candidate_target_triple: str | None = None
        self.project_name = project_name or (
            f"pkthere-reality-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )

    def require_staged_candidate_image(self) -> None:
        """Fail before execution when Compose would use a stale candidate image."""
        try:
            manifest_bytes = STAGED_CANDIDATE_MANIFEST.read_bytes()
            manifest = json.loads(manifest_bytes)
        except (OSError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "the staged Alpine candidate manifest is missing or malformed"
            ) from error
        if not isinstance(manifest, dict):
            raise TypeError("the staged Alpine candidate manifest is not an object")
        manifest = cast(dict[str, object], manifest)
        candidate_tree = self._require_manifest_identity(manifest, "candidate_tree")
        runtime_tree = self._require_manifest_identity(manifest, "runtime_tree")
        if manifest.get("artifact_source_contract") != "git-candidate-tree":
            raise RuntimeError("the staged Alpine candidate is not Git-tree sourced")
        runtime_archive_sha256 = self._require_manifest_digest(
            manifest, "runtime_archive_sha256"
        )
        target_triple = manifest.get("target_triple")
        if not isinstance(target_triple, str) or not target_triple:
            raise RuntimeError("the staged Alpine candidate has no target triple")
        staged_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        image_reference = f"{REALITY_IMAGE_REPOSITORY}:{staged_sha256}"
        inspection_result = self.runner.run(
            ["docker", "image", "inspect", image_reference],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            cwd=ROOT,
            env=self.environment,
            capture_output=True,
        )
        inspection: object = json.loads(inspection_result.stdout)
        if (
            not isinstance(inspection, list)
            or len(cast(list[object], inspection)) != 1
            or not isinstance(cast(list[object], inspection)[0], dict)
        ):
            raise RuntimeError("candidate image inspection is not unique")
        inspected = cast(dict[str, object], cast(list[object], inspection)[0])
        image_id = inspected.get("Id")
        config = inspected.get("Config")
        labels = (
            cast(dict[str, object], config).get("Labels")
            if isinstance(config, dict)
            else None
        )
        expected_labels = {
            "org.pkthere.candidate-manifest-sha256": staged_sha256,
            "org.pkthere.candidate-tree": candidate_tree,
            "org.pkthere.runtime-tree": runtime_tree,
        }
        if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
            raise RuntimeError("candidate image has no content-addressed image ID")
        if not isinstance(labels, dict) or any(
            cast(dict[str, object], labels).get(name) != expected
            for name, expected in expected_labels.items()
        ):
            raise RuntimeError(
                "candidate image labels do not match the staged Git identities"
            )
        completed = self.runner.run(
            [
                "docker",
                "run",
                "--rm",
                "--entrypoint",
                "sha256sum",
                image_id,
                IMAGE_CANDIDATE_MANIFEST,
            ],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            cwd=ROOT,
            env=self.environment,
            capture_output=True,
        )
        fields = completed.stdout.split()
        if len(fields) != 2 or len(fields[0]) != 64:
            raise RuntimeError("candidate image returned malformed manifest identity")
        image_sha256 = fields[0]
        if image_sha256 != staged_sha256:
            raise RuntimeError(
                "candidate image is stale: embedded manifest does not match "
                "the currently staged .artifacts/alpine candidate"
            )
        self.runner.run(
            ["docker", "run", "--rm", image_id, "image-preflight"],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            cwd=ROOT,
            env=self.environment,
            capture_output=True,
        )
        self.candidate_image_id = image_id
        self.candidate_manifest_sha256 = staged_sha256
        self.candidate_tree = candidate_tree
        self.candidate_runtime_tree = runtime_tree
        self.candidate_runtime_archive_sha256 = runtime_archive_sha256
        self.candidate_target_triple = target_triple
        # Compose starts from the immutable local image ID. The content-addressed
        # repository tag is used only to resolve and validate that ID; retaining
        # the tag here would leave a retag race between validation and startup.
        self.environment["PKTHERE_REALITY_IMAGE"] = image_id
        record = {
            "artifact_source_contract": manifest.get("artifact_source_contract"),
            "candidate_tree": candidate_tree,
            "image_id": image_id,
            "image_reference": image_reference,
            "image_manifest_sha256": image_sha256,
            "schema": 1,
            "staged_manifest_sha256": staged_sha256,
            "runtime_archive_sha256": runtime_archive_sha256,
            "runtime_tree": runtime_tree,
            "target_triple": target_triple,
        }
        (self.artifact_dir / "staged-image-candidate-binding.json").write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    @staticmethod
    def _require_manifest_digest(manifest: dict[str, object], field: str) -> str:
        value = manifest.get(field)
        if not isinstance(value, str):
            raise TypeError(f"the staged Alpine candidate has invalid {field}")
        try:
            decoded = bytes.fromhex(value)
        except ValueError as error:
            raise RuntimeError(
                f"the staged Alpine candidate has invalid {field}"
            ) from error
        if len(decoded) != hashlib.sha256().digest_size:
            raise RuntimeError(f"the staged Alpine candidate has invalid {field}")
        return value

    @staticmethod
    def _require_manifest_identity(manifest: dict[str, object], field: str) -> str:
        value = manifest.get(field)
        if not isinstance(value, str) or not value:
            raise RuntimeError(f"the staged Alpine candidate has invalid {field}")
        return value

    def compose(
        self,
        arguments: Sequence[str],
        *,
        capture: bool = False,
        check: bool = True,
        timeout_seconds: float = DOCKER_CONTROL_TIMEOUT_SECONDS,
    ) -> CommandResult:
        return self.runner.run(
            [
                "docker",
                "compose",
                "--project-name",
                self.project_name,
                "--env-file",
                str(ENV_FILE),
                "-f",
                str(COMPOSE_FILE),
                *arguments,
            ],
            timeout_seconds=timeout_seconds,
            cwd=ROOT,
            env=self.environment,
            check=check,
            capture_output=capture,
        )

    def reality(self) -> None:
        self._run_services("reality", "reality")
        self._require_artifacts("reality")

    def topology(self) -> None:
        self._run_services("topology", "driver")
        self._require_artifacts("topology")

    def timeout(self) -> None:
        self._run_services("timeout", "timeout-driver")
        self._require_artifacts("timeout")

    def development_evidence(self, evidence_id: str) -> None:
        """Run one generated owner with pressure evidence and no full-gate receipt."""
        matches = tuple(
            selection
            for selection in alpine_concurrency_tests_for_platform("linux")
            if selection.evidence_id == evidence_id
        )
        if len(matches) != 1:
            raise RuntimeError(
                f"development evidence identity selected {len(matches)} catalog owners"
            )
        selection = matches[0]
        child_timeout_seconds = alpine_test_timeout_seconds(selection)
        probes = runtime_capability_probe_tests() if selection.capabilities else ()
        container_timeout_seconds = development_evidence_budget(
            selection, probes
        ).timeout_seconds
        if child_timeout_seconds >= container_timeout_seconds:
            raise RuntimeError("development evidence watchdog domains overlapped")
        image_id = self.candidate_image_id
        if (
            image_id is None
            or self.candidate_manifest_sha256 is None
            or self.candidate_tree is None
            or self.candidate_runtime_tree is None
            or self.candidate_runtime_archive_sha256 is None
            or self.candidate_target_triple is None
        ):
            raise RuntimeError(
                "development evidence requires a verified candidate image"
            )
        profile = "development-evidence"
        self._prepare_profile(profile)
        runtime_dir = self.artifact_dir / profile / "runtime"
        name = f"{self.project_name}-evidence"
        container_id = self.runner.run(
            [
                "docker",
                "create",
                "--name",
                name,
                "--cap-drop",
                "ALL",
                "--cap-add",
                "NET_RAW",
                "--cap-add",
                "NET_ADMIN",
                "--cap-add",
                "SETFCAP",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--cap-add",
                "KILL",
                "--sysctl",
                "net.ipv4.ping_group_range=0 2147483647",
                "--mount",
                f"type=bind,source={runtime_dir},target=/logs",
                "--env",
                f"PKTHERE_DEVELOPMENT_EVIDENCE_ID={evidence_id}",
                image_id,
                "development-evidence",
            ],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            cwd=ROOT,
            env=self.environment,
            capture_output=True,
        ).stdout.strip()
        if not container_id:
            raise RuntimeError(
                "development evidence container creation returned no identity"
            )
        exit_code: int | None = None
        primary: BaseException | None = None
        try:
            self.runner.run(
                ["docker", "start", container_id],
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            waited = self.runner.run(
                ["docker", "wait", container_id],
                timeout_seconds=container_timeout_seconds,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            exit_code = int(waited.stdout.strip())
            if exit_code != 0:
                primary = RuntimeError(
                    f"development evidence exited with status {exit_code}"
                )
            logs = self.runner.run(
                ["docker", "logs", container_id],
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            (self.artifact_dir / f"{profile}.stdout.log").write_text(
                logs.stdout, encoding="utf-8"
            )
            (self.artifact_dir / f"{profile}.stderr.log").write_text(
                logs.stderr, encoding="utf-8"
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            if primary is None:
                primary = error
            else:
                primary.add_note(f"secondary evidence collection failure: {error}")
        finally:
            try:
                self.runner.run(
                    ["docker", "rm", "-f", container_id],
                    timeout_seconds=DOCKER_TEARDOWN_TIMEOUT_SECONDS,
                    cwd=ROOT,
                    env=self.environment,
                    capture_output=True,
                )
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note(f"secondary container cleanup failure: {error}")
        pressure_error: BaseException | None = None
        try:
            self._require_development_pressure(selection, runtime_dir, exit_code)
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            pressure_error = error
        if primary is not None:
            if pressure_error is not None:
                label = (
                    "secondary pressure evidence failure"
                    if exit_code is not None and exit_code != 0
                    else "pressure evidence failure"
                )
                primary.add_note(f"{label}: {pressure_error}")
            raise primary
        if pressure_error is not None:
            raise pressure_error

    def _require_development_pressure(
        self,
        selection: CargoTestSelection,
        runtime_dir: Path,
        container_exit_code: int | None,
    ) -> None:
        pressure = json.loads(
            (runtime_dir / "development-evidence-pressure.json").read_text(
                encoding="utf-8"
            )
        )
        if (
            not isinstance(pressure, dict)
            or cast(dict[str, object], pressure).get("closure_credit") is not False
        ):
            raise RuntimeError("development pressure evidence has invalid authority")
        pressure = cast(dict[str, object], pressure)
        evidence_id = selection.evidence_id
        test_name = selection.test_name
        capabilities = selection.capabilities
        if (
            pressure.get("evidence_id") != evidence_id
            or pressure.get("test_name") != test_name
        ):
            raise RuntimeError("development pressure evidence selected another owner")
        if pressure.get("errors") != []:
            raise RuntimeError("development evidence pressure sampling was incomplete")
        selected_command = pressure.get("selected_command")
        command = (
            cast(dict[str, object], selected_command)
            if isinstance(selected_command, dict)
            else {}
        )
        command_outcome = command.get("outcome")
        command_returncode = command.get("returncode")
        expected_container_returncode = command.get("container_expected_returncode")
        duration = command.get("duration_seconds")
        if (
            not isinstance(selected_command, dict)
            or type(command_returncode) is not int
            or isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(float(duration))
            or float(duration) < 0.0
            or command_outcome not in {"exited", "timed-out"}
            or (
                command_outcome == "exited"
                and (
                    type(expected_container_returncode) is not int
                    or expected_container_returncode
                    != (0 if command_returncode == 0 else 1)
                    or expected_container_returncode != container_exit_code
                )
            )
            or (
                command_outcome == "timed-out"
                and (
                    expected_container_returncode is not None
                    or container_exit_code in {None, 0}
                )
            )
        ):
            raise RuntimeError("development pressure command evidence is malformed")
        samples = pressure.get("samples")
        started = pressure.get("invocation_started_monotonic_ns")
        terminal = pressure.get("invocation_terminal_monotonic_ns")
        maximum_gap = pressure.get("max_sample_gap_ns")
        interval = pressure.get("sample_interval_ns")
        expected_maximum_gap = int(PRESSURE_MAX_SAMPLE_GAP_SECONDS * 1_000_000_000)
        expected_interval = int(PRESSURE_SAMPLE_INTERVAL_SECONDS * 1_000_000_000)
        if (
            not isinstance(samples, list)
            or len(cast(list[object], samples)) < 2
            or type(started) is not int
            or type(terminal) is not int
            or started < 0
            or terminal < 0
            or type(maximum_gap) is not int
            or maximum_gap != expected_maximum_gap
            or type(interval) is not int
            or interval != expected_interval
        ):
            raise RuntimeError("development pressure evidence has an invalid span")
        samples = cast(list[object], samples)
        timestamps = [self._require_pressure_sample(sample) for sample in samples]
        gaps = [after - before for before, after in pairwise(timestamps)]
        if not (timestamps[0] <= started <= terminal <= timestamps[-1]) or any(
            gap <= 0 or gap > maximum_gap for gap in gaps
        ):
            raise RuntimeError(
                "development pressure evidence does not bracket execution"
            )
        interior = [
            sample
            for sample in samples
            if started < self._require_pressure_sample(sample) < terminal
        ]
        if not interior:
            raise RuntimeError("development pressure has no in-invocation sample")
        selected_process = pressure.get("selected_process")
        if not self._pressure_identity_is_valid(
            selected_process
        ) or not self._pressure_identity_was_observed(interior, selected_process):
            raise RuntimeError("development pressure did not observe the selected test")
        peer_process = pressure.get("peer_process")
        peer_required = bool(
            selection.capabilities
            & {"icmp_peer_ready_reserve", "icmp_peer_lossy_reserve"}
        )
        expected_peer_profile = (
            "ready-reserve"
            if "icmp_peer_ready_reserve" in selection.capabilities
            else "certified-loss-stress"
        )
        if peer_required != (peer_process is not None) or (
            peer_required
            and (
                not self._pressure_identity_is_valid(peer_process)
                or not isinstance(peer_process, dict)
                or cast(dict[str, object], peer_process).get("profile")
                != expected_peer_profile
                or not self._pressure_identity_was_observed(
                    interior, cast(dict[str, object], peer_process)
                )
            )
        ):
            raise RuntimeError("development pressure did not observe its exact peer")
        identity = json.loads(
            (
                runtime_dir / "candidate-runtime-identity-development-evidence.json"
            ).read_text(encoding="utf-8")
        )
        expected = {
            "candidate_tree": self.candidate_tree,
            "manifest_sha256": self.candidate_manifest_sha256,
            "runtime_archive_sha256": self.candidate_runtime_archive_sha256,
            "runtime_tree": self.candidate_runtime_tree,
            "runtime_role": "development-evidence",
            "target_triple": self.candidate_target_triple,
        }
        if not isinstance(identity, dict) or any(
            cast(dict[str, object], identity).get(name) != value
            for name, value in expected.items()
        ):
            raise RuntimeError("development container has stale candidate identity")
        if pressure.get("capabilities") != sorted(capabilities):
            raise RuntimeError(
                "development selection capabilities changed during validation"
            )

    @staticmethod
    def _require_pressure_sample(sample: object) -> int:
        if not isinstance(sample, dict):
            raise TypeError("development pressure sample is not an object")
        sample = cast(dict[str, object], sample)
        timestamp = sample.get("monotonic_ns")
        memory = sample.get("memory_current_bytes")
        load = sample.get("load_average")
        pressure = sample.get("cpu_pressure")
        processes = sample.get("processes")
        if (
            type(timestamp) is not int
            or timestamp < 0
            or type(memory) is not int
            or memory < 0
            or not isinstance(load, list)
            or len(cast(list[object], load)) != 3
            or any(
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
                for value in cast(list[object], load)
            )
            or not isinstance(pressure, dict)
            or set(cast(dict[str, object], pressure)) != {"some", "full"}
            or not isinstance(processes, list)
            or not processes
            or any(
                not isinstance(process, dict)
                for process in cast(list[object], processes)
            )
        ):
            raise RuntimeError("development pressure sample is malformed")
        pressure = cast(dict[str, object], pressure)
        processes = cast(list[dict[str, object]], processes)
        for kind in ("some", "full"):
            values = pressure[kind]
            if (
                not isinstance(values, dict)
                or set(cast(dict[str, object], values))
                != {"avg10", "avg60", "avg300", "total"}
                or type(cast(dict[str, object], values)["total"]) is not int
                or cast(int, cast(dict[str, object], values)["total"]) < 0
                or any(
                    isinstance(cast(dict[str, object], values)[name], bool)
                    or not isinstance(
                        cast(dict[str, object], values)[name], (int, float)
                    )
                    or not math.isfinite(
                        cast(int | float, cast(dict[str, object], values)[name])
                    )
                    or cast(int | float, cast(dict[str, object], values)[name]) < 0
                    for name in ("avg10", "avg60", "avg300")
                )
            ):
                raise RuntimeError("development CPU pressure sample is malformed")
        process_types = {
            "name": str,
            "pid": int,
            "processor": int,
            "state": str,
            "start_ticks": int,
            "system_ticks": int,
            "thread_id": int,
            "user_ticks": int,
        }
        if any(
            set(process) != set(process_types)
            or any(
                type(process[name]) is not expected
                for name, expected in process_types.items()
            )
            or any(
                cast(int, process[name]) < 0
                for name in (
                    "pid",
                    "processor",
                    "start_ticks",
                    "system_ticks",
                    "thread_id",
                    "user_ticks",
                )
            )
            or not process["name"]
            or len(cast(str, process["state"])) != 1
            or any(
                cast(int, process[name]) <= 0
                for name in ("pid", "start_ticks", "thread_id")
            )
            for process in processes
        ):
            raise RuntimeError("development process pressure sample is malformed")
        return timestamp

    @staticmethod
    def _pressure_identity_is_valid(identity: object) -> bool:
        return (
            isinstance(identity, dict)
            and type(cast(dict[str, object], identity).get("generation")) is int
            and cast(int, cast(dict[str, object], identity)["generation"]) > 0
            and type(cast(dict[str, object], identity).get("process_id")) is int
            and cast(int, cast(dict[str, object], identity)["process_id"]) > 0
            and type(cast(dict[str, object], identity).get("start_ticks")) is int
            and cast(int, cast(dict[str, object], identity)["start_ticks"]) > 0
        )

    @staticmethod
    def _pressure_identity_was_observed(
        samples: list[object], identity: object
    ) -> bool:
        if not isinstance(identity, dict):
            return False
        identity = cast(dict[str, object], identity)
        process_id = identity.get("process_id")
        thread_id = identity.get("thread_id", process_id)
        start_ticks = identity.get("start_ticks")
        if not all(
            type(value) is int and value > 0
            for value in (process_id, thread_id, start_ticks)
        ):
            return False
        return any(
            isinstance(sample, dict)
            and isinstance(cast(dict[str, object], sample).get("processes"), list)
            and any(
                isinstance(process, dict)
                and cast(dict[str, object], process).get("pid") == process_id
                and cast(dict[str, object], process).get("thread_id") == thread_id
                and cast(dict[str, object], process).get("start_ticks") == start_ticks
                for process in cast(
                    list[object], cast(dict[str, object], sample)["processes"]
                )
            )
            for sample in samples
        )

    def _teardown(self) -> None:
        self.compose(
            [
                "--profile",
                "reality",
                "--profile",
                "topology",
                "--profile",
                "timeout",
                "down",
                "--remove-orphans",
            ],
            timeout_seconds=DOCKER_TEARDOWN_TIMEOUT_SECONDS,
        )

    def _run_services(self, profile: str, verdict_service: str) -> None:
        timeout_seconds = (
            reality_profile_budget().timeout_seconds
            if profile == "reality"
            else DOCKER_PROFILE_TIMEOUT_SECONDS
        )
        self._prepare_profile(profile)
        primary: BaseException | None = None
        secondary: list[tuple[str, BaseException]] = []
        try:
            self.compose(["--profile", profile, "up", "-d", "--no-build"])
            container_id = self.compose(
                ["--profile", profile, "ps", "-q", verdict_service],
                capture=True,
            ).stdout.strip()
            if not container_id:
                raise RuntimeError(f"Compose did not create {verdict_service}")
            waited = self.runner.run(
                ["docker", "wait", container_id],
                timeout_seconds=timeout_seconds,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            exit_code = int(waited.stdout.strip())
            inspection = self.runner.run(
                ["docker", "inspect", container_id],
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            (self.artifact_dir / f"{profile}-container-inspect.json").write_text(
                inspection.stdout, encoding="utf-8"
            )
            self._bind_candidate_image_if_available(profile, inspection.stdout)
            if exit_code != 0:
                raise RuntimeError(
                    f"{verdict_service} exited with authoritative status {exit_code}"
                )
        except (
            OSError,
            RuntimeError,
            ValueError,
            subprocess.SubprocessError,
            KeyboardInterrupt,
            SystemExit,
        ) as primary_error:
            primary = primary_error
        try:
            self._collect(profile)
        except (
            OSError,
            RuntimeError,
            ValueError,
            subprocess.SubprocessError,
            KeyboardInterrupt,
            SystemExit,
        ) as collection_error:
            secondary.append(("artifact collection", collection_error))
        if primary is not None:
            try:
                self._print_failure_log_tail(profile)
            except (OSError, UnicodeError, KeyboardInterrupt, SystemExit) as log_error:
                secondary.append(("failure log rendering", log_error))
        try:
            self._teardown()
        except (
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
            KeyboardInterrupt,
            SystemExit,
        ) as teardown_error:
            secondary.append(("teardown", teardown_error))

        if primary is None and secondary:
            primary = secondary.pop(0)[1]
        if primary is not None:
            for label, secondary_error in secondary:
                primary.add_note(f"secondary {label} failure: {secondary_error}")
            raise primary

    def _print_failure_log_tail(self, profile: str) -> None:
        for stream in ("out", "err"):
            path = self.artifact_dir / f"{profile}-services.{stream}"
            if not path.is_file():
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            if not lines:
                continue
            print(
                f"=== Docker Compose {profile} {stream} tail ===",
                file=sys.stderr,
            )
            print("\n".join(lines[-FAILURE_LOG_TAIL_LINES:]), file=sys.stderr)

    def _collect(self, profile: str) -> None:
        logs = self.compose(["--profile", profile, "logs", "--no-color"], capture=True)
        self._write_completed(f"{profile}-services", logs)
        services = self.compose(
            ["--profile", profile, "ps", "-a", "--format", "json"], capture=True
        )
        (self.artifact_dir / f"{profile}-compose-ps.json").write_text(
            services.stdout, encoding="utf-8"
        )
        container_ids = self.compose(
            ["--profile", profile, "ps", "-a", "-q"], capture=True
        ).stdout.split()
        if container_ids:
            inspections = self.runner.run(
                ["docker", "inspect", *container_ids],
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
                cwd=ROOT,
                env=self.environment,
                capture_output=True,
            )
            (self.artifact_dir / f"{profile}-all-container-inspect.json").write_text(
                inspections.stdout, encoding="utf-8"
            )

    def _write_completed(self, name: str, completed: CommandResult) -> None:
        (self.artifact_dir / f"{name}.out").write_text(
            completed.stdout, encoding="utf-8"
        )
        (self.artifact_dir / f"{name}.err").write_text(
            completed.stderr, encoding="utf-8"
        )

    def _bind_candidate_image_if_available(
        self, profile: str, inspection_text: str
    ) -> None:
        role = {
            "reality": "reality",
            "topology": "driver",
            "timeout": "timeout-driver",
        }[profile]
        identity_path = (
            self.artifact_dir
            / profile
            / "runtime"
            / f"candidate-runtime-identity-{role}.json"
        )
        if not identity_path.is_file():
            return
        identity: object = json.loads(identity_path.read_text(encoding="utf-8"))
        inspection: object = json.loads(inspection_text)
        if not isinstance(identity, dict) or not isinstance(inspection, list):
            raise TypeError("candidate image identity inputs are malformed")
        if len(cast(list[object], inspection)) != 1 or not isinstance(
            cast(list[object], inspection)[0], dict
        ):
            raise RuntimeError("candidate verdict container identity is not unique")
        identity = cast(dict[str, object], identity)
        image = cast(dict[str, object], cast(list[object], inspection)[0]).get("Image")
        manifest_sha256 = identity.get("manifest_sha256")
        candidate_tree = identity.get("candidate_tree")
        runtime_tree = identity.get("runtime_tree")
        runtime_archive_sha256 = identity.get("runtime_archive_sha256")
        target_triple = identity.get("target_triple")
        if not isinstance(image, str) or not image:
            raise RuntimeError("candidate verdict container has no image identity")
        if self.candidate_image_id is None:
            raise RuntimeError(
                "candidate image was not verified before profile execution"
            )
        if image != self.candidate_image_id:
            raise RuntimeError(
                "verdict container did not execute the verified candidate image ID"
            )
        if not isinstance(manifest_sha256, str) or len(manifest_sha256) != 64:
            raise RuntimeError("candidate runtime has no manifest identity")
        if manifest_sha256 != self.candidate_manifest_sha256:
            raise RuntimeError(
                "candidate runtime manifest differs from the staged candidate"
            )
        if candidate_tree != self.candidate_tree:
            raise RuntimeError(
                "candidate runtime tree differs from the staged candidate"
            )
        if runtime_tree != self.candidate_runtime_tree:
            raise RuntimeError(
                "candidate runtime source tree differs from the staged candidate"
            )
        if runtime_archive_sha256 != self.candidate_runtime_archive_sha256:
            raise RuntimeError(
                "candidate runtime archive differs from the staged candidate"
            )
        if target_triple != self.candidate_target_triple:
            raise RuntimeError(
                "candidate runtime target differs from the staged candidate"
            )
        payload = {
            "container_image_id": image,
            "manifest_sha256": manifest_sha256,
            "profile": profile,
            "candidate_tree": candidate_tree,
            "runtime_archive_sha256": runtime_archive_sha256,
            "runtime_tree": runtime_tree,
            "runtime_role": role,
            "schema": 1,
            "target_triple": target_triple,
        }
        (self.artifact_dir / f"{profile}-image-candidate-binding.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _prepare_profile(self, profile: str) -> None:
        profile_dir = self.artifact_dir / profile
        runtime_dir = profile_dir / "runtime"
        if profile_dir.exists():
            shutil.rmtree(profile_dir)
        runtime_dir.mkdir(parents=True)
        runtime_dir.chmod(0o777)
        self.environment["PKTHERE_ARTIFACT_DIR"] = str(profile_dir)

    def _require_artifacts(self, profile: str) -> None:
        common = (
            f"{profile}-all-container-inspect.json",
            f"{profile}-compose-ps.json",
            f"{profile}-container-inspect.json",
            f"{profile}-services.err",
            f"{profile}-services.out",
            f"{profile}-image-candidate-binding.json",
        )
        runtime = {
            "reality": (
                "reality/runtime/candidate-runtime-identity-reality.json",
                "reality/runtime/lossy-ordinal-zero-smoke.json",
                "reality/runtime/process-lifecycle.jsonl",
            ),
            "topology": (
                "topology/runtime/candidate-runtime-identity-driver.json",
                "topology/runtime/node-a.err",
                "topology/runtime/node-a.out",
                "topology/runtime/node-b.err",
                "topology/runtime/node-b.out",
                "topology/runtime/topology-verdict.json",
            ),
            "timeout": (
                "timeout/runtime/candidate-runtime-identity-timeout-driver.json",
                "timeout/runtime/timeout-node.err",
                "timeout/runtime/timeout-node.out",
                "timeout/runtime/timeout-verdict.json",
            ),
        }[profile]
        missing = [
            path
            for path in (*common, *runtime)
            if not (self.artifact_dir / path).is_file()
        ]
        if missing:
            raise RuntimeError(
                f"{profile} profile did not preserve artifacts: {missing}"
            )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command", choices=("reality", "topology", "timeout", "all", "evidence")
    )
    parser.add_argument("--artifact-dir", type=Path, default=Path("docker-artifacts"))
    parser.add_argument("--evidence-id")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    orchestrator = Orchestrator(args.artifact_dir)
    orchestrator.require_staged_candidate_image()
    if args.command == "all":
        orchestrator.reality()
        orchestrator.topology()
        orchestrator.timeout()
    elif args.command == "evidence":
        if not args.evidence_id:
            raise RuntimeError("evidence mode requires --evidence-id")
        orchestrator.development_evidence(args.evidence_id)
    else:
        command = getattr(orchestrator, args.command)
        command()
    print(json.dumps({"ok": True, "command": args.command}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
        raise
