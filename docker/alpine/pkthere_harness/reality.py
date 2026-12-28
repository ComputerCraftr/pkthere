"""Privilege-isolated Alpine socket-reality lifecycle."""

from __future__ import annotations

import json
import math
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import cast

from ci.pkthere_ci.command_runner import (
    CommandResult,
    CommandTimeoutError,
    ObservedCalledProcessError,
)
from ci.pkthere_ci.evidence.types import ArtifactIdentity
from ci.pkthere_ci.platform_selection import (
    alpine_concurrency_tests_for_platform,
    privileged_icmp_tests_after_raw_capability,
)
from ci.pkthere_ci.runner_support import (
    CapabilityTerminalKind,
    SemanticCapabilityTerminal,
    SocketCapabilityTerminal,
    capability_requirement_terminal,
    parse_runtime_capability_terminals,
    parse_socket_capability_terminals,
    require_capability_terminal_coverage,
)
from ci.pkthere_ci.selection_arguments import CargoTestSelection, ExecutionIsolation
from ci.pkthere_ci.test_discovery import require_executed_rust_tests
from ci.pkthere_ci.test_manifest import (
    RAW_ICMP_TEST_ENVIRONMENT,
    capability_owned_semantic_tests,
    raw_socket_reality_test,
    runtime_capability_probe_tests,
    unprivileged_socket_reality_tests,
)
from ci.pkthere_ci.timing import (
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    DOCKER_EXACT_TEST_TIMEOUT_SECONDS,
    DOCKER_SUITE_TIMEOUT_SECONDS,
    PRESSURE_MAX_SAMPLE_GAP_SECONDS,
    PRESSURE_SAMPLE_INTERVAL_SECONDS,
)
from docker.alpine.pkthere_harness.config import (
    ICMP_INTEGRATION_TEST,
    LOG_DIR,
    PKTHERE,
    PKTHERE_AUTHORITY_AUDIT,
    PRIVILEGED_SOCKET_REALITY_TEST,
    SOCKET_REALITY_TEST,
    STRESS_TEST,
    TEST_APP,
    WORKER_MODES_TEST,
    staged_executable_path,
)
from docker.alpine.pkthere_harness.lifecycle import audit_forwarder_lifecycle
from docker.alpine.pkthere_harness.lossy_icmp_peer import (
    AlpineLossyIcmpPeerV1,
    PeerExecutionIdentityV1,
    require_ordinal_zero_pass_smoke,
)
from docker.alpine.pkthere_harness.processes import (
    run,
    run_complete_rust_suite,
    rust_test_listing,
)
from docker.alpine.reality_budget import (
    alpine_test_timeout_seconds,
    privileged_test_timeout_seconds,
)

PRIVILEGE_LIFECYCLE_ERRORS = (
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
    subprocess.SubprocessError,
)


def run_reality_test(
    label: str,
    command: Sequence[str],
    timeout_seconds: float,
    environment: Mapping[str, str],
    expected_tests: tuple[str, ...] = (),
) -> CommandResult:
    started = time.monotonic()
    print(f"=== Alpine reality start: {label} ===", flush=True)
    primary: BaseException | None = None
    result: CommandResult | None = None
    try:
        result = run(
            command,
            timeout_seconds=timeout_seconds,
            env={**environment, "PKTHERE_ARTIFACT_DIR": str(LOG_DIR)},
            capture_output=bool(expected_tests),
        )
        if expected_tests:
            require_executed_rust_tests(result.stdout, expected_tests, label)
    except subprocess.CalledProcessError as error:
        if error.stdout:
            print(error.stdout, end="", flush=True)
        if error.stderr:
            print(error.stderr, end="", file=sys.stderr, flush=True)
        primary = error
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
        SystemExit,
    ) as error:
        primary = error
    try:
        audit_forwarder_lifecycle(label)
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyboardInterrupt,
        SystemExit,
    ) as lifecycle_error:
        if primary is None:
            primary = lifecycle_error
        else:
            primary.add_note(f"secondary process lifecycle failure: {lifecycle_error}")
    if primary is not None:
        elapsed = time.monotonic() - started
        print(
            f"=== Alpine reality failed: {label} after {elapsed:.3f}s ===",
            flush=True,
        )
        raise primary
    elapsed = time.monotonic() - started
    print(f"=== Alpine reality passed: {label} in {elapsed:.3f}s ===", flush=True)
    if result is None:
        raise RuntimeError(f"{label} completed without command evidence")
    return result


def run_exact_reality_test(
    selection: CargoTestSelection,
    executable: str,
    command: Sequence[str],
    timeout_seconds: float,
    environment: Mapping[str, str],
) -> CommandResult:
    listing = rust_test_listing(
        executable,
        timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        env=environment,
    )
    selection.bind_discovered_test(listing, executable)
    return run_reality_test(
        selection.evidence_id,
        command,
        timeout_seconds,
        environment,
        (selection.test_name,),
    )


def run_complete_reality_suite(
    label: str,
    executable: str,
    command: Sequence[str],
    timeout_seconds: float,
    environment: Mapping[str, str],
) -> None:
    started = time.monotonic()
    print(f"=== Alpine reality start: {label} ===", flush=True)
    primary: BaseException | None = None
    executed = 0
    try:
        executed = run_complete_rust_suite(
            executable,
            command,
            timeout_seconds=timeout_seconds,
            env={**environment, "PKTHERE_ARTIFACT_DIR": str(LOG_DIR)},
        )
    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
        SystemExit,
    ) as error:
        primary = error
    try:
        audit_forwarder_lifecycle(label)
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyboardInterrupt,
        SystemExit,
    ) as lifecycle_error:
        if primary is None:
            primary = lifecycle_error
        else:
            primary.add_note(f"secondary process lifecycle failure: {lifecycle_error}")
    if primary is not None:
        raise primary
    elapsed = time.monotonic() - started
    terminal = "passed" if executed else "delegated to exact catalog owners"
    print(f"=== Alpine reality {terminal}: {label} in {elapsed:.3f}s ===", flush=True)


def _linux_capability(path: Path) -> str:
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        raise RuntimeError("Alpine privilege evidence requires os.getxattr")
    try:
        capability = getxattr(path, "security.capability")
    except OSError as error:
        missing_attribute_codes = {
            getattr(os, "ENODATA", 61),
            getattr(os, "ENOATTR", 93),
        }
        if error.errno in missing_attribute_codes:
            return ""
        raise
    if not isinstance(capability, bytes):
        raise TypeError("Alpine capability metadata was not returned as bytes")
    return capability.hex()


def _artifact_identity(path: str) -> ArtifactIdentity:
    artifact = Path(path)
    return ArtifactIdentity.inspect(artifact, _linux_capability(artifact))


def _identity_payload(identity: ArtifactIdentity) -> dict[str, object]:
    return identity.evidence_payload()


def _require_unprivileged(identity: ArtifactIdentity) -> None:
    if identity.mode & stat.S_ISUID or identity.privilege_metadata:
        raise RuntimeError(f"base artifact is privileged: {identity.path}")


def _require_unchanged(expected: ArtifactIdentity) -> ArtifactIdentity:
    observed = _artifact_identity(str(expected.path))
    if observed != expected:
        raise RuntimeError(
            f"base artifact changed during privileged phase: {expected.path}"
        )
    return observed


def _record_privilege_evidence(
    base: tuple[ArtifactIdentity, ArtifactIdentity],
    privileged: tuple[ArtifactIdentity, ArtifactIdentity],
    final: tuple[ArtifactIdentity, ArtifactIdentity],
) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 1,
        "phases": {
            "base": [_identity_payload(identity) for identity in base],
            "privileged": [_identity_payload(identity) for identity in privileged],
            "post_teardown": [_identity_payload(identity) for identity in final],
        },
    }
    (LOG_DIR / "privilege-isolation.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _prepare_privileged_copy(source: str, destination: str) -> ArtifactIdentity:
    if source == destination:
        raise RuntimeError("privileged artifact path must differ from its base path")
    shutil.copy2(source, destination)
    run(
        ["setcap", "cap_net_raw+ep", destination],
        timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
    )
    identity = _artifact_identity(destination)
    if not identity.privilege_metadata:
        raise RuntimeError(f"privileged artifact has no capability: {destination}")
    if identity.sha256 != _artifact_identity(source).sha256:
        raise RuntimeError(f"privileged artifact bytes differ from base: {destination}")
    return identity


def _destroy_privileged_copy(path: str) -> None:
    artifact = Path(path)
    if not artifact.exists():
        return
    run(["setcap", "-r", path], timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS)
    artifact.unlink()


def _run_unprivileged_reality(
    environment: Mapping[str, str],
) -> tuple[SocketCapabilityTerminal, ...]:
    outputs: list[str] = []
    for selection in unprivileged_socket_reality_tests():
        result = run_exact_reality_test(
            selection,
            SOCKET_REALITY_TEST,
            [
                "su-exec",
                "pkthere",
                *selection.executable_arguments(SOCKET_REALITY_TEST),
            ],
            DOCKER_SUITE_TIMEOUT_SECONDS,
            environment,
        )
        outputs.append(f"{result.stdout}\n{result.stderr}")
    return parse_socket_capability_terminals("\n".join(outputs))


def _run_capability_semantics(
    environment: Mapping[str, str],
    terminals: tuple[SocketCapabilityTerminal, ...],
) -> None:
    selections = capability_owned_semantic_tests()
    if not selections:
        raise RuntimeError("Alpine selected zero capability-owned semantic cases")
    require_capability_terminal_coverage(
        frozenset(
            capability
            for selection in selections
            for capability in selection.capabilities
        ),
        terminals,
    )
    outcomes: list[dict[str, object]] = []
    failures: list[Exception] = []
    for selection in selections:
        result = capability_requirement_terminal(selection.capabilities, terminals)
        if result.is_behavioral:
            executable = staged_executable_path(selection.staged_executable)
            try:
                run_exact_reality_test(
                    selection,
                    executable,
                    ["su-exec", "pkthere", *selection.executable_arguments(executable)],
                    DOCKER_SUITE_TIMEOUT_SECONDS,
                    environment,
                )
            except PRIVILEGE_LIFECYCLE_ERRORS as error:
                result = CapabilityTerminalKind.EXECUTED_FAIL
                failures.append(error)
        elif result is CapabilityTerminalKind.EXECUTED_FAIL:
            failures.append(
                RuntimeError(f"{selection.evidence_id} requires failed socket reality")
            )
        outcome = SemanticCapabilityTerminal(
            selection.evidence_id,
            selection.test_name,
            result,
            tuple(sorted(selection.capabilities)),
            sys.platform,
            tuple(
                terminal.execution_fingerprint
                for terminal in terminals
                if terminal.capability in selection.capabilities
            ),
        )
        outcomes.append(asdict(outcome))
        print(
            "socket-semantic " + json.dumps(asdict(outcome), sort_keys=True), flush=True
        )
    (LOG_DIR / "capability-semantic-terminals.json").write_text(
        json.dumps(outcomes, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if failures:
        raise ExceptionGroup("Alpine capability-owned semantic failures", failures)


def _run_runtime_capability_probes(
    environment: Mapping[str, str],
) -> tuple[SocketCapabilityTerminal, ...]:
    terminals: list[SocketCapabilityTerminal] = []
    for selection in runtime_capability_probe_tests():
        if len(selection.capabilities) != 1:
            raise RuntimeError(
                f"runtime capability probe {selection.evidence_id} must publish one identity"
            )
        executable = staged_executable_path(selection.staged_executable)
        result = run_exact_reality_test(
            selection,
            executable,
            ["su-exec", "pkthere", *selection.executable_arguments(executable)],
            DOCKER_SUITE_TIMEOUT_SECONDS,
            environment,
        )
        parsed = parse_runtime_capability_terminals(f"{result.stdout}\n{result.stderr}")
        emitted = frozenset(terminal.capability for terminal in parsed)
        if emitted != selection.capabilities or len(parsed) != 1:
            raise RuntimeError(
                f"runtime capability probe {selection.evidence_id} emitted "
                f"{sorted(emitted)!r}, expected {sorted(selection.capabilities)!r}"
            )
        if not parsed[0].result.is_behavioral:
            raise RuntimeError(
                f"required Alpine capability {parsed[0].capability} was "
                f"{parsed[0].result.value} with its peer fixture active"
            )
        artifact = ArtifactIdentity.inspect(
            Path(executable), "unprivileged-runtime-capability-probe"
        )
        terminals.extend(
            SocketCapabilityTerminal(
                capability=terminal.capability,
                result=terminal.result,
                requested_case=terminal.requested_case,
                execution_fingerprint=tuple(
                    sorted(
                        {
                            **dict(terminal.execution_fingerprint),
                            "artifact_sha256": artifact.sha256,
                            "test_identity": selection.test_name,
                        }.items()
                    )
                ),
            )
            for terminal in parsed
        )
    return tuple(terminals)


def _run_privileged_reality(environment: Mapping[str, str]) -> None:
    raw = run_exact_reality_test(
        raw_socket_reality_test(),
        PRIVILEGED_SOCKET_REALITY_TEST,
        [
            "su-exec",
            "pkthere",
            *raw_socket_reality_test().executable_arguments(
                PRIVILEGED_SOCKET_REALITY_TEST
            ),
        ],
        DOCKER_EXACT_TEST_TIMEOUT_SECONDS,
        environment,
    )
    terminals = parse_socket_capability_terminals(f"{raw.stdout}\n{raw.stderr}")
    for selection in privileged_icmp_tests_after_raw_capability():
        executable = staged_executable_path(selection.staged_executable)
        timeout_seconds = privileged_test_timeout_seconds(selection)
        privileged_copy = None
        if selection.execution_isolation is ExecutionIsolation.NATIVE_RAW:
            requirement = capability_requirement_terminal(
                selection.capabilities, terminals
            )
            if not requirement.is_behavioral:
                raise RuntimeError(
                    f"{selection.evidence_id} has no executed RAW capability: {requirement}"
                )
            privileged_copy = executable + "-semantic-priv"
        try:
            if privileged_copy is not None:
                _prepare_privileged_copy(executable, privileged_copy)
                executable = privileged_copy
            run_exact_reality_test(
                selection,
                executable,
                ["su-exec", "pkthere", *selection.executable_arguments(executable)],
                timeout_seconds,
                environment,
            )
        finally:
            if privileged_copy is not None:
                _destroy_privileged_copy(privileged_copy)


def _run_ordinary_suites(
    environment: Mapping[str, str],
    terminals: tuple[SocketCapabilityTerminal, ...],
) -> None:
    with AlpineLossyIcmpPeerV1.ready_reserve() as peer:
        peer_environment = peer.environment(environment)
        runtime_terminals = _run_runtime_capability_probes(peer_environment)
        _run_capability_semantics(peer_environment, (*terminals, *runtime_terminals))
        run_complete_reality_suite(
            "worker-mode suite",
            WORKER_MODES_TEST,
            ["su-exec", "pkthere", WORKER_MODES_TEST, "--nocapture"],
            DOCKER_SUITE_TIMEOUT_SECONDS,
            peer_environment,
        )
    authority_environment = {**environment, "TEST_APP_BIN": PKTHERE_AUTHORITY_AUDIT}
    for ordinal, selection in enumerate(alpine_concurrency_tests_for_platform("linux")):
        executable = staged_executable_path(selection.staged_executable)
        selection_environment = (
            authority_environment
            if selection.staged_executable == "stress-test"
            else environment
        )
        if "icmp_peer_ready_reserve" in selection.capabilities:
            _run_with_pressure(
                selection, executable, selection_environment, release_ordinal=ordinal
            )
        else:
            _run_alpine_concurrency_test(selection, executable, selection_environment)
    run_complete_reality_suite(
        "non-privileged ICMP integration suite",
        ICMP_INTEGRATION_TEST,
        ["su-exec", "pkthere", ICMP_INTEGRATION_TEST, "--nocapture"],
        DOCKER_SUITE_TIMEOUT_SECONDS,
        environment,
    )


def _run_alpine_concurrency_test(
    selection: CargoTestSelection,
    executable: str,
    environment: Mapping[str, str],
    pressure_sampler: DevelopmentPressureSamplerV1 | None = None,
) -> CommandResult:
    timeout = alpine_test_timeout_seconds(selection)
    command = ["su-exec", "pkthere", *selection.executable_arguments(executable)]
    if "icmp_peer_ready_reserve" in selection.capabilities:
        with AlpineLossyIcmpPeerV1.ready_reserve() as peer:
            if pressure_sampler is not None:
                pressure_sampler.bind_peer(peer.execution_identity())
            return run_exact_reality_test(
                selection, executable, command, timeout, peer.environment(environment)
            )
    if "icmp_peer_lossy_reserve" not in selection.capabilities:
        return run_exact_reality_test(
            selection, executable, command, timeout, environment
        )
    require_ordinal_zero_pass_smoke()
    with AlpineLossyIcmpPeerV1() as peer:
        if pressure_sampler is not None:
            pressure_sampler.bind_peer(peer.execution_identity())
        return run_exact_reality_test(
            selection,
            executable,
            command,
            timeout,
            peer.environment(environment),
        )


def lossy_icmp_stress() -> None:
    """Run only the manifest-owned lossy ICMP authority stress owner."""

    selection = next(
        selection
        for selection in alpine_concurrency_tests_for_platform("linux")
        if "icmp_peer_lossy_reserve" in selection.capabilities
    )
    environment = {
        **os.environ,
        "TEST_APP_BIN": PKTHERE_AUTHORITY_AUDIT,
    }
    _run_alpine_concurrency_test(selection, STRESS_TEST, environment)


def development_evidence() -> None:
    """Run one generated evidence owner without granting full-profile credit."""
    evidence_id = os.environ.get("PKTHERE_DEVELOPMENT_EVIDENCE_ID")
    if not evidence_id:
        raise RuntimeError(
            "development evidence selection requires an evidence identity"
        )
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
    executable = staged_executable_path(selection.staged_executable)
    environment = {
        **os.environ,
        "TEST_APP_BIN": PKTHERE_AUTHORITY_AUDIT,
    }
    _run_with_pressure(selection, executable, environment, release_ordinal=None)


def _run_with_pressure(
    selection: CargoTestSelection,
    executable: str,
    environment: Mapping[str, str],
    *,
    release_ordinal: int | None,
) -> None:
    # Use the same sampler for both entry points. The release suite has
    # already run capability discovery, so never repeat it for this owner.
    development = release_ordinal is None
    report_path = LOG_DIR / (
        "development-evidence-pressure.json"
        if development
        else f"release-pressure-{release_ordinal}.json"
    )
    timeout_seconds = alpine_test_timeout_seconds(selection)
    sampler = DevelopmentPressureSamplerV1(timeout_seconds)
    sampler.start()
    invocation_started_ns = time.monotonic_ns()
    result: CommandResult | None = None
    try:
        if development:
            result = _run_development_evidence_test(
                selection, executable, environment, sampler
            )
        else:
            result = _run_alpine_concurrency_test(
                selection, executable, environment, sampler
            )
    finally:
        failure = sys.exception()
        if result is None and isinstance(
            failure, (CommandTimeoutError, ObservedCalledProcessError)
        ):
            result = failure.result
        invocation_terminal_ns = time.monotonic_ns()
        pressure_failure: BaseException | None = None
        try:
            sampler.finish()
            report = sampler.report(
                capabilities=selection.capabilities,
                evidence_id=selection.evidence_id,
                test_name=selection.test_name,
                invocation_started_ns=invocation_started_ns,
                invocation_terminal_ns=invocation_terminal_ns,
                selected_result=result,
                selected_timed_out=isinstance(failure, CommandTimeoutError),
            )
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            pressure_failure = error
        if failure is not None:
            if pressure_failure is not None:
                failure.add_note(
                    f"secondary pressure evidence failure: {pressure_failure}"
                )
            elif sampler.errors:
                failure.add_note("development pressure evidence is incomplete")
        elif pressure_failure is not None:
            raise pressure_failure
    if sampler.errors:
        raise RuntimeError("development evidence pressure sampling was incomplete")


def _run_development_evidence_test(
    selection: CargoTestSelection,
    executable: str,
    environment: Mapping[str, str],
    sampler: DevelopmentPressureSamplerV1,
) -> CommandResult:
    if not selection.capabilities:
        return _run_alpine_concurrency_test(selection, executable, environment, sampler)
    with AlpineLossyIcmpPeerV1.ready_reserve() as peer:
        peer_environment = peer.environment(environment)
        runtime_terminals = _run_runtime_capability_probes(peer_environment)
        if not runtime_terminals:
            raise RuntimeError(
                "development evidence selected no runtime capability probe terminal"
            )
        if "icmp_peer_ready_reserve" in selection.capabilities:
            sampler.bind_peer(peer.execution_identity())
            return run_exact_reality_test(
                selection,
                executable,
                ["su-exec", "pkthere", *selection.executable_arguments(executable)],
                alpine_test_timeout_seconds(selection),
                peer_environment,
            )
    return _run_alpine_concurrency_test(selection, executable, environment, sampler)


@dataclass
class DevelopmentPressureSamplerV1:
    """Bounded in-container pressure samples bracketing one exact test owner."""

    timeout_seconds: float
    samples: list[dict[str, object]] = field(
        default_factory=lambda: list[dict[str, object]]()
    )
    errors: list[str] = field(default_factory=lambda: list[str]())
    _ready: threading.Event = field(default_factory=threading.Event)
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None
    _peer: PeerExecutionIdentityV1 | None = None

    def bind_peer(self, identity: PeerExecutionIdentityV1) -> None:
        if self._peer is not None:
            self.errors.append("multiple peer execution identities were published")
            return
        self._peer = identity

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("development pressure sampler was already started")
        self._thread = threading.Thread(
            target=self._sample_loop,
            name="development-pressure-sampler",
            daemon=False,
        )
        self._thread.start()
        if not self._ready.wait(DOCKER_CONTROL_TIMEOUT_SECONDS):
            self.errors.append("pressure sampler did not publish its initial sample")
        if not self.samples:
            self.errors.append("pressure sampler has no pre-invocation sample")

    def finish(self) -> None:
        thread = self._thread
        if thread is None:
            raise RuntimeError("development pressure sampler was never started")
        self._stop.set()
        thread.join(DOCKER_CONTROL_TIMEOUT_SECONDS)
        if thread.is_alive():
            self.errors.append("pressure sampler did not terminate")
        self._sample_once()
        self._validate_sample_gaps()

    def report(
        self,
        *,
        capabilities: frozenset[str],
        evidence_id: str,
        test_name: str,
        invocation_started_ns: int,
        invocation_terminal_ns: int,
        selected_result: CommandResult | None,
        selected_timed_out: bool = False,
    ) -> dict[str, object]:
        if (
            not self.samples
            or self._sample_timestamp(self.samples[0]) > invocation_started_ns
        ):
            self.errors.append("pressure samples do not precede the invocation")
        if (
            not self.samples
            or self._sample_timestamp(self.samples[-1]) < invocation_terminal_ns
        ):
            self.errors.append("pressure samples do not follow child finality")
        selected_identity = self._selected_identity(selected_result)
        self._validate_observed_identities(
            invocation_started_ns, invocation_terminal_ns, selected_identity
        )
        return {
            "closure_credit": False,
            "capabilities": sorted(capabilities),
            "evidence_id": evidence_id,
            "errors": list(self.errors),
            "invocation_started_monotonic_ns": invocation_started_ns,
            "invocation_terminal_monotonic_ns": invocation_terminal_ns,
            "max_sample_gap_ns": int(PRESSURE_MAX_SAMPLE_GAP_SECONDS * 1_000_000_000),
            "sample_interval_ns": int(PRESSURE_SAMPLE_INTERVAL_SECONDS * 1_000_000_000),
            "samples": self.samples,
            "selected_command": self._selected_command(
                selected_result, timed_out=selected_timed_out
            ),
            "selected_process": selected_identity,
            "test_name": test_name,
            "peer_process": asdict(self._peer) if self._peer is not None else None,
        }

    @staticmethod
    def _selected_command(
        result: CommandResult | None,
        *,
        timed_out: bool = False,
    ) -> dict[str, int | float | str | None] | None:
        if result is None:
            return None
        return {
            "duration_seconds": result.duration_seconds,
            # A timed-out child is terminated and reaped, so its signal/status
            # is not equivalent to the harness process's eventual exit status.
            "container_expected_returncode": (
                None if timed_out else (0 if result.returncode == 0 else 1)
            ),
            "outcome": "timed-out" if timed_out else "exited",
            "returncode": result.returncode,
        }

    def _sample_loop(self) -> None:
        self._sample_once()
        self._ready.set()
        capacity = (
            math.ceil(self.timeout_seconds / PRESSURE_SAMPLE_INTERVAL_SECONDS) + 2
        )
        while not self._stop.wait(PRESSURE_SAMPLE_INTERVAL_SECONDS):
            if len(self.samples) >= capacity:
                self.errors.append("pressure sample capacity was exhausted")
                return
            self._sample_once()

    def _sample_once(self) -> None:
        try:
            load = tuple(
                float(value)
                for value in Path("/proc/loadavg")
                .read_text(encoding="ascii")
                .split()[:3]
            )
            if len(load) != 3:
                raise ValueError("load average has the wrong cardinality")
            memory_current = int(
                Path("/sys/fs/cgroup/memory.current")
                .read_text(encoding="ascii")
                .strip()
            )
            cpu_pressure = self._cpu_pressure_sample()
            processes = self._process_samples()
            if not processes:
                raise ValueError("container process inventory is empty")
            self.samples.append(
                {
                    "load_average": load,
                    "cpu_pressure": cpu_pressure,
                    "memory_current_bytes": memory_current,
                    "monotonic_ns": time.monotonic_ns(),
                    "processes": processes,
                }
            )
        except (OSError, UnicodeError, ValueError) as error:
            self.errors.append(f"pressure sample failed: {error!r}")

    @staticmethod
    def _process_samples() -> list[dict[str, int | str]]:
        samples: list[dict[str, int | str]] = []
        for stat_path in sorted(Path("/proc").glob("[0-9]*/task/[0-9]*/stat")):
            try:
                raw = stat_path.read_text(encoding="ascii").strip()
            except FileNotFoundError:
                continue
            closing = raw.rfind(")")
            if closing <= 1:
                raise ValueError(f"malformed process stat: {stat_path}")
            pid_text, name = raw[: closing + 1].split(" (", maxsplit=1)
            fields = raw[closing + 2 :].split()
            if len(fields) < 37:
                raise ValueError(f"short process stat: {stat_path}")
            samples.append(
                {
                    "name": name[:-1],
                    "pid": int(stat_path.parents[2].name),
                    "processor": int(fields[36]),
                    "state": fields[0],
                    "start_ticks": int(fields[19]),
                    "system_ticks": int(fields[12]),
                    "thread_id": int(pid_text),
                    "user_ticks": int(fields[11]),
                }
            )
        return samples

    @staticmethod
    def _cpu_pressure_sample() -> dict[str, dict[str, float | int]]:
        pressure: dict[str, dict[str, float | int]] = {}
        for line in (
            Path("/sys/fs/cgroup/cpu.pressure").read_text(encoding="ascii").splitlines()
        ):
            fields = line.split()
            if len(fields) != 5 or fields[0] not in {"some", "full"}:
                raise ValueError("cpu pressure record has the wrong shape")
            values: dict[str, float | int] = {}
            for token in fields[1:]:
                name, raw = token.split("=", maxsplit=1)
                values[name] = int(raw) if name == "total" else float(raw)
            if set(values) != {"avg10", "avg60", "avg300", "total"}:
                raise ValueError("cpu pressure record has incomplete fields")
            pressure[fields[0]] = values
        if set(pressure) != {"some", "full"}:
            raise ValueError("cpu pressure has incomplete record classes")
        return pressure

    def _validate_sample_gaps(self) -> None:
        maximum_ns = int(PRESSURE_MAX_SAMPLE_GAP_SECONDS * 1_000_000_000)
        timestamps = [self._sample_timestamp(sample) for sample in self.samples]
        if any(
            after - before <= 0 or after - before > maximum_ns
            for before, after in pairwise(timestamps)
        ):
            self.errors.append("pressure sampling exceeded its maximum gap")

    def _selected_identity(self, result: CommandResult | None) -> dict[str, int] | None:
        if (
            result is None
            or result.process_id is None
            or result.process_start_ticks is None
        ):
            self.errors.append("selected test has no exact process identity")
            return None
        return {
            "generation": 1,
            "process_id": result.process_id,
            "start_ticks": result.process_start_ticks,
        }

    def _validate_observed_identities(
        self,
        invocation_started_ns: int,
        invocation_terminal_ns: int,
        selected: dict[str, int] | None,
    ) -> None:
        interior = [
            sample
            for sample in self.samples
            if invocation_started_ns
            < self._sample_timestamp(sample)
            < invocation_terminal_ns
        ]
        if not interior:
            self.errors.append("pressure has no sample strictly during invocation")
            return
        if selected is None or not any(
            self._sample_contains_identity(
                sample,
                selected["process_id"],
                selected["process_id"],
                selected["start_ticks"],
            )
            for sample in interior
        ):
            self.errors.append(
                "pressure never observed the exact selected test process"
            )
        peer = self._peer
        if peer is not None and not any(
            self._sample_contains_identity(
                sample, peer.process_id, peer.thread_id, peer.start_ticks
            )
            for sample in interior
        ):
            self.errors.append("pressure never observed the exact peer thread")

    @staticmethod
    def _sample_contains_identity(
        sample: dict[str, object], process_id: int, thread_id: int, start_ticks: int
    ) -> bool:
        processes = sample.get("processes")
        if not isinstance(processes, list):
            return False
        return any(
            isinstance(process, dict)
            and cast(dict[str, object], process).get("pid") == process_id
            and cast(dict[str, object], process).get("thread_id") == thread_id
            and cast(dict[str, object], process).get("start_ticks") == start_ticks
            for process in cast(list[object], processes)
        )

    @staticmethod
    def _sample_timestamp(sample: dict[str, object]) -> int:
        timestamp = sample.get("monotonic_ns")
        if type(timestamp) is not int or timestamp < 0:
            raise TypeError("pressure sample has no monotonic timestamp")
        return timestamp


def reality() -> None:
    base_app = _artifact_identity(PKTHERE)
    base_reality = _artifact_identity(SOCKET_REALITY_TEST)
    _require_unprivileged(base_app)
    _require_unprivileged(base_reality)

    environment = os.environ.copy()
    environment["TEST_APP_BIN"] = PKTHERE
    terminals = _run_unprivileged_reality(environment)

    privileged_app: ArtifactIdentity | None = None
    privileged_reality: ArtifactIdentity | None = None
    failures: list[Exception] = []
    try:
        privileged_app = _prepare_privileged_copy(PKTHERE, TEST_APP)
        privileged_reality = _prepare_privileged_copy(
            SOCKET_REALITY_TEST, PRIVILEGED_SOCKET_REALITY_TEST
        )
        _run_privileged_reality(
            {
                **environment,
                **RAW_ICMP_TEST_ENVIRONMENT,
                "TEST_APP_BIN": TEST_APP,
            }
        )
    except PRIVILEGE_LIFECYCLE_ERRORS as error:
        failures.append(error)
    finally:
        for path in (PRIVILEGED_SOCKET_REALITY_TEST, TEST_APP):
            try:
                _destroy_privileged_copy(path)
            except PRIVILEGE_LIFECYCLE_ERRORS as error:
                failures.append(error)

    final_app = _require_unchanged(base_app)
    final_reality = _require_unchanged(base_reality)
    if privileged_app is not None and privileged_reality is not None:
        _record_privilege_evidence(
            (base_app, base_reality),
            (privileged_app, privileged_reality),
            (final_app, final_reality),
        )
    if failures:
        raise ExceptionGroup("privileged Alpine reality failures", failures)

    _run_ordinary_suites(environment, terminals)
