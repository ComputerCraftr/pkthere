"""Low-level execution and immutable-artifact support for the CI runner."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import weakref
from collections.abc import Generator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import cast

from ci.pkthere_ci.candidate_plan import (
    candidate_execution_is_claimed,
    candidate_phase_target,
    candidate_plan_path,
    candidate_shared_cache_root,
    require_isolated_candidate_root,
)
from ci.pkthere_ci.cargo import cargo_messages, resolve_test_executable
from ci.pkthere_ci.ci_commands import WORKSPACE_TARGETS, workspace_test_command
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner, run_ci_command
from ci.pkthere_ci.evidence.types import (
    ArtifactIdentity,
    inspect_artifact_identity,
)
from ci.pkthere_ci.platform_selection import NativePlatform
from ci.pkthere_ci.provenance import candidate_file_paths
from ci.pkthere_ci.source_cache import (
    commit_source_aware_target_cache,
    exclusive_target_cache_lock,
    prepare_source_aware_target_cache,
    target_cache_identity,
)
from ci.pkthere_ci.test_discovery import (
    listed_rust_test_counts,
    listed_rust_tests,
    require_executed_rust_tests,
    require_listed_rust_test,
    require_nonempty_rust_tests,
    require_selected_panic_message,
)
from ci.pkthere_ci.test_manifest import privileged_icmp_tests, raw_socket_reality_test
from ci.pkthere_ci.timing import (
    ARTIFACT_BUILD_TIMEOUT_SECONDS,
    DOCKER_CONTROL_TIMEOUT_SECONDS,
)
from verified_tooling.ci_plan.libtest import libtest_inventory

ROOT = Path(__file__).resolve().parents[2]
CI_PHASE_FAILURES = (
    ExceptionGroup,
    OSError,
    RuntimeError,
    subprocess.SubprocessError,
)


def platform_environment(platform: NativePlatform) -> dict[str, str]:
    """Return target-directory overrides required by the selected host."""
    if platform is not NativePlatform.FREEBSD:
        return {}
    temporary = Path(tempfile.gettempdir())
    return {
        "CARGO_TARGET_DIR": os.environ.get(
            "CARGO_TARGET_DIR",
            str(temporary / "pkthere-target"),
        ),
        "PKTHERE_AUTHORITY_TARGET_DIR": os.environ.get(
            "PKTHERE_AUTHORITY_TARGET_DIR",
            str(temporary / "pkthere-authority-target"),
        ),
    }


class CapabilityTerminalKind(StrEnum):
    EXECUTED_PASS = "ExecutedPass"
    EXECUTED_FAIL = "ExecutedFail"
    UNAVAILABLE = "Unavailable"
    FALLBACK_EXECUTED = "FallbackExecuted"

    @property
    def is_behavioral(self) -> bool:
        return self in {
            CapabilityTerminalKind.EXECUTED_PASS,
            CapabilityTerminalKind.FALLBACK_EXECUTED,
        }


@dataclass(frozen=True)
class SocketCapabilityTerminal:
    capability: str
    result: CapabilityTerminalKind
    requested_case: tuple[tuple[str, object], ...]
    execution_fingerprint: tuple[tuple[str, object], ...]


@dataclass(frozen=True)
class SemanticCapabilityTerminal:
    evidence_id: str
    test_name: str
    result: CapabilityTerminalKind
    capabilities: tuple[str, ...]
    host_platform: str
    execution_fingerprints: tuple[tuple[tuple[str, object], ...], ...]


def parse_socket_capability_terminals(
    output: str,
) -> tuple[SocketCapabilityTerminal, ...]:
    terminals: list[SocketCapabilityTerminal] = []
    identities: set[tuple[str, str]] = set()
    prefix = "socket-reality "
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith(prefix):
            continue
        raw: object = json.loads(line.removeprefix(prefix))
        if not isinstance(raw, dict):
            raise TypeError("socket reality terminal is not a JSON object")
        payload = cast(dict[str, object], raw)
        capability = payload.get("capability")
        terminal = payload.get("terminal_result")
        requested_case = payload.get("requested_case")
        fingerprint = payload.get("execution_fingerprint")
        if not isinstance(capability, str) or not capability:
            raise TypeError("socket reality terminal omitted exact capability identity")
        if not isinstance(terminal, dict):
            raise TypeError(f"socket reality {capability} omitted terminal result")
        if not isinstance(requested_case, dict) or not isinstance(fingerprint, dict):
            raise TypeError(
                f"socket reality {capability} omitted case or execution fingerprint"
            )
        terminal = cast(dict[str, object], terminal)
        requested_case = cast(dict[str, object], requested_case)
        fingerprint = cast(dict[str, object], fingerprint)
        fingerprint_case = fingerprint.get("requested_case")
        if fingerprint_case != requested_case:
            raise RuntimeError(
                f"socket reality {capability} fingerprint names a different case"
            )
        for required in ("os", "architecture", "kernel_release", "requested_socket"):
            if required not in fingerprint:
                raise RuntimeError(
                    f"socket reality {capability} fingerprint omitted {required}"
                )
        terminal_name = terminal.get("kind")
        if not isinstance(terminal_name, str):
            raise TypeError(f"socket reality {capability} terminal omitted typed kind")
        try:
            result = CapabilityTerminalKind(terminal_name)
        except ValueError as error:
            raise RuntimeError(
                f"socket reality {capability} has unknown terminal {terminal_name!r}"
            ) from error
        required_terminal_fields = {
            CapabilityTerminalKind.EXECUTED_PASS: frozenset({"kind"}),
            CapabilityTerminalKind.EXECUTED_FAIL: frozenset({"kind", "failed_stage"}),
            CapabilityTerminalKind.UNAVAILABLE: frozenset(
                {"kind", "failure_class", "os_code", "failed_stage"}
            ),
            CapabilityTerminalKind.FALLBACK_EXECUTED: frozenset(
                {
                    "kind",
                    "primary_failure",
                    "primary_os_code",
                    "fallback_spec",
                    "fallback_evidence",
                }
            ),
        }
        if frozenset(terminal) != required_terminal_fields[result]:
            raise RuntimeError(
                f"socket reality {capability} terminal fields do not match {result.value}"
            )
        case_identity = json.dumps(
            requested_case, sort_keys=True, separators=(",", ":")
        )
        identity = (capability, case_identity)
        if identity in identities:
            raise RuntimeError(
                f"socket reality emitted duplicate terminal for {capability}: {case_identity}"
            )
        identities.add(identity)
        terminals.append(
            SocketCapabilityTerminal(
                capability=capability,
                result=result,
                requested_case=tuple(sorted(requested_case.items())),
                execution_fingerprint=tuple(sorted(fingerprint.items())),
            )
        )
    return tuple(terminals)


def parse_runtime_capability_terminals(
    output: str,
) -> tuple[SocketCapabilityTerminal, ...]:
    """Parse exact end-to-end capability probes without treating their test exit as proof."""
    terminals: list[SocketCapabilityTerminal] = []
    identities: set[tuple[str, str]] = set()
    prefix = "runtime-capability "
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith(prefix):
            continue
        raw: object = json.loads(line.removeprefix(prefix))
        if not isinstance(raw, dict):
            raise TypeError("runtime capability terminal has an invalid envelope")
        payload = cast(dict[str, object], raw)
        if frozenset(payload) != frozenset(
            {"capability", "terminal_result", "execution_fingerprint"}
        ):
            raise TypeError("runtime capability terminal has an invalid envelope")
        capability = payload["capability"]
        terminal = payload["terminal_result"]
        fingerprint = payload["execution_fingerprint"]
        if not isinstance(capability, str) or not capability:
            raise TypeError("runtime capability terminal omitted exact identity")
        if not isinstance(terminal, dict) or not isinstance(fingerprint, dict):
            raise TypeError(f"runtime capability {capability} omitted typed evidence")
        terminal = cast(dict[str, object], terminal)
        fingerprint = cast(dict[str, object], fingerprint)
        terminal_name = terminal.get("kind")
        if terminal_name == CapabilityTerminalKind.EXECUTED_PASS.value:
            if frozenset(terminal) != frozenset({"kind"}):
                raise RuntimeError(
                    f"runtime capability {capability} pass contains unsealed fields"
                )
            _validate_executed_runtime_fingerprint(capability, fingerprint)
            result = CapabilityTerminalKind.EXECUTED_PASS
        elif terminal_name == CapabilityTerminalKind.UNAVAILABLE.value:
            if (
                frozenset(terminal) != frozenset({"kind", "reason", "failed_stage"})
                or terminal.get("reason") != "MissingFixture"
            ):
                raise RuntimeError(
                    f"runtime capability {capability} has invalid fixture unavailability"
                )
            _validate_unavailable_runtime_fingerprint(capability, fingerprint)
            result = CapabilityTerminalKind.UNAVAILABLE
        else:
            raise RuntimeError(
                f"runtime capability {capability} has unsupported terminal {terminal_name!r}"
            )
        requested = fingerprint.get("requested_case")
        case = (
            tuple(sorted(cast(dict[str, object], requested).items()))
            if isinstance(requested, dict)
            else tuple(
                sorted(
                    {
                        "fixture_kind": fingerprint["fixture_kind"],
                        "probe": fingerprint["probe"],
                    }.items()
                )
            )
        )
        identity = (capability, json.dumps(dict(case), sort_keys=True))
        if identity in identities:
            raise RuntimeError(
                f"runtime capability emitted duplicate terminal for {capability}"
            )
        identities.add(identity)
        terminals.append(
            SocketCapabilityTerminal(
                capability=capability,
                result=result,
                requested_case=case,
                execution_fingerprint=tuple(sorted(fingerprint.items())),
            )
        )
    return tuple(terminals)


def _validate_unavailable_runtime_fingerprint(
    capability: str, fingerprint: Mapping[str, object]
) -> None:
    if frozenset(fingerprint) != frozenset(
        {"os", "architecture", "fixture_kind", "probe"}
    ) or not all(isinstance(value, str) and value for value in fingerprint.values()):
        raise TypeError(
            f"runtime capability {capability} has an invalid unavailable fingerprint"
        )


def _validate_executed_runtime_fingerprint(
    capability: str, fingerprint: Mapping[str, object]
) -> None:
    expected = frozenset(
        {
            "os",
            "architecture",
            "kernel_release",
            "requested_case",
            "requested_socket",
            "configured_peer",
            "worker_pairs",
            "observed_socket_topology",
            "timing_execution_domains",
            "stats_final_flush_incomplete",
            "stats_accounting_overflowed",
            "probe",
        }
    )
    if frozenset(fingerprint) != expected:
        raise TypeError(
            f"runtime capability {capability} has an incomplete fingerprint"
        )
    for name in ("os", "architecture", "kernel_release", "configured_peer", "probe"):
        value = fingerprint[name]
        if not isinstance(value, str) or not value:
            raise TypeError(f"runtime capability {capability} has invalid {name}")
    requested_case = fingerprint["requested_case"]
    requested_socket = fingerprint["requested_socket"]
    if not isinstance(requested_case, dict) or not isinstance(requested_socket, dict):
        raise TypeError(f"runtime capability {capability} omitted exact socket policy")
    if requested_case != {
        "domain": "ipv4",
        "target_domain": None,
        "protocol": "ICMP",
        "socket_type": "dgram",
        "policy_role": "upstream",
        "connection_scenario": "direct-connected",
        "socket_path": "Datagram",
        "operation": "icmp-dgram-shared-id",
    } or requested_socket != {
        "domain": "ipv4",
        "socket_type": "dgram",
        "protocol": 1,
        "path": "Datagram",
    }:
        raise RuntimeError(
            f"runtime capability {capability} used the wrong socket operation"
        )
    worker_pairs = fingerprint["worker_pairs"]
    topology = fingerprint["observed_socket_topology"]
    domains = fingerprint["timing_execution_domains"]
    if not isinstance(worker_pairs, int) or worker_pairs <= 0:
        raise TypeError(f"runtime capability {capability} has invalid worker topology")
    if (
        not isinstance(topology, list)
        or len(cast(list[object], topology)) != worker_pairs
    ):
        raise RuntimeError(f"runtime capability {capability} omitted socket owners")
    topology_fields = frozenset(
        {
            "flow_key",
            "listen_socket_evidence",
            "upstream_socket_evidence",
            "upstream_local_filter",
            "upstream_remote_filter",
        }
    )
    socket_fields = frozenset(
        {"process_id", "role", "domain", "socket_slot", "generation"}
    )
    process_ids: set[int] = set()
    listen_slots: set[int] = set()
    upstream_slots: set[int] = set()
    shared_routes: set[tuple[str, str, str]] = set()
    for value in cast(list[object], topology):
        if (
            not isinstance(value, dict)
            or frozenset(cast(dict[str, object], value)) != topology_fields
        ):
            raise TypeError(
                f"runtime capability {capability} has malformed socket owners"
            )
        row = cast(dict[str, object], value)
        flow_key = row["flow_key"]
        local_filter = row["upstream_local_filter"]
        remote_filter = row["upstream_remote_filter"]
        if (
            not isinstance(flow_key, str)
            or not flow_key
            or not isinstance(local_filter, str)
            or not local_filter
            or not isinstance(remote_filter, str)
            or not remote_filter
        ):
            raise RuntimeError(
                f"runtime capability {capability} has ambiguous flow identity"
            )
        # Shared-flow owners share one logical route. Physical sockets remain
        # distinct and paired by slot across the listener and upstream roles.
        shared_routes.add((flow_key, local_filter, remote_filter))
        pair_slot: int | None = None
        for field, role, slots in (
            ("listen_socket_evidence", "listener", listen_slots),
            ("upstream_socket_evidence", "upstream", upstream_slots),
        ):
            evidence = row[field]
            if (
                not isinstance(evidence, dict)
                or frozenset(cast(dict[str, object], evidence)) != socket_fields
            ):
                raise TypeError(
                    f"runtime capability {capability} has malformed socket identity"
                )
            evidence = cast(dict[str, object], evidence)
            process_id = evidence["process_id"]
            slot = evidence["socket_slot"]
            generation = evidence["generation"]
            if (
                not isinstance(process_id, int)
                or process_id <= 0
                or evidence["role"] != role
                or evidence["domain"] != "ipv4"
                or not isinstance(slot, int)
                or slot < 0
                or slot in slots
                or (pair_slot is not None and pair_slot != slot)
                or not isinstance(generation, int)
                or generation <= 0
            ):
                raise RuntimeError(
                    f"runtime capability {capability} has invalid socket identity"
                )
            pair_slot = slot
            process_ids.add(process_id)
            slots.add(slot)
    expected_slots = set(range(worker_pairs))
    if (
        len(shared_routes) != 1
        or len(process_ids) != 1
        or listen_slots != expected_slots
        or upstream_slots != expected_slots
    ):
        raise RuntimeError(
            f"runtime capability {capability} has incomplete socket topology"
        )
    if (
        not isinstance(domains, list)
        or len(cast(list[object], domains)) != worker_pairs
    ):
        raise RuntimeError(f"runtime capability {capability} omitted execution domains")
    domain_fields = frozenset(
        {
            "worker",
            "execution_domain_identity",
            "execution_domain_classified",
            "kernel_identity",
            "architecture_identity",
            "clock_backend_identity",
            "cpu_affinity_identity",
            "scheduler_policy_identity",
            "virtualization_identity",
            "ownership_topology_identity",
            "wait_strategy_identity",
            "timing_evidence_overflow",
        }
    )
    workers: set[int] = set()
    for value in cast(list[object], domains):
        if (
            not isinstance(value, dict)
            or frozenset(cast(dict[str, object], value)) != domain_fields
        ):
            raise TypeError(
                f"runtime capability {capability} has malformed execution domains"
            )
        row = cast(dict[str, object], value)
        worker = row["worker"]
        if not isinstance(worker, int) or worker in workers:
            raise RuntimeError(
                f"runtime capability {capability} has duplicate worker evidence"
            )
        workers.add(worker)
        if (
            row["execution_domain_classified"] != 1
            or row["timing_evidence_overflow"] != 0
        ):
            raise RuntimeError(
                f"runtime capability {capability} has incomplete diagnostics"
            )
        for name in domain_fields - {
            "worker",
            "execution_domain_classified",
            "timing_evidence_overflow",
        }:
            identity = row[name]
            if not isinstance(identity, int) or identity <= 0:
                raise RuntimeError(
                    f"runtime capability {capability} has invalid execution-domain identity"
                )
    if workers != set(range(worker_pairs)):
        raise RuntimeError(
            f"runtime capability {capability} has discontinuous worker evidence"
        )
    if (
        fingerprint["stats_final_flush_incomplete"] is not False
        or fingerprint["stats_accounting_overflowed"] is not False
    ):
        raise RuntimeError(
            f"runtime capability {capability} has incomplete terminal stats"
        )


def capability_requirement_terminal(
    requirements: frozenset[str],
    terminals: tuple[SocketCapabilityTerminal, ...],
) -> CapabilityTerminalKind:
    if not requirements:
        raise RuntimeError(
            "capability-owned semantic test omitted capability requirements"
        )
    by_capability = {
        capability: tuple(
            terminal for terminal in terminals if terminal.capability == capability
        )
        for capability in requirements
    }
    missing = tuple(
        sorted(capability for capability, values in by_capability.items() if not values)
    )
    if missing:
        raise RuntimeError(
            "socket reality omitted required capability terminal(s): "
            + ", ".join(missing)
        )
    results = tuple(
        terminal.result for values in by_capability.values() for terminal in values
    )
    if CapabilityTerminalKind.EXECUTED_FAIL in results:
        return CapabilityTerminalKind.EXECUTED_FAIL
    if CapabilityTerminalKind.UNAVAILABLE in results:
        return CapabilityTerminalKind.UNAVAILABLE
    if CapabilityTerminalKind.FALLBACK_EXECUTED in results:
        return CapabilityTerminalKind.FALLBACK_EXECUTED
    if all(result is CapabilityTerminalKind.EXECUTED_PASS for result in results):
        return CapabilityTerminalKind.EXECUTED_PASS
    raise RuntimeError("capability requirements did not resolve to one typed terminal")


def require_capability_terminal_coverage(
    requirements: frozenset[str],
    terminals: tuple[SocketCapabilityTerminal, ...],
) -> None:
    """Fail before semantic selection unless every required capability is bound."""
    realized = frozenset(terminal.capability for terminal in terminals)
    missing = requirements - realized
    if missing:
        raise RuntimeError(
            "socket reality collection is incomplete before semantic selection: "
            + ", ".join(sorted(missing))
        )


class RunnerSupportMixin:
    """Shared bounded process operations for :class:`TestRunner`."""

    log_file: Path
    runner: CommandRunner
    platform: NativePlatform
    platform_environment: dict[str, str]
    _candidate_cache_lease: AbstractContextManager[None] | None
    _candidate_cache_state: tuple[Path, dict[str, str], dict[str, str]] | None
    _candidate_sealed_root: Path | None
    _candidate_plan_identity: tuple[Path, str] | None
    _candidate_workspace_tests: tuple[Path, ...]
    _active_candidate_phase: str | None
    _candidate_execution_receipts: list[dict[str, object]]
    _issued_execution_receipts: dict[int, str]
    _observed_command_results: dict[
        int, tuple[weakref.ReferenceType[CommandResult], str, str]
    ]

    def _record_candidate_cargo_invocation(self, arguments: tuple[str, ...]) -> None:
        """Bind every actual Cargo build shape to the cache success record."""
        if not candidate_execution_is_claimed():
            return
        if self._candidate_cache_state is None:
            raise RuntimeError("candidate Cargo invocation has no active cache lease")
        identity = self._candidate_cache_state[2]
        existing: object = json.loads(identity.get("cargo_invocations", "[]"))
        if not isinstance(existing, list) or not all(
            isinstance(value, list)
            and all(isinstance(item, str) for item in cast(list[object], value))
            for value in cast(list[object], existing)
        ):
            raise RuntimeError("candidate cache Cargo invocation identity is malformed")
        if list(arguments) not in cast(list[object], existing):
            raise RuntimeError(
                "candidate Cargo invocation was absent from the precomputed cache identity"
            )

    def _begin_behavioral_phase(
        self, phase: str, cargo_invocations: tuple[tuple[str, ...], ...]
    ) -> bool:
        """Bind an explicit candidate claim before any behavioral build.

        Ordinary GitHub runs still exercise the phase, but their output is
        deliberately labelled non-candidate and cannot be promoted as exact-tree
        certification.  Candidate runs use an output namespace below the
        isolated archive, so mutable-checkout/shared-target artifacts cannot be
        substituted before sealing.
        """
        if self._active_candidate_phase is not None:
            raise RuntimeError("candidate behavioral phases cannot overlap")
        self._observed_command_results.clear()
        target = candidate_phase_target(ROOT, phase)
        if target is None:
            print(f"NONCANDIDATE_EXECUTION phase={phase}", flush=True)
            return False
        target.mkdir(parents=True, exist_ok=True)
        normalized_invocations = tuple(sorted(set(cargo_invocations)))
        configuration = {
            "allocation": "allocation",
            "authority": "authority",
            "miri": "miri",
        }.get(phase, "native")
        plan_path = candidate_plan_path(ROOT)
        self._candidate_plan_identity = (
            plan_path,
            hashlib.sha256(plan_path.read_bytes()).hexdigest(),
        )
        if not normalized_invocations:
            self._candidate_sealed_root = (
                Path(tempfile.mkdtemp(prefix=f"{phase}-", dir=target)) / "sealed"
            )
            self._active_candidate_phase = phase
            print(f"CANDIDATE_EXECUTION phase={phase} root={ROOT}", flush=True)
            return True
        identity_environment = {**os.environ, **self.platform_environment}
        rustc = self.runner.run(
            ("rustc", "-vV"),
            cwd=ROOT,
            env=identity_environment,
            check=True,
            capture_output=True,
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        cargo = self.runner.run(
            ("cargo", "-Vv"),
            cwd=ROOT,
            env=identity_environment,
            check=True,
            capture_output=True,
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        identity_environment["PKTHERE_TOOLCHAIN_IDENTITY"] = (
            rustc.stdout.strip() + "\n" + cargo.stdout.strip()
        )
        cache_identity = target_cache_identity(
            None,
            (
                "candidate-phase-cargo-plan",
                json.dumps(normalized_invocations, separators=(",", ":")),
            ),
            identity_environment,
        )
        cache_identity["configuration"] = configuration
        cache_identity["cargo_invocations"] = json.dumps(normalized_invocations)
        if phase == "authority":
            cache_identity["model_rustflags"] = "--cfg loom"
        for name in (
            "AR",
            "CC",
            "CFLAGS",
            "CARGO_BUILD_TARGET",
            "CARGO_HOME",
            "HOST_CC",
            "RUSTC",
            "RUSTC_WRAPPER",
            "RUSTDOCFLAGS",
            "RUSTUP_TOOLCHAIN",
            "TARGET_CC",
        ):
            cache_identity[f"environment_{name.lower()}"] = identity_environment.get(
                name, ""
            )
        cargo_configuration = tuple(
            (path.name, path.read_text(encoding="utf-8"))
            for path in (ROOT / ".cargo/config", ROOT / ".cargo/config.toml")
            if path.is_file()
        )
        cache_identity["cargo_configuration"] = json.dumps(cargo_configuration)
        linkers = {
            value
            for name, value in identity_environment.items()
            if value
            and (
                name == "CC"
                or (name.startswith("CARGO_TARGET_") and name.endswith("_LINKER"))
            )
        }
        if not linkers:
            default_linker = shutil.which("link.exe" if os.name == "nt" else "cc")
            if default_linker is None:
                raise RuntimeError("candidate build linker identity is unavailable")
            linkers.add(default_linker)
        linker_identities: list[str] = []
        for linker in sorted(linkers):
            resolved = shutil.which(linker)
            if resolved is None:
                raise RuntimeError(f"candidate build linker is unavailable: {linker}")
            version = self.runner.run(
                (resolved, "--version"),
                cwd=ROOT,
                env=identity_environment,
                check=False,
                capture_output=True,
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            )
            linker_identities.append(
                f"{resolved}\n{version.returncode}\n{version.stdout}\n{version.stderr}"
            )
        cache_identity["linker_identity"] = "\n--linker--\n".join(linker_identities)
        identity_key = hashlib.sha256(
            json.dumps(cache_identity, sort_keys=True).encode("utf-8")
        ).hexdigest()
        shared_target = candidate_shared_cache_root(ROOT) / configuration / identity_key
        lease = exclusive_target_cache_lock(
            shared_target / ".pkthere-source-cache.lock",
            ARTIFACT_BUILD_TIMEOUT_SECONDS,
        )
        lease.__enter__()
        self._candidate_cache_lease = lease
        try:
            state_path, inputs, _refresh = prepare_source_aware_target_cache(
                ROOT,
                shared_target,
                cache_identity,
            )
            self._candidate_sealed_root = (
                Path(tempfile.mkdtemp(prefix=f"{phase}-", dir=target)) / "sealed"
            )
            self._candidate_cache_state = (state_path, inputs, cache_identity)
        except BaseException:
            lease.__exit__(*sys.exc_info())
            self._candidate_cache_lease = None
            raise
        # Compatible native profiles share Cargo's candidate-private cache.  The
        # Loom authority configuration remains separate because its cfg changes
        # code generation, while its runtime/model subdirectories remain shared
        # by all selectors in that configuration.
        self.platform_environment["CARGO_TARGET_DIR"] = str(shared_target)
        if phase == "authority":
            self.platform_environment["PKTHERE_AUTHORITY_TARGET_DIR"] = str(
                shared_target
            )
        self._active_candidate_phase = phase
        print(f"CANDIDATE_EXECUTION phase={phase} root={ROOT}", flush=True)
        return True

    def _finish_behavioral_phase(
        self,
        candidate_claimed: bool,
        *,
        succeeded: bool = False,
    ) -> None:
        if not candidate_claimed:
            return
        try:
            if self._candidate_plan_identity is None:
                raise RuntimeError("candidate phase has no immutable plan identity")
            plan_path, expected_plan = self._candidate_plan_identity
            if hashlib.sha256(plan_path.read_bytes()).hexdigest() != expected_plan:
                raise RuntimeError("candidate plan changed during behavioral execution")
            require_isolated_candidate_root(ROOT)
            if succeeded and self._candidate_cache_lease is not None:
                if self._candidate_cache_state is None:
                    raise RuntimeError(
                        "candidate cache has no successful build identity"
                    )
                commit_source_aware_target_cache(*self._candidate_cache_state)
        finally:
            lease = self._candidate_cache_lease
            self._candidate_cache_lease = None
            self._candidate_cache_state = None
            self._candidate_sealed_root = None
            self._candidate_plan_identity = None
            self._active_candidate_phase = None
            if lease is not None:
                lease.__exit__(None, None, None)

    def _seal_candidate_artifact(self, source: Path, identity: str) -> Path:
        """Copy a candidate build result before any behavioral invocation."""
        if not candidate_execution_is_claimed():
            return source
        if source.is_symlink() or not source.is_file():
            raise RuntimeError(
                "candidate build artifact is not a physical regular file"
            )
        sealed_root = self._candidate_sealed_root
        if sealed_root is None:
            raise RuntimeError("candidate phase has no private sealed output")
        sealed_root.mkdir(parents=True, exist_ok=True)
        destination = sealed_root / f"{identity}{source.suffix}"
        before = self._artifact_identity(source)
        if destination.parent != sealed_root:
            raise RuntimeError("sealed artifact identity escaped its run directory")
        # Reserve this name exclusively. Never unlink another producer's output.
        destination.touch(exist_ok=False)
        shutil.copy2(source, destination)
        after = self._artifact_identity(source)
        if destination.is_symlink() or not destination.is_file():
            destination.unlink(missing_ok=True)
            raise RuntimeError(
                "sealed candidate artifact is not a physical regular file"
            )
        sealed = self._artifact_identity(destination)
        if before != after or before.sha256 != sealed.sha256:
            destination.unlink(missing_ok=True)
            raise RuntimeError("candidate build artifact changed while it was sealed")
        self._record_artifact_identity(f"candidate-sealed-{identity}", sealed)
        return destination

    @contextmanager
    def documentation_environment(
        self, overrides: Mapping[str, str] | None
    ) -> Generator[Mapping[str, str] | None]:
        """Rustdoc runs from disposable output. Sealed receipt inputs stay intact."""
        if not candidate_execution_is_claimed():
            yield overrides
            return
        if self._candidate_sealed_root is None:
            raise RuntimeError("candidate phase has no isolated behavior root")
        with tempfile.TemporaryDirectory(
            dir=self._candidate_sealed_root.parent, prefix="behavior-target-"
        ) as private:
            yield {**(overrides or {}), "CARGO_TARGET_DIR": private}

    def _run_unprivileged(
        self,
        label: str,
        command: tuple[str, ...],
        *,
        timeout_seconds: float = ARTIFACT_BUILD_TIMEOUT_SECONDS,
        environment_overrides: Mapping[str, str] | None = None,
        windows_restricted: bool = False,
    ) -> CommandResult:
        if self.platform is NativePlatform.FREEBSD:
            command = ("su", "-m", "pkthere-ci", "-c", shlex.join(command))
        elif os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
            raise RuntimeError(
                "unprivileged reality cannot run under a root process without a platform adapter"
            )
        return self._run(
            label,
            command,
            timeout_seconds=timeout_seconds,
            environment_overrides=environment_overrides,
            windows_restricted=(
                self.platform is NativePlatform.WINDOWS and windows_restricted
            ),
        )

    def _resolve_socket_reality_executable(self) -> Path:
        self._record_candidate_cargo_invocation(
            (
                "cargo",
                "test",
                "--locked",
                "-p",
                "pkthere",
                "--test",
                "socket_reality",
                "--no-run",
            )
        )
        return resolve_test_executable(
            "pkthere",
            "socket_reality",
            root=ROOT,
            runner=self.runner,
            environment={**os.environ, **self.platform_environment},
        )

    @staticmethod
    def _artifact_identity(path: Path) -> ArtifactIdentity:
        return inspect_artifact_identity(ROOT, path)

    def _record_artifact_identity(self, label: str, identity: ArtifactIdentity) -> None:
        with self.log_file.open("a", encoding="utf-8") as stream:
            stream.write(
                "\n"
                + json.dumps(
                    {"artifact": label, **identity.evidence_payload()},
                    sort_keys=True,
                )
                + "\n"
            )

    def _assert_artifact_unchanged(self, expected: ArtifactIdentity) -> None:
        observed = self._artifact_identity(expected.path)
        if observed != expected:
            raise RuntimeError(
                f"base artifact changed during privileged phase: {expected.path}"
            )

    def _prepare_privileged_copy(self, source: Path, destination: Path) -> None:
        if source == destination:
            raise RuntimeError("privileged artifact must use a distinct path")
        if destination.exists():
            self._destroy_privileged_copy(destination)
        if self.platform.requires_raw_capability_grant:
            self._grant_raw_capability(source, destination)
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)

    def _destroy_privileged_copy(self, path: Path) -> None:
        if not path.exists():
            return
        if self.platform.requires_raw_capability_grant:
            self._run(
                "Destroy privileged artifact",
                self._privileged_command("rm", "-f", "--", str(path)),
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            )
            if path.exists():
                raise RuntimeError(f"privileged artifact remains after removal: {path}")
        else:
            path.unlink()

    @staticmethod
    def _privileged_command(*arguments: str) -> tuple[str, ...]:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return arguments
        return ("sudo", *arguments)

    def _grant_raw_capability(self, source: Path, destination: Path) -> None:
        if source.resolve() == destination.resolve():
            raise RuntimeError("RAW privilege grant cannot mutate a base artifact")
        if not source.is_file() or not os.access(source, os.X_OK):
            raise RuntimeError(f"RAW capability source is not executable: {source}")
        if destination.exists() or destination.is_symlink():
            raise RuntimeError("RAW privilege destination already exists")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, destination)
        commands: tuple[tuple[str, tuple[str, ...]], ...]
        if self.platform is NativePlatform.LINUX:
            commands = (
                (
                    "Grant RAW capability",
                    self._privileged_command(
                        "setcap", "cap_net_raw+ep", str(destination)
                    ),
                ),
                ("Inspect RAW capability", ("getcap", str(destination))),
            )
        elif self.platform in {NativePlatform.MACOS, NativePlatform.FREEBSD}:
            owner = "root:wheel" if self.platform is NativePlatform.FREEBSD else "root"
            commands = (
                (
                    "Set privileged artifact owner",
                    self._privileged_command("chown", owner, str(destination)),
                ),
                (
                    "Set privileged artifact mode",
                    self._privileged_command("chmod", "u+s", str(destination)),
                ),
            )
        else:
            raise RuntimeError(
                f"RAW capability installation is unsupported on {self.platform}"
            )
        for label, command in commands:
            self._run(label, command, timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS)

    def _candidate_files(
        self, label: str, patterns: tuple[str, ...], allow_empty: bool = False
    ) -> tuple[str, ...]:
        files = candidate_file_paths(
            ROOT,
            patterns,
            runner=self.runner,
            environment={**os.environ, **self.platform_environment},
        )
        if not files and not allow_empty:
            raise RuntimeError(f"candidate {label} inventory is empty")
        return files

    def _discover_workspace_tests(self) -> frozenset[str]:
        if candidate_execution_is_claimed():
            return self._discover_sealed_candidate_workspace_tests()
        listed = self._run(
            "Discover workspace test inventory",
            workspace_test_command(list_only=True),
            # A cold test inventory still compiles the complete workspace.
            timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
        )
        discovered = listed_rust_tests(listed.stdout)
        require_nonempty_rust_tests(discovered, "workspace test discovery")
        duplicates = sorted(
            name
            for name, count in listed_rust_test_counts(listed.stdout).items()
            if count != 1
        )
        if duplicates:
            raise RuntimeError(
                f"workspace test discovery contains duplicate identities: {duplicates}"
            )
        for selection in (*privileged_icmp_tests(), raw_socket_reality_test()):
            require_listed_rust_test(discovered, selection.test_name)
        print(f"Discovered {len(discovered)} unique workspace tests", flush=True)
        return discovered

    def _discover_sealed_candidate_workspace_tests(self) -> frozenset[str]:
        command = (
            "cargo",
            "test",
            "--locked",
            "--no-fail-fast",
            *WORKSPACE_TARGETS,
            "--no-run",
            "--message-format=json-render-diagnostics",
        )
        self._record_candidate_cargo_invocation(command)
        built = self._run(
            "Compile candidate workspace tests without execution",
            command,
        )
        messages = cargo_messages(built.stdout)
        terminals = [
            message for message in messages if message.get("reason") == "build-finished"
        ]
        if len(terminals) != 1 or terminals[0].get("success") is not True:
            raise RuntimeError("candidate workspace compile has no successful terminal")
        artifacts: dict[Path, str] = {}
        for message in messages:
            if message.get("reason") != "compiler-artifact":
                continue
            profile = message.get("profile")
            target = message.get("target")
            executable = message.get("executable")
            if (
                not isinstance(profile, dict)
                or cast(dict[str, object], profile).get("test") is not True
                or not isinstance(target, dict)
                or not isinstance(cast(dict[str, object], target).get("name"), str)
                or not isinstance(executable, str)
            ):
                continue
            path = Path(executable)
            if not path.is_absolute() or ".." in path.parts:
                raise RuntimeError(
                    "Cargo emitted an escaping candidate test executable"
                )
            if path in artifacts:
                raise RuntimeError(
                    "Cargo emitted a duplicate candidate test executable"
                )
            artifacts[path] = str(cast(dict[str, object], target)["name"])
        if not artifacts:
            raise RuntimeError(
                "candidate workspace compile produced zero test executables"
            )
        sealed = tuple(
            self._seal_candidate_artifact(
                path, f"workspace-test-{index}-{artifacts[path]}"
            )
            for index, path in enumerate(sorted(artifacts))
        )
        names: set[str] = set()
        for executable in sealed:
            listing = self._run(
                f"Discover sealed candidate tests: {executable.name}",
                (str(executable), "--list"),
            )
            try:
                cases = libtest_inventory(listing.stdout)
            except ValueError as error:
                raise RuntimeError(
                    f"invalid test listing for {executable.name}: {error}"
                ) from error
            duplicates = names.intersection(cases)
            if duplicates:
                raise RuntimeError(
                    f"sealed candidate discovery contains duplicate identities: {sorted(duplicates)}"
                )
            names.update(cases)
        discovered = frozenset(names)
        require_nonempty_rust_tests(discovered, "sealed candidate workspace discovery")
        for selection in (*privileged_icmp_tests(), raw_socket_reality_test()):
            require_listed_rust_test(discovered, selection.test_name)
        self._candidate_workspace_tests = sealed
        return discovered

    def _run(
        self,
        label: str,
        command: tuple[str, ...],
        *,
        timeout_seconds: float = ARTIFACT_BUILD_TIMEOUT_SECONDS,
        environment_overrides: Mapping[str, str] | None = None,
        environment: Mapping[str, str] | None = None,
        windows_restricted: bool = False,
    ) -> CommandResult:
        result = run_ci_command(
            self.runner,
            label,
            command,
            log_file=self.log_file,
            root=ROOT,
            platform_environment=self.platform_environment,
            timeout_seconds=timeout_seconds,
            environment_overrides=environment_overrides,
            environment=environment,
            windows_restricted=windows_restricted,
        )
        if self._active_candidate_phase is not None:
            if result.argv != command:
                raise RuntimeError("command runner returned a foreign invocation")
            self._observed_command_results[id(result)] = (
                weakref.ref(result),
                self._active_candidate_phase,
                hashlib.sha256(repr(result).encode("utf-8")).hexdigest(),
            )
        return result

    def _require_observed_command(self, completed: CommandResult) -> None:
        observed = self._observed_command_results.get(id(completed))
        if (
            observed is None
            or observed[0]() is not completed
            or observed[1] != self._active_candidate_phase
            or observed[2]
            != hashlib.sha256(repr(completed).encode("utf-8")).hexdigest()
        ):
            raise RuntimeError(
                "execution result was not issued by the active command runner"
            )

    def _require_test_execution(
        self,
        completed: CommandResult,
        expected_tests: tuple[str, ...],
        owner: str,
        *,
        expected_failure: str | None = None,
    ) -> None:
        self._validate_test_execution(
            completed,
            expected_tests,
            owner,
            expected_failure=expected_failure,
        )
        self._record_execution_receipt(
            completed, expected_tests, owner, expected_failure=expected_failure
        )

    @staticmethod
    def _validate_test_execution(
        completed: CommandResult,
        expected_tests: tuple[str, ...],
        owner: str,
        *,
        expected_failure: str | None,
    ) -> None:
        if completed.returncode != 0:
            raise RuntimeError(
                f"{owner} process exited with status {completed.returncode}"
            )
        output = f"{completed.stdout}\n{completed.stderr}"
        require_executed_rust_tests(output, expected_tests, owner)
        if expected_failure is not None:
            if len(expected_tests) != 1:
                raise RuntimeError(
                    "expected panic validation requires one exact source selector"
                )
            require_selected_panic_message(output, expected_tests[0], expected_failure)

    def _require_cargo_test_execution(
        self,
        completed: CommandResult,
        expected_tests: tuple[str, ...],
        owner: str,
        *,
        expected_failure: str | None = None,
    ) -> None:
        """Validate and receipt a Cargo-owned execution without faking an artifact."""
        self._validate_test_execution(
            completed,
            expected_tests,
            owner,
            expected_failure=expected_failure,
        )
        self._record_cargo_execution_receipt(
            completed,
            expected_tests,
            owner,
            expected_failure=expected_failure,
        )

    def _record_cargo_execution_receipt(
        self,
        completed: CommandResult,
        selected: tuple[str, ...],
        owner: str,
        *,
        expected_failure: str | None,
        owner_selected: tuple[str, ...] | None = None,
    ) -> None:
        if not candidate_execution_is_claimed():
            return
        self._require_observed_command(completed)
        if completed.returncode != 0:
            raise RuntimeError(
                "failed Cargo execution cannot produce a passing receipt"
            )
        self._validate_test_execution(
            completed, selected, owner, expected_failure=expected_failure
        )
        phase = self._active_candidate_phase
        plan_identity = self._candidate_plan_identity
        cache_state = self._candidate_cache_state
        if phase is None or plan_identity is None or cache_state is None:
            raise RuntimeError(
                "validated Cargo execution has no active candidate phase"
            )
        invocation = list(completed.argv)
        cargo_invocations = json.loads(cache_state[2].get("cargo_invocations", "[]"))
        if invocation not in cargo_invocations:
            raise RuntimeError(
                "validated Cargo execution is absent from the configured build identity"
            )
        attributed = selected if owner_selected is None else owner_selected
        if (
            not selected
            or not attributed
            or len(set(selected)) != len(selected)
            or len(set(attributed)) != len(attributed)
            or not set(attributed) <= set(selected)
        ):
            raise RuntimeError(
                "Cargo execution receipt owner selection is not an exact subset of the batch"
            )
        plan_path, plan_sha256 = plan_identity
        configuration_sha256 = hashlib.sha256(
            json.dumps(cache_state[2], sort_keys=True).encode("utf-8")
        ).hexdigest()
        receipt: dict[str, object] = {
            "candidate_plan": str(plan_path),
            "candidate_plan_sha256": plan_sha256,
            "cargo_configuration_sha256": configuration_sha256,
            "cargo_invocation": invocation,
            "executor": "cargo",
            "expected_failure": expected_failure,
            "outcome": "executed-pass",
            "owner": owner,
            "owner_selected": list(attributed),
            "phase": phase,
            "platform": self.platform.value,
            "receipt_kind": "cargo-libtest-v1",
            "selected": list(selected),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        self._append_candidate_execution_receipt(receipt)
        self._issued_execution_receipts[id(receipt)] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _record_execution_receipt(
        self,
        completed: CommandResult,
        selected: tuple[str, ...],
        owner: str,
        *,
        expected_failure: str | None,
    ) -> None:
        if not candidate_execution_is_claimed():
            return
        self._require_observed_command(completed)
        if completed.returncode != 0:
            raise RuntimeError("failed execution cannot produce a passing receipt")
        self._validate_test_execution(
            completed, selected, owner, expected_failure=expected_failure
        )
        phase = self._active_candidate_phase
        plan_identity = self._candidate_plan_identity
        sealed_root = self._candidate_sealed_root
        if phase is None or plan_identity is None or sealed_root is None:
            raise RuntimeError("validated execution has no active candidate phase")
        if not completed.argv:
            raise RuntimeError("validated execution has no executable identity")
        executable = Path(completed.argv[0]).resolve()
        try:
            executable.relative_to(sealed_root.resolve())
        except ValueError:
            # Cargo/rustdoc owns its own execution boundary. It needs a distinct
            # typed adapter and cannot be credited as a sealed test receipt.
            return
        if len(selected) != 1 or completed.argv[1:] not in (
            (selected[0], "--exact", "--nocapture"),
            (selected[0], "--exact", "--ignored", "--nocapture"),
        ):
            raise RuntimeError("sealed execution did not use its exact selector")
        artifact = self._artifact_identity(executable)
        plan_path, plan_sha256 = plan_identity
        receipt: dict[str, object] = {
            "candidate_plan": str(plan_path),
            "candidate_plan_sha256": plan_sha256,
            "executable": str(artifact.path),
            "executable_sha256": artifact.sha256,
            "expected_failure": expected_failure,
            "outcome": "executed-pass",
            "owner": owner,
            "phase": phase,
            "platform": self.platform.value,
            "receipt_kind": "sealed-libtest-v1",
            "selected": list(selected),
            "invocation": list(completed.argv),
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        self._append_candidate_execution_receipt(receipt)
        self._issued_execution_receipts[id(receipt)] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _append_candidate_execution_receipt(self, receipt: dict[str, object]) -> None:
        identity = (receipt["owner"], receipt["phase"], receipt["platform"])
        if any(
            (row["owner"], row["phase"], row["platform"]) == identity
            for row in self._candidate_execution_receipts
        ):
            raise RuntimeError(
                f"candidate execution owner ran more than once: {receipt['owner']}"
            )
        self._candidate_execution_receipts.append(receipt)
