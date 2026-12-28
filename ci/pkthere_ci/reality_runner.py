"""Canonical cross-platform native and privileged CI runner."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ci.pkthere_ci.candidate_plan import require_realized_execution_owner
from ci.pkthere_ci.cargo import resolve_test_executable
from ci.pkthere_ci.command_runner import CommandResult
from ci.pkthere_ci.evidence.types import (
    ArtifactIdentity,
    record_evidence_bindings,
    workspace_path,
)
from ci.pkthere_ci.macos_profile import (
    SUPPORTED_TARGETS,
    deterministic_bundle_manifest,
    parse_dwarfdump_uuids,
    parse_rustc_host,
    profiling_environment,
    profiling_paths,
    resolve_dwarf_payload,
    sha256_file,
)
from ci.pkthere_ci.platform_selection import (
    NativePlatform,
    privileged_icmp_tests_after_raw_capability,
)
from ci.pkthere_ci.provenance import (
    record_source_provenance,
)
from ci.pkthere_ci.runner_support import (
    ROOT,
    CapabilityTerminalKind,
    RunnerSupportMixin,
    SemanticCapabilityTerminal,
    SocketCapabilityTerminal,
    capability_requirement_terminal,
    parse_runtime_capability_terminals,
    parse_socket_capability_terminals,
    require_capability_terminal_coverage,
)
from ci.pkthere_ci.selection_arguments import (
    CargoTestSelection,
    ExecutionIsolation,
)
from ci.pkthere_ci.test_discovery import (
    require_listed_rust_test,
)
from ci.pkthere_ci.test_manifest import (
    RAW_ICMP_TEST_ENVIRONMENT,
    capability_owned_semantic_tests,
    raw_socket_reality_test,
    runtime_capability_probe_tests,
    unprivileged_socket_reality_tests,
)
from ci.pkthere_ci.timing import (
    ARTIFACT_BUILD_TIMEOUT_SECONDS,
    DOCKER_CONTROL_TIMEOUT_SECONDS,
)


def _capability_fingerprints(
    requirements: frozenset[str],
    terminals: tuple[SocketCapabilityTerminal, ...],
) -> tuple[tuple[tuple[str, object], ...], ...]:
    return tuple(
        terminal.execution_fingerprint
        for terminal in terminals
        if terminal.capability in requirements
    )


class RealityRunnerMixin(RunnerSupportMixin):
    _freebsd_unprivileged_gid: int | None

    def _seal_behavioral_artifact(
        self, source: Path, sealed_root: Path, identity: str
    ) -> tuple[Path, ArtifactIdentity]:
        sealed_root.mkdir(parents=True, exist_ok=True)
        destination = sealed_root / f"{identity}{source.suffix}"
        if destination.exists():
            raise RuntimeError(f"duplicate sealed behavioral artifact: {identity}")
        shutil.copy2(source, destination)
        if self.platform is NativePlatform.FREEBSD:
            if self._freebsd_unprivileged_gid is None:
                raise RuntimeError("FreeBSD unprivileged group was not configured")
            os.chown(destination, 0, self._freebsd_unprivileged_gid)
            os.chmod(destination, 0o550)
        sealed_identity = self._artifact_identity(destination)
        self._record_artifact_identity(f"sealed-{identity}", sealed_identity)
        return destination, sealed_identity

    def macos_profile(
        self,
        *,
        cpu_policy: str,
        target: str | None,
        evidence_root: Path,
    ) -> None:
        if self.platform is not NativePlatform.MACOS:
            raise RuntimeError("macOS profiling artifacts require a macOS host")
        rustc_verbose = self._run(
            "Resolve Rust host target",
            ("rustc", "-vV"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        host_target = parse_rustc_host(rustc_verbose.stdout)
        selected_target = target or host_target
        if selected_target not in SUPPORTED_TARGETS:
            raise RuntimeError(f"unsupported macOS profiling target: {selected_target}")
        if cpu_policy == "native" and selected_target != host_target:
            raise RuntimeError(
                "native CPU profiling requires the target to equal the Rust host"
            )

        paths = profiling_paths(
            ROOT,
            evidence_root.resolve(),
            selected_target,
            cpu_policy,
        )
        paths.evidence_dir.mkdir(parents=True, exist_ok=True)
        environment, removed, flags = profiling_environment(
            os.environ.copy(),
            cpu_policy=cpu_policy,
            target_dir=paths.target_dir,
        )
        sanitized = "".join(
            f"macOS profiling build: cleared {name}\n" for name in removed
        )
        (paths.evidence_dir / "sanitized-environment.txt").write_text(
            sanitized,
            encoding="utf-8",
        )
        sys.stdout.write(sanitized)
        rustc = self._run(
            "Record profiling rustc",
            ("rustc", "--version", "--verbose"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            environment=environment,
        )
        cargo = self._run(
            "Record profiling Cargo",
            ("cargo", "--version", "--verbose"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            environment=environment,
        )
        source_evidence = record_source_provenance(
            ROOT,
            paths.evidence_dir,
            runner=self.runner,
            environment=environment,
        )
        self._run(
            "Build macOS Time Profiler artifact",
            (
                "cargo",
                "build",
                "--locked",
                "--profile",
                "profiling",
                "-p",
                "pkthere",
                "--bin",
                "pkthere",
                "--target",
                selected_target,
            ),
            environment=environment,
        )
        required = (paths.binary, paths.dsym, paths.dwarf_directory)
        missing = [str(path) for path in required if not path.exists()]
        if missing:
            raise RuntimeError(
                f"macOS profiling build omitted required artifacts: {missing}"
            )
        try:
            dwarf_payload = resolve_dwarf_payload(paths)
        except ValueError as error:
            raise RuntimeError(str(error)) from error
        binary_uuid = self._run(
            "Read Mach-O UUID",
            ("dwarfdump", "--uuid", str(paths.binary)),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            environment=environment,
        )
        dsym_uuid = self._run(
            "Read dSYM UUID",
            ("dwarfdump", "--uuid", str(paths.dsym)),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            environment=environment,
        )
        binary_uuids = parse_dwarfdump_uuids(binary_uuid.stdout)
        dsym_uuids = parse_dwarfdump_uuids(dsym_uuid.stdout)
        if not binary_uuids or binary_uuids != dsym_uuids:
            raise RuntimeError("Mach-O and dSYM UUID sets are missing or do not match")
        self._run(
            "Verify dSYM debug information",
            ("dwarfdump", "--verify", str(paths.dsym)),
            timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
            environment=environment,
        )
        bundle_manifest, bundle_manifest_sha256 = deterministic_bundle_manifest(
            paths.dsym
        )
        (paths.evidence_dir / "dsym-bundle-manifest.json").write_text(
            bundle_manifest,
            encoding="utf-8",
        )
        evidence = {
            **source_evidence,
            "binary": str(paths.binary),
            "binary_sha256": sha256_file(paths.binary),
            "cargo_version": cargo.stdout.strip(),
            "cpu_policy": cpu_policy,
            "dsym": str(paths.dsym),
            "dsym_bundle_manifest_sha256": bundle_manifest_sha256,
            "dsym_dwarf_payload": str(dwarf_payload),
            "dsym_dwarf_payload_sha256": sha256_file(dwarf_payload),
            "dsym_uuids": sorted(dsym_uuids),
            "encoded_rustflags": list(flags),
            "encoded_rustflags_escaped": "\\u001f".join(flags),
            "mach_o_uuids": sorted(binary_uuids),
            "rustc_version": rustc.stdout.strip(),
            "target_dir": str(paths.target_dir),
            "target_triple": selected_target,
        }
        (paths.evidence_dir / "profile-evidence.json").write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def raw_reality(
        self,
        *,
        test_app_bin: Path | None = None,
        test_executable: Path | None = None,
        discovered: frozenset[str] | None = None,
    ) -> None:
        configured_app = test_app_bin or (
            Path(os.environ["TEST_APP_BIN"]) if "TEST_APP_BIN" in os.environ else None
        )
        if configured_app is None:
            raise RuntimeError("TEST_APP_BIN must name the prepared test binary")
        discovered = discovered or self._discover_workspace_tests()
        executable = test_executable
        if executable is None:
            raise RuntimeError(
                "privileged socket reality requires an isolated prepared test artifact"
            )
        listed = self._run(
            "Discover privileged RAW socket reality test",
            (str(executable), "--list"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        raw_socket_reality_test().bind_discovered_test(listed.stdout, str(executable))
        raw_environment = {
            **RAW_ICMP_TEST_ENVIRONMENT,
            "TEST_APP_BIN": str(configured_app),
        }
        require_realized_execution_owner(
            raw_socket_reality_test(),
            self.platform.value,
            "platform-reality-native",
        )
        result = self._run(
            "Privileged RAW socket reality",
            raw_socket_reality_test().executable_arguments(str(executable)),
            environment_overrides=raw_environment,
        )
        self._require_test_execution(
            result,
            (raw_socket_reality_test().test_name,),
            raw_socket_reality_test().evidence_id,
        )
        raw_terminals = parse_socket_capability_terminals(
            f"{result.stdout}\n{result.stderr}"
        )
        if not raw_terminals:
            raise RuntimeError(
                "RAW socket reality emitted zero typed capability terminals"
            )
        record_evidence_bindings(
            self.log_file, "privileged typed RAW capability terminals", raw_terminals
        )
        if any(
            terminal.result is CapabilityTerminalKind.EXECUTED_FAIL
            for terminal in raw_terminals
        ):
            raise RuntimeError("RAW socket reality published ExecutedFail")
        privileged_selections = privileged_icmp_tests_after_raw_capability()
        raw_capabilities = tuple(
            sorted(terminal.capability for terminal in raw_terminals)
        )
        blocked_terminal = (
            CapabilityTerminalKind.UNAVAILABLE
            if any(
                value.result is CapabilityTerminalKind.UNAVAILABLE
                for value in raw_terminals
            )
            else None
        )
        if blocked_terminal is not None:
            blocked = tuple(
                SemanticCapabilityTerminal(
                    selection.evidence_id,
                    selection.test_name,
                    blocked_terminal,
                    raw_capabilities,
                    self.platform.value,
                    tuple(terminal.execution_fingerprint for terminal in raw_terminals),
                )
                for selection in privileged_selections
            )
            record_evidence_bindings(
                self.log_file, "privileged RAW-owned test terminals", blocked
            )
            return
        behavioral_terminal = (
            CapabilityTerminalKind.FALLBACK_EXECUTED
            if any(
                value.result is CapabilityTerminalKind.FALLBACK_EXECUTED
                for value in raw_terminals
            )
            else CapabilityTerminalKind.EXECUTED_PASS
        )
        failures: list[Exception] = []
        outcomes: list[SemanticCapabilityTerminal] = []
        for selection in privileged_selections:
            require_realized_execution_owner(
                selection, self.platform.value, "platform-reality-native"
            )
            require_listed_rust_test(discovered, selection.test_name)
            listing = self._run(
                f"List exact RAW-capability target: {selection.test_name}",
                selection.cargo_listing_arguments(),
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            )
            selection.bind_discovered_test(listing.stdout, "cargo")
            try:
                result = self._run_privileged_selection(selection, raw_environment)
                self._require_test_execution(
                    result, (selection.test_name,), selection.evidence_id
                )
            except subprocess.CalledProcessError as error:
                failures.append(error)
                terminal = CapabilityTerminalKind.EXECUTED_FAIL
            else:
                terminal = behavioral_terminal
            outcomes.append(
                SemanticCapabilityTerminal(
                    selection.evidence_id,
                    selection.test_name,
                    terminal,
                    raw_capabilities,
                    self.platform.value,
                    tuple(value.execution_fingerprint for value in raw_terminals),
                )
            )
        record_evidence_bindings(
            self.log_file, "privileged RAW-owned test terminals", tuple(outcomes)
        )
        if len(outcomes) != len(privileged_selections):
            raise RuntimeError(
                "privileged RAW-owned tests did not each publish one terminal"
            )
        if failures:
            raise ExceptionGroup("privileged RAW test failures", failures)

    def _run_privileged_selection(
        self, selection: CargoTestSelection, environment: dict[str, str]
    ) -> CommandResult:
        if selection.execution_isolation is not ExecutionIsolation.NATIVE_RAW:
            return self._run(
                f"RAW-capability ICMP test: {selection.test_name}",
                selection.cargo_arguments(),
                environment_overrides=environment,
            )
        if selection.target_name is None:
            raise RuntimeError("privileged semantic owner has no executable target")
        base = resolve_test_executable(
            selection.package,
            selection.target_name,
            target_flag=selection.target_flag,
            root=ROOT,
            runner=self.runner,
            environment={**os.environ, **self.platform_environment},
        )
        privileged = base.with_name(f"{base.stem}-semantic-priv{base.suffix}")
        try:
            self._prepare_privileged_copy(base, privileged)
            return self._run(
                f"RAW-capability direct socket test: {selection.test_name}",
                selection.executable_arguments(str(privileged)),
                environment_overrides=environment,
            )
        finally:
            self._destroy_privileged_copy(privileged)

    def standalone_raw_reality(self) -> None:
        configured = os.environ.get("TEST_APP_BIN")
        if configured is None:
            raise RuntimeError("TEST_APP_BIN must name the immutable base application")
        base_app = workspace_path(ROOT, Path(configured))
        base_test = resolve_test_executable(
            raw_socket_reality_test().package,
            raw_socket_reality_test().target_name or "socket_reality",
            root=ROOT,
            runner=self.runner,
            environment={**os.environ, **self.platform_environment},
        )
        privileged_app = base_app.with_name(f"{base_app.stem}-priv{base_app.suffix}")
        privileged_test = base_test.with_name(
            f"{base_test.stem}-priv{base_test.suffix}"
        )
        try:
            self._prepare_privileged_copy(base_app, privileged_app)
            self._prepare_privileged_copy(base_test, privileged_test)
            self.raw_reality(
                test_app_bin=privileged_app,
                test_executable=privileged_test,
            )
        finally:
            self._destroy_privileged_copy(privileged_test)
            self._destroy_privileged_copy(privileged_app)

    def unprivileged_reality(
        self,
        *,
        test_app_bin: Path,
        executable: Path,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pkthere-behavioral-") as temporary:
            sealed_root = Path(temporary)
            if self.platform is NativePlatform.FREEBSD:
                if self._freebsd_unprivileged_gid is None:
                    raise RuntimeError("FreeBSD unprivileged group was not configured")
                os.chown(sealed_root, 0, self._freebsd_unprivileged_gid)
                os.chmod(sealed_root, 0o750)
            sealed_app, app_identity = self._seal_behavioral_artifact(
                test_app_bin, sealed_root, "application"
            )
            sealed_reality, reality_identity = self._seal_behavioral_artifact(
                executable, sealed_root, "socket-reality"
            )
            self._unprivileged_reality_sealed(
                test_app_bin=sealed_app,
                executable=sealed_reality,
                sealed_root=sealed_root,
            )
            self._assert_artifact_unchanged(app_identity)
            self._assert_artifact_unchanged(reality_identity)

    def _unprivileged_reality_sealed(
        self,
        *,
        test_app_bin: Path,
        executable: Path,
        sealed_root: Path,
    ) -> None:
        listing = self._run_unprivileged(
            "Discover unprivileged socket reality tests",
            (str(executable), "--list"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        environment = {"TEST_APP_BIN": str(test_app_bin)}
        capability_outputs: list[str] = []
        failures: list[Exception] = []
        for selection in unprivileged_socket_reality_tests():
            selection.bind_discovered_test(listing.stdout, str(executable))
            try:
                result = self._run_unprivileged(
                    f"Unprivileged socket reality: {selection.evidence_id}",
                    selection.executable_arguments(str(executable)),
                    environment_overrides=environment,
                    windows_restricted=(
                        selection.execution_isolation
                        is ExecutionIsolation.WINDOWS_RESTRICTED
                    ),
                )
                self._require_test_execution(
                    result, (selection.test_name,), selection.evidence_id
                )
                output = f"{result.stdout}\n{result.stderr}"
            except subprocess.CalledProcessError as error:
                output = f"{error.output or ''}\n{error.stderr or ''}"
                failures.append(error)
            capability_outputs.append(output)
        capability_terminals = parse_socket_capability_terminals(
            "\n".join(capability_outputs)
        )
        runtime_terminals, runtime_failures = self._run_runtime_capability_probes(
            test_app_bin, sealed_root
        )
        capability_terminals = (*capability_terminals, *runtime_terminals)
        failures.extend(runtime_failures)
        record_evidence_bindings(
            self.log_file,
            "unprivileged typed socket capability terminals",
            capability_terminals,
        )
        required_capabilities = frozenset(
            capability
            for selection in capability_owned_semantic_tests()
            for capability in selection.capabilities
        )
        try:
            require_capability_terminal_coverage(
                required_capabilities, capability_terminals
            )
            self._run_capability_owned_semantic_tests(
                test_app_bin, capability_terminals, sealed_root
            )
        except (RuntimeError, ExceptionGroup) as error:
            failures.append(error)
        if failures:
            raise ExceptionGroup("socket capability reality failures", failures)

    def _run_runtime_capability_probes(
        self, test_app_bin: Path, sealed_root: Path
    ) -> tuple[tuple[SocketCapabilityTerminal, ...], list[Exception]]:
        terminals: list[SocketCapabilityTerminal] = []
        failures: list[Exception] = []
        for selection in runtime_capability_probe_tests():
            if len(selection.capabilities) != 1:
                raise RuntimeError(
                    f"runtime capability probe {selection.evidence_id} must publish one identity"
                )
            require_realized_execution_owner(
                selection, self.platform.value, "platform-reality-native"
            )
            if selection.target_name is None:
                raise RuntimeError(
                    f"runtime capability probe {selection.evidence_id} has no target"
                )
            mutable_executable = resolve_test_executable(
                selection.package,
                selection.target_name,
                root=ROOT,
                runner=self.runner,
                environment={
                    **os.environ,
                    **self.platform_environment,
                    "CARGO_TARGET_DIR": str(sealed_root / "cargo-target"),
                },
                target_flag=selection.target_flag,
            )
            executable, executable_identity = self._seal_behavioral_artifact(
                mutable_executable,
                sealed_root,
                f"runtime-capability-{selection.target_name}",
            )
            listing = self._run_unprivileged(
                f"Discover runtime capability probe: {selection.evidence_id}",
                (str(executable), "--list"),
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            )
            self._assert_artifact_unchanged(executable_identity)
            selection.bind_discovered_test(listing.stdout, str(executable))
            try:
                result = self._run_unprivileged(
                    f"Runtime capability probe: {selection.evidence_id}",
                    selection.executable_arguments(str(executable)),
                    environment_overrides={"TEST_APP_BIN": str(test_app_bin)},
                )
                self._require_test_execution(
                    result, (selection.test_name,), selection.evidence_id
                )
                self._assert_artifact_unchanged(executable_identity)
            except (subprocess.CalledProcessError, RuntimeError) as error:
                self._assert_artifact_unchanged(executable_identity)
                failures.append(error)
                capability = next(iter(selection.capabilities))
                fingerprint = tuple(
                    sorted(
                        {
                            "os": self.platform.value,
                            "artifact_sha256": sha256_file(executable),
                            "probe": selection.test_name,
                            "fixture": "runtime-capability-process",
                        }.items()
                    )
                )
                terminals.append(
                    SocketCapabilityTerminal(
                        capability=capability,
                        result=CapabilityTerminalKind.EXECUTED_FAIL,
                        requested_case=(("probe", selection.test_name),),
                        execution_fingerprint=fingerprint,
                    )
                )
                continue
            parsed = parse_runtime_capability_terminals(
                f"{result.stdout}\n{result.stderr}"
            )
            emitted = frozenset(terminal.capability for terminal in parsed)
            if emitted != selection.capabilities or len(parsed) != 1:
                raise RuntimeError(
                    f"runtime capability probe {selection.evidence_id} emitted "
                    f"{sorted(emitted)!r}, expected {sorted(selection.capabilities)!r}"
                )
            artifact_sha256 = sha256_file(executable)
            terminals.extend(
                SocketCapabilityTerminal(
                    capability=terminal.capability,
                    result=terminal.result,
                    requested_case=terminal.requested_case,
                    execution_fingerprint=tuple(
                        sorted(
                            {
                                **dict(terminal.execution_fingerprint),
                                "artifact_sha256": artifact_sha256,
                                "test_identity": selection.test_name,
                            }.items()
                        )
                    ),
                )
                for terminal in parsed
            )
            self._assert_artifact_unchanged(executable_identity)
        return tuple(terminals), failures

    def _run_capability_owned_semantic_tests(
        self,
        test_app_bin: Path,
        capability_terminals: tuple[SocketCapabilityTerminal, ...],
        sealed_root: Path,
    ) -> None:
        if not capability_owned_semantic_tests():
            raise RuntimeError(
                "socket reality selected zero capability-owned semantics"
            )
        target_identities = {
            (selection.package, selection.target_flag, selection.target_name)
            for selection in capability_owned_semantic_tests()
        }
        outcomes: list[SemanticCapabilityTerminal] = []
        failures: list[Exception] = []
        for package, target_flag, target_name in sorted(target_identities):
            if target_flag not in {"--test", "--bin"} or target_name is None:
                raise RuntimeError(
                    "capability-owned semantics require an executable test target"
                )
            target_selections = tuple(
                selection
                for selection in capability_owned_semantic_tests()
                if (selection.package, selection.target_flag, selection.target_name)
                == (package, target_flag, target_name)
            )
            mutable_executable = resolve_test_executable(
                package,
                target_name,
                root=ROOT,
                runner=self.runner,
                environment={
                    **os.environ,
                    **self.platform_environment,
                    "CARGO_TARGET_DIR": str(sealed_root / "cargo-target"),
                },
                target_flag=target_flag,
            )
            executable, executable_identity = self._seal_behavioral_artifact(
                mutable_executable,
                sealed_root,
                f"capability-semantics-{target_name}",
            )
            listing = self._run_unprivileged(
                f"Discover capability-owned semantics: {target_name}",
                (str(executable), "--list"),
                timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
            )
            self._assert_artifact_unchanged(executable_identity)
            for selection in target_selections:
                require_realized_execution_owner(
                    selection, self.platform.value, "platform-reality-native"
                )
                selection.bind_discovered_test(listing.stdout, str(executable))
                requirement = capability_requirement_terminal(
                    selection.capabilities, capability_terminals
                )
                if requirement is CapabilityTerminalKind.UNAVAILABLE:
                    outcomes.append(
                        SemanticCapabilityTerminal(
                            selection.evidence_id,
                            selection.test_name,
                            CapabilityTerminalKind.UNAVAILABLE,
                            tuple(sorted(selection.capabilities)),
                            self.platform.value,
                            _capability_fingerprints(
                                selection.capabilities, capability_terminals
                            ),
                        )
                    )
                    continue
                if requirement is CapabilityTerminalKind.EXECUTED_FAIL:
                    outcomes.append(
                        SemanticCapabilityTerminal(
                            selection.evidence_id,
                            selection.test_name,
                            CapabilityTerminalKind.EXECUTED_FAIL,
                            tuple(sorted(selection.capabilities)),
                            self.platform.value,
                            _capability_fingerprints(
                                selection.capabilities, capability_terminals
                            ),
                        )
                    )
                    failures.append(
                        RuntimeError(
                            f"{selection.evidence_id} requires failed socket reality"
                        )
                    )
                    continue
                try:
                    result = self._run_unprivileged(
                        f"Capability-owned semantic: {selection.evidence_id}",
                        selection.executable_arguments(str(executable)),
                        environment_overrides={"TEST_APP_BIN": str(test_app_bin)},
                        windows_restricted=(
                            selection.execution_isolation
                            is ExecutionIsolation.WINDOWS_RESTRICTED
                        ),
                    )
                    self._require_test_execution(
                        result, (selection.test_name,), selection.evidence_id
                    )
                    self._assert_artifact_unchanged(executable_identity)
                except (subprocess.CalledProcessError, RuntimeError) as error:
                    self._assert_artifact_unchanged(executable_identity)
                    outcomes.append(
                        SemanticCapabilityTerminal(
                            selection.evidence_id,
                            selection.test_name,
                            CapabilityTerminalKind.EXECUTED_FAIL,
                            tuple(sorted(selection.capabilities)),
                            self.platform.value,
                            _capability_fingerprints(
                                selection.capabilities, capability_terminals
                            ),
                        )
                    )
                    failures.append(error)
                    continue
                outcomes.append(
                    SemanticCapabilityTerminal(
                        selection.evidence_id,
                        selection.test_name,
                        requirement,
                        tuple(sorted(selection.capabilities)),
                        self.platform.value,
                        _capability_fingerprints(
                            selection.capabilities, capability_terminals
                        ),
                    )
                )
            self._assert_artifact_unchanged(executable_identity)
        record_evidence_bindings(
            self.log_file, "capability-owned semantic terminals", tuple(outcomes)
        )
        if len(outcomes) != len(capability_owned_semantic_tests()):
            raise RuntimeError(
                "capability-owned semantic tests did not each publish one terminal"
            )
        if failures:
            raise ExceptionGroup("capability-owned semantic failures", failures)
