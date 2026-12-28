"""Canonical cross-platform native and privileged CI runner."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from ci.pkthere_ci.build_environment import (
    QUALITY_PIP_OVERRIDES,
    quality_bootstrap_environment,
)
from ci.pkthere_ci.candidate_plan import (
    LocalExecutionOperation,
    candidate_execution_is_claimed,
    candidate_plan_path,
    candidate_plan_phase,
    execution_owner_platforms,
    load_catalog,
    local_execution_operations,
    require_isolated_candidate_root,
)
from ci.pkthere_ci.cargo import cargo_benchmark_targets, cargo_executables
from ci.pkthere_ci.ci_commands import (
    REPOSITORY_POLICY_FEATURE,
    WORKSPACE_TARGETS,
    CommandSpec,
    QualityInventory,
    aarch64_musl_commands,
    alpine_build_commands,
    alpine_runtime_commands,
    authority_build_arguments,
    authority_evidence_build_arguments,
    miri_setup_commands,
    msrv_commands,
    quality_bootstrap_commands,
    quality_commands,
    rust_quality_policy,
    workspace_test_command,
)
from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.evidence.allocation_registry import (
    allocation_evidence_outcomes,
    bind_allocation_evidence_tests,
    load_allocation_evidence_records,
    require_exact_allocation_evidence_execution,
)
from ci.pkthere_ci.evidence.records import regenerate_repository_records
from ci.pkthere_ci.evidence.registry import authority_evidence_records
from ci.pkthere_ci.evidence.types import (
    record_evidence_bindings,
    workspace_path,
)
from ci.pkthere_ci.loom_completeness import require_complete_deep_loom
from ci.pkthere_ci.macos_profile import (
    sha256_file,
)
from ci.pkthere_ci.miri_manifest import (
    MiriBoundarySelection,
    exact_miri_batch_tests,
    miri_batches,
    miri_boundary_tests,
)
from ci.pkthere_ci.platform_result import write_platform_ci_result
from ci.pkthere_ci.platform_selection import (
    NativePlatform,
    authority_stress_tests_for_platform,
    authority_tests_for_platform,
    native_platform,
)
from ci.pkthere_ci.reality_runner import RealityRunnerMixin
from ci.pkthere_ci.runner_support import (
    CI_PHASE_FAILURES,
    ROOT,
    platform_environment,
)
from ci.pkthere_ci.selection_arguments import (
    CargoTestSelection,
    TestScheduler,
)
from ci.pkthere_ci.test_discovery import (
    require_executed_rust_test_suite,
    require_nonempty_rust_tests,
)
from ci.pkthere_ci.test_manifest import catalog_owned_test_names
from ci.pkthere_ci.timing import (
    ARTIFACT_BUILD_TIMEOUT_SECONDS,
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    MIRI_BATCH_TIMEOUT_SECONDS,
    load_ci_tool_versions,
)
from docker.alpine.ci import Orchestrator
from verified_tooling.build_policy import rust_quality


def _bind_allocation_evidence_selections(
    selections: tuple[CargoTestSelection, ...],
    platform: str,
    source_to_bound: Mapping[str, str],
) -> dict[str, CargoTestSelection]:
    """Bind catalog owners to an already selected measured execution."""
    bound: dict[str, CargoTestSelection] = {}
    for selection in selections:
        if platform not in selection.required_platforms:
            continue
        if (
            selection.scheduler is not TestScheduler.NATIVE
            or selection.expected_failure is not None
            or selection.test_name not in source_to_bound
            or selection.test_name in bound
        ):
            raise RuntimeError(
                "allocation evidence does not bind uniquely to its measured selector"
            )
        bound[selection.test_name] = selection
    return bound


def _validate_local_operations(
    operations: tuple[tuple[str, Callable[[], None]], ...],
    planned: tuple[LocalExecutionOperation, ...],
    owners: frozenset[tuple[str, str, str]],
) -> None:
    actual = tuple(
        LocalExecutionOperation(
            name, operation.__module__, tuple(operation.__qualname__.split("."))
        )
        for name, operation in operations
    )
    if actual != planned:
        raise RuntimeError(
            "local commit phase implementation differs from candidate plan"
        )
    missing = {executor for _, _, executor in owners} - {
        row.operation_id for row in planned
    }
    if missing:
        raise RuntimeError(
            "local commit schedule omits required evidence owners: "
            + ", ".join(sorted(missing))
        )


def _require_unbounded_deep_authority(deep: bool) -> None:
    if deep and os.environ.get("PKTHERE_LOOM_DEEP_DURATION_SECS") is not None:
        raise RuntimeError(
            "complete deep Loom evidence forbids duration-bounded partial models"
        )


class TestRunner(RealityRunnerMixin):
    __test__ = False

    def __init__(
        self,
        log_file: Path,
        runner: CommandRunner | None = None,
        platform: NativePlatform | None = None,
    ) -> None:
        self.log_file = log_file
        self.runner = runner or CommandRunner()
        self.platform = native_platform() if platform is None else platform
        self.platform_environment = self._platform_environment()
        self._candidate_cache_lease = None
        self._candidate_cache_state = None
        self._candidate_sealed_root = None
        self._candidate_plan_identity = None
        self._candidate_workspace_tests = ()
        self._active_candidate_phase = None
        self._candidate_execution_receipts = []
        self._issued_execution_receipts: dict[int, str] = {}
        self._observed_command_results: dict[
            int, tuple[weakref.ReferenceType[CommandResult], str, str]
        ] = {}
        self._freebsd_unprivileged_gid: int | None = None
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def _platform_environment(self) -> dict[str, str]:
        return platform_environment(self.platform)

    @staticmethod
    def _selection_build_invocations(
        selections: tuple[CargoTestSelection, ...],
    ) -> tuple[tuple[str, ...], ...]:
        owners = {
            (selection.package, selection.target_flag, selection.target_name)
            for selection in selections
        }
        return tuple(
            (
                "cargo",
                *authority_evidence_build_arguments(package, target_flag, target_name),
            )
            for package, target_flag, target_name in sorted(
                owners, key=lambda owner: tuple(value or "" for value in owner)
            )
        )

    def quality(self) -> None:
        rust_quality.check_environment(os.environ)
        metadata_command = (
            "cargo",
            "metadata",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
        )
        discovery_claimed = self._begin_behavioral_phase(
            "quality-discovery", (metadata_command,)
        )
        discovery_succeeded = False
        try:
            self._record_candidate_cargo_invocation(metadata_command)
            metadata = self._run("Discover Cargo benchmark targets", metadata_command)
            discovery_succeeded = True
        finally:
            self._finish_behavioral_phase(
                discovery_claimed, succeeded=discovery_succeeded
            )
        inventory = QualityInventory(
            python=self._candidate_files("Python", ("*.py", "*.pyi")),
            toml=self._candidate_files("TOML", ("*.toml",)),
            shell=self._candidate_files(
                "shell", ("*.sh", "*.bash", "*.dash", "*.ksh", "*.zsh"), True
            ),
            benchmarks=cargo_benchmark_targets(metadata.stdout),
        )
        commands = quality_commands(ROOT, inventory)
        self._guarded_commands("quality", commands)

    def _local_authority(self) -> None:
        self.authority_audit(deep=True)

    def _local_dependencies(self) -> None:
        self.record_dependencies(
            candidate_plan_path(ROOT).resolve().parent / "dependencies"
        )

    def local_commit_ready(self) -> None:
        """Run every pre-commit owner available on macOS and local Colima.

        Cross-platform owners that require Windows or FreeBSD remain explicit
        post-commit CI obligations. This operation emits no release receipt and
        never stages or commits the candidate.
        """
        if self.platform is not NativePlatform.MACOS:
            raise RuntimeError("local commit readiness requires the macOS host domain")
        if not candidate_execution_is_claimed():
            raise RuntimeError("local commit readiness requires an isolated candidate")
        plan_path = candidate_plan_path(ROOT).resolve()
        plan_bytes = plan_path.read_bytes()
        plan = load_catalog(plan_path)
        candidate_tree = str(plan["candidate_tree"])
        phase_owners: frozenset[tuple[str, str, str]] = frozenset()
        future_ci: frozenset[str] = frozenset()
        planned = local_execution_operations(plan)
        required = tuple(row.operation_id for row in planned)
        report_path = plan_path.parent / "local-commit-ready.json"
        completed: list[str] = []
        missing_receipts: list[tuple[str, str, str]] = []
        unexpected_receipts: list[tuple[str, str, str]] = []
        missing_operation_receipts: list[str] = []
        unexpected_operation_receipts: list[str] = []
        failure: BaseException | None = None
        self._candidate_execution_receipts.clear()
        self._issued_execution_receipts.clear()
        operation_receipts: set[str] = set()
        operations = (
            ("quality-bootstrap", self.quality_bootstrap),
            ("quality", self.quality),
            ("platform-native", self.platform_ci),
            ("authority", self._local_authority),
            ("stress", self.release_stress),
            ("allocation", self.allocation_audit),
            ("miri", self.miri_boundaries),
            ("msrv", self.msrv),
            ("dependencies", self._local_dependencies),
            ("portable-aarch64-musl", self.aarch64_musl),
            ("alpine-image", self._build_local_candidate_image),
            ("alpine-runtime", self.alpine_runtime),
        )
        try:
            phase_owners, future_ci = self._local_commit_owner_projection(plan)
            if not phase_owners:
                raise RuntimeError(
                    "local commit readiness selected zero execution owners"
                )
            _validate_local_operations(operations, planned, phase_owners)
            for name, operation in operations:
                prior_receipts = len(self._candidate_execution_receipts)
                operation()
                if name in {"authority", "stress"} and self._verified_libtest_operation(
                    name,
                    phase_owners,
                    plan,
                    plan_path,
                    plan_bytes,
                    self._candidate_execution_receipts[prior_receipts:],
                ):
                    operation_receipts.add(name)
                if name == "miri" and self._verified_miri_operation(
                    plan,
                    plan_path,
                    plan_bytes,
                    self._candidate_execution_receipts[prior_receipts:],
                ):
                    operation_receipts.add(name)
                completed.append(name)
            expected_receipts = set(phase_owners)
            actual_receipts = {
                (str(row["owner"]), str(row["platform"]), str(row["phase"]))
                for row in self._candidate_execution_receipts
                if row.get("phase") != "miri"
            }
            missing_receipts = sorted(expected_receipts - actual_receipts)
            unexpected_receipts = sorted(actual_receipts - expected_receipts)
            if missing_receipts or unexpected_receipts:
                raise RuntimeError(
                    "local commit readiness execution receipts do not equal the owner graph"
                )
            # Scheduling rows deliberately cannot mint execution terminals.
            # Operation-specific adapters populate this only once their exact
            # behavioral boundary is implemented and validated.
            missing_operation_receipts = sorted(set(required) - operation_receipts)
            unexpected_operation_receipts = sorted(operation_receipts - set(required))
            if missing_operation_receipts or unexpected_operation_receipts:
                raise RuntimeError(
                    "local commit readiness operation receipts do not equal the source graph"
                )
        except (
            ExceptionGroup,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            KeyboardInterrupt,
            SystemExit,
        ) as error:
            failure = error
        finally:
            actual_receipts = {
                (str(row["owner"]), str(row["platform"]), str(row["phase"]))
                for row in self._candidate_execution_receipts
                if row.get("phase") != "miri"
            }
            missing_receipts = sorted(set(phase_owners) - actual_receipts)
            unexpected_receipts = sorted(actual_receipts - set(phase_owners))
            missing_operation_receipts = sorted(set(required) - operation_receipts)
            unexpected_operation_receipts = sorted(operation_receipts - set(required))
            unchanged = plan_path.read_bytes() == plan_bytes
            if unchanged:
                try:
                    require_isolated_candidate_root(ROOT)
                except (OSError, RuntimeError, TypeError, ValueError) as error:
                    unchanged = False
                    if failure is None:
                        failure = error
                    else:
                        failure.add_note(
                            f"secondary final candidate recapture failure: {error}"
                        )
            report = {
                "candidate_tree": candidate_tree,
                "complete": failure is None
                and unchanged
                and tuple(completed) == required
                and not missing_receipts
                and not unexpected_receipts
                and not missing_operation_receipts
                and not unexpected_operation_receipts,
                "completed_phases": completed,
                "execution_receipts": sorted(
                    self._candidate_execution_receipts,
                    key=lambda row: (
                        str(row["phase"]),
                        str(row["platform"]),
                        str(row["owner"]),
                    ),
                ),
                "future_ci_platforms": sorted(future_ci),
                "local_execution_owners": self._local_execution_owner_report(
                    plan, phase_owners
                ),
                "local_execution_owner_count": len(phase_owners),
                "local_execution_owners_by_phase": {
                    phase: sum(
                        1 for _, _, owner_phase in phase_owners if owner_phase == phase
                    )
                    for phase in sorted(
                        {owner_phase for _, _, owner_phase in phase_owners}
                    )
                },
                "required_phases": list(required),
                "receipt_count": len(self._candidate_execution_receipts),
                "receipt_missing": [list(identity) for identity in missing_receipts],
                "receipt_unexpected": [
                    list(identity) for identity in unexpected_receipts
                ],
                "operation_receipt_missing": missing_operation_receipts,
                "operation_receipt_unexpected": unexpected_operation_receipts,
                "schema": 1,
            }
            temporary = report_path.with_suffix(".json.tmp")
            temporary.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            os.replace(temporary, report_path)
            if not unchanged:
                mutation = RuntimeError(
                    "candidate plan changed during local commit readiness"
                )
                if failure is None:
                    failure = mutation
                else:
                    failure.add_note(str(mutation))
        if failure is not None:
            raise failure

    def _verified_miri_operation(
        self,
        plan: Mapping[str, object],
        plan_path: Path,
        plan_bytes: bytes,
        receipts: list[dict[str, object]],
    ) -> bool:
        """Reconcile runner-issued Miri batches with every generated owner."""
        if not receipts:
            return False
        rows = plan.get("miri_evidence")
        if not isinstance(rows, list) or not rows:
            raise RuntimeError("Miri operation has no evidence owners")
        selections: list[MiriBoundarySelection] = []
        for value in cast(list[object], rows):
            if not isinstance(value, dict):
                raise TypeError("Miri evidence row is malformed")
            row = cast(dict[str, object], value)
            label, package, flag, target, test = (
                row.get(key)
                for key in (
                    "label",
                    "package",
                    "target_flag",
                    "target_name",
                    "test_name",
                )
            )
            if not all(
                isinstance(value, str) and value
                for value in (label, package, flag, test)
            ) or (target is not None and (not isinstance(target, str) or not target)):
                raise RuntimeError("Miri evidence identity is malformed")
            selections.append(
                MiriBoundarySelection(
                    str(label), str(package), str(flag), target, str(test)
                )
            )
        batches = miri_batches(tuple(selections))
        expected: dict[str, tuple[MiriBoundarySelection, tuple[str, ...]]] = {}
        for batch in batches:
            selected = exact_miri_batch_tests(tuple(item.test_name for item in batch))
            for selection in batch:
                if selection.label in expected:
                    raise RuntimeError("Miri evidence owner is duplicated")
                expected[selection.label] = (selection, selected)
        toolchain = load_ci_tool_versions(ROOT).miri_toolchain
        actual: set[str] = set()
        configuration: str | None = None
        for receipt in receipts:
            issued = hashlib.sha256(
                json.dumps(receipt, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if self._issued_execution_receipts.get(id(receipt)) != issued:
                raise RuntimeError("Miri receipt was not issued by validated execution")
            owner = receipt.get("owner")
            if not isinstance(owner, str) or owner not in expected or owner in actual:
                raise RuntimeError("Miri receipt owner is unexpected or duplicated")
            selection, selected = expected[owner]
            config = receipt.get("cargo_configuration_sha256")
            if (
                not isinstance(config, str)
                or len(config) != 64
                or any(c not in "0123456789abcdef" for c in config)
            ):
                raise RuntimeError("Miri receipt configuration identity is malformed")
            if configuration is not None and config != configuration:
                raise RuntimeError("Miri receipt configuration changed between batches")
            configuration = config
            if (
                receipt.get("candidate_plan") != str(plan_path)
                or receipt.get("candidate_plan_sha256")
                != hashlib.sha256(plan_bytes).hexdigest()
                or receipt.get("receipt_kind") != "cargo-libtest-v1"
                or receipt.get("executor") != "cargo"
                or receipt.get("phase") != "miri"
                or receipt.get("platform") != self.platform.value
                or receipt.get("outcome") != "executed-pass"
                or receipt.get("expected_failure") is not None
                or receipt.get("selected") != list(selected)
                or receipt.get("owner_selected") != [selection.test_name]
                or receipt.get("cargo_invocation")
                != list(selection.miri_batch_arguments(toolchain, selected))
            ):
                raise RuntimeError(
                    "Miri receipt does not match its exact candidate batch"
                )
            stdout, stderr = receipt.get("stdout"), receipt.get("stderr")
            if not isinstance(stdout, str) or not isinstance(stderr, str):
                raise TypeError("Miri receipt lacks execution output")
            self._validate_test_execution(
                CommandResult(
                    tuple(selection.miri_batch_arguments(toolchain, selected)),
                    0,
                    stdout,
                    stderr,
                    0.0,
                ),
                selected,
                owner,
                expected_failure=None,
            )
            actual.add(owner)
        return actual == set(expected)

    def _verified_libtest_operation(
        self,
        operation: str,
        owners: frozenset[tuple[str, str, str]],
        plan: Mapping[str, object],
        plan_path: Path,
        plan_bytes: bytes,
        receipts: list[dict[str, object]],
    ) -> bool:
        """Recheck sealed authority/stress receipts against their exact plan rows."""
        expected = {owner for owner in owners if owner[2] == operation}
        if not expected or not receipts:
            return False
        evidence = plan.get("evidence")
        if not isinstance(evidence, list):
            raise TypeError("operation evidence is missing")
        actual: set[tuple[str, str, str]] = set()
        for receipt in receipts:
            receipt_hash = hashlib.sha256(
                json.dumps(receipt, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if self._issued_execution_receipts.get(id(receipt)) != receipt_hash:
                raise RuntimeError(
                    "operation receipt was not issued by the validated execution"
                )
            owner = receipt.get("owner")
            platform = receipt.get("platform")
            phase = receipt.get("phase")
            if (
                not isinstance(owner, str)
                or not isinstance(platform, str)
                or not isinstance(phase, str)
            ):
                raise TypeError("operation receipt owner identity is malformed")
            identity = (owner, platform, phase)
            if identity not in expected or identity in actual:
                raise RuntimeError(
                    "operation receipt owner is unexpected or duplicated"
                )
            matching = [
                cast(dict[str, object], row)
                for row in cast(list[object], evidence)
                if isinstance(row, dict)
                and cast(dict[str, object], row).get("evidence_id") == owner
            ]
            if len(matching) != 1:
                raise RuntimeError("operation receipt has no unique evidence row")
            row = matching[0]
            test = row.get("test_name")
            failure = row.get("expected_failure")
            ignored = row.get("ignored")
            if (
                not isinstance(test, str)
                or not test
                or (failure is not None and not isinstance(failure, str))
            ):
                raise RuntimeError("operation evidence selector is malformed")
            if (
                receipt.get("receipt_kind") != "sealed-libtest-v1"
                or receipt.get("outcome") != "executed-pass"
                or receipt.get("candidate_plan") != str(plan_path)
                or receipt.get("candidate_plan_sha256")
                != hashlib.sha256(plan_bytes).hexdigest()
                or receipt.get("selected") != [test]
                or receipt.get("expected_failure") != failure
                or not isinstance(ignored, bool)
                or receipt.get("invocation")
                != [
                    receipt.get("executable"),
                    test,
                    "--exact",
                    *(["--ignored"] if ignored else []),
                    "--nocapture",
                ]
            ):
                raise RuntimeError(
                    "operation receipt does not match its candidate and selector"
                )
            executable = receipt.get("executable")
            digest = receipt.get("executable_sha256")
            stdout, stderr = receipt.get("stdout"), receipt.get("stderr")
            if (
                not isinstance(executable, str)
                or not isinstance(digest, str)
                or not isinstance(stdout, str)
                or not isinstance(stderr, str)
            ):
                raise TypeError(
                    "operation receipt is missing artifact or execution evidence"
                )
            original_path = Path(executable)
            path = original_path.resolve()
            namespace = (ROOT / "target/candidate-execution").resolve()
            relative = (
                path.relative_to(namespace) if path.is_relative_to(namespace) else None
            )
            if (
                relative is None
                or len(relative.parts) != 3
                or not relative.parts[0].startswith(f"{operation}-")
                or relative.parts[1] != "sealed"
                or original_path.is_symlink()
                or not path.is_file()
                or sha256_file(path) != digest
            ):
                raise RuntimeError("operation receipt executable is stale or foreign")
            self._validate_test_execution(
                CommandResult((executable,), 0, stdout, stderr, 0.0),
                (test,),
                str(owner),
                expected_failure=failure,
            )
            actual.add(identity)
        return actual == expected

    def _local_commit_owner_projection(
        self, plan: Mapping[str, object]
    ) -> tuple[frozenset[tuple[str, str, str]], frozenset[str]]:
        evidence = plan.get("evidence")
        allocations = plan.get("allocation_evidence")
        if (
            not isinstance(evidence, list)
            or not evidence
            or not isinstance(allocations, list)
            or not allocations
        ):
            raise RuntimeError("local commit readiness selected zero evidence owners")
        supported_platforms = {platform.value for platform in NativePlatform}
        known_phases = {
            "allocation",
            "authority",
            "platform-native",
            "platform-reality-native",
            "quality",
            "stress",
        }
        owners: set[tuple[str, str, str]] = set()
        future: set[str] = set()
        rows = (*cast(list[object], evidence), *cast(list[object], allocations))
        for value in rows:
            if not isinstance(value, dict):
                raise TypeError("local commit readiness owner is malformed")
            row = cast(dict[str, object], value)
            identity = row.get("evidence_id", row.get("owner_id"))
            phase = row.get("ci_phase")
            if (
                not isinstance(identity, str)
                or not identity
                or not isinstance(phase, str)
            ):
                raise RuntimeError("local commit readiness owner identity is malformed")
            if phase not in known_phases:
                raise RuntimeError(f"local commit readiness has unmapped phase {phase}")
            evidence_class = row.get("evidence_class")
            isolation = row.get("execution_isolation")
            if isolation == "alpine-musl":
                executor = "alpine-runtime"
            elif evidence_class == "structural-policy":
                executor = "quality"
            else:
                executor = {
                    "allocation": "allocation",
                    "authority": "authority",
                    "platform-native": "platform-native",
                    "platform-reality-native": "platform-native",
                    "quality": "quality",
                    "stress": "stress",
                }[phase]
            platforms = execution_owner_platforms(plan, row)
            unsupported = platforms - supported_platforms
            if unsupported:
                raise RuntimeError(
                    "local commit readiness has no post-commit runner for "
                    + ", ".join(sorted(unsupported))
                )
            local_platforms = (
                {NativePlatform.LINUX.value}
                if isolation == "alpine-musl"
                else {self.platform.value}
            )
            applicable = platforms & local_platforms
            for platform in applicable:
                self._workflow_owner_for_execution(plan, row, platform)
            owners.update((identity, platform, executor) for platform in applicable)
            future.update(platforms - local_platforms)
        if len(owners) != sum(
            len(
                execution_owner_platforms(plan, cast(dict[str, object], row))
                & (
                    {NativePlatform.LINUX.value}
                    if cast(dict[str, object], row).get("execution_isolation")
                    == "alpine-musl"
                    else {self.platform.value}
                )
            )
            for row in rows
            if isinstance(row, dict)
        ):
            raise RuntimeError(
                "local commit readiness selected duplicate execution owners"
            )
        return frozenset(owners), frozenset(future)

    @staticmethod
    def _workflow_owner_for_execution(
        plan: Mapping[str, object],
        owner: Mapping[str, object],
        platform: str,
    ) -> str:
        domain = owner.get("execution_domain")
        phase = owner.get("ci_phase")
        rows = plan.get("execution_domain_owners")
        if (
            not isinstance(domain, str)
            or not isinstance(phase, str)
            or not isinstance(rows, list)
        ):
            raise TypeError("execution owner has no generated workflow domain")
        matches: list[str] = []
        for value in cast(list[object], rows):
            if not isinstance(value, dict):
                raise TypeError("execution-domain workflow owner is malformed")
            row = cast(dict[str, object], value)
            platforms = row.get("required_platforms")
            if (
                row.get("execution_domain") == domain
                and row.get("ci_phase") == phase
                and isinstance(platforms, list)
                and platform in cast(list[object], platforms)
            ):
                workflow_owner = row.get("workflow_owner")
                if not isinstance(workflow_owner, str) or not workflow_owner:
                    raise RuntimeError("execution-domain workflow owner is malformed")
                matches.append(workflow_owner)
        if len(matches) != 1:
            raise RuntimeError(
                "execution owner does not resolve to exactly one workflow owner: "
                f"domain={domain}, phase={phase}, platform={platform}"
            )
        return matches[0]

    def _local_execution_owner_report(
        self,
        plan: Mapping[str, object],
        owners: frozenset[tuple[str, str, str]],
    ) -> list[dict[str, str]]:
        evidence = plan.get("evidence")
        allocations = plan.get("allocation_evidence")
        if not isinstance(evidence, list) or not isinstance(allocations, list):
            raise TypeError("candidate plan has no evidence owner graph")
        owner_rows = (*cast(list[object], evidence), *cast(list[object], allocations))
        rows: list[dict[str, str]] = []
        for identity, platform, executor in sorted(owners):
            matches = [
                cast(dict[str, object], row)
                for row in owner_rows
                if isinstance(row, dict)
                and cast(dict[str, object], row).get(
                    "evidence_id", cast(dict[str, object], row).get("owner_id")
                )
                == identity
            ]
            if len(matches) != 1:
                raise RuntimeError(
                    f"execution identity {identity} has no unique evidence owner"
                )
            rows.append(
                {
                    "execution_owner": identity,
                    "local_phase": executor,
                    "platform": platform,
                    "workflow_owner": self._workflow_owner_for_execution(
                        plan, matches[0], platform
                    ),
                }
            )
        return rows

    def _build_local_candidate_image(self) -> None:
        """Build the staged runtime through its content-addressed local tag."""
        candidate_claimed = self._begin_behavioral_phase("alpine-image", ())
        succeeded = False
        try:
            manifest_path = ROOT / ".artifacts/alpine/portable-artifact-evidence.json"
            manifest_bytes = manifest_path.read_bytes()
            manifest: object = json.loads(manifest_bytes)
            if not isinstance(manifest, dict):
                raise TypeError("staged Alpine candidate manifest is malformed")
            manifest = cast(dict[str, object], manifest)
            plan = load_catalog(candidate_plan_path(ROOT))
            for field in ("candidate_tree", "runtime_tree", "object_format"):
                if manifest.get(field) != plan.get(field):
                    raise RuntimeError(f"staged Alpine candidate has the wrong {field}")
            digest = hashlib.sha256(manifest_bytes).hexdigest()
            tag = f"pkthere-alpine-reality:{digest}"
            command = (
                "docker",
                "buildx",
                "build",
                "--load",
                "--file",
                "docker/alpine/Dockerfile",
                "--tag",
                tag,
                "--build-arg",
                f"PKTHERE_CANDIDATE_MANIFEST_SHA256={digest}",
                "--build-arg",
                f"PKTHERE_CANDIDATE_TREE={manifest['candidate_tree']}",
                "--build-arg",
                f"PKTHERE_GIT_OBJECT_FORMAT={manifest['object_format']}",
                "--build-arg",
                f"PKTHERE_RUNTIME_TREE={manifest['runtime_tree']}",
                ".",
            )
            self._run(
                "Build content-addressed local Alpine reality image",
                command,
                timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
            )
            image_evidence = candidate_plan_path(ROOT).parent / "image-check"
            Orchestrator(
                image_evidence, runner=self.runner
            ).require_staged_candidate_image()
            succeeded = True
        finally:
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def quality_bootstrap(self) -> None:
        if any(
            key.upper() in QUALITY_PIP_OVERRIDES for key in self.platform_environment
        ):
            raise RuntimeError("platform environment contains a pip bootstrap override")
        self._guarded_commands(
            "quality-bootstrap",
            quality_bootstrap_commands(ROOT),
            environment=quality_bootstrap_environment(os.environ),
        )

    def msrv(self) -> None:
        self._guarded_commands("msrv", msrv_commands())

    def release_stress(self, *, log_file: Path | None = None) -> None:
        selections = authority_stress_tests_for_platform(self.platform.value)
        app_arguments = authority_build_arguments(tests=False)
        candidate_claimed = self._begin_behavioral_phase(
            "stress",
            (
                ("cargo", *app_arguments),
                *self._selection_build_invocations(selections),
            ),
        )
        succeeded = False
        previous_log = self.log_file
        if log_file is not None:
            self.log_file = log_file.resolve()
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            if not selections:
                raise RuntimeError("generated stress ownership selected zero tests")
            identities = {
                (
                    selection.package,
                    selection.target_flag,
                    selection.target_name,
                    selection.test_name,
                )
                for selection in selections
            }
            if len(identities) != len(selections) or len(
                {selection.evidence_id for selection in selections}
            ) != len(selections):
                raise RuntimeError(
                    "generated stress ownership selected duplicate tests"
                )
            environment = os.environ.copy()
            environment.update(self.platform_environment)
            self._record_candidate_cargo_invocation(("cargo", *app_arguments))
            app = cargo_executables(
                app_arguments,
                {"pkthere"},
                root=ROOT,
                runner=self.runner,
                environment=environment,
            )["pkthere"]
            app = self._seal_candidate_artifact(app, "stress-application")
            environment["TEST_APP_BIN"] = str(app)
            executables, listings = self._authority_evidence_executables(
                selections,
                environment,
                "release stress evidence",
            )
            bindings = tuple(
                selection.bind_discovered_test(
                    listings[selection.evidence_id].stdout,
                    str(executables[selection.evidence_id]),
                )
                for selection in selections
            )
            record_evidence_bindings(self.log_file, "release stress evidence", bindings)
            for selection in selections:
                result = self._run(
                    f"Release stress: {selection.evidence_id}",
                    selection.executable_arguments(
                        str(executables[selection.evidence_id])
                    ),
                    environment=environment,
                )
                self._require_test_execution(
                    result,
                    (selection.test_name,),
                    selection.evidence_id,
                    expected_failure=selection.expected_failure,
                )
            succeeded = True
        finally:
            self.log_file = previous_log
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def ci_tool_outputs(self) -> None:
        output_name = os.environ.get("GITHUB_OUTPUT")
        if output_name is None:
            raise RuntimeError("ci-tool-outputs requires GITHUB_OUTPUT")
        tools = load_ci_tool_versions(ROOT)
        with Path(output_name).open("a", encoding="utf-8") as output:
            stable = rust_quality_policy().toolchains["stable"]
            output.write(f"rust_quality_toolchain={stable}\n")
            output.writelines(
                f"{name}={value}\n" for name, value in vars(tools).items()
            )
        self.log_file.write_text(
            "Published non-secret CI tool versions to GITHUB_OUTPUT\n",
            encoding="utf-8",
        )

    def aarch64_musl(self) -> None:
        self._guarded_commands("aarch64-musl", aarch64_musl_commands(ROOT))

    def alpine_build(self) -> None:
        self._guarded_commands("alpine-build", alpine_build_commands())

    def alpine_candidate_output(self) -> None:
        candidate_claimed = self._begin_behavioral_phase("alpine-output", ())
        succeeded = False
        try:
            self._alpine_candidate_output_bound()
            succeeded = True
        finally:
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _alpine_candidate_output_bound(self) -> None:
        output_name = os.environ.get("GITHUB_OUTPUT")
        if output_name is None:
            raise RuntimeError("alpine-candidate-output requires GITHUB_OUTPUT")
        manifest = ROOT / ".artifacts/alpine/portable-artifact-evidence.json"
        digest = sha256_file(manifest)
        raw: object = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise TypeError("Alpine candidate manifest is not an object")
        raw = cast(dict[str, object], raw)
        candidate_tree = raw.get("candidate_tree")
        runtime_tree = raw.get("runtime_tree")
        object_format = raw.get("object_format")
        if not isinstance(candidate_tree, str) or not isinstance(runtime_tree, str):
            raise TypeError("Alpine candidate manifest lacks Git tree identities")
        if object_format not in ("sha1", "sha256"):
            raise TypeError(
                "Alpine candidate manifest lacks a supported Git object format"
            )
        if candidate_execution_is_claimed():
            plan = load_catalog(candidate_plan_path(ROOT))
            expected = (
                plan.get("candidate_tree"),
                plan.get("runtime_tree"),
                plan.get("object_format"),
            )
            if (candidate_tree, runtime_tree, object_format) != expected:
                raise RuntimeError(
                    "Alpine manifest identity differs from the active candidate plan"
                )
        with Path(output_name).open("a", encoding="utf-8") as output:
            output.write(f"manifest_sha256={digest}\n")
            output.write(f"candidate_tree={candidate_tree}\n")
            output.write(f"runtime_tree={runtime_tree}\n")
            output.write(f"object_format={object_format}\n")
        self.log_file.write_text(
            f"Published Alpine candidate manifest identity {digest}\n",
            encoding="utf-8",
        )

    def alpine_runtime(self) -> None:
        self._guarded_commands("alpine-runtime", alpine_runtime_commands())

    def _guarded_commands(
        self,
        phase: str,
        commands: tuple[CommandSpec, ...],
        *,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        cargo_invocations = tuple(
            command.arguments
            for command in commands
            if command.arguments and command.arguments[0] == "cargo"
        )
        candidate_claimed = self._begin_behavioral_phase(phase, cargo_invocations)
        succeeded = False
        try:
            self._run_commands(commands, environment=environment)
            succeeded = True
        finally:
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _run_commands(
        self,
        commands: tuple[CommandSpec, ...],
        *,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        for command in commands:
            if command.arguments and command.arguments[0] == "cargo":
                self._record_candidate_cargo_invocation(command.arguments)
            self._run(
                command.label,
                command.arguments,
                timeout_seconds=command.timeout_seconds,
                environment=environment,
            )

    def native(
        self,
        *,
        test_app_bin: Path | None = None,
        discovered: frozenset[str] | None = None,
    ) -> frozenset[str]:
        if discovered is None:
            discovered = self._discover_workspace_tests()
        require_nonempty_rust_tests(discovered, "ordinary native workspace discovery")
        environment_overrides = (
            {"TEST_APP_BIN": str(test_app_bin)} if test_app_bin is not None else None
        )
        failures: list[Exception] = []
        try:
            if self._candidate_workspace_tests:
                completed = self._run_sealed_candidate_workspace_tests(
                    catalog_owned_test_names(),
                    environment_overrides,
                )
            else:
                completed = self._run(
                    "Workspace unit and integration tests",
                    workspace_test_command(excluded_tests=catalog_owned_test_names()),
                    environment_overrides=environment_overrides,
                )
            require_executed_rust_test_suite(
                f"{completed.stdout}\n{completed.stderr}",
                tuple(sorted(discovered - catalog_owned_test_names())),
                "ordinary native workspace tests",
            )
        except subprocess.CalledProcessError as error:
            failures.append(error)
        try:
            # Rustdoc owns compilation and execution internally, so it has no
            # stable harness boundary to copy before behavior starts.
            doc_command = (
                "cargo",
                "test",
                "--locked",
                "--workspace",
                "--doc",
                "--",
                "--nocapture",
            )
            self._record_candidate_cargo_invocation(doc_command)
            with self.documentation_environment(environment_overrides) as environment:
                self._run(
                    "Workspace documentation tests",
                    doc_command,
                    environment_overrides=environment,
                )
        except subprocess.CalledProcessError as error:
            failures.append(error)
        if failures:
            raise ExceptionGroup("native Rust test failures", failures)
        return discovered

    def _run_sealed_candidate_workspace_tests(
        self,
        excluded: frozenset[str],
        environment_overrides: Mapping[str, str] | None,
    ) -> CommandResult:
        arguments = tuple(
            argument
            for test_name in sorted(excluded)
            for argument in ("--skip", test_name)
        )
        outputs: list[str] = []
        errors: list[str] = []
        duration = 0.0
        first_failure: subprocess.CalledProcessError | None = None
        for executable in self._candidate_workspace_tests:
            try:
                result = self._run(
                    f"Sealed candidate workspace tests: {executable.name}",
                    (str(executable), "--exact", "--nocapture", *arguments),
                    environment_overrides=environment_overrides,
                )
                outputs.append(result.stdout)
                errors.append(result.stderr)
                duration += result.duration_seconds
            except subprocess.CalledProcessError as error:
                outputs.append(str(error.output or ""))
                errors.append(str(error.stderr or ""))
                if first_failure is None:
                    first_failure = error
        if first_failure is not None:
            raise first_failure
        return CommandResult(
            argv=("sealed-candidate-workspace",),
            returncode=0,
            stdout="\n".join(outputs),
            stderr="\n".join(errors),
            duration_seconds=duration,
        )

    def platform_ci(
        self,
        *,
        app_bin: Path | None = None,
        privileged_app_bin: Path | None = None,
    ) -> None:
        app_arguments = (
            "build",
            "--locked",
            "-p",
            "pkthere",
            "--bin",
            "pkthere",
        )
        workspace_compile = (
            "cargo",
            "test",
            "--locked",
            "--no-fail-fast",
            *WORKSPACE_TARGETS,
            "--no-run",
            "--message-format=json-render-diagnostics",
        )
        doc_command = (
            "cargo",
            "test",
            "--locked",
            "--workspace",
            "--doc",
            "--",
            "--nocapture",
        )
        socket_reality_compile = (
            "cargo",
            "test",
            "--locked",
            "-p",
            "pkthere",
            "--test",
            "socket_reality",
            "--no-run",
        )
        with candidate_plan_phase(ROOT):
            candidate_claimed = self._begin_behavioral_phase(
                "platform-native",
                (
                    ("cargo", *app_arguments),
                    workspace_compile,
                    doc_command,
                    socket_reality_compile,
                ),
            )
            succeeded = False
            try:
                self._platform_ci_bound(
                    app_bin=app_bin,
                    privileged_app_bin=privileged_app_bin,
                )
                succeeded = True
            finally:
                self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _platform_ci_bound(
        self,
        *,
        app_bin: Path | None = None,
        privileged_app_bin: Path | None = None,
    ) -> None:
        if self.platform is NativePlatform.FREEBSD:
            self._configure_freebsd_privilege_drop()
        target_dir = Path(
            self.platform_environment.get(
                "CARGO_TARGET_DIR",
                os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")),
            )
        )
        controlled_app = target_dir / "debug" / self.platform.executable_name("pkthere")
        if (
            app_bin is not None
            and os.environ.get("PKTHERE_CANDIDATE_PLAN") is not None
            and workspace_path(ROOT, app_bin) != controlled_app.resolve()
        ):
            raise RuntimeError(
                "candidate platform execution rejected an artifact outside its "
                "candidate-private Cargo target"
            )
        if (
            privileged_app_bin is not None
            and os.environ.get("PKTHERE_CANDIDATE_PLAN") is not None
            and workspace_path(ROOT, privileged_app_bin).parent
            != controlled_app.parent.resolve()
        ):
            raise RuntimeError(
                "candidate privileged artifact escaped its candidate-private Cargo target"
            )
        app_bin = app_bin or (controlled_app)
        privileged_app_bin = privileged_app_bin or (
            app_bin.with_name(f"{app_bin.stem}-priv{app_bin.suffix}")
        )
        if candidate_execution_is_claimed():
            environment = {**os.environ, **self.platform_environment}
            app_arguments = ("build", "--locked", "-p", "pkthere", "--bin", "pkthere")
            self._record_candidate_cargo_invocation(("cargo", *app_arguments))
            app_bin = cargo_executables(
                app_arguments,
                {"pkthere"},
                root=ROOT,
                runner=self.runner,
                environment=environment,
            )["pkthere"]
        else:
            self._run(
                "Build native packet forwarder",
                ("cargo", "build", "--locked", "-p", "pkthere", "--bin", "pkthere"),
            )
        app_bin = workspace_path(ROOT, app_bin)
        privileged_app_bin = workspace_path(ROOT, privileged_app_bin)
        if not app_bin.is_file():
            raise RuntimeError(f"native Cargo build omitted {app_bin}")
        app_bin = self._seal_candidate_artifact(app_bin, "platform-application")
        discovered = self._discover_workspace_tests()
        reality_executable = self._resolve_socket_reality_executable()
        reality_executable = self._seal_candidate_artifact(
            reality_executable, "platform-socket-reality"
        )
        app_identity = self._artifact_identity(app_bin)
        reality_identity = self._artifact_identity(reality_executable)
        self._record_artifact_identity("base-application", app_identity)
        self._record_artifact_identity("base-socket-reality", reality_identity)
        self.unprivileged_reality(
            test_app_bin=app_bin,
            executable=reality_executable,
        )
        if privileged_app_bin == app_bin:
            raise RuntimeError(
                "privileged application path must differ from the base path"
            )
        privileged_test_bin = reality_executable.with_name(
            f"{reality_executable.stem}-priv{reality_executable.suffix}"
        )
        if privileged_test_bin == reality_executable:
            raise RuntimeError("privileged test path must differ from the base path")
        failures: list[Exception] = []
        try:
            self._prepare_privileged_copy(app_bin, privileged_app_bin)
            self._prepare_privileged_copy(reality_executable, privileged_test_bin)
            self._record_artifact_identity(
                "privileged-application",
                self._artifact_identity(privileged_app_bin),
            )
            self._record_artifact_identity(
                "privileged-socket-reality",
                self._artifact_identity(privileged_test_bin),
            )
            self.raw_reality(
                test_app_bin=privileged_app_bin,
                test_executable=privileged_test_bin,
                discovered=discovered,
            )
        except CI_PHASE_FAILURES as error:
            failures.append(error)
        finally:
            for privileged in (privileged_test_bin, privileged_app_bin):
                try:
                    self._destroy_privileged_copy(privileged)
                except CI_PHASE_FAILURES as error:
                    failures.append(error)
        self._assert_artifact_unchanged(app_identity)
        self._assert_artifact_unchanged(reality_identity)
        try:
            self.native(test_app_bin=app_bin, discovered=discovered)
        except CI_PHASE_FAILURES as error:
            failures.append(error)
        if failures:
            raise ExceptionGroup("native platform CI failures", failures)

    def platform_ci_vm(
        self,
        result_file: Path,
        *,
        app_bin: Path | None = None,
        privileged_app_bin: Path | None = None,
    ) -> None:
        """Preserve expected VM suite failures for host-side verification."""
        failure = None
        try:
            self.platform_ci(
                app_bin=app_bin,
                privileged_app_bin=privileged_app_bin,
            )
        except CI_PHASE_FAILURES as error:
            failure = error
        write_platform_ci_result(ROOT, result_file, failure)

    def _configure_freebsd_privilege_drop(self) -> None:
        identity = self._run(
            "Resolve FreeBSD unprivileged CI identity",
            ("id", "-u", "pkthere-ci"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        ).stdout.strip()
        try:
            uid = int(identity)
        except ValueError as error:
            raise RuntimeError(
                "FreeBSD CI identity did not resolve to a UID"
            ) from error
        if uid <= 0:
            raise RuntimeError("FreeBSD CI identity must be non-root")
        group = self._run(
            "Resolve FreeBSD unprivileged CI group",
            ("id", "-g", "pkthere-ci"),
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        ).stdout.strip()
        try:
            gid = int(group)
        except ValueError as error:
            raise RuntimeError("FreeBSD CI group did not resolve to a GID") from error
        if gid <= 0:
            raise RuntimeError("FreeBSD CI group must be non-root")
        self._freebsd_unprivileged_gid = gid
        self.platform_environment["SUDO_UID"] = str(uid)

    def _authority_audit_bound(self, *, deep: bool) -> None:
        _require_unbounded_deep_authority(deep)
        if deep:
            registry_policy = "authority_evidence_registry_is_source_bound"
            registry_command = (
                "cargo",
                "test",
                "--locked",
                *REPOSITORY_POLICY_FEATURE,
                "--test",
                "policy",
                registry_policy,
                "--",
                "--exact",
                "--nocapture",
            )
            self._record_candidate_cargo_invocation(registry_command)
            registry_result = self._run(
                "Validate source-bound authority evidence registry",
                registry_command,
            )
            self._require_test_execution(
                registry_result, (registry_policy,), registry_policy
            )
            require_complete_deep_loom(
                authority_evidence_records(),
            )
        base_environment = os.environ.copy()
        base_environment.update(self.platform_environment)
        target_root = Path(
            self.platform_environment.get(
                "PKTHERE_AUTHORITY_TARGET_DIR",
                os.environ.get(
                    "PKTHERE_AUTHORITY_TARGET_DIR",
                    str(ROOT / "target" / "authority-audit"),
                ),
            )
        )
        # Compilation state is reusable across candidate trees. Cargo's own
        # fingerprints validate changed source/configuration; behavioral evidence
        # remains in the candidate-bound log directory and is never reused here.
        base_environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
        base_environment.pop("RUSTFLAGS", None)
        runtime_environment = base_environment.copy()
        runtime_environment["CARGO_TARGET_DIR"] = str(target_root / "runtime")
        app_arguments = authority_build_arguments(tests=False)
        self._record_candidate_cargo_invocation(("cargo", *app_arguments))
        app_executables = cargo_executables(
            app_arguments,
            {"pkthere"},
            root=ROOT,
            runner=self.runner,
            environment=runtime_environment,
        )
        runtime_environment["TEST_APP_BIN"] = str(app_executables["pkthere"])
        native_positive_selections, native_negative_selections = (
            authority_tests_for_platform(self.platform, TestScheduler.NATIVE)
        )
        native_selections = (
            *native_positive_selections,
            *native_negative_selections,
        )
        native_executables, native_listings = self._authority_evidence_executables(
            native_selections,
            runtime_environment,
            "optimized native authority evidence",
        )
        native_bindings = tuple(
            selection.bind_discovered_test(
                native_listings[selection.evidence_id].stdout,
                str(native_executables[selection.evidence_id]),
            )
            for selection in native_selections
            if selection.evidence_class != "negative-control"
        )
        record_evidence_bindings(
            self.log_file, "optimized native authority evidence", native_bindings
        )
        native_negative_bindings = tuple(
            selection.bind_discovered_test(
                native_listings[selection.evidence_id].stdout,
                str(native_executables[selection.evidence_id]),
            )
            for selection in native_negative_selections
        )
        record_evidence_bindings(
            self.log_file,
            "native negative authority controls",
            native_negative_bindings,
        )
        for selection in native_selections:
            native_test_executable = native_executables[selection.evidence_id]
            label = (
                "Native negative-control smoke"
                if selection.evidence_class == "negative-control"
                else "Optimized native authority"
            )
            native_result = self._run(
                f"{label}: {selection.evidence_id}",
                selection.executable_arguments(str(native_test_executable)),
                environment=runtime_environment,
            )
            self._require_test_execution(
                native_result,
                (selection.test_name,),
                selection.evidence_id,
                expected_failure=selection.expected_failure,
            )
        model_environment = base_environment.copy()
        model_environment["CARGO_TARGET_DIR"] = str(target_root / "model")
        model_environment["RUSTFLAGS"] = "--cfg loom"
        if deep:
            model_environment["PKTHERE_LOOM_REQUIRE_COMPLETE"] = "1"
        model_environment["TEST_APP_BIN"] = str(app_executables["pkthere"])
        loom_positive_selections, loom_negative_selections = (
            authority_tests_for_platform(self.platform, TestScheduler.LOOM)
        )
        model_selections = (
            *loom_positive_selections,
            *loom_negative_selections,
        )
        model_executables, model_listings = self._authority_evidence_executables(
            model_selections,
            model_environment,
            "production Loom authority evidence",
        )
        bindings = tuple(
            selection.bind_discovered_test(
                model_listings[selection.evidence_id].stdout,
                str(model_executables[selection.evidence_id]),
            )
            for selection in loom_positive_selections
        )
        record_evidence_bindings(
            self.log_file, "production Loom authority evidence", bindings
        )
        negative_bindings = tuple(
            selection.bind_discovered_test(
                model_listings[selection.evidence_id].stdout,
                str(model_executables[selection.evidence_id]),
            )
            for selection in loom_negative_selections
        )
        record_evidence_bindings(
            self.log_file, "negative authority controls", negative_bindings
        )
        for selection in loom_negative_selections:
            executable = model_executables[selection.evidence_id]
            result = self._run(
                f"Negative-control smoke: {selection.evidence_id}",
                selection.executable_arguments(str(executable)),
                environment=model_environment,
            )
            self._require_test_execution(
                result,
                (selection.test_name,),
                selection.evidence_id,
                expected_failure=selection.expected_failure,
            )
        for selection in loom_positive_selections:
            executable = model_executables[selection.evidence_id]
            result = self._run(
                f"Production Loom authority: {selection.evidence_id}",
                selection.executable_arguments(str(executable)),
                environment=model_environment,
            )
            self._require_test_execution(
                result,
                (selection.test_name,),
                selection.evidence_id,
                expected_failure=selection.expected_failure,
            )

    def authority_audit(self, *, deep: bool = False) -> None:
        _require_unbounded_deep_authority(deep)
        with candidate_plan_phase(ROOT):
            native = authority_tests_for_platform(self.platform, TestScheduler.NATIVE)
            loom = authority_tests_for_platform(self.platform, TestScheduler.LOOM)
            native_owners = (*native[0], *native[1])
            loom_owners = (*loom[0], *loom[1])
            all_owners = (*native_owners, *loom_owners)
            identities = {owner.evidence_id for owner in all_owners}
            native_selectors = {
                (owner.package, owner.target_flag, owner.target_name, owner.test_name)
                for owner in native_owners
            }
            loom_selectors = {
                (owner.package, owner.target_flag, owner.target_name, owner.test_name)
                for owner in loom_owners
            }
            if (
                not native_owners
                or not loom_owners
                or any(not identity for identity in identities)
                or len(identities) != len(all_owners)
                or len(native_selectors) != len(native_owners)
                or len(loom_selectors) != len(loom_owners)
                or any(
                    owner.scheduler is not TestScheduler.NATIVE
                    for owner in native_owners
                )
                or any(
                    owner.scheduler is not TestScheduler.LOOM for owner in loom_owners
                )
            ):
                raise RuntimeError(
                    "authority selected zero, duplicate, or misclassified evidence owners"
                )
            invocations = [
                ("cargo", *authority_build_arguments(tests=False)),
                *self._selection_build_invocations((*native[0], *native[1])),
                *self._selection_build_invocations((*loom[0], *loom[1])),
            ]
            if deep:
                registry_policy = "authority_evidence_registry_is_source_bound"
                invocations.append(
                    (
                        "cargo",
                        "test",
                        "--locked",
                        *REPOSITORY_POLICY_FEATURE,
                        "--test",
                        "policy",
                        registry_policy,
                        "--",
                        "--exact",
                        "--nocapture",
                    )
                )
            candidate_claimed = self._begin_behavioral_phase(
                "authority", tuple(invocations)
            )
            succeeded = False
            try:
                self._authority_audit_bound(deep=deep)
                succeeded = True
            finally:
                self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def allocation_audit(self) -> None:
        with candidate_plan_phase(ROOT):
            policy_name = "allocation_evidence_registry_is_structurally_exact"
            policy_command = (
                "cargo",
                "test",
                "--locked",
                *REPOSITORY_POLICY_FEATURE,
                "--test",
                "policy",
                policy_name,
                "--",
                "--exact",
                "--nocapture",
            )
            build_arguments = authority_build_arguments(tests=True)
            candidate_claimed = self._begin_behavioral_phase(
                "allocation",
                (policy_command, ("cargo", *build_arguments)),
            )
            succeeded = False
            try:
                self._allocation_audit_bound(
                    policy_name, policy_command, build_arguments
                )
                succeeded = True
            finally:
                self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _allocation_audit_bound(
        self,
        policy_name: str,
        policy_command: tuple[str, ...],
        build_arguments: tuple[str, ...],
    ) -> None:
        """Execute every source-bound allocation owner test exactly once."""
        self._record_candidate_cargo_invocation(policy_command)
        policy = self._run(
            "Validate exact allocation evidence registry",
            policy_command,
        )
        self._validate_test_execution(
            policy, (policy_name,), policy_name, expected_failure=None
        )
        records = load_allocation_evidence_records()
        if not records:
            raise RuntimeError("allocation audit selected zero source-bound owners")
        environment = os.environ.copy()
        environment.update(self.platform_environment)
        environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
        environment.pop("RUSTFLAGS", None)
        environment["CARGO_TARGET_DIR"] = self.platform_environment.get(
            "CARGO_TARGET_DIR",
            os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target/allocation-audit")),
        )
        self._record_candidate_cargo_invocation(("cargo", *build_arguments))
        executable = cargo_executables(
            build_arguments,
            {"pkthere"},
            root=ROOT,
            runner=self.runner,
            environment=environment,
        )["pkthere"]
        executable = self._seal_candidate_artifact(
            executable, "allocation-measured-application"
        )
        listing = self._run(
            "Discover exact allocation evidence",
            (str(executable), "--list"),
            environment=environment,
        )
        platform = self.platform.value
        selected_tests = bind_allocation_evidence_tests(
            records, listing.stdout, platform
        )
        supported_records = tuple(
            record for record in records if record.supported_on(platform)
        )
        source_to_bound = dict(
            zip(
                dict.fromkeys(record.test for record in supported_records),
                selected_tests,
                strict=True,
            )
        )
        results: dict[str, CommandResult] = {}
        owner_ids_by_test: dict[str, list[str]] = {}
        for record in supported_records:
            bound_test = source_to_bound[record.test]
            owner_ids_by_test.setdefault(bound_test, []).append(record.owner_id)
        allocation_evidence = tuple(
            record.selection()
            for record in authority_evidence_records()
            if record.ci_phase == "allocation"
        )
        evidence_by_test = _bind_allocation_evidence_selections(
            allocation_evidence, platform, source_to_bound
        )
        for selection in evidence_by_test.values():
            owner_ids_by_test[source_to_bound[selection.test_name]].append(
                selection.evidence_id
            )
        for test in selected_tests:
            result = self._run(
                "Allocation evidence: " + ", ".join(owner_ids_by_test[test]),
                (str(executable), test, "--exact", "--nocapture"),
                environment=environment,
            )
            results[test] = result
        outcomes = allocation_evidence_outcomes(records, platform, source_to_bound)
        require_exact_allocation_evidence_execution(
            records,
            tuple(record.owner_id for record in records),
            listing.stdout,
            selected_tests,
            {test: result.stdout for test, result in results.items()},
            platform,
            outcomes,
        )
        for record in supported_records:
            bound_test = source_to_bound[record.test]
            self._record_execution_receipt(
                results[bound_test],
                (bound_test,),
                record.owner_id,
                expected_failure=None,
            )
        for source_test, selection in evidence_by_test.items():
            bound_test = source_to_bound[source_test]
            self._record_execution_receipt(
                results[bound_test],
                (bound_test,),
                selection.evidence_id,
                expected_failure=None,
            )
        record_evidence_bindings(
            self.log_file, "allocation evidence terminal outcomes", outcomes
        )

    def record_dependencies(self, evidence_dir: Path) -> None:
        """Record locked dependency facts for the exact portable candidate."""
        commands = (
            ("cargo", "metadata", "--locked", "--format-version", "1"),
            ("cargo", "tree", "--locked", "--workspace", "--all-features"),
        )
        candidate_claimed = self._begin_behavioral_phase("dependencies", commands)
        succeeded = False
        try:
            self._record_dependencies_bound(evidence_dir, commands)
            succeeded = True
        finally:
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _record_dependencies_bound(
        self, evidence_dir: Path, commands: tuple[tuple[str, ...], ...]
    ) -> None:
        self._record_candidate_cargo_invocation(commands[0])
        metadata = self._run(
            "Resolve locked Cargo metadata",
            commands[0],
        )
        self._record_candidate_cargo_invocation(commands[1])
        dependency_tree = self._run(
            "Resolve locked Cargo dependency tree",
            commands[1],
        )
        regenerate_repository_records(
            ROOT,
            evidence_dir.resolve(),
            cargo_metadata=metadata.stdout,
            cargo_tree=dependency_tree.stdout,
        )

    def _authority_evidence_executables(
        self,
        selections: tuple[CargoTestSelection, ...],
        environment: Mapping[str, str],
        label: str,
    ) -> tuple[dict[str, Path], dict[str, CommandResult]]:
        if not selections:
            raise RuntimeError(f"{label} selected zero evidence owners")
        identities = {selection.evidence_id for selection in selections}
        selectors = {
            (
                selection.package,
                selection.target_flag,
                selection.target_name,
                selection.test_name,
            )
            for selection in selections
        }
        if (
            any(not identity for identity in identities)
            or len(identities) != len(selections)
            or len(selectors) != len(selections)
        ):
            raise RuntimeError(
                f"{label} selected duplicate or empty evidence identities"
            )
        owners: dict[tuple[str, str, str | None], list[CargoTestSelection]] = {}
        for selection in selections:
            owner = (selection.package, selection.target_flag, selection.target_name)
            owners.setdefault(owner, []).append(selection)
        executables: dict[str, Path] = {}
        listings: dict[str, CommandResult] = {}
        for (package, target_flag, target_name), owned_selections in owners.items():
            artifact_target = target_name or package.replace("-", "_")
            arguments = authority_evidence_build_arguments(
                package, target_flag, target_name
            )
            self._record_candidate_cargo_invocation(("cargo", *arguments))
            executable = cargo_executables(
                arguments,
                {artifact_target},
                root=ROOT,
                runner=self.runner,
                environment=environment,
            )[artifact_target]
            executable = self._seal_candidate_artifact(
                executable,
                f"{label}-{package}-{target_flag.removeprefix('--')}-{artifact_target}",
            )
            listing = self._run(
                f"Discover {label}: {package} {target_flag}",
                (str(executable), "--list"),
                environment=environment,
            )
            for selection in owned_selections:
                executables[selection.evidence_id] = executable
                listings[selection.evidence_id] = listing
        return executables, listings

    def miri_boundaries(self) -> None:
        miri_toolchain = load_ci_tool_versions(ROOT).miri_toolchain
        setup_commands = miri_setup_commands(ROOT)
        batches = miri_batches(miri_boundary_tests())
        invocations = tuple(
            command.arguments
            for command in setup_commands
            if command.arguments and command.arguments[0] == "cargo"
        ) + tuple(
            selections[0].miri_batch_arguments(
                miri_toolchain,
                exact_miri_batch_tests(
                    tuple(selection.test_name for selection in selections)
                ),
            )
            for selections in batches
        )
        candidate_claimed = self._begin_behavioral_phase("miri", invocations)
        succeeded = False
        try:
            self._miri_boundaries_bound(miri_toolchain, setup_commands, batches)
            succeeded = True
        finally:
            self._finish_behavioral_phase(candidate_claimed, succeeded=succeeded)

    def _miri_boundaries_bound(
        self,
        miri_toolchain: str,
        setup_commands: tuple[CommandSpec, ...],
        batches: tuple[tuple[MiriBoundarySelection, ...], ...],
    ) -> None:
        self._run_commands(setup_commands)
        for index, selections in enumerate(batches, start=1):
            representative = selections[0]
            expected = tuple(selection.test_name for selection in selections)
            selected = exact_miri_batch_tests(expected)
            label = (
                f"Miri boundary batch {index}/{len(batches)}: "
                f"{representative.package} "
                f"{' '.join(representative.target_arguments())}"
            )
            command = representative.miri_batch_arguments(miri_toolchain, selected)
            self._record_candidate_cargo_invocation(command)
            result = self._run(
                label,
                command,
                timeout_seconds=MIRI_BATCH_TIMEOUT_SECONDS,
            )
            self._validate_test_execution(
                result, selected, label, expected_failure=None
            )
            for selection in selections:
                self._record_cargo_execution_receipt(
                    result,
                    selected,
                    selection.label,
                    expected_failure=None,
                    owner_selected=(selection.test_name,),
                )
