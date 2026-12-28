"""Exact argument construction for manifest-owned selections."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import cast

from ci.pkthere_ci.evidence.types import EvidenceBindingMixin, EvidenceContract


class CargoArgumentMixin:
    test_name: str
    ignored: bool
    target_flag: str
    target_name: str | None
    package: str

    def harness_arguments(self) -> tuple[str, ...]:
        arguments = [self.test_name, "--exact"]
        if self.ignored:
            arguments.append("--ignored")
        arguments.append("--nocapture")
        return tuple(arguments)

    def cargo_arguments(self) -> tuple[str, ...]:
        target = (
            (self.target_flag, self.target_name)
            if self.target_name is not None
            else (self.target_flag,)
        )
        return (
            "cargo",
            "test",
            "--locked",
            "-p",
            self.package,
            *target,
            "--",
            *self.harness_arguments(),
        )

    def cargo_listing_arguments(self) -> tuple[str, ...]:
        target = (
            (self.target_flag, self.target_name)
            if self.target_name is not None
            else (self.target_flag,)
        )
        return (
            "cargo",
            "test",
            "--locked",
            "-p",
            self.package,
            *target,
            "--",
            "--list",
        )

    def executable_arguments(self, executable: str) -> tuple[str, ...]:
        return (executable, *self.harness_arguments())


class ExecutionIsolation(Enum):
    NATIVE_BASE = "native-base"
    NATIVE_RAW = "native-raw"
    WINDOWS_RESTRICTED = "windows-restricted"
    ALPINE_MUSL = "alpine-musl"


class TestScheduler(Enum):
    __test__ = False

    NATIVE = "native"
    LOOM = "loom"


@dataclass(frozen=True)
class CargoTestSelection(CargoArgumentMixin, EvidenceBindingMixin):
    evidence_id: str
    package: str
    target_flag: str
    target_name: str | None
    test_name: str
    staged_executable: str
    required_platforms: frozenset[str]
    ignored: bool
    evidence_class: str
    ci_phase: str
    capabilities: frozenset[str] = frozenset()
    execution_isolation: ExecutionIsolation = ExecutionIsolation.NATIVE_BASE
    scheduler: TestScheduler = TestScheduler.NATIVE
    expected_failure: str | None = None

    @property
    def invariant_id(self) -> str:
        manifest = importlib.import_module("ci.pkthere_ci.test_manifest")
        contracts = cast(Mapping[str, EvidenceContract], manifest.evidence_contracts())
        contract = contracts.get(self.evidence_id)
        if contract is None:
            raise RuntimeError(f"unknown release evidence ID: {self.evidence_id}")
        if contract.evidence_class != self.evidence_class:
            raise RuntimeError(
                f"evidence class mismatch for {self.evidence_id}: "
                f"manifest={self.evidence_class}, contract={contract.evidence_class}"
            )
        return contract.invariant_id
