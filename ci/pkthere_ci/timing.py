"""Authoritative semantic deadlines for CI process orchestration."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import cast

DOCKER_CONTROL_TIMEOUT_SECONDS = 15.0
DOCKER_PROFILE_TIMEOUT_SECONDS = 45.0
DOCKER_EXACT_TEST_TIMEOUT_SECONDS = 12.0
DOCKER_SUITE_TIMEOUT_SECONDS = 40.0
DOCKER_LONG_STRESS_TIMEOUT_SECONDS = 430.0
DOCKER_TEARDOWN_TIMEOUT_SECONDS = 15.0
ARTIFACT_BUILD_TIMEOUT_SECONDS = 15.0 * 60.0
MIRI_BATCH_TIMEOUT_SECONDS = 3.0 * 60.0
VERIFIER_TIMEOUT_SECONDS = 2.0
TOPOLOGY_EVENT_TIMEOUT_SECONDS = 12.0
COMMAND_TERMINATION_GRACE_SECONDS = 0.5
PROCESS_LIFECYCLE_CLEANUP_TIMEOUT_SECONDS = 1.0
EVENT_POLL_SECONDS = 0.1
PRESSURE_SAMPLE_INTERVAL_SECONDS = 0.1
PRESSURE_MAX_SAMPLE_GAP_SECONDS = 0.5
FLOW_REPLY_TIMEOUT_SECONDS = 1.0
FLOW_RETRY_SECONDS = 0.2
FORWARDER_NODE_TIMEOUT_SECONDS = 20
HANDSHAKE_TIMEOUT_SECONDS = 2
LOSSY_PEER_READY_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class CiToolVersions:
    actionlint_image: str
    cross_revision: str
    mypy: str
    miri_toolchain: str
    prettier: str
    pytest: str
    ruff: str
    shellcheck_image: str
    shfmt_image: str
    taplo_cli: str
    yamllint: str


def load_ci_tool_versions(root: Path) -> CiToolVersions:
    configuration = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    table = configuration.get("tool", {}).get("pkthere", {}).get("ci-tools")
    if not isinstance(table, dict):
        raise TypeError("pyproject.toml must define [tool.pkthere.ci-tools]")
    values = {
        field: _required_string(cast(dict[object, object], table), field)
        for field in _CI_TOOL_FIELDS
    }
    return CiToolVersions(**values)


def _required_string(table: dict[object, object], name: str) -> str:
    value = table.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"CI tool version {name!r} must be a nonempty string")
    return value


_CI_TOOL_FIELDS = tuple(CiToolVersions.__dataclass_fields__)
