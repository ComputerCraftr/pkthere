"""Typed environment configuration shared by Alpine services."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import cast

from ci.pkthere_ci.candidate_runtime import verify_runtime_candidate

LOG_DIR = Path("/logs")
PKTHERE = "/usr/local/libexec/pkthere/pkthere"
PKTHERE_AUTHORITY_AUDIT = "/usr/local/libexec/pkthere/pkthere-authority-audit"
TEST_APP = "/usr/local/libexec/pkthere/pkthere-priv"
SOCKET_REALITY_TEST = "/usr/local/libexec/pkthere/socket-reality-test"
PRIVILEGED_SOCKET_REALITY_TEST = "/usr/local/libexec/pkthere/socket-reality-test-priv"
ICMP_INTEGRATION_TEST = "/usr/local/libexec/pkthere/icmp-integration-test"
TOPOLOGY_VERIFIER = "/usr/local/libexec/pkthere/topology-verifier"
WORKER_MODES_TEST = "/usr/local/libexec/pkthere/worker-modes-test"
PKTHERE_TEST_SUPPORT_TEST = "/usr/local/libexec/pkthere/pkthere-test-support-test"
PKTHERE_UNIT_TEST = "/usr/local/libexec/pkthere/pkthere-unit-test"
STRESS_TEST = "/usr/local/libexec/pkthere/stress-test"
EXECUTABLE_ROOT = Path("/usr/local/libexec/pkthere")
RUNTIME_ROOT = Path("/opt/pkthere")
MANIFEST = EXECUTABLE_ROOT / "portable-artifact-evidence.json"


def staged_executable_path(name: str) -> str:
    """Resolve one manifest-bound runtime executable inside the image."""
    raw: object = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("portable candidate manifest has no executable identities")
    hashes = cast(dict[str, object], raw).get("artifact_sha256")
    if not isinstance(hashes, dict):
        raise TypeError("portable candidate manifest has no executable identities")
    if name not in cast(dict[object, object], hashes):
        raise RuntimeError(f"executable is absent from candidate manifest: {name}")
    return str(EXECUTABLE_ROOT / name)


def required(name: str) -> str:
    value = os.environ.get(name)
    if value is None:
        raise RuntimeError(f"missing required environment variable {name}")
    return value


def required_int(name: str) -> int:
    raw = required(name)
    try:
        value = int(raw)
    except ValueError as error:
        raise RuntimeError(f"environment variable {name} must be an integer") from error
    if value <= 0:
        raise RuntimeError(f"environment variable {name} must be positive")
    return value


def verify_and_record_candidate(role: str) -> None:
    identity = verify_runtime_candidate(MANIFEST, EXECUTABLE_ROOT, RUNTIME_ROOT)
    identity["runtime_role"] = role
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    (LOG_DIR / f"candidate-runtime-identity-{role}.json").write_text(
        json.dumps(identity, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
