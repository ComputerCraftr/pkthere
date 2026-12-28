"""Bounded platform-VM exit transport, never candidate certification receipts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from ci.pkthere_ci.command_runner import exception_details
from ci.pkthere_ci.evidence.types import workspace_path

PLATFORM_RESULT_SCHEMA = 2


def write_platform_ci_result(
    root: Path,
    result_file: Path,
    error: BaseException | None,
) -> None:
    payload: dict[str, object]
    if error is None:
        payload = {
            "schema": PLATFORM_RESULT_SCHEMA,
            "success": True,
            "failure_type": None,
            "message": "",
            "failures": [],
        }
    else:
        payload = {
            "schema": PLATFORM_RESULT_SCHEMA,
            "success": False,
            "failure_type": type(error).__name__,
            "message": str(error)[:1024],
            "failures": exception_details(error),
        }
    destination = workspace_path(root, result_file)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


def verify_platform_ci_result(result_file: Path, root: Path) -> None:
    result_file = workspace_path(root, result_file)
    try:
        raw: object = json.loads(result_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"platform CI result is missing or invalid: {result_file}"
        ) from error
    if (
        not isinstance(raw, dict)
        or set(cast(dict[str, object], raw))
        != {"schema", "success", "failure_type", "message", "failures"}
        or type(cast(dict[str, object], raw).get("schema")) is not int
        or cast(dict[str, object], raw)["schema"] != PLATFORM_RESULT_SCHEMA
        or type(cast(dict[str, object], raw).get("success")) is not bool
    ):
        raise RuntimeError("platform CI result has an unsupported schema")
    payload = cast(dict[str, object], raw)
    if payload.get("success") is True:
        if (
            payload["failure_type"] is not None
            or payload["message"] != ""
            or payload["failures"] != []
        ):
            raise RuntimeError("platform CI success contradicts retained failures")
        return
    failure_type = payload.get("failure_type")
    message = payload.get("message")
    failures = payload.get("failures")
    if (
        not isinstance(failure_type, str)
        or not isinstance(message, str)
        or not isinstance(failures, list)
        or not all(isinstance(failure, str) for failure in cast(list[object], failures))
    ):
        raise TypeError("platform CI failure result is malformed")
    detail = " | ".join(cast(list[str], failures)) if failures else message
    raise RuntimeError(f"FreeBSD platform CI failed ({failure_type}): {detail}")
