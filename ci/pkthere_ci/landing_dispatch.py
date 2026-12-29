"""Consumer boundary for an owner-approved local Dispatch installation.

Only the trusted controller supplies the executable, config, digests, exact
target and command. The hosted workflow must never invoke this adapter with
checkout-supplied policy or PR arguments. Dispatch owns scheduling and teardown.
"""

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import cast

from verified_tooling.ci_plan.landing import Execution
from verified_tooling.process import python_process


@dataclass(frozen=True)
class LocalDispatch:
    executable: Path
    config: Path
    executable_sha256: str
    config_sha256: str

    def _call(self, *args: str) -> dict[str, object]:
        for path, digest in (
            (self.executable, self.executable_sha256),
            (self.config, self.config_sha256),
        ):
            if (
                not path.is_absolute()
                or sha256(path.read_bytes()).hexdigest() != digest
            ):
                raise ValueError("unapproved Dispatch input")
        output = python_process.check_output(
            [str(self.executable), "--config", str(self.config), *args],
            cwd=self.config.parent,
            env={
                k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR") if k in os.environ
            },
            timeout=20,
        )
        result: object = json.loads(output)
        if not isinstance(result, dict):
            raise TypeError("invalid Dispatch response")
        return cast(dict[str, object], result)

    def submit(self, target: str, approved_argv: tuple[str, ...]) -> str:
        if not target or not approved_argv:
            raise ValueError("missing exact target")
        result = self._call("submit", "--target", target, "--", *approved_argv)
        task = result.get("task")
        if set(result) != {"task"} or not isinstance(task, str) or not task.isalnum():
            raise ValueError("missing Dispatch task")
        return task

    def verified_execution(
        self, task: str, evidence: bytes, decode: Callable[[bytes], Execution]
    ) -> Execution:
        """Decode observed fields only after checking a separately fetched digest."""
        if not task.isalnum() or not evidence or len(evidence) > 1048576:
            raise ValueError("invalid task or receipt size")
        result = self._call("status", task)
        digest = sha256(evidence).hexdigest()
        if result != {"phase": "qualified", "receipt_sha256": digest}:
            raise ValueError("missing qualification or mismatched receipt")
        execution = decode(evidence)
        if (
            execution.origin != "local"
            or execution.execution_id != task
            or execution.receipt.evidence != evidence
            or execution.receipt.evidence_sha256 != digest
        ):
            raise ValueError("execution unbound to Dispatch task")
        return execution
