"""Read-only VT adapter for a full Rust workflow. No status or dispatch writes.

The caller owns authentication of the checkout, plan, branch rules, GitHub API
responses and independent execution receipts. Do not load these from PR files.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ci.pkthere_ci.landing_source import (
    WorkflowSelection,
    selection_bytes,
)
from verified_tooling.ci_plan.acceptance import CIRun, TargetReceipt, validate_targets
from verified_tooling.ci_plan.landing import (
    Execution,
    Landing,
    Lane,
    Observation,
    assess_landing,
)

_NOT_ACQUIRED = (
    "The job was not acquired by Runner of type hosted even after multiple attempts"
)


@dataclass(frozen=True)
class Check:
    """One job and its complete check-run annotations from the trusted reader."""

    run_id: int
    attempt: int
    job_id: int
    head_sha: str
    name: str
    conclusion: str
    runner_id: int
    steps: int
    failures: tuple[str, ...]


def assess_attempt(
    selected: WorkflowSelection,
    run: CIRun,
    attempt: int,
    checks: tuple[Check, ...],
    lanes: dict[tuple[str, str], Lane],
    *,
    selection: TargetReceipt,
    required_checks: dict[str, str] | None,
    required_names: frozenset[str] | None,
    approved_hosts: dict[tuple[str, str], str],
    resolve: Callable[[TargetReceipt, Lane], Execution],
) -> Landing:
    """Require a real selection receipt and every expanded job of one attempt."""
    plan = selected.plan
    targets = selected.targets
    if selection.evidence != selection_bytes(selected, run.run_id, attempt):
        raise ValueError(
            "selection does not describe the authenticated workflow attempt"
        )
    if any(
        lane.identity.tree != selected.tree or lane.identity.links != selected.links
        for lane in lanes.values()
    ):
        raise ValueError("lane differs from authenticated tree or tooling pin")
    if type(attempt) is not int or attempt <= 0 or plan.mode != "full":
        raise ValueError("expected a positive attempt and full workflow plan")
    if (
        targets.pop("selection", ()) != (selection.target,)
        or selection.job != "selection"
    ):
        raise ValueError("workflow lacks authenticated selection")
    expected = {(job, name) for job, names in targets.items() for name in names}
    if not expected or set(lanes) != expected:
        raise ValueError("incomplete expanded lanes")
    for lane in lanes.values():
        for inventory in (lane.targets, lane.tests):
            if (
                not inventory
                or len(set(inventory)) != len(inventory)
                or not all(name.strip() for name in inventory)
            ):
                raise ValueError("incomplete expected coverage")
    validate_targets(
        CIRun(run.run_id, run.head_sha, (selection,)),
        next(iter(lanes.values())).identity,
        plan.plan_sha256,
        {"selection": (selection.target,)},
    )
    if required_names is None:
        raise ValueError("unknown branch rules")
    by_id = {check.job_id: check for check in checks}
    receipts = (selection, *run.targets)
    if (
        len(by_id) != len(checks)
        or len(checks) != len(receipts)
        or set(by_id) != {r.job_id for r in receipts}
    ):
        raise ValueError("missing or duplicate check")
    for receipt in receipts:
        check = by_id.get(receipt.job_id)
        if (
            check is None
            or type(check.job_id) is not int
            or type(check.attempt) is not int
            or check.attempt != attempt
            or type(check.run_id) is not int
            or check.run_id != run.run_id
            or check.head_sha != plan.revision
            or check.name != receipt.target
            or check.conclusion != receipt.status
            or (
                check.conclusion == "success"
                and (check.steps <= 0 or check.runner_id <= 0 or check.failures)
            )
        ):
            raise ValueError("wrong attempt or job identity")
    results: dict[str, str] = {"selection": selection.status}
    for job in targets:
        statuses = {row.status for row in run.targets if row.job == job}
        if not statuses or statuses - {"success", "cancelled"}:
            raise ValueError("failed or missing matrix result")
        results[job] = "cancelled" if "cancelled" in statuses else "success"

    def observe(row: TargetReceipt) -> Observation:
        check = by_id[row.job_id]
        if check.failures != (_NOT_ACQUIRED,):
            raise ValueError("missing or ambiguous runner acquisition reason")
        return Observation(row, check.runner_id, check.steps, "runner_not_acquired")

    def independent(row: TargetReceipt, lane: Lane) -> Execution:
        host = approved_hosts.get((row.job, row.target))
        if (
            not host
            or not host.strip()
            or lane.identity.platform not in ("macos", "darwin")
        ):
            raise ValueError("no approved native Mac for this exact target")
        execution = resolve(row, lane)
        if execution.origin != "local" or execution.host != host:
            raise ValueError("unapproved execution host")
        if any(
            execution.receipt.evidence_sha256 == item.evidence_sha256
            for item in receipts
        ):
            raise ValueError("hosted observation reused as execution proof")
        return execution

    return assess_landing(
        plan,
        results,
        run,
        lanes,
        required_checks=required_checks,
        authenticated_names=required_names,
        observe=observe,
        resolve=independent,
    )
