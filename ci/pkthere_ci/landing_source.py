"""Authenticate the PKthere job selection against an immutable Git revision."""

import json
import os
from dataclasses import asdict, dataclass
from functools import cached_property
from hashlib import sha256
from pathlib import Path
from typing import cast

from verified_tooling.ci_plan.matrix_targets import workflow_targets
from verified_tooling.ci_plan.verdict import JobSpec, SelectedPlan, selected_plan
from verified_tooling.git_support.checkout import git_bytes, require_clean
from verified_tooling.git_support.workflow_preflight import workflow_document
from verified_tooling.source_ast.git_inventory import snapshot_git

_WORKFLOW = ".github/workflows/rust.yml"


@dataclass(frozen=True)
class WorkflowSelection:
    revision: str
    workflow: bytes
    tree: str
    links: tuple[tuple[str, str], ...]

    @cached_property
    def _matrix(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        return tuple(expanded_targets(self.workflow).items())

    @property
    def targets(self) -> dict[str, tuple[str, ...]]:
        return dict(self._matrix)

    def plan_for(self, run_id: int, attempt: int) -> SelectedPlan:
        """Bind every execution receipt to one hosted selection, including retries."""
        if (
            type(run_id) is not int
            or type(attempt) is not int
            or min(run_id, attempt) < 1
        ):
            raise ValueError("invalid selection run")
        targets = self.targets
        if targets.get("selection") != ("selection",) or len(targets) < 2:
            raise ValueError("missing independent selection job or empty matrix")
        # All current Rust workflow jobs are required. No inferred docs exemption.
        jobs = tuple(
            JobSpec(name, "selection" if name == "selection" else "platform")
            for name in sorted(targets)
        )
        body = json.dumps(
            {
                "schema": "pkthere-workflow-selection-v2",
                "run_id": run_id,
                "attempt": attempt,
                "revision": self.revision,
                "tree": self.tree,
                "links": self.links,
                "workflow": sha256(self.workflow).hexdigest(),
                "targets": targets,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return selected_plan(
            revision=self.revision,
            plan_sha256=sha256(body).hexdigest(),
            mode="full",
            jobs=jobs,
        )


def expanded_targets(workflow: bytes) -> dict[str, tuple[str, ...]]:
    jobs = cast(dict[str, object], workflow_document(workflow)["jobs"])
    return workflow_targets(workflow, set(jobs))


def select_workflow(root: Path, revision: str, expected_pin: str) -> WorkflowSelection:
    """The trusted controller supplies exact approved commit and tool identities."""
    inventory = snapshot_git(
        root,
        revision,
        targets=frozenset({_WORKFLOW}),
        excluded_gitlinks=frozenset({"verified_tooling"}),
    )
    links = tuple((entry.path, entry.oid) for entry in inventory.excluded_gitlinks)
    if revision != inventory.revision or links != (("verified_tooling", expected_pin),):
        raise ValueError("unexpected revision or tooling pin")
    tree = (
        git_bytes(root, "rev-parse", "--verify", revision + "^{tree}")
        .decode("ascii")
        .strip()
    )
    (source,) = inventory.files
    return WorkflowSelection(revision, source.data, tree, links)


def selection_bytes(selected: WorkflowSelection, run_id: int, attempt: int) -> bytes:
    """Deterministic bytes for comparison with the independent job artifact."""
    return json.dumps(
        {
            "schema": "pkthere-selection-v2",
            "run_id": run_id,
            "attempt": attempt,
            "plan": asdict(selected.plan_for(run_id, attempt)),
            "tree": selected.tree,
            "links": selected.links,
            "workflow": sha256(selected.workflow).hexdigest(),
            "targets": selected.targets,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def main() -> None:
    root = Path.cwd().resolve()
    revision = os.environ["GITHUB_SHA"]
    require_clean(root, revision)
    pin = (
        git_bytes(root / "verified_tooling", "rev-parse", "--verify", "HEAD")
        .decode("ascii")
        .strip()
    )
    require_clean(root / "verified_tooling", pin)
    selected = select_workflow(root, revision, pin)
    data = selection_bytes(
        selected,
        int(os.environ["GITHUB_RUN_ID"]),
        int(os.environ["GITHUB_RUN_ATTEMPT"]),
    )
    with (root / "selection.json").open("xb") as stream:
        stream.write(data)


if __name__ == "__main__":
    main()
