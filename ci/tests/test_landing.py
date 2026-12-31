"""Inert receipt controls. No hosted writes or test execution."""

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from ci.pkthere_ci.landing import Check, assess_attempt
from ci.pkthere_ci.landing_dispatch import LocalDispatch
from ci.pkthere_ci.landing_source import (
    WorkflowSelection,
    expanded_targets,
    selection_bytes,
)
from verified_tooling.ci_plan.acceptance import CIRun, TargetReceipt
from verified_tooling.ci_plan.landing import Execution, Landing, Lane
from verified_tooling.ci_plan.plan import Identity

_WORKFLOW = b"""
name: fixture
on: push
jobs:
  selection:
    runs-on: ubuntu-latest
    steps: [{run: echo plan}]
  synthetic:
    name: inert (${{ matrix.os }})
    strategy:
      matrix:
        os: [macos-latest, ubuntu-latest]
    runs-on: ${{ matrix.os }}
    steps: [{run: echo fixture}]
"""
_REASON = (
    "The job was not acquired by Runner of type hosted even after multiple attempts"
)


class LandingTests(TestCase):
    def setUp(self) -> None:
        self.identity = Identity(
            "1" * 40,
            "2" * 40,
            (("verified_tooling", "3" * 40),),
            "macos",
            "15",
            "arm64",
            "fixture",
            (("python", "3.13"),),
            "release",
            (),
            "probe",
            None,
            ".",
            "4" * 64,
        )
        self.selected = WorkflowSelection(
            self.identity.revision, _WORKFLOW, self.identity.tree, self.identity.links
        )
        evidence = selection_bytes(self.selected, 42, 2)
        self.selection = TargetReceipt(
            "selection",
            "selection",
            11,
            "success",
            42,
            self.identity.revision,
            self.selected.plan_for(42, 2).plan_sha256,
            sha256(evidence).hexdigest(),
            evidence,
        )
        self.mac = replace(
            self.selection,
            job="synthetic",
            target="inert (macos-latest)",
            job_id=12,
            status="cancelled",
        )
        self.linux = replace(
            self.mac, target="inert (ubuntu-latest)", job_id=13, status="success"
        )
        self.hosted_run = CIRun(42, self.identity.revision, (self.mac, self.linux))
        self.check = Check(
            42,
            2,
            12,
            self.identity.revision,
            self.mac.target,
            "cancelled",
            0,
            0,
            (_REASON,),
        )
        self.lane = Lane(self.identity, "6" * 64, ("fixture",), ("probe",))
        self.lanes = {
            ("synthetic", self.mac.target): self.lane,
            ("synthetic", self.linux.target): replace(
                self.lane, identity=replace(self.identity, platform="linux", arch="x64")
            ),
        }
        independent = b"independent inert execution"
        self.execution = Execution(
            self.lane,
            "local",
            "fixture-host",
            "job-a",
            replace(
                self.mac,
                run_id=55,
                job_id=56,
                status="success",
                evidence=independent,
                evidence_sha256=sha256(independent).hexdigest(),
            ),
        )
        self.rules: dict[str, str] = {}
        self.hosts = {("synthetic", self.mac.target): "fixture-host"}
        self.names: frozenset[str] | None = frozenset()

    def decide(self) -> Landing:
        checks = tuple(
            Check(42, 2, r.job_id, r.head_sha, r.target, r.status, 9, 3, ())
            for r in (self.selection, self.linux)
        )
        return assess_attempt(
            self.selected,
            self.hosted_run,
            2,
            (*checks, self.check),
            self.lanes,
            selection=self.selection,
            required_checks=self.rules,
            required_names=self.names,
            approved_hosts=self.hosts,
            resolve=lambda _job, _lane: self.execution,
        )

    def test_independent_receipt_keeps_hosted_red(self) -> None:
        result = self.decide()
        self.assertFalse(result.hosted.passed)
        self.assertEqual(result.substitutions, ((12, self.execution),))

    def test_execution_must_come_from_preapproved_machine_for_this_lane(self) -> None:
        for hosts in (
            {},
            {("synthetic", self.linux.target): "fixture-host"},
            {("synthetic", self.mac.target): "another-host"},
        ):
            self.hosts = hosts
            with (
                self.subTest(hosts=hosts),
                self.assertRaisesRegex(ValueError, "approved"),
            ):
                self.decide()

    def test_cancellation_requires_exact_acquisition_failure(self) -> None:
        for check in (
            replace(self.check, failures=()),
            replace(self.check, failures=("manual cancel",)),
            replace(self.check, failures=(_REASON, "other failure")),
            replace(self.check, runner_id=2),
            replace(self.check, steps=1),
            replace(self.check, attempt=1),
            replace(self.check, run_id=2),
            replace(self.check, job_id=13),
            replace(self.check, name=self.linux.target),
            replace(self.check, head_sha="7" * 40),
        ):
            self.check = check
            with self.subTest(check=check), self.assertRaises(ValueError):
                self.decide()

    def test_reject_changed_receipt_scope(self) -> None:
        for lane in (
            replace(self.lane, tests=()),
            replace(self.lane, tests=("another",)),
            replace(self.lane, manifest_sha256="f" * 64),
            replace(self.lane, identity=replace(self.identity, tree="7" * 40)),
            replace(
                self.lane,
                identity=replace(
                    self.identity, links=(("verified_tooling", "9" * 40),)
                ),
            ),
            replace(self.lane, identity=replace(self.identity, arch="x64")),
        ):
            self.execution = replace(self.execution, lane=lane)
            with self.subTest(lane=lane), self.assertRaises(ValueError):
                self.decide()

    def test_cannot_relabel_the_cancelled_receipt_as_success(self) -> None:
        self.execution = replace(
            self.execution, receipt=replace(self.mac, status="success")
        )
        with self.assertRaisesRegex(ValueError, "reused"):
            self.decide()

    def test_independent_execution_cannot_replay_a_prior_attempt(self) -> None:
        for run_id, attempt in ((42, 1), (41, 2)):
            prior = json.loads(selection_bytes(self.selected, run_id, attempt))
            receipt = replace(
                self.execution.receipt, plan_sha256=prior["plan"]["plan_sha256"]
            )
            self.execution = replace(self.execution, receipt=receipt)
            with (
                self.subTest(run=run_id, attempt=attempt),
                self.assertRaises(ValueError),
            ):
                self.decide()

    def test_prior_revision_with_same_test_names_cannot_substitute(self) -> None:
        prior = replace(self.identity, revision="a" * 40)
        self.execution = replace(
            self.execution,
            lane=replace(self.lane, identity=prior),
            receipt=replace(self.execution.receipt, head_sha=prior.revision),
        )
        with self.assertRaises(ValueError):
            self.decide()

    def test_rules_must_be_complete_and_satisfied(self) -> None:
        self.names = None
        with self.assertRaises(ValueError):
            self.decide()
        self.names = frozenset({"protected"})
        with self.assertRaises(ValueError):
            self.decide()
        self.rules = {"protected": "cancelled"}
        with self.assertRaises(ValueError):
            self.decide()

    def test_incomplete_matrix_and_unverified_selection_are_rejected(self) -> None:
        self.selection = replace(self.selection, evidence=b"changed")
        with self.assertRaises(ValueError):
            self.decide()
        self.selection = replace(
            self.selection, evidence=selection_bytes(self.selected, 42, 2)
        )
        del self.lanes["synthetic", self.linux.target]
        with self.assertRaises(ValueError):
            self.decide()

    def test_implicit_matrix_names_are_ambiguous(self) -> None:
        with self.assertRaises(ValueError):
            expanded_targets(_WORKFLOW.replace(b"name: inert (${{ matrix.os }})", b""))

    def test_status_must_bind_qualified_receipt_to_exact_task(self) -> None:
        client = LocalDispatch(Path("/unused"), Path("/unused"), "0" * 64, "0" * 64)
        data = self.execution.receipt.evidence
        digest = sha256(data).hexdigest()

        def decode(observed: bytes) -> Execution:
            self.assertEqual(data, observed)
            return self.execution

        for phase, proof in (
            ("queued", None),
            ("failed", digest),
            ("qualified", "0" * 64),
        ):
            with (
                patch.object(
                    LocalDispatch,
                    "_call",
                    return_value={"phase": phase, "receipt_sha256": proof},
                ),
                self.assertRaises(ValueError),
            ):
                client.verified_execution("abc", data, decode)
        with patch.object(
            LocalDispatch,
            "_call",
            return_value={"phase": "qualified", "receipt_sha256": digest},
        ):
            with self.assertRaisesRegex(ValueError, "unbound"):
                client.verified_execution("abc", data, decode)
            self.execution = replace(self.execution, execution_id="abc")
            self.assertEqual(
                client.verified_execution("abc", data, decode), self.execution
            )
            with self.assertRaisesRegex(ValueError, "mismatched"):
                client.verified_execution("abc", data + b" ", decode)

    def test_unapproved_dispatch_inputs_never_submit(self) -> None:
        path = Path(__file__).resolve()
        client = LocalDispatch(path, path, "f" * 64, "0" * 64)
        with self.assertRaisesRegex(ValueError, "unapproved"):
            client.submit("synthetic", ("fake",))

    def test_digest_correct_receipt_from_wrong_attempt_is_rejected(self) -> None:
        prior = selection_bytes(self.selected, 42, 1)
        self.selection = replace(
            self.selection, evidence=prior, evidence_sha256=sha256(prior).hexdigest()
        )
        with self.assertRaisesRegex(ValueError, "authenticated workflow attempt"):
            self.decide()

    def test_consistently_wrong_lane_trees_do_not_override_git(self) -> None:
        self.lanes = {
            key: replace(lane, identity=replace(lane.identity, tree="7" * 40))
            for key, lane in self.lanes.items()
        }
        with self.assertRaisesRegex(ValueError, "authenticated tree"):
            self.decide()

    def test_same_job_names_cannot_mask_changed_workflow_bytes(self) -> None:
        other = replace(
            self.selected, workflow=_WORKFLOW.replace(b"echo plan", b"echo forged")
        )
        self.assertEqual(other.targets, self.selected.targets)
        self.assertNotEqual(
            other.plan_for(42, 2).plan_sha256, self.selected.plan_for(42, 2).plan_sha256
        )
        data = selection_bytes(other, 42, 2)
        self.selection = replace(
            self.selection, evidence=data, evidence_sha256=sha256(data).hexdigest()
        )
        with self.assertRaisesRegex(ValueError, "authenticated workflow attempt"):
            self.decide()
