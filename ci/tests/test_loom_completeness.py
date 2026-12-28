from __future__ import annotations

import pytest

from ci.pkthere_ci.candidate_plan import CatalogEvidenceRecord
from ci.pkthere_ci.loom_completeness import require_complete_deep_loom
from ci.pkthere_ci.selection_arguments import TestScheduler


def _record(
    evidence_id: str,
    test: str,
    evidence_class: str,
    invariant_id: str = "RACE-001",
    scheduler: TestScheduler = TestScheduler.LOOM,
) -> CatalogEvidenceRecord:
    return CatalogEvidenceRecord(
        {
            "evidence_id": evidence_id,
            "invariant_id": invariant_id,
            "evidence_class": evidence_class,
            "scheduler": scheduler.value,
            "test_name": f"fixture::{test}",
            "source": "src/model.rs",
            "package": "pkthere",
            "target_flag": "--bin",
            "target_name": "pkthere",
            "staged_executable": "pkthere-authority-audit-test",
            "execution_domain": "authority-model",
            "required_platforms": ["linux"],
        }
    )


def test_every_bounded_model_requires_named_uncapped_deep_counterpart() -> None:
    bounded = _record("race-bounded", "bounded_case", "bounded-model")
    with pytest.raises(RuntimeError, match="race-deep"):
        require_complete_deep_loom((bounded,))
    require_complete_deep_loom(
        (bounded, _record("race-deep", "deep_case", "production-core")),
    )


def test_negative_control_needs_no_deep_counterpart() -> None:
    require_complete_deep_loom(
        (_record("race-negative", "bounded_case", "negative-control"),)
    )


def test_bounded_model_requires_exact_suffix() -> None:
    with pytest.raises(RuntimeError, match="must end in -bounded"):
        require_complete_deep_loom(
            (_record("race-smoke", "bounded_case", "bounded-model"),),
        )


def test_deep_counterpart_must_be_production_core() -> None:
    with pytest.raises(RuntimeError, match="must be production-core"):
        require_complete_deep_loom(
            (
                _record("race-bounded", "bounded_case", "bounded-model"),
                _record("race-deep", "deep_case", "primitive-only"),
            ),
        )


def test_deep_counterpart_must_certify_exact_invariant() -> None:
    with pytest.raises(RuntimeError, match="must certify RACE-001"):
        require_complete_deep_loom(
            (
                _record("race-bounded", "bounded_case", "bounded-model"),
                _record("race-deep", "deep_case", "production-core", "OTHER-001"),
            ),
        )


def test_duplicate_generated_loom_identity_is_rejected() -> None:
    duplicate = _record("race-deep", "deep_case", "production-core")
    with pytest.raises(RuntimeError, match="duplicate identities"):
        require_complete_deep_loom((duplicate, duplicate))


def test_non_loom_rows_do_not_supply_deep_counterparts() -> None:
    with pytest.raises(RuntimeError, match="race-deep"):
        require_complete_deep_loom(
            (
                _record("race-bounded", "bounded_case", "bounded-model"),
                _record(
                    "race-deep",
                    "deep_case",
                    "production-core",
                    scheduler=TestScheduler.NATIVE,
                ),
            ),
        )
