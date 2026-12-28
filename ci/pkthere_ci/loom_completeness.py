"""Fail-closed classification of generated bounded Loom evidence."""

from __future__ import annotations

from collections.abc import Iterable

from ci.pkthere_ci.candidate_plan import CatalogEvidenceRecord
from ci.pkthere_ci.selection_arguments import TestScheduler


def require_complete_deep_loom(
    records: Iterable[CatalogEvidenceRecord],
) -> None:
    """Validate deep counterparts using Rust-generated evidence classifications.

    The canonical Rust semantic index owns source parsing and classification. This
    consumer deliberately does not reopen Rust sources or infer call graphs from
    text; it validates only the generated evidence contract presented to CI.
    """
    records = tuple(records)
    loom_records = tuple(
        record for record in records if record.scheduler is TestScheduler.LOOM
    )
    records_by_id = {record.evidence_id: record for record in loom_records}
    if len(records_by_id) != len(loom_records):
        raise RuntimeError("generated Loom evidence contains duplicate identities")

    missing_deep: list[str] = []
    for bounded in loom_records:
        if bounded.evidence_class != "bounded-model":
            continue
        if not bounded.evidence_id.endswith("-bounded"):
            missing_deep.append(
                f"{bounded.evidence_id} (bounded ID must end in -bounded)"
            )
            continue
        counterpart = f"{bounded.evidence_id.removesuffix('-bounded')}-deep"
        deep = records_by_id.get(counterpart)
        if deep is None:
            missing_deep.append(f"{bounded.evidence_id} -> {counterpart}")
        elif deep.evidence_class != "production-core":
            missing_deep.append(
                f"{bounded.evidence_id} -> {counterpart} (must be production-core)"
            )
        elif deep.invariant_id != bounded.invariant_id:
            missing_deep.append(
                f"{bounded.evidence_id} -> {counterpart} (must certify "
                f"{bounded.invariant_id}, found {deep.invariant_id})"
            )
    if missing_deep:
        raise RuntimeError(
            "bounded Loom evidence has no explicit uncapped deep counterpart: "
            f"{missing_deep}"
        )
