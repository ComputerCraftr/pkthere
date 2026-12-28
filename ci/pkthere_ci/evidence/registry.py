"""Explicit authority/release queries over the one generated candidate plan."""

from __future__ import annotations

from ci.pkthere_ci.candidate_plan import CatalogEvidenceRecord, family_records
from ci.pkthere_ci.evidence.types import EvidenceContract
from ci.pkthere_ci.selection_arguments import CargoTestSelection

AuthorityEvidenceRecord = CatalogEvidenceRecord
ReleaseEvidenceRecord = CatalogEvidenceRecord


def authority_evidence_records() -> tuple[CatalogEvidenceRecord, ...]:
    return family_records("authority")


def authority_evidence_contracts() -> dict[str, EvidenceContract]:
    return {
        record.evidence_id: EvidenceContract(record.invariant_id, record.evidence_class)
        for record in authority_evidence_records()
    }


def production_core_authority_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        record.selection()
        for record in authority_evidence_records()
        if record.evidence_class == "production-core"
    )


def supporting_authority_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        record.selection()
        for record in authority_evidence_records()
        if record.evidence_class
        in {"primitive-only", "explanatory-model", "bounded-model"}
    )


def all_positive_authority_tests() -> tuple[CargoTestSelection, ...]:
    return (*production_core_authority_tests(), *supporting_authority_tests())


def negative_authority_smoke_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(
        record.selection()
        for record in authority_evidence_records()
        if record.evidence_class == "negative-control"
    )


def release_evidence_records() -> tuple[CatalogEvidenceRecord, ...]:
    return family_records("release")


def release_evidence_contracts() -> dict[str, EvidenceContract]:
    return {
        record.evidence_id: EvidenceContract(record.invariant_id, record.evidence_class)
        for record in release_evidence_records()
    }


def release_evidence_tests() -> tuple[CargoTestSelection, ...]:
    return tuple(record.selection() for record in release_evidence_records())


def selections_by_executable(executable: str) -> tuple[CargoTestSelection, ...]:
    return tuple(
        selection
        for selection in release_evidence_tests()
        if selection.staged_executable == executable
    )


def selection_by_id(evidence_id: str) -> CargoTestSelection:
    matches = tuple(
        selection
        for selection in release_evidence_tests()
        if selection.evidence_id == evidence_id
    )
    if len(matches) != 1:
        raise RuntimeError(
            f"generated release evidence must contain exactly one {evidence_id!r}"
        )
    return matches[0]
