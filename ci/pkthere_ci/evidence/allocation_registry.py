"""Source-bound allocation owner and exact execution evidence registry."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from ci.pkthere_ci.candidate_plan import candidate_plan_path, load_catalog
from ci.pkthere_ci.test_discovery import (
    listed_rust_test_counts,
    require_executed_rust_tests,
)


@dataclass(frozen=True)
class AllocationEvidenceRecord:
    owner_id: str
    kind: str
    platform: str
    owner: str
    owner_ast_hash: str
    test: str
    test_ast_hash: str
    binding: str
    execution_domain: str
    ci_phase: str
    required_platforms: frozenset[str]

    @classmethod
    def from_catalog(
        cls, raw: Mapping[str, object], source: Path
    ) -> AllocationEvidenceRecord:
        fields = tuple(cls.__dataclass_fields__)
        strings = tuple(field for field in fields if field != "required_platforms")
        platforms = raw.get("required_platforms")
        if (
            set(raw) != set(fields)
            or any(
                not isinstance(raw[field], str) or not raw[field] for field in strings
            )
            or not isinstance(platforms, list)
            or not platforms
            or not all(
                isinstance(platform, str) and platform
                for platform in cast(list[object], platforms)
            )
            or len(set(cast(list[str], platforms)))
            != len(cast(list[object], platforms))
        ):
            raise RuntimeError(f"{source}: malformed allocation evidence record")
        values = cast(dict[str, str], {field: raw[field] for field in strings})
        record = cls(**values, required_platforms=frozenset(cast(list[str], platforms)))
        if (
            record.execution_domain != "authority-model"
            or record.ci_phase != "allocation"
        ):
            raise RuntimeError(
                f"{source}: allocation owner has an invalid execution domain"
            )
        if record.kind not in {"hot", "drop"}:
            raise RuntimeError(
                f"{source}: unsupported allocation owner kind {record.kind}"
            )
        if record.binding not in {"invoke", "drop"}:
            raise RuntimeError(
                f"{source}: unsupported allocation binding {record.binding}"
            )
        if record.kind == "drop" and record.binding != "drop":
            raise RuntimeError(f"{source}: Drop owner requires an exact drop binding")
        for label, value in (
            ("owner", record.owner_ast_hash),
            ("test", record.test_ast_hash),
        ):
            prefix, separator, digest = value.partition(":")
            if prefix != "sha256" or separator != ":" or len(digest) != 64:
                raise RuntimeError(f"{source}: malformed normalized {label} AST hash")
            try:
                int(digest, 16)
            except ValueError as error:
                raise RuntimeError(
                    f"{source}: malformed normalized {label} AST hash"
                ) from error
        return record

    def supported_on(self, platform: str) -> bool:
        if platform == "all":
            return self.platform == "all"
        return platform in self.required_platforms


@dataclass(frozen=True)
class AllocationEvidenceOutcome:
    owner_id: str
    platform: str
    terminal_result: str
    test: str
    selector: str | None


def allocation_evidence_outcomes(
    records: tuple[AllocationEvidenceRecord, ...],
    platform: str,
    source_to_bound: Mapping[str, str],
) -> tuple[AllocationEvidenceOutcome, ...]:
    """Terminalize only owners in the generated execution domain."""
    outcomes: list[AllocationEvidenceOutcome] = []
    for record in records:
        if not record.supported_on(platform):
            continue
        selector = source_to_bound.get(record.test)
        if selector is None:
            raise RuntimeError(
                "supported allocation evidence owner has no bound selector: "
                f"{record.owner_id} on {platform}"
            )
        outcomes.append(
            AllocationEvidenceOutcome(
                owner_id=record.owner_id,
                platform=platform,
                terminal_result="ExecutedPass",
                test=record.test,
                selector=selector,
            )
        )
    return tuple(outcomes)


def load_allocation_evidence_records(
    registry: Path | None = None,
) -> tuple[AllocationEvidenceRecord, ...]:
    if registry is None:
        registry = candidate_plan_path()
    plan = load_catalog(registry)
    raw_records = plan.get("allocation_evidence")
    if not isinstance(raw_records, list) or not raw_records:
        raise RuntimeError(f"{registry}: allocation evidence registry is empty")
    records = tuple(
        AllocationEvidenceRecord.from_catalog(cast(dict[str, object], row), registry)
        for row in cast(list[object], raw_records)
        if isinstance(row, dict)
    )
    if len(records) != len(cast(list[object], raw_records)):
        raise TypeError(f"{registry}: malformed allocation evidence record")
    domain_rows = plan.get("execution_domain_owners")
    if not isinstance(domain_rows, list):
        raise TypeError(f"{registry}: execution-domain owners are malformed")
    platforms = {
        platform
        for row in cast(list[object], domain_rows)
        if isinstance(row, dict)
        and cast(dict[str, object], row).get("execution_domain") == "authority-model"
        and cast(dict[str, object], row).get("ci_phase") == "allocation"
        for platform in _required_platforms(cast(dict[str, object], row), registry)
    }
    if not platforms:
        raise RuntimeError(f"{registry}: allocation execution domain is empty")
    for record in records:
        if not record.required_platforms <= platforms:
            raise RuntimeError(
                f"{registry}: allocation evidence escapes generated domain: "
                f"{record.owner_id}"
            )
        if record.platform != "all" and record.required_platforms != frozenset(
            {record.platform}
        ):
            raise RuntimeError(
                f"{registry}: allocation evidence platform projection differs from "
                f"its generated domain: {record.owner_id}"
            )
    _require_unique((record.owner_id for record in records), "owner IDs")
    # The Rust AST binder proves one marker per physical surface before emitting
    # this plan. Its unique semantic owner ID crosses the wire, not a second
    # source inventory. Local display names may repeat in distinct modules.
    return records


def _required_platforms(row: Mapping[str, object], source: Path) -> tuple[str, ...]:
    values = row.get("required_platforms")
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value for value in cast(list[object], values)
    ):
        raise TypeError(f"{source}: malformed execution-domain platforms")
    return tuple(cast(list[str], values))


def _require_unique(values: Iterable[str], label: str) -> None:
    counts = Counter(values)
    duplicates = sorted(value for value, count in counts.items() if count != 1)
    if duplicates:
        raise RuntimeError(f"duplicate allocation evidence {label}: {duplicates}")


def bind_allocation_evidence_tests(
    records: tuple[AllocationEvidenceRecord, ...],
    listing_output: str,
    platform: str = "all",
) -> tuple[str, ...]:
    """Bind every source test name to one exact executable selector."""
    listed_counts = listed_rust_test_counts(listing_output)
    listed = tuple(listed_counts)
    bound: list[str] = []
    supported = tuple(record for record in records if record.supported_on(platform))
    if not supported:
        raise RuntimeError(
            f"allocation evidence selected zero supported rows on {platform}"
        )
    for source_test in dict.fromkeys(record.test for record in supported):
        suffix = f"::{source_test}"
        candidates = tuple(
            test for test in listed if test == source_test or test.endswith(suffix)
        )
        if len(candidates) != 1 or listed_counts[candidates[0]] != 1:
            raise RuntimeError(
                "allocation evidence source test must bind one exact executable "
                f"selector: source={source_test!r}, candidates={candidates!r}"
            )
        bound.append(candidates[0])
    _require_unique(bound, "bound test identities")
    return tuple(bound)


def require_exact_allocation_evidence_execution(
    records: tuple[AllocationEvidenceRecord, ...],
    source_owner_ids: tuple[str, ...],
    listing_output: str,
    selected_tests: tuple[str, ...],
    execution_output: str | Mapping[str, str],
    platform: str = "all",
    outcomes: tuple[AllocationEvidenceOutcome, ...] | None = None,
) -> None:
    """Enforce discovered == source == registry == selected == executed."""
    if not records:
        raise RuntimeError("allocation evidence selected zero registry rows")
    registry_owner_ids = tuple(record.owner_id for record in records)
    _require_unique(registry_owner_ids, "registry owner IDs")
    _require_unique(source_owner_ids, "source owner IDs")
    if set(registry_owner_ids) != set(source_owner_ids):
        raise RuntimeError(
            "allocation source owners and generated registry differ: "
            f"missing={sorted(set(source_owner_ids) - set(registry_owner_ids))}, "
            f"decoy={sorted(set(registry_owner_ids) - set(source_owner_ids))}"
        )

    # One measured transaction may positively bind several structural owners.
    # Owner rows remain one-to-one with source owners, while the executable
    # selector set is the stable first-occurrence projection of those rows.
    registry_tests = bind_allocation_evidence_tests(records, listing_output, platform)
    _require_unique(selected_tests, "selected test identities")
    discovered_counts = listed_rust_test_counts(listing_output)
    duplicate_discovery = sorted(
        test for test in registry_tests if discovered_counts[test] != 1
    )
    if duplicate_discovery:
        raise RuntimeError(
            "allocation evidence discovered tests must occur exactly once: "
            f"{duplicate_discovery}"
        )
    if set(selected_tests) != set(registry_tests):
        raise RuntimeError(
            "allocation discovered, registry, and selected test sets differ"
        )
    if outcomes is not None:
        supported = tuple(record for record in records if record.supported_on(platform))
        supported_ids = {record.owner_id for record in supported}
        source_to_bound = dict(
            zip(
                dict.fromkeys(record.test for record in supported),
                registry_tests,
                strict=True,
            )
        )
        outcome_by_owner = {outcome.owner_id: outcome for outcome in outcomes}
        if (
            len(outcome_by_owner) != len(outcomes)
            or set(outcome_by_owner) != supported_ids
        ):
            raise RuntimeError(
                "allocation evidence outcomes must terminalize every selected owner exactly once"
            )
        for record in supported:
            outcome = outcome_by_owner[record.owner_id]
            if outcome.platform != platform or outcome.test != record.test:
                raise RuntimeError(
                    f"allocation evidence outcome identity mismatch for {record.owner_id}"
                )
            if (
                outcome.terminal_result != "ExecutedPass"
                or outcome.selector != source_to_bound[record.test]
            ):
                raise RuntimeError(
                    "selected allocation evidence must be an exact ExecutedPass: "
                    f"{record.owner_id}"
                )
    if isinstance(execution_output, str):
        require_executed_rust_tests(
            execution_output,
            selected_tests,
            "allocation evidence",
        )
        return
    execution_tests = set(execution_output)
    if execution_tests != set(selected_tests):
        raise RuntimeError(
            "allocation execution outputs and selected tests differ: "
            f"missing={sorted(set(selected_tests) - execution_tests)}, "
            f"extra={sorted(execution_tests - set(selected_tests))}"
        )
    for test in selected_tests:
        require_executed_rust_tests(
            execution_output[test],
            (test,),
            f"allocation evidence {test}",
        )
