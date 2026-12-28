pub(super) mod atomic_policy;
pub(super) mod canonical_rust_index;
pub(super) mod evidence_registry {
    use crate::common::canonical_rust_index::index;
    pub(crate) use pkthere_repository_policy::{AuthorityEvidenceRecord, EvidenceClass};

    pub(crate) fn source_records() -> Vec<AuthorityEvidenceRecord> {
        pkthere_repository_policy::authority_evidence_records(index().semantic()).unwrap_or_else(
            |violations| panic!("authority evidence violations:\n{}", violations.join("\n")),
        )
    }

    pub(crate) fn assert_source_bound_authority_evidence() {
        assert!(
            !source_records().is_empty(),
            "authority evidence selected no source owners"
        );
    }

    pub(crate) fn assert_miri_source_bound() {
        let records = pkthere_repository_policy::miri_evidence_records(index().semantic())
            .unwrap_or_else(|violations| {
                panic!("Miri source ownership:\n{}", violations.join("\n"))
            });
        assert!(!records.is_empty(), "Miri selected no source owners");
    }
}
pub(super) mod path_naming_policy;
pub(super) mod policy;
pub(super) mod rust_semantics;
#[cfg(test)]
mod rust_semantics_tests;
pub(super) mod source_layout_policy {
    use crate::common::canonical_rust_index::index;
    use std::path::PathBuf;

    pub(super) use pkthere_repository_policy::CandidateSourceKind;

    pub(super) fn assert_repository_valid() {
        let index = index();
        let repository = index.repository();
        pkthere_repository_policy::require_source_universe_parity(
            repository.candidate(),
            repository.rust(),
        )
        .unwrap_or_else(|violations| panic_violations("source universe parity", &violations));
        pkthere_repository_policy::evaluate_complete(
            repository,
            pkthere_repository_policy::LayoutConfig::default(),
        )
        .assert_clean();
    }

    pub(crate) fn assert_engine_fixtures() {
        assert_repository_valid();
    }

    pub(super) fn governed_source_paths(kind: Option<CandidateSourceKind>) -> Vec<PathBuf> {
        index()
            .repository()
            .candidate()
            .sources()
            .iter()
            .filter(|source| kind.is_none_or(|expected| source.kind() == expected))
            .map(|source| source.relative().to_path_buf())
            .collect()
    }

    pub(super) fn tracked_repository_paths() -> Vec<PathBuf> {
        index()
            .repository()
            .candidate()
            .entries()
            .iter()
            .map(|entry| entry.relative().to_path_buf())
            .collect()
    }

    fn panic_violations(
        label: &str,
        violations: &[pkthere_repository_policy::InventoryViolation],
    ) -> ! {
        panic!(
            "{label} violations:\n{}",
            violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        )
    }
}
