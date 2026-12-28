pub(crate) mod unsafe_surface {
    use crate::common::canonical_rust_index::index;

    pub(in crate::common::atomic_policy) fn assert_inventory_is_complete() {
        let index = index();
        let repository = index.repository();
        pkthere_repository_policy::unsafe_surface::assert_inventory_is_complete(
            repository.root(),
            repository.rust(),
        );
    }
}
pub(in crate::common::atomic_policy) mod api_v1 {
    pub(in crate::common::atomic_policy) fn assert_v1_api_boundary_is_frozen(
        index: &pkthere_repository_policy::RustSemanticIndex,
    ) {
        let violations = pkthere_repository_policy::v1_api_boundary_violations(index);
        assert!(violations.is_empty(), "{}", violations.join("\n"));
    }
}
pub(in crate::common::atomic_policy) mod output_sink {
    pub(in crate::common::atomic_policy) fn audit_output_sink_ownership(
        index: &pkthere_repository_policy::RustSemanticIndex,
    ) -> Vec<String> {
        pkthere_repository_policy::output_sink_violations(index)
    }
}
pub(in crate::common::atomic_policy) mod retired_runtime_mechanisms {
    pub(in crate::common::atomic_policy) fn assert_absent(
        repository: &pkthere_repository_policy::RepositorySemanticIndex,
    ) {
        let violations =
            pkthere_repository_policy::retired_runtime_mechanism_violations(repository);
        assert!(violations.is_empty(), "{}", violations.join("\n"));
    }
}
pub(in crate::common::atomic_policy) mod raw_reference_escape {
    pub(in crate::common::atomic_policy) fn assert_no_raw_reference_ownership_escape(
        index: &pkthere_repository_policy::RustSemanticIndex,
    ) {
        let violations = pkthere_repository_policy::raw_reference_escape_violations(index);
        assert!(violations.is_empty(), "{}", violations.join("\n"));
    }
}
pub(in crate::common::atomic_policy) mod policy_sources {
    use crate::common::canonical_rust_index::index;

    pub(in crate::common::atomic_policy) fn production_rust_sources() -> Vec<std::path::PathBuf> {
        index()
            .entries()
            .iter()
            .filter(|source| source.is_production())
            .map(|source| source.absolute().to_path_buf())
            .collect()
    }
}
