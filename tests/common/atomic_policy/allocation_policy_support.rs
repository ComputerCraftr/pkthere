pub(in crate::common::atomic_policy) mod assertions {
    use crate::common::canonical_rust_index;

    pub fn assert_abandonment_drops_publish_only_fixed_evidence() {
        let index = canonical_rust_index::index();
        let repository = index.repository();
        pkthere_repository_policy::lifecycle_policy::check_abandonment(repository.rust())
            .unwrap_or_else(|violations| panic!("{}", violations.join("\n")));
    }

    pub fn assert_serving_hot_paths_do_not_allocate() {
        let index = canonical_rust_index::index();
        let repository = index.repository();
        pkthere_repository_policy::lifecycle_policy::check_serving_boundaries(repository.rust())
            .unwrap_or_else(|violations| panic!("{}", violations.join("\n")));
    }

    pub fn assert_allocation_evidence_registry_is_exact() {
        let index = canonical_rust_index::index();
        let repository = index.repository();
        pkthere_repository_policy::validate_candidate_plan(repository)
            .unwrap_or_else(|violations| panic!("{}", violations.join("\n")));
    }

    pub fn assert_lifecycle_apis_are_consuming_and_causally_sealed() {
        let index = canonical_rust_index::index();
        let repository = index.repository();
        pkthere_repository_policy::lifecycle_policy::check_lifecycle_surfaces(repository.rust())
            .unwrap_or_else(|violations| panic!("{}", violations.join("\n")));
        let mut packet_violations =
            pkthere_repository_policy::lifecycle_policy::cross_thread_lane_packet_violations(
                repository.rust(),
            );
        packet_violations.extend(
            pkthere_repository_policy::lifecycle_policy::packet_finality_surface_violations(
                repository.rust(),
            ),
        );
        assert!(
            packet_violations.is_empty(),
            "worker-to-control packet/payload/stats affinity or finality violations:\n{}",
            packet_violations.join("\n")
        );
    }
}
