mod common;

use common::{atomic_policy, path_naming_policy, policy, source_layout_policy};

#[test]
fn abandonment_drops_publish_only_fixed_preallocated_evidence() {
    atomic_policy::assert_abandonment_drops_publish_only_fixed_evidence();
}

#[test]
fn serving_hot_paths_do_not_allocate_or_initialize_lazily() {
    atomic_policy::assert_serving_hot_paths_do_not_allocate();
}

#[test]
fn allocation_evidence_registry_is_structurally_exact() {
    atomic_policy::assert_allocation_evidence_registry_is_exact();
}

#[test]
fn lifecycle_apis_are_consuming_and_causally_sealed() {
    atomic_policy::assert_lifecycle_apis_are_consuming_and_causally_sealed();
}

#[test]
fn production_unsafe_surface_inventory_is_exact() {
    atomic_policy::assert_production_unsafe_surface_inventory_is_exact();
}

#[test]
fn generated_semantic_ownership_index_is_complete() {
    atomic_policy::assert_generated_semantic_ownership_index_is_complete();
}

#[test]
fn production_rust_items_have_bounded_complexity() {
    policy::assert_rust_items_have_bounded_complexity();
}

#[test]
fn tests_do_not_silently_return_before_executing() {
    policy::assert_tests_do_not_return_without_running();
}

#[test]
fn source_layout_policy_engine_is_self_consistent() {
    source_layout_policy::assert_engine_fixtures();
}

#[test]
fn canonical_rust_inventory_is_exhaustive_and_cargo_owned() {
    common::canonical_rust_index::assert_cargo_inventory_is_exhaustive();
}

#[test]
#[doc = "pkthere-release|canonical-repository-layout-policy|REPOSITORY-STRUCTURE-001|structural-policy|pkthere|--test|policy|policy-test|quality-structural|false|native-base|native|canonical_repository_layout_and_import_policy_is_clean|-"]
fn canonical_repository_layout_and_import_policy_is_clean() {
    common::canonical_rust_index::assert_repository_layout_is_clean();
}

#[test]
fn internal_source_paths_use_snake_case() {
    path_naming_policy::assert_source_paths_follow_naming_policy();
}

#[test]
fn tests_do_not_depend_on_ipv4_loopback_aliases() {
    policy::assert_tests_do_not_use_loopback_aliases();
}

#[test]
fn rust_sources_use_platform_temporary_directories() {
    policy::assert_rust_sources_use_platform_temporary_directories();
}

#[test]
fn module_constants_are_grouped_at_the_top() {
    policy::assert_module_constants_are_grouped_at_the_top();
}

#[test]
fn recursive_and_overdeep_function_graphs_are_forbidden() {
    policy::assert_syntactic_direct_recursion_is_forbidden();
}

#[test]
fn strict_lint_suppressions_are_forbidden() {
    policy::assert_strict_lint_suppressions_are_forbidden();
}

#[test]
fn implicit_result_discards_are_forbidden() {
    policy::assert_implicit_result_discards_are_forbidden();
}

#[test]
fn underscore_api_parameters_are_forbidden() {
    policy::assert_underscore_api_parameters_are_forbidden();
}

#[test]
fn error_payloads_are_not_hidden_by_underscore_bindings() {
    policy::assert_error_payloads_are_not_hidden_by_underscore_bindings();
}

#[test]
fn large_api_outcomes_use_named_tokens() {
    policy::assert_large_api_outcomes_use_named_tokens();
}

#[test]
fn reply_sequences_are_bound_to_admitted_packets() {
    policy::assert_reply_sequences_are_bound_to_admitted_packets();
}

#[test]
fn live_and_consuming_v1_obligations_are_must_use() {
    policy::assert_live_v1_obligations_are_must_use();
}

#[test]
fn no_wildcard_imports_in_project_rust_sources() {
    policy::assert_no_wildcard_imports_in_project_rust_sources();
}

#[test]
fn no_duplicate_function_logic_in_workspace() {
    policy::assert_no_duplicate_function_logic_in_workspace();
}

#[test]
fn rust_source_semantic_policies_are_ast_backed() {
    policy::assert_rust_source_semantic_policies_are_ast_backed();
}

#[test]
fn portable_build_configuration_is_structurally_valid() {
    policy::assert_portable_build_configuration();
}

#[test]
fn endpoint_and_socket_authority_is_centralized() {
    policy::assert_endpoint_and_socket_authority_is_centralized();
}

#[test]
fn manager_version_authority_is_transactional() {
    policy::assert_manager_version_authority_is_transactional();
}

#[test]
fn stats_authority_is_coherent() {
    policy::assert_stats_authority_is_coherent();
}

#[test]
fn production_invariants_do_not_disappear_in_release_builds() {
    policy::assert_production_code_has_no_debug_only_assertions();
}

#[test]
fn production_runtime_has_no_explicit_panic_surfaces() {
    policy::assert_production_code_has_no_explicit_panic_surfaces();
}

#[test]
fn failure_containment_paths_are_structurally_fail_closed() {
    policy::assert_failure_containment_is_fail_closed();
}

#[test]
#[doc = "pkthere-release|interior-mutability-inventory-policy|INTERIOR-MUTABILITY-INVENTORY-001|structural-policy|pkthere|--test|policy|policy-test|quality-structural|false|native-base|native|interior_mutability_authorities_are_registered|-"]
fn interior_mutability_authorities_are_registered() {
    policy::assert_interior_mutability_authorities_are_registered();
}

#[test]
fn production_protocols_use_explicit_publication_ordering() {
    policy::assert_production_protocols_use_explicit_publication_ordering();
}

#[test]
#[doc = "pkthere-release|test-state-authority-policy|TEST-STATE-AUTHORITY-001|structural-policy|pkthere|--test|policy|policy-test|quality-structural|false|native-base|native|production_types_have_no_mutable_test_only_authority|-"]
fn production_types_have_no_mutable_test_only_authority() {
    policy::assert_production_types_have_no_mutable_test_only_authority();
}

#[test]
#[doc = "pkthere-release|synchronization-authority-policy|DIAGNOSTIC-CATALOG-001|structural-policy|pkthere|--test|policy|policy-test|quality-structural|false|native-base|native|synchronization_authorities_have_complete_runtime_contracts|-"]
fn synchronization_authorities_have_complete_runtime_contracts() {
    atomic_policy::assert_synchronization_authority_catalog_is_complete();
}

#[test]
fn stable_forwarding_requires_directional_non_writer_permits() {
    atomic_policy::assert_stable_forwarding_requires_directional_permits();
}

#[test]
fn test_harness_lifecycle_boundaries_have_semantic_owners() {
    policy::assert_test_harness_lifecycle_boundaries();
}

#[test]
fn native_ci_uses_shared_raw_capability_and_test_runners() {
    policy::assert_ci_workflow_has_executable_semantics();
}

#[test]
fn release_evidence_tests_execute_required_production_semantics() {
    policy::assert_release_evidence_tests_execute_required_semantics();
}

#[test]
#[doc = "pkthere-release|authority-evidence-registry-policy|TEST-AUTH-001|structural-policy|pkthere|--test|policy|policy-test|quality-structural|false|native-base|native|authority_evidence_registry_is_source_bound|-"]
fn authority_evidence_registry_is_source_bound() {
    common::evidence_registry::assert_source_bound_authority_evidence();
}

#[test]
fn miri_evidence_registry_is_source_bound() {
    common::evidence_registry::assert_miri_source_bound();
}
