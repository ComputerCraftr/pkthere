use super::{PolicyKind, assert_no_findings, relative, workspace_analysis};

pub fn assert_module_constants_are_grouped_at_the_top() {
    let analysis = workspace_analysis();
    let violations = analysis
        .parsed
        .iter()
        .flat_map(|(path, parsed)| {
            let relative = relative(&analysis.inventory.repo_root, path);
            parsed
                .displaced_module_constants
                .iter()
                .map(move |(line, scope)| {
                    format!(
                        "{relative}:{line}: module-level const/static in {scope} follows a runtime item"
                    )
                })
        })
        .collect::<Vec<_>>();
    assert!(
        violations.is_empty(),
        "Module-level constants and statics must be grouped after imports/module declarations and before runtime items:\n{}",
        violations.join("\n")
    );
}

pub fn assert_syntactic_direct_recursion_is_forbidden() {
    assert_no_findings(&[PolicyKind::SyntacticDirectRecursion]);
    let violations = super::function_graph_violations(
        workspace_analysis()
            .parsed
            .values()
            .flat_map(|parsed| parsed.functions.iter()),
    );
    assert!(
        violations.is_empty(),
        "Recursive or excessively deep function graphs are forbidden:\n{}",
        violations.join("\n")
    );
}

pub fn assert_live_v1_obligations_are_must_use() {
    let canonical = pkthere_repository_policy::semantic_ownership::must_use_obligation_violations(
        crate::common::canonical_rust_index::index().semantic(),
    );
    assert!(
        canonical.is_empty(),
        "Canonical obligation declaration failures:\n{}",
        canonical.join("\n")
    );
}

pub fn assert_endpoint_and_socket_authority_is_centralized() {
    assert_no_findings(&[PolicyKind::SocketLifecycleAuthority]);
}

pub fn assert_manager_version_authority_is_transactional() {
    assert_no_findings(&[PolicyKind::ManagerVersionAuthority]);
}

pub fn assert_stats_authority_is_coherent() {
    assert_no_findings(&[PolicyKind::CoherentStatsAuthority]);
}

pub fn assert_production_code_has_no_debug_only_assertions() {
    assert_no_findings(&[PolicyKind::ProductionDebugAssertion]);
}

pub fn assert_production_code_has_no_explicit_panic_surfaces() {
    assert_no_findings(&[PolicyKind::ProductionPanicSurface]);
}

pub fn assert_failure_containment_is_fail_closed() {
    assert_no_findings(&[PolicyKind::FailureContainmentAuthority]);
}
