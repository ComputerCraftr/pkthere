use crate::common::{
    canonical_rust_index, evidence_registry, rust_semantics, source_layout_policy,
};
use pkthere_repository_policy::{EvidenceExecutionSpec, evidence_execution_violations};
use std::collections::BTreeMap;
use std::path::PathBuf;
#[cfg(test)]
mod audit_authority_policy_tests;
mod finding_assertions;
#[cfg(test)]
mod graph_policy_tests;
mod inventory;
mod policy_types;
mod portable_policy;
#[cfg(test)]
mod socket_reality_policy_tests;
mod structural_assertions;
mod workflow_policy;
#[cfg(test)]
mod workflow_policy_tests;
use inventory::{
    parse_file, policy_findings, read, relative, repo_root, source_line, workspace_analysis,
};
use pkthere_repository_policy::function_logic::{
    FunctionRecord, canonical_function_body, collect_function_records, duplicate_logic_violations,
    function_graph_violations,
};
use pkthere_repository_policy::rust_semantics::{
    LiteralPolicyKind, SeqCstOperationKind, api_contract_facts, explicit_discard_sites,
    literal_policy_sites, panic_surface_sites, production_seq_cst_atomic_calls,
    unused_api_parameter_sites,
};
use policy_types::{PolicyFinding, PolicyKind};
#[derive(Debug)]
struct ParsedSource {
    findings: Vec<PolicyFinding>,
    functions: Vec<FunctionRecord>,
    displaced_module_constants: Vec<(usize, String)>,
}

#[derive(Debug)]
struct WorkspaceInventory {
    repo_root: PathBuf,
    manifests: Vec<PathBuf>,
    has_custom_build_target: bool,
}

#[derive(Debug)]
struct WorkspaceAnalysis {
    inventory: WorkspaceInventory,
    parsed: BTreeMap<PathBuf, ParsedSource>,
}

pub fn assert_rust_items_have_bounded_complexity() {
    source_layout_policy::assert_repository_valid();
}

pub fn assert_ci_workflow_has_executable_semantics() {
    workflow_policy::assert_ci_workflow_has_executable_semantics();
}

pub fn assert_release_evidence_tests_execute_required_semantics() {
    let records = evidence_registry::source_records();
    assert!(
        !records.is_empty(),
        "authority evidence selected no source owners"
    );
    let specs = records
        .iter()
        .map(|record| EvidenceExecutionSpec {
            source: record.source(),
            selector: record.selector(),
            scheduler: record.scheduler(),
            negative_control: record.class() == evidence_registry::EvidenceClass::NegativeControl,
        })
        .collect::<Vec<_>>();
    let violations =
        evidence_execution_violations(canonical_rust_index::index().semantic(), &specs);
    assert!(
        violations.is_empty(),
        "release evidence execution semantics are incomplete:\n{}",
        violations.join("\n")
    );
}

pub fn assert_tests_do_not_return_without_running() {
    let violations = pkthere_repository_policy::test_execution_violations(
        canonical_rust_index::index().semantic(),
    );
    assert!(
        violations.is_empty(),
        "tests cannot replace execution with early returns or permission-denied loop skips; runner-owned capability cases require separate typed reality evidence:\n{}",
        violations.join("\n")
    );
}

pub(super) fn repository_root() -> PathBuf {
    repo_root()
}

pub fn assert_test_harness_lifecycle_boundaries() {
    let violations = pkthere_repository_policy::harness_lifecycle_violations(
        canonical_rust_index::index().semantic(),
    );
    assert!(
        violations.is_empty(),
        "Test harness lifecycle boundaries were bypassed:\n{}",
        violations.join("\n")
    );
}

fn map_general_policy_finding(
    finding: pkthere_repository_policy::GeneralPolicyFinding,
) -> PolicyFinding {
    PolicyFinding {
        kind: match finding.kind {
            pkthere_repository_policy::GeneralPolicyKind::SyntacticDirectRecursion => {
                PolicyKind::SyntacticDirectRecursion
            }
            pkthere_repository_policy::GeneralPolicyKind::SocketLifecycleAuthority => {
                PolicyKind::SocketLifecycleAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::ManagerVersionAuthority => {
                PolicyKind::ManagerVersionAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::CoherentStatsAuthority => {
                PolicyKind::CoherentStatsAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::ProductionDebugAssertion => {
                PolicyKind::ProductionDebugAssertion
            }
            pkthere_repository_policy::GeneralPolicyKind::FailureContainmentAuthority => {
                PolicyKind::FailureContainmentAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::InteriorMutabilityAuthority => {
                PolicyKind::InteriorMutabilityAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::TestStateAuthority => {
                PolicyKind::TestStateAuthority
            }
            pkthere_repository_policy::GeneralPolicyKind::ReplySequenceProvenance => {
                PolicyKind::ReplySequenceProvenance
            }
        },
        path: finding.path,
        line: finding.line,
        item: finding.item,
        cfg_domain: finding.cfg_domain,
        detail: finding.detail,
    }
}

pub fn assert_tests_do_not_use_loopback_aliases() {
    assert_no_findings(&[PolicyKind::LoopbackAlias]);
}

pub fn assert_rust_sources_use_platform_temporary_directories() {
    assert_no_findings(&[PolicyKind::HardcodedTemporaryRoot]);
}

pub use structural_assertions::{
    assert_endpoint_and_socket_authority_is_centralized, assert_failure_containment_is_fail_closed,
    assert_live_v1_obligations_are_must_use, assert_manager_version_authority_is_transactional,
    assert_module_constants_are_grouped_at_the_top,
    assert_production_code_has_no_debug_only_assertions,
    assert_production_code_has_no_explicit_panic_surfaces, assert_stats_authority_is_coherent,
    assert_syntactic_direct_recursion_is_forbidden,
};
pub fn assert_production_protocols_use_explicit_publication_ordering() {
    assert_no_findings(&[PolicyKind::SequentiallyConsistentProtocol]);
}
pub fn assert_strict_lint_suppressions_are_forbidden() {
    assert_no_findings(&[PolicyKind::StrictLintSuppression]);
}
pub fn assert_implicit_result_discards_are_forbidden() {
    assert_no_findings(&[PolicyKind::ExplicitDiscard]);
}
pub fn assert_underscore_api_parameters_are_forbidden() {
    assert_no_findings(&[PolicyKind::UnusedParameter]);
}
pub fn assert_error_payloads_are_not_hidden_by_underscore_bindings() {
    assert_no_findings(&[PolicyKind::IgnoredErrorBinding]);
}
pub fn assert_large_api_outcomes_use_named_tokens() {
    assert_no_findings(&[PolicyKind::AnonymousLargeOutcome]);
}
pub fn assert_reply_sequences_are_bound_to_admitted_packets() {
    assert_no_findings(&[PolicyKind::ReplySequenceProvenance]);
}
pub fn assert_no_wildcard_imports_in_project_rust_sources() {
    assert_no_findings(&[PolicyKind::WildcardImport]);
}
pub fn assert_interior_mutability_authorities_are_registered() {
    assert_no_findings(&[PolicyKind::InteriorMutabilityAuthority]);
}
pub fn assert_production_types_have_no_mutable_test_only_authority() {
    assert_no_findings(&[PolicyKind::TestStateAuthority]);
}

pub fn assert_no_duplicate_function_logic_in_workspace() {
    let violations = duplicate_logic_violations(
        workspace_analysis()
            .parsed
            .values()
            .flat_map(|parsed| parsed.functions.iter()),
    );
    assert!(
        violations.is_empty(),
        "AST-normalized function logic is duplicated:\n{}",
        violations.join("\n")
    );
}

pub fn assert_rust_source_semantic_policies_are_ast_backed() {
    let index = canonical_rust_index::index();
    let parsed = index
        .entries()
        .iter()
        .map(|source| (source.relative(), source.syntax()))
        .collect::<Vec<_>>();
    let mut source_readers = std::collections::BTreeSet::new();
    loop {
        let mut changed = false;
        for (_, syntax) in &parsed {
            for reader in rust_semantics::source_text_reader_functions(syntax, &source_readers) {
                changed |= source_readers.insert(reader);
            }
        }
        if !changed {
            break;
        }
    }
    let violations = parsed
        .iter()
        .filter_map(|(source, syntax)| {
            let scans = rust_semantics::raw_rust_source_semantic_scans_with_readers(
                syntax,
                &source_readers,
            );
            (!scans.is_empty()).then(|| format!("{}: {}", source.display(), scans.join(", ")))
        })
        .collect::<Vec<_>>();
    assert!(
        violations.is_empty(),
        "Rust source semantics must be derived from parsed ASTs, not raw text:\n{}",
        violations.join("\n")
    );
}

pub fn assert_portable_build_configuration() {
    portable_policy::assert_configuration(&workspace_analysis().inventory);
}

fn analyze_rust_source(path: &str, source: &str) -> ParsedSource {
    let production_source = (path.starts_with("src/") || path.starts_with("crates/"))
        && !path.contains("/tests/")
        && !path.ends_with("/tests.rs")
        && !path.ends_with("/test_support.rs")
        && !path.ends_with("_tests.rs");
    analyze_classified_rust_source(path, source, production_source)
}

fn analyze_classified_rust_source(
    path: &str,
    source: &str,
    production_source: bool,
) -> ParsedSource {
    let file = parse_file(path, source);
    analyze_classified_rust_syntax(path, &file, production_source)
}

fn analyze_classified_rust_syntax(
    path: &str,
    file: &syn::File,
    production_source: bool,
) -> ParsedSource {
    let mut displaced_module_constants = Vec::new();
    finding_assertions::collect_displaced_constants(
        &file.items,
        "crate",
        &mut displaced_module_constants,
    );
    let mut findings =
        pkthere_repository_policy::general_policy_findings(path, file, production_source)
            .into_iter()
            .map(map_general_policy_finding)
            .collect::<Vec<_>>();
    findings.extend(
        rust_semantics::strict_lint_suppression_sites(file)
            .into_iter()
            .map(|(line, detail)| PolicyFinding {
                kind: PolicyKind::StrictLintSuppression,
                path: path.to_owned(),
                line,
                item: "attribute".to_owned(),
                cfg_domain: String::new(),
                detail,
            }),
    );
    findings.extend(
        rust_semantics::wildcard_import_sites(file)
            .into_iter()
            .map(|line| PolicyFinding {
                kind: PolicyKind::WildcardImport,
                path: path.to_owned(),
                line,
                item: "use declaration".to_owned(),
                cfg_domain: String::new(),
                detail: "import exact names instead".to_owned(),
            }),
    );
    findings.extend(
        panic_surface_sites(file, production_source)
            .into_iter()
            .map(|site| PolicyFinding {
                kind: PolicyKind::ProductionPanicSurface,
                path: path.to_owned(),
                line: site.line,
                item: site.item,
                cfg_domain: String::new(),
                detail: site.detail,
            }),
    );
    findings.extend(
        production_seq_cst_atomic_calls(file, production_source)
            .into_iter()
            .map(|call| PolicyFinding {
                kind: PolicyKind::SequentiallyConsistentProtocol,
                path: path.to_owned(),
                line: call.line,
                item: match call.kind {
                    SeqCstOperationKind::AtomicAccess => "atomic ordering",
                    SeqCstOperationKind::Fence => "cross-atomic fence",
                }
                .to_owned(),
                cfg_domain: String::new(),
                detail: match call.kind {
                    SeqCstOperationKind::AtomicAccess => "use explicit Acquire observation, Release publication, and AcqRel CAS ownership",
                    SeqCstOperationKind::Fence => "positive production protocols must not depend on cross-atomic sequential consistency",
                }
                .to_owned(),
            }),
    );
    let api_facts = api_contract_facts(file);
    findings.extend(
        api_facts
            .anonymous_outcomes
            .iter()
            .map(|site| PolicyFinding {
                kind: PolicyKind::AnonymousLargeOutcome,
                path: path.to_owned(),
                line: site.line,
                item: site.item.clone(),
                cfg_domain: String::new(),
                detail: if site.alias {
                    format!(
                        "type alias hides an anonymous {}-field tuple; define a named sealed outcome",
                        site.width
                    )
                } else {
                    format!(
                        "Result/Option carries an anonymous {}-field tuple; return a named sealed outcome",
                        site.width
                    )
                },
            }),
    );
    findings.extend(
        api_facts
            .ignored_error_bindings
            .iter()
            .map(|site| PolicyFinding {
                kind: PolicyKind::IgnoredErrorBinding,
                path: path.to_owned(),
                line: site.line,
                item: site.binding.clone(),
                cfg_domain: String::new(),
                detail: "use a wildcard for deliberate payload discard or bind and terminally process the returned error/resource".to_owned(),
            }),
    );
    findings.extend(literal_policy_sites(file).into_iter().map(|site| {
        let (kind, detail) = match site.kind {
            LiteralPolicyKind::HardcodedTemporaryRoot => (
                PolicyKind::HardcodedTemporaryRoot,
                "use std::env::temp_dir() and PathBuf composition".to_owned(),
            ),
            LiteralPolicyKind::LoopbackAlias => (
                PolicyKind::LoopbackAlias,
                format!("use localhost or ::1 instead of {}", site.literal),
            ),
        };
        PolicyFinding {
            kind,
            path: path.to_owned(),
            line: site.line,
            item: "string literal".to_owned(),
            cfg_domain: String::new(),
            detail,
        }
    }));
    findings.extend(explicit_discard_sites(file).into_iter().map(|line| PolicyFinding {
            kind: PolicyKind::ExplicitDiscard,
            path: path.to_owned(),
            line,
            item: "discard binding".to_owned(),
            cfg_domain: String::new(),
            detail: "replace `let _ =` with an exact terminal action, error check, assertion, or explicit observational discard".to_owned(),
        }));
    findings.extend(
        unused_api_parameter_sites(file)
            .into_iter()
            .map(|site| PolicyFinding {
                kind: PolicyKind::UnusedParameter,
                path: path.to_owned(),
                line: site.line,
                item: site.function,
                cfg_domain: String::new(),
                detail: format!(
                    "parameter {} must be removed or given an exact API role",
                    site.parameter
                ),
            }),
    );
    let functions = collect_function_records(path, file, !production_source);
    ParsedSource {
        findings,
        functions,
        displaced_module_constants,
    }
}

fn assert_no_findings(kinds: &[PolicyKind]) {
    finding_assertions::assert_none(kinds);
}

#[cfg(test)]
mod tests;
