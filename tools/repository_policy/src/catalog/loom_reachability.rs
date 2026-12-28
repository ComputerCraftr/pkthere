use super::EvidenceRow;
use crate::RustSemanticIndex;
use crate::function_logic::{
    CanonicalFunctionInput, ExternalCallbackContracts, FunctionRecord, canonical_source_contexts,
    excluded_from_loom, proven_function_call_graph_in_modules_with_callbacks,
    qualified_function_name,
};
#[cfg(test)]
use crate::function_logic::{
    collect_function_records, module_scope_for_path, proven_function_call_graph_with_callbacks,
};
use crate::inventory::{CargoTargetIdentity, RustModuleContext};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn exact_weakened_candidates<'a>(
    rows: &'a [EvidenceRow],
    production: &'a EvidenceRow,
) -> impl Iterator<Item = &'a EvidenceRow> {
    rows.iter().filter(|candidate| {
        candidate.scheduler == "loom"
            && candidate.evidence_class == "negative-control"
            && candidate.invariant_id == production.invariant_id
    })
}

pub(super) struct ProductionReachabilityIndex {
    graph: BTreeMap<String, BTreeSet<String>>,
    entries: Vec<ReachabilityEntry>,
    production: BTreeSet<String>,
    pub(super) functions: Vec<FunctionRecord>,
    pub(super) declaration_contexts: BTreeMap<String, Vec<RustModuleContext>>,
}

struct ReachabilityEntry {
    identity: String,
    source: String,
    is_test: bool,
    selectors: BTreeSet<String>,
    target: Option<CargoTargetIdentity>,
}

impl ReachabilityEntry {
    fn matches(&self, row: &EvidenceRow) -> bool {
        self.is_test
            && self.source == row.source
            && self.selectors.contains(&row.test_name)
            && self.target.as_ref().is_none_or(|target| {
                target.package == row.package
                    && row
                        .target_name
                        .as_ref()
                        .is_none_or(|name| name == &target.name)
                    && row
                        .target_flag
                        .strip_prefix("--")
                        .is_some_and(|kind| target.kinds.contains(kind))
            })
    }
}

impl ProductionReachabilityIndex {
    pub(super) fn new(index: &RustSemanticIndex) -> Self {
        let contexts = canonical_source_contexts(index);
        let mut contexts_by_source = BTreeMap::<String, Vec<_>>::new();
        for scope in &contexts {
            contexts_by_source
                .entry(scope.source.relative().to_string_lossy().into_owned())
                .or_default()
                .push(scope);
        }
        let mut input = CanonicalFunctionInput::new(index);
        input
            .functions
            .retain(|function| !excluded_from_loom(&function.context_attributes));
        for function in &mut input.functions {
            function.calls = function.execution_calls.clone();
        }
        let graph = proven_function_call_graph_in_modules_with_callbacks(
            &input.functions.iter().collect::<Vec<_>>(),
            &input
                .modules
                .iter()
                .map(|(module, syntax)| (module.clone(), syntax))
                .collect::<Vec<_>>(),
            contexts.iter().map(|scope| scope.target.clone()).collect(),
            &ExternalCallbackContracts::from_index(index),
        );
        let mut entries = Vec::new();
        let mut declaration_contexts = BTreeMap::<String, Vec<RustModuleContext>>::new();
        for function in &input.functions {
            let identity = qualified_function_name(function);
            for scope in contexts_by_source
                .get(&function.path)
                .into_iter()
                .flatten()
                .filter(|scope| {
                    function.module
                        == std::iter::once(scope.module.as_str())
                            .chain(function.local_module.iter().map(String::as_str))
                            .collect::<Vec<_>>()
                            .join("::")
                })
            {
                declaration_contexts
                    .entry(identity.clone())
                    .or_default()
                    .push(scope.context.clone());
                let selectors = identity
                    .strip_prefix(&format!("{}::", scope.module))
                    .and_then(|local| {
                        crate::loom_evidence::target_test_identity(
                            scope.source,
                            &scope.context.target,
                            local,
                        )
                    })
                    .into_iter()
                    .collect();
                entries.push(ReachabilityEntry {
                    identity: identity.clone(),
                    source: function.path.clone(),
                    is_test: function.is_test,
                    selectors,
                    target: Some(scope.context.target.clone()),
                });
            }
        }
        let production = input
            .functions
            .iter()
            .filter(|function| !function.is_test)
            .map(qualified_function_name)
            .collect();
        Self {
            graph,
            entries,
            production,
            functions: input.functions,
            declaration_contexts,
        }
    }

    #[cfg(test)]
    fn from_physical_index(index: &RustSemanticIndex) -> Self {
        let production_paths = index
            .sources()
            .iter()
            .filter(|source| source.is_production())
            .map(|source| source.relative().to_string_lossy().into_owned())
            .collect();
        let sources = index
            .sources()
            .iter()
            .map(|source| {
                (
                    source.relative().to_string_lossy().into_owned(),
                    source.syntax(),
                )
            })
            .collect::<Vec<_>>();
        let selector_roots = index
            .sources()
            .iter()
            .map(|source| {
                let roots = source
                    .owners()
                    .iter()
                    .filter_map(|owner| owner.source.strip_prefix(index.root()).ok())
                    .map(|root| module_scope_for_path(&root.to_string_lossy()))
                    .collect();
                (source.relative().to_string_lossy().into_owned(), roots)
            })
            .collect();
        let mut result = Self::from_sources(
            &sources,
            &production_paths,
            &selector_roots,
            &ExternalCallbackContracts::from_index(index),
        );
        // Call-graph identities and libtest selectors are different domains.
        // Selector prefixes come from actual Cargo module traversal, including
        // inline modules at a root whose filename is not a Rust namespace.
        for entry in &mut result.entries {
            let Some(source) = index.source(std::path::Path::new(&entry.source)) else {
                entry.selectors.clear();
                continue;
            };
            let source_scope = module_scope_for_path(&entry.source);
            let Some(local) = entry.identity.strip_prefix(&format!("{source_scope}::")) else {
                entry.selectors.clear();
                continue;
            };
            entry.selectors = source
                .owners()
                .iter()
                .filter_map(|owner| {
                    crate::loom_evidence::target_test_identity(source, owner, local)
                })
                .collect();
        }
        result.declaration_contexts = result
            .functions
            .iter()
            .map(|function| {
                (
                    qualified_function_name(function),
                    index
                        .source(std::path::Path::new(&function.path))
                        .map(|source| source.module_contexts().to_vec())
                        .unwrap_or_default(),
                )
            })
            .collect();
        result
    }

    #[cfg(test)]
    pub(super) fn from_sources(
        sources: &[(String, &syn::File)],
        production_paths: &BTreeSet<String>,
        selector_roots: &BTreeMap<String, BTreeSet<String>>,
        callbacks: &ExternalCallbackContracts,
    ) -> Self {
        let functions = sources
            .iter()
            .flat_map(|(path, syntax)| {
                collect_function_records(path, syntax, !production_paths.contains(path))
            })
            .filter(|function| !excluded_from_loom(&function.context_attributes))
            .map(|mut function| {
                // A declaration inside an uncalled closure/future or a disabled
                // branch is not actual production-core execution evidence.
                function.calls = function.execution_calls.clone();
                function
            })
            .collect::<Vec<_>>();
        let graph = proven_function_call_graph_with_callbacks(
            &functions.iter().collect::<Vec<_>>(),
            sources,
            callbacks,
        );
        let entries = functions
            .iter()
            .map(|function| {
                let identity = qualified_function_name(function);
                let selectors = selector_roots
                    .get(&function.path)
                    .into_iter()
                    .flatten()
                    .filter_map(|root| {
                        identity
                            .strip_prefix(&format!("{root}::"))
                            .map(str::to_owned)
                    })
                    .collect();
                ReachabilityEntry {
                    identity,
                    source: function.path.clone(),
                    is_test: function.is_test,
                    selectors,
                    target: None,
                }
            })
            .collect::<Vec<_>>();
        let production = entries
            .iter()
            .filter(|entry| !entry.is_test && production_paths.contains(&entry.source))
            .map(|entry| entry.identity.clone())
            .collect();
        Self {
            graph,
            entries,
            production,
            functions,
            declaration_contexts: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn record_reaches_production(&self, row: &EvidenceRow) -> bool {
        self.reached_identities(row)
            .iter()
            .any(|identity| self.production.contains(identity))
    }

    pub(super) fn is_production(&self, identity: &str) -> bool {
        self.production.contains(identity)
    }

    pub(super) fn entry_function(&self, row: &EvidenceRow) -> Option<&FunctionRecord> {
        let entries = self
            .entries
            .iter()
            .filter(|entry| entry.matches(row))
            .collect::<Vec<_>>();
        let [entry] = entries.as_slice() else {
            return None;
        };
        let functions = self
            .functions
            .iter()
            .filter(|function| qualified_function_name(function) == entry.identity)
            .collect::<Vec<_>>();
        match functions.as_slice() {
            [function] => Some(function),
            _ => None,
        }
    }

    pub(super) fn reached_identities(&self, row: &EvidenceRow) -> BTreeSet<String> {
        let entries = self
            .entries
            .iter()
            .filter(|entry| entry.matches(row))
            .map(|entry| entry.identity.clone())
            .collect::<BTreeSet<_>>();
        if entries.len() != 1 {
            return BTreeSet::new();
        }
        let mut pending = entries.iter().cloned().collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        while let Some(identity) = pending.pop() {
            if !visited.insert(identity.clone()) {
                continue;
            }
            pending.extend(self.graph.get(&identity).into_iter().flatten().cloned());
        }
        visited.retain(|identity| !entries.contains(identity));
        visited
    }
}

#[cfg(test)]
mod tests {
    use super::{ProductionReachabilityIndex, exact_weakened_candidates};
    use crate::catalog::{EvidenceRow, loom_bounds};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn current_tree_loom_models_have_source_bound_production_cores() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let index = crate::load(&root).expect("load canonical candidate Rust inventory");
        let violations = crate::loom_repository_policy_violations(&index);
        assert!(
            violations.is_empty(),
            "canonical Loom evidence violations:\n{}",
            violations.join("\n")
        );
    }

    fn evidence(class: &str, invariant: &str) -> EvidenceRow {
        EvidenceRow {
            family: "authority".to_owned(),
            evidence_id: format!("renamed-{class}-{invariant}"),
            invariant_id: invariant.to_owned(),
            evidence_class: class.to_owned(),
            scheduler: "loom".to_owned(),
            test_name: "deep::renamed::evidence_v91".to_owned(),
            source: "src/lib.rs".to_owned(),
            package: "fixture".to_owned(),
            target_flag: "--lib".to_owned(),
            target_name: None,
            staged_executable: "fixture".to_owned(),
            execution_domain: "authority-model".to_owned(),
            required_platforms: Vec::new(),
            compatible_platforms: BTreeSet::new(),
            ignored: false,
            execution_isolation: "native-base".to_owned(),
            ci_phase: "authority".to_owned(),
            capabilities: Vec::new(),
            expected_failure: None,
        }
    }

    fn fixture_graph(source: &str) -> ProductionReachabilityIndex {
        let syntax = syn::parse_file(source).expect("source-bound model fixture parses");
        let sources = [("src/lib.rs".to_owned(), &syntax)];
        let production = BTreeSet::from(["src/lib.rs".to_owned()]);
        let roots = BTreeMap::from([("src/lib.rs".to_owned(), BTreeSet::from(["src".to_owned()]))]);
        ProductionReachabilityIndex::from_sources(
            &sources,
            &production,
            &roots,
            &crate::function_logic::ExternalCallbackContracts::default(),
        )
    }

    fn reaches(source: &str) -> bool {
        fixture_graph(source)
            .record_reaches_production(&evidence("production-core", "RENAMED-CORE"))
    }

    #[test]
    fn only_proven_inactive_twins_are_removed_before_loom_graph_construction() {
        let row = evidence("production-core", "RENAMED-CORE");
        for (condition, unique) in [
            ("not(loom)", true),
            ("any(miri, not(test))", true),
            ("loom", false),
            ("any(unknown_a, unknown_b)", false),
        ] {
            let graph = fixture_graph(&format!(
                "fn native_only() {{}}
                #[cfg(test)] mod deep {{ mod renamed {{
                    #[cfg({condition})] #[test] fn evidence_v91() {{ crate::native_only(); }}
                    #[cfg(loom)] #[test] fn evidence_v91() {{}}
                }} }}"
            ));
            assert_eq!(graph.entry_function(&row).is_some(), unique, "{condition}");
            if unique {
                assert!(!graph.record_reaches_production(&row), "{condition}");
            }
        }
    }

    #[test]
    fn bounded_model_cannot_borrow_cap_from_unrelated_same_named_helper() {
        for (invoked, expected) in [("sibling", false), ("actual", true)] {
            let graph = fixture_graph(&format!(
                "mod sibling {{ pub fn renamed() {{}} }}
                mod actual {{ pub fn renamed() {{ let mut model = loom::model::Builder::new(); model.preemption_bound = Some(2); model.check(|| {{}}); }} }}
                #[cfg(test)] mod deep {{ mod renamed {{
                    #[test] fn evidence_v91() {{ crate::{invoked}::renamed(); }}
                }} }}"
            ));
            let row = evidence("bounded-model", "RENAMED-BOUND");
            let bounds = loom_bounds::explicit_cap_callables(&graph);
            assert_eq!(
                loom_bounds::record_reaches_explicit_bound(&graph, &row, &bounds),
                expected
            );
        }
    }

    #[test]
    fn renamed_deep_production_core_requires_same_invariant_weakened_control() {
        let production = evidence("production-core", "RENAMED-DEEP-CORE-091");
        let wrong = evidence("negative-control", "RENAMED-DEEP-CORE-092");
        assert_eq!(
            exact_weakened_candidates(&[production.clone(), wrong], &production).count(),
            0
        );
        let exact = evidence("negative-control", "RENAMED-DEEP-CORE-091");
        assert_eq!(
            exact_weakened_candidates(&[production.clone(), exact], &production).count(),
            1
        );
    }

    #[test]
    fn executed_exact_core_transition_is_positive_source_evidence() {
        assert!(reaches(
            "mod runtime { pub struct Core; impl Core { pub fn terminal(self) {} } }
             #[cfg(test)] mod deep { mod renamed {
                 use crate::runtime::Core as Actual;
                 fn exercise(owner: Actual) { owner.terminal(); }
                 #[test] fn evidence_v91() { exercise(Actual); }
             } }"
        ));
    }

    #[test]
    fn renamed_same_name_decoy_does_not_reach_actual_core() {
        assert!(!reaches(
            "mod runtime { pub struct Core; impl Core { pub fn terminal(self) {} } }
             #[cfg(test)] mod deep { mod renamed {
                 struct Decoy; impl Decoy { fn terminal(self) {} }
                 fn exercise(owner: Decoy) { owner.terminal(); }
                 #[test] fn evidence_v91() { exercise(Decoy); }
             } }"
        ));
    }

    #[test]
    fn unexecuted_closure_future_branch_or_unknown_receiver_cannot_certify_core() {
        for body in [
            "let _not_called = || crate::runtime::Core.terminal();",
            "let _not_polled = async { crate::runtime::Core.terminal(); };",
            "if false { crate::runtime::Core.terminal(); }",
            "unknown.terminal();",
        ] {
            assert!(!reaches(&format!(
                "mod runtime {{ pub struct Core; impl Core {{ pub fn terminal(self) {{}} }} }}
                 #[cfg(test)] mod deep {{ mod renamed {{ #[test] fn evidence_v91() {{ {body} }} }} }}"
            )), "unexecuted model body was accepted: {body}");
        }
    }

    #[test]
    fn advertised_selector_must_match_the_complete_target_relative_identity() {
        let syntax = syn::parse_file("mod runtime { pub fn execute() {} } #[cfg(test)] mod deep { mod renamed { #[test] fn evidence_v91() { crate::runtime::execute(); } } }").expect("exact selector fixture parses");
        let sources = [("src/lib.rs".to_owned(), &syntax)];
        let production = BTreeSet::from(["src/lib.rs".to_owned()]);
        let roots = BTreeMap::from([("src/lib.rs".to_owned(), BTreeSet::from(["src".to_owned()]))]);
        let index = ProductionReachabilityIndex::from_sources(
            &sources,
            &production,
            &roots,
            &crate::function_logic::ExternalCallbackContracts::default(),
        );
        let mut row = evidence("production-core", "RENAMED-CORE");
        assert!(index.record_reaches_production(&row));
        for wrong in [
            "evidence_v91",
            "foreign::renamed::evidence_v91",
            "deep::other::evidence_v91",
        ] {
            row.test_name = wrong.to_owned();
            assert!(
                !index.record_reaches_production(&row),
                "wrong full selector accepted: {wrong}"
            );
        }
    }

    #[test]
    fn renamed_generic_model_calls_follow_actual_cargo_module_linkage() {
        let root =
            std::env::temp_dir().join(format!("loom-logical-reachability-{}", std::process::id()));
        std::fs::create_dir(&root).expect("exclusively claim fixture");
        let core =
            "pub struct CoreV83<T>(pub T); impl<T> CoreV83<T> { pub fn advance(&self, _: u64) {} }";
        for (relative, contents) in [
            (
                "Cargo.toml",
                "[package]\nname='loom-query-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n[dev-dependencies]\nmodel_engine={package='loom',version='=0.7.3'}\n",
            ),
            (
                "src/lib.rs",
                r#"#![cfg_attr(not(test), deny(unsafe_code))]
                pub mod conventional;
                #[path="../detached/actual.rs"] pub mod relocated;
                pub mod actual_facade { pub use super::relocated::CoreV83 as BridgeV93; }
                mod compatibility { pub use super::actual_facade as nested_bridge; }
                use compatibility::nested_bridge as facade;
                #[cfg(all(test, loom))] mod deep { mod renamed {
                    use model_engine as schedule;
                    use super::super::conventional::CoreV83 as PlainV91;
                    use super::super::facade::BridgeV93 as MovedV92;
                    struct DecoyV94; impl DecoyV94 { fn advance(&self, _: u64) {} }
                    #[test] fn ordinary_v81() {
                        schedule::model(|| { PlainV91::advance(&PlainV91(()), 10); });
                    }
                    #[test] fn relocated_v82() {
                        schedule::model(|| { MovedV92::advance(&MovedV92(()), 10); });
                    }
                    #[test] fn decoy_v83() {
                        schedule::model(|| { DecoyV94::advance(&DecoyV94, 10); });
                    }
                    #[test] fn uncalled_v84() {
                        let _dormant = || schedule::model(|| { MovedV92::advance(&MovedV92(()), 10); });
                    }
                } }"#,
            ),
            (
                "src/main.rs",
                "#[path=\"lib.rs\"] mod foreign; fn main() {}",
            ),
            ("src/conventional.rs", core),
            ("detached/actual.rs", core),
        ] {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        for arguments in [
            vec!["init", "--quiet"],
            vec!["add", "--all"],
            vec![
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(arguments)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert!(
            std::process::Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        let index = crate::load(&root).expect("actual Cargo/module graph");
        let reachability = ProductionReachabilityIndex::new(&index);
        let physical = ProductionReachabilityIndex::from_physical_index(&index);
        let mut row = evidence("production-core", "RENAMED-CORE");
        row.package = "loom-query-fixture".into();
        row.test_name = "deep::renamed::ordinary_v81".into();
        assert!(
            crate::function_logic::loom_condition_requirements(
                &reachability
                    .entry_function(&row)
                    .unwrap()
                    .context_attributes
            )
            .is_some(),
            "provably inactive inherited lint attribute cannot erase the execution domain"
        );
        let ordinary = reachability.reached_identities(&row);
        assert!(
            ordinary
                .iter()
                .any(|name| name.ends_with("CoreV83 < T >::advance")),
            "ordinary generic core: {ordinary:?}"
        );
        row.test_name = "deep::renamed::relocated_v82".into();
        let relocated = reachability.reached_identities(&row);
        assert!(
            relocated
                .iter()
                .any(|name| name.ends_with("CoreV83 < T >::advance")),
            "relocated generic core: {relocated:?}"
        );
        assert!(
            physical.reached_identities(&row).is_empty(),
            "physical path reference must reproduce the relocation miss"
        );
        for selector in [
            "deep::renamed::decoy_v83",
            "deep::renamed::uncalled_v84",
            "foreign::deep::renamed::relocated_v82",
        ] {
            row.test_name = selector.into();
            assert!(
                !reachability.record_reaches_production(&row),
                "unexecuted, unrelated, or foreign-target core accepted: {selector}"
            );
        }
        row.target_flag = "--bin".into();
        assert!(
            reachability.record_reaches_production(&row),
            "exact other Cargo target remains separately discoverable"
        );
        row.target_name = Some("unrelated-target".into());
        assert!(reachability.reached_identities(&row).is_empty());
        std::fs::remove_dir_all(root).expect("retire exclusively owned fixture");
    }
}
