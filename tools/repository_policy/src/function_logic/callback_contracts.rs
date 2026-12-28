//! Reviewed external invocation semantics, separate from conservative calls.
//! These are dependency API facts, never repository source/symbol scope lists.

use super::call_collection::CallbackInvocation;
use super::graph::absolute_symbol;
use super::{CallReceiver, FunctionRecord, ModuleImports};
use crate::RustSemanticIndex;
use crate::inventory::ResolvedCargoDependency;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(crate) struct ExternalCallbackContracts {
    dependencies: BTreeMap<String, BTreeMap<String, ResolvedCargoDependency>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum LoomBuilderKind {
    Model,
    Thread,
}

impl ExternalCallbackContracts {
    pub(crate) fn unreviewed_loom_dependencies(index: &RustSemanticIndex) -> BTreeSet<String> {
        index
            .sources()
            .iter()
            .flat_map(|source| source.owners())
            .flat_map(|owner| &owner.resolved_dependencies)
            .filter(|dependency| dependency.package == "loom" && !valid_loom_dependency(dependency))
            .map(|dependency| {
                format!(
                    "Loom callback execution semantics require review for resolved dependency {}",
                    dependency.package_id
                )
            })
            .collect()
    }

    pub(crate) fn from_index(index: &RustSemanticIndex) -> Self {
        let dependencies = index
            .sources()
            .iter()
            .map(|source| {
                let aliases = unambiguous_dependencies(
                    source
                        .owners()
                        .iter()
                        .map(|owner| &owner.resolved_dependencies),
                );
                (source.relative().to_string_lossy().into_owned(), aliases)
            })
            .collect();
        Self { dependencies }
    }

    pub(super) fn invokes(
        &self,
        function: &FunctionRecord,
        invocation: &CallbackInvocation,
        imports: &ModuleImports,
        declarations: &BTreeSet<String>,
    ) -> bool {
        let Some(suffix) = self.resolved_loom_api(
            function,
            &invocation.callee.path,
            invocation.callee.absolute,
            imports,
            declarations,
        ) else {
            return false;
        };
        let suffix = suffix.iter().map(String::as_str).collect::<Vec<_>>();
        let method = invocation.callee.receiver == CallReceiver::Method;
        let (arity, argument) = match suffix.as_slice() {
            ["model"] | ["thread", "spawn"] if !method => (1, 0),
            ["model", "Builder", "check"] | ["thread", "Builder", "spawn"] => {
                if method {
                    (1, 0)
                } else {
                    (2, 1)
                }
            }
            _ => return false,
        };
        invocation.callee.argument_count == arity && invocation.argument == argument
    }

    pub(super) fn builder_kind(
        &self,
        function: &FunctionRecord,
        path: &[String],
        absolute: bool,
        imports: &ModuleImports,
        declarations: &BTreeSet<String>,
    ) -> Option<LoomBuilderKind> {
        match self
            .resolved_loom_api(function, path, absolute, imports, declarations)?
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["model", "Builder"] => Some(LoomBuilderKind::Model),
            ["thread", "Builder"] => Some(LoomBuilderKind::Thread),
            _ => None,
        }
    }

    fn resolved_loom_api(
        &self,
        function: &FunctionRecord,
        requested_path: &[String],
        mut absolute: bool,
        imports: &ModuleImports,
        declarations: &BTreeSet<String>,
    ) -> Option<Vec<String>> {
        let dependencies = self.dependencies.get(&function.path)?;
        let mut path = requested_path.to_vec();
        let mut module = function.module.clone();
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert((module.clone(), path.clone(), absolute)) {
                return None;
            }
            let first = path.first()?;
            let root = module.split("::").next().unwrap_or_default();
            if declarations.contains(&format!("@extern::{module}::{first}"))
                || declarations.contains(&format!("@extern::{root}::{first}"))
            {
                return None;
            }
            if !absolute {
                if matches!(first.as_str(), "crate" | "self" | "super") {
                    let resolved = absolute_symbol(&module, &path);
                    let mut parts = resolved.split("::");
                    module = parts.next().unwrap_or_default().to_owned();
                    path = parts.map(str::to_owned).collect();
                    continue;
                }
                if let Some(bindings) = imports
                    .get(&module)
                    .and_then(|bindings| bindings.get(first))
                {
                    if bindings.len() != 1 {
                        return None;
                    }
                    let binding = bindings.first().expect("one import");
                    let mut expanded = binding.parts.clone();
                    expanded.extend_from_slice(&path[1..]);
                    absolute = binding.absolute;
                    path = expanded;
                    // Use declarations resolve from their declaring scope;
                    // ambiguity with any local declaration fails closed.
                    continue;
                }
                if declarations.contains(&format!("{module}::{first}")) {
                    return None;
                }
            }
            let dependency = dependencies.get(first)?;
            // Reviewed against the locked registry implementation: model
            // forwards to Builder::check; check invokes its Fn in the modeled
            // scheduler; thread::spawn schedules its FnOnce. Configuration
            // and execution receipts must additionally prove it actually ran.
            return valid_loom_dependency(dependency).then(|| path[1..].to_vec());
        }
    }
}

fn valid_loom_dependency(dependency: &ResolvedCargoDependency) -> bool {
    dependency.package == "loom"
        && dependency.version == "0.7.3"
        && dependency.source.as_deref()
            == Some("registry+https://github.com/rust-lang/crates.io-index")
}

fn unambiguous_dependencies<'a>(
    owners: impl Iterator<Item = &'a BTreeSet<ResolvedCargoDependency>>,
) -> BTreeMap<String, ResolvedCargoDependency> {
    let owners = owners.collect::<Vec<_>>();
    let mut candidates = BTreeMap::<String, BTreeSet<ResolvedCargoDependency>>::new();
    for owner in &owners {
        for dependency in *owner {
            candidates
                .entry(dependency.alias.clone())
                .or_default()
                .insert(dependency.clone());
        }
    }
    candidates
        .into_iter()
        .filter_map(|(alias, mut candidates)| {
            let shared = owners
                .iter()
                .all(|owner| owner.iter().any(|dependency| dependency.alias == alias));
            (shared && candidates.len() == 1)
                .then(|| (alias, candidates.pop_first().expect("one dependency")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::ExternalCallbackContracts;
    use crate::function_logic::{
        collect_function_records, proven_function_call_graph_with_callbacks,
    };
    use crate::inventory::ResolvedCargoDependency;
    use std::collections::{BTreeMap, BTreeSet};

    fn edges(body: &str, dependency: ResolvedCargoDependency) -> BTreeSet<String> {
        let source = format!("fn actual_core_v83() {{}} {body}");
        let syntax = syn::parse_file(&source).expect("callback fixture parses");
        let functions = collect_function_records("src/lib.rs", &syntax, false)
            .into_iter()
            .map(|mut function| {
                function.calls = function.execution_calls.clone();
                function
            })
            .collect::<Vec<_>>();
        let contracts = ExternalCallbackContracts {
            dependencies: BTreeMap::from([(
                "src/lib.rs".to_owned(),
                BTreeMap::from([(dependency.alias.clone(), dependency)]),
            )]),
        };
        let graph = proven_function_call_graph_with_callbacks(
            &functions.iter().collect::<Vec<_>>(),
            &[("src/lib.rs".to_owned(), &syntax)],
            &contracts,
        );
        graph
            .get("src::deep::renamed::probe")
            .expect("probe exists")
            .clone()
    }

    fn loom() -> ResolvedCargoDependency {
        ResolvedCargoDependency {
            alias: "model_engine".to_owned(),
            package_id: "registry+https://github.com/rust-lang/crates.io-index#loom@0.7.3"
                .to_owned(),
            package: "loom".to_owned(),
            version: "0.7.3".to_owned(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
        }
    }

    #[test]
    fn cfg_or_target_alias_collisions_and_missing_owner_dependencies_fail_closed() {
        let actual = BTreeSet::from([loom()]);
        let mut replacement = loom();
        replacement.package_id = "path+file:///replacement#loom@0.7.3".to_owned();
        replacement.source = None;
        let wrong = BTreeSet::from([replacement.clone()]);
        let overlapping = BTreeSet::from([loom(), replacement]);
        let missing = BTreeSet::new();
        assert!(super::unambiguous_dependencies([&actual, &wrong].into_iter()).is_empty());
        assert!(super::unambiguous_dependencies([&overlapping].into_iter()).is_empty());
        assert!(super::unambiguous_dependencies([&actual, &missing].into_iter()).is_empty());
        assert_eq!(
            super::unambiguous_dependencies([&actual, &actual].into_iter()).len(),
            1
        );
    }

    #[test]
    fn resolved_renamed_external_callbacks_bind_only_invoked_argument() {
        for body in [
            "mod deep { mod renamed { fn probe() { ::model_engine::model(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { use model_engine::model as run; fn probe() { run(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { fn probe(builder: model_engine::model::Builder) { builder.check(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| model_engine::thread::spawn(|| crate::actual_core_v83())); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| { let model = 1; assert_eq!(model, 1); crate::actual_core_v83(); }); } } }",
            "mod deep { mod renamed { fn probe(builder: model_engine::thread::Builder) { builder.spawn(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(crate::actual_core_v83); } } }",
            "mod deep { mod renamed { use model_engine::model as run; fn probe() { run(crate::actual_core_v83); } } }",
            "fn exact_harness_v84(action: impl FnOnce()) { model_engine::model(action); }
             mod deep { mod renamed { fn probe() { crate::exact_harness_v84(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { fn probe() { let mut builder = model_engine::model::Builder::new(); builder.check(|| crate::actual_core_v83()); } } }",
            "fn exact_builder_v85() -> model_engine::model::Builder { model_engine::model::Builder::new() }
             mod deep { mod renamed { fn probe() { crate::exact_builder_v85().check(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::thread::Builder::new().stack_size(4096).spawn(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed {
                 struct Pretend; impl Pretend { fn check<F>(&mut self, _f: F) {} }
                 fn probe() {
                     let mut fake = Pretend;
                     fake.check(|| crate::actual_core_v83());
                     let mut real = model_engine::model::Builder::new();
                     real.check(|| crate::actual_core_v83());
                 }
             } }",
        ] {
            assert!(
                edges(body, loom()).contains("src::actual_core_v83"),
                "{body}"
            );
        }
    }

    #[test]
    fn absolute_function_items_and_local_import_shadows_cannot_borrow_project_execution() {
        for body in [
            "mod deep { mod renamed { mod foreign { pub fn actual_core_v83() {} } fn probe() { model_engine::model(::foreign::actual_core_v83); } } }",
            "mod deep { mod renamed { mod foreign { pub fn actual_core_v83() {} } fn probe() { model_engine::model(|| ::foreign::actual_core_v83()); } } }",
            "mod deep { mod renamed { use crate::actual_core_v83; mod decoy { pub fn actual_core_v83() {} } fn probe() { use decoy::actual_core_v83; model_engine::model(actual_core_v83); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| { use foreign::actual_core_v83; actual_core_v83(); }); } } }",
        ] {
            assert!(edges(body, loom()).is_empty(), "{body}");
        }
    }

    #[test]
    fn retained_delayed_uninvoked_and_wrong_argument_callbacks_never_prove_execution() {
        for body in [
            "mod deep { mod renamed { fn probe() { let delayed = || crate::actual_core_v83(); model_engine::model(|| {}); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| { let delayed = || crate::actual_core_v83(); }); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| async { crate::actual_core_v83(); }); } } }",
            "mod deep { mod renamed { fn probe() { if false { model_engine::model(|| crate::actual_core_v83()); } } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| { if opaque_v92() { crate::actual_core_v83(); } assert!(true); }); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model::Builder::check(|| crate::actual_core_v83(), builder); } } }",
            "mod deep { mod renamed { fn probe() { model_engine::model(|| foreign::defer(|| crate::actual_core_v83())); } } }",
            "mod deep { mod renamed { fn probe(actual_core_v83: fn()) { model_engine::model(actual_core_v83); } } }",
            "fn retaining_wrapper_v84(_action: impl FnOnce()) {}
             mod deep { mod renamed { fn probe() { crate::retaining_wrapper_v84(|| crate::actual_core_v83()); } } }",
            "fn conditional_wrapper_v85(action: impl FnOnce()) { if false { model_engine::model(action); } }
             mod deep { mod renamed { fn probe() { crate::conditional_wrapper_v85(|| crate::actual_core_v83()); } } }",
            "#[cfg(unix)] fn colliding_wrapper_v89(action: impl FnOnce()) { model_engine::model(action); }
             #[cfg(windows)] fn colliding_wrapper_v89(_action: impl FnOnce()) {}
             mod deep { mod renamed { fn probe() { crate::colliding_wrapper_v89(|| crate::actual_core_v83()); } } }",
            "fn post_return_wrapper_v86(action: impl FnOnce()) { return; model_engine::model(action); }
             mod deep { mod renamed { fn probe() { crate::post_return_wrapper_v86(|| crate::actual_core_v83()); } } }",
            "fn maybe_v90() -> Result<(), ()> { Ok(()) }
             mod deep { mod renamed {
                 fn probe() -> Result<(), ()> {
                     crate::maybe_v90()?;
                     model_engine::model(|| crate::actual_core_v83());
                     Ok(())
                 }
             } }",
            "mod deep { mod renamed {
                 fn probe() {
                     while opaque_v91() {}
                     model_engine::model(|| crate::actual_core_v83());
                 }
             } }",
            "struct Builder; impl Builder { fn new() -> Self { Self } fn check<F>(&mut self, _f: F) {} }
             fn exact_builder_v85() -> Builder { Builder::new() }
             mod deep { mod renamed { fn probe() { crate::exact_builder_v85().check(|| crate::actual_core_v83()); } } }",
            "mod decoy { pub struct Builder; }
             fn exact_builder_v87() -> decoy::Builder { decoy::Builder }
             mod deep { mod renamed { use model_engine::model::Builder; fn probe() { crate::exact_builder_v87().check(|| crate::actual_core_v83()); } } }",
            "trait PretendFluentV88 { fn stack_size(self, _: usize) -> Self; }
             impl PretendFluentV88 for model_engine::model::Builder { fn stack_size(self, _: usize) -> Self { self } }
             mod deep { mod renamed { use crate::PretendFluentV88 as _; fn probe() { model_engine::model::Builder::new().stack_size(1).check(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed {
                 struct Pretend; impl Pretend { fn check<F>(&mut self, _f: F) {} }
                 fn probe() {
                     let mut real = model_engine::model::Builder::new();
                     real.check(|| {});
                     let mut fake = Pretend;
                     fake.check(|| crate::actual_core_v83());
                 }
             } }",
        ] {
            assert!(
                !edges(body, loom()).contains("src::actual_core_v83"),
                "{body}"
            );
        }
    }

    #[test]
    fn local_same_named_and_ambiguous_imports_cannot_impersonate_dependency_contract() {
        for body in [
            "extern crate other as model_engine; mod deep { mod renamed { fn probe() { ::model_engine::model(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { mod model_engine { fn model<F>(f:F) {} } fn probe() { model_engine::model(|| crate::actual_core_v83()); } } }",
            "mod deep { mod renamed { use crate::replacement as model_engine; fn probe() { model_engine::model(|| crate::actual_core_v83()); } } } mod replacement { fn model<F>(f:F) {} }",
            "mod deep { mod renamed { use model_engine::model as run; use crate::replacement as run; fn probe() { run(|| crate::actual_core_v83()); } } } fn replacement<F>(f:F) {}",
            "mod deep { mod renamed { struct Pretend; impl Pretend { fn check<F>(&self, f:F) {} } fn probe(builder:Pretend) { builder.check(|| crate::actual_core_v83()); } } }",
        ] {
            assert!(
                !edges(body, loom()).contains("src::actual_core_v83"),
                "{body}"
            );
        }
        let body = "mod deep { mod renamed { fn probe() { model_engine::model(|| crate::actual_core_v83()); } } }";
        let mut wrong = loom();
        wrong.source = None;
        assert!(!edges(body, wrong).contains("src::actual_core_v83"));
        let mut wrong = loom();
        wrong.version = "0.7.2".to_owned();
        assert!(!edges(body, wrong).contains("src::actual_core_v83"));
        let mut wrong = loom();
        wrong.version = "0.8.0".to_owned();
        assert!(!edges(body, wrong).contains("src::actual_core_v83"));
    }
}
