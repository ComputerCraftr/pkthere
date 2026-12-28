use super::{
    collect_function_records, function_graph_violations, qualified_function_name,
    resolved_function_call_graph,
};

#[test]
fn declared_const_owner_parameters_bind_without_becoming_type_parameters() {
    let syntax = syn::parse_file(
        r#"
        mod renamed { mod deeper {
            impl<'a, Element, const CAP: usize, Retirement>
                Queue<'a, Element, CAP, Retirement>
            {
                fn retire(self) {}
            }
        } }
        "#,
    )
    .unwrap();
    let functions = collect_function_records("src/lib.rs", &syntax, false);
    let [function] = functions.as_slice() else {
        panic!("one actual inherent operation must be indexed");
    };
    assert!(function.has_universal_inherent_owner(2));
    assert!(!function.has_universal_inherent_owner(3));
    assert_eq!(function.declared_owner_path().unwrap(), ["Queue"]);
}

#[test]
fn const_generic_associated_execution_resolves_only_the_imported_owner() {
    let syntax = syn::parse_file(
        r#"
        mod chosen {
            pub struct Core<T, const CAP: usize>(T);
            impl<T, const CAP: usize> Core<T, CAP> { pub fn mint(value: T) -> Self { Self(value) } }
        }
        mod decoy {
            pub struct Core<T, const CAP: usize>(T);
            impl<T, const CAP: usize> Core<T, CAP> { pub fn mint(value: T) -> Self { Self(value) } }
        }
        use chosen::Core as Renamed;
        fn invoke() { let _ = Renamed::<u8, 4>::mint(1); }
        "#,
    )
    .unwrap();
    let functions = collect_function_records("src/lib.rs", &syntax, false);
    let references = functions.iter().collect::<Vec<_>>();
    let resolver = super::ProvenCallResolver::with_roots(
        &references,
        &[("src".to_owned(), &syntax)],
        std::collections::BTreeSet::from(["src".to_owned()]),
    );
    let invocation = functions
        .iter()
        .find(|function| function.name == "invoke")
        .unwrap();
    let resolutions = invocation
        .calls
        .iter()
        .filter_map(|call| resolver.resolve(invocation, call))
        .collect::<Vec<_>>();
    assert_eq!(resolutions, ["src::chosen::Core < T , CAP >::mint"]);
}

#[test]
fn specialized_or_unbound_const_owner_arguments_cannot_grant_universal_dispatch() {
    for implementation in [
        "impl<T> Queue<T, CAP> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, 4> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, {CAP + 1}> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, {CAP}> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, other::CAP> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, T> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<Vec<T>, CAP> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Queue<T, <T as Trait>::CAP> { fn retire(self) {} }",
        "impl<T, const CAP: usize> Trait for Queue<T, CAP> { fn retire(self) {} }",
        "impl<T, U> Queue<U, T> { fn retire(self) {} }",
        "impl<T, const CAP: usize, const OTHER: usize> Queue<T, OTHER, CAP> { fn retire(self) {} }",
    ] {
        let syntax = syn::parse_file(implementation).unwrap();
        let functions = collect_function_records("src/lib.rs", &syntax, false);
        let [function] = functions.as_slice() else {
            panic!("one operation must be indexed: {implementation}");
        };
        assert!(
            !function.has_universal_inherent_owner(1),
            "unsupported owner binding received dispatch credit: {implementation}"
        );
    }
}

#[test]
fn grouped_self_imports_bind_the_parent_module_and_preserve_competing_aliases() {
    let syntax = syn::parse_file(
        "use std::thread::{self, Thread}; use std::mem::{self as retained}; use first::deep::{self as shared}; use second::other::{self as shared};",
    ).unwrap();
    let imports = super::collect_imports(&syntax.items);
    let paths = |name: &str| {
        imports[name]
            .iter()
            .map(|path| path.parts.join("::"))
            .collect::<Vec<_>>()
    };
    assert_eq!(paths("thread"), ["std::thread"]);
    assert_eq!(paths("Thread"), ["std::thread::Thread"]);
    assert_eq!(paths("retained"), ["std::mem"]);
    assert_eq!(paths("shared"), ["first::deep", "second::other"]);
    assert!(!imports.contains_key("self"));
}

#[test]
fn absolute_imports_do_not_resolve_to_nested_same_name_authority() {
    let syntax = syn::parse_file(
        r#"
        mod nested {
            mod foreign { pub struct Permit; pub fn finish() {} }
            use ::foreign::{Permit as ExternalPermit, finish as external_finish};
            use self::foreign::{Permit as LocalPermit, finish as local_finish};
            use ::std::thread::{self as external_thread};
            mod std { pub mod thread { pub struct Thread; } }
            fn external_entry() { external_finish(); }
            fn direct_external_entry() { ::foreign::finish(); }
            fn local_entry() { local_finish(); }
        }
        "#,
    )
    .unwrap();
    let sources = [("src/lib.rs".to_owned(), &syntax)];
    let imports = super::module_imports(&sources);
    let roots = std::collections::BTreeSet::from(["src".to_owned()]);
    for (alias, expected) in [
        ("ExternalPermit", "foreign::Permit"),
        ("LocalPermit", "src::nested::foreign::Permit"),
        ("external_thread", "std::thread"),
    ] {
        let expanded =
            super::expand_imported_symbols(format!("src::nested::{alias}"), &roots, &imports);
        assert_eq!(
            expanded.terminals,
            std::collections::BTreeSet::from([expected.to_owned()])
        );
        assert!(!expanded.ambiguous);
    }
    let functions = collect_function_records("src/lib.rs", &syntax, false);
    let references = functions.iter().collect::<Vec<_>>();
    let graph = super::resolved_function_call_graph_in_sources(&references, &sources);
    let external = functions
        .iter()
        .find(|function| function.name == "external_entry")
        .unwrap();
    let local = functions
        .iter()
        .find(|function| function.name == "local_entry")
        .unwrap();
    assert!(graph[&qualified_function_name(external)].is_empty());
    let direct = functions
        .iter()
        .find(|function| function.name == "direct_external_entry")
        .unwrap();
    assert!(graph[&qualified_function_name(direct)].is_empty());
    assert_eq!(graph[&qualified_function_name(local)].len(), 1);
    assert!(graph[&qualified_function_name(local)].contains("src::nested::foreign::finish"));
    let absolute = &imports["src::nested"]["ExternalPermit"];
    assert!(absolute.iter().all(|path| path.absolute));
    let modules = [("src".to_owned(), &syntax)];
    let resolver = super::ProvenCallResolver::with_roots(&references, &modules, roots);
    for call in &direct.calls {
        assert!(call.absolute);
        assert!(resolver.resolve(direct, call).is_none());
    }
    assert_eq!(
        resolver.standard_path(
            external,
            &["external_thread".to_owned(), "Thread".to_owned()],
            false,
        ),
        Some(vec![
            "std".to_owned(),
            "thread".to_owned(),
            "Thread".to_owned()
        ]),
    );
    assert!(
        resolver
            .standard_path(
                external,
                &["std".to_owned(), "thread".to_owned(), "Thread".to_owned()],
                false,
            )
            .is_none()
    );
}

#[test]
fn sibling_and_block_imports_do_not_pollute_another_module_namespace() {
    let syntax = syn::parse_file(
        r#"
        mod real { pub fn finish() {} }
        mod wrong { pub fn finish() {} }
        mod first { use crate::real::finish; fn probe() { finish(); } }
        mod sibling { use crate::wrong::finish; fn probe() { finish(); } }
        mod no_import { fn probe() {} fn nested() { use crate::wrong::finish; } }
    "#,
    )
    .unwrap();
    let functions = collect_function_records("src/lib.rs", &syntax, false);
    for function in &functions {
        if function.name != "probe" {
            continue;
        }
        let expected = match function.module.as_str() {
            "src::first" => Some("crate::real::finish"),
            "src::sibling" => Some("crate::wrong::finish"),
            "src::no_import" => None,
            module => panic!("unexpected fixture module {module}"),
        };
        assert_eq!(
            function
                .imports
                .get("finish")
                .map(|paths| {
                    assert_eq!(paths.len(), 1);
                    paths.first().unwrap().parts.join("::")
                })
                .as_deref(),
            expected
        );
    }
}

#[test]
fn collector_indexes_nested_free_impl_and_default_trait_functions() {
    let syntax = syn::parse_file(
        r#"
        fn root_v71() { nested::entry_v71(); }
        mod nested {
            pub fn entry_v71() { helper_v71(); }
            fn helper_v71() {}
            trait RenamedTraitV71 { fn default_v71(&self) { self.default_v71(); } }
            struct OwnerV71;
            impl OwnerV71 { fn method_v71(&self) { self.method_v71(); } }
        }
        "#,
    )
    .expect("parse nested call-graph fixture");
    let functions = collect_function_records("src/renamed_v71.rs", &syntax, false);
    assert_eq!(functions.len(), 5);
    assert!(functions.iter().any(|record| {
        record.name == "helper_v71" && record.module.ends_with("renamed_v71::nested")
    }));
    let violations = function_graph_violations(&functions);
    assert!(violations.iter().any(|violation| {
        violation.contains("default_v71") && violation.contains("recursive call cycle")
    }));
    assert!(violations.iter().any(|violation| {
        violation.contains("method_v71") && violation.contains("recursive call cycle")
    }));
}

#[test]
fn cfg_overlapping_records_remain_distinct_and_test_classified() {
    let syntax = syn::parse_file(
        r#"
        #[cfg(target_os = "linux")] fn renamed_v82() {}
        #[cfg(target_os = "windows")] fn renamed_v82() {}
        #[cfg(test)] mod deep_v82 { #[test] fn case_v82() {} }
        "#,
    )
    .expect("parse cfg fixture");
    let functions = collect_function_records("src/cfg_v82.rs", &syntax, false);
    assert_eq!(
        functions
            .iter()
            .filter(|record| record.name == "renamed_v82")
            .count(),
        2
    );
    assert!(
        functions
            .iter()
            .find(|record| record.name == "case_v82")
            .is_some_and(|record| record.is_test)
    );
}

#[test]
fn leaf_only_dynamic_method_calls_do_not_receive_cross_module_basename_credit() {
    let syntax = syn::parse_file(
        r#"
        mod core_v93 {
            struct OwnerV93;
            impl OwnerV93 { fn terminalize_v93(&self) {} }
        }
        #[cfg(test)] mod evidence_v93 {
            #[test] fn renamed_v93() { owner.terminalize_v93(); }
        }
        "#,
    )
    .expect("parse dynamic-call fixture");
    let functions = collect_function_records("src/deep_v93.rs", &syntax, false);
    let references = functions.iter().collect::<Vec<_>>();
    let graph = resolved_function_call_graph(&references);
    let evidence = functions
        .iter()
        .find(|function| function.name == "renamed_v93")
        .map(qualified_function_name)
        .expect("evidence function indexed");
    assert!(
        graph
            .get(&evidence)
            .is_some_and(|targets| targets.is_empty())
    );
}

#[test]
fn typed_implementation_headers_retain_exact_bounds_and_trait_identity() {
    let syntax = syn::parse_file(r#"
        mod deep { mod renamed {
            struct CoreV91<T>(T);
            impl<T: crate::authority::BoundV92> CoreV91<T> { fn transition(&self) {} }
            impl<T: crate::authority::BoundV92> crate::other::TraitV93 for CoreV91<T> { fn execute(&self) {} }
            fn unrelated() {}
        } }
    "#).unwrap();
    let records = collect_function_records("renamed/deep.rs", &syntax, false);
    let transition = records
        .iter()
        .find(|record| record.name == "transition")
        .unwrap();
    let header = transition
        .implementation_header
        .as_ref()
        .expect("typed inherent impl");
    assert!(header.trait_.is_none());
    assert_eq!(header.generics.type_params().next().unwrap().ident, "T");
    assert_eq!(
        header.generics.type_params().next().unwrap().bounds.len(),
        1
    );
    let execute = records
        .iter()
        .find(|record| record.name == "execute")
        .unwrap();
    let trait_path = &execute
        .implementation_header
        .as_ref()
        .unwrap()
        .trait_
        .as_ref()
        .unwrap()
        .0;
    assert_eq!(
        trait_path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>(),
        ["crate", "other", "TraitV93"]
    );
    assert!(
        records
            .iter()
            .find(|record| record.name == "unrelated")
            .unwrap()
            .implementation_header
            .is_none()
    );
}
