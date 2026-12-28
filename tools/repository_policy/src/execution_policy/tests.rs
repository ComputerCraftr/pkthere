#[test]
fn policy_is_ast_backed_and_ignores_closure_returns() {
    let syntax = syn::parse_file(
        r#"
        #[test]
        fn fake_green() {
            if !supported() { return; }
        }

        #[test]
        fn real_test() {
            let callback = || { return; };
            callback();
            assert!(true);
        }
        "#,
    )
    .expect("parse return-policy fixture");

    assert_eq!(
        super::test_functions_reaching_early_exit(&syntax),
        ["fake_green -> fake_green"]
    );
}

#[test]
fn observed_wrapper_and_harness_returns_cannot_erase_setup_abort() {
    let wrapped = format!("{}observed{}", "(".repeat(24), ")".repeat(24));
    for body in [
        format!("let observed = wrapper(); assert_eq!(&{wrapped}, &true);"),
        "let observed = initialize(); assert_eq!(observed, ());".to_owned(),
        "let observed = loom::model(|| initialize()); assert_eq!(observed, ());".to_owned(),
    ] {
        let syntax = syn::parse_file(&format!(
            "fn acquire() -> Option<()> {{ None }}
             fn initialize() {{ let Some(_) = acquire() else {{ return; }}; }}
             fn wrapper() -> bool {{ initialize(); true }}
             mod renamed {{ mod deep {{
                 use crate::{{initialize, wrapper}};
                 #[test] fn case() {{ {body} }}
             }} }}",
        ))
        .expect("causally unrelated return fixture");
        let violations = super::early_exit_violations(&[("src/lib.rs".to_owned(), &syntax)]);
        assert_eq!(violations.len(), 1, "{body}: {violations:?}");
        assert!(
            violations[0].contains("initialize"),
            "{body}: {violations:?}"
        );
    }
}

#[test]
fn explicit_failure_result_is_not_a_silent_setup_abort() {
    let syntax = syn::parse_file(
        "fn acquire() -> Option<()> { None }
         fn initialize() -> Result<(), &'static str> {
             let Some(_) = acquire() else { return Err(\"unavailable\"); };
             Ok(())
         }
         #[test] fn case() { assert_eq!(initialize(), Err(\"unavailable\")); }",
    )
    .expect("explicit failure fixture");
    assert!(super::test_functions_reaching_early_exit(&syntax).is_empty());
}

#[test]
fn helper_indirection_cannot_hide_a_fake_green_return() {
    let syntax = syn::parse_file(
        r#"
        fn capability_helper() {
            let Some(_socket) = open_capability() else { return; };
        }

        #[test]
        fn fake_green_through_helper() {
            (|| capability_helper())();
        }
        "#,
    )
    .expect("parse indirect return-policy fixture");

    assert_eq!(
        super::test_functions_reaching_early_exit(&syntax),
        [
            "unresolved possible early-exit dispatch to fixture::capability_helper from 1 test roots (first: fixture::fake_green_through_helper); conservative reachability is not proof of executed setup abandonment"
        ]
    );
}

#[test]
fn permission_denial_cannot_skip_every_capability_case() {
    let syntax = syn::parse_file(
        r#"
        #[test]
        fn fake_green_capability_loop() {
            for domain in domains() {
                match open_socket(domain) {
                    Ok(socket) => verify(socket),
                    Err(error) if error.kind() == ErrorKind::PermissionDenied => continue,
                    Err(error) => panic!("{error}"),
                }
            }
        }

        #[test]
        #[ignore = "canonical capability owner"]
        fn explicitly_owned_capability_case() {
            for domain in domains() {
                match open_socket(domain) {
                    Ok(socket) => verify(socket),
                    Err(error) if error.kind() == ErrorKind::PermissionDenied => continue,
                    Err(error) => panic!("{error}"),
                }
            }
        }
        "#,
    )
    .expect("parse capability loop-policy fixture");

    assert_eq!(
        super::test_functions_reaching_early_exit(&syntax),
        ["fake_green_capability_loop -> fake_green_capability_loop"]
    );
}

#[test]
fn deeply_nested_renamed_test_cannot_escape_return_policy() {
    let syntax = syn::parse_file(
        r#"
        mod renamed_outer_v81 {
            mod renamed_inner_v81 {
                #[test]
                fn renamed_fake_green_v81() {
                    if unavailable() { return; }
                }
            }
        }
        "#,
    )
    .expect("parse deeply nested return-policy fixture");

    assert_eq!(
        super::test_functions_reaching_early_exit(&syntax),
        [
            "renamed_outer_v81::renamed_inner_v81::renamed_fake_green_v81 -> renamed_outer_v81::renamed_inner_v81::renamed_fake_green_v81"
        ]
    );
}

fn reference_first_exit<'graph>(
    possible: &'graph BTreeMap<String, BTreeSet<String>>,
    proven: &'graph BTreeMap<String, BTreeSet<String>>,
    facts: &'graph BTreeMap<String, FunctionExecutionClass>,
    root: &'graph str,
) -> Option<(&'graph str, bool)> {
    // The previous query semantics, deliberately retained only as a tiny
    // differential oracle: string sets and a full proof walk for every root.
    let mut established = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(name) = pending.pop() {
        if established.insert(name) {
            pending.extend(proven.get(name).into_iter().flatten().map(String::as_str));
        }
    }
    let mut reached = BTreeSet::new();
    pending.push(root);
    while let Some(name) = pending.pop() {
        if !reached.insert(name) {
            continue;
        }
        let Some(class) = facts.get(name) else {
            continue;
        };
        if class.early_exit {
            return Some((name, established.contains(name)));
        }
        pending.extend(possible.get(name).into_iter().flatten().map(String::as_str));
    }
    None
}

#[test]
fn cached_reverse_queries_match_every_three_node_graph_and_exit_set() {
    let names = ["renamed::a", "renamed::b", "renamed::c"];
    for edges in 0..(1 << (names.len() * names.len())) {
        let graph = names
            .iter()
            .enumerate()
            .map(|(caller, name)| {
                (
                    (*name).to_owned(),
                    names
                        .iter()
                        .enumerate()
                        .filter(|(target, _)| edges & (1 << (caller * names.len() + target)) != 0)
                        .map(|(_, target_name)| (*target_name).to_owned())
                        .collect::<BTreeSet<_>>(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        for exit_set in 0..(1 << names.len()) {
            let facts = names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    (
                        (*name).to_owned(),
                        FunctionExecutionClass {
                            test_root: true,
                            early_exit: exit_set & (1 << index) != 0,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            for remove_proof_edges in [false, true] {
                let proven = graph
                    .iter()
                    .map(|(name, targets)| {
                        (
                            name.clone(),
                            targets
                                .iter()
                                .filter(|target| !remove_proof_edges || target.as_str() == names[0])
                                .cloned()
                                .collect(),
                        )
                    })
                    .collect();
                let mut query = EarlyExitReachability::new(&graph, &proven, &facts);
                for root in names {
                    assert_eq!(
                        query.first_exit(root),
                        reference_first_exit(&graph, &proven, &facts, root),
                        "edges={edges}, exits={exit_set}, partial-proof={remove_proof_edges}, root={root}",
                    );
                }
            }
        }
    }
}

#[test]
fn shared_exit_proof_is_cached_once_and_missing_ast_nodes_still_stop_rejection() {
    let possible = BTreeMap::from([
        (
            "first".to_owned(),
            BTreeSet::from(["shared".to_owned(), "opaque".to_owned()]),
        ),
        ("second".to_owned(), BTreeSet::from(["shared".to_owned()])),
        ("opaque".to_owned(), BTreeSet::from(["hidden".to_owned()])),
        ("detached".to_owned(), BTreeSet::from(["opaque".to_owned()])),
    ]);
    let proven = BTreeMap::from([
        ("first".to_owned(), BTreeSet::from(["opaque".to_owned()])),
        ("opaque".to_owned(), BTreeSet::from(["shared".to_owned()])),
    ]);
    let facts = ["first", "second", "shared", "hidden", "detached"]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                FunctionExecutionClass {
                    test_root: true,
                    early_exit: matches!(name, "shared" | "hidden"),
                },
            )
        })
        .collect();
    let mut query = EarlyExitReachability::new(&possible, &proven, &facts);
    assert_eq!(query.first_exit("first"), Some(("shared", true)));
    assert_eq!(query.first_exit("second"), Some(("shared", false)));
    assert_eq!(query.first_exit("detached"), None);
    assert_eq!(
        query.proven_ancestors.len(),
        1,
        "one reverse proof for one shared helper"
    );
}

#[test]
fn overlapping_cfg_definitions_merge_exit_facts_without_hiding_siblings() {
    let syntax = syn::parse_file(
        "mod nested {
            #[cfg(unix)] #[test] fn renamed() { if unavailable() { return; } }
            #[cfg(windows)] #[test] fn renamed() { check(); }
         }
         mod sibling { #[test] fn renamed() { check(); } }",
    )
    .expect("overlapping identities parse");
    assert_eq!(
        super::test_functions_reaching_early_exit(&syntax),
        ["nested::renamed -> nested::renamed"],
    );
}
use super::{EarlyExitReachability, FunctionExecutionClass};
use std::collections::{BTreeMap, BTreeSet};
