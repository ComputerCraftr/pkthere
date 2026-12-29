use super::release_evidence_policy::{TestContract, validate_contracts};
use std::collections::BTreeMap;

#[test]
fn old_test_name_with_a_weakened_body_cannot_satisfy_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file("#[test] fn stable_path_proof() { assert!(true); }")
        .expect("parse weakened evidence fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(
        path,
        "stable_path_proof",
        &["count_allocations", "production_send"],
    );
    let violations = validate_contracts(&parsed, &[contract]);
    assert_eq!(violations.len(), 2);
    assert!(
        violations
            .iter()
            .all(|violation| violation.contains("missing semantic operation"))
    );
}

#[test]
fn required_operations_in_literal_dead_code_cannot_satisfy_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "#[test] fn stable_path_proof() { if false { count_allocations(); production_send(); } }",
    )
    .expect("parse dead evidence fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(
        path,
        "stable_path_proof",
        &["count_allocations", "production_send"],
    );
    let violations = validate_contracts(&parsed, &[contract]);
    assert_eq!(violations.len(), 2);
    assert!(
        violations
            .iter()
            .all(|violation| violation.contains("missing semantic operation"))
    );
}

#[test]
fn reachable_helper_operations_satisfy_evidence_without_textual_inlining() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "fn production_core() { reserve_send(); complete_send(); }\
         #[test] fn stable_path_proof() { production_core(); }",
    )
    .expect("parse reachable helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(
        path,
        "stable_path_proof",
        &["reserve_send", "complete_send"],
    );
    assert!(validate_contracts(&parsed, &[contract]).is_empty());
}

#[test]
fn uncalled_lookalike_helper_cannot_satisfy_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "fn production_core() { reserve_send(); complete_send(); }\
         #[test] fn stable_path_proof() { assert!(true); }",
    )
    .expect("parse uncalled helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(
        path,
        "stable_path_proof",
        &["reserve_send", "complete_send"],
    );
    assert_eq!(validate_contracts(&parsed, &[contract]).len(), 2);
}

#[test]
fn recursive_helper_graph_is_rejected_instead_of_satisfying_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "fn first(depth: usize) { if depth > 0 { second(depth - 1); } }\
         fn second(depth: usize) { complete_send(); first(depth); }\
         #[test] fn stable_path_proof() { first(1); }",
    )
    .expect("parse recursive helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(path, "stable_path_proof", &["complete_send"]);
    assert!(
        validate_contracts(&parsed, &[contract])
            .iter()
            .any(|violation| violation.contains("recursive release-evidence helper graph"))
    );
}

#[test]
fn excessive_helper_depth_cannot_satisfy_release_evidence() {
    let path = "fixture.rs";
    let mut source = String::new();
    for index in 0..=super::function_logic::MAX_RESOLVED_CALL_DEPTH {
        if index == super::function_logic::MAX_RESOLVED_CALL_DEPTH {
            source.push_str(&format!("fn helper_{index}() {{ complete_send(); }}"));
        } else {
            source.push_str(&format!(
                "fn helper_{index}() {{ helper_{}(); }}",
                index + 1
            ));
        }
    }
    source.push_str("#[test] fn stable_path_proof() { helper_0(); }");
    let syntax = syn::parse_file(&source).expect("parse excessive-depth fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(path, "stable_path_proof", &["complete_send"]);
    assert!(
        validate_contracts(&parsed, &[contract])
            .iter()
            .any(|violation| violation.contains("helper depth exceeds"))
    );
}

#[test]
fn a_matching_body_without_a_runnable_test_cannot_own_evidence() {
    let path = "renamed.rs";
    for source in [
        "fn proof() { operation(); }",
        "#[test] #[ignore] fn proof() { operation(); }",
        "#[test] #[ignore = \"unavailable\"] fn proof() { operation(); }",
        "impl Decoy { fn proof() { operation(); } }",
        "fn outer() { #[test] fn proof() { operation(); } }",
        "#[cfg(test)] fn proof() { operation(); }",
    ] {
        let parsed =
            BTreeMap::from([(path, syn::parse_file(source).expect("parse owner fixture"))]);
        let contract = TestContract::new(path, "proof", &["operation"]);
        assert!(
            !validate_contracts(&parsed, &[contract]).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn one_runnable_test_cannot_own_duplicate_contracts() {
    let path = "renamed.rs";
    let syntax = syn::parse_file("mod nested { #[test] fn proof() { operation(); } }")
        .expect("parse nested test");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = TestContract::new(path, "proof", &["operation"]);
    assert!(validate_contracts(&parsed, &[contract]).is_empty());
    assert!(!validate_contracts(&parsed, &[contract, contract]).is_empty());
}

#[test]
fn a_bare_call_cannot_borrow_evidence_from_an_unrelated_module_or_method() {
    let path = "renamed.rs";
    for decoy in [
        "mod unrelated { fn helper() { operation(); } }",
        "impl Unrelated { fn helper() { operation(); } }",
        "fn unrelated() { fn helper() { operation(); } }",
    ] {
        let source = format!("{decoy} #[test] fn proof() {{ helper(); }}");
        let parsed =
            BTreeMap::from([(path, syn::parse_file(&source).expect("parse decoy fixture"))]);
        let contract = TestContract::new(path, "proof", &["operation"]);
        assert!(
            !validate_contracts(&parsed, &[contract]).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn helper_evidence_requires_a_direct_call_and_the_bound_receiver() {
    let path = "owners.rs";
    let contract =
        TestContract::new(path, "proof", &["operation"]).through(&["helper", "Owner::run"]);
    for (call, valid) in [
        ("let alias = &owner; alias.run();", true),
        (
            "let alias = &owner; let alias = Other {}; alias.run();",
            false,
        ),
        ("let alias = Other {}; alias.run();", false),
        ("let alias = &owner; if false { alias.run(); }", false),
        ("let alias = &owner; operation();", false),
    ] {
        let source = format!(
            "impl Owner {{ fn run(&self) {{ operation(); }} }}
             fn helper() {{ let owner = Owner {{}}; {call} }}
             #[test] fn proof() {{ helper(); }}"
        );
        let parsed = BTreeMap::from([(path, syn::parse_file(&source).expect("parse receiver"))]);
        assert_eq!(
            validate_contracts(&parsed, &[contract]).is_empty(),
            valid,
            "{call}"
        );
    }
}
