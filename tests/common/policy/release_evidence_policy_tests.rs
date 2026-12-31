use super::release_evidence_policy::{Obligation, validate_contracts};
use std::collections::BTreeMap;

#[test]
fn old_test_name_with_a_weakened_body_cannot_satisfy_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "#[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { assert!(true); }",
    )
    .expect("parse weakened evidence fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["count_allocations", "production_send"]);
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
        "#[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { if false { count_allocations(); production_send(); } }",
    )
    .expect("parse dead evidence fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["count_allocations", "production_send"]);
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
         #[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { production_core(); }",
    )
    .expect("parse reachable helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["reserve_send", "complete_send"]);
    assert!(validate_contracts(&parsed, &[contract]).is_empty());
}

#[test]
fn uncalled_lookalike_helper_cannot_satisfy_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "fn production_core() { reserve_send(); complete_send(); }\
         #[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { assert!(true); }",
    )
    .expect("parse uncalled helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["reserve_send", "complete_send"]);
    assert_eq!(validate_contracts(&parsed, &[contract]).len(), 2);
}

#[test]
fn recursive_helper_graph_is_rejected_instead_of_satisfying_evidence() {
    let path = "fixture.rs";
    let syntax = syn::parse_file(
        "fn first(depth: usize) { if depth > 0 { second(depth - 1); } }\
         fn second(depth: usize) { complete_send(); first(depth); }\
         #[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { first(1); }",
    )
    .expect("parse recursive helper fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["complete_send"]);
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
    source.push_str(
        "#[doc = \"evidence: fixture-owner\"] #[test] fn stable_path_proof() { helper_0(); }",
    );
    let syntax = syn::parse_file(&source).expect("parse excessive-depth fixture");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["complete_send"]);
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
        "#[doc = \"evidence: fixture-owner\"] fn proof() { operation(); }",
        "#[doc = \"evidence: fixture-owner\"] #[test] #[ignore] fn proof() { operation(); }",
        "#[doc = \"evidence: fixture-owner\"] #[test] #[ignore = \"unavailable\"] fn proof() { operation(); }",
        "impl Decoy { #[doc = \"evidence: fixture-owner\"] fn proof() { operation(); } }",
        "fn outer() { #[doc = \"evidence: fixture-owner\"] #[test] fn proof() { operation(); } }",
        "#[cfg(test)] #[doc = \"evidence: fixture-owner\"] fn proof() { operation(); }",
    ] {
        let parsed =
            BTreeMap::from([(path, syn::parse_file(source).expect("parse owner fixture"))]);
        let contract = Obligation::positive("fixture-owner", &["operation"]);
        assert!(
            !validate_contracts(&parsed, &[contract]).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn one_runnable_test_cannot_own_duplicate_contracts() {
    let path = "renamed.rs";
    let syntax = syn::parse_file(
        "mod nested { #[doc = \"evidence: fixture-owner\"] #[test] fn proof() { operation(); } }",
    )
    .expect("parse nested test");
    let parsed = BTreeMap::from([(path, syntax)]);
    let contract = Obligation::positive("fixture-owner", &["operation"]);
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
        let source = format!(
            "{decoy} #[doc = \"evidence: fixture-owner\"] #[test] fn proof() {{ helper(); }}"
        );
        let parsed =
            BTreeMap::from([(path, syn::parse_file(&source).expect("parse decoy fixture"))]);
        let contract = Obligation::positive("fixture-owner", &["operation"]);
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
        Obligation::positive("fixture-owner", &["operation"]).through(&["helper", "Owner::run"]);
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
             #[doc = \"evidence: fixture-owner\"] #[test] fn proof() {{ helper(); }}"
        );
        let parsed = BTreeMap::from([(path, syn::parse_file(&source).expect("parse receiver"))]);
        assert_eq!(
            validate_contracts(&parsed, &[contract]).is_empty(),
            valid,
            "{call}"
        );
    }
}

#[test]
fn tagged_owners_follow_renames_and_reject_missing_or_duplicate_definitions() {
    let requirement = Obligation::positive("stable-operation", &["publish"]);
    let source = r#"mod relocated {
        #[doc = "evidence: stable-operation"] #[test] fn renamed() { publish(); }
    }"#;
    let syntax = syn::parse_file(source).expect("renamed fixture");
    let mut files = BTreeMap::from([("src/moved.rs", syntax)]);
    assert!(validate_contracts(&files, &[requirement]).is_empty());
    files.insert(
        "src/second.rs",
        syn::parse_file(source).expect("second owner"),
    );
    assert!(!validate_contracts(&files, &[requirement]).is_empty());
    files.insert(
        "src/second.rs",
        syn::parse_file(r#"#[doc = "evidence: extra"] #[test] fn other() { publish(); }"#)
            .expect("extra proof"),
    );
    assert!(
        validate_contracts(&files, &[requirement])
            .iter()
            .any(|failure| failure.contains("unexpected evidence owner extra"))
    );
    files.clear();
    assert!(!validate_contracts(&files, &[requirement]).is_empty());
    for replacement in [
        "#[test] fn renamed() { publish(); }",
        r#"#[doc = "evidence: stable-operation"] #[test] fn renamed() {}"#,
        r#"#[doc = "evidence: another"] #[test] fn renamed() { publish(); }"#,
        r#"#[doc = "evidence: stable-operation"] #[doc = "evidence: stable-operation"] #[test] fn renamed() { publish(); }"#,
        r#"#[doc = "evidence: stable-operation"] #[cfg_attr(test, ignore)] #[test] fn renamed() { publish(); }"#,
    ] {
        files.insert(
            "src/moved.rs",
            syn::parse_file(replacement).expect("replacement"),
        );
        assert!(
            !validate_contracts(&files, &[requirement]).is_empty(),
            "{replacement}"
        );
    }
}

#[test]
fn panic_controls_require_their_exact_expected_failure_and_an_independent_owner() {
    let control = Obligation::panic("weakened", &["model"], "lost publication");
    let rejection = Obligation::rejection("weakened", &["model"]);
    let mut files = BTreeMap::new();
    for (annotation, expected) in [
        ("", false),
        ("#[should_panic]", false),
        (r#"#[should_panic(expected = "wrong cause")]"#, false),
        (r#"#[should_panic(expected = "lost publication")]"#, true),
    ] {
        let source = format!(
            r#"#[test] #[doc = "evidence: weakened"] {annotation} fn changed() {{ model(); }}"#
        );
        files.insert("src/control.rs", syn::parse_file(&source).expect("control"));
        assert_eq!(validate_contracts(&files, &[control]).is_empty(), expected);
        assert_eq!(
            validate_contracts(&files, &[rejection]).is_empty(),
            annotation.is_empty()
        );
    }
    let positive = Obligation::positive("positive", &["publish"]);
    let missing_control = BTreeMap::from([(
        "src/positive.rs",
        syn::parse_file(r#"#[doc = "evidence: positive"] #[test] fn valid() { publish(); }"#)
            .expect("positive only"),
    )]);
    assert_eq!(
        validate_contracts(&missing_control, &[positive, control]),
        ["weakened: missing evidence owner"]
    );
    files.insert(
        "src/hidden.rs",
        syn::parse_file("#[test] #[should_panic] fn extra() {}").expect("extra"),
    );
    assert!(!validate_contracts(&files, &[control]).is_empty());
}

#[test]
fn evidence_requires_each_helper_path_even_when_a_sibling_has_the_same_operations() {
    let syntax = syn::parse_file(
        r#"
        fn live() { reserve(); commit(); }
        fn weakened() { reserve(); }
        #[test] #[doc = "evidence: handoff"] fn renamed() { live(); weakened(); }
    "#,
    )
    .expect("helper paths");
    let files = BTreeMap::from([("src/fixture.rs", syntax)]);
    let base = Obligation::positive("handoff", &["reserve", "commit"]);
    let violations = validate_contracts(
        &files,
        &[base.through(&["live"]), base.through(&["weakened"])],
    );
    assert_eq!(violations.len(), 1);
    assert!(violations[0].contains("missing semantic operation commit"));
}
