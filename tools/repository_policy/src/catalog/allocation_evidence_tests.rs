use super::{
    OwnerRow, bind_allocation_execution_domains, collect_owner_markers, declared_owner_identities,
    discover_evidence_in_input, execution_rows_in_input, transfer_overlapping_authority_execution,
};
use crate::catalog::{EvidenceInput, EvidenceRow, evidence_row as authority_row};
use crate::function_logic::{CanonicalFunctionInput, collect_function_records_in_module};
use std::collections::{BTreeMap, BTreeSet};

fn input(body: &str) -> (CanonicalFunctionInput, BTreeMap<String, OwnerRow>) {
    let syntax = syn::parse_file(&format!(
        r#"
        mod renamed {{ mod deep {{
            #[doc = "pkthere-allocation-provider|allocation-count|closure-argument-0"]
            fn measure<F: FnOnce()>(action: F) -> ((), usize) {{ (action(), 0) }}
            #[doc = "pkthere-allocation-owner|owner-42|hot"]
            fn work() {{}}
            {body}
        }} }}
    "#
    ))
    .unwrap();
    let input = CanonicalFunctionInput {
        functions: collect_function_records_in_module(
            "unrelated.rs",
            &syntax,
            false,
            "target0".into(),
        ),
        modules: vec![("target0".into(), syntax)],
        types: BTreeMap::new(),
        enum_variants: BTreeMap::new(),
        standard_library_targets: ["target0".into()].into(),
    };
    let owners = BTreeMap::from([(
        "owner-42".into(),
        OwnerRow {
            owner_id: "owner-42".into(),
            kind: "hot".into(),
            platform: "all".into(),
            source: "unrelated.rs".into(),
            owner: "work".into(),
            owner_ast_hash: "fixture".into(),
        },
    )]);
    (input, owners)
}

fn evidence(body: &str) -> (usize, Vec<String>) {
    let (input, owners) = input(body);
    let mut errors = Vec::new();
    let rows = discover_evidence_in_input(&input, &owners, &mut errors);
    (rows.len(), errors)
}

fn authority_fixture(test: &str) -> EvidenceRow {
    authority_row(EvidenceInput {
        family: "authority",
        evidence_id: test,
        invariant_id: "shared-invariant",
        evidence_class: "production-core",
        scheduler: "native",
        test_name: test,
        source: "unrelated.rs",
        package: "fixture-package",
        target_flag: "--bin",
        target_name: "fixture-binary",
        executable: "fixture-test",
        execution_domain: "authority-model",
        compatible_platforms: Default::default(),
        capabilities: "-",
        ignored: false,
        isolation: "native-base",
        expected_failure: None,
    })
}

#[test]
fn allocation_rows_bind_their_own_generated_execution_domain() {
    let (input, owners) = input(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }
    "#,
    );
    let mut errors = Vec::new();
    let mut allocation = execution_rows_in_input(&input, &owners, &mut errors);
    let mut evidence = Vec::new();
    transfer_overlapping_authority_execution(&allocation, &mut evidence, &mut errors);
    bind_allocation_execution_domains(
        &mut allocation,
        Some(&BTreeSet::from(["linux".to_owned(), "macos".to_owned()])),
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(allocation.len(), 1);
    assert_eq!(allocation[0].execution_domain, "authority-model");
    assert_eq!(allocation[0].ci_phase, "allocation");
    assert_eq!(allocation[0].required_platforms, ["linux", "macos"]);
}

#[test]
fn overlapping_authority_test_transfers_to_one_allocation_execution_owner() {
    let (input, owners) = input(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }
    "#,
    );
    let mut errors = Vec::new();
    let allocation = execution_rows_in_input(&input, &owners, &mut errors);
    let mut evidence = vec![authority_fixture("renamed::deep::proof")];
    transfer_overlapping_authority_execution(&allocation, &mut evidence, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(evidence[0].ci_phase, "allocation");

    let mut duplicate = vec![
        authority_fixture("renamed::deep::proof"),
        authority_fixture("renamed::deep::proof"),
    ];
    transfer_overlapping_authority_execution(&allocation, &mut duplicate, &mut errors);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("multiple authority execution bindings"))
    );
}

#[test]
fn allocation_domain_binding_rejects_missing_or_cfg_disjoint_workflow_owners() {
    let (input, owners) = input(
        r#"
        #[cfg(target_os = "macos")]
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }
    "#,
    );
    let mut errors = Vec::new();
    let mut allocation = execution_rows_in_input(&input, &owners, &mut errors);
    bind_allocation_execution_domains(
        &mut allocation,
        Some(&BTreeSet::from(["linux".to_owned(), "macos".to_owned()])),
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(allocation[0].required_platforms, ["macos"]);

    errors.clear();
    bind_allocation_execution_domains(
        &mut allocation,
        Some(&BTreeSet::from(["linux".to_owned()])),
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("no workflow platform"))
    );
    assert!(allocation[0].required_platforms.is_empty());

    errors.clear();
    bind_allocation_execution_domains(&mut allocation, None, &mut errors);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("no generated workflow domain owner"))
    );
}

#[test]
fn reached_measured_helper_is_not_a_standalone_test() {
    let (rows, errors) = evidence(
        r#"
        fn helper() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { helper(); }
    "#,
    );
    assert_eq!(rows, 1);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn orphan_and_marked_non_test_helpers_are_rejected() {
    for body in [
        "fn helper() { measure(|| work()); }",
        r#"#[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn helper() { measure(|| work()); }"#,
    ] {
        let (rows, errors) = evidence(body);
        assert_eq!(rows, 0);
        assert!(!errors.is_empty());
    }
}

#[test]
fn measurement_classification_and_owner_cardinality_remain_exact() {
    let (_, errors) = evidence("#[test] fn proof() { measure(|| work()); }");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("exactly one classification"))
    );
    let (_, errors) = evidence(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn first() { measure(|| work()); }
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn second() { measure(|| work()); }
    "#,
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("duplicate allocation evidence"))
    );
    let (_, errors) = evidence(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { work(); measure(|| {}); }
    "#,
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("does not bind exact measured"))
    );
}

#[test]
fn instrumentation_supplement_is_not_zero_allocation_owner_evidence() {
    let (rows, errors) = evidence(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn owner_proof() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }
        #[test] #[doc = "pkthere-allocation-supplement|instrumentation-positive-control"]
        fn instrumentation() { let (_, count) = measure(|| work()); assert_eq!(count, 2); }
    "#,
    );
    assert_eq!(rows, 1);
    assert!(errors.is_empty(), "{errors:?}");
    let (rows, errors) = evidence(
        r#"
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn false_proof() { let (_, count) = measure(|| work()); assert_eq!(count, 2); }
    "#,
    );
    // Metadata remains available for development execution. The same source
    // still fails the strict allocation-policy phase before allocation audit.
    assert_eq!(rows, 1);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("executed zero-count assertion"))
    );
}

#[test]
fn execution_discovery_does_not_claim_a_nonzero_or_unbound_assertion_is_proof() {
    for body in [
        r#"#[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { let (_, count) = measure(|| work()); assert_eq!(count, 2); }"#,
        r#"#[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { work(); }"#,
    ] {
        let (input, owners) = input(body);
        let mut discovery_errors = Vec::new();
        let rows = execution_rows_in_input(&input, &owners, &mut discovery_errors);
        assert!(discovery_errors.is_empty(), "{discovery_errors:?}");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].owner_id, "owner-42");
        assert_eq!(rows[0].test, "renamed::deep::proof");
        let mut policy_errors = Vec::new();
        discover_evidence_in_input(&input, &owners, &mut policy_errors);
        assert!(
            !policy_errors.is_empty(),
            "development metadata cannot approve an allocation proof"
        );
    }
}

#[test]
fn exact_positive_proof_and_execution_discovery_return_identical_source_rows() {
    let (input, owners) = input(
        r#"#[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"]
        fn proof() { let (_, count) = measure(|| work()); assert_eq!(count, 0); }"#,
    );
    let mut discovery_errors = Vec::new();
    let rows = execution_rows_in_input(&input, &owners, &mut discovery_errors);
    let mut policy_errors = Vec::new();
    let proven = discover_evidence_in_input(&input, &owners, &mut policy_errors);
    assert!(discovery_errors.is_empty(), "{discovery_errors:?}");
    assert!(policy_errors.is_empty(), "{policy_errors:?}");
    assert_eq!(rows, proven);
}

#[test]
fn metadata_rejects_unresolved_non_test_and_conflicting_identities() {
    for (body, diagnostic) in [
        (
            r#"#[test] #[doc = "pkthere-allocation-evidence|missing-owner|invoke"] fn proof() {}"#,
            "unknown owner",
        ),
        (
            r#"#[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn helper() {}"#,
            "not an actual Rust test",
        ),
        (
            r#"#[test] #[doc = "pkthere-allocation-evidence|owner-42|invented"] fn proof() {}"#,
            "malformed structural",
        ),
        (
            r#"#[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn first() {}
        #[test] #[doc = "pkthere-allocation-evidence|owner-42|invoke"] fn second() {}"#,
            "conflicting test declarations",
        ),
    ] {
        let (input, owners) = input(body);
        let mut errors = Vec::new();
        execution_rows_in_input(&input, &owners, &mut errors);
        assert!(
            errors.iter().any(|error| error.contains(diagnostic)),
            "{errors:?}"
        );
    }
}

#[test]
fn declared_owner_identity_remains_visible_for_canonical_surface_reconciliation() {
    let syntax = syn::parse_file(
        r#"mod renamed { mod deep {
        #[doc = "pkthere-allocation-owner|owner-73|hot"] fn helper() {}
        }}"#,
    )
    .unwrap();
    let mut markers = BTreeMap::new();
    collect_owner_markers("unrelated.rs", &syntax.items, &mut markers);
    let mut discovery_errors = Vec::new();
    let owners = declared_owner_identities(markers, &mut discovery_errors);
    assert!(discovery_errors.is_empty(), "{discovery_errors:?}");
    assert_eq!(owners["owner-73"].owner, "<free>::helper");
}
