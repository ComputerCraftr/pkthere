use super::{TransitionContext, TransitionReview, parse, reconcile_transitions};
use std::collections::BTreeMap;

fn context() -> TransitionContext {
    TransitionContext {
        callable: "fn publish(&self, value: u64) { self.word.replace(value); }".to_owned(),
        owner_declaration: "struct NestedOwnerV92 { word: ExactWordV83 }".to_owned(),
        operation: "replace".to_owned(),
        primitive_context: Some(
            "impl ExactWordV83 { fn replace(&self, value: u64) {} }".to_owned(),
        ),
        invariant: "RENAMED-INVARIANT-17".to_owned(),
        transition: "published-v42".to_owned(),
        field: "word".to_owned(),
        expected_failure: None,
    }
}

fn review() -> TransitionReview {
    TransitionReview {
        context: context(),
        primitive_contract: "unique atomic publication".to_owned(),
        linearization_fact: "release makes initialized value visible".to_owned(),
        fact_invalidator: "retirement consumes publication generation".to_owned(),
        weakened_behavior: "reordered publication exposes uninitialized value".to_owned(),
        evidence: "exact actual-core positive and weakened failure".to_owned(),
    }
}

#[test]
fn duplicate_review_identity_is_rejected_in_each_typed_family() {
    let unsafe_fact = r#"{"protected_resource":"slot","exclusivity_proof":"unique token","unwind_behavior":"retained","evidence":"actual core"}"#;
    let transition = serde_json::to_string(&review()).expect("review serializes");
    for (family, fact) in [
        ("unsafe_reviews", unsafe_fact),
        ("transition_reviews", &transition),
    ] {
        let other = if family == "unsafe_reviews" {
            "transition_reviews"
        } else {
            "unsafe_reviews"
        };
        let source = format!(
            r#"{{"schema":2,"{other}":{{}},"{family}":{{"deep::renamed":{fact},"deep::renamed":{fact}}}}}"#
        );
        let error = parse(source.as_bytes()).err().expect("duplicate must fail");
        assert!(
            error.contains("duplicate review identity deep::renamed"),
            "{error}"
        );
    }
}

#[test]
fn registry_rejects_old_schema_unknown_families_and_unknown_proof_fields() {
    for source in [
        r#"{"schema":1,"unsafe_reviews":{},"transition_reviews":{}}"#.to_owned(),
        r#"{"schema":2,"unsafe_reviews":{},"transition_reviews":{},"approvals":{}}"#.to_owned(),
        r#"{"schema":2,"unsafe_reviews":{}}"#.to_owned(),
        format!(
            r#"{{"schema":2,"unsafe_reviews":{{}},"transition_reviews":{{"deep::renamed":{}}}}}"#,
            serde_json::to_string(&review())
                .expect("review serializes")
                .replacen("{", "{\"override\":true,", 1)
        ),
    ] {
        assert!(parse(source.as_bytes()).is_err(), "accepted {source}");
    }
}

#[test]
fn transition_review_reconciliation_rejects_missing_extra_stale_and_incomplete_facts() {
    let identity = "crate/lib|deep::renamed::publish".to_owned();
    let discovered = BTreeMap::from([(identity.clone(), context())]);
    let reviewed = BTreeMap::from([(identity.clone(), review())]);
    assert!(reconcile_transitions(&discovered, &reviewed).is_empty());
    let mut unresolved = context();
    unresolved.primitive_context = None;
    let mut invented_review = review();
    invented_review.context = unresolved.clone();
    assert!(
        reconcile_transitions(
            &BTreeMap::from([(identity.clone(), unresolved)]),
            &BTreeMap::from([(identity.clone(), invented_review)]),
        )[0]
        .contains("unresolved")
    );
    assert!(reconcile_transitions(&discovered, &BTreeMap::new())[0].contains("no reviewed"));
    assert!(reconcile_transitions(&BTreeMap::new(), &reviewed)[0].contains("no discovered"));
    let mut stale = review();
    stale
        .context
        .callable
        .push_str(" changed_signature_or_body");
    assert!(
        reconcile_transitions(&discovered, &BTreeMap::from([(identity.clone(), stale)]))[0]
            .contains("stale")
    );
    let mut incomplete = review();
    incomplete.linearization_fact.clear();
    assert!(
        reconcile_transitions(&discovered, &BTreeMap::from([(identity, incomplete)]))[0]
            .contains("incomplete")
    );
}
