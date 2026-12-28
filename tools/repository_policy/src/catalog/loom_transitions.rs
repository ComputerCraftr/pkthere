//! Source-bound transition facts supplement execution reachability. A test
//! label or a constructor cannot substitute for an exact core operation.
use super::loom_reachability::{ProductionReachabilityIndex, exact_weakened_candidates};
use super::{EvidenceRow, doc_markers};
use crate::function_logic::{FunctionRecord, loom_condition_requirements, qualified_function_name};
use crate::inventory::{CanonicalOwnerIdentity, OwnerFieldDefinition};
use crate::reviewed_facts::{TransitionContext, TransitionReview, reconcile_transitions};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned;
use syn::visit::Visit;

mod owner_binding;
#[cfg(test)]
mod owner_binding_tests;
mod storage_path;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TransitionKey {
    invariant: String,
    transition: String,
    owner: CanonicalOwnerIdentity,
    field: String,
}

struct TransitionFact<'a> {
    key: TransitionKey,
    function: &'a FunctionRecord,
    identity: String,
    expected_failure: Option<String>,
    declaration_attributes: Vec<syn::Attribute>,
}

pub(super) struct TransitionOwners {
    fields: Vec<OwnerFieldDefinition>,
    callables: BTreeMap<String, Vec<CanonicalOwnerIdentity>>,
    bindings: owner_binding::OwnerBindings,
}

pub(super) fn validate_transition_bindings(
    rows: &[EvidenceRow],
    reachability: &ProductionReachabilityIndex,
    owners: &TransitionOwners,
    reviewed: &BTreeMap<String, TransitionReview>,
) -> Vec<String> {
    let (mut errors, proposals) = analyze_transition_bindings(rows, reachability, owners);
    errors.extend(reconcile_transitions(&proposals, reviewed));
    errors
}

fn analyze_transition_bindings(
    rows: &[EvidenceRow],
    reachability: &ProductionReachabilityIndex,
    owners: &TransitionOwners,
) -> (Vec<String>, BTreeMap<String, TransitionContext>) {
    let mut proposals = BTreeMap::new();
    let mut errors = Vec::new();
    let mut facts = Vec::new();
    let storage_paths = storage_path::StoragePaths::new(owners);
    for function in &reachability.functions {
        for marker in doc_markers(function) {
            let parts = marker.split('|').collect::<Vec<_>>();
            let Some(kind @ ("pkthere-core-transition" | "pkthere-core-weakening")) =
                parts.first().copied()
            else {
                continue;
            };
            let weakening = kind == "pkthere-core-weakening";
            let identity = qualified_function_name(function);
            if parts.len() != if weakening { 6 } else { 5 }
                || parts.iter().any(|part| part.is_empty())
            {
                errors.push(format!("{identity}: malformed core transition fact"));
                continue;
            }
            let Some(bound_owners) = owners
                .callables
                .get(&identity)
                .filter(|owners| !owners.is_empty())
            else {
                errors.push(format!(
                    "{identity}: transition fact has no exact inherent core owner"
                ));
                continue;
            };
            let mut operation = ExactFieldOperation {
                field: parts[3],
                operation: parts[4],
                executed: &function.execution_call_sites,
                found: false,
            };
            operation.visit_block(&function.syntax);
            let applicable = if weakening {
                function.is_test && !reachability.is_production(&identity)
            } else {
                !function.is_test && reachability.is_production(&identity)
            };
            if !operation.found
                || !applicable
                || loom_condition_requirements(&function.context_attributes).is_none()
            {
                errors.push(format!("{identity}: core transition fact lacks unique declared field, exact operation, or applicable production/test domain"));
                continue;
            }
            for owner in bound_owners {
                let storage = if parts[3].contains('.') {
                    let Some(storage) = storage_paths.resolve(function, owner, parts[3]) else {
                        errors.push(format!(
                            "{identity}: transition fact has unresolved typed storage path"
                        ));
                        continue;
                    };
                    Some(storage)
                } else {
                    None
                };
                let definitions = owners
                    .fields
                    .iter()
                    .filter(|definition| &definition.identity == owner)
                    .collect::<Vec<_>>();
                if !matches!(definitions.as_slice(), [definition] if (storage.is_some() || definition.fields.contains(parts[3])) && !crate::attributes_require_test(&definition.attributes))
                {
                    errors.push(format!(
                        "{identity}: transition fact has no unique canonical production owner field"
                    ));
                    continue;
                }
                let context = TransitionContext {
                    callable: format!(
                        "{} {} {:?};{}",
                        function.signature.to_token_stream(),
                        function.syntax.to_token_stream(),
                        function
                            .context_attributes
                            .iter()
                            .map(|attr| attr.to_token_stream().to_string())
                            .collect::<Vec<_>>(),
                        function.review_binding_context()
                    ),
                    owner_declaration: storage
                        .as_ref()
                        .map(|storage| storage.context.clone())
                        .unwrap_or_else(|| {
                            format!(
                                "{};{:?}",
                                definitions[0].declaration,
                                definitions[0]
                                    .attributes
                                    .iter()
                                    .map(|attr| attr.to_token_stream().to_string())
                                    .collect::<Vec<_>>()
                            )
                        }),
                    operation: parts[4].to_owned(),
                    primitive_context: if storage.is_some() {
                        None
                    } else {
                        primitive_context(
                            function,
                            definitions[0],
                            parts[3],
                            parts[4],
                            owners,
                            reachability,
                        )
                    },
                    invariant: parts[1].to_owned(),
                    transition: parts[2].to_owned(),
                    field: parts[3].to_owned(),
                    expected_failure: weakening.then(|| parts[5].to_owned()),
                };
                let review_identity = format!(
                    "{}/{}/{:?}|{}::{}|{}|{}|{}|{}",
                    owner.target.package,
                    owner.target.name,
                    owner.target.kinds,
                    owner.module.join("::"),
                    owner.name,
                    function.name,
                    parts[1],
                    parts[2],
                    kind
                );
                if proposals.insert(review_identity.clone(), context).is_some() {
                    errors.push(format!(
                        "{review_identity}: duplicate transition review proposal"
                    ));
                }
                facts.push(TransitionFact {
                    key: TransitionKey {
                        invariant: parts[1].to_owned(),
                        transition: parts[2].to_owned(),
                        owner: owner.clone(),
                        field: parts[3].to_owned(),
                    },
                    function,
                    identity: identity.clone(),
                    expected_failure: weakening.then(|| parts[5].to_owned()),
                    declaration_attributes: storage
                        .map(|storage| storage.attributes)
                        .unwrap_or_else(|| definitions[0].attributes.clone()),
                });
            }
        }
    }
    let mut used = BTreeSet::new();
    let mut unique_facts = BTreeSet::new();
    for fact in &facts {
        if !unique_facts.insert((
            fact.identity.clone(),
            fact.key.clone(),
            fact.expected_failure.clone(),
        )) {
            errors.push(format!(
                "{}: duplicate exact transition fact",
                fact.identity
            ));
        }
    }
    for positive in rows
        .iter()
        .filter(|row| row.scheduler == "loom" && row.evidence_class == "production-core")
    {
        let Some(entry) = reachability.entry_function(positive) else {
            errors.push(format!(
                "{}::{}: ProductionCore evidence has no unique source-bound test entry",
                positive.source, positive.test_name
            ));
            continue;
        };
        let Some(domain) = loom_condition_requirements(&entry.context_attributes) else {
            errors.push(format!(
                "{}::{}: transition evidence execution domain is unresolved",
                positive.source, positive.test_name
            ));
            continue;
        };
        let claims = reachability
            .entry_function(positive)
            .map(doc_markers)
            .unwrap_or_default()
            .into_iter()
            .filter(|marker| marker.starts_with("pkthere-exercises-transition|"))
            .collect::<Vec<_>>();
        let mut required = BTreeSet::new();
        let valid_claims = claims.iter().all(|claim| {
            let parts = claim.split('|').collect::<Vec<_>>();
            parts.len() == 3
                && parts[1] == positive.invariant_id
                && !parts[2].is_empty()
                && required.insert(parts[2].to_owned())
        });
        if !valid_claims || required.is_empty() {
            errors.push(format!("{}::{}: ProductionCore evidence has no exact nonduplicated invariant transition obligation", positive.source, positive.test_name));
            continue;
        }
        let reached = reachability.reached_identities(positive);
        let transitions = facts
            .iter()
            .filter(|fact| {
                fact.expected_failure.is_none()
                    && fact.key.invariant == positive.invariant_id
                    && required.contains(&fact.key.transition)
                    && domain_implies(&domain, fact.function)
                    && attributes_implied(&domain, &fact.declaration_attributes)
                    && owner_matches_row(&fact.key.owner, positive)
                    && reached.contains(&fact.identity)
            })
            .collect::<Vec<_>>();
        if transitions
            .iter()
            .map(|fact| fact.key.transition.clone())
            .collect::<BTreeSet<_>>()
            != required
        {
            errors.push(format!(
                "{}::{}: ProductionCore evidence reaches no invariant-bound core transition",
                positive.source, positive.test_name
            ));
            continue;
        }
        for transition in transitions {
            let unique = facts
                .iter()
                .filter(|fact| fact.expected_failure.is_none() && fact.key == transition.key)
                .count()
                == 1;
            let mut controls = Vec::new();
            for control in exact_weakened_candidates(rows, positive) {
                if !owner_matches_row(&transition.key.owner, control) {
                    continue;
                }
                if !reachability
                    .entry_function(control)
                    .is_some_and(|entry| domain_implies(&domain, entry))
                {
                    continue;
                }
                let reached_control = reachability.reached_identities(control);
                controls.extend(facts.iter().filter(|fact| {
                    fact.key == transition.key
                        && fact.expected_failure.is_some()
                        && fact.expected_failure == control.expected_failure
                        && domain_implies(&domain, fact.function)
                        && attributes_implied(&domain, &fact.declaration_attributes)
                        && fact
                            .function
                            .target_mask
                            .overlaps(transition.function.target_mask)
                        && reached_control.contains(&fact.identity)
                }));
            }
            if !unique || controls.is_empty() {
                errors.push(format!("{}::{}: transition {} has no unique same-core, same-field, exact-failure weakening", positive.source, positive.test_name, transition.key.transition));
                continue;
            }
            used.insert((
                transition.identity.clone(),
                transition.key.clone(),
                transition.expected_failure.clone(),
            ));
            used.extend(controls.iter().map(|fact| {
                (
                    fact.identity.clone(),
                    fact.key.clone(),
                    fact.expected_failure.clone(),
                )
            }));
        }
    }
    for fact in facts {
        if !used.contains(&(
            fact.identity.clone(),
            fact.key.clone(),
            fact.expected_failure.clone(),
        )) {
            errors.push(format!(
                "{}: core transition fact has no bidirectionally bound positive/control evidence",
                fact.identity
            ));
        }
    }
    (errors, proposals)
}

fn owner_matches_row(owner: &CanonicalOwnerIdentity, row: &EvidenceRow) -> bool {
    owner.target.package == row.package
        && row
            .target_name
            .as_ref()
            .is_none_or(|name| name == &owner.target.name)
        && row
            .target_flag
            .strip_prefix("--")
            .is_some_and(|kind| owner.target.kinds.contains(kind))
}

fn primitive_context(
    transition: &FunctionRecord,
    definition: &OwnerFieldDefinition,
    field: &str,
    operation: &str,
    owners: &TransitionOwners,
    reachability: &ProductionReachabilityIndex,
) -> Option<String> {
    if !definition.generics.params.is_empty() {
        return None;
    }
    let syn::Type::Path(ty) = definition.field_types.get(field)? else {
        return None;
    };
    if ty.qself.is_some()
        || ty.path.leading_colon.is_some()
        || ty
            .path
            .segments
            .iter()
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
    {
        return None;
    }
    let path = ty
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>();
    let primitive_owner = owners.bindings.resolve_type(&definition.identity, &path)?;
    let primitive_definitions = owners
        .fields
        .iter()
        .filter(|item| item.identity == primitive_owner)
        .collect::<Vec<_>>();
    let [primitive_definition] = primitive_definitions.as_slice() else {
        return None;
    };
    let candidates = reachability
        .functions
        .iter()
        .filter(|function| {
            function.name == operation
                && function.has_receiver
                && owners
                    .callables
                    .get(&qualified_function_name(function))
                    .is_some_and(|bound| bound.as_slice() == [primitive_owner.clone()])
        })
        .collect::<Vec<_>>();
    let [primitive] = candidates.as_slice() else {
        return None;
    };
    let domain = loom_condition_requirements(&transition.context_attributes)?;
    // This bounded leaf proof does not guess through aliases, generics, trait
    // dispatch, wrappers, or downstream operations. Those remain review-open.
    let mut leaf = PrimitiveLeaf::default();
    leaf.visit_block(&primitive.syntax);
    if leaf.unresolved
        || primitive.is_test
        || !reachability.is_production(&qualified_function_name(primitive))
        || !primitive_definition.generics.params.is_empty()
        || !primitive.signature.generics.params.is_empty()
        || !domain_implies(&domain, primitive)
        || !attributes_implied(&domain, &primitive_definition.attributes)
    {
        return None;
    }
    Some(format!(
        "{};{:?};{} {} {};{}",
        primitive_definition.declaration,
        primitive_definition
            .attributes
            .iter()
            .map(|attr| attr.to_token_stream().to_string())
            .collect::<Vec<_>>(),
        primitive.signature.to_token_stream(),
        primitive.syntax.to_token_stream(),
        primitive.cfg_domain,
        primitive.review_binding_context()
    ))
}

#[derive(Default)]
struct PrimitiveLeaf {
    unresolved: bool,
}

impl<'ast> Visit<'ast> for PrimitiveLeaf {
    fn visit_expr_call(&mut self, _: &'ast syn::ExprCall) {
        self.unresolved = true;
    }
    fn visit_expr_method_call(&mut self, _: &'ast syn::ExprMethodCall) {
        self.unresolved = true;
    }
    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        self.unresolved = true;
    }
}

fn domain_implies(domain: &BTreeMap<String, bool>, function: &FunctionRecord) -> bool {
    attributes_implied(domain, &function.context_attributes)
}

fn attributes_implied(domain: &BTreeMap<String, bool>, attributes: &[syn::Attribute]) -> bool {
    loom_condition_requirements(attributes).is_some_and(|required| {
        required
            .iter()
            .all(|(atom, value)| domain.get(atom) == Some(value))
    })
}

struct ExactFieldOperation<'a> {
    field: &'a str,
    operation: &'a str,
    executed: &'a BTreeSet<(usize, usize)>,
    found: bool,
}

impl Visit<'_> for ExactFieldOperation<'_> {
    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        let location = call.span().start();
        let matched = storage_path::receiver_path(&call.receiver)
            .is_some_and(|path| path.join(".") == self.field);
        if self.executed.contains(&(location.line, location.column))
            && call.method == self.operation
            && !call.args.is_empty()
            && matched
        {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

#[cfg(test)]
mod tests {
    use super::owner_binding::{bind_function_owners, owner_names};
    use super::{
        ProductionReachabilityIndex, TransitionOwners, analyze_transition_bindings,
        owner_matches_row,
    };
    use crate::catalog::EvidenceRow;
    use crate::function_logic::ExternalCallbackContracts;
    use crate::inventory::{
        CallableCollector, CargoSourceDomain, CargoTargetIdentity, RustModuleContext,
    };
    use crate::reviewed_facts::{TransitionContext, TransitionReview, reconcile_transitions};
    use std::collections::{BTreeMap, BTreeSet};
    use syn::visit::Visit;

    fn row(class: &str, test: &str, failure: Option<&str>) -> EvidenceRow {
        EvidenceRow {
            family: "authority".to_owned(),
            evidence_id: test.to_owned(),
            invariant_id: "RENAMED-INVARIANT-72".to_owned(),
            evidence_class: class.to_owned(),
            scheduler: "loom".to_owned(),
            test_name: format!("suite::{test}"),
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
            expected_failure: failure.map(str::to_owned),
        }
    }

    fn violations(
        positive: &str,
        negative: &str,
        weak_field: &str,
        weak_body: &str,
        failure: &str,
    ) -> Vec<String> {
        violations_in_domain(positive, negative, weak_field, weak_body, failure, "", "")
    }

    fn violations_in_domain(
        positive: &str,
        negative: &str,
        weak_field: &str,
        weak_body: &str,
        failure: &str,
        weak_cfg: &str,
        extra_owners: &str,
    ) -> Vec<String> {
        let source = format!(
            r#"
            struct WordV82; impl WordV82 {{ fn replace(&self, _: u64) {{}} }}
            struct CoreV73 {{ slot_v64: WordV82, other_v61: WordV82 }}
            {extra_owners}
            impl CoreV73 {{
                fn new() -> Self {{ Self {{ slot_v64: WordV82, other_v61: WordV82 }} }}
                #[doc = "pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace"]
                fn advance(&self) {{ self.slot_v64.replace(1); }}
                #[cfg(test)]
                {weak_cfg}
                #[doc = "pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|{weak_field}|replace|exact invalidation"]
                fn weakened(&self) {{ {weak_body} }}
            }}
            #[cfg(test)] mod suite {{
                use crate::CoreV73;
                #[test] #[doc = "pkthere-exercises-transition|RENAMED-INVARIANT-72|advance-v21"] fn positive() {{ {positive} }}
                #[test] #[should_panic(expected = "{failure}")] fn negative() {{ {negative} }}
            }}
        "#
        );
        fixture_analysis(&source, failure).0
    }

    fn fixture_analysis(
        source: &str,
        failure: &str,
    ) -> (Vec<String>, BTreeMap<String, TransitionContext>) {
        fixture_analysis_in_scope(source, failure, "suite")
    }

    fn fixture_analysis_in_scope(
        source: &str,
        failure: &str,
        scope: &str,
    ) -> (Vec<String>, BTreeMap<String, TransitionContext>) {
        let syntax = syn::parse_file(source).expect("transition fixture parses");
        let sources = [("src/lib.rs".to_owned(), &syntax)];
        let reachability = ProductionReachabilityIndex::from_sources(
            &sources,
            &BTreeSet::from(["src/lib.rs".to_owned()]),
            &BTreeMap::from([("src/lib.rs".to_owned(), BTreeSet::from(["src".to_owned()]))]),
            &ExternalCallbackContracts::default(),
        );
        let context = fixture_context();
        let mut collector = CallableCollector::new(std::path::Path::new("src/lib.rs"));
        collector.visit_file(&syntax);
        let fields = collector.owner_fields_in_context(&context);
        let roots = BTreeSet::from(["src".to_owned()]);
        let names = owner_names(
            &fields,
            &BTreeMap::from([(context.target.clone(), "src".into())]),
        );
        let imports =
            crate::function_logic::module_imports_in_modules(&[("src".into(), &syntax)], true);
        let owners = TransitionOwners {
            callables: reachability
                .functions
                .iter()
                .map(|function| {
                    (
                        crate::function_logic::qualified_function_name(function),
                        bind_function_owners(function, &context, &roots, &imports, &names),
                    )
                })
                .collect(),
            fields,
            bindings: super::owner_binding::OwnerBindings {
                roots,
                imports,
                names,
                targets: BTreeMap::from([(context.target.clone(), "src".into())]),
            },
        };
        let mut rows = [
            row("production-core", "positive", None),
            row("negative-control", "negative", Some(failure)),
        ];
        rows[0].test_name = format!("{scope}::positive");
        rows[1].test_name = format!("{scope}::negative");
        analyze_transition_bindings(&rows, &reachability, &owners)
    }

    #[test]
    fn missing_or_ambiguous_renamed_model_entry_cannot_silently_pass() {
        for source in [
            "#[cfg(test)] mod suite { #[test] fn different() {} }",
            "#[cfg(test)] mod suite { #[cfg(feature = \"one\")] #[test] fn positive() {} #[cfg(feature = \"two\")] #[test] fn positive() {} }",
        ] {
            let (errors, _) = fixture_analysis(source, "exact invalidation");
            assert!(
                errors.iter().any(|error| error
                    .contains("ProductionCore evidence has no unique source-bound test entry")),
                "missing or ambiguous production entry must fail closed: {errors:?}"
            );
        }
    }

    #[test]
    fn inherited_model_domain_disjunction_preserves_exact_transition_and_weakening() {
        let errors = |guard: &str, weak_guard: &str| {
            let source = format!(
                r#"
                struct WordV82; impl WordV82 {{ fn replace(&self, _: u64) {{}} }}
                struct CoreV73 {{ slot_v64: WordV82 }}
                impl CoreV73 {{
                    fn new() -> Self {{ Self {{ slot_v64: WordV82 }} }}
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace"]
                    fn advance(&self) {{ self.slot_v64.replace(1); }}
                    #[cfg(test)] {weak_guard}
                    #[doc="pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace|exact invalidation"]
                    fn weakened(&self) {{ self.slot_v64.replace(2); }}
                }}
                {guard} mod deep_v92 {{ mod renamed_v83 {{
                    use crate::CoreV73;
                    #[test] #[doc="pkthere-exercises-transition|RENAMED-INVARIANT-72|advance-v21"]
                    fn positive() {{ CoreV73::advance(&CoreV73::new()); }}
                    #[test] #[should_panic(expected="exact invalidation")]
                    fn negative() {{ CoreV73::weakened(&CoreV73::new()); }}
                }} }}
            "#
            );
            fixture_analysis_in_scope(&source, "exact invalidation", "deep_v92::renamed_v83").0
        };
        let entailed = "#[cfg(any(test, feature=\"profile_v91\"))]";
        assert!(
            errors(entailed, entailed).is_empty(),
            "entailed guard must preserve the exact core pair"
        );
        for guard in [
            "#[cfg(any(not(test), feature=\"profile_v91\"))]",
            "#[cfg(any(feature=\"profile_v91\", feature=\"foreign_v84\"))]",
            "#[cfg(not(any(test, feature=\"profile_v91\")))]",
            "#[cfg(any(test, unsupported_v82(unknown_v93)))]",
        ] {
            assert!(
                !errors(guard, "").is_empty(),
                "unproved positive guard accepted: {guard}"
            );
            assert!(
                !errors(entailed, guard).is_empty(),
                "unproved weakening borrowed proof: {guard}"
            );
        }
    }

    #[test]
    fn classified_reached_pair_cannot_replace_an_exact_transition_obligation() {
        let source = r#"
            struct WordV82; impl WordV82 { fn replace(&self, _: u64) {} }
            struct CoreV73 { slot_v64: WordV82 }
            impl CoreV73 {
                fn new() -> Self { Self { slot_v64: WordV82 } }
                #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace"]
                fn advance(&self) { self.slot_v64.replace(1); }
                #[cfg(test)]
                #[doc="pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace|exact invalidation"]
                fn weakened(&self) { self.slot_v64.replace(2); }
            }
            #[cfg(test)] mod deep_v92 { mod renamed_v83 {
                use crate::CoreV73;
                #[test] fn positive() { CoreV73::advance(&CoreV73::new()); }
                #[test] #[should_panic(expected="exact invalidation")]
                fn negative() { CoreV73::weakened(&CoreV73::new()); }
            } }
        "#;
        let (errors, proposals) =
            fixture_analysis_in_scope(source, "exact invalidation", "deep_v92::renamed_v83");
        assert_eq!(
            proposals.len(),
            2,
            "both exact core operations are discovered"
        );
        assert!(
            errors.iter().any(|error| error.contains(
                "ProductionCore evidence has no exact nonduplicated invariant transition obligation"
            )),
            "an evidence class must not implicitly claim every reached transition: {errors:?}"
        );
        assert_eq!(
            errors
                .iter()
                .filter(|error| error.contains(
                    "core transition fact has no bidirectionally bound positive/control evidence"
                ))
                .count(),
            2
        );
    }

    #[test]
    fn generic_trait_contract_without_exact_implementation_does_not_mint_review_context() {
        let source = r#"
            trait OperationV82 { fn replace(&self, value: u64); }
            struct GenuineV83; impl OperationV82 for GenuineV83 { fn replace(&self, _: u64) {} }
            struct DecoyV84; impl OperationV82 for DecoyV84 { fn replace(&self, _: u64) { panic!("not atomic") } }
            struct CoreV73<Word> { slot_v64: Word }
            impl<Word: OperationV82> CoreV73<Word> {
                fn new(word: Word) -> Self { Self { slot_v64: word } }
                #[doc = "pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace"]
                fn advance(&self) { self.slot_v64.replace(1); }
                #[cfg(test)]
                #[doc = "pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace|exact invalidation"]
                fn weakened(&self) { self.slot_v64.replace(2); }
            }
            #[cfg(test)] mod suite {
                use crate::{CoreV73, GenuineV83};
                #[test] #[doc = "pkthere-exercises-transition|RENAMED-INVARIANT-72|advance-v21"]
                fn positive() { CoreV73::advance(&CoreV73::new(GenuineV83)); }
                #[test] #[should_panic(expected = "exact invalidation")]
                fn negative() { CoreV73::weakened(&CoreV73::new(GenuineV83)); }
            }
        "#;
        let (_, proposals) = fixture_analysis(source, "exact invalidation");
        assert_eq!(
            proposals.len(),
            2,
            "both generic operations must remain discoverable"
        );
        assert!(
            proposals
                .values()
                .all(|context| context.primitive_context.is_none()),
            "an unrelated trait impl cannot inherit a reviewed concrete primitive: {proposals:?}"
        );
    }

    #[test]
    fn reviewed_transition_context_tracks_signature_shadowing_owner_and_primitive_changes() {
        let source = r#"
            struct WordV82; impl WordV82 { fn replace(&self, _: u64) {} }
            struct CoreV73 { slot_v64: WordV82 }
            impl CoreV73 {
                fn new() -> Self { Self { slot_v64: WordV82 } }
                #[doc = "pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace"]
                fn advance(&self) { let value = 1; self.slot_v64.replace(value); }
                #[cfg(test)]
                #[doc = "pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace|exact invalidation"]
                fn weakened(&self) { self.slot_v64.replace(2); }
            }
            #[cfg(test)] mod suite {
                use crate::CoreV73;
                #[test] #[doc = "pkthere-exercises-transition|RENAMED-INVARIANT-72|advance-v21"]
                fn positive() { CoreV73::advance(&CoreV73::new()); }
                #[test] #[should_panic(expected = "exact invalidation")]
                fn negative() { CoreV73::weakened(&CoreV73::new()); }
            }
        "#;
        let (errors, proposals) = fixture_analysis(source, "exact invalidation");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(proposals.len(), 2);
        let reviews = proposals
            .iter()
            .map(|(identity, context)| {
                (
                    identity.clone(),
                    TransitionReview {
                        context: context.clone(),
                        primitive_contract: "reviewed fixture primitive".to_owned(),
                        linearization_fact: "fixture linearization".to_owned(),
                        fact_invalidator: "fixture retirement".to_owned(),
                        weakened_behavior: "fixture invalidation".to_owned(),
                        evidence: "fixture controls".to_owned(),
                    },
                )
            })
            .collect();
        assert!(reconcile_transitions(&proposals, &reviews).is_empty());
        for changed in [
            source.replace("fn advance(&self)", "fn advance(&self, value: u64)"),
            source.replace("let value = 1;", "let value = 1; let value = 9;"),
            source.replace(
                "slot_v64: WordV82 }",
                "slot_v64: WordV82, generation: u64 }",
            ),
            source.replace(
                "fn replace(&self, _: u64) {}",
                "fn replace(&self, _: u64) { let changed = 1; }",
            ),
            source
                .replace(
                    "struct WordV82;",
                    "struct WordV82; use foreign::WordV82 as ShadowWordV19;",
                )
                .replace("slot_v64: WordV82", "slot_v64: ShadowWordV19"),
        ] {
            let (_, modified) = fixture_analysis(&changed, "exact invalidation");
            assert!(
                !reconcile_transitions(&modified, &reviews).is_empty(),
                "stale review accepted {changed}"
            );
        }
    }

    fn fixture_context() -> RustModuleContext {
        RustModuleContext {
            target: CargoTargetIdentity {
                package: "fixture".to_owned(),
                name: "fixture".to_owned(),
                kinds: BTreeSet::from(["lib".to_owned()]),
                required_features: BTreeSet::new(),
                source: "src/lib.rs".into(),
                source_domain: CargoSourceDomain::Runtime,
                resolved_dependencies: BTreeSet::new(),
            },
            module: Vec::new(),
            attributes: Vec::new(),
        }
    }

    #[test]
    fn same_named_test_cannot_borrow_another_cargo_target_transition() {
        let owner = crate::inventory::CanonicalOwnerIdentity {
            target: fixture_context().target,
            module: vec!["renamed_v82".to_owned()],
            name: "CoreV73".to_owned(),
        };
        let mut evidence = row("production-core", "positive", None);
        assert!(owner_matches_row(&owner, &evidence));
        evidence.target_flag = "--bin".to_owned();
        assert!(!owner_matches_row(&owner, &evidence));
        evidence.target_flag = "--lib".to_owned();
        evidence.target_name = Some("sibling_v13".to_owned());
        assert!(!owner_matches_row(&owner, &evidence));
        evidence.target_name = None;
        evidence.package = "foreign_v64".to_owned();
        assert!(!owner_matches_row(&owner, &evidence));
    }

    #[test]
    fn exact_owner_field_transition_and_reached_weakening_bind_bidirectionally() {
        assert!(
            violations(
                "CoreV73::advance(&CoreV73::new());",
                "CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "exact invalidation",
            )
            .is_empty()
        );
    }

    #[test]
    fn cfg_incompatible_weakening_and_duplicate_canonical_owner_cannot_lend_proof() {
        for (weak_cfg, extra_owners) in [
            ("#[cfg(feature = \"renamed_branch_v82\")]", ""),
            ("#[cfg(not(test))]", ""),
            (
                "#[cfg(any(feature = \"renamed_branch_v82\", not(test)))]",
                "",
            ),
            (
                "#[doc = \"pkthere-core-weakening|RENAMED-INVARIANT-72|advance-v21|slot_v64|replace|exact invalidation\"]",
                "",
            ),
            (
                "",
                "#[cfg(feature = \"renamed_branch_v82\")] struct CoreV73 { slot_v64: WordV82 }",
            ),
        ] {
            assert!(
                !violations_in_domain(
                    "CoreV73::advance(&CoreV73::new());",
                    "CoreV73::weakened(&CoreV73::new());",
                    "slot_v64",
                    "self.slot_v64.replace(2);",
                    "exact invalidation",
                    weak_cfg,
                    extra_owners,
                )
                .is_empty()
            );
        }
    }

    #[test]
    fn constructor_labels_unrelated_controls_and_dormant_mutations_never_prove_transition() {
        for (positive, negative, field, body, failure) in [
            (
                "CoreV73::new();",
                "CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "exact invalidation",
            ),
            (
                "CoreV73::advance(&CoreV73::new());",
                "panic!(\"exact invalidation\");",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "exact invalidation",
            ),
            (
                "CoreV73::advance(&CoreV73::new());",
                "let _uninvoked = || CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "exact invalidation",
            ),
            (
                "CoreV73::advance(&CoreV73::new());",
                "CoreV73::weakened(&CoreV73::new());",
                "other_v61",
                "self.other_v61.replace(2);",
                "exact invalidation",
            ),
            (
                "CoreV73::advance(&CoreV73::new());",
                "CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "let _unused = || self.slot_v64.replace(2);",
                "exact invalidation",
            ),
            (
                "CoreV73::advance(&CoreV73::new());",
                "CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "unrelated failure",
            ),
            (
                "if false { CoreV73::advance(&CoreV73::new()); }",
                "CoreV73::weakened(&CoreV73::new());",
                "slot_v64",
                "self.slot_v64.replace(2);",
                "exact invalidation",
            ),
        ] {
            assert!(
                !violations(positive, negative, field, body, failure).is_empty(),
                "false transition credit: {positive}; {negative}; {body}"
            );
        }
    }
}
