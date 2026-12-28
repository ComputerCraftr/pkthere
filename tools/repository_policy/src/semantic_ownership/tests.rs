use super::{
    ClassificationIndex, SemanticOwnershipRow, TypeIdentity, check_semantic_ownership,
    contains_raw_pointer, explicit_classification, field_is_private, has_caller_selected_variants,
    must_use_obligation, nested_items_with_modules, primitive_type_name,
    returns_same_owner_instantiation,
};
use crate::function_logic::{expand_imported_type_names, module_imports};
use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
use crate::load_repository;
use crate::rust_semantics::type_identifiers;
use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn deep_reexported_unsafe_storage_alias_cannot_hide_discovery_seed() {
    let syntax = syn::parse_file(
        "mod facade { pub use std::cell::UnsafeCell as HiddenStorage; }
         mod deep { mod renamed { use crate::facade::HiddenStorage as Neutral;
             struct OwnerV923 { value: Neutral<u64> } } }",
    )
    .expect("deep renamed import fixture parses");
    let imports = module_imports(&[("src/main.rs".to_owned(), &syntax)]);
    let mut dependencies = BTreeSet::from(["Neutral".to_owned()]);
    expand_imported_type_names(&mut dependencies, "src::deep::renamed", &imports);
    assert!(dependencies.contains("UnsafeCell"));
    assert!(super::structural_reasons(&dependencies).contains("unsafe-cell"));
}

#[test]
fn renamed_deep_nested_types_are_discovered_without_name_lists() {
    let syntax =
        syn::parse_file("mod deep { mod renamed { struct HiddenV9 { cell: UnsafeCell<u64> } } }")
            .expect("fixture parses");
    assert!(
        nested_items_with_modules(&syntax)
            .iter()
            .any(|(module, item)| {
                module == "deep::renamed"
                    && matches!(item, syn::Item::Struct(item) if item.ident == "HiddenV9")
            })
    );
}

#[test]
fn renamed_union_and_nested_raw_pointer_are_structural_discovery_roots() {
    let item = syn::parse_str("union HiddenV817 { pointer: *mut u64, bits: usize }")
        .expect("union parses");
    let definition = super::type_definition(&item).expect("union is a governed definition");
    assert!(
        definition
            .field_types
            .iter()
            .any(|ty| contains_raw_pointer(ty))
    );
    for spelling in ["*const u8", "Option<*mut u64>", "[*const (); 2]"] {
        let ty = syn::parse_str(spelling).expect("renamed pointer container parses");
        assert!(contains_raw_pointer(&ty));
    }
}

#[test]
fn renamed_terminal_evidence_cannot_expose_caller_constructible_fields() {
    let public: syn::ItemStruct = syn::parse_str(
        "struct RenamedTerminalEvidenceV101 { pub(crate) disposition: DeepOutcomeV101 }",
    )
    .expect("renamed terminal evidence parses");
    assert!(public.fields.iter().any(|field| !field_is_private(field)));

    let sealed: syn::ItemStruct =
        syn::parse_str("struct RenamedTerminalEvidenceV102 { cause: DeepOutcomeV102 }")
            .expect("sealed terminal evidence parses");
    assert!(sealed.fields.iter().all(field_is_private));

    for declaration in [
        "pub(crate) enum RenamedV711 { Success, Failure }",
        "pub(super) enum RenamedV712 { First(PrivateProof), Second(PrivateProof) }",
        "pub enum RenamedV713 { Selected { state: bool } }",
    ] {
        let item = syn::parse_str(declaration).expect("renamed enum parses");
        assert!(has_caller_selected_variants(&item));
    }
    let hidden = syn::parse_str("enum PrivateDisposition { Success, Failure }")
        .expect("private disposition parses");
    assert!(!has_caller_selected_variants(&hidden));
}

#[test]
fn neutral_must_use_message_is_a_structural_obligation_seed() {
    let syntax =
        syn::parse_file(r#"#[must_use = "retain this value"] struct NeutralV47 { value: u64 }"#)
            .expect("fixture parses");
    let syn::Item::Struct(item) = &syntax.items[0] else {
        panic!("fixture is a struct");
    };
    assert!(must_use_obligation(&item.attrs));
}

#[test]
fn same_named_types_in_distinct_modules_have_distinct_classification_keys() {
    let rows = [
        semantic_row(
            "src/renamed.rs",
            "one",
            "SharedV91",
            "consuming-transaction",
        ),
        semantic_row(
            "src/renamed.rs",
            "two",
            "SharedV91",
            "sealed-causal-evidence",
        ),
    ];
    let definitions = [
        type_identity("src/renamed.rs", "one", "SharedV91"),
        type_identity("src/renamed.rs", "two", "SharedV91"),
    ]
    .into();
    let classifications = ClassificationIndex::from_parts(&rows, definitions);
    assert_eq!(classifications.exact.len(), 2);
    assert_eq!(
        classifications.exact.get(&TypeIdentity {
            source: "src/renamed.rs".to_owned(),
            module: "one".to_owned(),
            name: "SharedV91".to_owned(),
        }),
        Some(&"consuming-transaction")
    );
    assert_eq!(
        classifications.exact.get(&TypeIdentity {
            source: "src/renamed.rs".to_owned(),
            module: "two".to_owned(),
            name: "SharedV91".to_owned(),
        }),
        Some(&"sealed-causal-evidence")
    );
}

#[test]
fn reviewed_classification_never_falls_back_across_same_named_modules() {
    let rows = [semantic_row(
        "src/renamed.rs",
        "one",
        "SharedV92",
        "consuming-transaction",
    )];
    let definitions = [
        type_identity("src/renamed.rs", "one", "SharedV92"),
        type_identity("src/renamed.rs", "two", "SharedV92"),
    ]
    .into();
    let index = ClassificationIndex::from_parts(&rows, definitions);
    assert!(
        index
            .resolve_identity("src/renamed.rs", "one", "SharedV92")
            .is_some()
    );
    assert!(
        index
            .resolve_identity("src/renamed.rs", "two", "SharedV92")
            .is_none()
    );
}

#[test]
fn missing_same_named_classification_cannot_inherit_the_only_reviewed_row() {
    let rows = [semantic_row(
        "src/renamed.rs",
        "one",
        "SharedV94",
        "consuming-transaction",
    )];
    let definitions = [
        type_identity("src/renamed.rs", "one", "SharedV94"),
        type_identity("src/renamed.rs", "two", "SharedV94"),
    ]
    .into();
    let classifications = ClassificationIndex::from_parts(&rows, definitions);
    assert!(
        classifications
            .resolve_identity("src/renamed.rs", "two", "SharedV94")
            .is_none()
    );
}

#[test]
fn duplicate_exact_source_module_item_classification_is_rejected() {
    let declarations = vec!["consuming-transaction".to_owned(); 2];
    assert_eq!(
        explicit_classification(&declarations, &BTreeSet::new()),
        Err("duplicate semantic classifications")
    );
}

#[test]
fn renamed_unknown_classification_cannot_turn_off_the_structural_policy() {
    let label = "renamed-allow-anything-v928";
    assert_eq!(
        explicit_classification(&[label.to_owned()], &BTreeSet::new()),
        Err("semantic classification has no implemented structural policy"),
        "{label}",
    );
    assert_eq!(
        explicit_classification(&["sealed-causal-evidence".to_owned()], &BTreeSet::new()),
        Ok("sealed-causal-evidence".to_owned()),
    );
    for (label, role) in [
        ("transitive-authority-owner", "registered-authority-owner"),
        ("socket-owner", "manual-resource-owner"),
        ("atomic-authority-owner", "synchronization-owner"),
        ("directional-forward-permit", "consuming-transaction"),
    ] {
        assert_eq!(
            explicit_classification(&[label.to_owned()], &BTreeSet::new()),
            Ok(role.to_owned()),
            "{label}",
        );
    }
}

#[test]
fn phase_markers_cannot_hide_storage_or_replace_enclosing_endpoint_review() {
    for definition in ["struct NeutralPhaseV939;", "struct NeutralPhaseV939 {}"] {
        let item = syn::parse_str(definition).expect("empty marker fixture parses");
        assert!(super::typestate_marker_shape_is_valid(&item));
    }
    for definition in [
        "struct NeutralPhaseV939 { hidden: UnsafeCell<u64> }",
        "struct NeutralPhaseV939(ManuallyDrop<Resource>);",
        "struct NeutralPhaseV939<T>(PhantomData<T>);",
        "type NeutralPhaseV939 = HiddenOwner;",
        "enum NeutralPhaseV939 { A, B }",
    ] {
        let item = syn::parse_str(definition).expect("renamed marker escape parses");
        assert!(
            !super::typestate_marker_shape_is_valid(&item),
            "{definition}"
        );
    }
    let item = syn::parse_str(
        "struct EndpointV939<State> { phase: PhantomData<State>, resource: UnsafeCell<u64> }",
    )
    .expect("renamed endpoint fixture parses");
    let owner = super::type_definition(&item).expect("endpoint is discovered independently");
    let dependencies = owner
        .field_types
        .into_iter()
        .flat_map(type_identifiers)
        .collect();
    assert_eq!(
        explicit_classification(&[], &super::structural_reasons(&dependencies)),
        Err("discovered authority has no reviewed semantic classification")
    );
}

fn semantic_row(
    source: &str,
    module: &str,
    type_name: &str,
    classification: &str,
) -> SemanticOwnershipRow {
    SemanticOwnershipRow {
        source: source.to_owned(),
        module: module.to_owned(),
        type_name: type_name.to_owned(),
        classification: classification.to_owned(),
        discovery_reasons: BTreeSet::new(),
        transitive_dependencies: BTreeSet::new(),
    }
}

fn type_identity(source: &str, module: &str, name: &str) -> TypeIdentity {
    TypeIdentity {
        source: source.to_owned(),
        module: module.to_owned(),
        name: name.to_owned(),
    }
}

#[test]
fn discovery_reasons_never_substitute_for_a_missing_reviewed_classification() {
    for reason in ["unsafe-cell", "atomic-state", "manual-resource-storage"] {
        assert_eq!(
            explicit_classification(&[], &BTreeSet::from([reason.to_owned()])),
            Err("discovered authority has no reviewed semantic classification")
        );
    }
    assert_eq!(
        explicit_classification(
            &[],
            &BTreeSet::from(["transitive-authority-dependency".to_owned()])
        ),
        Ok("registered-authority-owner".to_owned())
    );
    assert_eq!(
        explicit_classification(
            &[],
            &BTreeSet::from([
                "transitive-authority-dependency".to_owned(),
                "unsafe-cell".to_owned()
            ])
        ),
        Err("discovered authority has no reviewed semantic classification")
    );
    assert_eq!(
        explicit_classification(&[], &BTreeSet::from(["must-use-obligation".to_owned()])),
        Err("discovered authority has no reviewed semantic classification")
    );
    assert_eq!(
        explicit_classification(
            &[],
            &BTreeSet::from([
                "sealed-consuming-transaction".to_owned(),
                "reviewed-synchronization-owner".to_owned()
            ])
        ),
        Err("conflicting reviewed marker classifications")
    );
}

#[test]
fn generic_state_parameter_must_change_for_a_consuming_typestate() {
    let implementation: syn::Type =
        syn::parse_str("RenamedProducerV97<UnboundStateV97>").expect("owner type parses");
    let distinct: syn::Signature =
        syn::parse_str("fn bind(self) -> RenamedProducerV97<BoundStateV97>")
            .expect("distinct signature parses");
    let same: syn::Signature =
        syn::parse_str("fn mark(self) -> RenamedProducerV97<UnboundStateV97>")
            .expect("same-state signature parses");
    assert!(!returns_same_owner_instantiation(
        &distinct,
        Some(&implementation),
        "RenamedProducerV97",
    ));
    assert!(returns_same_owner_instantiation(
        &same,
        Some(&implementation),
        "RenamedProducerV97",
    ));
}

#[test]
fn deep_renamed_transitions_cannot_pair_independent_owners_even_with_distinct_returns() {
    let syntax = syn::parse_file(
        r#"
        mod renamed { mod deeper {
            #[doc = "pkthere-semantic-classification|consuming-transaction"]
            struct PreparedV871;
            #[doc = "pkthere-semantic-classification|consuming-transaction"]
            struct ScheduleV871;
            #[doc = "pkthere-semantic-classification|consuming-transaction"]
            struct BoundV871;
            #[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
            struct EvidenceV871;
        } }
    "#,
    )
    .unwrap();
    let definitions = nested_items_with_modules(&syntax);
    let rows = definitions
        .iter()
        .filter_map(|(module, item)| {
            let definition = super::type_definition(item)?;
            let classifications = crate::rust_semantics::semantic_classifications(definition.attrs);
            Some(semantic_row(
                "src/renamed.rs",
                module,
                &definition.name,
                classifications.iter().next().unwrap(),
            ))
        })
        .collect::<Vec<_>>();
    let identities = rows
        .iter()
        .map(|row| type_identity(&row.source, &row.module, &row.type_name))
        .collect();
    let classifications = ClassificationIndex::from_parts(&rows, identities);
    let parameters = |signature: &syn::Signature| {
        signature
            .inputs
            .iter()
            .filter_map(|input| {
                let syn::FnArg::Typed(argument) = input else {
                    return None;
                };
                let roles = super::classified_type_occurrences(&argument.ty, &|name| {
                    classifications
                        .resolve_identity("src/renamed.rs", "renamed::deeper", name)
                        .is_some()
                })
                .iter()
                .filter_map(|(name, borrowed)| {
                    classifications
                        .resolve_identity("src/renamed.rs", "renamed::deeper", name)
                        .and_then(|identity| classifications.exact.get(identity).copied())
                        .map(|role| (role, *borrowed))
                })
                .collect::<Vec<_>>();
                Some(super::AuthorityInput {
                    consumes_transaction: roles.contains(&("consuming-transaction", false)),
                    external_owners: roles
                        .iter()
                        .filter(|(role, _)| *role != "sealed-causal-evidence")
                        .count(),
                })
            })
            .collect::<Vec<_>>()
    };
    for spelling in [
        "fn bind(self, schedule: &mut ScheduleV871) -> BoundV871",
        "fn bind(self, schedule: &ScheduleV871) -> BoundV871",
        "fn bind(self, schedule: ScheduleV871) -> BoundV871",
        "fn bind(self, schedule: Option<ScheduleV871>) -> BoundV871",
        "fn combine(prepared: PreparedV871, schedule: &mut ScheduleV871) -> BoundV871",
        "fn combine(first: PreparedV871, second: PreparedV871) -> BoundV871",
        "fn combine(pair: (PreparedV871, PreparedV871)) -> BoundV871",
        "fn combine(pair: Option<(PreparedV871, &mut ScheduleV871)>) -> BoundV871",
    ] {
        let signature: syn::Signature = syn::parse_str(spelling).unwrap();
        for owner in [None, Some("consuming-transaction")] {
            if owner.is_none()
                && signature
                    .inputs
                    .iter()
                    .any(|input| matches!(input, syn::FnArg::Receiver(_)))
            {
                continue;
            }
            assert!(
                super::independent_authority_pairing(&signature, owner, &parameters(&signature)),
                "{spelling}"
            );
        }
    }
    for spelling in [
        "fn finish(self)",
        "fn finish(self, actual: EvidenceV871) -> BoundV871",
        "fn operate(self, clock: &ClockV871, backend: &BackendV871) -> BoundV871",
        "fn finish(complete_owner: PreparedV871)",
        "fn inspect(views: (&PreparedV871, &ScheduleV871))",
    ] {
        let signature: syn::Signature = syn::parse_str(spelling).unwrap();
        assert!(
            !super::independent_authority_pairing(
                &signature,
                Some("consuming-transaction"),
                &parameters(&signature)
            ),
            "{spelling}"
        );
    }
}

#[test]
fn renamed_terminal_store_scalar_and_sealed_tuple_shapes_are_structural() {
    let status: syn::Type = syn::parse_str("i32").expect("terminal scalar parses");
    let reference: syn::Type = syn::parse_str("&u64").expect("terminal scalar reference parses");
    let evidence: syn::Type = syn::parse_str("RenamedEvidenceV103").expect("evidence parses");
    assert_eq!(primitive_type_name(&status).as_deref(), Some("i32"));
    assert_eq!(primitive_type_name(&reference).as_deref(), Some("u64"));
    assert!(primitive_type_name(&evidence).is_none());

    let exploded: syn::Signature = syn::parse_str(
        "fn explode_v103(evidence: RenamedEvidenceV103) -> (RenamedThingV103, bool)",
    )
    .expect("renamed evidence fragmentation parses");
    assert!(
        matches!(exploded.output, syn::ReturnType::Type(_, ref ty) if matches!(ty.as_ref(), syn::Type::Tuple(_)))
    );
}

#[test]
fn checked_semantic_ownership_catalog_matches_canonical_discovery() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repository = load_repository(&root)
        .unwrap_or_else(|violations| panic!("repository inventory: {violations:?}"));
    if let Err(violations) = check_semantic_ownership(repository.rust()) {
        eprintln!(
            "{}",
            serde_json::json!({
                "policy": "semantic-ownership",
                "object_format": repository.candidate().object_format(),
                "tree": repository.candidate().tree_oid(),
                "violations": violations,
            })
        );
        panic!(
            "semantic ownership has {} candidate-bound violations",
            violations.len()
        );
    }
}

#[test]
fn exact_atomic_protocol_owner_paths_resolve_through_canonical_identity() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repository = load_repository(&root)
        .unwrap_or_else(|violations| panic!("repository inventory: {violations:?}"));
    let rows = super::exact_atomic_protocol_bindings(repository.rust())
        .unwrap_or_else(|violations| panic!("exact atomic bindings: {violations:?}"));
    assert!(
        !rows.is_empty(),
        "at least one catalog owner must use compiler-bound exact identity"
    );
    for row in rows {
        assert!(row.owner.source().ends_with(".rs"));
        assert!(!row.owner.module().is_empty());
        assert!(!row.owner.name().is_empty());
    }
}

#[test]
fn renamed_diagnostic_lane_aliases_resolve_to_exact_classified_endpoints() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repository = load_repository(&root)
        .unwrap_or_else(|violations| panic!("repository inventory: {violations:?}"));
    for target in ["bounded-diagnostic-producer", "bounded-diagnostic-consumer"] {
        assert_eq!(
            super::classified_type_transitively_depends_on(
                repository.rust(),
                "diagnostic-publication-owner",
                target,
            ),
            Ok(true),
            "deep generic diagnostic aliases must resolve to {target}"
        );
    }
}

#[test]
fn renamed_deep_generic_aliases_reach_exact_classified_endpoints() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-alias-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            mod endpoints {
                #[doc = "pkthere-semantic-classification|renamed-target-v812"]
                pub struct EndpointV812<T>(pub T);
            }
            mod deep { pub mod renamed {
                pub type LaneV812<T> = crate::endpoints::EndpointV812<T>;
            }}
            #[doc = "pkthere-semantic-classification|renamed-owner-v812"]
            pub struct OwnerV812 { lane: deep::renamed::LaneV812<u64> }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v812",
            "renamed-target-v812",
        ),
        Ok(true)
    );
}

#[test]
fn same_basename_sibling_decoy_cannot_gain_transitive_dependency_credit() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-alias-decoy'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            mod reviewed {
                #[doc = "pkthere-semantic-classification|renamed-target-v813"]
                pub struct EndpointV813;
            }
            mod decoy { pub struct EndpointV813; }
            mod deep { pub mod renamed {
                pub type LaneV813 = crate::decoy::EndpointV813;
            }}
            #[doc = "pkthere-semantic-classification|renamed-owner-v813"]
            pub struct OwnerV813 { lane: deep::renamed::LaneV813 }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v813",
            "renamed-target-v813",
        ),
        Ok(false)
    );
}

#[test]
fn phantom_generic_carrier_cannot_gain_physical_dependency_credit() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-phantom-decoy'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[doc = "pkthere-semantic-classification|renamed-target-v817"]
            pub struct EndpointV817;
            pub struct DecoyV817<T>(std::marker::PhantomData<T>);
            #[doc = "pkthere-semantic-classification|renamed-owner-v817"]
            pub struct OwnerV817 { lane: DecoyV817<EndpointV817> }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v817",
            "renamed-target-v817",
        ),
        Ok(false)
    );
}

#[test]
fn owning_generic_field_substitutes_its_exact_argument_dependency() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-owning-generic'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[doc = "pkthere-semantic-classification|renamed-target-v818"]
            pub struct EndpointV818;
            pub struct CarrierV818<T>(T);
            #[doc = "pkthere-semantic-classification|renamed-owner-v818"]
            pub struct OwnerV818 { lane: CarrierV818<EndpointV818> }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v818",
            "renamed-target-v818",
        ),
        Ok(true)
    );
}

#[test]
fn target_classification_cannot_cross_into_an_unclassified_cfg_variant() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-role-cfg'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[cfg(target_os = "linux")]
            #[doc = "pkthere-semantic-classification|renamed-target-v819"]
            pub struct EndpointV819;
            #[cfg(target_os = "windows")]
            pub struct EndpointV819;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            #[doc = "pkthere-semantic-classification|renamed-owner-v819"]
            pub struct OwnerV819 { lane: EndpointV819 }
            "#,
        ),
    ]);
    let errors = super::classified_type_transitively_depends_on(
        &fixture.index,
        "renamed-owner-v819",
        "renamed-target-v819",
    )
    .expect_err("unclassified cfg variant cannot receive target-role credit");
    assert!(
        errors.iter().any(|error| error
            .contains("semantic role renamed-target-v819 lacks guaranteed cfg coverage")),
        "unexpected target-role cfg failure: {errors:?}"
    );
}

#[test]
fn disjoint_cfg_aliases_cover_only_their_exact_target_domains() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-cfg-alias'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            mod endpoints {
                #[doc = "pkthere-semantic-classification|renamed-target-v814"]
                pub struct EndpointV814;
            }
            #[cfg(target_os = "linux")]
            type LaneV814 = endpoints::EndpointV814;
            #[cfg(target_os = "windows")]
            type LaneV814 = endpoints::EndpointV814;
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            #[doc = "pkthere-semantic-classification|renamed-owner-v814"]
            pub struct OwnerV814 { lane: LaneV814 }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v814",
            "renamed-target-v814",
        ),
        Ok(true)
    );
}

#[test]
fn target_declared_in_a_disjoint_cfg_domain_cannot_gain_credit() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-cfg-disjoint'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[cfg(target_os = "windows")]
            #[doc = "pkthere-semantic-classification|renamed-target-v815"]
            pub struct EndpointV815;
            #[cfg(target_os = "linux")]
            #[doc = "pkthere-semantic-classification|renamed-owner-v815"]
            pub struct OwnerV815 { lane: EndpointV815 }
            "#,
        ),
    ]);
    assert_eq!(
        super::classified_type_transitively_depends_on(
            &fixture.index,
            "renamed-owner-v815",
            "renamed-target-v815",
        ),
        Ok(false)
    );
}

#[test]
fn cfg_overlapping_alias_declarations_fail_closed() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='classified-cfg-overlap'\nversion='0.0.0'\nedition='2024'\n[features]\none=[]\ntwo=[]\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            #[doc = "pkthere-semantic-classification|renamed-target-v816"]
            pub struct EndpointV816;
            #[cfg(feature = "one")]
            type LaneV816 = EndpointV816;
            #[cfg(feature = "two")]
            type LaneV816 = EndpointV816;
            #[doc = "pkthere-semantic-classification|renamed-owner-v816"]
            pub struct OwnerV816 { lane: LaneV816 }
            "#,
        ),
    ]);
    let errors = super::classified_type_transitively_depends_on(
        &fixture.index,
        "renamed-owner-v816",
        "renamed-target-v816",
    )
    .expect_err("cfg-overlapping aliases cannot establish exact ownership");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("cfg-overlapping declarations")
                || error.contains("unresolved cfg-dependent")),
        "unexpected exact cfg failure: {errors:?}"
    );
}

#[test]
fn exact_atomic_protocol_owner_parser_preserves_generic_type_paths() {
    let declaration = syn::parse_str::<super::ExactAtomicProtocolDeclaration>(
        "RenamedProtocolV1, exact(crate::renamed::DeepOwnerV1<u64, 7>), authorities, role",
    )
    .expect("exact generic owner declaration parses as a type path");
    assert_eq!(declaration.protocol, "RenamedProtocolV1");
    let owner = declaration.owner.expect("exact owner is present");
    assert_eq!(
        quote::ToTokens::to_token_stream(&owner).to_string(),
        "crate :: renamed :: DeepOwnerV1 < u64 , 7 >"
    );

    let nominal = syn::parse_str::<super::ExactAtomicProtocolDeclaration>(
        "LegacyProtocolV1, CoincidentallyNamedOwnerV1, authorities, role",
    )
    .expect("legacy declaration remains parseable without receiving exact credit");
    assert!(nominal.owner.is_none());
}

#[test]
fn reverse_dependency_worklists_preserve_exact_reachability_and_shortest_witness() {
    use super::identity_index::resolve_type_identity;
    use super::{
        DiscoveredType, IdentityNameIndex, inherit_alias_classifications,
        propagate_authority_dependencies,
    };
    use std::collections::BTreeMap;

    fn build() -> BTreeMap<TypeIdentity, DiscoveredType> {
        [
            (
                "one",
                "RootV71",
                vec![],
                vec!["reviewed-synchronization-owner"],
                None,
            ),
            ("one", "FirstV72", vec!["RootV71"], vec![], Some("RootV71")),
            (
                "one",
                "SecondV73",
                vec!["FirstV72", "RootV71"],
                vec![],
                Some("FirstV72"),
            ),
            (
                "one",
                "CycleV74",
                vec!["CycleV75"],
                vec![],
                Some("CycleV75"),
            ),
            (
                "one",
                "CycleV75",
                vec!["CycleV74"],
                vec![],
                Some("CycleV74"),
            ),
            ("two", "RootV71", vec![], vec![], None),
            ("two", "ShadowV76", vec!["RootV71"], vec![], Some("RootV71")),
            ("three", "AmbiguousV77", vec!["RootV71"], vec![], None),
        ]
        .into_iter()
        .map(|(module, name, dependencies, reasons, _alias)| {
            let identity = TypeIdentity {
                source: "renamed.rs".into(),
                module: module.into(),
                name: name.into(),
            };
            let record = DiscoveredType {
                source: identity.source.clone(),
                module: identity.module.clone(),
                name: identity.name.clone(),
                dependencies: dependencies.into_iter().map(str::to_owned).collect(),
                reasons: reasons.into_iter().map(str::to_owned).collect(),
                declarations: Vec::new(),
            };
            (identity, record)
        })
        .collect()
    }
    let mut actual = build();
    let names = IdentityNameIndex::new(actual.keys());
    let fields = actual
        .iter()
        .map(|(owner, record)| {
            let targets = record
                .dependencies
                .iter()
                .filter_map(|name| {
                    resolve_type_identity(&actual, &names, &record.source, &record.module, name)
                })
                .collect();
            (owner.clone(), targets)
        })
        .collect();
    let id_for_alias = |module: &str, name: &str| TypeIdentity {
        source: "renamed.rs".into(),
        module: module.into(),
        name: name.into(),
    };
    let aliases = BTreeMap::from([
        (
            id_for_alias("one", "FirstV72"),
            id_for_alias("one", "RootV71"),
        ),
        (
            id_for_alias("one", "SecondV73"),
            id_for_alias("one", "FirstV72"),
        ),
        (
            id_for_alias("one", "CycleV74"),
            id_for_alias("one", "CycleV75"),
        ),
        (
            id_for_alias("one", "CycleV75"),
            id_for_alias("one", "CycleV74"),
        ),
        (
            id_for_alias("two", "ShadowV76"),
            id_for_alias("two", "RootV71"),
        ),
    ]);
    let previous = propagate_authority_dependencies(&mut actual, &fields);
    let mut expected = build();
    let expected_names = IdentityNameIndex::new(expected.keys());
    loop {
        let roots = expected
            .iter()
            .filter(|(_, value)| !value.reasons.is_empty())
            .map(|(key, _)| key.clone())
            .collect::<BTreeSet<_>>();
        let promoted = expected
            .iter()
            .filter(|(_, value)| !value.reasons.contains("transitive-authority-dependency"))
            .filter(|(_, value)| {
                value
                    .dependencies
                    .iter()
                    .filter_map(|name| {
                        resolve_type_identity(
                            &expected,
                            &expected_names,
                            &value.source,
                            &value.module,
                            name,
                        )
                    })
                    .any(|owner| roots.contains(&owner))
            })
            .map(|(owner, _)| owner.clone())
            .collect::<Vec<_>>();
        if promoted.is_empty() {
            break;
        }
        for owner in promoted {
            expected
                .get_mut(&owner)
                .unwrap()
                .reasons
                .insert("transitive-authority-dependency".into());
        }
    }
    for (identity, record) in &actual {
        assert_eq!(record.reasons, expected[identity].reasons, "{identity:?}");
    }
    let id = |module: &str, name: &str| TypeIdentity {
        source: "renamed.rs".into(),
        module: module.into(),
        name: name.into(),
    };
    assert_eq!(
        previous.get(&id("one", "SecondV73")),
        Some(&id("one", "RootV71"))
    );
    assert!(!previous.contains_key(&id("one", "CycleV74")));
    assert!(!previous.contains_key(&id("two", "ShadowV76")));
    assert!(!previous.contains_key(&id("three", "AmbiguousV77")));
    let mut classifications =
        BTreeMap::from([(id("one", "RootV71"), "synchronization-owner".to_owned())]);
    inherit_alias_classifications(&aliases, &mut classifications);
    assert_eq!(
        classifications
            .get(&id("one", "SecondV73"))
            .map(String::as_str),
        Some("synchronization-owner")
    );
    assert!(!classifications.contains_key(&id("one", "CycleV74")));
    assert!(!classifications.contains_key(&id("two", "ShadowV76")));
}

#[test]
fn reviewed_marker_requires_exact_attributed_trait_and_owner_binding() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='exact-marker-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            mod protocol { #[doc = "pkthere-semantic-marker|reviewed-synchronization-owner"] pub trait RenamedMarkerV91 {} }
            mod decoy { pub trait RenamedMarkerV91 {} }
            mod deep { use crate::protocol::RenamedMarkerV91 as Exact; use crate::decoy::RenamedMarkerV91 as Fake;
                struct RealV92; struct OtherV93; impl Exact for RealV92 {} impl Fake for OtherV93 {}
            }
        "#,
        ),
    ]);
    let mut records = super::discover_types(&fixture.index);
    let errors = super::apply_marker_reasons(&fixture.index, &mut records);
    assert!(errors.is_empty(), "{errors:?}");
    let real = records
        .iter()
        .find(|(owner, _)| owner.name == "RealV92")
        .unwrap()
        .1;
    let decoy = records
        .iter()
        .find(|(owner, _)| owner.name == "OtherV93")
        .unwrap()
        .1;
    assert!(real.reasons.contains("reviewed-synchronization-owner"));
    assert!(!decoy.reasons.contains("reviewed-synchronization-owner"));
}

#[test]
fn duplicate_marker_role_never_approves_either_owner() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='duplicate-marker-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            r#"
            mod a { #[doc = "pkthere-semantic-marker|reviewed-synchronization-owner"] pub trait A {} }
            mod b { #[doc = "pkthere-semantic-marker|reviewed-synchronization-owner"] pub trait B {} }
            struct HolderV94; impl a::A for HolderV94 {}
        "#,
        ),
    ]);
    let mut records = super::discover_types(&fixture.index);
    let errors = super::apply_marker_reasons(&fixture.index, &mut records);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("multiple trait declarations")),
        "{errors:?}"
    );
    assert!(
        !records
            .iter()
            .find(|(owner, _)| owner.name == "HolderV94")
            .unwrap()
            .1
            .reasons
            .contains("reviewed-synchronization-owner")
    );
}

#[test]
fn missing_reviewed_marker_fact_cannot_disappear_silently() {
    let fixture = canonical_fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='missing-marker-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        ),
        (
            "src/lib.rs",
            "trait ReviewedSynchronizationOwnerV1 {} struct HiddenV95; impl ReviewedSynchronizationOwnerV1 for HiddenV95 {}",
        ),
    ]);
    let mut records = super::discover_types(&fixture.index);
    let errors = super::apply_marker_reasons(&fixture.index, &mut records);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("lacks its semantic fact")),
        "{errors:?}"
    );
    assert!(
        !records
            .iter()
            .find(|(owner, _)| owner.name == "HiddenV95")
            .unwrap()
            .1
            .reasons
            .contains("reviewed-synchronization-owner")
    );
}
