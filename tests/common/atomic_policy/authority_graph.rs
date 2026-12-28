use crate::common::atomic_policy::{
    authority_identity::assert_authority_instances_use_stable_generation_identity,
    semantic_ownership_index::semantic_classifications,
};
use crate::common::canonical_rust_index;
use crate::common::rust_semantics::nested_items;
use crate::common::rust_semantics::type_identifiers;
use crate::common::rust_semantics::type_name;
use pkthere_repository_policy::rust_semantics::projection_references_are_permit_bound;
use pkthere_repository_policy::semantic_ownership::classified_type_transitively_depends_on;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub fn assert_stable_forwarding_requires_directional_permits() {
    let graph = ProductionAuthorityGraph::load();
    graph.assert_send_authority_order();
    graph.assert_transition_and_stable_paths_are_disjoint();
    graph.assert_no_raw_blocking_authority_in_stable_handlers();
    graph.assert_worker_socket_owner_has_no_serving_refcount_ops();
    assert_authority_instances_use_stable_generation_identity();
    let index = canonical_rust_index::index();
    let semantic = index.semantic();
    let parsed_production = semantic
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| (source.absolute().to_path_buf(), source.syntax().clone()))
        .collect::<Vec<_>>();
    assert_manager_socket_lifecycle_has_no_blocking_owner(&parsed_production);
    assert_icmp_sequence_lifecycles_are_directional(&parsed_production);
    assert_physical_receive_owners_have_no_transport_back_reference(&parsed_production);
    assert_descriptor_borrow_is_permit_lifetime_bound(&parsed_production);

    let context = classified_struct(&parsed_production, "directional-forward-permit");
    assert!(
        struct_has_nested_type(context, "PhantomData", "Rc"),
        "the directional forward permit must remain non-Send and non-Clone"
    );
    assert_stable_send_transactions_own_exact_forward_permits(&parsed_production);

    let socket_io_owner = classified_struct(&parsed_production, "worker-socket-physical-owner");
    let receiver_resource = classified_struct(&parsed_production, "receiver-worker-resource");
    let receiver_claim = classified_struct(&parsed_production, "receiver-resource-claim");
    let worker_state = classified_struct(&parsed_production, "worker-send-publication");
    let prepared_state = classified_struct(&parsed_production, "prepared-worker-send-publication");
    let retired_state = classified_struct(&parsed_production, "retired-worker-send-publication");
    let prepared_receiver =
        classified_type_names(&parsed_production, "prepared-receiver-publication");
    let retired_receiver =
        classified_type_names(&parsed_production, "retired-receiver-publication");
    let socket_types = classified_type_names(&parsed_production, "socket-owner");
    let worker_socket_types =
        classified_type_names(&parsed_production, "worker-socket-physical-owner");
    let receiver_resource_types =
        classified_type_names(&parsed_production, "receiver-worker-resource");
    assert!(
        struct_depends_on(socket_io_owner, &socket_types)
            && struct_contains_all(socket_io_owner, &["Option", "ManuallyDrop"])
            && struct_depends_on(receiver_resource, &worker_socket_types)
            && struct_depends_on(receiver_claim, &receiver_resource_types)
            && struct_contains_all(receiver_claim, &["Option"])
            && struct_depends_on(prepared_state, &prepared_receiver)
            && struct_depends_on(retired_state, &retired_receiver)
            && !struct_contains_any(socket_io_owner, &["UnsafeCell"])
            && !struct_has_unsafe_sync_impl(&parsed_production, socket_io_owner)
            && !struct_depends_on(worker_state, &prepared_receiver)
            && !struct_depends_on(worker_state, &retired_receiver),
        "physical socket ownership must move through the worker publication resource and return before retirement"
    );
    let guard = classified_struct(&parsed_production, "active-io-borrow");
    let socket_inner = classified_type_names(&parsed_production, "socket-inner-owner");
    let borrowed_inner = guard.fields.iter().any(|field| {
        matches!(&field.ty, syn::Type::Reference(reference) if !type_identifiers(&reference.elem).is_disjoint(&socket_inner))
    });
    assert!(
        borrowed_inner && !struct_contains_any(guard, &["NonNull", "Arc"]),
        "bounded I/O leases must use a checked borrow of the manager-owned allocation without raw pointers or per-packet Arc RMWs"
    );
    let topology_lease = classified_struct(&parsed_production, "topology-authority-lease");
    assert!(
        !struct_depends_on(topology_lease, &socket_types),
        "socket I/O leases must retain the permit and project the descriptor through it, not store an independently escaping socket reference"
    );

    let diagnostics = classified_struct(&parsed_production, "diagnostic-publication-owner");
    let producer_bound = classified_type_transitively_depends_on(
        semantic,
        "diagnostic-publication-owner",
        "bounded-diagnostic-producer",
    )
    .unwrap_or_else(|violations| {
        panic!("canonical diagnostic producer binding failed: {violations:?}")
    });
    let consumer_bound = classified_type_transitively_depends_on(
        semantic,
        "diagnostic-publication-owner",
        "bounded-diagnostic-consumer",
    )
    .unwrap_or_else(|violations| {
        panic!("canonical diagnostic consumer binding failed: {violations:?}")
    });
    assert!(
        producer_bound && consumer_bound,
        "cross-thread diagnostics must use the governed bounded V1 publication lifecycle"
    );
    assert!(
        !struct_contains_all(diagnostics, &["Mutex", "HashMap"]),
        "packet diagnostics may not use one process-wide worker map mutex"
    );

    let checkpoint_stages = graph
        .functions
        .iter()
        .flat_map(|function| &function.events)
        .filter_map(|event| event.strip_prefix("checkpoint:"))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let pipeline_definitions = parsed_production
        .iter()
        .flat_map(|(_, syntax)| pkthere_repository_policy::authority_item_macro_facts(syntax))
        .filter(|fact| {
            let declared = fact
                .identifiers
                .iter()
                .filter(|identifier| !matches!(identifier.as_str(), "true" | "false"))
                .cloned()
                .collect::<BTreeSet<_>>();
            !declared.is_empty() && declared.is_subset(&checkpoint_stages)
        })
        .collect::<Vec<_>>();
    let [_pipeline] = pipeline_definitions.as_slice() else {
        panic!(
            "pipeline stage declaration must have exactly one production owner: checkpoint={checkpoint_stages:?}, candidates={pipeline_definitions:?}"
        );
    };
    let pipeline_stages = _pipeline
        .identifiers
        .iter()
        .filter(|identifier| !matches!(identifier.as_str(), "true" | "false"))
        .collect::<BTreeSet<_>>();
    assert!(
        !pipeline_stages.is_empty(),
        "the classified pipeline declaration must declare at least one stage"
    );
    for stage in pipeline_stages {
        assert!(
            graph.functions.iter().any(|function| {
                function
                    .events
                    .iter()
                    .any(|event| event == &format!("checkpoint:{stage}"))
            }),
            "stage {stage} is declared but no production checkpoint call uses it"
        );
    }
}

pub(super) fn assert_stable_send_transactions_own_exact_forward_permits(
    production: &[(PathBuf, syn::File)],
) {
    let mut structures = BTreeMap::new();
    let mut classifications = BTreeMap::<String, BTreeSet<String>>::new();
    for (_, syntax) in production {
        for item in nested_items(syntax) {
            let syn::Item::Struct(structure) = item else {
                continue;
            };
            structures.insert(structure.ident.to_string(), structure);
            classifications.insert(
                structure.ident.to_string(),
                semantic_classifications(item).into_iter().collect(),
            );
        }
    }
    let resource_bundles = classifications
        .iter()
        .filter(|(_, classes)| classes.contains("stable-send-resource-bundle"))
        .map(|(owner, _)| owner.clone())
        .collect::<BTreeSet<_>>();
    let directional_permits = classifications
        .iter()
        .filter(|(_, classes)| classes.contains("directional-forward-permit"))
        .map(|(owner, _)| owner.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        resource_bundles.len(),
        1,
        "stable send must have exactly one structurally classified resource-bundle shape"
    );
    assert_eq!(
        directional_permits.len(),
        1,
        "stable send must have exactly one structurally classified directional-permit shape"
    );

    let permit_projection_types = directional_permits
        .iter()
        .filter_map(|permit| structures.get(permit))
        .flat_map(|permit| permit.fields.iter())
        .flat_map(|field| type_identifiers(&field.ty))
        .collect::<BTreeSet<_>>();
    let bundle_dependencies = resource_bundles
        .iter()
        .filter_map(|bundle| structures.get(bundle))
        .flat_map(|bundle| bundle.fields.iter())
        .flat_map(|field| type_identifiers(&field.ty))
        .collect::<BTreeSet<_>>();
    let forbidden_fallback_fields = bundle_dependencies
        .iter()
        .filter_map(|dependency| structures.get(dependency))
        .flat_map(|dependency| dependency.fields.iter())
        .filter(|field| !type_identifiers(&field.ty).is_disjoint(&permit_projection_types))
        .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
        .collect::<BTreeSet<_>>();

    let mut discovered = 0_usize;
    let mut stable_send_owners = BTreeSet::new();
    for (source, syntax) in production {
        for item in nested_items(syntax) {
            let syn::Item::Struct(owner) = item else {
                continue;
            };
            let owns_stable_send_resources = owner
                .fields
                .iter()
                .any(|field| !type_identifiers(&field.ty).is_disjoint(&resource_bundles));
            if !owns_stable_send_resources {
                continue;
            }
            discovered += 1;
            stable_send_owners.insert(owner.ident.to_string());
            let direct_permits = owner
                .fields
                .iter()
                .filter(|field| {
                    type_name(&field.ty).is_some_and(|owner| directional_permits.contains(&owner))
                })
                .count();
            assert_eq!(
                direct_permits,
                1,
                "stable-send transaction {} in {} must directly own exactly one structurally classified directional permit; Option/wrapper/fallback authority is forbidden",
                owner.ident,
                source.display(),
            );
        }
    }
    assert!(
        discovered > 0,
        "semantic discovery found no transaction owning the stable-send resource bundle"
    );
    for (source, syntax) in production {
        for item in nested_items(syntax) {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            let Some(owner) = type_name(&implementation.self_ty) else {
                continue;
            };
            if !stable_send_owners.contains(&owner) {
                continue;
            }
            assert!(
                !pkthere_repository_policy::rust_semantics::impl_references_any_member(
                    implementation,
                    &forbidden_fallback_fields,
                ),
                "stable-send transaction {owner} in {} may not read a resource-bundle projection outside its exact directional permit",
                source.display(),
            );
        }
    }
}

fn assert_physical_receive_owners_have_no_transport_back_reference(
    production: &[(PathBuf, syn::File)],
) {
    let owner = classified_struct(production, "physical-receive-owner");
    let classified_back_references = [
        "socket-owner",
        "socket-inner-owner",
        "bounded-diagnostic-producer",
        "bounded-diagnostic-consumer",
    ]
    .into_iter()
    .flat_map(|classification| classified_type_names(production, classification))
    .collect::<BTreeSet<_>>();
    assert!(
        !struct_depends_on(owner, &classified_back_references),
        "physical receive-buffer ownership must not retain a classified transport back-reference"
    );
    for field in &owner.fields {
        for forbidden in ["Arc", "Weak", "NonNull", "UnsafeCell"] {
            assert!(
                !crate::common::rust_semantics::type_references_ident(&field.ty, forbidden),
                "physical receive-buffer ownership must not retain transport/back-reference type {forbidden}"
            );
        }
        assert!(
            !matches!(field.ty, syn::Type::Ptr(_)),
            "physical receive-buffer ownership must not retain a raw pointer"
        );
    }
}

fn assert_descriptor_borrow_is_permit_lifetime_bound(production: &[(PathBuf, syn::File)]) {
    let descriptor_names = classified_type_names(production, "socket-descriptor-projection");
    let methods = production
        .iter()
        .flat_map(|(_, syntax)| nested_items(syntax))
        .filter_map(|item| match item {
            syn::Item::Impl(implementation)
                if !type_identifiers(implementation.self_ty.as_ref())
                    .is_disjoint(&descriptor_names) =>
            {
                Some(implementation)
            }
            _ => None,
        })
        .flat_map(|implementation| &implementation.items)
        .filter_map(|item| match item {
            syn::ImplItem::Fn(function) => {
                if let syn::ReturnType::Type(_, output) = &function.sig.output {
                    return pkthere_repository_policy::rust_semantics::type_contains_reference(
                        output,
                    )
                    .then_some(function);
                }
                None
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !methods.is_empty(),
        "the classified socket descriptor must expose a checked reference projection"
    );
    for borrow in methods {
        assert!(
            projection_references_are_permit_bound(&borrow.sig),
            "descriptor projection {} must bind self, authorization, and every returned reference to one permit lifetime",
            borrow.sig.ident,
        );
    }
}

fn assert_manager_socket_lifecycle_has_no_blocking_owner(production: &[(PathBuf, syn::File)]) {
    for (source, syntax) in production {
        assert_resource_owners_have_no_blocking_fields(source, syntax);
    }
}

fn assert_resource_owners_have_no_blocking_fields(source: &Path, syntax: &syn::File) {
    for item in nested_items(syntax) {
        let classified = !semantic_classifications(item).is_empty();
        let syn::Item::Struct(item) = item else {
            continue;
        };
        let owner = item.ident.to_string();
        if !classified {
            continue;
        }
        for field in &item.fields {
            for identifier in type_identifiers(&field.ty) {
                assert!(
                    !super::is_blocking_synchronization_type(&identifier),
                    "{}: resource owner {owner} physically contains blocking/shared synchronization {identifier}",
                    source.display()
                );
            }
        }
    }
}

fn assert_icmp_sequence_lifecycles_are_directional(production: &[(PathBuf, syn::File)]) {
    let transmit = classified_struct(production, "sequence-tx-lifecycle");
    let receive = classified_struct(production, "sequence-rx-lifecycle");
    let transmit_state = classified_type_names(production, "sequence-tx-state");
    let receive_state = classified_type_names(production, "sequence-rx-state");
    assert!(
        struct_depends_on(transmit, &transmit_state),
        "ICMP transmit lifecycle must physically own only transmit lifecycle state"
    );
    assert!(
        !struct_depends_on(transmit, &receive_state),
        "ICMP transmit lifecycle may not own receive lifecycle state"
    );
    assert!(
        struct_depends_on(receive, &receive_state),
        "ICMP receive lifecycle must physically own only receive lifecycle state"
    );
    assert!(
        !struct_depends_on(receive, &transmit_state),
        "ICMP receive lifecycle may not own transmit lifecycle state"
    );
}

fn classified_struct<'source>(
    production: &'source [(PathBuf, syn::File)],
    classification: &str,
) -> &'source syn::ItemStruct {
    let definitions = production
        .iter()
        .flat_map(|(_, syntax)| nested_items(syntax))
        .filter_map(|item| match item {
            syn::Item::Struct(structure)
                if semantic_classifications(item).contains(classification) =>
            {
                Some(structure)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "semantic role {classification} must have exactly one production structure"
    );
    definitions[0]
}

fn classified_type_names(
    production: &[(PathBuf, syn::File)],
    classification: &str,
) -> BTreeSet<String> {
    production
        .iter()
        .flat_map(|(_, syntax)| nested_items(syntax))
        .filter_map(|item| match item {
            syn::Item::Struct(structure)
                if semantic_classifications(item).contains(classification) =>
            {
                Some(structure.ident.to_string())
            }
            syn::Item::Enum(enumeration)
                if semantic_classifications(item).contains(classification) =>
            {
                Some(enumeration.ident.to_string())
            }
            _ => None,
        })
        .collect()
}

fn struct_depends_on(structure: &syn::ItemStruct, dependencies: &BTreeSet<String>) -> bool {
    structure
        .fields
        .iter()
        .any(|field| !type_identifiers(&field.ty).is_disjoint(dependencies))
}

fn struct_contains_any(structure: &syn::ItemStruct, identifiers: &[&str]) -> bool {
    structure.fields.iter().any(|field| {
        let field_identifiers = type_identifiers(&field.ty);
        identifiers
            .iter()
            .any(|identifier| field_identifiers.contains(*identifier))
    })
}

fn struct_contains_all(structure: &syn::ItemStruct, identifiers: &[&str]) -> bool {
    let field_identifiers = structure
        .fields
        .iter()
        .flat_map(|field| type_identifiers(&field.ty))
        .collect::<BTreeSet<_>>();
    identifiers
        .iter()
        .all(|identifier| field_identifiers.contains(*identifier))
}

fn struct_has_nested_type(structure: &syn::ItemStruct, outer: &str, inner: &str) -> bool {
    structure.fields.iter().any(|field| {
        let identifiers = type_identifiers(&field.ty);
        identifiers.contains(outer) && identifiers.contains(inner)
    })
}

fn struct_has_unsafe_sync_impl(
    production: &[(PathBuf, syn::File)],
    structure: &syn::ItemStruct,
) -> bool {
    production.iter().any(|(_, syntax)| {
        nested_items(syntax).into_iter().any(|item| {
            matches!(item, syn::Item::Impl(implementation)
                if implementation.unsafety.is_some()
                    && type_identifiers(implementation.self_ty.as_ref()).contains(&structure.ident.to_string())
                    && implementation.trait_.as_ref().is_some_and(|(path, _)| path.segments.last().is_some_and(|segment| segment.ident == "Sync")))
        })
    })
}

pub(in crate::common::atomic_policy) use crate::common::atomic_policy::authority_function_graph::{
    ProductionAuthorityGraph, send_authority_order_error,
};

#[cfg(test)]
mod classified_role_tests {
    use super::{classified_struct, classified_type_names, struct_depends_on};
    use std::path::PathBuf;

    #[test]
    fn renamed_deep_publication_roles_are_discovered_without_type_or_field_names() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer { mod renamed_inner {
                #[doc = "pkthere-semantic-classification|worker-socket-physical-owner"]
                struct PhysicalV73;
                #[doc = "pkthere-semantic-classification|receiver-worker-resource"]
                struct ResourceV73 { arbitrary_field_v73: PhysicalV73 }
            }}
            "#,
        )
        .expect("parse renamed classified role fixture");
        let production = vec![(PathBuf::from("fixture/renamed/deep.rs"), syntax)];
        let resource = classified_struct(&production, "receiver-worker-resource");
        let physical = classified_type_names(&production, "worker-socket-physical-owner");
        assert!(struct_depends_on(resource, &physical));
    }
}
