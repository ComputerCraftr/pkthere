use crate::common::canonical_rust_index;
use crate::common::canonical_rust_index::CanonicalRustIndex;
use crate::common::policy::repository_root;
use crate::common::rust_semantics::call_sites_with_owner;
use crate::common::rust_semantics::enum_variant_names;
use crate::common::rust_semantics::nested_items;
use crate::common::rust_semantics::type_name;
use pkthere_test_support::test_paths;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn canonical_syntax<'index>(index: &'index CanonicalRustIndex, path: &Path) -> &'index syn::File {
    index
        .semantic()
        .sources()
        .iter()
        .find(|source| source.absolute() == path)
        .unwrap_or_else(|| panic!("{} is absent from the canonical Rust index", path.display()))
        .syntax()
}

mod allocation_policy_support;
mod authority_function_graph;
mod authority_graph;
mod authority_policy_support;
mod boundary_policy_support;
mod lifecycle_abandonment_policy;
mod lifecycle_supervision_policy;
pub(in crate::common::atomic_policy) mod lifecycle_surface {
    pub(super) use crate::common::atomic_policy::lifecycle_surface_abandonment_classification::{
        structurally_abandonment_sensitive_types, unclassified_sensitive_drop_owners,
    };
    pub(super) use crate::common::atomic_policy::lifecycle_surface_runtime_assertions::lazy_initialization_violations;
    pub(super) use crate::common::atomic_policy::lifecycle_surface_supervised_threads::collect_supervised_thread_boundaries;
    pub(super) use pkthere_repository_policy::lifecycle_policy::{
        cross_thread_lane_packet_violations_in_sources, fixed_abandonment_drop_violations,
        hot_path_cross_module_allocation_violations, hot_path_direct_allocation_violations,
        packet_finality_surface_violation, production_drop_allocation_violations,
        structurally_packet_finality_owners, transitive_implicit_drop_cascade_violations,
    };
}
#[cfg(test)]
mod lifecycle_surface_tests;
mod loom_policy_support;
pub(crate) mod semantic_ownership_index {
    use crate::common::canonical_rust_index::index;

    pub(super) fn attrs_require_test(attrs: &[syn::Attribute]) -> bool {
        pkthere_repository_policy::attributes_require_test(attrs)
    }

    pub(super) fn semantic_classifications(item: &syn::Item) -> std::collections::BTreeSet<String> {
        let attrs = match item {
            syn::Item::Struct(item) => &item.attrs,
            syn::Item::Enum(item) => &item.attrs,
            syn::Item::Type(item) => &item.attrs,
            _ => return std::collections::BTreeSet::new(),
        };
        pkthere_repository_policy::rust_semantics::semantic_classifications(attrs)
    }

    pub(super) fn assert_complete() {
        let index = index();
        let repository = index.repository();
        pkthere_repository_policy::semantic_ownership::check_semantic_ownership(repository.rust())
            .unwrap_or_else(|violations| {
                panic!(
                    "LIFECYCLE-API-SURFACE-001: semantic ownership violations:\n{}",
                    violations.join("\n")
                )
            });
    }
}
use allocation_policy_support::assertions;
use authority_policy_support::authority_identity;
pub(crate) use boundary_policy_support::unsafe_surface;
use boundary_policy_support::{
    api_v1, output_sink, policy_sources, raw_reference_escape, retired_runtime_mechanisms,
};
use lifecycle_abandonment_policy::{
    lifecycle_surface_abandonment_classification, lifecycle_surface_runtime_assertions,
};
use lifecycle_supervision_policy::lifecycle_surface_supervised_threads;

pub use assertions::{
    assert_abandonment_drops_publish_only_fixed_evidence,
    assert_allocation_evidence_registry_is_exact,
    assert_lifecycle_apis_are_consuming_and_causally_sealed,
    assert_serving_hot_paths_do_not_allocate,
};
pub use authority_graph::assert_stable_forwarding_requires_directional_permits;

use policy_sources::production_rust_sources;
pub fn assert_synchronization_authority_catalog_is_complete() {
    let root_path = repository_root();
    let root = root_path.as_path();
    let index = canonical_rust_index::index();
    let repository = index.repository();
    let operation_index = repository.rust();
    api_v1::assert_v1_api_boundary_is_frozen(operation_index);
    let startup_catalog_callers = production_rust_sources()
        .into_iter()
        .flat_map(|source| {
            let syntax = canonical_syntax(&index, &source);
            call_sites_with_owner(syntax, &BTreeSet::from(["validate_catalog"]))
        })
        .map(|(owner, _target, function)| (owner, function))
        .collect::<Vec<_>>();
    assert_eq!(
        startup_catalog_callers,
        vec![("<free>".to_owned(), "main".to_owned())],
        "production startup must be the unique authority-catalog validation owner"
    );
    assert_no_hidden_synchronization_generators(root);
    retired_runtime_mechanisms::assert_absent(repository);
    assert_unsafe_runtime_surface_is_scoped();
    raw_reference_escape::assert_no_raw_reference_ownership_escape(operation_index);
    let operation_violations =
        pkthere_repository_policy::operation_boundary_violations(operation_index);
    assert!(
        operation_violations.is_empty(),
        "production operations bypass audited boundaries:\n{}",
        operation_violations.join("\n")
    );
    let sink_violations = output_sink::audit_output_sink_ownership(operation_index);
    assert!(
        sink_violations.is_empty(),
        "post-startup output bypasses DiagnosticPrinterV1:\n{}",
        sink_violations.join("\n")
    );
}

pub fn assert_production_unsafe_surface_inventory_is_exact() {
    unsafe_surface::assert_inventory_is_complete();
}

pub fn assert_generated_semantic_ownership_index_is_complete() {
    semantic_ownership_index::assert_complete();
}

fn assert_unsafe_runtime_surface_is_scoped() {
    let definitions = canonical_rust_index::index()
        .semantic()
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .filter_map(|source| {
            let variants = enum_variant_names(source.syntax(), "TypeIdentity");
            (!variants.is_empty()).then_some(variants)
        })
        .collect::<Vec<_>>();
    let [registered_types] = definitions.as_slice() else {
        panic!("TypeIdentity must have exactly one compiler-visible production definition");
    };
    assert!(
        !registered_types.is_empty(),
        "TypeIdentity must not be empty"
    );

    let enum_owner_fixture = syn::parse_file(
        "struct CoreV1 { value: std::cell::UnsafeCell<u8> }\n\
         enum HandleV1 { Retained(std::ptr::NonNull<CoreV1>) }",
    )
    .expect("parse enum-held NonNull negative control");
    assert_eq!(
        pkthere_repository_policy::non_null_surface_facts(&enum_owner_fixture)
            .owners
            .into_iter()
            .map(|fact| (fact.owner, fact.target))
            .collect::<Vec<_>>(),
        [("HandleV1".to_owned(), "CoreV1".to_owned())],
        "NonNull ownership traversal must include enum variant fields"
    );
    let atomic_owner_fixture = syn::parse_file(
        "struct AtomicOwnerV1 { state: std::sync::atomic::AtomicU8 }\n\
         struct AtomicHandleV1 { retained: std::ptr::NonNull<AtomicOwnerV1> }\n\
         impl crate::authority::ReviewedSynchronizationOwnerV1 for AtomicOwnerV1 {}",
    )
    .expect("parse atomic synchronization-owner negative control");
    assert!(
        pkthere_repository_policy::non_null_surface_facts(&atomic_owner_fixture)
            .owners
            .iter()
            .any(|fact| fact.target == "AtomicOwnerV1" && fact.target_has_reviewed_storage),
        "atomic-only retained owners require an exact reviewed-owner implementation"
    );

    for source in canonical_rust_index::index()
        .semantic()
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let relative = source.relative().to_string_lossy();
        let syntax = source.syntax();
        let facts = pkthere_repository_policy::non_null_surface_facts(syntax);
        if facts.occurrences != 0 {
            assert!(
                !facts.owners.is_empty(),
                "{relative}: NonNull is not attached to a compiler-visible resource owner"
            );
            for fact in facts.owners {
                let owner = fact.owner;
                let target = fact.target;
                assert!(
                    registered_types.contains(&owner),
                    "{relative}: NonNull owner {owner} is absent from TypeIdentity"
                );
                assert!(
                    registered_types.contains(&target),
                    "{relative}: NonNull target {target} is absent from TypeIdentity"
                );
                assert!(
                    fact.target_defined,
                    "{relative}: NonNull target {target} must be defined in the same sealed core"
                );
                assert!(
                    fact.target_has_reviewed_storage,
                    "{relative}: NonNull target {target} must own reviewed UnsafeCell or registered synchronization storage"
                );
            }
        }
    }
}

fn assert_no_hidden_synchronization_generators(root: &Path) {
    assert_hidden_synchronization_sites(root);
}

fn is_blocking_synchronization_type(name: &str) -> bool {
    matches!(
        name,
        "Mutex" | "RwLock" | "Condvar" | "WaitAuthorityWake" | "ArcSwap"
    )
}

#[test]
fn synchronization_storage_scanner_distinguishes_borrowed_from_physical_fields() {
    let borrowed = syn::parse_file(
        "struct Borrowed<'a> { value: &'a crate::authority::AuthorityAtomic<Tag, AtomicU64> }",
    )
    .expect("parse borrowed synchronization fixture");
    let borrowed_audit = pkthere_repository_policy::synchronization_generator_facts(
        &borrowed,
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    assert!(
        borrowed_audit.catalog_sites.is_empty(),
        "a borrowed atomic is not a second physical synchronization owner"
    );

    let borrowed_wrapper = syn::parse_file(
        "struct Guard { lease: Lease<crate::authority::AuthorityAtomic<Tag, AtomicU64>> }",
    )
    .expect("parse borrowed synchronization wrapper fixture");
    let borrowed_wrapper_audit = pkthere_repository_policy::synchronization_generator_facts(
        &borrowed_wrapper,
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        ["Lease".to_owned()].into_iter().collect(),
    );
    assert!(
        borrowed_wrapper_audit.catalog_sites.is_empty(),
        "a reviewed borrowed wrapper must not transfer physical ownership from its backend argument"
    );

    let physical = syn::parse_file(
        "struct Physical { value: crate::authority::AuthorityAtomic<Tag, AtomicU64> }",
    )
    .expect("parse physical synchronization fixture");
    let physical_audit = pkthere_repository_policy::synchronization_generator_facts(
        &physical,
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    assert_eq!(
        physical_audit.catalog_sites.len(),
        1,
        "physical atomic storage must remain visible to the catalog scanner"
    );
}

fn assert_hidden_synchronization_sites(root: &Path) {
    let index = canonical_rust_index::index();
    let sources = production_rust_sources();
    let project_traits = sources
        .iter()
        .flat_map(|source| {
            let syntax = canonical_syntax(&index, source);
            nested_items(syntax)
                .into_iter()
                .filter_map(|item| match item {
                    syn::Item::Trait(item) => Some(item.ident.to_string()),
                    _ => None,
                })
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        project_traits.contains("ReviewedSynchronizationOwnerV1"),
        "reviewed synchronization owners require the sealed marker trait"
    );
    assert!(
        project_traits.contains("ReviewedSynchronizationBorrowV1"),
        "borrowed synchronization views require the sealed marker trait"
    );
    let reviewed_owners = sources
        .iter()
        .flat_map(|source| {
            let syntax = canonical_syntax(&index, source);
            nested_items(syntax)
                .into_iter()
                .filter_map(|item| match item {
                    syn::Item::Impl(item)
                        if item
                            .trait_
                            .as_ref()
                            .and_then(|(path, _)| path.segments.last())
                            .is_some_and(|segment| {
                                segment.ident == "ReviewedSynchronizationOwnerV1"
                            }) =>
                    {
                        type_name(item.self_ty.as_ref())
                    }
                    _ => None,
                })
        })
        .collect::<std::collections::BTreeSet<_>>();
    let borrowed_sync_views = sources
        .iter()
        .flat_map(|source| {
            let syntax = canonical_syntax(&index, source);
            nested_items(syntax)
                .into_iter()
                .filter_map(|item| match item {
                    syn::Item::Impl(item)
                        if item
                            .trait_
                            .as_ref()
                            .and_then(|(path, _)| path.segments.last())
                            .is_some_and(|segment| {
                                segment.ident == "ReviewedSynchronizationBorrowV1"
                            }) =>
                    {
                        type_name(item.self_ty.as_ref())
                    }
                    _ => None,
                })
        })
        .collect::<std::collections::BTreeSet<_>>();
    let atomic_catalog_owners = production_rust_sources()
        .into_iter()
        .flat_map(|source| {
            pkthere_repository_policy::atomic_protocol_owner_names(canonical_syntax(
                &index, &source,
            ))
        })
        .collect::<BTreeSet<_>>();
    assert!(
        !atomic_catalog_owners.is_empty(),
        "AtomicProtocolRecord owners must be compiler-visible protocol! declarations"
    );
    for source in sources {
        let relative = test_paths::render_repo_relative_path(root, &source);
        let syntax = canonical_syntax(&index, &source);
        let mut atomic_aliases = nested_items(syntax)
            .into_iter()
            .filter_map(|item| {
                let syn::Item::Type(alias) = item else {
                    return None;
                };
                matches!(
                    crate::common::rust_semantics::type_name(alias.ty.as_ref()).as_deref(),
                    Some("AuthorityAtomic" | "CounterAtomic")
                )
                .then(|| alias.ident.to_string())
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut catalog_bound_atomic_aliases = nested_items(syntax)
            .into_iter()
            .filter_map(|item| {
                let syn::Item::Type(alias) = item else {
                    return None;
                };
                let contains_catalog_owner = type_name(alias.ty.as_ref())
                    .is_some_and(|name| atomic_catalog_owners.contains(&name));
                contains_catalog_owner.then(|| alias.ident.to_string())
            })
            .collect::<std::collections::BTreeSet<_>>();
        loop {
            let mut changed = false;
            for item in nested_items(syntax) {
                let syn::Item::Type(alias) = item else {
                    continue;
                };
                let name = alias.ident.to_string();
                let top_level = type_name(alias.ty.as_ref());
                if !atomic_aliases.contains(&name)
                    && top_level
                        .as_ref()
                        .is_some_and(|dependency| atomic_aliases.contains(dependency))
                {
                    changed |= atomic_aliases.insert(name.clone());
                }
                if !catalog_bound_atomic_aliases.contains(&name)
                    && top_level
                        .as_ref()
                        .is_some_and(|dependency| catalog_bound_atomic_aliases.contains(dependency))
                {
                    changed |= catalog_bound_atomic_aliases.insert(name);
                }
            }
            if !changed {
                break;
            }
        }
        let mut audit = pkthere_repository_policy::synchronization_generator_facts(
            syntax,
            project_traits.clone(),
            atomic_catalog_owners.clone(),
            atomic_aliases,
            catalog_bound_atomic_aliases,
            borrowed_sync_views.clone(),
        );
        let uncataloged_raw_atomics = audit
            .raw_sites
            .iter()
            .filter(|(_, site)| site.contains("Atomic"))
            .filter(|(owner, _)| {
                !owner.as_ref().is_some_and(|owner| {
                    atomic_catalog_owners.contains(owner)
                        || owner.starts_with("@reviewed-backend:")
                        || owner == "AuthorityAtomic"
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        assert!(
            uncataloged_raw_atomics.is_empty(),
            "{relative}: raw atomic storage is absent from the generated AtomicProtocolRecord owner inventory: {uncataloged_raw_atomics:?}"
        );
        audit.raw_sites.retain(|(owner, _)| {
            !owner.as_ref().is_some_and(|owner| {
                reviewed_owners.contains(owner) || owner.starts_with("@reviewed-backend:")
            })
        });
        audit.catalog_sites.retain(|(owner, _)| {
            !owner.as_ref().is_some_and(|owner| {
                atomic_catalog_owners.contains(owner)
                    || owner.starts_with("@reviewed-backend:")
                    || reviewed_owners.contains(owner)
            })
        });
        assert!(
            audit.aliases.is_empty(),
            "{relative}: raw synchronization is hidden behind type aliases {:?}",
            audit.aliases
        );
        assert!(
            audit.macros.is_empty(),
            "{relative}: macros can generate unregistered synchronization {:?}",
            audit.macros
        );
        assert!(
            audit.raw_sites.is_empty(),
            "{relative}: direct production synchronization is not owned by a compiler-visible ReviewedSynchronizationOwnerV1 implementation: {:?}",
            audit.raw_sites
        );
        assert!(
            audit.catalog_sites.is_empty(),
            "{relative}: AuthorityAtomic/CounterAtomic storage is absent from the generated AtomicProtocolRecord owner inventory: {:?}",
            audit.catalog_sites
        );
    }
}
