//! Exact Cargo/module-bound field dependencies for authority discovery.
use super::{
    DiscoveredType, IdentityNameIndex, ModuleBindings, TypeIdentity, nested_items_with_modules,
    type_definition,
};
use crate::RustSemanticIndex;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

pub(super) struct DependencyGraph {
    pub(super) fields: BTreeMap<TypeIdentity, BTreeSet<TypeIdentity>>,
    pub(super) aliases: BTreeMap<TypeIdentity, TypeIdentity>,
    pub(super) errors: Vec<String>,
    pub(super) unresolved_owners: BTreeSet<TypeIdentity>,
}

#[derive(Default)]
struct Paths {
    bound: BTreeSet<String>,
    paths: BTreeMap<String, syn::Path>,
    unresolved: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Paths {
    fn visit_type_path(&mut self, item: &'ast syn::TypePath) {
        let spelling = item.to_token_stream().to_string();
        let first = item
            .path
            .segments
            .first()
            .map(|segment| segment.ident.to_string());
        let generic = first.as_ref().is_some_and(|name| self.bound.contains(name));
        if item.qself.is_some() || (generic && item.path.segments.len() > 1) {
            self.unresolved.insert(spelling);
        } else if !generic {
            let mut nominal = item.path.clone();
            let last = nominal.segments.len().saturating_sub(1);
            let intermediate = nominal
                .segments
                .iter()
                .take(last)
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None));
            if intermediate {
                self.unresolved.insert(spelling);
            } else {
                for segment in &mut nominal.segments {
                    segment.arguments = syn::PathArguments::None;
                }
                self.paths
                    .insert(nominal.to_token_stream().to_string(), nominal);
            }
        }
        syn::visit::visit_type_path(self, item);
    }
}

impl DependencyGraph {
    pub(super) fn new(
        index: &RustSemanticIndex,
        records: &BTreeMap<TypeIdentity, DiscoveredType>,
    ) -> Self {
        let bindings = ModuleBindings::new(index);
        let identities = records.keys().cloned().collect::<BTreeSet<_>>();
        let symbols = bindings.declaration_index(&identities);
        let names = IdentityNameIndex::new(records.keys());
        let mut fields = BTreeMap::<TypeIdentity, BTreeSet<TypeIdentity>>::new();
        let mut alias_candidates = BTreeMap::<TypeIdentity, Vec<syn::Path>>::new();
        let mut alias_counts = BTreeMap::<TypeIdentity, usize>::new();
        let mut errors = Vec::new();
        let mut unresolved_owners = BTreeSet::new();
        for source in index
            .sources()
            .iter()
            .filter(|source| source.is_production())
        {
            let source_name = source.relative().to_string_lossy().into_owned();
            for (module, item) in nested_items_with_modules(source.syntax()) {
                let Some(definition) = type_definition(item) else {
                    continue;
                };
                let owner = TypeIdentity {
                    source: source_name.clone(),
                    module: module.clone(),
                    name: definition.name,
                };
                if !records.contains_key(&owner) {
                    continue;
                }
                let mut paths = Paths {
                    bound: definition
                        .generics
                        .type_params()
                        .map(|parameter| parameter.ident.to_string())
                        .collect(),
                    ..Paths::default()
                };
                for field in &definition.field_types {
                    paths.visit_type(field);
                }
                for spelling in paths.unresolved {
                    unresolved_owners.insert(owner.clone());
                    errors.push(format!(
                        "{}::{}::{}: unresolved typed authority dependency {spelling}",
                        owner.source, owner.module, owner.name
                    ));
                }
                for (spelling, path) in &paths.paths {
                    let Some(resolved) = bindings.resolve_path(&source_name, &module, path) else {
                        unresolved_owners.insert(owner.clone());
                        errors.push(format!(
                            "{}::{}::{}: ambiguous typed dependency {spelling}",
                            owner.source, owner.module, owner.name
                        ));
                        continue;
                    };
                    let candidates = resolved
                        .iter()
                        .filter_map(|symbol| symbols.get(symbol))
                        .flatten()
                        .cloned()
                        .collect::<BTreeSet<_>>();
                    if candidates.len() > 1 {
                        unresolved_owners.insert(owner.clone());
                        errors.push(format!(
                            "{}::{}::{}: ambiguous typed dependency {spelling}",
                            owner.source, owner.module, owner.name
                        ));
                    } else if let Some(target) = candidates.first() {
                        if target != &owner {
                            fields
                                .entry(owner.clone())
                                .or_default()
                                .insert(target.clone());
                        }
                    } else if path.segments.last().is_some_and(|segment| {
                        !names.matching(&segment.ident.to_string()).is_empty()
                    }) {
                        // A matching spelling is never a binding. Keep the
                        // owner open until the canonical association is proved.
                        unresolved_owners.insert(owner.clone());
                        errors.push(format!(
                            "{}::{}::{}: unbound typed dependency {spelling}",
                            owner.source, owner.module, owner.name
                        ));
                    }
                }
                if matches!(item, syn::Item::Type(_)) {
                    *alias_counts.entry(owner.clone()).or_default() += 1;
                }
                if let syn::Item::Type(alias) = item
                    && records[&owner].declarations.is_empty()
                    && alias.generics.params.is_empty()
                    && let syn::Type::Path(path) = alias.ty.as_ref()
                    && path.qself.is_none()
                    && path
                        .path
                        .segments
                        .iter()
                        .all(|segment| matches!(segment.arguments, syn::PathArguments::None))
                {
                    alias_candidates
                        .entry(owner)
                        .or_default()
                        .push(path.path.clone());
                }
            }
        }
        let mut aliases = BTreeMap::new();
        for (owner, paths) in alias_candidates {
            if paths.len() != 1 || alias_counts.get(&owner) != Some(&1) {
                unresolved_owners.insert(owner.clone());
                errors.push(format!(
                    "{}::{}::{}: ambiguous transparent alias declaration",
                    owner.source, owner.module, owner.name
                ));
                continue;
            }
            let Some(resolved) = bindings.resolve_path(&owner.source, &owner.module, &paths[0])
            else {
                continue;
            };
            let candidates = resolved
                .iter()
                .filter_map(|symbol| symbols.get(symbol))
                .flatten()
                .cloned()
                .collect::<BTreeSet<_>>();
            if let [target] = candidates.iter().collect::<Vec<_>>().as_slice() {
                aliases.insert(owner, (*target).clone());
            }
        }
        Self {
            fields,
            aliases,
            errors,
            unresolved_owners,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DependencyGraph;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use crate::semantic_ownership::discover_types;

    fn graph(source: &str) -> DependencyGraph {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='typed-authority-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            ("src/lib.rs", source),
        ]);
        DependencyGraph::new(&fixture.index, &discover_types(&fixture.index))
    }

    #[test]
    fn exact_import_alias_and_nested_type_argument_bind_only_the_real_owner() {
        let graph = graph(
            r#"
            mod first { pub struct HiddenV91; }
            mod decoy { pub struct HiddenV91; }
            mod renamed { mod deep {
                use crate::first::HiddenV91 as AliasV92;
                struct HolderV93 { value: Option<AliasV92> }
                type RenamedV94 = AliasV92;
            } }
        "#,
        );
        assert!(graph.errors.is_empty(), "{:?}", graph.errors);
        let (owner, dependencies) = graph
            .fields
            .iter()
            .find(|(owner, _)| owner.name == "HolderV93")
            .unwrap();
        assert_eq!(owner.module, "renamed::deep");
        assert!(
            dependencies
                .iter()
                .any(|target| target.module == "first" && target.name == "HiddenV91")
        );
        assert!(!dependencies.iter().any(|target| target.module == "decoy"));
        assert!(
            graph
                .aliases
                .iter()
                .any(|(alias, target)| alias.name == "RenamedV94"
                    && target.module == "first"
                    && target.name == "HiddenV91")
        );
    }

    #[test]
    fn unbound_shadow_ambiguous_import_and_generic_projection_do_not_grant_edges() {
        for source in [
            "mod far { pub struct HiddenV91; } mod caller { struct HolderV93 { value: HiddenV91 } }",
            "mod first { pub struct HiddenV91; } mod second { pub struct HiddenV91; } mod caller { use crate::first::HiddenV91; use crate::second::HiddenV91; struct HolderV93 { value: HiddenV91 } }",
            "trait Bound { type Output; } struct HolderV93<T: Bound> { value: <T as Bound>::Output }",
        ] {
            let graph = graph(source);
            assert!(!graph.errors.is_empty(), "{source}");
            assert!(
                graph
                    .unresolved_owners
                    .iter()
                    .any(|owner| owner.name == "HolderV93"),
                "{source}"
            );
            assert!(
                !graph
                    .fields
                    .iter()
                    .any(|(owner, targets)| owner.name == "HolderV93"
                        && targets.iter().any(|target| target.name == "HiddenV91")),
                "{source}"
            );
        }
    }
}
