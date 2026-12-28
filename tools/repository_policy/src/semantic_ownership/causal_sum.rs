//! A visible sum may route distinct causal tokens, but cannot relabel a shared
//! seal. This deliberately bounded proof accepts only local opaque leaf types;
//! unresolved, generic, alias and generated construction surfaces fail closed.

use super::evidence_surface::EvidenceSurfaceIndex;
use super::{ClassificationIndex, TypeIdentity, field_is_private};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct CausalSumIndex {
    leaves: BTreeMap<TypeIdentity, syn::ItemStruct>,
    ambiguous_leaves: BTreeSet<TypeIdentity>,
    trait_owners: Vec<(String, String, syn::Type)>,
    exports: Vec<(String, String, syn::Type)>,
}

impl CausalSumIndex {
    pub(super) fn insert_item(&mut self, source: &str, module: &str, item: &syn::Item) {
        match item {
            syn::Item::Struct(item) => {
                let identity = TypeIdentity {
                    source: source.to_owned(),
                    module: module.to_owned(),
                    name: item.ident.to_string(),
                };
                if self.leaves.insert(identity.clone(), item.clone()).is_some() {
                    self.ambiguous_leaves.insert(identity);
                }
            }
            syn::Item::Impl(item) => {
                if item.trait_.is_some() {
                    self.trait_owners.push((
                        source.to_owned(),
                        module.to_owned(),
                        *item.self_ty.clone(),
                    ));
                }
                for associated in &item.items {
                    match associated {
                        syn::ImplItem::Fn(function)
                            if item.trait_.is_some() || visible(&function.vis) =>
                        {
                            if let syn::ReturnType::Type(_, ty) = &function.sig.output {
                                // Self can occur under wrappers, not only as the entire output.
                                let mut output = ty.as_ref().clone();
                                replace_self(&mut output, &item.self_ty);
                                self.export(source, module, &output);
                            }
                        }
                        syn::ImplItem::Const(value) if visible(&value.vis) => {
                            let mut ty = value.ty.clone();
                            replace_self(&mut ty, &item.self_ty);
                            self.export(source, module, &ty);
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Fn(item) if visible(&item.vis) => {
                if let syn::ReturnType::Type(_, ty) = &item.sig.output {
                    self.export(source, module, ty);
                }
            }
            syn::Item::Const(item) if visible(&item.vis) => self.export(source, module, &item.ty),
            syn::Item::Static(item) if visible(&item.vis) => self.export(source, module, &item.ty),
            _ => {}
        }
    }

    fn export(&mut self, source: &str, module: &str, ty: &syn::Type) {
        self.exports
            .push((source.to_owned(), module.to_owned(), ty.clone()));
    }
}

impl EvidenceSurfaceIndex {
    pub(super) fn proves_distinct_causal_variants(
        &self,
        source: &str,
        module: &str,
        item: &syn::ItemEnum,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        if item.variants.is_empty() || !item.generics.params.is_empty() {
            return false;
        }
        let mut used = BTreeSet::new();
        for variant in &item.variants {
            if variant.fields.len() != 1 || variant.discriminant.is_some() {
                return false;
            }
            let Some(field) = variant.fields.iter().next() else {
                return false;
            };
            let syn::Type::Path(path) = &field.ty else {
                return false;
            };
            // Qualified/imported/generic payloads need a stronger binding proof.
            let Some(name) = path.path.get_ident().filter(|_| path.qself.is_none()) else {
                return false;
            };
            let identity = TypeIdentity {
                source: source.to_owned(),
                module: module.to_owned(),
                name: name.to_string(),
            };
            let Some(leaf) = self.causal_sums.leaves.get(&identity) else {
                return false;
            };
            if !used.insert(identity.clone())
                || self.causal_sums.ambiguous_leaves.contains(&identity)
                || classifications.exact.get(&identity).copied() != Some("sealed-causal-evidence")
                || leaf.fields.is_empty()
                || !leaf.generics.params.is_empty()
                || leaf.fields.iter().any(|field| !field_is_private(field))
                || leaf.attrs.iter().any(|attribute| {
                    !["doc", "must_use", "cfg"]
                        .iter()
                        .any(|kind| attribute.path().is_ident(kind))
                })
                || self
                    .causal_sums
                    .trait_owners
                    .iter()
                    .any(|(source, module, ty)| {
                        self.type_reaches_leaf(source, module, ty, &identity.name)
                    })
                || self.has_exported_leaf_construction(&identity.name)
            {
                return false;
            }
        }
        true
    }

    fn has_exported_leaf_construction(&self, leaf: &str) -> bool {
        self.causal_sums
            .exports
            .iter()
            .any(|(source, module, ty)| self.type_reaches_leaf(source, module, ty, leaf))
    }

    fn type_reaches_leaf(&self, source: &str, module: &str, ty: &syn::Type, leaf: &str) -> bool {
        let mut pending = vec![(source, module, ty)];
        let mut visited = BTreeSet::new();
        while let Some((source, module, ty)) = pending.pop() {
            let names = self.expanded_type_names(source, module, ty);
            if names.contains(leaf) {
                return true;
            }
            // Follow aliases, not arbitrary owner fields: an opaque outer
            // owner is not a caller-accessible leaf construction surface.
            for (identity, fields) in &self.definitions {
                if self.aliases.contains(identity)
                    && names.contains(&identity.name)
                    && visited.insert(identity)
                {
                    pending.extend(
                        fields
                            .iter()
                            .map(|ty| (identity.source.as_str(), identity.module.as_str(), ty)),
                    );
                }
            }
        }
        false
    }
}

fn visible(visibility: &syn::Visibility) -> bool {
    !matches!(visibility, syn::Visibility::Inherited)
}

fn replace_self(ty: &mut syn::Type, owner: &syn::Type) {
    struct ReplaceSelf<'a>(&'a syn::Type);
    impl syn::visit_mut::VisitMut for ReplaceSelf<'_> {
        fn visit_type_mut(&mut self, ty: &mut syn::Type) {
            if matches!(ty, syn::Type::Path(path) if path.path.is_ident("Self")) {
                *ty = self.0.clone();
            } else {
                syn::visit_mut::visit_type_mut(self, ty);
            }
        }
    }
    syn::visit_mut::VisitMut::visit_type_mut(&mut ReplaceSelf(owner), ty);
}

#[cfg(test)]
mod tests {
    use super::{ClassificationIndex, EvidenceSurfaceIndex};
    use crate::semantic_ownership::{SemanticOwnershipRow, nested_items_with_modules};
    use std::collections::BTreeSet;

    fn proves(body: &str) -> bool {
        let syntax = syn::parse_file(&format!("mod deep {{ mod renamed {{ {body} }} }}"))
            .expect("causal sum fixture parses");
        let source = "src/lib.rs";
        let mut surfaces = EvidenceSurfaceIndex::default();
        surfaces.insert_source(source, &syntax);
        let rows = surfaces
            .definitions
            .keys()
            .map(|identity| SemanticOwnershipRow {
                source: identity.source.clone(),
                module: identity.module.clone(),
                type_name: identity.name.clone(),
                classification: "sealed-causal-evidence".to_owned(),
                discovery_reasons: BTreeSet::new(),
                transitive_dependencies: BTreeSet::new(),
            })
            .collect::<Vec<_>>();
        let classes =
            ClassificationIndex::from_parts(&rows, surfaces.definitions.keys().cloned().collect());
        nested_items_with_modules(&syntax)
            .into_iter()
            .filter_map(|(module, item)| match item {
                syn::Item::Enum(item) => {
                    Some(surfaces.proves_distinct_causal_variants(source, &module, item, &classes))
                }
                _ => None,
            })
            .next()
            .expect("fixture includes a sum")
    }

    #[test]
    fn renamed_deep_distinct_opaque_leaves_preserve_causal_variant_identity() {
        assert!(proves(
            "pub struct A(()); pub struct B { private: () }
             pub enum Renamed { Accepted(A), Rejected(B) }
             impl A { pub fn finish(self) {} }
             fn actual_operation() -> Renamed { Renamed::Accepted(A(())) }"
        ));
    }

    #[test]
    fn shared_or_constructible_or_generic_leaf_cannot_prove_causal_sum() {
        for source in [
            "pub struct A(()); pub enum Renamed { Accepted(A), Rejected(A) }",
            "pub struct A(()); pub enum Renamed { Accepted(A), Rejected }",
            "pub struct A; pub struct B(()); pub enum Renamed { Accepted(A), Rejected(B) }",
            "pub struct A(pub ()); pub struct B(()); pub enum Renamed { Accepted(A), Rejected(B) }",
            "pub struct A<T>(T); pub struct B(()); pub enum Renamed { Accepted(A<()>), Rejected(B) }",
            "#[derive(Clone)] pub struct A(()); pub struct B(()); pub enum Renamed { Accepted(A), Rejected(B) }",
            "#[cfg_attr(feature = \"copy\", derive(Clone))] pub struct A(()); pub struct B(()); pub enum Renamed { Accepted(A), Rejected(B) }",
            "#[cfg(left)] #[derive(Clone)] pub struct A(()); #[cfg(right)] pub struct A(()); pub struct B(()); pub enum Renamed { Accepted(A), Rejected(B) }",
            "pub struct A(()); pub struct B(()); type C = A; pub enum Renamed { Accepted(A), Rejected(C) }",
        ] {
            assert!(!proves(source), "unsafe causal variant accepted: {source}");
        }
    }

    #[test]
    fn factories_traits_constants_and_nested_aliases_cannot_mint_leaf_evidence() {
        for factory in [
            "pub fn mint() -> A { todo!() }",
            "impl A { pub fn mint() -> Self { todo!() } }",
            "impl A { pub fn mint() -> Option<Self> { todo!() } }",
            "pub const MINT: A = A(());",
            "impl A { pub const MINT: Self = Self(()); }",
            "impl Clone for A { fn clone(&self) -> Self { todo!() } }",
            "impl SomeTrait for A {}",
            "type C = A; impl SomeTrait for C {}",
            "type C = Option<A>; type D = C; pub fn mint() -> D { todo!() }",
            "mod sibling { use super::A as Hidden; pub fn mint() -> Hidden { todo!() } }",
        ] {
            let source = format!(
                "pub struct A(()); pub struct B(()); pub enum Renamed {{ Accepted(A), Rejected(B) }} {factory}"
            );
            assert!(
                !proves(&source),
                "unsealed leaf construction accepted: {factory}"
            );
        }
    }
}
