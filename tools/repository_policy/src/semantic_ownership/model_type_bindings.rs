//! Exact type and trait declarations in an explicitly selected Loom cfg domain.
//! Lookup proves declarations only; it never approves a primitive or transition.
use crate::RustSemanticIndex;
use crate::function_logic::{
    canonical_source_contexts, expand_imported_symbols, lexical_rooted_symbol,
    loom_condition_requirements, module_imports_in_modules,
};
use crate::inventory::CargoTargetIdentity;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct Alternative {
    identity: ModeledTypeIdentity,
    requirements: Option<BTreeMap<String, bool>>,
    item: syn::Item,
}

/// Exact target, module and declaration of a modeled type or trait.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ModeledTypeIdentity {
    pub target: CargoTargetIdentity,
    pub source: std::path::PathBuf,
    pub module: Vec<String>,
    pub name: String,
}

/// A target-bound index. Cfg-ambiguous declarations remain unproven.
pub struct ModeledTypeBindings {
    roots: BTreeSet<String>,
    imports: crate::function_logic::ModuleImports,
    definitions: BTreeMap<String, Vec<Alternative>>,
    root: String,
}

impl ModeledTypeBindings {
    /// Construct from Cargo-owned syntax including test-only declarations.
    pub fn new(
        index: &RustSemanticIndex,
        target: &CargoTargetIdentity,
    ) -> Result<Self, &'static str> {
        let contexts = canonical_source_contexts(index);
        let selected = contexts
            .iter()
            .filter(|context| &context.context.target == target)
            .collect::<Vec<_>>();
        let roots = selected
            .iter()
            .map(|context| context.target.clone())
            .collect::<BTreeSet<_>>();
        if roots.len() != 1 {
            return Err("target has no unique canonical module root");
        }
        let root = roots.first().expect("one canonical root").clone();
        let imports = module_imports_in_modules(
            &selected
                .iter()
                .map(|context| (context.module.clone(), context.source.syntax()))
                .collect::<Vec<_>>(),
            true,
        );
        let mut definitions = BTreeMap::<String, Vec<Alternative>>::new();
        for context in selected {
            let mut inherited = context.context.attributes.clone();
            inherited.extend(context.source.syntax().attrs.iter().cloned());
            let mut pending = context
                .source
                .syntax()
                .items
                .iter()
                .map(|item| {
                    (
                        context.module.clone(),
                        context.context.module.clone(),
                        inherited.clone(),
                        item,
                    )
                })
                .collect::<Vec<_>>();
            while let Some((module, logical_module, mut attrs, item)) = pending.pop() {
                let item_attrs = attributes(item);
                attrs.extend(item_attrs.iter().cloned());
                if let Some(name) = declaration_name(item) {
                    let identity = ModeledTypeIdentity {
                        target: target.clone(),
                        source: context.source.relative().to_path_buf(),
                        module: logical_module.clone(),
                        name: name.to_owned(),
                    };
                    definitions
                        .entry(format!("{module}::{name}"))
                        .or_default()
                        .push(Alternative {
                            identity,
                            requirements: loom_condition_requirements(&attrs),
                            item: item.clone(),
                        });
                }
                if let syn::Item::Mod(nested) = item
                    && let Some((_, children)) = &nested.content
                {
                    let mut child_module = logical_module.clone();
                    child_module.push(nested.ident.to_string());
                    let child_scope = format!("{module}::{}", nested.ident);
                    pending.extend(children.iter().map(|child| {
                        (
                            child_scope.clone(),
                            child_module.clone(),
                            attrs.clone(),
                            child,
                        )
                    }));
                }
            }
        }
        Ok(Self {
            roots,
            imports,
            definitions,
            root,
        })
    }

    /// Return a unique, cfg-implied declaration and its canonical Cargo owner.
    /// Unknown cfg, duplicate alternatives, aliases and generic arguments never
    /// become an implementation or synchronization proof.
    pub fn resolve(
        &self,
        local_module: &[String],
        path: &syn::Path,
        domain: &BTreeMap<String, bool>,
    ) -> Option<(ModeledTypeIdentity, syn::Item)> {
        if !matches!(
            (domain.get("test"), domain.get("loom"), domain.get("miri")),
            (Some(true), Some(true), Some(false))
        ) || path
            .segments
            .iter()
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let module = std::iter::once(self.root.as_str())
            .chain(local_module.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("::");
        let parts = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        let initial = lexical_rooted_symbol(
            &self.roots,
            &module,
            &parts,
            path.leading_colon.is_some(),
            &self.imports,
        );
        let expanded = expand_imported_symbols(initial, &self.roots, &self.imports);
        if expanded.ambiguous {
            return None;
        }
        let definitions = expanded
            .terminals
            .iter()
            .filter_map(|symbol| self.definitions.get(symbol))
            .flatten()
            .collect::<Vec<_>>();
        let [definition] = definitions.as_slice() else {
            return None;
        };
        let requirements = definition.requirements.as_ref()?;
        if !requirements
            .iter()
            .all(|(key, value)| domain.get(key) == Some(value))
        {
            return None;
        }
        if matches!(&definition.item, syn::Item::Type(_)) {
            return None;
        }
        Some((definition.identity.clone(), definition.item.clone()))
    }
}

fn declaration_name(item: &syn::Item) -> Option<String> {
    match item {
        syn::Item::Struct(item) => Some(item.ident.to_string()),
        syn::Item::Enum(item) => Some(item.ident.to_string()),
        syn::Item::Union(item) => Some(item.ident.to_string()),
        syn::Item::Trait(item) => Some(item.ident.to_string()),
        syn::Item::Type(item) => Some(item.ident.to_string()),
        _ => None,
    }
}

fn attributes(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        syn::Item::Trait(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::ModeledTypeBindings;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn modeled_lookup_uses_exact_target_cfg_and_imported_terminal() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-type-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod actual { #[cfg(all(test, loom, not(miri)))] pub struct WordV91; }
                mod decoy { pub struct WordV91; }
                mod facade { pub use crate::actual::WordV91 as RenamedV92; }
                mod consumer { use crate::facade::RenamedV92 as ExactV93; type AliasV94 = ExactV93; }
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".to_owned(), true),
            ("loom".to_owned(), true),
            ("miri".to_owned(), false),
        ]);
        let path = syn::parse_str("ExactV93").unwrap();
        let (identity, item) = index
            .resolve(&["consumer".into()], &path, &domain)
            .expect("model type resolved");
        assert_eq!(identity.module, ["actual"]);
        assert_eq!(identity.name, "WordV91");
        assert!(matches!(item, syn::Item::Struct(_)));
        let mut native = domain.clone();
        native.insert("loom".into(), false);
        assert!(
            index
                .resolve(&["consumer".into()], &path, &native)
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("AliasV94").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("ExactV93<u64>").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("MissingV95").unwrap(),
                    &domain
                )
                .is_none()
        );
    }

    #[test]
    fn modeled_lookup_rejects_competing_imports_and_cfg_alternatives() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-ambiguity-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod one { pub struct WordV91; }
                mod two { pub struct WordV91; }
                mod consumer { use crate::one::WordV91 as ValueV92; use crate::two::WordV91 as ValueV92; }
                #[cfg(loom)] struct AlternativeV93;
                #[cfg(not(loom))] struct AlternativeV93;
                #[cfg(feature = "special_v94")] struct FeatureV94;
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".to_owned(), true),
            ("loom".to_owned(), true),
            ("miri".to_owned(), false),
        ]);
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("ValueV92").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(&[], &syn::parse_str("AlternativeV93").unwrap(), &domain)
                .is_none()
        );
        assert!(
            index
                .resolve(&[], &syn::parse_str("FeatureV94").unwrap(), &domain)
                .is_none()
        );
    }
}
