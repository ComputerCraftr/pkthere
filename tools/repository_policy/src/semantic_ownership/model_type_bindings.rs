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

/// A fully bound modeled type, preserving every generic argument.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModeledTypeShape {
    Declaration {
        identity: ModeledTypeIdentity,
        arguments: Vec<Self>,
    },
    External {
        symbol: String,
        arguments: Vec<Self>,
    },
}

/// A target-bound index. Cfg-ambiguous declarations remain unproven.
pub struct ModeledTypeBindings {
    roots: BTreeSet<String>,
    imports: crate::function_logic::ModuleImports,
    definitions: BTreeMap<String, Vec<Alternative>>,
    root: String,
    external_roots: BTreeSet<String>,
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
            external_roots: ["std", "core", "alloc"]
                .into_iter()
                .map(str::to_owned)
                .chain(
                    target
                        .resolved_dependencies
                        .iter()
                        .map(|dependency| dependency.alias.clone()),
                )
                .collect(),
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
        let definition = self.lookup(local_module, path, domain)?;
        if matches!(&definition.item, syn::Item::Type(_)) {
            return None;
        }
        Some((definition.identity.clone(), definition.item.clone()))
    }

    fn terminal(
        &self,
        local_module: &[String],
        path: &syn::Path,
        domain: &BTreeMap<String, bool>,
    ) -> Option<String> {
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
        if expanded.ambiguous || expanded.terminals.len() != 1 {
            return None;
        }
        expanded.terminals.into_iter().next()
    }

    fn lookup(
        &self,
        local_module: &[String],
        path: &syn::Path,
        domain: &BTreeMap<String, bool>,
    ) -> Option<&Alternative> {
        let symbol = self.terminal(local_module, path, domain)?;
        let [definition] = self.definitions.get(&symbol)?.as_slice() else {
            return None;
        };
        let requirements = definition.requirements.as_ref()?;
        requirements
            .iter()
            .all(|(key, value)| domain.get(key) == Some(value))
            .then_some(definition)
    }

    /// Resolve concrete, non-generic aliases without erasing target arguments.
    /// Cycles, generic aliases, projections and unproved cfg remain unresolved.
    pub fn resolve_shape(
        &self,
        local_module: &[String],
        ty: &syn::Type,
        domain: &BTreeMap<String, bool>,
    ) -> Option<ModeledTypeShape> {
        enum Frame {
            Resolve(Vec<String>, syn::Type, BTreeSet<ModeledTypeIdentity>),
            Assemble(ModeledTypeShape, usize),
        }
        let mut pending = vec![Frame::Resolve(
            local_module.to_vec(),
            ty.clone(),
            BTreeSet::new(),
        )];
        let mut resolved = Vec::<ModeledTypeShape>::new();
        while let Some(frame) = pending.pop() {
            let (module, ty, mut ancestry) = match frame {
                Frame::Assemble(mut shape, count) => {
                    let start = resolved.len().checked_sub(count)?;
                    let arguments = resolved.split_off(start);
                    match &mut shape {
                        ModeledTypeShape::Declaration {
                            arguments: output, ..
                        }
                        | ModeledTypeShape::External {
                            arguments: output, ..
                        } => *output = arguments,
                    }
                    resolved.push(shape);
                    continue;
                }
                Frame::Resolve(module, ty, ancestry) => (module, ty, ancestry),
            };
            let syn::Type::Path(ty) = ty else { return None };
            if ty.qself.is_some() || ty.path.segments.is_empty() {
                return None;
            }
            let mut nominal = ty.path.clone();
            let last = nominal.segments.len() - 1;
            if nominal
                .segments
                .iter()
                .take(last)
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
            {
                return None;
            }
            let arguments = std::mem::replace(
                &mut nominal.segments.last_mut()?.arguments,
                syn::PathArguments::None,
            );
            let arguments = match arguments {
                syn::PathArguments::None => Vec::new(),
                syn::PathArguments::AngleBracketed(arguments) => arguments
                    .args
                    .into_iter()
                    .map(|argument| match argument {
                        syn::GenericArgument::Type(ty) => Some(ty),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?,
                _ => return None,
            };
            let symbol = self.terminal(&module, &nominal, domain)?;
            if let Some(alternatives) = self.definitions.get(&symbol) {
                let [definition] = alternatives.as_slice() else {
                    return None;
                };
                let requirements = definition.requirements.as_ref()?;
                if !requirements
                    .iter()
                    .all(|(key, value)| domain.get(key) == Some(value))
                {
                    return None;
                }
                if let syn::Item::Type(alias) = &definition.item {
                    if !arguments.is_empty()
                        || !alias.generics.params.is_empty()
                        || !ancestry.insert(definition.identity.clone())
                    {
                        return None;
                    }
                    pending.push(Frame::Resolve(
                        definition.identity.module.clone(),
                        (*alias.ty).clone(),
                        ancestry,
                    ));
                    continue;
                }
                let generics = match &definition.item {
                    syn::Item::Struct(item) => &item.generics,
                    syn::Item::Enum(item) => &item.generics,
                    syn::Item::Union(item) => &item.generics,
                    syn::Item::Trait(item) => &item.generics,
                    _ => return None,
                };
                if generics.params.len() != arguments.len()
                    || generics
                        .params
                        .iter()
                        .any(|parameter| !matches!(parameter, syn::GenericParam::Type(_)))
                {
                    return None;
                }
                pending.push(Frame::Assemble(
                    ModeledTypeShape::Declaration {
                        identity: definition.identity.clone(),
                        arguments: Vec::new(),
                    },
                    arguments.len(),
                ));
            } else {
                let root = symbol.split("::").next()?;
                if !self.external_roots.contains(root) {
                    return None;
                }
                pending.push(Frame::Assemble(
                    ModeledTypeShape::External {
                        symbol,
                        arguments: Vec::new(),
                    },
                    arguments.len(),
                ));
            }
            for argument in arguments.into_iter().rev() {
                pending.push(Frame::Resolve(module.clone(), argument, ancestry.clone()));
            }
        }
        if resolved.len() != 1 {
            return None;
        }
        resolved.pop()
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

#[cfg(test)]
mod shape_tests {
    use super::{ModeledTypeBindings, ModeledTypeShape};
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn concrete_alias_preserves_nested_arguments_and_rejects_cycles_and_decoys() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-shape-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real { pub struct WordV91; pub struct WrapperV92<A, B>(A, B); }
                mod decoy { pub struct WordV91; }
                mod consumer {
                    use crate::real::{WordV91 as GoodV93, WrapperV92};
                    use std::sync::atomic::AtomicU64 as NativeV94;
                    type AliasV95 = WrapperV92<GoodV93, NativeV94>;
                    type AliasV96 = AliasV95;
                    type GenericV97<T> = WrapperV92<T, NativeV94>;
                    type CycleV98 = CycleV99; type CycleV99 = CycleV98;
                }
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
            ("test".into(), true),
            ("loom".into(), true),
            ("miri".into(), false),
        ]);
        let module = ["consumer".into()];
        let shape = |spelling: &str| {
            index.resolve_shape(&module, &syn::parse_str(spelling).unwrap(), &domain)
        };
        let actual = shape("AliasV96").expect("concrete alias chain");
        assert_eq!(
            Some(actual.clone()),
            shape("WrapperV92<GoodV93, NativeV94>")
        );
        let ModeledTypeShape::Declaration {
            identity,
            arguments,
        } = actual
        else {
            panic!("real wrapper")
        };
        assert_eq!(identity.module, ["real"]);
        assert_eq!(arguments.len(), 2);
        assert!(
            matches!(&arguments[0], ModeledTypeShape::Declaration { identity, .. } if identity.module == ["real"] && identity.name == "WordV91")
        );
        assert!(
            matches!(&arguments[1], ModeledTypeShape::External { symbol, .. } if symbol == "std::sync::atomic::AtomicU64")
        );
        assert!(shape("CycleV98").is_none());
        assert!(shape("GenericV97<GoodV93>").is_none());
        assert!(
            shape("WrapperV92<crate::decoy::WordV91, NativeV94>")
                .is_some_and(|decoy| Some(decoy) != shape("AliasV95"))
        );
        assert!(shape("WrapperV92<GoodV93>").is_none());
        assert!(shape("unavailable_v100::WordV91").is_none());
    }
}
