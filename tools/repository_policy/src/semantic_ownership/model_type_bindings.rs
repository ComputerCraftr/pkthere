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

#[derive(Clone)]
struct ImplementationAlternative {
    source: std::path::PathBuf,
    module: Vec<String>,
    requirements: Option<BTreeMap<String, bool>>,
    item: syn::ItemImpl,
}

/// Exact unbounded trait implementation and its concrete substitutions.
pub struct ModeledTraitImplementation {
    pub source: std::path::PathBuf,
    pub module: Vec<String>,
    pub implementation: syn::ItemImpl,
    pub substitutions: BTreeMap<String, ModeledTypeShape>,
}

/// A target-bound index. Cfg-ambiguous declarations remain unproven.
pub struct ModeledTypeBindings {
    roots: BTreeSet<String>,
    imports: crate::function_logic::ModuleImports,
    definitions: BTreeMap<String, Vec<Alternative>>,
    root: String,
    external_roots: BTreeSet<String>,
    target: CargoTargetIdentity,
    implementations: Vec<ImplementationAlternative>,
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
        let mut implementations = Vec::new();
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
                if let syn::Item::Impl(implementation) = item
                    && implementation.trait_.is_some()
                {
                    implementations.push(ImplementationAlternative {
                        source: context.source.relative().to_path_buf(),
                        module: logical_module.clone(),
                        requirements: loom_condition_requirements(&attrs),
                        item: implementation.clone(),
                    });
                }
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
            target: target.clone(),
            implementations,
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

    /// Select one exact trait impl only when its instantiated owner shape is
    /// proven and no generic or where-clause bound requires another proof.
    /// This returns source syntax, not approval of the implementation body.
    pub fn unique_unbounded_trait_impl(
        &self,
        trait_identity: &ModeledTypeIdentity,
        actual: &ModeledTypeShape,
        domain: &BTreeMap<String, bool>,
    ) -> Option<ModeledTraitImplementation> {
        self.select_trait_impl(trait_identity, actual, domain, false)
    }

    /// Select a trait impl when every simple generic bound is independently
    /// proven by a unique unbounded impl of an exact, bound-free trait.
    /// Unsupported bounds, supertraits and where-clauses remain unproven.
    pub fn unique_trait_impl_with_proven_bounds(
        &self,
        trait_identity: &ModeledTypeIdentity,
        actual: &ModeledTypeShape,
        domain: &BTreeMap<String, bool>,
    ) -> Option<ModeledTraitImplementation> {
        self.select_trait_impl(trait_identity, actual, domain, true)
    }

    fn select_trait_impl(
        &self,
        trait_identity: &ModeledTypeIdentity,
        actual: &ModeledTypeShape,
        domain: &BTreeMap<String, bool>,
        prove_bounds: bool,
    ) -> Option<ModeledTraitImplementation> {
        if trait_identity.target != self.target {
            return None;
        }
        let symbol = std::iter::once(self.root.as_str())
            .chain(trait_identity.module.iter().map(String::as_str))
            .chain(std::iter::once(trait_identity.name.as_str()))
            .collect::<Vec<_>>()
            .join("::");
        let [declaration] = self.definitions.get(&symbol)?.as_slice() else {
            return None;
        };
        if declaration.identity != *trait_identity
            || !matches!(&declaration.item, syn::Item::Trait(_))
            || !declaration
                .requirements
                .as_ref()?
                .iter()
                .all(|(key, value)| domain.get(key) == Some(value))
        {
            return None;
        }
        let mut selected = None;
        for candidate in &self.implementations {
            let (trait_path, _) = candidate.item.trait_.as_ref()?;
            let mut nominal = trait_path.clone();
            let last = nominal.segments.len().checked_sub(1)?;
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
            let candidate_trait = self.terminal(&candidate.module, &nominal, domain)?;
            if candidate_trait != symbol {
                continue;
            }
            if !matches!(arguments, syn::PathArguments::None) {
                return None;
            }
            let mut parameters = BTreeSet::new();
            for parameter in &candidate.item.generics.params {
                let syn::GenericParam::Type(parameter) = parameter else {
                    return None;
                };
                if !parameters.insert(parameter.ident.to_string()) {
                    return None;
                }
            }
            let mut substitutions = BTreeMap::new();
            let matches = self.match_impl_shape(
                &candidate.module,
                &candidate.item.self_ty,
                actual,
                &parameters,
                &mut substitutions,
                domain,
            )?;
            if !matches {
                continue;
            }
            let requirements = candidate.requirements.as_ref()?;
            if requirements
                .iter()
                .any(|(key, value)| domain.get(key).is_some_and(|actual| actual != value))
            {
                continue;
            }
            if !requirements
                .iter()
                .all(|(key, value)| domain.get(key) == Some(value))
            {
                return None;
            }
            if substitutions.len() != parameters.len()
                || candidate.item.modifiers.polarity.is_some()
                || candidate.item.modifiers.defaultness.is_some()
                || candidate.item.generics.where_clause.is_some()
            {
                return None;
            }
            for parameter in candidate.item.generics.type_params() {
                if parameter.bounds.is_empty() {
                    continue;
                }
                if !prove_bounds {
                    return None;
                }
                let actual_parameter = substitutions.get(&parameter.ident.to_string())?;
                for bound in &parameter.bounds {
                    let syn::TypeParamBound::Trait(bound) = bound else {
                        return None;
                    };
                    if bound.maybe.is_some() || bound.lifetimes.is_some() {
                        return None;
                    }
                    let (bound_identity, declaration) =
                        self.resolve(&candidate.module, &bound.path, domain)?;
                    let syn::Item::Trait(declaration) = declaration else {
                        return None;
                    };
                    if !declaration.generics.params.is_empty()
                        || !declaration.supertraits.is_empty()
                        || declaration.generics.where_clause.is_some()
                    {
                        return None;
                    }
                    self.unique_unbounded_trait_impl(&bound_identity, actual_parameter, domain)?;
                }
            }
            if selected.is_some() {
                return None;
            }
            selected = Some(ModeledTraitImplementation {
                source: candidate.source.clone(),
                module: candidate.module.clone(),
                implementation: candidate.item.clone(),
                substitutions,
            });
        }
        selected
    }

    fn match_impl_shape(
        &self,
        module: &[String],
        pattern: &syn::Type,
        actual: &ModeledTypeShape,
        parameters: &BTreeSet<String>,
        substitutions: &mut BTreeMap<String, ModeledTypeShape>,
        domain: &BTreeMap<String, bool>,
    ) -> Option<bool> {
        let mut pending = vec![(pattern, actual)];
        while let Some((pattern, actual)) = pending.pop() {
            let syn::Type::Path(path) = pattern else {
                return None;
            };
            if path.qself.is_some() {
                return None;
            }
            if let Some(ident) = path.path.get_ident()
                && parameters.contains(&ident.to_string())
            {
                let key = ident.to_string();
                if let Some(previous) = substitutions.get(&key) {
                    if previous != actual {
                        return Some(false);
                    }
                } else {
                    substitutions.insert(key, actual.clone());
                }
                continue;
            }
            let mut nominal = path.path.clone();
            let last = nominal.segments.len().checked_sub(1)?;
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
            let arguments = match &arguments {
                syn::PathArguments::None => Vec::new(),
                syn::PathArguments::AngleBracketed(arguments) => arguments
                    .args
                    .iter()
                    .map(|argument| match argument {
                        syn::GenericArgument::Type(ty) => Some(ty),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?,
                _ => return None,
            };
            let symbol = self.terminal(module, &nominal, domain)?;
            let actual_arguments = match actual {
                ModeledTypeShape::Declaration {
                    identity,
                    arguments: actual_arguments,
                } => {
                    let Some(definitions) = self.definitions.get(&symbol) else {
                        return self
                            .external_roots
                            .contains(symbol.split("::").next()?)
                            .then_some(false);
                    };
                    let [definition] = definitions.as_slice() else {
                        return None;
                    };
                    if matches!(&definition.item, syn::Item::Type(_)) {
                        return None;
                    }
                    if definition.identity != *identity {
                        return Some(false);
                    }
                    actual_arguments
                }
                ModeledTypeShape::External {
                    symbol: actual_symbol,
                    arguments: actual_arguments,
                } => {
                    if !self.external_roots.contains(symbol.split("::").next()?) {
                        return self
                            .definitions
                            .get(&symbol)
                            .filter(|definitions| definitions.len() == 1)
                            .map(|_| false);
                    }
                    if symbol != *actual_symbol {
                        return Some(false);
                    }
                    actual_arguments
                }
            };
            if arguments.len() != actual_arguments.len() {
                return Some(false);
            }
            pending.extend(arguments.into_iter().zip(actual_arguments));
        }
        Some(true)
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
        syn::Item::Impl(item) => &item.attrs,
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

#[cfg(test)]
mod trait_impl_tests {
    use super::{ModeledTypeBindings, ModeledTypeShape};
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn exact_trait_impl_selection_preserves_generic_substitution_and_rejects_decoys() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='trait-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real {
                    pub trait CompareV91 { fn compare(&self); }
                    pub struct WordV92; pub struct WrapperV93<T>(T); pub struct PairV94<A,B>(A,B);
                    impl CompareV91 for WordV92 { fn compare(&self) {} }
                    impl<T> CompareV91 for WrapperV93<T> { fn compare(&self) {} }
                    impl<T> CompareV91 for PairV94<T,T> { fn compare(&self) {} }
                }
                mod decoy { pub trait CompareV91 { fn compare(&self); } pub struct WordV92; impl CompareV91 for WordV92 { fn compare(&self) {} } }
                mod caller { use crate::real::{CompareV91 as ExactV95, WordV92, WrapperV93, PairV94}; use crate::decoy::WordV92 as DecoyV96; }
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
        let module = ["caller".into()];
        let (trait_id, _) = index
            .resolve(&module, &syn::parse_str("ExactV95").unwrap(), &domain)
            .unwrap();
        let shape = |spelling: &str| {
            index
                .resolve_shape(&module, &syn::parse_str(spelling).unwrap(), &domain)
                .unwrap()
        };
        let actual = shape("WrapperV93<WordV92>");
        let selected = index
            .unique_unbounded_trait_impl(&trait_id, &actual, &domain)
            .expect("exact impl");
        assert_eq!(selected.module, ["real"]);
        assert_eq!(selected.substitutions.get("T"), Some(&shape("WordV92")));
        assert!(
            matches!(selected.substitutions.get("T"), Some(ModeledTypeShape::Declaration { identity, .. }) if identity.module == ["real"])
        );
        assert!(
            index
                .unique_unbounded_trait_impl(&trait_id, &shape("DecoyV96"), &domain)
                .is_none()
        );
        assert!(
            index
                .unique_unbounded_trait_impl(
                    &trait_id,
                    &shape("PairV94<WordV92, DecoyV96>"),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .unique_unbounded_trait_impl(
                    &trait_id,
                    &shape("PairV94<WordV92, WordV92>"),
                    &domain
                )
                .is_some()
        );
    }

    #[test]
    fn bounded_or_duplicate_impl_never_gets_unproved_credit() {
        for implementation in [
            "impl<T: BoundV93> CompareV91 for WrapperV92<T> { fn compare(&self) {} }",
            "impl<T> CompareV91 for WrapperV92<T> { fn compare(&self) {} } impl<U> CompareV91 for WrapperV92<U> { fn compare(&self) {} }",
        ] {
            let source = format!(
                "trait CompareV91 {{ fn compare(&self); }} trait BoundV93 {{}} struct WordV94; struct WrapperV92<T>(T); {implementation}"
            );
            let fixture = canonical_fixture(&[
                (
                    "Cargo.toml",
                    "[package]\nname='unproved-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
                ),
                ("src/lib.rs", &source),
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
            let (trait_id, _) = index
                .resolve(&[], &syn::parse_str("CompareV91").unwrap(), &domain)
                .unwrap();
            let actual = index
                .resolve_shape(
                    &[],
                    &syn::parse_str("WrapperV92<WordV94>").unwrap(),
                    &domain,
                )
                .unwrap();
            assert!(
                index
                    .unique_unbounded_trait_impl(&trait_id, &actual, &domain)
                    .is_none()
            );
        }
    }
}

#[cfg(test)]
mod bounded_impl_tests {
    use super::ModeledTypeBindings;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn independently_proven_bound_selects_only_the_exact_concrete_owner() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='bounded-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real {
                    pub trait BoundV91 {} pub trait ActionV92 { fn act(&self); }
                    pub struct WordV93; pub struct WrapperV94<T>(T);
                    impl BoundV91 for WordV93 {}
                    impl<T: BoundV91> ActionV92 for WrapperV94<T> { fn act(&self) {} }
                }
                mod decoy { pub struct WordV93; pub trait BoundV91 {} impl BoundV91 for WordV93 {} }
                mod user { use crate::real::{ActionV92 as ActionV95, WordV93 as GoodV96, WrapperV94}; use crate::decoy::WordV93 as BadV97; }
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
        let module = ["user".into()];
        let (trait_id, _) = index
            .resolve(&module, &syn::parse_str("ActionV95").unwrap(), &domain)
            .unwrap();
        let good = index
            .resolve_shape(
                &module,
                &syn::parse_str("WrapperV94<GoodV96>").unwrap(),
                &domain,
            )
            .unwrap();
        let bad = index
            .resolve_shape(
                &module,
                &syn::parse_str("WrapperV94<BadV97>").unwrap(),
                &domain,
            )
            .unwrap();
        assert!(
            index
                .unique_unbounded_trait_impl(&trait_id, &good, &domain)
                .is_none()
        );
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &good, &domain)
                .is_some()
        );
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &bad, &domain)
                .is_none()
        );
    }

    #[test]
    fn supertraits_and_unindexed_generated_tags_remain_unproven() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='unproved-bound-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                trait ParentV91 {} trait BoundV92: ParentV91 {} trait ActionV93 {}
                struct WordV94; struct WrapperV95<T>(T);
                impl ParentV91 for WordV94 {} impl BoundV92 for WordV94 {}
                impl<T: BoundV92> ActionV93 for WrapperV95<T> {}
                macro_rules! generated { () => { struct HiddenV96; impl ParentV91 for HiddenV96 {} }; }
                generated!();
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
        let (trait_id, _) = index
            .resolve(&[], &syn::parse_str("ActionV93").unwrap(), &domain)
            .unwrap();
        let actual = index
            .resolve_shape(
                &[],
                &syn::parse_str("WrapperV95<WordV94>").unwrap(),
                &domain,
            )
            .unwrap();
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &actual, &domain)
                .is_none()
        );
        assert!(
            index
                .resolve_shape(&[], &syn::parse_str("HiddenV96").unwrap(), &domain)
                .is_none()
        );
    }
}
