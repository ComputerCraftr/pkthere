//! Obligation annotations belong to exact declarations, not returned spellings.
use super::ast_inventory::{CfgRequirements, canonical_classification, type_definition};
use super::{CanonicalTypeBindings, ModuleBindings, TypeIdentity, discover_classified_rows};
use super::{scoped_production_items, source_items_with_target_domains};
use crate::RustSemanticIndex;
use crate::function_logic::{CfgTargetDomain, TargetMask, cfg_target_domain};
use crate::rust_semantics::{PhaseReceiverKind, phase_receiver_kind, semantic_classifications};
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned;

struct Declaration<'a> {
    targets: TargetMask,
    attributes: &'a [syn::Attribute],
    line: usize,
}

struct ShadowDeclaration {
    domain: CfgTargetDomain,
    requirements: CfgRequirements,
}

struct AliasDeclaration<'a> {
    domain: CfgTargetDomain,
    requirements: CfgRequirements,
    target: &'a syn::Type,
}

/// Field-free permits still carry ordering authority through their API. Seed
/// review from ownership-consuming receivers before applying classifications;
/// a missing marker must not remove these declarations from policy scope.
/// This deliberately requires review of ambiguous consuming value APIs rather
/// than guessing from method names, return types, or version suffixes.
pub(super) fn discover_consuming_api_owners(
    index: &RustSemanticIndex,
    discovered: &mut BTreeMap<TypeIdentity, super::DiscoveredType>,
) -> Vec<String> {
    let bindings = CanonicalTypeBindings::new(index);
    let paths = ModuleBindings::new(index);
    let (traits, mut errors) = consuming_trait_domains(index);
    let mut aliases = BTreeMap::<TypeIdentity, Vec<AliasDeclaration<'_>>>::new();
    let mut generic_aliases = BTreeSet::<TypeIdentity>::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, requirements, item) in source_items_with_target_domains(source) {
            let syn::Item::Type(alias) = item else {
                continue;
            };
            let identity = TypeIdentity {
                source: source_name.clone(),
                module,
                name: alias.ident.to_string(),
            };
            if !alias.generics.params.is_empty() {
                generic_aliases.insert(identity.clone());
            }
            aliases.entry(identity).or_default().push(AliasDeclaration {
                domain,
                requirements,
                target: &alias.ty,
            });
        }
    }
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, requirements, item) in source_items_with_target_domains(source) {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            let direct = item.items.iter().any(|member| {
                let syn::ImplItem::Fn(method) = member else {
                    return false;
                };
                !crate::attributes_require_test(&method.attrs)
                    && cfg_target_domain(&method.attrs)
                        .possible
                        .overlaps(domain.possible)
                    && signature_consumes_receiver(&method.sig)
            });
            let inherited = item.trait_.as_ref().is_some_and(|(path, _)| {
                // A default method belongs to the trait declaration for every
                // instantiation. Only normalize the final trait segment here,
                // never the implementing owner or an evidence-bearing field.
                let mut declaration = path.clone();
                if let Some(segment) = declaration.segments.last_mut()
                    && matches!(segment.arguments, syn::PathArguments::AngleBracketed(_)) {
                    segment.arguments = syn::PathArguments::None;
                }
                let Some(identities) = paths.resolve_identities(
                    &source_name, &module, &declaration, traits.keys(),
                ) else {
                    errors.push(format!("{source_name}:{module}:{}: implemented trait lacks exact consuming API resolution", item.span().start().line));
                    return false;
                };
                if identities.len() > 1 {
                    errors.push(format!("{source_name}:{module}:{}: implemented trait has ambiguous consuming API identity", item.span().start().line));
                }
                identities.iter().any(|identity| traits[identity].overlaps(domain.possible))
            });
            if !(direct || inherited) || !domain.possible.overlaps(TargetMask::all()) {
                continue;
            }
            let direct_owner = bindings.resolve_declaration_in_context(
                &source_name,
                &module,
                &item.self_ty,
                domain.possible,
                Some(&requirements),
            );
            let mut resolved = BTreeSet::new();
            match direct_owner {
                Ok(owner) => {
                    resolved.insert(owner.0);
                }
                Err(reason) => {
                    let alias = match item.self_ty.as_ref() {
                        syn::Type::Path(path)
                            if path.qself.is_none()
                                && path.path.segments.iter().all(|segment| {
                                    matches!(segment.arguments, syn::PathArguments::None)
                                }) =>
                        {
                            bindings.resolve(&source_name, &module, &path.path).ok()
                        }
                        _ => None,
                    };
                    let alias = alias
                        .filter(|owners| owners.len() == 1)
                        .and_then(|owners| owners.into_iter().next());
                    let resolved_alias = alias
                        .filter(|owner| !generic_aliases.contains(&owner.0))
                        .and_then(|owner| {
                            let variants = aliases.get(&owner.0)?;
                            if !alias_presence_is_guaranteed(
                                variants,
                                domain.possible,
                                &requirements,
                                owner.0.source == source_name,
                            ) {
                                return None;
                            }
                            let mut alias_errors = Vec::new();
                            let targets = resolve_alias_obligations(
                                BTreeMap::from([(owner.0, domain.possible)]),
                                &aliases,
                                &bindings,
                                &mut alias_errors,
                            );
                            if !alias_errors.is_empty() || targets.is_empty() {
                                return None;
                            }
                            Some(targets.into_keys().collect::<BTreeSet<_>>())
                        });
                    if let Some(owners) = resolved_alias {
                        resolved.extend(owners);
                    } else {
                        errors.push(format!("{source_name}:{module}:{}: consuming API owner is unresolved: {reason}", item.span().start().line));
                    }
                }
            }
            for owner in resolved {
                if let Some(record) = discovered.get_mut(&owner) {
                    record.reasons.insert("ownership-consuming-api".to_owned());
                } else {
                    errors.push(format!("{source_name}:{module}: consuming API declaration is absent from canonical discovery"));
                }
            }
        }
    }
    errors
}

fn signature_consumes_receiver(signature: &syn::Signature) -> bool {
    signature
        .receiver()
        .is_some_and(|receiver| phase_receiver_kind(receiver) == PhaseReceiverKind::Consuming)
}

fn consuming_trait_domains(
    index: &RustSemanticIndex,
) -> (BTreeMap<TypeIdentity, TargetMask>, Vec<String>) {
    let mut traits = BTreeMap::new();
    let mut errors = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        for (module, domain, _, item) in source_items_with_target_domains(source) {
            if let syn::Item::TraitAlias(alias) = item {
                errors.push(format!(
                    "{}:{module}:{}: trait alias requires canonical consuming API expansion",
                    source.relative().display(),
                    alias.ident
                ));
            }
            let syn::Item::Trait(item) = item else {
                continue;
            };
            let targets = item
                .items
                .iter()
                .fold(TargetMask::from_bits(0), |mask, member| {
                    let syn::TraitItem::Fn(method) = member else {
                        return mask;
                    };
                    if crate::attributes_require_test(&method.attrs)
                        || !signature_consumes_receiver(&method.sig)
                    {
                        return mask;
                    }
                    mask.union(
                        domain
                            .possible
                            .intersect(cfg_target_domain(&method.attrs).possible),
                    )
                });
            traits
                .entry(TypeIdentity {
                    source: source.relative().to_string_lossy().into_owned(),
                    module,
                    name: item.ident.to_string(),
                })
                .and_modify(|mask: &mut TargetMask| *mask = mask.union(targets))
                .or_insert(targets);
        }
    }
    (traits, errors)
}

/// Check the owner declaration itself. This also covers a returned owner
/// hidden behind an alias, tuple, or generic wrapper without treating every
/// returned value (or a version suffix) as a live protocol obligation.
/// Discovery/classification errors remain errors; annotations never seed scope.
pub fn must_use_obligation_violations(index: &RustSemanticIndex) -> Vec<String> {
    let (rows, mut errors) = discover_classified_rows(index);
    let mut required = BTreeMap::<TypeIdentity, TargetMask>::new();
    for row in rows {
        if requires_consumption(&row.classification) {
            required.insert(
                TypeIdentity {
                    source: row.source,
                    module: row.module,
                    name: row.type_name,
                },
                TargetMask::all(),
            );
        }
    }
    let bindings = CanonicalTypeBindings::new(index);
    let paths = ModuleBindings::new(index);
    let mut declarations = BTreeMap::<TypeIdentity, Vec<Declaration<'_>>>::new();
    let mut aliases = BTreeMap::<TypeIdentity, Vec<AliasDeclaration<'_>>>::new();
    let mut trait_names = BTreeMap::<TypeIdentity, Vec<ShadowDeclaration>>::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, requirements, item) in source_items_with_target_domains(source) {
            if !domain.possible.overlaps(TargetMask::all()) {
                continue;
            }
            let trait_ident = match item {
                syn::Item::Trait(item) => Some(&item.ident),
                syn::Item::TraitAlias(item) => Some(&item.ident),
                _ => None,
            };
            if let Some(ident) = trait_ident {
                trait_names
                    .entry(TypeIdentity {
                        source: source_name.clone(),
                        module: module.clone(),
                        name: ident.to_string(),
                    })
                    .or_default()
                    .push(ShadowDeclaration {
                        domain,
                        requirements: requirements.clone(),
                    });
            }
            let Some(definition) = type_definition(item) else {
                continue;
            };
            // Aliases do not introduce another owner. Their underlying
            // declaration is checked regardless of how a caller spells it.
            let identity = TypeIdentity {
                source: source_name.clone(),
                module,
                name: definition.name,
            };
            trait_names
                .entry(identity.clone())
                .or_default()
                .push(ShadowDeclaration {
                    domain,
                    requirements: requirements.clone(),
                });
            if let syn::Item::Type(alias) = item {
                aliases.entry(identity).or_default().push(AliasDeclaration {
                    domain,
                    requirements,
                    target: &alias.ty,
                });
                continue;
            }
            let classifications = semantic_classifications(definition.attrs);
            if classifications.iter().any(|classification| {
                canonical_classification(classification).is_some_and(requires_consumption)
            }) {
                required
                    .entry(identity.clone())
                    .and_modify(|mask| *mask = mask.union(domain.possible))
                    .or_insert(domain.possible);
            }
            declarations.entry(identity).or_default().push(Declaration {
                targets: domain.possible,
                attributes: definition.attrs,
                line: item.span().start().line,
            });
        }
    }
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, requirements, item) in source_items_with_target_domains(source) {
            let syn::Item::Impl(item) = item else {
                continue;
            };
            let Some((path, _)) = &item.trait_ else {
                continue;
            };
            if !domain.possible.overlaps(TargetMask::all()) {
                continue;
            }
            // The language Drop trait has no generic parameters. A generic
            // trait application cannot be a destructor implementation.
            if path
                .segments
                .iter()
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
            {
                continue;
            }
            let Some(symbols) = paths.resolve_path(&source_name, &module, path) else {
                errors.push(format!("{source_name}:{module}:{}: unresolved implemented trait cannot establish obligation coverage", item.span().start().line));
                continue;
            };
            let shadows = paths.identities_for_symbols(&symbols, trait_names.keys());
            let mut possible_shadow = TargetMask::from_bits(0);
            let mut guaranteed_shadow = TargetMask::from_bits(0);
            for identity in &shadows {
                for shadow in &trait_names[identity] {
                    let applicable = shadow.domain.possible.intersect(domain.possible);
                    possible_shadow = possible_shadow.union(applicable);
                    let guaranteed = if identity.source == source_name
                        && shadow.requirements.is_guaranteed_by(&requirements)
                    {
                        applicable
                    } else {
                        shadow.domain.guaranteed.intersect(domain.possible)
                    };
                    guaranteed_shadow = guaranteed_shadow.union(guaranteed);
                }
            }
            if possible_shadow.overlaps(TargetMask::all()) && guaranteed_shadow != domain.possible {
                errors.push(format!("{source_name}:{module}:{}: conditional trait shadow lacks exact cfg-domain coverage", item.span().start().line));
                continue;
            }
            let standard_drop = symbols.contains("std::ops::Drop")
                || symbols.contains("core::ops::Drop")
                || (path.is_ident("Drop")
                    && paths.is_unshadowed_prelude_candidate(
                        &source_name,
                        &module,
                        "Drop",
                        &symbols,
                        &trait_names
                            .iter()
                            .filter(|(_, shadows)| {
                                shadows
                                    .iter()
                                    .any(|shadow| shadow.domain.possible.overlaps(domain.possible))
                            })
                            .map(|(identity, _)| identity.clone())
                            .collect(),
                    ));
            if !standard_drop {
                continue;
            }
            match bindings.resolve_declaration_in_context(
                &source_name,
                &module,
                &item.self_ty,
                domain.possible,
                Some(&requirements),
            ) {
                Ok(owner) => {
                    required
                        .entry(owner.0)
                        .and_modify(|mask| *mask = mask.union(domain.possible))
                        .or_insert(domain.possible);
                }
                Err(reason) => errors.push(format!(
                    "{source_name}:{module}:{}: Drop obligation owner is unresolved: {reason}",
                    item.span().start().line
                )),
            }
        }
    }
    // Body-local definitions are visible in the canonical traversal even
    // before the declaration resolver supports their lexical namespaces.
    // Never silently omit them as the old module-only scanner did.
    for item in scoped_production_items(index) {
        if !item.local_scope.is_empty()
            && (type_definition(item.item).is_some() || matches!(item.item, syn::Item::Impl(_)))
        {
            errors.push(format!(
                "{}:{}:{}: local declaration requires canonical lexical obligation resolution",
                item.source,
                item.module,
                item.item.span().start().line
            ));
        }
    }
    let required = resolve_alias_obligations(required, &aliases, &bindings, &mut errors);
    for (owner, targets) in required {
        let Some(variants) = declarations.get(&owner) else {
            errors.push(format!(
                "{}::{}::{}: discovered obligation requires exact declaration resolution",
                owner.source, owner.module, owner.name,
            ));
            continue;
        };
        let mut seen = TargetMask::from_bits(0);
        for variant in variants {
            let applicable = targets.intersect(variant.targets);
            if !applicable.overlaps(TargetMask::all()) {
                continue;
            }
            if seen.overlaps(applicable) {
                errors.push(format!(
                    "{}::{}::{}: overlapping obligation declarations",
                    owner.source, owner.module, owner.name
                ));
            }
            seen = seen.union(applicable);
            if !variant
                .attributes
                .iter()
                .any(|attribute| attribute.path().is_ident("must_use"))
            {
                errors.push(format!(
                    "{}:{}:{}::{}: live obligation declaration lacks #[must_use]",
                    owner.source, variant.line, owner.module, owner.name
                ));
            }
        }
    }
    errors
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn resolve_alias_obligations(
    required: BTreeMap<TypeIdentity, TargetMask>,
    aliases: &BTreeMap<TypeIdentity, Vec<AliasDeclaration<'_>>>,
    bindings: &CanonicalTypeBindings,
    errors: &mut Vec<String>,
) -> BTreeMap<TypeIdentity, TargetMask> {
    let mut pending = required
        .into_iter()
        .map(|(owner, targets)| {
            let targets = aliases.get(&owner).map_or(targets, |variants| {
                variants
                    .iter()
                    .fold(TargetMask::from_bits(0), |mask, variant| {
                        mask.union(variant.domain.possible.intersect(targets))
                    })
            });
            (owner, targets, BTreeSet::new())
        })
        .collect::<Vec<_>>();
    let mut resolved = BTreeMap::<TypeIdentity, TargetMask>::new();
    while let Some((owner, targets, mut ancestry)) = pending.pop() {
        let Some(variants) = aliases.get(&owner) else {
            resolved
                .entry(owner)
                .and_modify(|mask| *mask = mask.union(targets))
                .or_insert(targets);
            continue;
        };
        if !ancestry.insert(owner.clone()) {
            errors.push(format!(
                "{}::{}::{}: cyclic obligation alias",
                owner.source, owner.module, owner.name
            ));
            continue;
        }
        let mut seen = TargetMask::from_bits(0);
        for variant in variants {
            let applicable = targets.intersect(variant.domain.possible);
            if !applicable.overlaps(TargetMask::all()) {
                continue;
            }
            if seen.overlaps(applicable) {
                errors.push(format!(
                    "{}::{}::{}: overlapping obligation aliases",
                    owner.source, owner.module, owner.name
                ));
                continue;
            }
            seen = seen.union(applicable);
            match bindings.resolve_declaration_in_context(
                &owner.source,
                &owner.module,
                variant.target,
                applicable,
                Some(&variant.requirements),
            ) {
                Ok(target) => pending.push((target.0, applicable, ancestry.clone())),
                Err(reason) => {
                    // A transparent alias chain carries no generic substitution.
                    // Concrete generic nominal targets are checked above;
                    // projections/parameter aliases still require a proof.
                    let target = match variant.target {
                        syn::Type::Path(path) if path.qself.is_none() => bindings
                            .resolve(&owner.source, &owner.module, &path.path)
                            .ok(),
                        _ => None,
                    };
                    if let Some(targets) = target
                        && targets.len() == 1
                        && let Some(target) = targets.into_iter().next()
                        && let Some(target_variants) = aliases.get(&target.0)
                        && alias_presence_is_guaranteed(
                            target_variants,
                            applicable,
                            &variant.requirements,
                            target.0.source == owner.source,
                        )
                    {
                        pending.push((target.0, applicable, ancestry.clone()));
                    } else {
                        errors.push(format!(
                            "{}::{}::{}: unresolved obligation alias: {reason}",
                            owner.source, owner.module, owner.name
                        ));
                    }
                }
            }
        }
        if seen != targets {
            errors.push(format!(
                "{}::{}::{}: obligation alias lacks complete caller domain coverage",
                owner.source, owner.module, owner.name
            ));
        }
    }
    resolved
}

fn alias_presence_is_guaranteed(
    variants: &[AliasDeclaration<'_>],
    targets: TargetMask,
    caller_requirements: &CfgRequirements,
    same_source: bool,
) -> bool {
    let mut possible = TargetMask::from_bits(0);
    let mut guaranteed = TargetMask::from_bits(0);
    for variant in variants {
        let applicable = variant.domain.possible.intersect(targets);
        if possible.overlaps(applicable) {
            return false;
        }
        possible = possible.union(applicable);
        guaranteed = guaranteed.union(
            if same_source && variant.requirements.is_guaranteed_by(caller_requirements) {
                applicable
            } else {
                variant.domain.guaranteed.intersect(targets)
            },
        );
    }
    guaranteed == targets
}

fn requires_consumption(classification: &str) -> bool {
    matches!(
        classification,
        "consuming-transaction"
            | "lifecycle-finality-owner"
            | "manual-resource-owner"
            | "packet-finality-owner"
            | "sealed-causal-evidence"
            | "workspace-capacity-authority"
    )
}

#[cfg(test)]
mod tests {
    use super::must_use_obligation_violations;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;

    fn violations(source: &str) -> Vec<String> {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='obligation-declaration-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            ("src/lib.rs", source),
        ]);
        must_use_obligation_violations(&fixture.index)
    }

    #[test]
    fn concrete_alias_impl_resolves_exact_owner_without_approving_it() {
        fn audit(source: &str) -> (Vec<String>, Vec<String>) {
            let fixture = canonical_fixture(&[
                (
                    "Cargo.toml",
                    "[package]\nname='alias-consumption-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
                ),
                ("src/lib.rs", source),
            ]);
            let mut types = super::super::discover_types(&fixture.index);
            let errors = super::discover_consuming_api_owners(&fixture.index, &mut types);
            let owners = types
                .into_iter()
                .filter_map(|(identity, record)| {
                    record
                        .reasons
                        .contains("ownership-consuming-api")
                        .then_some(identity.name)
                })
                .collect();
            (owners, errors)
        }
        let (owners, errors) = audit(
            "mod renamed { enum Actual<T> { Value(T) } type Concrete = Actual<u64>; impl Concrete { fn finish(self) {} } }",
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(owners, ["Actual"]);
        for source in [
            "enum Actual<T> { Value(T) } type Generic<T> = Actual<T>; impl Generic<u64> { fn finish(self) {} }",
            "struct Actual; #[cfg(target_os=\"linux\")] type Conditional = Actual; impl Conditional { fn finish(self) {} }",
        ] {
            let (_, errors) = audit(source);
            assert!(
                errors
                    .iter()
                    .any(|error| error.contains("consuming API owner is unresolved")),
                "{source}: {errors:?}"
            );
        }
    }

    #[test]
    fn renamed_consuming_owner_is_checked_but_borrowed_observation_is_not() {
        let errors = violations(
            r#"
            mod outer { mod deep {
                #[doc="pkthere-semantic-classification|consuming-transaction"]
                pub struct RenamedPermit { value: u64 }
                impl RenamedPermit { pub fn finish(self) {} }
                pub struct PureValueV1;
                pub fn observation() -> PureValueV1 { PureValueV1 }
                pub enum ObservationCategoryV1 { Missing, Ready }
                impl ObservationCategoryV1 {
                    pub fn bit(&self) -> u16 { match self { Self::Missing => 1, Self::Ready => 2 } }
                }
            }}
        "#,
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("RenamedPermit: live obligation")),
            "{errors:?}"
        );
        assert!(
            !errors.iter().any(|error| error.contains("PureValueV1")),
            "{errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("ObservationCategoryV1")),
            "{errors:?}"
        );
    }

    #[test]
    fn deep_marker_free_consuming_owners_require_review_before_annotation_credit() {
        let errors = violations(
            r#"
            mod outer { mod nested {
                pub struct RenamedPermit;
                impl RenamedPermit { pub fn finish(self) {} }
                pub struct ScalarEnvelope { value: u64 }
                impl ScalarEnvelope { pub fn extract(self) -> (u64, bool) { (self.value, true) } }
                #[must_use] pub struct AnnotatedButUnclassified;
                impl AnnotatedButUnclassified { pub fn resolve(self) {} }
            }}
        "#,
        );
        for name in [
            "RenamedPermit",
            "ScalarEnvelope",
            "AnnotatedButUnclassified",
        ] {
            assert!(
                errors.iter().any(|error| error.contains(name)
                    && error.contains("no reviewed semantic classification")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn renamed_trait_default_consumption_discovers_an_empty_implementation() {
        let errors = violations(
            r#"
            mod contracts { pub trait Finish { fn terminal(self) where Self: Sized {} } }
            mod decoy { pub trait Finish { fn observe(&self) {} } }
            mod outer { mod deep {
                use crate::contracts::Finish as Imported;
                pub struct Hidden;
                impl Imported for Hidden {}
                pub struct Borrowed;
                impl crate::decoy::Finish for Borrowed {}
            }}
        "#,
        );
        assert!(
            errors.iter().any(|error| error.contains("Hidden")
                && error.contains("no reviewed semantic classification")),
            "{errors:?}"
        );
        assert!(
            !errors.iter().any(|error| error.contains("Borrowed")),
            "{errors:?}"
        );
    }

    #[test]
    fn generic_default_consumption_resolves_the_trait_declaration_only() {
        let errors = violations(
            r#"
            mod outer { pub mod deep {
                pub trait Finish<T> { fn terminal(self, _: T) where Self: Sized {} }
            }}
            use crate::outer::deep::Finish as Renamed;
            struct Live;
            impl Renamed<Vec<u8>> for Live {}
            struct Plain;
            impl TryFrom<u8> for Plain {
                type Error = ();
                fn try_from(_: u8) -> Result<Self, ()> { Ok(Self) }
            }
            "#,
        );
        assert!(
            errors.iter().any(|error| error.contains("Live")
                && error.contains("no reviewed semantic classification")),
            "{errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("Plain")
                    || error.contains("implemented trait lacks exact")),
            "{errors:?}"
        );
    }

    #[test]
    fn typed_borrowed_observations_do_not_create_consuming_owners() {
        let errors = violations(
            r#"
            struct Plain;
            impl Plain {
                fn inspect(self: &Self) {}
                fn update(self: &mut Self) {}
            }
            trait Inspect { fn inspect(self: &Self) {} }
            impl Inspect for Plain {}
        "#,
        );
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn unresolved_local_trait_alias_cannot_hide_inherited_consumption() {
        let errors = violations(
            r#"
            trait Original { fn terminal(self) where Self: Sized {} }
            trait Renamed = Original;
            struct Hidden;
            impl Renamed for Hidden {}
        "#,
        );
        assert!(
            errors
                .iter()
                .any(|error| error
                    .contains("trait alias requires canonical consuming API expansion")),
            "{errors:?}"
        );
    }

    #[test]
    fn sibling_annotation_and_test_only_names_cannot_cover_real_destructor_owner() {
        let errors = violations(
            r#"
            mod actual { pub struct Duplicate; impl Drop for Duplicate { fn drop(&mut self) {} } }
            mod foreign { #[must_use] pub struct Duplicate; }
            #[cfg(test)] mod fixtures { #[must_use] pub struct Duplicate; }
        "#,
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("actual::Duplicate: live obligation")),
            "{errors:?}"
        );
    }

    #[test]
    fn foreign_drop_trait_does_not_create_a_language_destructor_obligation() {
        let errors = violations(
            r#"
            mod foreign { pub trait Drop { fn drop(&mut self); } }
            use foreign::Drop;
            struct Ordinary;
            impl Drop for Ordinary { fn drop(&mut self) {} }
        "#,
        );
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn cfg_alternatives_keep_annotation_requirements_separate() {
        let errors = violations(
            r#"
            #[cfg(target_os="linux")] #[must_use] struct PlatformOwner;
            #[cfg(target_os="windows")] struct PlatformOwner;
            #[cfg(any(target_os="linux", target_os="windows"))]
            impl Drop for PlatformOwner { fn drop(&mut self) {} }
        "#,
        );
        assert_eq!(
            errors
                .iter()
                .filter(|error| error.contains("live obligation declaration"))
                .count(),
            1,
            "{errors:?}"
        );
    }

    #[test]
    fn disjoint_foreign_drop_trait_cannot_hide_the_prelude_destructor() {
        let errors = violations(
            r#"
            #[cfg(target_os="windows")] trait Drop { fn drop(&mut self); }
            #[cfg(target_os="linux")] struct NativeOwner;
            #[cfg(target_os="linux")] impl Drop for NativeOwner { fn drop(&mut self) {} }
        "#,
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("NativeOwner: live obligation")),
            "{errors:?}"
        );
    }

    #[test]
    fn feature_conditional_trait_shadow_must_not_silence_a_possible_destructor() {
        let errors = violations(
            r#"
            #[cfg(feature="foreign")] trait Drop { fn drop(&mut self); }
            struct NativeOwner;
            impl Drop for NativeOwner { fn drop(&mut self) {} }
        "#,
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("conditional trait shadow")),
            "{errors:?}"
        );
        let errors = violations(
            r#"
            #[cfg(feature="foreign")] trait Drop { fn drop(&mut self); }
            #[cfg(feature="foreign")] struct PureValue;
            #[cfg(feature="foreign")] impl Drop for PureValue { fn drop(&mut self) {} }
        "#,
        );
        assert!(
            errors.is_empty(),
            "exactly matched foreign trait conditions are not language Drop: {errors:?}"
        );
    }

    #[test]
    fn annotations_and_unresolved_nested_or_alias_owners_cannot_silence_discovery() {
        for source in [
            "struct Real; #[must_use] type Hidden = Real; impl Drop for Hidden { fn drop(&mut self) {} }",
            "fn entry() { struct Local; impl Drop for Local { fn drop(&mut self) {} } }",
            "#[cfg(target_os=\"linux\")] #[must_use] struct Conflict; #[cfg(target_os=\"linux\")] #[must_use] struct Conflict; #[cfg(target_os=\"linux\")] impl Drop for Conflict { fn drop(&mut self) {} }",
        ] {
            let errors = violations(source);
            assert!(
                !errors.is_empty(),
                "unresolved obligation must fail closed: {source}"
            );
        }
    }

    #[test]
    fn transparent_aliases_check_the_actual_annotated_declaration_once() {
        let errors = violations(
            r#"
            mod deep {
                #[must_use] #[doc="pkthere-semantic-classification|consuming-transaction"]
                pub struct Permit<T> { value: T }
                pub type First = Permit<u64>;
                pub type Second = First;
                pub fn acquire() -> Second { Permit { value: 1 } }
            }
        "#,
        );
        assert!(
            errors.is_empty(),
            "transparent declaration aliases are not extra owners: {errors:?}"
        );
    }

    #[test]
    fn alias_chain_cannot_drop_conditional_presence_requirements() {
        for conditional in [
            "#[cfg(target_os=\"linux\")]",
            "#[cfg(feature=\"conditional\")]",
        ] {
            let source = format!(
                r#"
                #[must_use] #[doc="pkthere-semantic-classification|consuming-transaction"] struct Permit;
                {conditional} type Conditional = Permit;
                #[doc="pkthere-semantic-classification|consuming-transaction"] type Visible = Conditional;
            "#
            );
            let errors = violations(&source);
            assert!(
                errors
                    .iter()
                    .any(|error| error.contains("Visible") && error.contains("alias")),
                "alias does not exist in every caller domain: {errors:?}"
            );
        }
    }

    #[test]
    fn unclassified_generic_cell_owner_is_not_hidden_by_missing_annotation_or_marker() {
        let errors = violations(
            r#"
            mod outer { mod renamed {
                struct Hidden<T> { resource: std::cell::UnsafeCell<T> }
                impl<T> Hidden<T> { fn finish(self) {} }
            }}
        "#,
        );
        assert!(
            errors.iter().any(|error| error.contains("Hidden")
                && error.contains("no reviewed semantic classification")),
            "{errors:?}"
        );
    }
}
