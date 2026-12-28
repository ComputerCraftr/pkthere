//! Causal evidence is an authority boundary, including borrowed projections.
//! Returning an unsealed value is not an observability sink: the caller can
//! feed that value back into another protocol decision.

use super::ast_inventory::caller_constructible_sealed_fields;
use super::causal_sum::CausalSumIndex;
use super::identity_index::IdentityNameIndex;
use super::module_bindings::ModuleBindings;
use super::{
    ClassificationIndex, TypeIdentity, must_use_obligation, nested_items_with_modules,
    type_definition,
};
use crate::RustSemanticIndex;
use crate::RustSource;
use crate::rust_semantics::type_identifiers;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

struct Callback(bool);
impl<'ast> Visit<'ast> for Callback {
    fn visit_type_fn_ptr(&mut self, _: &'ast syn::TypeFnPtr) {
        self.0 = true;
    }
    fn visit_trait_bound(&mut self, bound: &'ast syn::TraitBound) {
        self.0 |= bound.path.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "Fn" | "FnMut" | "FnOnce"
            )
        });
        syn::visit::visit_trait_bound(self, bound);
    }
}

pub(super) fn signature_accepts_callback(signature: &syn::Signature) -> bool {
    let mut callback = Callback(false);
    for input in &signature.inputs {
        callback.visit_fn_arg(input);
    }
    callback.visit_generics(&signature.generics);
    callback.0
}

#[derive(Default)]
pub(super) struct EvidenceDefinition {
    // The existing production/test-domain filter determines membership. We do
    // not prove mutual cfg satisfiability here: disjoint retained alternatives
    // may conservatively add findings, but cannot erase another domain's facts.
    pub(super) alternatives: Vec<DefinitionAlternative>,
}

pub(super) struct DefinitionAlternative {
    pub(super) fields: Vec<syn::Type>,
    pub(super) generics: syn::Generics,
    pub(super) members: Option<Vec<syn::Member>>,
    sealed_output_shape: bool,
}

impl EvidenceDefinition {
    pub(super) fn iter(&self) -> impl Iterator<Item = &syn::Type> {
        self.alternatives
            .iter()
            .flat_map(|alternative| &alternative.fields)
    }
}

#[cfg(test)]
impl From<Vec<syn::Type>> for EvidenceDefinition {
    fn from(fields: Vec<syn::Type>) -> Self {
        Self {
            alternatives: vec![DefinitionAlternative {
                fields,
                generics: syn::Generics::default(),
                members: None,
                sealed_output_shape: false,
            }],
        }
    }
}

#[derive(Default)]
pub(super) struct EvidenceSurfaceIndex {
    pub(super) causal_sums: CausalSumIndex,
    pub(super) definitions: BTreeMap<TypeIdentity, EvidenceDefinition>,
    pub(super) armed_owners: BTreeSet<TypeIdentity>,
    pub(super) module_bindings: ModuleBindings,
    pub(super) aliases: BTreeSet<TypeIdentity>,
    pub(super) borrowed_flows: OnceCell<BTreeMap<TypeIdentity, super::borrowed_evidence::Flow>>,
    pub(super) type_uses: Vec<super::borrowed_evidence::TypeUse>,
    pub(super) instantiated_parameters: OnceCell<BTreeMap<TypeIdentity, BTreeSet<usize>>>,
    pub(super) inferred_parameters: BTreeMap<TypeIdentity, BTreeSet<usize>>,
    pub(super) unresolved_constructions: Vec<String>,
    definition_names: OnceCell<IdentityNameIndex>,
    evidence_holders: OnceCell<BTreeSet<TypeIdentity>>,
}

impl EvidenceSurfaceIndex {
    pub(super) fn signature_accepts_aliased_callback(
        &self,
        source: &str,
        module: &str,
        signature: &syn::Signature,
    ) -> bool {
        let mut pending = signature
            .inputs
            .iter()
            .filter_map(|input| match input {
                syn::FnArg::Typed(argument) => Some((source, module, argument.ty.as_ref())),
                syn::FnArg::Receiver(_) => None,
            })
            .collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        while let Some((source, module, ty)) = pending.pop() {
            let mut callback = Callback(false);
            callback.visit_type(ty);
            if callback.0 {
                return true;
            }
            for name in self.expanded_type_names(source, module, ty) {
                for identity in self
                    .named_definitions(&name)
                    .into_iter()
                    .filter(|identity| self.aliases.contains(*identity))
                {
                    let fields = &self.definitions[identity];
                    if visited.insert(identity) {
                        pending.extend(
                            fields
                                .iter()
                                .map(|ty| (identity.source.as_str(), identity.module.as_str(), ty)),
                        );
                    }
                }
            }
        }
        false
    }

    pub(super) fn expanded_type_names(
        &self,
        source: &str,
        module: &str,
        ty: &syn::Type,
    ) -> BTreeSet<String> {
        let mut names = type_identifiers(ty).into_iter().collect();
        self.module_bindings.expand(&mut names, source, module);
        names
    }
    pub(super) fn new(index: &RustSemanticIndex) -> Self {
        let mut result = Self {
            module_bindings: ModuleBindings::new(index),
            ..Self::default()
        };
        for source in index
            .sources()
            .iter()
            .filter(|source| source.is_production())
        {
            result.insert_source(&source.relative().to_string_lossy(), source.syntax());
        }
        result
    }

    pub(super) fn insert_source(&mut self, source: &str, syntax: &syn::File) {
        self.evidence_holders.take();
        self.definition_names.take();
        self.borrowed_flows.take();
        self.instantiated_parameters.take();
        #[cfg(test)]
        self.module_bindings.insert_fixture_source(source, syntax);
        for (module, item) in nested_items_with_modules(syntax) {
            self.record_type_uses(source, &module, item);
            self.causal_sums.insert_item(source, &module, item);
            let Some(definition) = type_definition(item) else {
                continue;
            };
            let identity = TypeIdentity {
                source: source.to_owned(),
                module,
                name: definition.name,
            };
            if must_use_obligation(definition.attrs) {
                self.armed_owners.insert(identity.clone());
            }
            if matches!(item, syn::Item::Type(_)) {
                self.aliases.insert(identity.clone());
            }
            // Alternative cfg declarations share an identity, not a body.
            // Keep binders with their own fields and conservatively retain all
            // alternatives; no source order may erase an ownership edge.
            self.definitions
                .entry(identity)
                .or_default()
                .alternatives
                .push(DefinitionAlternative {
                    fields: definition.field_types.into_iter().cloned().collect(),
                    generics: definition.generics.clone(),
                    sealed_output_shape: match item {
                        syn::Item::Struct(item) => caller_constructible_sealed_fields(
                            &item.fields,
                            !matches!(item.vis, syn::Visibility::Inherited),
                        )
                        .is_empty(),
                        syn::Item::Enum(item) => {
                            matches!(item.vis, syn::Visibility::Inherited)
                                && item.variants.iter().all(|variant| {
                                    caller_constructible_sealed_fields(&variant.fields, false)
                                        .is_empty()
                                })
                        }
                        _ => false,
                    },
                    members: match item {
                        syn::Item::Struct(item) => Some(
                            item.fields
                                .iter()
                                .enumerate()
                                .map(|(index, field)| {
                                    field.ident.clone().map(syn::Member::Named).unwrap_or_else(
                                        || syn::Member::Unnamed(syn::Index::from(index)),
                                    )
                                })
                                .collect(),
                        ),
                        _ => None,
                    },
                });
        }
    }

    pub(super) fn named_definitions(&self, name: &str) -> Vec<&TypeIdentity> {
        self.definition_names
            .get_or_init(|| IdentityNameIndex::new(self.definitions.keys()))
            .matching(name)
    }

    pub(super) fn signature_touches_evidence(
        &self,
        source: &RustSource,
        module: &str,
        signature: &syn::Signature,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        signature.inputs.iter().any(|input| match input {
            syn::FnArg::Typed(argument) => {
                self.contains_evidence(
                    &source.relative().to_string_lossy(),
                    module,
                    &argument.ty,
                    classifications,
                ) || super::borrowed_evidence::instantiated_signature_type(
                    &argument.ty,
                    &signature.generics,
                    classifications,
                    &source.relative().to_string_lossy(),
                    module,
                )
            }
            syn::FnArg::Receiver(_) => false,
        })
    }

    pub(super) fn receiver_touches_evidence(
        &self,
        source: &RustSource,
        module: &str,
        implementation_type: Option<&syn::Type>,
        implementation_generics: Option<&syn::Generics>,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        implementation_type.is_some_and(|ty| {
            self.contains_evidence(
                &source.relative().to_string_lossy(),
                module,
                ty,
                classifications,
            ) || implementation_generics.is_some_and(|generics| {
                super::borrowed_evidence::instantiated_signature_type(
                    ty,
                    generics,
                    classifications,
                    &source.relative().to_string_lossy(),
                    module,
                )
            })
        })
    }

    #[cfg(test)]
    pub(super) fn owner_retains_evidence(
        &self,
        owner: &TypeIdentity,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        self.evidence_holders
            .get_or_init(|| self.close_evidence_ownership(classifications))
            .contains(owner)
    }

    fn close_evidence_ownership(
        &self,
        classifications: &ClassificationIndex<'_>,
    ) -> BTreeSet<TypeIdentity> {
        let universe = self
            .definitions
            .keys()
            .chain(classifications.exact.keys())
            .collect::<BTreeSet<_>>();
        let mut parents = BTreeMap::<TypeIdentity, BTreeSet<TypeIdentity>>::new();
        for (owner, fields) in &self.definitions {
            for ty in fields.iter() {
                for dependency in self.resolved_type_identities(
                    &owner.source,
                    &owner.module,
                    ty,
                    universe.iter().copied(),
                ) {
                    parents.entry(dependency).or_default().insert(owner.clone());
                }
            }
        }
        let mut pending = classifications
            .exact
            .iter()
            .filter(|(_, class)| **class == "sealed-causal-evidence")
            .map(|(identity, _)| identity.clone())
            .collect::<Vec<_>>();
        let mut discovered = BTreeSet::new();
        while let Some(identity) = pending.pop() {
            if discovered.insert(identity.clone()) {
                pending.extend(parents.get(&identity).into_iter().flatten().cloned());
            }
        }
        discovered
    }

    fn contains_evidence(
        &self,
        source: &str,
        module: &str,
        ty: &syn::Type,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        let holders = self
            .evidence_holders
            .get_or_init(|| self.close_evidence_ownership(classifications));
        let universe = self
            .definitions
            .keys()
            .chain(classifications.exact.keys())
            .collect::<BTreeSet<_>>();
        self.resolved_type_identities(source, module, ty, universe.iter().copied())
            .iter()
            .any(|identity| holders.contains(identity))
    }

    fn resolved_type_identities<'a>(
        &self,
        source: &str,
        module: &str,
        ty: &syn::Type,
        candidates: impl IntoIterator<Item = &'a TypeIdentity>,
    ) -> BTreeSet<TypeIdentity> {
        struct Paths<'a>(Vec<&'a syn::Path>);
        impl<'ast> Visit<'ast> for Paths<'ast> {
            fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
                if path.qself.is_none() {
                    self.0.push(&path.path);
                }
                syn::visit::visit_type_path(self, path);
            }
        }
        let mut paths = Paths(Vec::new());
        paths.visit_type(ty);
        let candidates = candidates.into_iter().collect::<Vec<_>>();
        paths
            .0
            .into_iter()
            .flat_map(|path| {
                let local = path.get_ident().into_iter().flat_map(|name| {
                    candidates
                        .iter()
                        .copied()
                        .filter(move |candidate| {
                            candidate.source == source
                                && candidate.module == module
                                && *name == candidate.name
                        })
                        .cloned()
                });
                let resolved = self
                    .module_bindings
                    .resolve_identities(source, module, path, candidates.iter().copied())
                    .into_iter()
                    .flatten();
                local.chain(resolved)
            })
            .collect()
    }

    pub(super) fn return_is_fragmentable(
        &self,
        source: &RustSource,
        module: &str,
        output: &syn::ReturnType,
        classifications: &ClassificationIndex<'_>,
    ) -> bool {
        let syn::ReturnType::Type(_, ty) = output else {
            return false;
        };
        !sealed_terminal_output(
            &source.relative().to_string_lossy(),
            module,
            ty,
            classifications,
        )
    }
}

fn sealed_terminal_output(
    source: &str,
    module: &str,
    ty: &syn::Type,
    classifications: &ClassificationIndex<'_>,
) -> bool {
    let bindings = &classifications.evidence_surfaces.module_bindings;
    let candidates = classifications
        .evidence_surfaces
        .definitions
        .keys()
        .chain(classifications.exact.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut pending = vec![ty];
    while let Some(ty) = pending.pop() {
        match ty {
            syn::Type::Paren(inner) => pending.push(&inner.elem),
            syn::Type::Group(inner) => pending.push(&inner.elem),
            syn::Type::Never(_) => {}
            syn::Type::Tuple(tuple) if tuple.elems.is_empty() => {}
            syn::Type::Path(path) if path.qself.is_none() => {
                let Some(segment) = path.path.segments.last() else {
                    return false;
                };
                if let Some(owners) =
                    bindings.resolve_identities(source, module, &path.path, &candidates)
                    && owners.len() == 1
                    && classifications
                        .exact
                        .get(owners.first().expect("one owner"))
                        .is_some_and(|classification| {
                            matches!(
                                *classification,
                                "sealed-causal-evidence" | "consuming-transaction"
                            )
                        })
                    && classifications
                        .evidence_surfaces
                        .definitions
                        .get(owners.first().expect("one owner"))
                        .is_some_and(|definition| {
                            !definition.alternatives.is_empty()
                                && definition
                                    .alternatives
                                    .iter()
                                    .all(|alternative| alternative.sealed_output_shape)
                        })
                {
                    continue;
                }
                let mut nominal = path.path.clone();
                nominal.segments.last_mut().expect("last segment").arguments =
                    syn::PathArguments::None;
                let Some(symbols) = bindings.resolve_path(source, module, &nominal) else {
                    return false;
                };
                if !bindings
                    .identities_for_symbols(&symbols, &candidates)
                    .is_empty()
                {
                    return false;
                }
                let prelude = path.path.leading_colon.is_none()
                    && path.path.segments.len() == 1
                    && bindings.is_unshadowed_prelude_candidate(
                        source,
                        module,
                        &segment.ident.to_string(),
                        &symbols,
                        &candidates,
                    );
                let expected_arguments = if symbols.contains("core::result::Result")
                    || symbols.contains("std::result::Result")
                    || prelude && segment.ident == "Result"
                {
                    2
                } else if symbols.contains("core::option::Option")
                    || symbols.contains("std::option::Option")
                    || symbols.contains("alloc::boxed::Box")
                    || symbols.contains("std::boxed::Box")
                    || symbols.contains("core::mem::ManuallyDrop")
                    || symbols.contains("std::mem::ManuallyDrop")
                    || prelude && matches!(segment.ident.to_string().as_str(), "Option" | "Box")
                {
                    1
                } else {
                    return false;
                };
                let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
                    return false;
                };
                if arguments.args.len() != expected_arguments {
                    return false;
                }
                // Every possible output channel stays sealed, including Err.
                // Discarding the error type here would launder a caller-visible
                // raw terminal decision through Result<Sealed, bool>.
                for argument in &arguments.args {
                    let syn::GenericArgument::Type(inner) = argument else {
                        return false;
                    };
                    pending.push(inner);
                }
            }
            // References, unknown containers, associated types, callbacks and
            // arrays are not sealed consuming terminals.
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{EvidenceSurfaceIndex, sealed_terminal_output, signature_accepts_callback};
    use crate::semantic_ownership::{ClassificationIndex, SemanticOwnershipRow, TypeIdentity};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn actual_deep_signatures_cannot_extract_terminal_state_through_unclassified_wrappers() {
        let root =
            std::env::temp_dir().join(format!("sealed-signature-escape-{}", std::process::id()));
        std::fs::create_dir(&root).expect("exclusively claim fixture");
        for (relative, contents) in [
            (
                "Cargo.toml",
                "[package]\nname='sealed-signature-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[path=\"../detached/owner.rs\"] mod relocated;",
            ),
            (
                "detached/owner.rs",
                r#"
                mod deeply { mod renamed {
                    use std::time::Instant;
                    struct ActivatedV81;
                    #[doc="pkthere-semantic-classification|sealed-causal-evidence"]
                    struct ProofV82 { activated: ActivatedV81, at: Instant, reset: bool }
                    #[doc="pkthere-semantic-classification|sealed-causal-evidence"]
                    struct NextV83 { private: () }
                    struct LayerV84<T> { retained: T }
                    #[cfg(feature="renamed_branch_v89")]
                    struct LayerV84<U> { marker: std::marker::PhantomData<fn() -> U>, scalar: bool }
                    struct ScalarV89<T> { retained: T }
                    type OnlyScalarV90 = ScalarV89<u64>;
                    struct InferredV109<T> { value: T }
                    struct DefaultV110<T=ProofV82> { value: T }
                    struct DefaultScalarV111<T=u64> { value: T }
                    struct InferredScalarV118<T> { value: T }
                    impl<T> InferredScalarV118<T> { fn inferred_scalar_v119(self) -> bool { panic!() } }
                    impl<T> InferredV109<T> { fn inferred_export_v112(self) -> bool { panic!() } }
                    impl<T> DefaultV110<T> { fn default_export_v113(self) -> bool { panic!() } }
                    impl<T> DefaultScalarV111<T> { fn default_scalar_v114(self) -> bool { panic!() } }
                    fn inferred_use_v115(proof: ProofV82) {
                        let retained = proof;
                        let wrapper = InferredV109 { value: retained };
                        let _ = wrapper.inferred_export_v112();
                    }
                    fn default_use_v116(wrapper: DefaultV110) { let _ = wrapper.default_export_v113(); }
                    fn default_scalar_use_v117(wrapper: DefaultScalarV111) { let _ = wrapper.default_scalar_v114(); }
                    fn inferred_scalar_use_v120(proof: ProofV82) {
                        let value = proof;
                        let value = 7u64;
                        let inner = InferredScalarV118 { value };
                        let outer = InferredScalarV118 { value: inner };
                        let _ = outer.inferred_scalar_v119();
                    }
                    trait ContractV121 { type Payload; }
                    struct ProviderV122;
                    struct ScalarProviderV123;
                    impl ContractV121 for ProviderV122 { type Payload = ProofV82; }
                    impl ContractV121 for ScalarProviderV123 { type Payload = u64; }
                    use self::{ContractV121 as RenamedContractV128, ProviderV122 as RenamedProviderV129};
                    struct AssociatedV124<T> { value: T }
                    impl<T> AssociatedV124<T> { fn associated_export_v125(self) -> bool { panic!() } }
                    fn associated_use_v126(wrapper: AssociatedV124<<RenamedProviderV129 as RenamedContractV128>::Payload>) {
                        let _ = wrapper.associated_export_v125();
                    }
                    fn associated_scalar_v127(wrapper: AssociatedV124<<ScalarProviderV123 as ContractV121>::Payload>) {
                        let _ = wrapper.associated_export_v125();
                    }
                    struct UnknownV130<T> { value: T }
                    fn neutral_v131<T>(value: T) -> T { value }
                    fn unresolved_use_v132(proof: ProofV82) {
                        let value = neutral_v131(proof);
                        let _ = UnknownV130 { value };
                    }
                    fn scalar_call_v133() {
                        let value = neutral_v131(9u64);
                        let _ = UnknownV130 { value };
                    }
                    struct BranchV134<T> { value: T }
                    impl<T> BranchV134<T> { fn branch_export_v135(self) -> bool { panic!() } }
                    fn branch_use_v136(proof: ProofV82, flag: bool) {
                        if flag {
                            let carried = proof;
                            let wrapper = BranchV134 { value: carried };
                            let _ = wrapper.branch_export_v135();
                        }
                    }
                    fn loop_use_v137(proof: ProofV82) {
                        loop {
                            let carried = proof;
                            let _ = UnknownV130 { value: carried };
                            break;
                        }
                    }
                    struct BranchScalarV138<T> { value: T }
                    impl<T> BranchScalarV138<T> { fn scalar_export_v139(self) -> bool { panic!() } }
                    fn scalar_branch_v140(proof: ProofV82, flag: bool) {
                        if flag {
                            let carried = 9u64;
                            let wrapper = BranchScalarV138 { value: carried };
                            let _ = wrapper.scalar_export_v139();
                        }
                    }
                    type AliasV85<T> = LayerV84<T>;
                    type NestedV86 = AliasV85<AliasV85<ProofV82>>;
                    type RawV88 = AliasV85<Option<(ActivatedV81, Instant, bool)>>;
                    struct EnvelopeV87 { retained: NestedV86 }
                    impl ProofV82 {
                        fn direct_v91(self) -> (ActivatedV81, Instant, bool) { panic!() }
                        fn sealed_v92(self) -> NextV83 { panic!() }
                        fn sink_v93(self) {}
                        fn aliased_output_v104(self) -> RawV88 { panic!() }
                    }
                    impl EnvelopeV87 {
                        fn wrapped_v94(self) -> (ActivatedV81, Instant, bool) { panic!() }
                        fn borrowed_v95(&self) -> Option<(Instant, bool)> { panic!() }
                        fn wrapper_sink_v96(self) {}
                    }
                    impl LayerV84<ProofV82> {
                        fn instantiated_v97(self) -> bool { panic!() }
                    }
                    impl<T> LayerV84<T> {
                        fn generic_v105(self) -> bool { panic!() }
                    }
                    impl LayerV84<u64> {
                        fn scalar_specialized_v106(self) -> bool { panic!() }
                    }
                    impl<T> ScalarV89<T> {
                        fn scalar_only_v107(self) -> bool { panic!() }
                    }
                    impl NestedV86 {
                        fn alias_method_v103(self) -> (Instant, bool) { panic!() }
                    }
                    fn free_v98(proof: ProofV82) -> (ActivatedV81, Instant, bool) { panic!() }
                    fn alias_free_v99(proof: NestedV86) -> Option<(ActivatedV81, Instant, bool)> { panic!() }
                    fn nested_free_v100(proof: EnvelopeV87) -> Instant { panic!() }
                    fn free_sealed_v101(proof: EnvelopeV87) -> NextV83 { panic!() }
                    fn free_sink_v102(proof: NestedV86) {}
                    fn generic_free_v108<T>(proof: AliasV85<T>) -> (Instant, bool) { panic!() }
                } }
            "#,
            ),
        ] {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        for args in [
            vec!["init", "--quiet"],
            vec!["add", "--all"],
            vec![
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert!(
            std::process::Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        let index = crate::load(&root).expect("actual candidate/Cargo index");
        let (rows, discovery_errors) = crate::semantic_ownership::discover_classified_rows(&index);
        assert!(
            discovery_errors
                .iter()
                .any(|error| error.contains("EnvelopeV87")
                    && error.contains("no reviewed semantic classification")),
            "transitive evidence must remain visible without silently approving its consuming API: {discovery_errors:?}"
        );
        let classifications = ClassificationIndex::new(&index, &rows);
        assert!(
            classifications
                .resolve_identity("detached/owner.rs", "deeply::renamed", "EnvelopeV87")
                .is_some(),
            "pure transitive evidence wrapper must receive its derived structural owner role"
        );
        let errors =
            crate::semantic_ownership::validate_semantic_signatures(&index, &rows).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("associated_use_v126") && error.contains("associated")),
            "concrete evidence-bearing associated projection was silently unresolved: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("associated_scalar_v127")),
            "definite scalar associated output is not evidence: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("unresolved_use_v132")
                    && error.contains("unresolved field or expression")),
            "unsupported evidence-bearing helper result must fail closed: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("scalar_call_v133")),
            "scalar-only helper result cannot acquire proof from its generic parameter: {errors:?}"
        );
        let projections = errors
            .iter()
            .filter(|error| error.contains("sealed causal evidence decomposes"))
            .collect::<Vec<_>>();
        assert_eq!(
            projections.len(),
            14,
            "exact fixture diagnostic set: {projections:?}"
        );
        for name in [
            "direct_v91",
            "wrapped_v94",
            "borrowed_v95",
            "instantiated_v97",
            "free_v98",
            "alias_free_v99",
            "nested_free_v100",
            "alias_method_v103",
            "aliased_output_v104",
            "generic_v105",
            "generic_free_v108",
            "inferred_export_v112",
            "default_export_v113",
            "branch_export_v135",
        ] {
            assert!(
                projections
                    .iter()
                    .any(|error| error.contains(&format!("::{name}:"))),
                "missing terminal escape {name}: {projections:?}"
            );
        }
        for name in [
            "sealed_v92",
            "sink_v93",
            "wrapper_sink_v96",
            "free_sealed_v101",
            "free_sink_v102",
            "scalar_specialized_v106",
            "scalar_only_v107",
            "default_scalar_v114",
            "inferred_scalar_v119",
            "scalar_export_v139",
        ] {
            assert!(
                !projections
                    .iter()
                    .any(|error| error.contains(&format!("::{name}:"))),
                "sealed terminal/sink rejected: {name}"
            );
        }
        assert!(
            errors.iter().any(|error| error.contains("loop_use_v137")
                && error.contains("unresolved field or expression")),
            "unsupported loop-local alias must preserve possible evidence: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.contains("scalar_branch_v140")),
            "resolved scalar branch must not inherit unrelated proof: {errors:?}"
        );
        assert_eq!(
            errors.len(),
            17,
            "exact complete fixture diagnostics: {errors:?}"
        );
        drop(index);
        std::fs::remove_dir_all(&root).expect("retire exclusively owned fixture");
    }

    #[test]
    fn overlapping_and_disjoint_cfg_aliases_cannot_erase_callbacks_or_evidence() {
        for second_cfg in [
            "#[cfg(feature = \"first\")]",
            "#[cfg(not(feature = \"first\"))]",
        ] {
            let syntax = syn::parse_file(&format!(
                r#"
                mod deep {{ mod renamed {{
                    struct SealV81 {{ private: () }}
                    #[cfg(feature = "first")] type CallbackV92 = fn();
                    {second_cfg} type CallbackV92 = u8;
                    #[cfg(feature = "first")] struct OwnerV63 {{ seal: SealV81 }}
                    {second_cfg} struct OwnerV63 {{ counter: usize }}
                }} }}
            "#
            ))
            .unwrap();
            let source = "src/neutral_alternatives.rs";
            let identity = |name: &str| TypeIdentity {
                source: source.into(),
                module: "deep::renamed".into(),
                name: name.into(),
            };
            let rows = [SemanticOwnershipRow {
                source: source.into(),
                module: "deep::renamed".into(),
                type_name: "SealV81".into(),
                classification: "sealed-causal-evidence".into(),
                discovery_reasons: BTreeSet::new(),
                transitive_dependencies: BTreeSet::new(),
            }];
            let classifications = ClassificationIndex::from_parts(&rows, BTreeSet::new());
            let query = |overwrite: bool| {
                let mut surfaces = EvidenceSurfaceIndex::default();
                surfaces.insert_source(source, &syntax);
                assert_eq!(
                    surfaces.definitions[&identity("OwnerV63")]
                        .alternatives
                        .len(),
                    2
                );
                for definition in surfaces.definitions.values_mut() {
                    if overwrite && let Some(last) = definition.alternatives.pop() {
                        definition.alternatives = vec![last];
                    }
                }
                (
                    surfaces.signature_accepts_aliased_callback(
                        source,
                        "deep::renamed",
                        &syn::parse_str("fn neutral(callback: CallbackV92)").unwrap(),
                    ),
                    surfaces.owner_retains_evidence(&identity("OwnerV63"), &classifications),
                )
            };
            assert_eq!(query(false), (true, true));
            assert_eq!(
                query(true),
                (false, false),
                "exact overwritten-last control"
            );
        }
    }

    #[test]
    fn generic_where_clause_and_function_pointer_callbacks_are_discovered() {
        for spelling in [
            "fn hidden<F: FnOnce(&mut Owner)>(owner: Owner, callback: F)",
            "fn hidden<F>(owner: Owner, callback: F) where F: FnMut()",
            "fn hidden(owner: Owner, callback: fn(&mut Owner))",
            "fn hidden(owner: Owner, callback: Option<unsafe extern \"C\" fn()>)",
        ] {
            let signature = syn::parse_str(spelling).expect("callback fixture parses");
            assert!(signature_accepts_callback(&signature), "{spelling}");
        }
        let identity = TypeIdentity {
            source: "src/renamed.rs".to_owned(),
            module: "nested::deep".to_owned(),
            name: "OperationV903".to_owned(),
        };
        let surfaces = EvidenceSurfaceIndex {
            definitions: BTreeMap::from([(
                identity.clone(),
                vec![syn::parse_str("unsafe extern \"C\" fn()").expect("callback alias parses")]
                    .into(),
            )]),
            aliases: BTreeSet::from([identity]),
            ..Default::default()
        };
        let signature = syn::parse_str("fn hidden(callback: Option<OperationV903>)")
            .expect("aliased free callback helper parses");
        assert!(surfaces.signature_accepts_aliased_callback(
            "src/renamed.rs",
            "nested::deep",
            &signature
        ));
    }

    #[test]
    fn deep_alias_wrapper_cycle_does_not_hide_a_borrowed_evidence_parameter() {
        let identity = |name: &str| TypeIdentity {
            source: "src/renamed.rs".to_owned(),
            module: "deep::nested".to_owned(),
            name: name.to_owned(),
        };
        let rows = [SemanticOwnershipRow {
            source: "src/renamed.rs".to_owned(),
            module: "deep::nested".to_owned(),
            type_name: "ProofV802".to_owned(),
            classification: "sealed-causal-evidence".to_owned(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let classifications = ClassificationIndex::from_parts(&rows, BTreeSet::new());
        let surfaces = EvidenceSurfaceIndex {
            aliases: BTreeSet::new(),
            definitions: BTreeMap::from([
                (
                    identity("AliasV802"),
                    vec![syn::parse_str("Option<WrappedV802>").expect("alias parses")].into(),
                ),
                (
                    identity("WrappedV802"),
                    vec![
                        syn::parse_str("Box<AliasV802>").expect("cycle parses"),
                        syn::parse_str("ProofV802").expect("proof parses"),
                    ]
                    .into(),
                ),
            ]),
            ..Default::default()
        };
        let ty = syn::parse_str("&AliasV802").expect("borrowed alias parses");
        assert!(surfaces.contains_evidence(
            "src/renamed.rs",
            "deep::nested",
            &ty,
            &classifications
        ));
        assert!(surfaces.owner_retains_evidence(&identity("WrappedV802"), &classifications));
    }

    #[test]
    fn renamed_nested_and_borrowed_scalar_projections_are_not_terminal_sinks() {
        let rows = [SemanticOwnershipRow {
            source: "src/renamed.rs".to_owned(),
            module: "deep::nested".to_owned(),
            type_name: "ProofV719".to_owned(),
            classification: "sealed-causal-evidence".to_owned(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
        let syntax = syn::parse_file("mod deep { mod nested { struct ProofV719; } }")
            .expect("canonical proof declaration");
        index
            .evidence_surfaces
            .insert_source("src/renamed.rs", &syntax);
        for spelling in [
            "bool",
            "u64",
            "Instant",
            "(ProofV719, Instant, bool)",
            "Option<(u64, bool)>",
            "Option<bool>",
            "Result<(ProofV719, bool), RenamedDiagnosticV719>",
            "RenamedWrapper<ProofV719>",
            "&bool",
            "&ProofV719",
            "<Projection as RenamedTrait>::Output",
            "RenamedOutcome",
            "[u64; 5]",
            "foreign::ProofV719",
            "Result<ProofV719, bool>",
            "Result<ProofV719, RenamedDiagnosticV719>",
        ] {
            let ty = syn::parse_str(spelling).expect("projection fixture parses");
            assert!(
                !sealed_terminal_output("src/renamed.rs", "deep::nested", &ty, &index),
                "{spelling}"
            );
        }
        for spelling in [
            "()",
            "!",
            "ProofV719",
            "Result<(), ()>",
            "Result<Option<ProofV719>, ()>",
            "Box<ProofV719>",
        ] {
            let ty = syn::parse_str(spelling).expect("terminal fixture parses");
            assert!(
                sealed_terminal_output("src/renamed.rs", "deep::nested", &ty, &index),
                "{spelling}"
            );
        }
    }

    #[test]
    fn foreign_and_shadowed_wrapper_outputs_cannot_borrow_sealed_identity() {
        for (declarations, output, expected) in [
            ("", "Option<Proof>", true),
            ("", "::std::option::Option<Proof>", true),
            ("", "foreign::Proof", false),
            ("struct Option<T> { value: T }", "Option<Proof>", false),
            (
                "struct Result<T, E> { value: T, error: E }",
                "Result<Proof, ()>",
                false,
            ),
            ("struct Box<T> { value: T }", "Box<Proof>", false),
            (
                "struct ManuallyDrop<T> { value: T }",
                "ManuallyDrop<Proof>",
                false,
            ),
            (
                "mod std { pub mod option { pub struct Option<T> { value: T } } }",
                "std::option::Option<Proof>",
                false,
            ),
            (
                "mod foreign { pub struct Box<T> { value: T } } use foreign::Box as Held;",
                "Held<Proof>",
                false,
            ),
            ("use std::boxed::Box as Held;", "Held<Proof>", true),
            ("", "Result<Proof, Option<bool>>", false),
        ] {
            let syntax = syn::parse_file(&format!(
                "mod renamed {{ mod nested {{ struct Proof; {declarations} }} }}"
            ))
            .expect("output namespace fixture");
            let rows = [SemanticOwnershipRow {
                source: "src/renamed.rs".into(),
                module: "renamed::nested".into(),
                type_name: "Proof".into(),
                classification: "sealed-causal-evidence".into(),
                discovery_reasons: BTreeSet::new(),
                transitive_dependencies: BTreeSet::new(),
            }];
            let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
            index
                .evidence_surfaces
                .insert_source("src/renamed.rs", &syntax);
            let ty = syn::parse_str(output).expect("output type");
            assert_eq!(
                sealed_terminal_output("src/renamed.rs", "renamed::nested", &ty, &index),
                expected,
                "{declarations}: {output}"
            );
        }
    }

    #[test]
    fn classified_output_is_not_itself_proof_of_sealed_causal_state() {
        for (classification, field, expected) in [
            ("terminal-state-store", "pub decision: bool", false),
            ("workspace-capacity-authority", "decision: bool", false),
            ("manual-resource-owner", "decision: bool", false),
            ("registered-authority-owner", "decision: bool", false),
            ("sealed-causal-evidence", "pub decision: bool", false),
            ("consuming-transaction", "pub decision: bool", false),
            ("sealed-causal-evidence", "decision: bool", true),
            ("consuming-transaction", "decision: bool", true),
        ] {
            let syntax = syn::parse_file(&format!(
                "mod renamed {{ mod deeper {{ struct Proof; struct Failure {{ {field} }} }} }}"
            ))
            .expect("sealed output shape fixture");
            let rows = [
                ("Proof", "sealed-causal-evidence"),
                ("Failure", classification),
            ]
            .map(|(name, role)| SemanticOwnershipRow {
                source: "src/renamed.rs".into(),
                module: "renamed::deeper".into(),
                type_name: name.into(),
                classification: role.into(),
                discovery_reasons: BTreeSet::new(),
                transitive_dependencies: BTreeSet::new(),
            });
            let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
            index
                .evidence_surfaces
                .insert_source("src/renamed.rs", &syntax);
            let ty = syn::parse_str("Result<Proof, Failure>").expect("result shape");
            assert_eq!(
                sealed_terminal_output("src/renamed.rs", "renamed::deeper", &ty, &index),
                expected,
                "{classification}: {field}"
            );
        }
    }

    #[test]
    fn separately_classified_wrapper_cannot_hide_sealed_evidence() {
        let identity = |name: &str| TypeIdentity {
            source: "src/renamed.rs".to_owned(),
            module: "deep::nested".to_owned(),
            name: name.to_owned(),
        };
        let rows = [
            ("HiddenProofV925", "sealed-causal-evidence"),
            ("RegisteredWrapperV925", "registered-authority-owner"),
        ]
        .map(|(name, classification)| SemanticOwnershipRow {
            source: "src/renamed.rs".to_owned(),
            module: "deep::nested".to_owned(),
            type_name: name.to_owned(),
            classification: classification.to_owned(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        });
        let definitions = rows.iter().map(|row| identity(&row.type_name)).collect();
        let classifications = ClassificationIndex::from_parts(&rows, definitions);
        let surfaces = EvidenceSurfaceIndex {
            aliases: BTreeSet::new(),
            definitions: BTreeMap::from([(
                identity("RegisteredWrapperV925"),
                vec![syn::parse_str("HiddenProofV925").expect("proof field")].into(),
            )]),
            ..Default::default()
        };
        let argument = syn::parse_str("&RegisteredWrapperV925").expect("classified wrapper");
        assert!(
            surfaces.owner_retains_evidence(&identity("RegisteredWrapperV925"), &classifications)
        );
        assert!(surfaces.contains_evidence(
            "src/renamed.rs",
            "deep::nested",
            &argument,
            &classifications
        ));
    }

    #[test]
    fn deep_import_aliases_do_not_hide_evidence_or_callback_owners() {
        let syntax = syn::parse_file(
            "mod core { struct ProofV946 { private: () } type OperationV946 = fn(); }
             mod deep { mod nested { use crate::core::{ProofV946 as Hidden, OperationV946 as Execute};
                 struct WrapperV946 { retained: Hidden } } }",
        ).expect("deep alias ownership fixture parses");
        let mut surfaces = EvidenceSurfaceIndex::default();
        surfaces.insert_source("src/main.rs", &syntax);
        let rows = [SemanticOwnershipRow {
            source: "src/main.rs".to_owned(),
            module: "core".to_owned(),
            type_name: "ProofV946".to_owned(),
            classification: "sealed-causal-evidence".to_owned(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let classifications = ClassificationIndex::from_parts(&rows, BTreeSet::new());
        for spelling in ["&Hidden", "&WrapperV946"] {
            assert!(surfaces.contains_evidence(
                "src/main.rs",
                "deep::nested",
                &syn::parse_str(spelling).expect("evidence alias type"),
                &classifications
            ));
        }
        let signature =
            syn::parse_str("fn hidden(operation: Execute)").expect("callback alias signature");
        assert!(surfaces.signature_accepts_aliased_callback(
            "src/main.rs",
            "deep::nested",
            &signature
        ));
    }
}
