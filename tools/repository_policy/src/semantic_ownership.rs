mod ast_inventory;
mod borrowed_evidence;
mod causal_sum;
mod classified_dependencies;
mod dependency_graph;
mod evidence_surface;
mod identity_index;
mod implicit_drop;
mod inferred_evidence;
mod model_type_bindings;
mod module_bindings;
pub use model_type_bindings::{
    ModeledTraitImplementation, ModeledTypeBindings, ModeledTypeIdentity, ModeledTypeShape,
};
mod must_use;
mod workspace_authority;
use self::ast_inventory::{
    CfgRequirements, TypeDefinition, canonical_classification, field_is_private,
    has_caller_selected_variants, type_definition, typestate_marker_shape_is_valid,
    validate_sealed_causal_fields,
};
pub(crate) use self::ast_inventory::{
    ScopedProductionItem, nested_items_with_modules, scoped_production_items,
    source_items_with_target_domains,
};
use self::evidence_surface::{EvidenceSurfaceIndex, signature_accepts_callback};
use crate::function_logic::TargetMask;
use crate::rust_semantics::{semantic_classifications, type_identifiers, type_name};
use crate::{RustSemanticIndex, RustSource};
pub use classified_dependencies::classified_type_transitively_depends_on;
use identity_index::IdentityNameIndex;
pub(crate) use implicit_drop::implicit_armed_drop_violations;
use module_bindings::ModuleBindings;
pub use must_use::must_use_obligation_violations;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use syn::parse::Parser;
use syn::parse::{Parse, ParseStream};

struct ExactAtomicProtocolDeclaration {
    protocol: syn::Ident,
    owner: Option<syn::TypePath>,
}

impl Parse for ExactAtomicProtocolDeclaration {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let protocol = input.parse()?;
        input.parse::<syn::Token![,]>()?;
        let lookahead = input.fork();
        let owner =
            if lookahead.parse::<syn::Ident>()? == "exact" && lookahead.peek(syn::token::Paren) {
                let _: syn::Ident = input.parse()?;
                let contents;
                syn::parenthesized!(contents in input);
                Some(contents.parse::<syn::TypePath>()?)
            } else {
                None
            };
        let _: proc_macro2::TokenStream = input.parse()?;
        Ok(Self { protocol, owner })
    }
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TypeIdentity {
    source: String,
    module: String,
    name: String,
}

/// Opaque canonical identity for a production type declaration. Callers may
/// compare identities, but cannot reconstruct one from a basename or path.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResolvedTypeIdentity(TypeIdentity);

impl ResolvedTypeIdentity {
    pub fn source(&self) -> &str {
        &self.0.source
    }

    pub fn module(&self) -> &str {
        &self.0.module
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }
}

pub struct CanonicalTypeBindings {
    bindings: ModuleBindings,
    candidates: BTreeSet<TypeIdentity>,
    by_symbol: BTreeMap<String, BTreeSet<TypeIdentity>>,
    definitions: BTreeMap<TypeIdentity, Vec<CanonicalTypeDefinitionV1>>,
}

pub(crate) struct CanonicalPathBindings(ModuleBindings);

impl CanonicalPathBindings {
    pub(crate) fn new(index: &RustSemanticIndex) -> Self {
        Self(ModuleBindings::new(index))
    }

    pub(crate) fn resolve(
        &self,
        source: &str,
        module: &str,
        path: &syn::Path,
    ) -> Result<BTreeSet<String>, &'static str> {
        self.0
            .resolve_scoped_path(source, module, path)
            .ok_or("path is unresolved or ambiguous in the canonical module graph")
    }
}

#[derive(Clone)]
struct CanonicalTypeDefinitionV1 {
    targets: TargetMask,
    guaranteed_targets: TargetMask,
    cfg_requirements: CfgRequirements,
    supported_parameters: bool,
    supported_fields: bool,
    parameters: Vec<String>,
    declaration_parameters: Vec<DeclarationParameter>,
    fields: BTreeMap<String, syn::Type>,
}

#[derive(Clone, Copy)]
enum DeclarationParameter {
    Lifetime,
    Type,
    Const,
}

impl DeclarationParameter {
    fn accepts(self, argument: &syn::GenericArgument) -> bool {
        match (self, argument) {
            (Self::Lifetime, syn::GenericArgument::Lifetime(_))
            | (Self::Type, syn::GenericArgument::Type(_))
            | (Self::Const, syn::GenericArgument::Const(_)) => true,
            // Rust's grammar parses an unbraced const parameter spelling as a
            // type path. Only this ambiguous single identifier is admissible;
            // neither an associated type binding nor a qualified projection is.
            (Self::Const, syn::GenericArgument::Type(syn::Type::Path(path))) => {
                path.qself.is_none() && path.path.get_ident().is_some()
            }
            _ => false,
        }
    }
}

/// A concrete type spelling resolved in its exact Cargo/module scope. Generic
/// arguments remain part of the identity; resolving only the nominal owner is
/// never sufficient evidence for a synchronization or lifecycle operation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use = "resolved owner shape must participate in the exact binding proof"]
pub struct ResolvedTypeShapeV1 {
    owners: BTreeSet<ResolvedTypeIdentity>,
    external_symbols: BTreeSet<String>,
    arguments: Vec<ResolvedTypeShapeV1>,
}

impl ResolvedTypeShapeV1 {
    pub fn unique_owner(&self) -> Option<&ResolvedTypeIdentity> {
        (self.owners.len() == 1 && self.external_symbols.is_empty())
            .then(|| self.owners.first().expect("one resolved owner"))
    }

    pub fn is_exact_external(&self, symbol: &str) -> bool {
        // A canonical alias chain retains every visited spelling. Resolution
        // has already rejected competing import branches; require that the
        // unique chain reaches the requested external definition and no
        // tracked project owner.
        self.owners.is_empty() && self.external_symbols.contains(symbol)
    }

    pub fn arguments(&self) -> &[ResolvedTypeShapeV1] {
        &self.arguments
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ExactAtomicProtocolBindingRow {
    pub source: String,
    pub module: String,
    pub protocol: String,
    pub owner: ResolvedTypeIdentity,
}

/// Resolve every compiler-bound `exact(TypePath)` atomic catalog owner through
/// the canonical Cargo/module graph. Nominal legacy rows are intentionally not
/// credited by this query and remain migration work.
pub fn exact_atomic_protocol_bindings(
    index: &RustSemanticIndex,
) -> Result<Vec<ExactAtomicProtocolBindingRow>, Vec<String>> {
    let bindings = CanonicalTypeBindings::new(index);
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, item) in nested_items_with_modules(source.syntax()) {
            let syn::Item::Macro(item) = item else {
                continue;
            };
            if !item.mac.path.is_ident("define_atomic_protocols") {
                continue;
            }
            let protocols =
                syn::punctuated::Punctuated::<syn::ExprMacro, syn::Token![,]>::parse_terminated
                    .parse2(item.mac.tokens.clone());
            let Ok(protocols) = protocols else {
                errors.push(format!(
                    "{source_name}:{module}: atomic protocol declarations do not parse"
                ));
                continue;
            };
            for protocol in protocols {
                let declaration =
                    syn::parse2::<ExactAtomicProtocolDeclaration>(protocol.mac.tokens.clone());
                let Ok(declaration) = declaration else {
                    errors.push(format!(
                        "{source_name}:{module}: atomic protocol declaration does not parse"
                    ));
                    continue;
                };
                let protocol_name = declaration.protocol.to_string();
                let Some(owner_path) = declaration.owner else {
                    continue;
                };
                match bindings.resolve(&source_name, &module, &owner_path.path) {
                    Ok(owners) if owners.len() == 1 => rows.push(ExactAtomicProtocolBindingRow {
                        source: source_name.clone(),
                        module: module.clone(),
                        protocol: protocol_name,
                        owner: owners.into_iter().next().expect("one exact owner"),
                    }),
                    Ok(owners) => errors.push(format!(
                        "{source_name}:{module}:{protocol_name}: exact owner resolved to {} canonical types",
                        owners.len()
                    )),
                    Err(error) => errors.push(format!(
                        "{source_name}:{module}:{protocol_name}: {error}"
                    )),
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

impl CanonicalTypeBindings {
    pub fn new(index: &RustSemanticIndex) -> Self {
        let mut definitions = BTreeMap::<TypeIdentity, Vec<CanonicalTypeDefinitionV1>>::new();
        for source in index
            .sources()
            .iter()
            .filter(|source| source.is_production())
        {
            let source_name = source.relative().to_string_lossy().into_owned();
            for (module, domain, cfg_requirements, item) in source_items_with_target_domains(source)
            {
                if !domain.possible.overlaps(TargetMask::all()) {
                    continue;
                }
                let (name, generics, fields, supported_fields) = match item {
                    syn::Item::Struct(item) => (
                        item.ident.to_string(),
                        &item.generics,
                        item.fields
                            .iter()
                            .filter_map(|field| {
                                Some((field.ident.as_ref()?.to_string(), field.ty.clone()))
                            })
                            .collect(),
                        {
                            let mut names = BTreeSet::new();
                            item.fields.iter().all(|field| {
                                field
                                    .ident
                                    .as_ref()
                                    .is_none_or(|name| names.insert(name.to_string()))
                                    && field.attrs.iter().all(|attr| {
                                        !attr.path().is_ident("cfg")
                                            && !attr.path().is_ident("cfg_attr")
                                    })
                            })
                        },
                    ),
                    // These are declarations with impl-wide attributes and
                    // policies, but not one named-field struct layout. Keep
                    // concrete field/authority resolution fail-closed.
                    syn::Item::Enum(item) => (
                        item.ident.to_string(),
                        &item.generics,
                        BTreeMap::new(),
                        false,
                    ),
                    syn::Item::Union(item) => (
                        item.ident.to_string(),
                        &item.generics,
                        BTreeMap::new(),
                        false,
                    ),
                    _ => continue,
                };
                definitions
                    .entry(TypeIdentity {
                        source: source_name.clone(),
                        module,
                        name,
                    })
                    .or_default()
                    .push(CanonicalTypeDefinitionV1 {
                        targets: domain.possible,
                        guaranteed_targets: domain.guaranteed,
                        cfg_requirements,
                        supported_fields,
                        supported_parameters: generics
                            .params
                            .iter()
                            .all(|parameter| matches!(parameter, syn::GenericParam::Type(_))),
                        parameters: generics
                            .type_params()
                            .map(|parameter| parameter.ident.to_string())
                            .collect(),
                        declaration_parameters: generics
                            .params
                            .iter()
                            .map(|parameter| match parameter {
                                syn::GenericParam::Lifetime(_) => DeclarationParameter::Lifetime,
                                syn::GenericParam::Type(_) => DeclarationParameter::Type,
                                syn::GenericParam::Const(_) => DeclarationParameter::Const,
                            })
                            .collect(),
                        fields,
                    });
            }
        }
        let bindings = ModuleBindings::new(index);
        let candidates = discover_types(index).into_keys().collect();
        Self {
            by_symbol: bindings.declaration_index(&candidates),
            bindings,
            candidates,
            definitions,
        }
    }

    pub fn identities(&self) -> impl Iterator<Item = ResolvedTypeIdentity> + '_ {
        self.candidates.iter().cloned().map(ResolvedTypeIdentity)
    }

    pub fn resolve(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
    ) -> Result<BTreeSet<ResolvedTypeIdentity>, &'static str> {
        self.bindings
            .resolve_path(source, local_module, path)
            .map(|symbols| self.resolved_symbols(&symbols))
            .ok_or("type path is unresolved or ambiguous in the canonical module graph")
    }

    /// Resolve import/re-export chains to their canonical endpoints. This is
    /// a name binding, not proof that a type or implementation exists.
    pub fn resolve_terminal_symbols(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
    ) -> Result<BTreeSet<String>, &'static str> {
        self.bindings
            .resolve_terminal_path(source, local_module, path)
            .filter(|symbols| !symbols.is_empty())
            .ok_or("type path has unresolved or competing canonical endpoints")
    }

    fn resolved_symbols(&self, symbols: &BTreeSet<String>) -> BTreeSet<ResolvedTypeIdentity> {
        symbols
            .iter()
            .filter_map(|symbol| self.by_symbol.get(symbol))
            .flatten()
            .cloned()
            .map(ResolvedTypeIdentity)
            .collect()
    }

    pub fn resolve_shape(
        &self,
        source: &str,
        local_module: &str,
        ty: &syn::Type,
    ) -> Result<ResolvedTypeShapeV1, &'static str> {
        self.resolve_shape_with(source, local_module, ty, &BTreeMap::new())
    }

    /// Locate a type declaration for a declaration-wide policy, not an
    /// instantiated authority or field-binding proof. Lifetime/type/const
    /// arguments do not change which declaration owns an impl. Their kinds
    /// and arity still must match, and every possible caller domain must have
    /// exactly one guaranteed declaration. Aliases/projections that require
    /// substitution remain errors; this result cannot supply a field shape.
    pub fn resolve_type_declaration(
        &self,
        source: &str,
        local_module: &str,
        ty: &syn::Type,
        targets: TargetMask,
    ) -> Result<ResolvedTypeIdentity, &'static str> {
        self.resolve_declaration_in_context(source, local_module, ty, targets, None)
    }

    pub(crate) fn resolve_declaration_in_context(
        &self,
        source: &str,
        local_module: &str,
        ty: &syn::Type,
        targets: TargetMask,
        cfg_requirements: Option<&CfgRequirements>,
    ) -> Result<ResolvedTypeIdentity, &'static str> {
        let syn::Type::Path(path) = ty else {
            return Err("impl owner is not a nominal type path");
        };
        if path.qself.is_some() || path.path.segments.is_empty() {
            return Err("associated owner projection needs exact substitution");
        }
        let mut nominal = path.path.clone();
        let mut arguments = Vec::new();
        let last = nominal.segments.len() - 1;
        for (ordinal, segment) in nominal.segments.iter_mut().enumerate() {
            match &segment.arguments {
                syn::PathArguments::None => {}
                syn::PathArguments::AngleBracketed(values) if ordinal == last => {
                    arguments.extend(values.args.iter().cloned());
                }
                _ => return Err("non-terminal generic owner path needs exact substitution"),
            }
            segment.arguments = syn::PathArguments::None;
        }
        let owners = self.resolve(source, local_module, &nominal)?;
        if owners.len() != 1 {
            return Err("impl owner has no unique canonical declaration");
        }
        let identity = owners.into_iter().next().expect("one declaration");
        let definitions = self
            .definitions
            .get(&identity.0)
            .ok_or("impl owner is not an indexed nominal declaration")?;
        let mut possible = TargetMask::from_bits(0);
        let mut guaranteed = TargetMask::from_bits(0);
        for definition in definitions {
            let domain = definition.targets.intersect(targets);
            if !domain.overlaps(TargetMask::all()) {
                continue;
            }
            if possible.overlaps(domain) {
                return Err("impl owner has cfg-overlapping declarations");
            }
            possible = possible.union(domain);
            let conditional_coverage = identity.source() == source
                && cfg_requirements
                    .is_some_and(|caller| definition.cfg_requirements.is_guaranteed_by(caller));
            guaranteed = guaranteed.union(if conditional_coverage {
                domain
            } else {
                definition.guaranteed_targets.intersect(targets)
            });
            if definition.declaration_parameters.len() != arguments.len()
                || !definition
                    .declaration_parameters
                    .iter()
                    .zip(&arguments)
                    .all(|(parameter, argument)| parameter.accepts(argument))
            {
                return Err("impl generic arguments do not match the declaration");
            }
        }
        if !targets.overlaps(TargetMask::all()) || guaranteed != targets {
            return Err("impl declaration lacks complete cfg-domain coverage");
        }
        Ok(identity)
    }

    pub fn resolve_field(
        &self,
        owner: &ResolvedTypeShapeV1,
        field: &str,
    ) -> Result<ResolvedTypeShapeV1, &'static str> {
        let identity = owner
            .unique_owner()
            .ok_or("field receiver is not one exact canonical owner")?;
        let mut resolved = None;
        for definition in self.owner_definitions(identity, owner.arguments.len())? {
            let substitutions = definition
                .parameters
                .iter()
                .cloned()
                .zip(owner.arguments.iter().cloned())
                .collect::<BTreeMap<_, _>>();
            let ty = definition
                .fields
                .get(field)
                .ok_or("canonical owner has no such named field")?;
            let shape =
                self.resolve_shape_with(identity.source(), identity.module(), ty, &substitutions)?;
            if resolved.as_ref().is_some_and(|prior| *prior != shape) {
                return Err("field authority differs across canonical cfg alternatives");
            }
            resolved = Some(shape);
        }
        resolved.ok_or("canonical owner has no applicable definition")
    }

    pub fn field_names(&self, owner: &ResolvedTypeShapeV1) -> Result<Vec<String>, &'static str> {
        let identity = owner
            .unique_owner()
            .ok_or("field receiver is not one exact canonical owner")?;
        let mut fields = None;
        for definition in self.owner_definitions(identity, owner.arguments.len())? {
            let names = definition.fields.keys().cloned().collect::<Vec<_>>();
            if fields.as_ref().is_some_and(|prior| *prior != names) {
                return Err("field layout differs across canonical cfg alternatives");
            }
            fields = Some(names);
        }
        fields.ok_or("canonical owner has no applicable definition")
    }

    fn owner_definitions(
        &self,
        identity: &ResolvedTypeIdentity,
        argument_count: usize,
    ) -> Result<&[CanonicalTypeDefinitionV1], &'static str> {
        let definitions = self
            .definitions
            .get(&identity.0)
            .ok_or("canonical owner has no indexed struct definition")?;
        let mut seen = TargetMask::from_bits(0);
        let mut guaranteed = TargetMask::from_bits(0);
        for definition in definitions {
            if seen.overlaps(definition.targets) {
                return Err("canonical owner has overlapping definitions");
            }
            seen = seen.union(definition.targets);
            guaranteed = guaranteed.union(definition.guaranteed_targets);
            if !definition.supported_fields {
                return Err("conditional field layout requires domain-specific binding");
            }
            if !definition.supported_parameters || definition.parameters.len() != argument_count {
                return Err(
                    "canonical owner generic arguments are unsupported or have wrong arity",
                );
            }
        }
        if guaranteed != TargetMask::all() {
            return Err("domainless owner binding requires guaranteed declaration coverage");
        }
        Ok(definitions)
    }

    /// Prove that an inherent implementation is the implementation of this
    /// exact concrete owner shape. This intentionally supports only the
    /// canonical `impl<P..> Owner<P..>` form: specialization, projections, or
    /// reordered/partially-applied parameters remain unresolved rather than
    /// receiving authority credit from a nominal basename.
    pub fn inherent_impl_matches_shape(
        &self,
        source: &str,
        local_module: &str,
        implementation: &syn::ItemImpl,
        owner: &ResolvedTypeShapeV1,
    ) -> bool {
        self.inherent_impl_substitutions(source, local_module, implementation, owner)
            .is_some()
    }

    pub fn inherent_method_returns_option_shared_ref_to(
        &self,
        source: &str,
        local_module: &str,
        implementation: &syn::ItemImpl,
        method: &syn::ImplItemFn,
        owner: &ResolvedTypeShapeV1,
        expected: &ResolvedTypeShapeV1,
    ) -> bool {
        let Some(substitutions) =
            self.inherent_impl_substitutions(source, local_module, implementation, owner)
        else {
            return false;
        };
        let syn::ReturnType::Type(_, output) = &method.sig.output else {
            return false;
        };
        let syn::Type::Path(option) = output.as_ref() else {
            return false;
        };
        if option.qself.is_some() {
            return false;
        }
        let mut nominal = option.path.clone();
        let Some(segment) = nominal.segments.last_mut() else {
            return false;
        };
        let arguments = std::mem::replace(&mut segment.arguments, syn::PathArguments::None);
        let Some(symbols) = self.bindings.resolve_path(source, local_module, &nominal) else {
            return false;
        };
        let exact_std_option = symbols == BTreeSet::from(["std::option::Option".to_owned()]);
        let implicit_prelude_option = nominal.segments.len() == 1
            && nominal.segments[0].ident == "Option"
            && self.bindings.is_unshadowed_prelude_candidate(
                source,
                local_module,
                "Option",
                &symbols,
                &self.candidates,
            );
        if !exact_std_option && !implicit_prelude_option {
            return false;
        }
        let syn::PathArguments::AngleBracketed(arguments) = arguments else {
            return false;
        };
        let mut arguments = arguments.args.iter();
        let Some(syn::GenericArgument::Type(syn::Type::Reference(reference))) = arguments.next()
        else {
            return false;
        };
        if arguments.next().is_some() || reference.mutability.is_some() {
            return false;
        }
        self.resolve_shape_with(source, local_module, &reference.elem, &substitutions)
            .is_ok_and(|shape| shape == *expected)
    }

    fn inherent_impl_substitutions(
        &self,
        source: &str,
        local_module: &str,
        implementation: &syn::ItemImpl,
        owner: &ResolvedTypeShapeV1,
    ) -> Option<BTreeMap<String, ResolvedTypeShapeV1>> {
        if implementation.trait_.is_some() {
            return None;
        }
        let expected_identity = owner.unique_owner()?;
        self.owner_definitions(expected_identity, owner.arguments.len())
            .ok()?;
        let syn::Type::Path(self_ty) = implementation.self_ty.as_ref() else {
            return None;
        };
        if self_ty.qself.is_some() {
            return None;
        }
        let mut nominal = self_ty.path.clone();
        let final_segment = nominal.segments.last_mut()?;
        let arguments = std::mem::replace(&mut final_segment.arguments, syn::PathArguments::None);
        let Ok(identities) = self.resolve(source, local_module, &nominal) else {
            return None;
        };
        if identities.len() != 1 || identities.first() != Some(expected_identity) {
            return None;
        }
        if implementation
            .generics
            .params
            .iter()
            .any(|parameter| !matches!(parameter, syn::GenericParam::Type(_)))
        {
            return None;
        }
        let parameters = implementation
            .generics
            .type_params()
            .map(|parameter| parameter.ident.to_string())
            .collect::<Vec<_>>();
        let arguments = match arguments {
            syn::PathArguments::None => Vec::new(),
            syn::PathArguments::AngleBracketed(arguments) => arguments
                .args
                .iter()
                .map(|argument| match argument {
                    syn::GenericArgument::Type(syn::Type::Path(path))
                        if path.qself.is_none()
                            && path.path.segments.len() == 1
                            && matches!(
                                path.path.segments[0].arguments,
                                syn::PathArguments::None
                            ) =>
                    {
                        Some(path.path.segments[0].ident.to_string())
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?,
            syn::PathArguments::Parenthesized(_) => return None,
        };
        if parameters != arguments || arguments.len() != owner.arguments.len() {
            return None;
        }
        Some(
            parameters
                .into_iter()
                .zip(owner.arguments.iter().cloned())
                .collect(),
        )
    }

    fn resolve_shape_with(
        &self,
        source: &str,
        local_module: &str,
        ty: &syn::Type,
        substitutions: &BTreeMap<String, ResolvedTypeShapeV1>,
    ) -> Result<ResolvedTypeShapeV1, &'static str> {
        enum Frame<'syntax> {
            Resolve(&'syntax syn::Type),
            Assemble(&'syntax syn::Path, usize),
        }
        let mut pending = vec![Frame::Resolve(ty)];
        let mut resolved = Vec::new();
        while let Some(frame) = pending.pop() {
            let ty = match frame {
                Frame::Resolve(ty) => ty,
                Frame::Assemble(path, argument_count) => {
                    let argument_start = resolved
                        .len()
                        .checked_sub(argument_count)
                        .ok_or("missing resolved generic argument")?;
                    let arguments = resolved.split_off(argument_start);
                    let mut nominal = path.clone();
                    for segment in &mut nominal.segments {
                        segment.arguments = syn::PathArguments::None;
                    }
                    let symbols = self
                        .bindings
                        .resolve_path(source, local_module, &nominal)
                        .ok_or(
                            "type path is unresolved or ambiguous in the canonical module graph",
                        )?;
                    let owners = self.resolved_symbols(&symbols);
                    let external_symbols = if owners.is_empty() {
                        symbols
                    } else {
                        BTreeSet::new()
                    };
                    resolved.push(ResolvedTypeShapeV1 {
                        owners,
                        external_symbols,
                        arguments,
                    });
                    continue;
                }
            };
            let syn::Type::Path(path) = ty else {
                return Err("type shape is not a path");
            };
            if path.qself.is_some() {
                return Err("qualified type projections are not concrete type shapes");
            }
            if path.path.segments.len() == 1
                && matches!(path.path.segments[0].arguments, syn::PathArguments::None)
                && let Some(shape) = substitutions.get(&path.path.segments[0].ident.to_string())
            {
                resolved.push(shape.clone());
                continue;
            }
            let final_segment = path.path.segments.last().ok_or("empty type path")?;
            if path
                .path
                .segments
                .iter()
                .take(path.path.segments.len() - 1)
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
            {
                return Err("intermediate generic projections are not concrete owner shapes");
            }
            match &final_segment.arguments {
                syn::PathArguments::AngleBracketed(arguments) => {
                    pending.push(Frame::Assemble(&path.path, arguments.args.len()));
                    for argument in arguments.args.iter().rev() {
                        let syn::GenericArgument::Type(argument) = argument else {
                            return Err(
                                "non-type generic arguments require their own canonical identity",
                            );
                        };
                        pending.push(Frame::Resolve(argument));
                    }
                }
                syn::PathArguments::None => pending.push(Frame::Assemble(&path.path, 0)),
                syn::PathArguments::Parenthesized(_) => {
                    return Err("function-style generic arguments are not owner shapes");
                }
            }
        }
        if resolved.len() != 1 {
            return Err("type shape resolution did not produce exactly one owner");
        }
        resolved.pop().ok_or("missing resolved type shape")
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemanticOwnershipRow {
    pub source: String,
    pub module: String,
    pub type_name: String,
    pub classification: String,
    pub discovery_reasons: BTreeSet<String>,
    pub transitive_dependencies: BTreeSet<String>,
}

struct DiscoveredType {
    source: String,
    module: String,
    name: String,
    dependencies: BTreeSet<String>,
    reasons: BTreeSet<String>,
    declarations: Vec<String>,
}

pub fn semantic_ownership_rows(
    index: &RustSemanticIndex,
) -> Result<Vec<SemanticOwnershipRow>, Vec<String>> {
    let (rows, errors) = discover_classified_rows(index);
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors)
    }
}

// Reverse edges preserve the exact resolved dependency graph while avoiding a
// fresh scan of every type for every newly discovered authority. The returned
// predecessor is a shortest route to an initial discovery seed.
fn propagate_authority_dependencies(
    records: &mut BTreeMap<TypeIdentity, DiscoveredType>,
    fields: &BTreeMap<TypeIdentity, BTreeSet<TypeIdentity>>,
) -> BTreeMap<TypeIdentity, TypeIdentity> {
    let mut reverse = BTreeMap::<TypeIdentity, BTreeSet<TypeIdentity>>::new();
    for (owner, dependencies) in fields {
        for dependency in dependencies {
            reverse
                .entry(dependency.clone())
                .or_default()
                .insert(owner.clone());
        }
    }
    let mut queue = records
        .iter()
        .filter(|(_, record)| !record.reasons.is_empty())
        .map(|(identity, _)| identity.clone())
        .collect::<VecDeque<_>>();
    let mut previous = BTreeMap::new();
    while let Some(target) = queue.pop_front() {
        for owner in reverse.get(&target).into_iter().flatten() {
            let record = records
                .get_mut(owner)
                .expect("reverse edge remains discovered");
            let newly_reached = record.reasons.is_empty();
            record
                .reasons
                .insert("transitive-authority-dependency".to_owned());
            if newly_reached {
                previous.insert(owner.clone(), target.clone());
                queue.push_back(owner.clone());
            }
        }
    }
    previous
}

fn inherit_alias_classifications(
    aliases: &BTreeMap<TypeIdentity, TypeIdentity>,
    classifications: &mut BTreeMap<TypeIdentity, String>,
) {
    let mut reverse = BTreeMap::<TypeIdentity, BTreeSet<TypeIdentity>>::new();
    for (alias, target) in aliases {
        reverse
            .entry(target.clone())
            .or_default()
            .insert(alias.clone());
    }
    let mut queue = classifications.keys().cloned().collect::<VecDeque<_>>();
    while let Some(target) = queue.pop_front() {
        let classification = classifications
            .get(&target)
            .expect("queued classification remains present")
            .clone();
        for owner in reverse.get(&target).into_iter().flatten() {
            if !classifications.contains_key(owner) {
                classifications.insert(owner.clone(), classification.clone());
                queue.push_back(owner.clone());
            }
        }
    }
}

fn discover_classified_rows(index: &RustSemanticIndex) -> (Vec<SemanticOwnershipRow>, Vec<String>) {
    let mut discovered = discover_types(index);
    let mut errors = must_use::discover_consuming_api_owners(index, &mut discovered);
    errors.extend(apply_marker_reasons(index, &mut discovered));
    let dependencies = dependency_graph::DependencyGraph::new(index, &discovered);
    errors.extend(dependencies.errors.iter().cloned());
    for owner in &dependencies.unresolved_owners {
        if let Some(record) = discovered.get_mut(owner) {
            record
                .reasons
                .insert("unresolved-type-dependency".to_owned());
        }
    }
    let provenance = propagate_authority_dependencies(&mut discovered, &dependencies.fields);
    discovered.retain(|_, record| !record.reasons.is_empty());
    // A Rust type alias introduces no new owner or behavior. Its single
    // nominal target's reviewed classification is authoritative; container
    // aliases and ambiguous targets still require their own review.
    let mut classifications = discovered
        .iter()
        .filter_map(|(identity, record)| {
            explicit_classification(&record.declarations, &record.reasons)
                .ok()
                .map(|classification| (identity.clone(), classification))
        })
        .collect::<BTreeMap<_, _>>();
    inherit_alias_classifications(&dependencies.aliases, &mut classifications);
    let mut rows = Vec::new();
    for (identity, record) in &discovered {
        let classification = match classifications
            .get(identity)
            .cloned()
            .map(Ok)
            .unwrap_or_else(|| explicit_classification(&record.declarations, &record.reasons))
        {
            Ok(classification) => classification,
            Err(reason) => {
                let mut witness = Vec::new();
                let mut current = identity;
                while let Some(parent) = provenance.get(current) {
                    witness.push(format!(
                        "{}::{}::{}",
                        parent.source, parent.module, parent.name
                    ));
                    current = parent;
                }
                let witness = if witness.is_empty() {
                    String::new()
                } else {
                    format!(" (authority dependency path: {})", witness.join(" -> "))
                };
                errors.push(format!(
                    "{}::{}::{}: {reason}{witness}",
                    record.source, record.module, record.name
                ));
                if record.reasons.contains("transitive-authority-dependency") {
                    // Keep unreviewed wrappers visible to downstream evidence
                    // flow analysis while retaining the blocking review error.
                    "registered-authority-owner".to_owned()
                } else {
                    continue;
                }
            }
        };
        let transitive_dependencies = dependencies
            .fields
            .get(identity)
            .into_iter()
            .flatten()
            .filter(|dependency| discovered.contains_key(*dependency))
            .map(|dependency| {
                format!(
                    "{}::{}::{}",
                    dependency.source, dependency.module, dependency.name
                )
            })
            .collect();
        rows.push(SemanticOwnershipRow {
            source: record.source.clone(),
            module: record.module.clone(),
            type_name: record.name.clone(),
            classification,
            discovery_reasons: record.reasons.clone(),
            transitive_dependencies,
        });
    }
    rows.sort();
    errors.sort();
    errors.dedup();
    (rows, errors)
}

fn explicit_classification(
    declared: &[String],
    reasons: &BTreeSet<String>,
) -> Result<String, &'static str> {
    if declared.len() > 1 {
        return Err("duplicate semantic classifications");
    }
    if let Some(classification) = declared.first() {
        return canonical_classification(classification)
            .map(str::to_owned)
            .ok_or("semantic classification has no implemented structural policy");
    }
    let reviewed_markers = [
        ("reviewed-synchronization-owner", "synchronization-owner"),
        ("sealed-consuming-transaction", "consuming-transaction"),
    ]
    .into_iter()
    .filter(|(reason, _)| reasons.contains(*reason))
    .collect::<Vec<_>>();
    match reviewed_markers.as_slice() {
        [(_, classification)] => Ok((*classification).to_owned()),
        [] if reasons.len() == 1 && reasons.contains("transitive-authority-dependency") => {
            // A pure aggregate edge has one mechanically complete role: it
            // owns an already-reviewed authority field. Direct atomics,
            // UnsafeCell, sockets, raw pointers, or manual resources still
            // require explicit review and cannot inherit this role.
            Ok("registered-authority-owner".to_owned())
        }
        [] => Err("discovered authority has no reviewed semantic classification"),
        _ => Err("conflicting reviewed marker classifications"),
    }
}

pub fn check_semantic_ownership(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let (rows, mut errors) = discover_classified_rows(index);
    if let Err(violations) = exact_atomic_protocol_bindings(index) {
        errors.extend(violations);
    }
    if let Err(violations) = validate_semantic_signatures(index, &rows) {
        errors.extend(violations);
    }
    errors.extend(workspace_capacity_authority_violations(index, &rows));
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn workspace_capacity_authority_violations(
    index: &RustSemanticIndex,
    rows: &[SemanticOwnershipRow],
) -> Vec<String> {
    let authority_types = rows
        .iter()
        .filter(|row| row.classification == "workspace-capacity-authority")
        .map(|row| row.type_name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    workspace_authority::workspace_capacity_authority_violations(index, &authority_types)
}

pub fn validate_semantic_signatures(
    index: &RustSemanticIndex,
    rows: &[SemanticOwnershipRow],
) -> Result<(), Vec<String>> {
    let classifications = ClassificationIndex::new(index, rows);
    let mut errors = classifications
        .evidence_surfaces
        .unresolved_constructions
        .clone();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        for (module, item) in nested_items_with_modules(source.syntax()) {
            if let Some(definition) = type_definition(item)
                && classifications.classification(source, &module, &definition.name)
                    == Some("typestate-marker")
                && !typestate_marker_shape_is_valid(item)
            {
                errors.push(format!("{}::{}: typestate marker may not contain storage, aliases, variants, or generic authority", source.relative().display(), definition.name));
            }
            match item {
                syn::Item::Struct(item)
                    if classifications.classification(source, &module, &item.ident.to_string())
                        == Some("sealed-causal-evidence") =>
                {
                    validate_sealed_causal_fields(
                        source,
                        &item.ident.to_string(),
                        &item.fields,
                        !matches!(item.vis, syn::Visibility::Inherited),
                        &mut errors,
                    );
                }
                syn::Item::Enum(item)
                    if classifications.classification(source, &module, &item.ident.to_string())
                        == Some("sealed-causal-evidence") =>
                {
                    if has_caller_selected_variants(item)
                        && !classifications
                            .evidence_surfaces
                            .proves_distinct_causal_variants(
                                &source.relative().to_string_lossy(),
                                &module,
                                item,
                                &classifications,
                            )
                    {
                        errors.push(format!("{}::{}: visible sealed evidence enum exposes caller-selected variants; use an opaque owner with private disposition", source.relative().display(), item.ident));
                    }
                    for variant in &item.variants {
                        validate_sealed_causal_fields(
                            source,
                            &format!("{}::{}", item.ident, variant.ident),
                            &variant.fields,
                            !matches!(item.vis, syn::Visibility::Inherited),
                            &mut errors,
                        );
                    }
                }
                syn::Item::Fn(function) => validate_signature(
                    SignatureSite {
                        source,
                        module: &module,
                        owner_label: "<free>",
                        implementation_type: None,
                        implementation_generics: None,
                        is_drop: false,
                    },
                    &function.sig,
                    &classifications,
                    &mut errors,
                ),
                syn::Item::Impl(implementation) => {
                    if type_name(&implementation.self_ty).is_some_and(|owner| {
                        classifications.classification(source, &module, &owner)
                            == Some("typestate-marker")
                    }) {
                        errors.push(format!(
                            "{}: typestate marker may not implement protocol behavior or Drop",
                            source.relative().display()
                        ));
                    }
                    let is_drop = implementation.trait_.as_ref().is_some_and(|(path, _)| {
                        path.segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Drop")
                    });
                    for method in &implementation.items {
                        let syn::ImplItem::Fn(method) = method else {
                            continue;
                        };
                        if crate::attributes_require_test(&method.attrs) {
                            continue;
                        }
                        let owner_label = type_name(&implementation.self_ty);
                        validate_signature(
                            SignatureSite {
                                source,
                                module: &module,
                                owner_label: owner_label.as_deref().unwrap_or("<impl>"),
                                implementation_type: Some(&implementation.self_ty),
                                implementation_generics: Some(&implementation.generics),
                                is_drop,
                            },
                            &method.sig,
                            &classifications,
                            &mut errors,
                        );
                    }
                }
                syn::Item::Trait(item) => {
                    for method in &item.items {
                        let syn::TraitItem::Fn(method) = method else {
                            continue;
                        };
                        if crate::attributes_require_test(&method.attrs) {
                            continue;
                        }
                        let owner_label = item.ident.to_string();
                        validate_signature(
                            SignatureSite {
                                source,
                                module: &module,
                                owner_label: &owner_label,
                                implementation_type: None,
                                implementation_generics: None,
                                is_drop: false,
                            },
                            &method.sig,
                            &classifications,
                            &mut errors,
                        );
                    }
                }
                _ => {}
            }
        }
    }
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

struct ClassificationIndex<'rows> {
    exact: BTreeMap<TypeIdentity, &'rows str>,
    definition_names: IdentityNameIndex,
    flow_names: std::cell::OnceCell<IdentityNameIndex>,
    evidence_surfaces: EvidenceSurfaceIndex,
}

impl<'rows> ClassificationIndex<'rows> {
    fn new(index: &RustSemanticIndex, rows: &'rows [SemanticOwnershipRow]) -> Self {
        let definitions = index
            .sources()
            .iter()
            .filter(|source| source.is_production())
            .flat_map(|source| {
                let source_identity = source.relative().to_string_lossy().into_owned();
                nested_items_with_modules(source.syntax())
                    .into_iter()
                    .filter_map(move |(module, item)| {
                        type_definition(item).map(|definition| TypeIdentity {
                            source: source_identity.clone(),
                            module,
                            name: definition.name,
                        })
                    })
            })
            .collect();
        let mut classifications = Self::from_parts(rows, definitions);
        classifications.evidence_surfaces = EvidenceSurfaceIndex::new(index);
        let inferred = inferred_evidence::discover(index, &classifications);
        classifications.evidence_surfaces.inferred_parameters = inferred.parameters;
        classifications.evidence_surfaces.unresolved_constructions =
            inferred.unresolved.into_iter().collect();
        classifications
    }

    fn from_parts(
        rows: &'rows [SemanticOwnershipRow],
        definitions: BTreeSet<TypeIdentity>,
    ) -> Self {
        Self {
            definition_names: IdentityNameIndex::new(&definitions),
            flow_names: std::cell::OnceCell::new(),
            exact: rows
                .iter()
                .map(|row| {
                    (
                        TypeIdentity {
                            source: row.source.clone(),
                            module: row.module.clone(),
                            name: row.type_name.clone(),
                        },
                        row.classification.as_str(),
                    )
                })
                .collect(),
            evidence_surfaces: EvidenceSurfaceIndex::default(),
        }
    }

    fn resolve(&self, source: &RustSource, module: &str, name: &str) -> Option<&TypeIdentity> {
        self.resolve_identity(&source.relative().to_string_lossy(), module, name)
    }

    fn resolve_identity(&self, source: &str, module: &str, name: &str) -> Option<&TypeIdentity> {
        let local = TypeIdentity {
            source: source.to_owned(),
            module: module.to_owned(),
            name: name.to_owned(),
        };
        if let Some((identity, _)) = self.exact.get_key_value(&local) {
            return Some(identity);
        }
        let mut definitions = self.definition_names.matching(name).into_iter();
        let only_definition = definitions.next()?;
        if definitions.next().is_some() {
            return None;
        }
        self.exact
            .get_key_value(only_definition)
            .map(|(identity, _)| identity)
    }

    fn classification(&self, source: &RustSource, module: &str, name: &str) -> Option<&'rows str> {
        self.resolve(source, module, name)
            .and_then(|identity| self.exact.get(identity).copied())
    }
}

struct SignatureSite<'site> {
    source: &'site RustSource,
    module: &'site str,
    owner_label: &'site str,
    implementation_type: Option<&'site syn::Type>,
    implementation_generics: Option<&'site syn::Generics>,
    is_drop: bool,
}

fn validate_signature(
    site: SignatureSite<'_>,
    signature: &syn::Signature,
    classifications: &ClassificationIndex<'_>,
    errors: &mut Vec<String>,
) {
    let SignatureSite {
        source,
        module,
        owner_label,
        implementation_type,
        implementation_generics,
        is_drop,
    } = site;
    let implementation_owner_name = implementation_type.and_then(type_name);
    let implementation_owner = implementation_owner_name
        .as_deref()
        .and_then(|name| classifications.resolve(source, module, name));
    let identity = format!(
        "{}::{owner_label}::{}",
        source.relative().display(),
        signature.ident
    );
    let classified_parameter_types = |ty: &syn::Type| {
        classified_type_occurrences(ty, &|name| {
            classifications.resolve(source, module, name).is_some()
        })
    };
    let parameter_authorities = signature
        .inputs
        .iter()
        .filter_map(|input| match input {
            syn::FnArg::Typed(argument) => Some(classified_parameter_types(&argument.ty)),
            syn::FnArg::Receiver(_) => None,
        })
        .flatten()
        .map(|(name, _)| name)
        .collect::<BTreeSet<_>>();
    let authority_inputs = signature
        .inputs
        .iter()
        .filter_map(|input| match input {
            syn::FnArg::Typed(argument) => {
                let roles = classified_parameter_types(&argument.ty)
                    .iter()
                    .filter_map(|(name, borrowed)| {
                        classifications
                            .classification(source, module, name)
                            .map(|role| (role, *borrowed))
                    })
                    .collect::<Vec<_>>();
                Some(AuthorityInput {
                    consumes_transaction: roles.contains(&("consuming-transaction", false)),
                    external_owners: roles
                        .iter()
                        .filter(|(role, borrowed)| *role != "sealed-causal-evidence" || *borrowed)
                        .count(),
                })
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let has_callback = signature_accepts_callback(signature)
        || classifications
            .evidence_surfaces
            .signature_accepts_aliased_callback(
                &source.relative().to_string_lossy(),
                module,
                signature,
            );
    if has_callback {
        errors.push(format!(
            "{identity}: production signature accepts a protocol-ordering callback"
        ));
    }
    let external_authorities = parameter_authorities
        .iter()
        .filter(|authority| {
            classifications.classification(source, module, authority)
                != Some("sealed-causal-evidence")
        })
        .cloned()
        .collect::<Vec<_>>();
    let owner_classification =
        implementation_owner.and_then(|owner| classifications.exact.get(owner).copied());
    if borrowed_evidence::consuming_signature_reuses_evidence(
        signature,
        owner_classification,
        &authority_inputs,
        classifications,
        &source.relative().to_string_lossy(),
        module,
    ) {
        errors.push(format!(
            "{identity}: consuming lifecycle signature reuses borrowed causal evidence"
        ));
    }
    if independent_authority_pairing(signature, owner_classification, &authority_inputs) {
        errors.push(format!(
            "{identity}: lifecycle signature pairs independently supplied authority owners {external_authorities:?}"
        ));
    }
    if is_drop {
        return;
    }
    let touches_sealed_evidence = parameter_authorities.iter().any(|authority| {
        classifications.classification(source, module, authority) == Some("sealed-causal-evidence")
    }) || owner_classification == Some("sealed-causal-evidence")
        && signature
            .inputs
            .iter()
            .any(|input| matches!(input, syn::FnArg::Receiver(_)))
        || classifications
            .evidence_surfaces
            .signature_touches_evidence(source, module, signature, classifications)
        || signature
            .inputs
            .iter()
            .any(|input| matches!(input, syn::FnArg::Receiver(_)))
            && classifications.evidence_surfaces.receiver_touches_evidence(
                source,
                module,
                implementation_type,
                implementation_generics,
                classifications,
            );
    let returns_sealed_self = matches!(
        owner_classification,
        Some("sealed-causal-evidence" | "consuming-transaction")
    ) && matches!(&signature.output, syn::ReturnType::Type(_, ty) if matches!(ty.as_ref(), syn::Type::Path(path) if path.path.is_ident("Self")));
    if touches_sealed_evidence
        && !returns_sealed_self
        && classifications.evidence_surfaces.return_is_fragmentable(
            source,
            module,
            &signature.output,
            classifications,
        )
    {
        errors.push(format!(
            "{identity}: sealed causal evidence decomposes into caller-recombinable scalar or tuple state"
        ));
    }
    if owner_classification == Some("terminal-state-store") {
        let terminal_scalars = signature
            .inputs
            .iter()
            .filter_map(|input| match input {
                syn::FnArg::Typed(argument) => primitive_type_name(&argument.ty),
                syn::FnArg::Receiver(_) => None,
            })
            .collect::<Vec<_>>();
        if !terminal_scalars.is_empty() {
            errors.push(format!(
                "{identity}: terminal state store accepts caller-selected scalar state {terminal_scalars:?}"
            ));
        }
    }
    if owner_classification == Some("consuming-transaction")
        && signature.inputs.iter().any(|input| {
            matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Reference(_, _, Some(_))))
        })
    {
        errors.push(format!(
            "{identity}: consuming transaction exposes a mutable receiver"
        ));
    }
    let consuming_receiver = signature.inputs.iter().any(|input| {
        matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value | syn::ReceiverKind::Typed(_, _)))
    });
    if owner_classification.is_some()
        && consuming_receiver
        && implementation_owner_name.as_deref().is_some_and(|owner| {
            returns_same_owner_instantiation(signature, implementation_type, owner)
        })
    {
        errors.push(format!(
            "{identity}: lifecycle authority returns the same state instead of a distinct consuming typestate"
        ));
    }
}

struct AuthorityInput {
    consumes_transaction: bool,
    external_owners: usize,
}

fn classified_type_occurrences(
    ty: &syn::Type,
    classifies: &dyn Fn(&str) -> bool,
) -> Vec<(String, bool)> {
    struct Occurrences<'a> {
        classifies: &'a dyn Fn(&str) -> bool,
        names: Vec<(String, bool)>,
        borrowed: bool,
    }
    impl<'ast> syn::visit::Visit<'ast> for Occurrences<'_> {
        fn visit_type(&mut self, ty: &'ast syn::Type) {
            if let syn::Type::Reference(reference) = ty {
                let previous = self.borrowed;
                self.borrowed = true;
                self.visit_type(&reference.elem);
                self.borrowed = previous;
                return;
            }
            if let Some(name) = type_name(ty)
                && (self.classifies)(&name)
            {
                // One reviewed nominal owner encapsulates its own fields.
                // Unclassified tuples/generic containers do not merge owners.
                self.names.push((name, self.borrowed));
                return;
            }
            syn::visit::visit_type(self, ty);
        }
    }
    let mut visitor = Occurrences {
        classifies,
        names: Vec::new(),
        borrowed: false,
    };
    syn::visit::Visit::visit_type(&mut visitor, ty);
    visitor.names
}

use borrowed_evidence::independent_authority_pairing;

fn primitive_type_name(ty: &syn::Type) -> Option<String> {
    let ty = match ty {
        syn::Type::Reference(reference) => reference.elem.as_ref(),
        other => other,
    };
    let syn::Type::Path(path) = ty else {
        return None;
    };
    let name = path.path.segments.last()?.ident.to_string();
    is_fragmentable_scalar(&name).then_some(name)
}

fn is_fragmentable_scalar(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "char"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
    )
}

fn returns_same_owner_instantiation(
    signature: &syn::Signature,
    implementation_type: Option<&syn::Type>,
    owner: &str,
) -> bool {
    let Some(syn::Type::Path(implementation)) = implementation_type else {
        return false;
    };
    let Some(implementation_segment) = implementation.path.segments.last() else {
        return false;
    };
    let syn::ReturnType::Type(_, returned) = &signature.output else {
        return false;
    };
    struct ReturnedOwner<'owner> {
        owner: &'owner str,
        arguments: String,
        same: bool,
    }
    impl syn::visit::Visit<'_> for ReturnedOwner<'_> {
        fn visit_type_path(&mut self, path: &syn::TypePath) {
            if path.path.segments.last().is_some_and(|segment| {
                segment.ident == self.owner
                    && segment.arguments.to_token_stream().to_string() == self.arguments
            }) {
                self.same = true;
            }
            if !self.same {
                syn::visit::visit_type_path(self, path);
            }
        }
    }
    let mut visitor = ReturnedOwner {
        owner,
        arguments: implementation_segment
            .arguments
            .to_token_stream()
            .to_string(),
        same: false,
    };
    syn::visit::Visit::visit_type(&mut visitor, returned);
    visitor.same
}

fn apply_marker_reasons(
    index: &RustSemanticIndex,
    records: &mut BTreeMap<TypeIdentity, DiscoveredType>,
) -> Vec<String> {
    // These two reviewed traits are protocol facts. Their declaration paths,
    // aliases and each implementation owner still come from the module graph.
    let bindings = ModuleBindings::new(index);
    let owners = CanonicalTypeBindings::new(index);
    let mut markers = BTreeMap::<TypeIdentity, (&str, usize)>::new();
    let mut marker_errors = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, item) in nested_items_with_modules(source.syntax()) {
            let syn::Item::Trait(item) = item else {
                continue;
            };
            let declarations = item
                .attrs
                .iter()
                .filter_map(|attribute| {
                    let syn::Meta::NameValue(value) = &attribute.meta else {
                        return None;
                    };
                    if !value.path.is_ident("doc") {
                        return None;
                    }
                    let syn::Expr::Lit(literal) = &value.value else {
                        return None;
                    };
                    let syn::Lit::Str(text) = &literal.lit else {
                        return None;
                    };
                    text.value()
                        .strip_prefix("pkthere-semantic-marker|")
                        .map(str::to_owned)
                })
                .collect::<Vec<_>>();
            if declarations.is_empty() {
                // A known compiler-visible protocol trait without its reviewed
                // fact cannot silently disappear from owner discovery.
                if matches!(
                    item.ident.to_string().as_str(),
                    "ReviewedSynchronizationOwnerV1" | "SealedConsumingTransactionV1"
                ) {
                    marker_errors.push(format!(
                        "{source_name}:{module}: reviewed marker trait lacks its semantic fact"
                    ));
                }
                continue;
            }
            let reason = match declarations.as_slice() {
                [reason] if reason == "reviewed-synchronization-owner" => {
                    "reviewed-synchronization-owner"
                }
                [reason] if reason == "sealed-consuming-transaction" => {
                    "sealed-consuming-transaction"
                }
                _ => {
                    marker_errors.push(format!(
                        "{source_name}:{module}: malformed or duplicate reviewed marker trait fact"
                    ));
                    continue;
                }
            };
            let entry = markers
                .entry(TypeIdentity {
                    source: source_name.clone(),
                    module,
                    name: item.ident.to_string(),
                })
                .or_insert((reason, 0));
            entry.1 += 1;
        }
    }
    for role in [
        "reviewed-synchronization-owner",
        "sealed-consuming-transaction",
    ] {
        if markers
            .values()
            .filter(|(candidate, _)| *candidate == role)
            .count()
            > 1
        {
            marker_errors.push(format!(
                "reviewed marker role {role} has multiple trait declarations"
            ));
        }
    }
    let marker_ids = markers.keys().cloned().collect::<BTreeSet<_>>();
    let symbols = bindings.declaration_index(&marker_ids);
    let mut marked = Vec::new();
    let mut errors = marker_errors;
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, requirements, item) in source_items_with_target_domains(source) {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            let Some((trait_path, _)) = &implementation.trait_ else {
                continue;
            };
            if trait_path
                .segments
                .iter()
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
            {
                continue;
            }
            let Some(resolved) = bindings.resolve_path(&source_name, &module, trait_path) else {
                errors.push(format!(
                    "{source_name}:{module}: implemented trait path is unresolved or ambiguous"
                ));
                continue;
            };
            let candidates = resolved
                .iter()
                .filter_map(|symbol| symbols.get(symbol))
                .flatten()
                .collect::<BTreeSet<_>>();
            if candidates.is_empty() {
                continue;
            }
            if candidates.len() != 1 {
                errors.push(format!(
                    "{source_name}:{module}: reviewed marker trait has competing declarations"
                ));
                continue;
            }
            let marker = candidates
                .into_iter()
                .next()
                .expect("one marker declaration");
            let &(reason, count) = markers.get(marker).expect("indexed marker declaration");
            if count != 1
                || markers
                    .values()
                    .filter(|(candidate, _)| *candidate == reason)
                    .count()
                    != 1
            {
                errors.push(format!(
                    "{source_name}:{module}: reviewed marker trait declaration is ambiguous"
                ));
                continue;
            }
            match owners.resolve_declaration_in_context(
                &source_name,
                &module,
                &implementation.self_ty,
                domain.possible,
                Some(&requirements),
            ) {
                Ok(owner) => marked.push((owner.0, reason)),
                Err(error) => errors.push(format!(
                    "{source_name}:{module}: reviewed marker owner is unresolved: {error}"
                )),
            }
        }
    }
    for (identity, reason) in marked {
        if let Some(record) = records.get_mut(&identity) {
            record.reasons.insert(reason.to_owned());
        } else {
            errors.push(format!(
                "{}::{}::{}: reviewed marker owner is absent from canonical discovery",
                identity.source, identity.module, identity.name
            ));
        }
    }
    errors
}

fn discover_types(index: &RustSemanticIndex) -> BTreeMap<TypeIdentity, DiscoveredType> {
    let mut records = BTreeMap::new();
    let imports = ModuleBindings::new(index);
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        discover_source_types(source, &imports, &mut records);
    }
    records
}

fn discover_source_types(
    source: &RustSource,
    imports: &ModuleBindings,
    records: &mut BTreeMap<TypeIdentity, DiscoveredType>,
) {
    for (module, item) in nested_items_with_modules(source.syntax()) {
        let Some(TypeDefinition {
            name,
            field_types,
            attrs,
            ..
        }) = type_definition(item)
        else {
            continue;
        };
        if crate::attributes_require_test(attrs) {
            continue;
        }
        let raw_pointer = field_types.iter().any(|ty| contains_raw_pointer(ty));
        let mut dependencies = field_types
            .into_iter()
            .flat_map(type_identifiers)
            .filter(|dependency| dependency != &name)
            .collect::<BTreeSet<_>>();
        imports.expand(
            &mut dependencies,
            &source.relative().to_string_lossy(),
            &module,
        );
        let mut reasons = structural_reasons(&dependencies);
        if raw_pointer {
            reasons.insert("raw-pointer-ownership".to_owned());
        }
        // `#[must_use]` is a compiler lint contract, not lifecycle authority.
        // Protocol facts and immutable observations legitimately use it too.
        // Ownership discovery comes from reviewed markers and structural
        // resources; the separate must-use policy checks live obligations.
        let declarations: Vec<String> = semantic_classifications(attrs).into_iter().collect();
        if !declarations.is_empty() {
            reasons.insert("explicit-semantic-classification".to_owned());
        }
        let source_identity = source.relative().to_string_lossy().into_owned();
        let identity = TypeIdentity {
            source: source_identity.clone(),
            module: module.clone(),
            name: name.clone(),
        };
        if let Some(existing) = records.get_mut(&identity) {
            existing.dependencies.extend(dependencies);
            existing.reasons.extend(reasons);
            existing.declarations.extend(declarations);
        } else {
            records.insert(
                identity,
                DiscoveredType {
                    source: source_identity,
                    module,
                    name,
                    dependencies,
                    reasons,
                    declarations,
                },
            );
        }
    }
}

fn structural_reasons(dependencies: &BTreeSet<String>) -> BTreeSet<String> {
    let mut reasons = BTreeSet::new();
    for dependency in dependencies {
        let reason = if dependency == "UnsafeCell" {
            Some("unsafe-cell")
        } else if dependency.starts_with("Atomic") || dependency == "AuthorityAtomic" {
            Some("atomic-state")
        } else if matches!(dependency.as_str(), "NonNull" | "ManuallyDrop") {
            Some("manual-resource-storage")
        } else if matches!(
            dependency.as_str(),
            "Socket" | "UdpSocket" | "ManagedSocket"
        ) || dependency.ends_with("SocketV1")
        {
            Some("socket-resource")
        } else {
            None
        };
        if let Some(reason) = reason {
            reasons.insert(reason.to_owned());
        }
    }
    reasons
}

fn contains_raw_pointer(ty: &syn::Type) -> bool {
    struct Pointer(bool);
    impl<'ast> syn::visit::Visit<'ast> for Pointer {
        fn visit_type_ptr(&mut self, _: &'ast syn::TypePtr) {
            self.0 = true;
        }
    }
    let mut pointer = Pointer(false);
    syn::visit::Visit::visit_type(&mut pointer, ty);
    pointer.0
}

fn must_use_obligation(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident("must_use"))
}

#[cfg(test)]
mod tests;
