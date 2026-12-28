//! Finite nominal field-flow analysis: borrowing causal evidence is not consuming it.
use super::{AuthorityInput, ClassificationIndex, TypeIdentity};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

const OWNED: u8 = 1;
const BORROWED: u8 = 2;

pub(super) fn independent_authority_pairing(
    signature: &syn::Signature,
    owner_classification: Option<&str>,
    parameters: &[AuthorityInput],
) -> bool {
    let receiver = signature.inputs.iter().find_map(|input| match input {
        syn::FnArg::Receiver(receiver) => Some(receiver),
        _ => None,
    });
    let external_count: usize = parameters.iter().map(|input| input.external_owners).sum();
    match receiver {
        Some(receiver) => {
            owner_classification == Some("consuming-transaction")
                && matches!(
                    receiver.kind,
                    syn::ReceiverKind::Value | syn::ReceiverKind::Typed(_, _)
                )
                && external_count != 0
        }
        // Receiverless associated functions are free-function surfaces too.
        None => parameters.iter().any(|input| input.consumes_transaction) && external_count > 1,
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct Flow {
    pub(super) evidence: u8,
    pub(super) parameters: BTreeMap<usize, u8>,
}

impl Flow {
    pub(super) fn merge(&mut self, other: Self) {
        self.evidence |= other.evidence;
        for (parameter, mode) in other.parameters {
            *self.parameters.entry(parameter).or_default() |= mode;
        }
    }

    fn borrowed(mut self) -> Self {
        if self.evidence != 0 {
            self.evidence = BORROWED;
        }
        for mode in self.parameters.values_mut() {
            *mode = BORROWED;
        }
        self
    }
}

pub(super) fn consuming_signature_reuses_evidence(
    signature: &syn::Signature,
    owner: Option<&str>,
    arguments: &[AuthorityInput],
    index: &ClassificationIndex<'_>,
    source: &str,
    module: &str,
) -> bool {
    let consumes = match signature.inputs.iter().find_map(|input| match input {
        syn::FnArg::Receiver(receiver) => Some(receiver),
        _ => None,
    }) {
        Some(receiver) => {
            matches!(
                owner,
                Some("consuming-transaction" | "sealed-causal-evidence")
            ) && matches!(
                receiver.kind,
                syn::ReceiverKind::Value | syn::ReceiverKind::Typed(_, _)
            )
        }
        None => {
            arguments
                .iter()
                .any(|argument| argument.consumes_transaction)
                || signature.inputs.iter().any(|input| match input {
                    syn::FnArg::Typed(argument) => {
                        argument_flow(&argument.ty, index, source, module).evidence & OWNED != 0
                    }
                    syn::FnArg::Receiver(_) => false,
                })
        }
    };
    consumes
        && signature.inputs.iter().any(|input| match input {
            syn::FnArg::Typed(argument) => borrowed_argument(&argument.ty, index, source, module),
            syn::FnArg::Receiver(_) => false,
        })
}

fn borrowed_argument(
    ty: &syn::Type,
    index: &ClassificationIndex<'_>,
    source: &str,
    module: &str,
) -> bool {
    argument_flow(ty, index, source, module).evidence & BORROWED != 0
}

fn argument_flow(
    ty: &syn::Type,
    index: &ClassificationIndex<'_>,
    source: &str,
    module: &str,
) -> Flow {
    let summaries = index
        .evidence_surfaces
        .borrowed_flows
        .get_or_init(|| close_fields(index));
    type_flow(ty, index, summaries, source, module, &BTreeMap::new())
}

pub(super) fn close_fields(index: &ClassificationIndex<'_>) -> BTreeMap<TypeIdentity, Flow> {
    let surfaces = &index.evidence_surfaces;
    let mut summaries = index
        .exact
        .iter()
        .filter(|(_, role)| **role == "sealed-causal-evidence")
        .map(|(identity, _)| {
            (
                identity.clone(),
                Flow {
                    evidence: OWNED,
                    ..Flow::default()
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    // Each owner and its finite generic parameters gains at most two bits.
    // Recursive generic wrappers cannot grow a substituted AST indefinitely.
    loop {
        let previous = summaries.clone();
        for (identity, definition) in &surfaces.definitions {
            let mut flow = previous.get(identity).cloned().unwrap_or_default();
            for alternative in &definition.alternatives {
                let parameters = alternative
                    .generics
                    .type_params()
                    .enumerate()
                    .map(|(ordinal, parameter)| (parameter.ident.to_string(), ordinal))
                    .collect();
                for ty in &alternative.fields {
                    flow.merge(type_flow(
                        ty,
                        index,
                        &previous,
                        &identity.source,
                        &identity.module,
                        &parameters,
                    ));
                }
            }
            summaries.insert(identity.clone(), flow);
        }
        if previous == summaries {
            return summaries;
        }
    }
}

pub(super) fn type_flow(
    ty: &syn::Type,
    index: &ClassificationIndex<'_>,
    summaries: &BTreeMap<TypeIdentity, Flow>,
    source: &str,
    module: &str,
    parameters: &BTreeMap<String, usize>,
) -> Flow {
    enum Frame<'a> {
        Evaluate(&'a syn::Type),
        Borrow,
        Merge(usize),
        ApplyPath(Vec<Flow>, usize),
    }
    let mut frames = vec![Frame::Evaluate(ty)];
    let mut values = Vec::<Flow>::new();
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::Evaluate(ty) => match ty {
                syn::Type::Reference(reference) => {
                    frames.push(Frame::Borrow);
                    frames.push(Frame::Evaluate(&reference.elem));
                }
                syn::Type::Ptr(pointer) => {
                    frames.push(Frame::Borrow);
                    frames.push(Frame::Evaluate(&pointer.elem));
                }
                syn::Type::Paren(inner) => frames.push(Frame::Evaluate(&inner.elem)),
                syn::Type::Group(inner) => frames.push(Frame::Evaluate(&inner.elem)),
                syn::Type::Array(inner) => frames.push(Frame::Evaluate(&inner.elem)),
                syn::Type::Slice(inner) => frames.push(Frame::Evaluate(&inner.elem)),
                syn::Type::Tuple(tuple) => {
                    frames.push(Frame::Merge(tuple.elems.len()));
                    frames.extend(tuple.elems.iter().rev().map(Frame::Evaluate));
                }
                syn::Type::Path(path) => {
                    let Some(segment) = path.path.segments.last() else {
                        values.push(Flow::default());
                        continue;
                    };
                    let name = segment.ident.to_string();
                    if path.path.segments.len() == 1
                        && let Some(ordinal) = parameters.get(&name)
                    {
                        values.push(Flow {
                            parameters: BTreeMap::from([(*ordinal, OWNED)]),
                            ..Flow::default()
                        });
                        continue;
                    }
                    let arguments = match &segment.arguments {
                        syn::PathArguments::AngleBracketed(arguments) => arguments
                            .args
                            .iter()
                            .filter_map(|argument| match argument {
                                syn::GenericArgument::Type(ty) => Some(ty),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    };
                    let candidates =
                        path_flow_candidates(path, index, summaries, source, module, &name);
                    frames.push(Frame::ApplyPath(candidates, arguments.len()));
                    frames.extend(arguments.into_iter().rev().map(Frame::Evaluate));
                }
                _ => values.push(Flow::default()),
            },
            Frame::Borrow => {
                let value = values.pop().unwrap_or_default().borrowed();
                values.push(value);
            }
            Frame::Merge(count) => {
                let start = values.len().saturating_sub(count);
                let mut flow = Flow::default();
                for value in values.drain(start..) {
                    flow.merge(value);
                }
                values.push(flow);
            }
            Frame::ApplyPath(candidates, count) => {
                let start = values.len().saturating_sub(count);
                let arguments = values.drain(start..).collect::<Vec<_>>();
                let mut flow = Flow::default();
                if candidates.is_empty() {
                    for argument in arguments {
                        flow.merge(argument);
                    }
                } else {
                    for summary in candidates {
                        flow.evidence |= summary.evidence;
                        for (ordinal, mode) in summary.parameters {
                            let actual = arguments.get(ordinal).cloned().unwrap_or(Flow {
                                evidence: BORROWED,
                                ..Flow::default()
                            });
                            if mode & OWNED != 0 {
                                flow.merge(actual.clone());
                            }
                            if mode & BORROWED != 0 {
                                flow.merge(actual.borrowed());
                            }
                        }
                    }
                }
                values.push(flow);
            }
        }
    }
    values.pop().unwrap_or_default()
}

fn path_flow_candidates(
    path: &syn::TypePath,
    index: &ClassificationIndex<'_>,
    summaries: &BTreeMap<TypeIdentity, Flow>,
    source: &str,
    module: &str,
    name: &str,
) -> Vec<Flow> {
    let mut nominal_path = path.clone();
    for segment in &mut nominal_path.path.segments {
        segment.arguments = syn::PathArguments::None;
    }
    let nominal = syn::Type::Path(nominal_path);
    let names = index
        .evidence_surfaces
        .expanded_type_names(source, module, &nominal);
    let candidates = index
        .flow_candidates(&names)
        .into_iter()
        .filter_map(|identity| summaries.get_key_value(identity))
        .collect::<Vec<_>>();
    let local = candidates
        .iter()
        .filter(|(identity, _)| {
            path.qself.is_none()
                && path.path.leading_colon.is_none()
                && path.path.segments.len() == 1
                && identity.source == source
                && identity.module == module
                && identity.name == name
        })
        .map(|(_, flow)| (*flow).clone())
        .collect::<Vec<_>>();
    if local.is_empty() {
        candidates
            .into_iter()
            .map(|(_, flow)| flow.clone())
            .collect()
    } else {
        local
    }
}

pub(super) struct TypeUse {
    source: String,
    module: String,
    ty: syn::Type,
    parameters: BTreeMap<String, usize>,
}

pub(super) fn parameter_names(generics: &syn::Generics) -> BTreeMap<String, usize> {
    generics
        .type_params()
        .enumerate()
        .map(|(ordinal, parameter)| (parameter.ident.to_string(), ordinal))
        .collect()
}

impl super::EvidenceSurfaceIndex {
    pub(super) fn record_type_uses(&mut self, source: &str, module: &str, item: &syn::Item) {
        let mut record = |ty: &syn::Type, parameters: BTreeMap<String, usize>| {
            self.type_uses.push(TypeUse {
                source: source.into(),
                module: module.into(),
                ty: ty.clone(),
                parameters,
            });
        };
        let signatures = match item {
            syn::Item::Fn(function) => vec![(&function.sig, None)],
            syn::Item::Impl(implementation) => {
                record(
                    &implementation.self_ty,
                    parameter_names(&implementation.generics),
                );
                implementation
                    .items
                    .iter()
                    .filter_map(|item| match item {
                        syn::ImplItem::Fn(method)
                            if !crate::attributes_require_test(&method.attrs) =>
                        {
                            Some((&method.sig, Some(&implementation.generics)))
                        }
                        _ => None,
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        for (signature, owner_generics) in signatures {
            let mut parameters = owner_generics.map(parameter_names).unwrap_or_default();
            for name in parameter_names(&signature.generics).into_keys() {
                let ordinal = parameters.len();
                parameters.insert(name, ordinal);
            }
            for argument in &signature.inputs {
                if let syn::FnArg::Typed(argument) = argument {
                    record(&argument.ty, parameters.clone());
                }
            }
            if let syn::ReturnType::Type(_, ty) = &signature.output {
                record(ty, parameters.clone());
            }
        }
    }
}

/// Actual nominal instantiations, not a rule that every generic parameter is
/// evidence. Transfer only finite parameter ordinals through existing field
/// summaries; never repeatedly substitute or grow recursive generic ASTs.
fn close_instantiated_parameters(
    index: &ClassificationIndex<'_>,
) -> BTreeMap<TypeIdentity, BTreeSet<usize>> {
    let summaries = index
        .evidence_surfaces
        .borrowed_flows
        .get_or_init(|| close_fields(index));
    let mut reached = index.evidence_surfaces.inferred_parameters.clone();
    for usage in &index.evidence_surfaces.type_uses {
        for (identity, ordinal, flow) in instantiation_edges(
            &usage.ty,
            index,
            summaries,
            &usage.source,
            &usage.module,
            &usage.parameters,
        ) {
            if flow.evidence != 0 {
                reached.entry(identity).or_default().insert(ordinal);
            }
        }
    }
    let mut transfers = Vec::new();
    for (owner, definition) in &index.evidence_surfaces.definitions {
        for alternative in &definition.alternatives {
            let parameters = parameter_names(&alternative.generics);
            for field in &alternative.fields {
                for (identity, ordinal, flow) in instantiation_edges(
                    field,
                    index,
                    summaries,
                    &owner.source,
                    &owner.module,
                    &parameters,
                ) {
                    transfers.push((owner, identity, ordinal, flow));
                }
            }
        }
    }
    // Canonical name/type resolution is immutable: build transfer edges once,
    // then close only the finite parameter-bit relation.
    loop {
        let previous = reached.clone();
        for (owner, identity, ordinal, flow) in &transfers {
            let supplied_evidence = previous.get(*owner).is_some_and(|actuals| {
                flow.parameters
                    .keys()
                    .any(|parameter| actuals.contains(parameter))
            });
            if flow.evidence != 0 || supplied_evidence {
                reached
                    .entry(identity.clone())
                    .or_default()
                    .insert(*ordinal);
            }
        }
        if reached == previous {
            return reached;
        }
    }
}

pub(super) fn instantiated_signature_type(
    ty: &syn::Type,
    generics: &syn::Generics,
    index: &ClassificationIndex<'_>,
    source: &str,
    module: &str,
) -> bool {
    let parameters = parameter_names(generics);
    if parameters.is_empty() {
        return false;
    }
    let summaries = index
        .evidence_surfaces
        .borrowed_flows
        .get_or_init(|| close_fields(index));
    let actuals = index
        .evidence_surfaces
        .instantiated_parameters
        .get_or_init(|| close_instantiated_parameters(index));
    instantiation_edges(ty, index, summaries, source, module, &parameters)
        .into_iter()
        .any(|(identity, ordinal, flow)| {
            !flow.parameters.is_empty()
                && actuals
                    .get(&identity)
                    .is_some_and(|arguments| arguments.contains(&ordinal))
                && summaries
                    .get(&identity)
                    .is_some_and(|summary| summary.parameters.contains_key(&ordinal))
        })
}

fn instantiation_edges(
    ty: &syn::Type,
    index: &ClassificationIndex<'_>,
    summaries: &BTreeMap<TypeIdentity, Flow>,
    source: &str,
    module: &str,
    parameters: &BTreeMap<String, usize>,
) -> Vec<(TypeIdentity, usize, Flow)> {
    struct Paths<'a>(Vec<&'a syn::TypePath>);
    impl<'a> Visit<'a> for Paths<'a> {
        fn visit_type_path(&mut self, path: &'a syn::TypePath) {
            self.0.push(path);
            syn::visit::visit_type_path(self, path);
        }
    }
    let mut paths = Paths(Vec::new());
    paths.visit_type(ty);
    let mut edges = Vec::new();
    for path in paths.0 {
        let Some(segment) = path.path.segments.last() else {
            continue;
        };
        let arguments = match &segment.arguments {
            syn::PathArguments::AngleBracketed(arguments) => arguments
                .args
                .iter()
                .filter_map(|argument| match argument {
                    syn::GenericArgument::Type(ty) => {
                        Some(type_flow(ty, index, summaries, source, module, parameters))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        for identity in instantiation_candidates(path, index, source, module) {
            let Some(definition) = index.evidence_surfaces.definitions.get(identity) else {
                continue;
            };
            for alternative in &definition.alternatives {
                let declared = parameter_names(&alternative.generics);
                let mut actuals = Vec::<Flow>::new();
                for (ordinal, parameter) in alternative.generics.type_params().enumerate() {
                    let actual = arguments.get(ordinal).cloned().or_else(|| {
                        parameter.default.as_ref().map(|default| {
                            let symbolic = type_flow(
                                &default.1,
                                index,
                                summaries,
                                &identity.source,
                                &identity.module,
                                &declared,
                            );
                            let mut flow = Flow {
                                evidence: symbolic.evidence,
                                ..Flow::default()
                            };
                            for (earlier, mode) in symbolic.parameters {
                                if let Some(actual) = actuals.get(earlier) {
                                    flow.merge(if mode & BORROWED != 0 {
                                        actual.clone().borrowed()
                                    } else {
                                        actual.clone()
                                    });
                                }
                            }
                            flow
                        })
                    });
                    let Some(actual) = actual else { break };
                    edges.push((identity.clone(), ordinal, actual.clone()));
                    actuals.push(actual);
                }
            }
        }
    }
    edges
}

pub(super) fn instantiation_candidates<'a>(
    path: &syn::TypePath,
    index: &'a ClassificationIndex<'_>,
    source: &str,
    module: &str,
) -> Vec<&'a TypeIdentity> {
    let Some(segment) = path.path.segments.last() else {
        return Vec::new();
    };
    let mut nominal = path.clone();
    for segment in &mut nominal.path.segments {
        segment.arguments = syn::PathArguments::None;
    }
    let names =
        index
            .evidence_surfaces
            .expanded_type_names(source, module, &syn::Type::Path(nominal));
    let candidates = index.flow_candidates(&names);
    let local = candidates
        .iter()
        .copied()
        .filter(|identity| {
            path.qself.is_none()
                && path.path.leading_colon.is_none()
                && path.path.segments.len() == 1
                && identity.source == source
                && identity.module == module
                && segment.ident == identity.name
        })
        .collect::<Vec<_>>();
    if local.is_empty() {
        candidates.into_iter().collect()
    } else {
        local
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BORROWED, OWNED, argument_flow, borrowed_argument, consuming_signature_reuses_evidence,
    };
    use crate::semantic_ownership::{AuthorityInput, ClassificationIndex, SemanticOwnershipRow};
    use std::collections::BTreeSet;

    #[test]
    fn cfg_alternatives_preserve_borrowed_generic_ordinals_in_any_source_order() {
        let source = "src/neutral_cfg_v81.rs";
        for cfgs in [
            ["#[cfg(feature = \"first\")]", "#[cfg(feature = \"first\")]"],
            [
                "#[cfg(feature = \"first\")]",
                "#[cfg(not(feature = \"first\"))]",
            ],
        ] {
            let alternatives = [
                format!(
                    "{} struct RenamedV92<'a, Left, Right> {{ borrow: &'a Right, marker: PhantomData<Left> }}",
                    cfgs[0]
                ),
                format!(
                    "{} struct RenamedV92<Second, First> {{ owned: Second, marker: PhantomData<First> }}",
                    cfgs[1]
                ),
            ];
            let rows = [SemanticOwnershipRow {
                source: source.into(),
                module: "deep::nested".into(),
                type_name: "SealV81".into(),
                classification: "sealed-causal-evidence".into(),
                discovery_reasons: BTreeSet::new(),
                transitive_dependencies: BTreeSet::new(),
            }];
            let query = |reverse: bool, overwrite: bool| {
                let (first, second) = if reverse {
                    (&alternatives[1], &alternatives[0])
                } else {
                    (&alternatives[0], &alternatives[1])
                };
                let syntax = syn::parse_file(&format!("mod deep {{ mod nested {{ struct SealV81 {{ private: () }} {first} {second} }} }}")).unwrap();
                let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
                index.evidence_surfaces.insert_source(source, &syntax);
                for definition in index.evidence_surfaces.definitions.values_mut() {
                    if overwrite && let Some(last) = definition.alternatives.pop() {
                        definition.alternatives = vec![last];
                    }
                }
                let signature =
                    syn::parse_str("fn consume(proof: SealV81, view: RenamedV92<'a, u8, SealV81>)")
                        .unwrap();
                consuming_signature_reuses_evidence(
                    &signature,
                    None,
                    &[],
                    &index,
                    source,
                    "deep::nested",
                )
            };
            assert!(query(false, false));
            assert!(query(true, false));
            assert!(
                !query(false, true),
                "exact overwritten-last control must hide the borrowed field"
            );
        }
    }

    #[test]
    fn indexed_and_linear_queries_preserve_duplicate_cycle_generic_flows() {
        let source = "src/neutral_v81.rs";
        let syntax = syn::parse_file(
            r#"
            mod deep { mod renamed {
                struct SealV81 { private: () }
                struct WrapperV92<T> { value: T }
                type FirstV63<'a> = SecondV63<'a>;
                type SecondV63<'a> = (FirstV63<'a>, &'a SealV81);
                struct DuplicateV74<T> { value: T }
                mod elsewhere { struct DuplicateV74<'a, T> { value: &'a T } }
                type CallbackV85 = fn();
            } }
        "#,
        )
        .unwrap();
        let rows = [SemanticOwnershipRow {
            source: source.into(),
            module: "deep::renamed".into(),
            type_name: "SealV81".into(),
            classification: "sealed-causal-evidence".into(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let query = || {
            let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
            index.evidence_surfaces.insert_source(source, &syntax);
            let flows = [
                "WrapperV92<SealV81>",
                "WrapperV92<&SealV81>",
                "FirstV63<'a>",
                "DuplicateV74<SealV81>",
                "elsewhere::DuplicateV74<'a, SealV81>",
                "UnresolvedV96<&SealV81>",
            ]
            .map(|spelling| {
                argument_flow(
                    &syn::parse_str(spelling).unwrap(),
                    &index,
                    source,
                    "deep::renamed",
                )
            });
            let callback = index.evidence_surfaces.signature_accepts_aliased_callback(
                source,
                "deep::renamed",
                &syn::parse_str("fn neutral(callback: CallbackV85)").unwrap(),
            );
            (flows, callback)
        };
        let indexed = query();
        let linear = super::super::identity_index::with_linear_reference(query);
        assert!(
            indexed == linear,
            "lookup acceleration must preserve every flow bit"
        );
        assert!(indexed.1);
        assert_eq!(indexed.0[0].evidence, OWNED);
        assert_eq!(indexed.0[1].evidence, BORROWED);
        assert_eq!(indexed.0[2].evidence, BORROWED);
        assert_eq!(indexed.0[4].evidence, OWNED | BORROWED);
    }

    #[test]
    fn qualified_borrowed_wrapper_cannot_select_local_owning_decoy() {
        let source = "src/renamed_qualified.rs";
        let module = "deep::nested";
        let syntax = syn::parse_file(
            r#"
            mod deep { mod nested {
                struct ProofV734 { private: () }
                struct ViewV734<T> { owned: T }
                mod elsewhere { struct ViewV734<'a, T> { borrowed: &'a T } }
                type AliasV734<'a> = elsewhere::ViewV734<'a, ProofV734>;
            } }
        "#,
        )
        .expect("qualified fixture parses");
        let rows = [SemanticOwnershipRow {
            source: source.into(),
            module: module.into(),
            type_name: "ProofV734".into(),
            classification: "sealed-causal-evidence".into(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
        index.evidence_surfaces.insert_source(source, &syntax);
        for spelling in [
            "elsewhere::ViewV734<'a, ProofV734>",
            "crate::deep::nested::elsewhere::ViewV734<'a, ProofV734>",
            "AliasV734<'a>",
        ] {
            let signature = syn::parse_str(&format!("fn consume(self, proof: {spelling})"))
                .expect("qualified signature parses");
            assert!(
                consuming_signature_reuses_evidence(
                    &signature,
                    Some("sealed-causal-evidence"),
                    &[],
                    &index,
                    source,
                    module
                ),
                "{spelling}"
            );
        }
        let local = syn::parse_str("ViewV734<ProofV734>").expect("local type parses");
        assert!(!borrowed_argument(&local, &index, source, module));
    }

    #[test]
    fn renamed_deep_reference_aliases_and_generic_fields_cannot_reuse_causal_evidence() {
        let source = "src/renamed.rs";
        let module = "deep::nested";
        let syntax = syn::parse_file(r#"
            mod deep { mod nested {
                struct ProofV921 { private: () }
                use self::ProofV921 as ReexportedV921;
                type AliasV921<'a> = &'a ReexportedV921;
                struct ViewV921<'a, T> { evidence: &'a T }
                struct OwnedV921<'a, T> { clock: &'a u64, evidence: T }
                struct RecursiveV921<'a, T> { next: Option<Box<RecursiveV921<'a, T>>>, evidence: &'a T }
                type WrappedV921<'a> = Option<ViewV921<'a, ProofV921>>;
            } }
        "#).expect("deep fixture parses");
        let rows = [SemanticOwnershipRow {
            source: source.into(),
            module: module.into(),
            type_name: "ProofV921".into(),
            classification: "sealed-causal-evidence".into(),
            discovery_reasons: BTreeSet::new(),
            transitive_dependencies: BTreeSet::new(),
        }];
        let mut index = ClassificationIndex::from_parts(&rows, BTreeSet::new());
        index.evidence_surfaces.insert_source(source, &syntax);
        for spelling in [
            "&ProofV921",
            "&mut ProofV921",
            "AliasV921<'a>",
            "WrappedV921<'a>",
            "ViewV921<'a, ProofV921>",
            "RecursiveV921<'a, ProofV921>",
            "Option<(u64, &ProofV921)>",
        ] {
            let ty = syn::parse_str(spelling).expect("negative type parses");
            assert!(borrowed_argument(&ty, &index, source, module), "{spelling}");
            for signature in [
                format!("fn consume(self, proof: {spelling})"),
                format!("fn consume(owner: OwnerV921, proof: {spelling})"),
            ] {
                let signature = syn::parse_str(&signature).expect("negative signature parses");
                assert!(consuming_signature_reuses_evidence(
                    &signature,
                    Some("consuming-transaction"),
                    &[AuthorityInput {
                        consumes_transaction: true,
                        external_owners: 1
                    }],
                    &index,
                    source,
                    module
                ));
            }
        }
        for spelling in [
            "ProofV921",
            "OwnedV921<'a, ProofV921>",
            "ViewV921<'a, u64>",
            "&u64",
        ] {
            let ty = syn::parse_str(spelling).expect("positive type parses");
            assert!(
                !borrowed_argument(&ty, &index, source, module),
                "{spelling}"
            );
        }
        let observation =
            syn::parse_str("fn observe(proof: &ProofV921, sink: &mut DiagnosticsV921)")
                .expect("observation parses");
        assert!(!consuming_signature_reuses_evidence(
            &observation,
            None,
            &[],
            &index,
            source,
            module
        ));
        for signature in [
            "fn transition(self, proof: AliasV921<'a>)",
            "fn transition(proof: ProofV921, other: WrappedV921<'a>)",
            "fn transition(proof: OwnedV921<'a, ProofV921>, other: &ProofV921)",
        ] {
            let signature = syn::parse_str(signature).expect("owning proof operation parses");
            assert!(consuming_signature_reuses_evidence(
                &signature,
                Some("sealed-causal-evidence"),
                &[],
                &index,
                source,
                module,
            ));
        }
        for signature in [
            "fn observe(&self, proof: &ProofV921, sink: &mut DiagnosticsV921)",
            "fn transition(proof: ProofV921, clock: &u64)",
            "fn transition(self, proof: ProofV921)",
        ] {
            let signature = syn::parse_str(signature).expect("one-way proof operation parses");
            assert!(!consuming_signature_reuses_evidence(
                &signature,
                Some("sealed-causal-evidence"),
                &[],
                &index,
                source,
                module,
            ));
        }
    }
}
