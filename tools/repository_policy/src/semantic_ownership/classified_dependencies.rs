use super::ast_inventory::{source_items_with_target_domains, type_definition};
use super::{CanonicalTypeBindings, TypeIdentity};
use crate::RustSemanticIndex;
use crate::function_logic::{TargetMask, cfg_target_domain};
use crate::rust_semantics::semantic_classifications;
use quote::ToTokens;
use std::collections::BTreeMap;

#[derive(Clone)]
struct TypedDeclaration {
    source: String,
    module: String,
    domain: TargetMask,
    parameters: BTreeMap<String, usize>,
    fields: Vec<(syn::Type, TargetMask)>,
}

#[derive(Clone, Copy)]
struct RoleDomain {
    guaranteed: TargetMask,
    possible: TargetMask,
}

impl Default for RoleDomain {
    fn default() -> Self {
        Self {
            guaranteed: TargetMask::from_bits(0),
            possible: TargetMask::from_bits(0),
        }
    }
}

fn type_parameter_dependencies(
    ty: &syn::Type,
    parameters: &BTreeMap<String, usize>,
    summaries: &BTreeMap<TypeIdentity, BTreeMap<usize, TargetMask>>,
    bindings: &CanonicalTypeBindings,
    source: &str,
    module: &str,
) -> BTreeMap<usize, TargetMask> {
    let mut result = BTreeMap::<usize, TargetMask>::new();
    let mut pending = vec![(ty, TargetMask::all())];
    while let Some((ty, domain)) = pending.pop() {
        match ty {
            syn::Type::Reference(_) | syn::Type::Ptr(_) | syn::Type::FnPtr(_) => {}
            syn::Type::Array(array) => pending.push((&array.elem, domain)),
            syn::Type::Slice(slice) => pending.push((&slice.elem, domain)),
            syn::Type::Tuple(tuple) => {
                pending.extend(tuple.elems.iter().map(|element| (element, domain)));
            }
            syn::Type::Paren(paren) => pending.push((&paren.elem, domain)),
            syn::Type::Group(group) => pending.push((&group.elem, domain)),
            syn::Type::Path(path) if path.qself.is_none() => {
                if path.path.segments.len() == 1
                    && matches!(path.path.segments[0].arguments, syn::PathArguments::None)
                    && let Some(ordinal) = parameters.get(&path.path.segments[0].ident.to_string())
                {
                    result
                        .entry(*ordinal)
                        .and_modify(|prior| *prior = prior.union(domain))
                        .or_insert(domain);
                    continue;
                }
                let mut nominal = path.path.clone();
                let arguments = path
                    .path
                    .segments
                    .last()
                    .and_then(|segment| match &segment.arguments {
                        syn::PathArguments::AngleBracketed(arguments) => Some(
                            arguments
                                .args
                                .iter()
                                .filter_map(|argument| match argument {
                                    syn::GenericArgument::Type(ty) => Some(ty),
                                    _ => None,
                                })
                                .collect::<Vec<_>>(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default();
                for segment in &mut nominal.segments {
                    segment.arguments = syn::PathArguments::None;
                }
                let Ok(resolved) = bindings.resolve(source, module, &nominal) else {
                    continue;
                };
                if resolved.len() != 1 {
                    continue;
                }
                let dependency = TypeIdentity {
                    source: resolved.first().expect("one owner").source().to_owned(),
                    module: resolved.first().expect("one owner").module().to_owned(),
                    name: resolved.first().expect("one owner").name().to_owned(),
                };
                for (ordinal, owned_domain) in summaries.get(&dependency).into_iter().flatten() {
                    if let Some(argument) = arguments.get(*ordinal) {
                        pending.push((argument, domain.intersect(*owned_domain)));
                    }
                }
            }
            _ => {}
        }
    }
    result
}

fn concrete_type_dependencies(
    ty: &syn::Type,
    parameters: &BTreeMap<String, usize>,
    summaries: &BTreeMap<TypeIdentity, BTreeMap<usize, TargetMask>>,
    bindings: &CanonicalTypeBindings,
    source: &str,
    module: &str,
    initial_domain: TargetMask,
) -> Vec<(TypeIdentity, TargetMask)> {
    let mut result = Vec::new();
    let mut pending = vec![(ty, initial_domain)];
    while let Some((ty, domain)) = pending.pop() {
        match ty {
            syn::Type::Reference(_) | syn::Type::Ptr(_) | syn::Type::FnPtr(_) => {}
            syn::Type::Array(array) => pending.push((&array.elem, domain)),
            syn::Type::Slice(slice) => pending.push((&slice.elem, domain)),
            syn::Type::Tuple(tuple) => {
                pending.extend(tuple.elems.iter().map(|element| (element, domain)));
            }
            syn::Type::Paren(paren) => pending.push((&paren.elem, domain)),
            syn::Type::Group(group) => pending.push((&group.elem, domain)),
            syn::Type::Path(path) if path.qself.is_none() => {
                if path.path.segments.len() == 1
                    && matches!(path.path.segments[0].arguments, syn::PathArguments::None)
                    && parameters.contains_key(&path.path.segments[0].ident.to_string())
                {
                    continue;
                }
                let mut nominal = path.path.clone();
                let arguments = path
                    .path
                    .segments
                    .last()
                    .and_then(|segment| match &segment.arguments {
                        syn::PathArguments::AngleBracketed(arguments) => Some(
                            arguments
                                .args
                                .iter()
                                .filter_map(|argument| match argument {
                                    syn::GenericArgument::Type(ty) => Some(ty),
                                    _ => None,
                                })
                                .collect::<Vec<_>>(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default();
                for segment in &mut nominal.segments {
                    segment.arguments = syn::PathArguments::None;
                }
                let Ok(resolved) = bindings.resolve(source, module, &nominal) else {
                    continue;
                };
                if resolved.len() != 1 {
                    continue;
                }
                let owner = resolved.first().expect("one owner");
                let dependency = TypeIdentity {
                    source: owner.source().to_owned(),
                    module: owner.module().to_owned(),
                    name: owner.name().to_owned(),
                };
                result.push((dependency.clone(), domain));
                for (ordinal, owned_domain) in summaries.get(&dependency).into_iter().flatten() {
                    if let Some(argument) = arguments.get(*ordinal) {
                        pending.push((argument, domain.intersect(*owned_domain)));
                    }
                }
            }
            _ => {}
        }
    }
    result
}

/// Prove a transitive production type dependency using canonical
/// source/module identities and the shared cfg target domain. Type aliases are
/// traversed as edges; they never become basename-based evidence.
pub fn classified_type_transitively_depends_on(
    index: &RustSemanticIndex,
    owner_classification: &str,
    target_classification: &str,
) -> Result<bool, Vec<String>> {
    struct Node {
        guaranteed: TargetMask,
        possible: TargetMask,
        declarations: Vec<TargetMask>,
        typed_declarations: Vec<TypedDeclaration>,
        edges: Vec<(TypeIdentity, TargetMask)>,
        unresolved: Vec<String>,
    }

    impl Default for Node {
        fn default() -> Self {
            Self {
                guaranteed: TargetMask::from_bits(0),
                possible: TargetMask::from_bits(0),
                declarations: Vec::new(),
                typed_declarations: Vec::new(),
                edges: Vec::new(),
                unresolved: Vec::new(),
            }
        }
    }

    struct TypePaths<'syntax>(Vec<&'syntax syn::Path>);
    impl<'syntax> syn::visit::Visit<'syntax> for TypePaths<'syntax> {
        fn visit_type_path(&mut self, path: &'syntax syn::TypePath) {
            if path.qself.is_none() {
                self.0.push(&path.path);
            }
        }
    }

    let bindings = CanonicalTypeBindings::new(index);
    let mut nodes = BTreeMap::<TypeIdentity, Node>::new();
    let mut owners = BTreeMap::<TypeIdentity, RoleDomain>::new();
    let mut targets = BTreeMap::<TypeIdentity, RoleDomain>::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, _requirements, item) in source_items_with_target_domains(source) {
            let Some(definition) = type_definition(item) else {
                continue;
            };
            let identity = TypeIdentity {
                source: source_name.clone(),
                module: module.clone(),
                name: definition.name,
            };
            let classifications = semantic_classifications(definition.attrs);
            if classifications.contains(owner_classification) {
                let role = owners.entry(identity.clone()).or_default();
                role.guaranteed = role.guaranteed.union(domain.guaranteed);
                role.possible = role.possible.union(domain.possible);
            }
            if classifications.contains(target_classification) {
                let role = targets.entry(identity.clone()).or_default();
                role.guaranteed = role.guaranteed.union(domain.guaranteed);
                role.possible = role.possible.union(domain.possible);
            }
            let node = nodes.entry(identity.clone()).or_default();
            if node
                .declarations
                .iter()
                .any(|prior| prior.overlaps(domain.possible))
            {
                node.unresolved.push(format!(
                    "{}::{}::{} has cfg-overlapping declarations",
                    identity.source, identity.module, identity.name
                ));
            }
            node.declarations.push(domain.possible);
            node.guaranteed = node.guaranteed.union(domain.guaranteed);
            node.possible = node.possible.union(domain.possible);
            let parameter_names = definition
                .generics
                .type_params()
                .enumerate()
                .map(|(ordinal, parameter)| (parameter.ident.to_string(), ordinal))
                .collect::<BTreeMap<_, _>>();
            let typed_domains = match item {
                syn::Item::Struct(item) => item
                    .fields
                    .iter()
                    .map(|field| (&field.ty, domain.intersect(cfg_target_domain(&field.attrs))))
                    .map(|(ty, domain)| (ty.clone(), domain))
                    .collect::<Vec<_>>(),
                syn::Item::Enum(item) => item
                    .variants
                    .iter()
                    .flat_map(|variant| {
                        let variant_domain = domain.intersect(cfg_target_domain(&variant.attrs));
                        variant.fields.iter().map(move |field| {
                            (
                                &field.ty,
                                variant_domain.intersect(cfg_target_domain(&field.attrs)),
                            )
                        })
                    })
                    .map(|(ty, domain)| (ty.clone(), domain))
                    .collect(),
                syn::Item::Union(item) => item
                    .fields
                    .named
                    .iter()
                    .map(|field| (&field.ty, domain.intersect(cfg_target_domain(&field.attrs))))
                    .map(|(ty, domain)| (ty.clone(), domain))
                    .collect(),
                syn::Item::Type(item) => vec![(item.ty.as_ref().clone(), domain)],
                _ => Vec::new(),
            };
            node.typed_declarations.push(TypedDeclaration {
                source: source_name.clone(),
                module: module.clone(),
                domain: domain.guaranteed,
                parameters: parameter_names.clone(),
                fields: typed_domains
                    .iter()
                    .map(|(ty, domain)| (ty.clone(), domain.guaranteed))
                    .collect(),
            });
            for (ty, edge_domain) in &typed_domains {
                if edge_domain.guaranteed != edge_domain.possible {
                    node.unresolved.push(format!(
                        "{}::{}::{} has an unresolved cfg-dependent field",
                        identity.source, identity.module, identity.name
                    ));
                }
                let mut paths = TypePaths(Vec::new());
                syn::visit::Visit::visit_type(&mut paths, ty);
                for path in paths.0 {
                    let mut nominal = path.clone();
                    for segment in &mut nominal.segments {
                        segment.arguments = syn::PathArguments::None;
                    }
                    if nominal.segments.len() == 1
                        && parameter_names.contains_key(&nominal.segments[0].ident.to_string())
                    {
                        continue;
                    }
                    match bindings.resolve(&source_name, &module, &nominal) {
                        Ok(resolved) if resolved.len() == 1 => {
                            let dependency = resolved
                                .into_iter()
                                .next()
                                .expect("one canonical type dependency")
                                .0;
                            if dependency != identity {
                                node.edges.push((dependency, edge_domain.guaranteed));
                            }
                        }
                        Ok(resolved) if resolved.is_empty() => {}
                        Ok(_) => node.unresolved.push(format!(
                            "{}::{}::{} has an ambiguous type dependency `{}`",
                            identity.source,
                            identity.module,
                            identity.name,
                            nominal.to_token_stream()
                        )),
                        Err(reason) => node.unresolved.push(format!(
                            "{}::{}::{} has an unresolved type dependency `{}`: {reason}",
                            identity.source,
                            identity.module,
                            identity.name,
                            nominal.to_token_stream()
                        )),
                    }
                }
            }
        }
    }
    let mut parameter_summaries = nodes
        .keys()
        .cloned()
        .map(|identity| (identity, BTreeMap::<usize, TargetMask>::new()))
        .collect::<BTreeMap<_, _>>();
    loop {
        let previous = parameter_summaries.clone();
        for (identity, node) in &nodes {
            let mut summary = BTreeMap::<usize, TargetMask>::new();
            for declaration in &node.typed_declarations {
                for (field, field_domain) in &declaration.fields {
                    for (ordinal, flow_domain) in type_parameter_dependencies(
                        field,
                        &declaration.parameters,
                        &previous,
                        &bindings,
                        &declaration.source,
                        &declaration.module,
                    ) {
                        let domain = declaration
                            .domain
                            .intersect(*field_domain)
                            .intersect(flow_domain);
                        summary
                            .entry(ordinal)
                            .and_modify(|prior| *prior = prior.union(domain))
                            .or_insert(domain);
                    }
                }
            }
            parameter_summaries.insert(identity.clone(), summary);
        }
        if previous == parameter_summaries {
            break;
        }
    }
    for node in nodes.values_mut() {
        let declarations = node.typed_declarations.clone();
        for declaration in &declarations {
            for (field, field_domain) in &declaration.fields {
                node.edges.extend(concrete_type_dependencies(
                    field,
                    &declaration.parameters,
                    &parameter_summaries,
                    &bindings,
                    &declaration.source,
                    &declaration.module,
                    declaration.domain.intersect(*field_domain),
                ));
            }
        }
    }

    let mut errors = Vec::new();
    if owners.len() != 1 {
        errors.push(format!(
            "semantic role {owner_classification} resolves to {} canonical production types",
            owners.len()
        ));
    }
    if targets.is_empty() {
        errors.push(format!(
            "semantic role {target_classification} resolves to no canonical production type"
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let (owner, owner_role) = owners.into_iter().next().expect("one classified owner");
    if owner_role.guaranteed != owner_role.possible {
        return Err(vec![format!(
            "semantic role {owner_classification} lacks guaranteed cfg coverage"
        )]);
    }
    let Some(owner_node) = nodes.get(&owner) else {
        return Err(vec![
            "classified owner has no canonical declaration".to_owned(),
        ]);
    };
    if owner_node.guaranteed != owner_node.possible {
        return Err(vec![format!(
            "{}::{}::{} lacks guaranteed cfg coverage for its possible target domain",
            owner.source, owner.module, owner.name
        )]);
    }
    let required = owner_role.guaranteed;
    let mut reached_targets = TargetMask::from_bits(0);
    let mut reached = BTreeMap::<TypeIdentity, TargetMask>::from([(owner, required)]);
    let mut pending = reached.keys().cloned().collect::<Vec<_>>();
    while let Some(current) = pending.pop() {
        let current_domain = reached[&current];
        if let Some(target_role) = targets.get(&current) {
            if current_domain.overlaps(target_role.possible)
                && current_domain.intersect(target_role.guaranteed) != current_domain
            {
                errors.push(format!(
                    "semantic role {target_classification} lacks guaranteed cfg coverage for {}::{}::{}",
                    current.source, current.module, current.name
                ));
            }
            reached_targets =
                reached_targets.union(current_domain.intersect(target_role.guaranteed));
            continue;
        }
        let Some(node) = nodes.get(&current) else {
            continue;
        };
        if !node.unresolved.is_empty() {
            errors.extend(node.unresolved.iter().cloned());
        }
        if node.guaranteed != node.possible && current_domain.overlaps(node.possible) {
            errors.push(format!(
                "{}::{}::{} has unresolved cfg-dependent type shape",
                current.source, current.module, current.name
            ));
        }
        for (dependency, edge_domain) in &node.edges {
            let edge_reach = current_domain.intersect(*edge_domain);
            let dependency_node = nodes.get(dependency);
            let dependency_possible =
                dependency_node.map_or(TargetMask::from_bits(0), |node| node.possible);
            let dependency_domain =
                dependency_node.map_or(TargetMask::from_bits(0), |node| node.guaranteed);
            if edge_reach.overlaps(dependency_possible)
                && edge_reach.intersect(dependency_domain) != edge_reach
            {
                errors.push(format!(
                    "{}::{}::{} has unresolved cfg-dependent declaration coverage",
                    dependency.source, dependency.module, dependency.name
                ));
            }
            let domain = edge_reach.intersect(dependency_domain);
            if !domain.overlaps(TargetMask::all()) {
                continue;
            }
            let prior = reached
                .get(dependency)
                .copied()
                .unwrap_or(TargetMask::from_bits(0));
            let next = prior.union(domain);
            if next != prior {
                reached.insert(dependency.clone(), next);
                pending.push(dependency.clone());
            }
        }
    }
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(reached_targets == required)
    } else {
        Err(errors)
    }
}
