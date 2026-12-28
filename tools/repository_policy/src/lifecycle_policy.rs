use crate::RustSemanticIndex;
use crate::drop_policy::check_drop_proofs;
use crate::operation_boundaries::operation_boundary_violations;
use crate::rust_semantics::{
    nested_items, seq_cst_atomic_calls, type_identifiers, type_name, type_references_ident,
};
use crate::semantic_ownership::{
    CanonicalTypeBindings, ResolvedTypeIdentity, check_semantic_ownership,
    source_items_with_target_domains,
};
use syn::visit::Visit as _;

mod allocation;
mod allocation_names;
mod fixed_drop;
mod supervision;
pub use allocation::{
    hot_path_cross_module_allocation_violations, hot_path_direct_allocation_violations,
    indexed_hot_path_cross_module_allocation_violations, production_drop_allocation_violations,
};
pub use allocation_names::{
    allocating_call_identity, allocating_or_lazy_method, forbidden_drop_cleanup_call,
    forbidden_drop_cleanup_method, forbidden_drop_macro, intrinsically_allocating_or_lazy_method,
};
pub use fixed_drop::{
    fixed_abandonment_drop_violations, transitive_implicit_drop_cascade_violations,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StructuralAllocationSurfaceKindV1 {
    HotRoot,
    ArmedDrop,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StructuralAllocationSurfaceV1 {
    pub source: String,
    pub owner: Option<String>,
    pub callable: String,
    pub kind: StructuralAllocationSurfaceKindV1,
    pub normalized_item: String,
}

#[derive(Default)]
struct StructuralServingRootShapeV1 {
    loop_depth: usize,
    serving_anchor_in_loop: bool,
}

#[derive(Default)]
struct MutableReferenceShapeV1 {
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for MutableReferenceShapeV1 {
    fn visit_type_reference(&mut self, reference: &'ast syn::TypeReference) {
        self.found |= reference.mutability.is_some();
        syn::visit::visit_type_reference(self, reference);
    }
}

fn type_contains_mutable_reference(ty: &syn::Type) -> bool {
    let mut shape = MutableReferenceShapeV1::default();
    shape.visit_type(ty);
    shape.found
}

impl<'ast> syn::visit::Visit<'ast> for StructuralServingRootShapeV1 {
    fn visit_expr_for_loop(&mut self, expression: &'ast syn::ExprForLoop) {
        self.loop_depth += 1;
        syn::visit::visit_expr_for_loop(self, expression);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, expression: &'ast syn::ExprLoop) {
        self.loop_depth += 1;
        syn::visit::visit_expr_loop(self, expression);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, expression: &'ast syn::ExprWhile) {
        self.loop_depth += 1;
        syn::visit::visit_expr_while(self, expression);
        self.loop_depth -= 1;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if self.loop_depth != 0
            && matches!(
                call.method.to_string().as_str(),
                "begin_serving_iteration"
                    | "recv"
                    | "recv_from"
                    | "receive"
                    | "service"
                    | "service_one"
                    | "service_serving_iteration"
            )
        {
            self.serving_anchor_in_loop = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if self.loop_depth != 0
            && let syn::Expr::Path(path) = call.func.as_ref()
            && path.path.segments.last().is_some_and(|segment| {
                matches!(
                    segment.ident.to_string().as_str(),
                    "recv" | "recv_from" | "receive" | "service" | "service_one"
                )
            })
        {
            self.serving_anchor_in_loop = true;
        }
        syn::visit::visit_expr_call(self, call);
    }
}

pub fn is_structural_serving_root(signature: &syn::Signature, block: &syn::Block) -> bool {
    let owns_worker_readiness = signature.inputs.iter().any(|input| {
        let syn::FnArg::Typed(argument) = input else {
            return false;
        };
        type_references_ident(&argument.ty, "WorkerBootstrapTokenV1")
    });
    let mut shape = StructuralServingRootShapeV1::default();
    shape.visit_block(block);
    owns_worker_readiness || shape.serving_anchor_in_loop
}

pub fn discover_structural_allocation_surfaces(
    index: &RustSemanticIndex,
) -> Result<Vec<StructuralAllocationSurfaceV1>, Vec<String>> {
    fn normalized<T: quote::ToTokens>(item: &T) -> String {
        item.to_token_stream().to_string()
    }

    fn declaration_identity(
        bindings: &CanonicalTypeBindings,
        source: &str,
        module: &str,
        name: &str,
    ) -> Option<ResolvedTypeIdentity> {
        bindings.identities().find(|identity| {
            identity.source() == source && identity.module() == module && identity.name() == name
        })
    }

    fn display_source(source: &str, module: &str) -> String {
        if module == "<root>" {
            source.to_owned()
        } else {
            format!("{source}::{module}")
        }
    }

    let bindings = CanonicalTypeBindings::new(index);
    let mut sensitive_drop_owners = std::collections::BTreeMap::<_, Vec<_>>::new();
    let mut bound_activation_owners = std::collections::BTreeMap::<_, Vec<_>>::new();
    let mut startup_spawn_owners = std::collections::BTreeMap::<_, Vec<_>>::new();
    let mut declaration_domains = std::collections::BTreeMap::<_, Vec<_>>::new();
    let mut errors = Vec::new();

    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, _, item) in source_items_with_target_domains(source) {
            let target_mask = domain.possible;
            let (name, attrs, fields) = match item {
                syn::Item::Struct(item) => (
                    item.ident.to_string(),
                    item.attrs.as_slice(),
                    item.fields
                        .iter()
                        .map(|field| &field.ty)
                        .collect::<Vec<_>>(),
                ),
                syn::Item::Enum(item) => (
                    item.ident.to_string(),
                    item.attrs.as_slice(),
                    item.variants
                        .iter()
                        .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                        .collect::<Vec<_>>(),
                ),
                _ => continue,
            };
            declaration_domains
                .entry((source_name.clone(), module.clone(), name.clone()))
                .or_default()
                .push(target_mask);
            let Some(identity) = declaration_identity(&bindings, &source_name, &module, &name)
            else {
                errors.push(format!(
                    "{source_name}:{module}:{name}: declaration has no exact canonical type identity"
                ));
                continue;
            };
            let manual_resource = fields.iter().any(|field| {
                type_identifiers(field).iter().any(|identifier| {
                    matches!(
                        identifier.as_str(),
                        "Arc"
                            | "Box"
                            | "ManuallyDrop"
                            | "OwnedFd"
                            | "OwnedHandle"
                            | "Socket"
                            | "String"
                            | "UdpSocket"
                            | "Vec"
                            | "Weak"
                    )
                })
            });
            let classifications = semantic_classifications(item);
            let obligation = attrs.iter().any(|attr| attr.path().is_ident("must_use"))
                || classifications.iter().any(|classification| {
                    matches!(
                        classification.as_str(),
                        "consuming-transaction"
                            | "lifecycle-finality-owner"
                            | "manual-resource-owner"
                            | "packet-finality-owner"
                    )
                });
            if manual_resource || obligation {
                sensitive_drop_owners
                    .entry(identity.clone())
                    .or_default()
                    .push(target_mask);
            }
            if let syn::Item::Struct(owner) = item {
                let retained_manual_owners = owner
                    .fields
                    .iter()
                    .filter(|field| type_references_ident(&field.ty, "ManuallyDrop"))
                    .count();
                let retains_borrowed_mutation_authority = owner
                    .fields
                    .iter()
                    .any(|field| type_contains_mutable_reference(&field.ty));
                if classifications.contains("consuming-transaction")
                    && retained_manual_owners >= 2
                    && retains_borrowed_mutation_authority
                {
                    bound_activation_owners
                        .entry(identity.clone())
                        .or_default()
                        .push(target_mask);
                }
                if owner
                    .fields
                    .iter()
                    .any(|field| type_references_ident(&field.ty, "SupervisedTaskV1"))
                {
                    startup_spawn_owners
                        .entry(identity)
                        .or_default()
                        .push(target_mask);
                }
            }
        }
    }
    for ((source, module, name), domains) in declaration_domains {
        let overlaps = domains.iter().enumerate().any(|(index, left)| {
            domains[index + 1..]
                .iter()
                .any(|right| left.overlaps(*right))
        });
        if overlaps {
            errors.push(format!(
                "{source}:{module}:{name}: cfg-overlapping or duplicate declarations share one canonical identity"
            ));
        }
    }

    let mut discovered = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, domain, cfg_requirements, item) in source_items_with_target_domains(source) {
            let target_mask = domain.possible;
            let module_source = display_source(&source_name, &module);
            match item {
                syn::Item::Fn(function) if !crate::attributes_require_test(&function.attrs) => {
                    if is_structural_serving_root(&function.sig, &function.block) {
                        discovered.push(StructuralAllocationSurfaceV1 {
                            source: module_source.clone(),
                            owner: None,
                            callable: function.sig.ident.to_string(),
                            kind: StructuralAllocationSurfaceKindV1::HotRoot,
                            normalized_item: normalized(function),
                        });
                    }
                }
                syn::Item::Impl(implementation)
                    if !crate::attributes_require_test(&implementation.attrs) =>
                {
                    let owner = type_name(&implementation.self_ty);
                    let exact_owner = bindings.resolve_declaration_in_context(
                        &source_name,
                        &module,
                        &implementation.self_ty,
                        target_mask,
                        Some(&cfg_requirements),
                    );
                    let is_drop = implementation.trait_.as_ref().is_some_and(|(path, _)| {
                        path.segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Drop")
                    });
                    if is_drop && let Err(reason) = &exact_owner {
                        errors.push(format!(
                                "{source_name}:{module}: Drop owner {} is unresolved or ambiguous in the canonical type graph: {reason}",
                                owner.as_deref().unwrap_or("<unknown>"),
                            ));
                    }
                    let exact_owner = exact_owner.ok();
                    for member in &implementation.items {
                        let syn::ImplItem::Fn(method) = member else {
                            continue;
                        };
                        if crate::attributes_require_test(&method.attrs) {
                            continue;
                        }
                        let consumes_bound_activation = exact_owner.as_ref().is_some_and(|owner| {
                                bound_activation_owners.get(owner).is_some_and(|domains| {
                                    domains.iter().any(|domain| domain.overlaps(target_mask))
                                }) && !startup_spawn_owners.get(owner).is_some_and(|domains| {
                                    domains.iter().any(|domain| domain.overlaps(target_mask))
                                })
                            }) && !matches!(method.vis, syn::Visibility::Inherited)
                                && method.sig.inputs.len() == 1
                                && method.sig.inputs.first().is_some_and(|argument| {
                                    matches!(argument, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value))
                                });
                        if is_structural_serving_root(&method.sig, &method.block)
                            || consumes_bound_activation
                        {
                            discovered.push(StructuralAllocationSurfaceV1 {
                                source: module_source.clone(),
                                owner: owner.clone(),
                                callable: method.sig.ident.to_string(),
                                kind: StructuralAllocationSurfaceKindV1::HotRoot,
                                normalized_item: normalized(method),
                            });
                        }
                        if is_drop
                            && exact_owner.as_ref().is_some_and(|owner| {
                                sensitive_drop_owners.get(owner).is_some_and(|domains| {
                                    domains.iter().any(|domain| domain.overlaps(target_mask))
                                })
                            })
                        {
                            discovered.push(StructuralAllocationSurfaceV1 {
                                source: module_source.clone(),
                                owner: owner.clone(),
                                callable: method.sig.ident.to_string(),
                                kind: StructuralAllocationSurfaceKindV1::ArmedDrop,
                                normalized_item: normalized(method),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    discovered.sort();
    discovered.dedup();
    if errors.is_empty() {
        Ok(discovered)
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

/// Structurally discovers every production thread-builder spawn and the panic
/// terminal guards installed in the same callable. This query is shared by
/// repository checks and renamed/deep fixtures; callers never maintain spawn
/// owner or source-path inventories.
pub fn collect_supervised_thread_boundaries(
    items: &[syn::Item],
    boundaries: &mut Vec<(usize, usize)>,
) {
    #[derive(Clone, Default)]
    struct ThreadImports {
        loom_modules: std::collections::BTreeSet<String>,
        loom_builders: std::collections::BTreeSet<String>,
        production_modules: std::collections::BTreeSet<String>,
        production_builders: std::collections::BTreeSet<String>,
    }

    impl ThreadImports {
        fn extend_from_items(&mut self, items: &[syn::Item]) {
            for item in items {
                let syn::Item::Use(item) = item else {
                    continue;
                };
                let mut pending = vec![(&item.tree, Vec::<String>::new())];
                while let Some((tree, prefix)) = pending.pop() {
                    match tree {
                        syn::UseTree::Path(path) => {
                            let mut nested = prefix;
                            nested.push(path.ident.to_string());
                            pending.push((&path.tree, nested));
                        }
                        syn::UseTree::Name(name) => {
                            self.classify_import(&prefix, &name.ident.to_string(), None);
                        }
                        syn::UseTree::Rename(rename) => self.classify_import(
                            &prefix,
                            &rename.ident.to_string(),
                            Some(rename.rename.to_string()),
                        ),
                        syn::UseTree::Group(group) => {
                            pending.extend(group.items.iter().map(|item| (item, prefix.clone())))
                        }
                        syn::UseTree::Glob(_) => {}
                    }
                }
            }
        }

        fn classify_import(&mut self, prefix: &[String], source: &str, alias: Option<String>) {
            let bound = alias.unwrap_or_else(|| source.to_owned());
            let (modules, builders) = match prefix.first().map(String::as_str) {
                Some("loom") => (&mut self.loom_modules, &mut self.loom_builders),
                Some("std") => (&mut self.production_modules, &mut self.production_builders),
                _ => return,
            };
            if (prefix == ["loom"] || prefix == ["std"]) && source == "thread" {
                modules.insert(bound);
            } else if (prefix == ["loom", "thread"] || prefix == ["std", "thread"])
                && source == "Builder"
            {
                builders.insert(bound);
            } else if (prefix == ["loom", "thread"] || prefix == ["std", "thread"])
                && source == "self"
            {
                modules.insert("thread".to_owned());
            }
        }
    }

    fn thread_builder_receiver(expression: &syn::Expr, imports: &ThreadImports) -> bool {
        let mut current = expression;
        loop {
            match current {
                syn::Expr::MethodCall(call) => current = &call.receiver,
                syn::Expr::Paren(paren) => current = &paren.expr,
                syn::Expr::Reference(reference) => current = &reference.expr,
                syn::Expr::Call(call) => {
                    let syn::Expr::Path(path) = call.func.as_ref() else {
                        return false;
                    };
                    let segments = path
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect::<Vec<_>>();
                    return segments == ["std", "thread", "Builder", "new"]
                        || (segments.len() == 3
                            && segments[1..] == ["Builder", "new"]
                            && imports.production_modules.contains(&segments[0]))
                        || (segments.len() == 2
                            && segments[1] == "new"
                            && imports.production_builders.contains(&segments[0]));
                }
                _ => return false,
            }
        }
    }

    #[derive(Default)]
    struct BoundaryShape {
        thread_spawns: usize,
        panic_terminal_guards: usize,
        imports: ThreadImports,
    }

    impl<'ast> syn::visit::Visit<'ast> for BoundaryShape {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "spawn" && thread_builder_receiver(&call.receiver, &self.imports) {
                self.thread_spawns += 1;
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref() {
                let segments = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>();
                if segments.ends_with(&["PanicTerminalGuardV1".to_owned(), "new".to_owned()]) {
                    self.panic_terminal_guards += 1;
                }
            }
            syn::visit::visit_expr_call(self, call);
        }
    }

    fn inspect(
        attrs: &[syn::Attribute],
        block: &syn::Block,
        imports: &ThreadImports,
        boundaries: &mut Vec<(usize, usize)>,
    ) {
        if crate::attributes_require_test(attrs) {
            return;
        }
        let mut shape = BoundaryShape {
            imports: imports.clone(),
            ..BoundaryShape::default()
        };
        shape.visit_block(block);
        if shape.thread_spawns != 0 {
            boundaries.push((shape.thread_spawns, shape.panic_terminal_guards));
        }
    }

    let mut root_imports = ThreadImports::default();
    root_imports.extend_from_items(items);
    let mut pending_modules = vec![(items, root_imports)];
    while let Some((module_items, imports)) = pending_modules.pop() {
        for item in module_items {
            match item {
                syn::Item::Fn(function) => {
                    inspect(&function.attrs, &function.block, &imports, boundaries)
                }
                syn::Item::Impl(implementation)
                    if !crate::attributes_require_test(&implementation.attrs) =>
                {
                    for member in &implementation.items {
                        if let syn::ImplItem::Fn(function) = member {
                            inspect(&function.attrs, &function.block, &imports, boundaries);
                        }
                    }
                }
                syn::Item::Mod(module) if !crate::attributes_require_test(&module.attrs) => {
                    if let Some((_, nested)) = &module.content {
                        let mut nested_imports = imports.clone();
                        nested_imports.extend_from_items(nested);
                        pending_modules.push((nested, nested_imports));
                    }
                }
                _ => {}
            }
        }
    }
}

fn semantic_classifications(item: &syn::Item) -> std::collections::BTreeSet<String> {
    let attrs = match item {
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        _ => return std::collections::BTreeSet::new(),
    };
    attrs
        .iter()
        .filter(|attribute| attribute.path().is_ident("doc"))
        .filter_map(|attribute| match &attribute.meta {
            syn::Meta::NameValue(value) => match &value.value {
                syn::Expr::Lit(literal) => match &literal.lit {
                    syn::Lit::Str(value) => Some(value.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .filter_map(|value| {
            value
                .trim()
                .strip_prefix("pkthere-semantic-classification|")
                .map(str::to_owned)
        })
        .collect()
}

#[must_use]
pub fn packet_finality_surface_violation(
    is_packet_finality_owner: bool,
    signature: &syn::Signature,
) -> bool {
    if !is_packet_finality_owner {
        return false;
    }
    let consuming = signature.inputs.first().is_some_and(
        |input| matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value)),
    );
    let takes_external_mutable_authority = signature.inputs.iter().any(|input| {
        let syn::FnArg::Typed(argument) = input else {
            return false;
        };
        matches!(argument.ty.as_ref(), syn::Type::Reference(reference) if reference.mutability.is_some())
    });
    let returns_separable_owner = match &signature.output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, output) => match output.as_ref() {
            syn::Type::Tuple(tuple) => !tuple.elems.is_empty(),
            syn::Type::Path(path) => {
                let Some(terminal) = path.path.segments.last() else {
                    return true;
                };
                if terminal.ident != "Result" {
                    true
                } else {
                    let syn::PathArguments::AngleBracketed(arguments) = &terminal.arguments else {
                        return true;
                    };
                    !matches!(arguments.args.first(), Some(syn::GenericArgument::Type(syn::Type::Tuple(tuple))) if tuple.elems.is_empty())
                }
            }
            _ => true,
        },
    };
    (takes_external_mutable_authority && !consuming) || (consuming && returns_separable_owner)
}

#[must_use]
pub fn structurally_packet_finality_owners(
    syntax: &syn::File,
) -> std::collections::BTreeSet<String> {
    nested_items(syntax)
        .into_iter()
        .filter_map(|item| {
            let name = match item {
                syn::Item::Struct(item) => item.ident.to_string(),
                syn::Item::Enum(item) => item.ident.to_string(),
                syn::Item::Type(item) => item.ident.to_string(),
                _ => return None,
            };
            semantic_classifications(item)
                .contains("packet-finality-owner")
                .then_some(name)
        })
        .collect()
}

#[must_use]
pub fn packet_finality_surface_violations_in_sources(
    sources: &[(String, syn::File)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (source, syntax) in sources {
        let owners = structurally_packet_finality_owners(syntax);
        for item in nested_items(syntax) {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            let Some(owner) = type_name(&implementation.self_ty) else {
                continue;
            };
            if !owners.contains(&owner) {
                continue;
            }
            for member in &implementation.items {
                let syn::ImplItem::Fn(method) = member else {
                    continue;
                };
                if packet_finality_surface_violation(true, &method.sig) {
                    violations.push(format!(
                        "{source}::{owner}::{} fragments packet/buffer/stats finality",
                        method.sig.ident
                    ));
                }
            }
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

#[must_use]
pub fn packet_finality_surface_violations(index: &RustSemanticIndex) -> Vec<String> {
    let sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax().clone(),
            )
        })
        .collect::<Vec<_>>();
    packet_finality_surface_violations_in_sources(&sources)
}

#[must_use]
pub fn cross_thread_lane_packet_violations_in_sources(
    sources: &[(String, syn::File)],
) -> Vec<String> {
    let mut definitions = std::collections::BTreeMap::<
        String,
        (String, std::collections::BTreeSet<String>, bool),
    >::new();
    let mut lane_roots = Vec::<(String, String)>::new();
    for (source, syntax) in sources {
        for item in nested_items(syntax) {
            let (name, fields) = match item {
                syn::Item::Struct(item) => (
                    item.ident.to_string(),
                    item.fields
                        .iter()
                        .map(|field| &field.ty)
                        .collect::<Vec<_>>(),
                ),
                syn::Item::Enum(item) => (
                    item.ident.to_string(),
                    item.variants
                        .iter()
                        .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                        .collect::<Vec<_>>(),
                ),
                syn::Item::Type(item) => (item.ident.to_string(), vec![item.ty.as_ref()]),
                _ => continue,
            };
            let dependencies = fields
                .iter()
                .flat_map(|field| type_identifiers(field))
                .collect::<std::collections::BTreeSet<_>>();
            for field in fields {
                let identifiers = type_identifiers(field);
                if identifiers.iter().any(|identifier| {
                    matches!(
                        identifier.as_str(),
                        "DeferredSpscProducerV1" | "DeferredSpscConsumerV1"
                    )
                }) {
                    lane_roots.extend(
                        identifiers
                            .into_iter()
                            .filter(|identifier| {
                                !matches!(
                                    identifier.as_str(),
                                    "DeferredSpscProducerV1" | "DeferredSpscConsumerV1"
                                )
                            })
                            .map(|identifier| (source.clone(), identifier)),
                    );
                }
            }
            let packet_affine = semantic_classifications(item).iter().any(|class| {
                matches!(
                    class.as_str(),
                    "packet-finality-owner" | "lifecycle-finality-owner"
                )
            });
            definitions.insert(name, (source.clone(), dependencies, packet_affine));
        }
    }

    let mut violations = Vec::new();
    for (lane_source, root) in lane_roots {
        let mut pending = vec![root.clone()];
        let mut visited = std::collections::BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            if definitions
                .get(&current)
                .is_some_and(|(_, _, packet_affine)| *packet_affine)
            {
                violations.push(format!(
                    "{lane_source}: cross-thread lane message {root} reaches packet/buffer/stats owner {current}"
                ));
                break;
            }
            if let Some((_, dependencies, _)) = definitions.get(&current) {
                pending.extend(dependencies.iter().cloned());
            }
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

#[must_use]
pub fn cross_thread_lane_packet_violations(index: &RustSemanticIndex) -> Vec<String> {
    let sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax().clone(),
            )
        })
        .collect::<Vec<_>>();
    cross_thread_lane_packet_violations_in_sources(&sources)
}

/// Checks abandonment, serving, and lifecycle API predicates against the one
/// parse-once production index. Test adapters must not rediscover or reparse
/// repository sources.
pub fn check_abandonment(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    check_drop_proofs(index)
}

pub fn check_serving_boundaries(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let mut violations = operation_boundary_violations(index);
    violations.extend(allocation::indexed_serving_and_drop_allocation_violations(
        index,
    ));
    violations.sort();
    violations.dedup();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

pub fn check_lifecycle_surfaces(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    if let Err(errors) = check_semantic_ownership(index) {
        violations.extend(errors);
    }
    violations.extend(operation_boundary_violations(index));
    violations.extend(seq_cst_violations(index));
    violations.extend(cross_thread_lane_packet_violations(index));
    violations.extend(packet_finality_surface_violations(index));
    violations.extend(supervision::violations(index));
    violations.sort();
    violations.dedup();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn seq_cst_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    for source in index.sources() {
        let mut controls = ShouldPanicControls::default();
        controls.visit_file(source.syntax());
        violations.extend(
            seq_cst_atomic_calls(source.syntax())
                .into_iter()
                .filter(|call| {
                    source.is_production() || !controls.functions.contains(&call.function)
                })
                .map(|call| {
                    format!(
                        "{}::{} uses {} with Ordering::SeqCst outside an exact should_panic negative control",
                        source.relative().display(),
                        call.function,
                        call.operation
                    )
                }),
        );
    }
    violations
}

#[derive(Default)]
struct ShouldPanicControls {
    functions: std::collections::BTreeSet<String>,
}

impl<'ast> syn::visit::Visit<'ast> for ShouldPanicControls {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let is_test = function
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("test"));
        let should_panic = function
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("should_panic"));
        if is_test && should_panic {
            self.functions.insert(function.sig.ident.to_string());
        }
        syn::visit::visit_item_fn(self, function);
    }
}

#[cfg(test)]
pub(crate) mod structural_query_tests {
    use super::{
        StructuralAllocationSurfaceKindV1, collect_supervised_thread_boundaries,
        cross_thread_lane_packet_violations_in_sources, discover_structural_allocation_surfaces,
        supervision,
    };
    use crate::RustSemanticIndex;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[must_use]
    pub(crate) struct CanonicalFixture {
        root: PathBuf,
        pub(crate) index: RustSemanticIndex,
    }

    impl Drop for CanonicalFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).expect("retire canonical fixture repository");
        }
    }

    pub(crate) fn canonical_fixture(files: &[(&str, &str)]) -> CanonicalFixture {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "allocation-surface-canonical-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).expect("exclusively claim canonical fixture repository");
        for (relative, text) in files {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().expect("fixture file has parent"))
                .expect("create fixture parent");
            std::fs::write(path, text).expect("write canonical fixture source");
        }
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&root)
                .status()
                .expect("generate fixture lockfile")
                .success()
        );
        for arguments in [
            &["init", "--quiet"][..],
            &["add", "--all"][..],
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ][..],
        ] {
            assert!(
                Command::new("git")
                    .args(arguments)
                    .current_dir(&root)
                    .status()
                    .expect("run fixture git command")
                    .success()
            );
        }
        let index = crate::load(Path::new(&root)).expect("load canonical fixture graph");
        CanonicalFixture { root, index }
    }

    #[test]
    fn relocated_drop_owner_resolves_exactly_without_foreign_basename_credit() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='allocation-surface-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[path=\"../deep/owner.rs\"] pub mod owner; #[path=\"../deep/retirement.rs\"] mod retirement; mod foreign { #[must_use] struct SameNameV181; }",
            ),
            (
                "deep/owner.rs",
                "#[must_use] pub struct RelocatedOwnerV181 { retained: Vec<u8> } pub struct SameNameV181 { scalar: u8 } #[doc=\"pkthere-semantic-classification|consuming-transaction\"] pub struct RelocatedActivationV181<'a> { coordinator: &'a mut u8, first: std::mem::ManuallyDrop<Vec<u8>>, second: std::mem::ManuallyDrop<Box<u8>> }",
            ),
            (
                "deep/retirement.rs",
                "use crate::owner::{RelocatedActivationV181 as RenamedActivationV181, RelocatedOwnerV181 as RenamedRetirementV181, SameNameV181}; impl Drop for RenamedRetirementV181 { fn drop(&mut self) {} } impl Drop for SameNameV181 { fn drop(&mut self) {} } impl RenamedActivationV181<'_> { pub(crate) fn commit_v181(self) {} }",
            ),
        ]);
        let surfaces = discover_structural_allocation_surfaces(&fixture.index)
            .expect("exact relocated allocation surfaces");
        let drops = surfaces
            .iter()
            .filter(|surface| surface.kind == StructuralAllocationSurfaceKindV1::ArmedDrop)
            .collect::<Vec<_>>();
        assert_eq!(drops.len(), 1, "{drops:?}");
        assert_eq!(drops[0].owner.as_deref(), Some("RenamedRetirementV181"));
        assert!(surfaces.iter().any(|surface| {
            surface.kind == StructuralAllocationSurfaceKindV1::HotRoot
                && surface.owner.as_deref() == Some("RenamedActivationV181")
                && surface.callable == "commit_v181"
        }));
    }

    #[test]
    fn cfg_alternatives_cannot_collapse_into_one_allocation_owner_identity() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='allocation-cfg-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[cfg(target_os=\"linux\")] #[must_use] struct AmbiguousV193 { retained: Vec<u8> } #[cfg(target_os=\"linux\")] #[must_use] struct AmbiguousV193 { retained: Box<u8> } #[cfg(target_os=\"linux\")] impl Drop for AmbiguousV193 { fn drop(&mut self) {} }",
            ),
        ]);
        let errors = discover_structural_allocation_surfaces(&fixture.index)
            .expect_err("cfg alternatives need a cfg-bound exact identity");
        assert!(
            errors
                .iter()
                .any(|error| error.contains("cfg-overlapping or duplicate declarations")),
            "{errors:?}"
        );
    }

    #[test]
    fn cfg_disjoint_allocation_owner_alternatives_remain_separate_domains() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='allocation-cfg-disjoint-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[cfg(target_os=\"linux\")] mod platform { #[must_use] struct DomainOwnerV199 { retained: Vec<u8> } impl Drop for DomainOwnerV199 { fn drop(&mut self) {} } } #[cfg(target_os=\"windows\")] mod platform { #[must_use] struct DomainOwnerV199 { retained: Box<u8> } impl Drop for DomainOwnerV199 { fn drop(&mut self) {} } }",
            ),
        ]);
        let surfaces = discover_structural_allocation_surfaces(&fixture.index)
            .expect("disjoint cfg domains do not conflict");
        assert_eq!(
            surfaces
                .iter()
                .filter(|surface| surface.kind == StructuralAllocationSurfaceKindV1::ArmedDrop)
                .count(),
            1,
            "normalized equivalent domain surfaces deduplicate"
        );
    }

    #[test]
    fn identical_inherited_feature_conditions_bind_nominal_drop_without_enabling_features() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='allocation-feature-fixture'\nversion='0.0.0'\nedition='2024'\n[features]\nouter=[]\ninner=[]\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[cfg(feature=\"outer\")] #[path=\"../renamed/deep/owner.rs\"] mod dormant;",
            ),
            (
                "renamed/deep/owner.rs",
                r#"
                mod nested {
                    #[must_use] struct InheritedV211 { retained: Vec<u8> }
                    impl Drop for InheritedV211 { fn drop(&mut self) {} }
                    #[cfg(feature="inner")] #[must_use] struct LocalV212<'a> { retained: &'a mut u8 }
                    #[cfg(feature="inner")] impl Drop for LocalV212<'_> { fn drop(&mut self) {} }
                }
            "#,
            ),
        ]);
        let surfaces = discover_structural_allocation_surfaces(&fixture.index)
            .expect("same inherited and item conditions imply nominal declaration presence");
        assert_eq!(
            surfaces
                .iter()
                .filter(|surface| { surface.kind == StructuralAllocationSurfaceKindV1::ArmedDrop })
                .count(),
            2
        );
    }

    #[test]
    fn unmatched_feature_conditions_cannot_fabricate_drop_declaration_coverage() {
        for declaration in [
            "#[cfg(feature=\"first\")] #[must_use] struct DisjointV213;",
            "#[cfg(feature=\"first\")] #[must_use] struct DisjointV213; #[cfg(not(feature=\"first\"))] #[must_use] struct DisjointV213;",
        ] {
            let source = format!(
                "mod deep {{ {declaration} #[cfg(feature=\"second\")] impl Drop for DisjointV213 {{ fn drop(&mut self) {{}} }} }}"
            );
            let fixture = canonical_fixture(&[
                (
                    "Cargo.toml",
                    "[package]\nname='allocation-feature-negative'\nversion='0.0.0'\nedition='2024'\n[features]\nfirst=[]\nsecond=[]\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
                ),
                ("src/lib.rs", &source),
            ]);
            let errors = discover_structural_allocation_surfaces(&fixture.index)
                .expect_err("different or conflicting unresolved predicates remain errors");
            assert!(
                errors
                    .iter()
                    .any(|error| error.contains("Drop owner DisjointV213")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn deep_renamed_thread_spawn_requires_its_lexical_panic_guard() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer_v83 {
                mod renamed_inner_v83 {
                    fn launch_v83() {
                        std::thread::Builder::new().spawn(|| {}).unwrap();
                    }
                }
            }
            "#,
        )
        .expect("deep renamed supervised thread fixture");
        let mut boundaries = Vec::new();
        collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);
        assert_eq!(boundaries, vec![(1, 0)]);
    }

    #[test]
    fn deep_renamed_thread_guard_after_fallible_initialization_is_rejected() {
        let syntax = syn::parse_file(
            r#"
            use std::thread as renamed_thread_v93;
            mod renamed_outer_v93 {
                mod renamed_inner_v93 {
                    fn launch_v93() {
                        renamed_thread_v93::Builder::new().spawn(|| {
                            fallible_role_initialization_v93().unwrap();
                            let _guard = PanicTerminalGuardV1::new();
                        }).unwrap();
                    }
                }
            }
            "#,
        )
        .expect("deep renamed late-guard fixture");
        let violations = supervision::violations_in_sources(&[(
            "src/renamed/deep/late_guard.rs".to_owned(),
            syntax,
        )]);
        assert_eq!(violations.len(), 1, "{violations:?}");
    }

    #[test]
    fn guard_outside_renamed_spawn_closure_does_not_authorize_thread() {
        let syntax = syn::parse_file(
            r#"
            fn launch_v97() {
                let _guard = PanicTerminalGuardV1::new();
                std::thread::Builder::new().spawn(|| role_v97()).unwrap();
            }
            "#,
        )
        .expect("outside-guard fixture");
        let violations = supervision::violations_in_sources(&[(
            "src/renamed/outside_guard.rs".to_owned(),
            syntax,
        )]);
        assert_eq!(violations.len(), 1, "{violations:?}");
    }

    #[test]
    fn exact_first_statement_guard_authorizes_renamed_spawn() {
        let syntax = syn::parse_file(
            r#"
            fn launch_v101() {
                std::thread::Builder::new().spawn(|| {
                    let _guard = PanicTerminalGuardV1::new();
                    role_v101();
                }).unwrap();
            }
            "#,
        )
        .expect("first-guard fixture");
        assert!(
            supervision::violations_in_sources(&[(
                "src/renamed/first_guard.rs".to_owned(),
                syntax,
            )])
            .is_empty()
        );
    }

    #[test]
    fn deep_renamed_lane_cannot_hide_packet_finality_owner() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer_v84 {
                #[doc = "pkthere-semantic-classification|packet-finality-owner"]
                struct RenamedPacketV84 { bytes: OpaqueV84 }
                struct RenamedEnvelopeV84 { packet: RenamedPacketV84 }
                struct RenamedLaneV84 {
                    lane: DeferredSpscProducerV1<RenamedEnvelopeV84, 2>,
                }
            }
            "#,
        )
        .expect("deep renamed packet lane fixture");
        let violations = cross_thread_lane_packet_violations_in_sources(&[(
            "src/renamed/deep/lane.rs".to_owned(),
            syntax,
        )]);
        assert_eq!(violations.len(), 1, "{violations:?}");
    }
}
