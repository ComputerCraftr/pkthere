use super::{
    allocating_call_identity, allocating_or_lazy_method, forbidden_drop_cleanup_call,
    forbidden_drop_cleanup_method, forbidden_drop_macro, intrinsically_allocating_or_lazy_method,
    is_structural_serving_root,
};
use crate::RustSemanticIndex;
use crate::rust_semantics::{attrs_are_test_context, collect_pattern_identifiers, type_name};
use crate::semantic_ownership::{CanonicalTypeBindings, ResolvedTypeShapeV1};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CallableKey {
    source: String,
    owner: Option<String>,
    name: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Target {
    Free(String, String),
    Owned(String, String),
}

struct Calls<'types> {
    allocations: Vec<String>,
    targets: BTreeSet<Target>,
    owner: Option<String>,
    source: String,
    drop_mode: bool,
    bindings: BTreeMap<String, String>,
    type_fields: &'types BTreeMap<String, BTreeMap<String, String>>,
    project_types: &'types BTreeSet<String>,
    free_returns: &'types BTreeMap<String, BTreeSet<String>>,
    owned_returns: &'types BTreeMap<(String, String), String>,
    preallocated_wake_bindings: BTreeSet<String>,
    preallocated_wake_fields: &'types BTreeSet<(String, String, String, String)>,
    preallocated_wake_statics: &'types BTreeSet<(String, String, String)>,
}

struct Callable<'syntax> {
    block: &'syntax syn::Block,
    structural_root: bool,
    drop_root: bool,
    bindings: BTreeMap<String, String>,
    return_owner: Option<String>,
}

fn direct_type_name(ty: &syn::Type) -> Option<String> {
    let mut current = ty;
    loop {
        match current {
            syn::Type::Reference(reference) => current = &reference.elem,
            syn::Type::Paren(paren) => current = &paren.elem,
            syn::Type::Group(group) => current = &group.elem,
            syn::Type::Path(path) => {
                return path
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string());
            }
            _ => return None,
        }
    }
}

fn signature_bindings(signature: &syn::Signature) -> BTreeMap<String, String> {
    signature
        .inputs
        .iter()
        .filter_map(|input| {
            let syn::FnArg::Typed(argument) = input else {
                return None;
            };
            let syn::Pat::Ident(binding) = argument.pat.as_ref() else {
                return None;
            };
            direct_type_name(&argument.ty).map(|owner| (binding.ident.to_string(), owner))
        })
        .collect()
}

fn signature_return_owner(
    signature: &syn::Signature,
    current_owner: Option<&str>,
) -> Option<String> {
    let syn::ReturnType::Type(_, output) = &signature.output else {
        return None;
    };
    let owner = direct_type_name(output)?;
    if owner == "Self" {
        current_owner.map(str::to_owned)
    } else {
        Some(owner)
    }
}

fn receiver_owner(
    expression: &syn::Expr,
    current_owner: Option<&str>,
    bindings: &BTreeMap<String, String>,
    type_fields: &BTreeMap<String, BTreeMap<String, String>>,
) -> Option<String> {
    let mut current = expression;
    let mut fields = Vec::new();
    let mut owner = loop {
        match current {
            syn::Expr::Path(path) if path.path.is_ident("self") => {
                break current_owner.map(str::to_owned);
            }
            syn::Expr::Path(path) => {
                break path
                    .path
                    .get_ident()
                    .and_then(|ident| bindings.get(&ident.to_string()).cloned());
            }
            syn::Expr::Field(field) => {
                let syn::Member::Named(member) = &field.member else {
                    return None;
                };
                fields.push(member.to_string());
                current = &field.base;
            }
            syn::Expr::Reference(reference) => current = &reference.expr,
            syn::Expr::Paren(paren) => current = &paren.expr,
            syn::Expr::Group(group) => current = &group.expr,
            _ => return None,
        }
    }?;
    for field in fields.into_iter().rev() {
        owner = type_fields
            .get(&owner)
            .and_then(|owned_fields| owned_fields.get(&field))
            .cloned()?;
    }
    Some(owner)
}

fn unique_free_return(
    name: &str,
    free_returns: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    let returns = free_returns.get(name)?;
    (returns.len() == 1).then(|| returns.first().expect("one return owner").clone())
}

fn expression_owner(
    expression: &syn::Expr,
    current_owner: Option<&str>,
    bindings: &BTreeMap<String, String>,
    type_fields: &BTreeMap<String, BTreeMap<String, String>>,
    free_returns: &BTreeMap<String, BTreeSet<String>>,
    owned_returns: &BTreeMap<(String, String), String>,
) -> Option<String> {
    let mut current = expression;
    let mut methods = Vec::new();
    loop {
        match current {
            syn::Expr::Reference(reference) => current = &reference.expr,
            syn::Expr::Paren(paren) => current = &paren.expr,
            syn::Expr::Group(group) => current = &group.expr,
            syn::Expr::MethodCall(call) => {
                methods.push(call.method.to_string());
                current = &call.receiver;
            }
            _ => break,
        }
    }
    let mut owner = match current {
        syn::Expr::Struct(structure) => structure
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        syn::Expr::Call(call) => {
            let syn::Expr::Path(path) = call.func.as_ref() else {
                return None;
            };
            let segments = path.path.segments.iter().collect::<Vec<_>>();
            let name = segments.last()?.ident.to_string();
            if let Some(owner) = segments.iter().rev().nth(1) {
                let owner = if owner.ident == "Self" {
                    current_owner?.to_owned()
                } else {
                    owner.ident.to_string()
                };
                owned_returns
                    .get(&(owner.clone(), name))
                    .cloned()
                    .or(Some(owner))
            } else {
                unique_free_return(&name, free_returns)
            }
        }
        _ => receiver_owner(current, current_owner, bindings, type_fields),
    }?;
    for method in methods.into_iter().rev() {
        owner = owned_returns.get(&(owner, method)).cloned()?;
    }
    Some(owner)
}

impl Calls<'_> {
    fn invalidate_pattern(&mut self, pattern: &syn::Pat) {
        let mut names = BTreeSet::new();
        collect_pattern_identifiers(pattern, &mut names);
        for name in names {
            self.bindings.remove(&name);
            self.preallocated_wake_bindings.remove(&name);
        }
    }
}

impl<'ast> Visit<'ast> for Calls<'_> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let bindings = self.bindings.clone();
        let wakes = self.preallocated_wake_bindings.clone();
        syn::visit::visit_block(self, block);
        self.bindings = bindings;
        self.preallocated_wake_bindings = wakes;
    }

    fn visit_expr_if(&mut self, expression: &'ast syn::ExprIf) {
        let wake_binding = match expression.cond.as_ref() {
            syn::Expr::Let(guarded) => {
                let binding = match guarded.pat.as_ref() {
                    syn::Pat::TupleStruct(tuple)
                        if tuple
                            .path
                            .segments
                            .last()
                            .is_some_and(|part| part.ident == "Some") =>
                    {
                        tuple.elems.first().and_then(|pattern| match pattern {
                            syn::Pat::Ident(binding) => Some(binding.ident.to_string()),
                            _ => None,
                        })
                    }
                    _ => None,
                };
                let preallocated = match guarded.expr.as_ref() {
                    syn::Expr::MethodCall(call) if call.args.is_empty() => {
                        match call.receiver.as_ref() {
                            syn::Expr::Field(field) => match (field.base.as_ref(), &field.member) {
                                (syn::Expr::Path(base), syn::Member::Named(member)) => {
                                    base.path.is_ident("self")
                                        && self.owner.as_ref().is_some_and(|owner| {
                                            self.preallocated_wake_fields.contains(&(
                                                self.source.clone(),
                                                owner.clone(),
                                                member.to_string(),
                                                call.method.to_string(),
                                            ))
                                        })
                                }
                                _ => false,
                            },
                            syn::Expr::Path(path) => path.path.get_ident().is_some_and(|binding| {
                                self.preallocated_wake_statics.contains(&(
                                    self.source.clone(),
                                    binding.to_string(),
                                    call.method.to_string(),
                                ))
                            }),
                            _ => false,
                        }
                    }
                    _ => false,
                };
                preallocated.then_some(binding).flatten()
            }
            _ => None,
        };
        let bindings = self.bindings.clone();
        let wakes = self.preallocated_wake_bindings.clone();
        self.visit_expr(&expression.cond);
        if let Some(binding) = wake_binding {
            self.preallocated_wake_bindings.insert(binding);
        }
        self.visit_block(&expression.then_branch);
        self.bindings = bindings;
        self.preallocated_wake_bindings = wakes;
        if let Some((_, alternative)) = &expression.else_branch {
            self.visit_expr(alternative);
        }
    }

    fn visit_expr_let(&mut self, expression: &'ast syn::ExprLet) {
        syn::visit::visit_expr_let(self, expression);
        self.invalidate_pattern(&expression.pat);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        let bindings = self.bindings.clone();
        let wakes = self.preallocated_wake_bindings.clone();
        self.invalidate_pattern(&arm.pat);
        syn::visit::visit_arm(self, arm);
        self.bindings = bindings;
        self.preallocated_wake_bindings = wakes;
    }

    fn visit_expr_for_loop(&mut self, expression: &'ast syn::ExprForLoop) {
        self.visit_expr(&expression.expr);
        let bindings = self.bindings.clone();
        let wakes = self.preallocated_wake_bindings.clone();
        self.invalidate_pattern(&expression.pat);
        self.visit_block(&expression.body);
        self.bindings = bindings;
        self.preallocated_wake_bindings = wakes;
    }

    fn visit_expr_closure(&mut self, expression: &'ast syn::ExprClosure) {
        let bindings = self.bindings.clone();
        let wakes = self.preallocated_wake_bindings.clone();
        for input in &expression.inputs {
            self.invalidate_pattern(input);
        }
        syn::visit::visit_expr_closure(self, expression);
        self.bindings = bindings;
        self.preallocated_wake_bindings = wakes;
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let (binding, explicit_owner) = match &local.pat {
            syn::Pat::Ident(binding) => (Some(binding.ident.to_string()), None),
            syn::Pat::Type(typed) => {
                let binding = match typed.pat.as_ref() {
                    syn::Pat::Ident(binding) => Some(binding.ident.to_string()),
                    _ => None,
                };
                (binding, direct_type_name(&typed.ty))
            }
            _ => (None, None),
        };
        let owner = local.init.as_ref().and_then(|initializer| {
            explicit_owner.or_else(|| {
                expression_owner(
                    &initializer.expr,
                    self.owner.as_deref(),
                    &self.bindings,
                    self.type_fields,
                    self.free_returns,
                    self.owned_returns,
                )
            })
        });
        // A let binding is not in scope in its own initializer. Afterwards,
        // every pattern name shadows prior evidence, including destructuring
        // forms whose value/owner propagation this query does not model.
        syn::visit::visit_local(self, local);
        self.invalidate_pattern(&local.pat);
        if let (Some(binding), Some(owner)) = (binding, owner) {
            self.bindings.insert(binding, owner);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if attrs_are_test_context(&call.attrs) {
            return;
        }
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            if let Some(allocation) = allocating_call_identity(&path.path) {
                self.allocations.push(allocation);
            } else if let Some(name) = segments.last() {
                if self.drop_mode && segments.iter().any(|segment| segment == "libc") {
                    self.allocations
                        .push(format!("unsafe/FFI syscall {}", segments.join("::")));
                }
                if self.drop_mode && forbidden_drop_cleanup_call(name) {
                    self.allocations.push(format!("rich cleanup call {name}"));
                }
                if segments.len() == 1 {
                    self.targets
                        .insert(Target::Free(self.source.clone(), name.clone()));
                }
                if let Some(owner) = segments.iter().rev().nth(1) {
                    let owner = if owner == "Self" {
                        self.owner.as_ref().unwrap_or(owner)
                    } else {
                        owner
                    };
                    self.targets
                        .insert(Target::Owned(owner.clone(), name.clone()));
                }
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if attrs_are_test_context(&call.attrs) {
            return;
        }
        let name = call.method.to_string();
        let concrete_receiver = receiver_owner(
            &call.receiver,
            self.owner.as_deref(),
            &self.bindings,
            self.type_fields,
        );
        let known_allocating_container = concrete_receiver.as_deref().is_some_and(|owner| {
            matches!(
                owner,
                "BinaryHeap"
                    | "BTreeMap"
                    | "BTreeSet"
                    | "CString"
                    | "HashMap"
                    | "HashSet"
                    | "OsString"
                    | "PathBuf"
                    | "String"
                    | "Vec"
                    | "VecDeque"
            )
        });
        if intrinsically_allocating_or_lazy_method(name.as_str())
            || (allocating_or_lazy_method(name.as_str())
                && known_allocating_container
                && !concrete_receiver
                    .as_ref()
                    .is_some_and(|owner| self.project_types.contains(owner)))
        {
            self.allocations.push(name.clone());
        }
        // A project-owned receiver is resolved into the indexed implementation
        // below, so its body—not a caller-chosen method spelling—is the
        // cleanup authority. External and unresolved receivers remain
        // fail-closed (for example Condvar::notify_* and lock guards).
        let resolved_project_receiver = concrete_receiver
            .as_ref()
            .is_some_and(|owner| self.project_types.contains(owner));
        let fixed_preallocated_thread_wake = name == "unpark"
            && matches!(&*call.receiver, syn::Expr::Path(path)
            if path.path.get_ident().is_some_and(|binding| {
                self.preallocated_wake_bindings.contains(&binding.to_string())
            }));
        if self.drop_mode
            && forbidden_drop_cleanup_method(name.as_str())
            && !resolved_project_receiver
            && !fixed_preallocated_thread_wake
        {
            self.allocations.push(format!("rich cleanup method {name}"));
        }
        if let Some(owner) = concrete_receiver {
            self.targets.insert(Target::Owned(owner, name));
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        if let Some(name) = item
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            && (matches!(name.as_str(), "format" | "vec")
                || (self.drop_mode && forbidden_drop_macro(name.as_str())))
        {
            self.allocations.push(format!("{name}!"));
        }
        syn::visit::visit_macro(self, item);
    }
}

fn exact_once_lock_thread(shape: &ResolvedTypeShapeV1) -> bool {
    shape.is_exact_external("std::sync::OnceLock")
        && shape.arguments().len() == 1
        && shape.arguments()[0].is_exact_external("std::thread::Thread")
}

fn exact_get_delegation(method: &syn::ImplItemFn, field: &str) -> bool {
    if method.sig.ident != "get"
        || method.sig.asyncness.is_some()
        || matches!(method.sig.safety, syn::Safety::Unsafe(_))
        || method.sig.abi.is_some()
        || !method.sig.generics.params.is_empty()
        || method.sig.inputs.len() != 1
        || method.block.stmts.len() != 1
    {
        return false;
    }
    let Some(syn::FnArg::Receiver(receiver)) = method.sig.inputs.first() else {
        return false;
    };
    if !matches!(receiver.kind, syn::ReceiverKind::Reference(_, _, None)) {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::MethodCall(call), None) = &method.block.stmts[0] else {
        return false;
    };
    if call.method != "get" || !call.args.is_empty() {
        return false;
    }
    matches!(call.receiver.as_ref(), syn::Expr::Field(access)
        if matches!(access.base.as_ref(), syn::Expr::Path(base) if base.path.is_ident("self"))
            && matches!(&access.member, syn::Member::Named(member) if member == field))
}

fn exact_thread_wrapper(
    index: &RustSemanticIndex,
    bindings: &CanonicalTypeBindings,
    shape: &ResolvedTypeShapeV1,
) -> bool {
    let Some(identity) = shape.unique_owner() else {
        return false;
    };
    let Ok(fields) = bindings.field_names(shape) else {
        return false;
    };
    let Some(source) = index
        .sources()
        .iter()
        .find(|source| source.relative().to_string_lossy() == identity.source())
    else {
        return false;
    };
    let items = crate::semantic_ownership::nested_items_with_modules(source.syntax());
    fields.into_iter().any(|field| {
        let Ok(inner) = bindings.resolve_field(shape, &field) else {
            return false;
        };
        if !exact_once_lock_thread(&inner) {
            return false;
        }
        let applicable_getters = items
            .iter()
            .filter_map(|(module, item)| {
                let syn::Item::Impl(implementation) = item else {
                    return None;
                };
                (module == identity.module()
                    && bindings.inherent_impl_matches_shape(
                        identity.source(),
                        module,
                        implementation,
                        shape,
                    ))
                .then_some(implementation)
            })
            .flat_map(|implementation| {
                implementation
                    .items
                    .iter()
                    .filter_map(move |item| match item {
                        syn::ImplItem::Fn(method) if method.sig.ident == "get" => {
                            Some((implementation, method))
                        }
                        _ => None,
                    })
            })
            .collect::<Vec<_>>();
        applicable_getters.len() == 1
            && exact_get_delegation(applicable_getters[0].1, &field)
            && bindings.inherent_method_returns_option_shared_ref_to(
                identity.source(),
                identity.module(),
                applicable_getters[0].0,
                applicable_getters[0].1,
                shape,
                inner.arguments().first().expect("exact OnceLock argument"),
            )
    })
}

#[must_use = "resolved wake fields must be checked against the measured owner"]
struct PreallocatedWakeFieldsV1 {
    owners: BTreeSet<(String, String, String, String)>,
    statics: BTreeSet<(String, String, String)>,
}

fn exact_wake_projection(
    index: &RustSemanticIndex,
    bindings: &CanonicalTypeBindings,
    shape: &ResolvedTypeShapeV1,
) -> Option<&'static str> {
    if exact_once_lock_thread(shape) || exact_thread_wrapper(index, bindings, shape) {
        return Some("get");
    }
    if !shape.is_exact_external("std::option::Option") || shape.arguments().len() != 1 {
        return None;
    }
    let retained = &shape.arguments()[0];
    if !(retained.is_exact_external("std::mem::ManuallyDrop")
        || retained.is_exact_external("core::mem::ManuallyDrop"))
        || retained.arguments().len() != 1
    {
        return None;
    }
    let thread = &retained.arguments()[0];
    (thread.is_exact_external("std::thread::Thread") && thread.arguments().is_empty())
        .then_some("as_deref")
}

fn indexed_preallocated_wake_fields(index: &RustSemanticIndex) -> PreallocatedWakeFieldsV1 {
    let bindings = CanonicalTypeBindings::new(index);
    let mut result = BTreeSet::new();
    let mut statics = BTreeSet::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let source_name = source.relative().to_string_lossy().into_owned();
        for (module, item) in crate::semantic_ownership::nested_items_with_modules(source.syntax())
        {
            if let syn::Item::Static(item) = item {
                if let Some(projection) = bindings
                    .resolve_shape(&source_name, &module, &item.ty)
                    .ok()
                    .and_then(|shape| exact_wake_projection(index, &bindings, &shape))
                {
                    let callable_source = if module == "<root>" {
                        source_name.clone()
                    } else {
                        format!("{source_name}::{module}")
                    };
                    statics.insert((
                        callable_source,
                        item.ident.to_string(),
                        projection.to_owned(),
                    ));
                }
                continue;
            }
            let syn::Item::Struct(owner) = item else {
                continue;
            };
            for field in &owner.fields {
                let Some(field_name) = &field.ident else {
                    continue;
                };
                let Ok(shape) = bindings.resolve_shape(&source_name, &module, &field.ty) else {
                    continue;
                };
                if let Some(projection) = exact_wake_projection(index, &bindings, &shape) {
                    let callable_source = if module == "<root>" {
                        source_name.clone()
                    } else {
                        format!("{source_name}::{module}")
                    };
                    result.insert((
                        callable_source,
                        owner.ident.to_string(),
                        field_name.to_string(),
                        projection.to_owned(),
                    ));
                }
            }
        }
    }
    PreallocatedWakeFieldsV1 {
        owners: result,
        statics,
    }
}

fn collect_callables<'syntax>(
    source: &str,
    items: &'syntax [syn::Item],
    callables: &mut BTreeMap<CallableKey, Callable<'syntax>>,
) {
    let mut pending_modules = vec![(source.to_owned(), items)];
    while let Some((module_source, module_items)) = pending_modules.pop() {
        for item in module_items {
            match item {
                syn::Item::Fn(function) if !attrs_are_test_context(&function.attrs) => {
                    callables.insert(
                        CallableKey {
                            source: module_source.clone(),
                            owner: None,
                            name: function.sig.ident.to_string(),
                        },
                        Callable {
                            block: &function.block,
                            structural_root: is_structural_serving_root(
                                &function.sig,
                                &function.block,
                            ),
                            drop_root: false,
                            bindings: signature_bindings(&function.sig),
                            return_owner: signature_return_owner(&function.sig, None),
                        },
                    );
                }
                syn::Item::Impl(implementation)
                    if !attrs_are_test_context(&implementation.attrs) =>
                {
                    let owner = type_name(&implementation.self_ty);
                    let drop_root = implementation.trait_.as_ref().is_some_and(|(path, _)| {
                        path.segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Drop")
                    });
                    for item in &implementation.items {
                        if let syn::ImplItem::Fn(method) = item
                            && !attrs_are_test_context(&method.attrs)
                        {
                            callables.insert(
                                CallableKey {
                                    source: module_source.clone(),
                                    owner: owner.clone(),
                                    name: method.sig.ident.to_string(),
                                },
                                Callable {
                                    block: &method.block,
                                    structural_root: is_structural_serving_root(
                                        &method.sig,
                                        &method.block,
                                    ),
                                    drop_root,
                                    bindings: signature_bindings(&method.sig),
                                    return_owner: signature_return_owner(
                                        &method.sig,
                                        owner.as_deref(),
                                    ),
                                },
                            );
                        }
                    }
                }
                syn::Item::Mod(module) if !attrs_are_test_context(&module.attrs) => {
                    if let Some((_, nested)) = &module.content {
                        pending_modules
                            .push((format!("{module_source}::{}", module.ident), nested));
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn hot_path_cross_module_allocation_violations(
    sources: &[(String, syn::File)],
    hot_functions: &BTreeSet<&str>,
) -> Vec<String> {
    let sources = sources
        .iter()
        .map(|(source, syntax)| (source.clone(), syntax))
        .collect::<Vec<_>>();
    hot_path_cross_module_allocation_violations_with_wakes(
        &sources,
        &[hot_functions],
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
}

pub fn indexed_hot_path_cross_module_allocation_violations(
    index: &RustSemanticIndex,
    hot_functions: &BTreeSet<&str>,
) -> Vec<String> {
    indexed_allocation_violations_for_roots(index, &[hot_functions])
}

pub(super) fn indexed_serving_and_drop_allocation_violations(
    index: &RustSemanticIndex,
) -> Vec<String> {
    indexed_allocation_violations_for_roots(index, &[&BTreeSet::new(), &BTreeSet::from(["<Drop>"])])
}

fn indexed_allocation_violations_for_roots(
    index: &RustSemanticIndex,
    root_sets: &[&BTreeSet<&str>],
) -> Vec<String> {
    let sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax(),
            )
        })
        .collect::<Vec<_>>();
    let wakes = indexed_preallocated_wake_fields(index);
    hot_path_cross_module_allocation_violations_with_wakes(
        &sources,
        root_sets,
        &wakes.owners,
        &wakes.statics,
    )
}

fn hot_path_cross_module_allocation_violations_with_wakes(
    sources: &[(String, &syn::File)],
    root_sets: &[&BTreeSet<&str>],
    preallocated_wake_fields: &BTreeSet<(String, String, String, String)>,
    preallocated_wake_statics: &BTreeSet<(String, String, String)>,
) -> Vec<String> {
    let mut callables = BTreeMap::<CallableKey, Callable<'_>>::new();
    let mut type_fields = BTreeMap::<String, BTreeMap<String, String>>::new();
    for (source, syntax) in sources {
        collect_callables(source, &syntax.items, &mut callables);
        for item in &syntax.items {
            let syn::Item::Struct(owner) = item else {
                continue;
            };
            type_fields.insert(
                owner.ident.to_string(),
                owner
                    .fields
                    .iter()
                    .filter_map(|field| {
                        Some((
                            field.ident.as_ref()?.to_string(),
                            direct_type_name(&field.ty)?,
                        ))
                    })
                    .collect(),
            );
        }
    }
    let project_types = callables
        .keys()
        .filter_map(|callable| callable.owner.clone())
        .chain(type_fields.keys().cloned())
        .collect::<BTreeSet<_>>();
    let mut free_returns = BTreeMap::<String, BTreeSet<String>>::new();
    let mut owned_returns = BTreeMap::<(String, String), String>::new();
    for (key, callable) in &callables {
        let Some(return_owner) = &callable.return_owner else {
            continue;
        };
        if let Some(owner) = &key.owner {
            owned_returns.insert((owner.clone(), key.name.clone()), return_owner.clone());
        } else {
            free_returns
                .entry(key.name.clone())
                .or_default()
                .insert(return_owner.clone());
        }
    }

    let mut violations = Vec::new();
    for hot_functions in root_sets {
        let drop_mode = hot_functions.contains("<Drop>");
        let mut pending = callables
            .iter()
            .filter(|(key, callable)| {
                (drop_mode && callable.drop_root)
                    || (!drop_mode
                        && (callable.structural_root || hot_functions.contains(key.name.as_str())))
            })
            .map(|(key, _)| (key.clone(), vec![key.clone()]))
            .collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        if (hot_functions.is_empty() || drop_mode) && pending.is_empty() {
            violations.push(if drop_mode {
                "<structural-drop-root>::no production Drop implementation was discovered"
                    .to_owned()
            } else {
                "<structural-hot-root>::no serving loop/readiness root was discovered".to_owned()
            });
        }
        while let Some((callable, chain)) = pending.pop() {
            if !visited.insert(callable.clone()) {
                continue;
            }
            let callable_body = callables
                .get(&callable)
                .expect("queued hot-path callable exists");
            let mut calls = Calls {
                allocations: Vec::new(),
                targets: BTreeSet::new(),
                owner: callable.owner.clone(),
                source: callable.source.clone(),
                drop_mode,
                bindings: callable_body.bindings.clone(),
                type_fields: &type_fields,
                project_types: &project_types,
                free_returns: &free_returns,
                owned_returns: &owned_returns,
                preallocated_wake_bindings: BTreeSet::new(),
                preallocated_wake_fields,
                preallocated_wake_statics,
            };
            calls.visit_block(callable_body.block);
            violations.extend(calls.allocations.into_iter().map(|allocation| {
                let chain = chain
                    .iter()
                    .map(|step| {
                        format!(
                            "{}::{}::{}",
                            step.source,
                            step.owner.as_deref().unwrap_or("<free>"),
                            step.name,
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" -> ");
                format!(
                    "{}::{}::{} reaches {allocation} [chain {chain}]",
                    callable.source,
                    callable.owner.as_deref().unwrap_or("<free>"),
                    callable.name,
                )
            }));
            for target in calls.targets {
                let exact = callables
                    .keys()
                    .filter(|candidate| {
                        matches!(&target, Target::Free(source, name)
                        if candidate.source == *source
                            && candidate.owner.is_none()
                            && candidate.name == *name)
                            || matches!(&target, Target::Owned(owner, name)
                            if candidate.owner.as_deref() == Some(owner.as_str())
                                && candidate.name == *name)
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let candidates = if exact.is_empty()
                    && let Target::Free(_, name) = &target
                {
                    let globally_unique = callables
                        .keys()
                        .filter(|candidate| candidate.owner.is_none() && candidate.name == *name)
                        .cloned()
                        .collect::<Vec<_>>();
                    if globally_unique.len() == 1 {
                        globally_unique
                    } else {
                        Vec::new()
                    }
                } else {
                    exact
                };
                pending.extend(candidates.into_iter().map(|candidate| {
                    let mut next_chain = chain.clone();
                    next_chain.push(candidate.clone());
                    (candidate, next_chain)
                }));
            }
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

pub fn production_drop_allocation_violations(syntax: &syn::File) -> Vec<String> {
    struct AllocationCalls {
        found: Vec<String>,
        free_calls: BTreeSet<String>,
        self_calls: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for AllocationCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref() {
                if let Some(allocation) = allocating_call_identity(&path.path) {
                    self.found.push(allocation);
                } else if let Some(name) = path.path.segments.last() {
                    self.free_calls.insert(name.ident.to_string());
                }
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if allocating_or_lazy_method(call.method.to_string().as_str()) {
                self.found.push(call.method.to_string());
            }
            if matches!(call.receiver.as_ref(), syn::Expr::Path(path) if path.path.is_ident("self"))
            {
                self.self_calls.insert(call.method.to_string());
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            if let Some(name) = item
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                && matches!(
                    name.as_str(),
                    "format"
                        | "format_args"
                        | "vec"
                        | "panic"
                        | "print"
                        | "println"
                        | "eprint"
                        | "eprintln"
                        | "write"
                        | "writeln"
                        | "dbg"
                        | "todo"
                        | "unimplemented"
                        | "unreachable"
                        | "assert"
                        | "assert_eq"
                        | "assert_ne"
                )
            {
                self.found.push(format!("{name}!"));
            }
            syn::visit::visit_macro(self, item);
        }
    }

    let free_functions = syntax
        .items
        .iter()
        .filter_map(|item| {
            let syn::Item::Fn(function) = item else {
                return None;
            };
            if attrs_are_test_context(&function.attrs) {
                return None;
            }
            Some((function.sig.ident.to_string(), function.block.as_ref()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut methods = BTreeMap::<(String, String), &syn::Block>::new();
    for item in &syntax.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        if attrs_are_test_context(&implementation.attrs) {
            continue;
        }
        let Some(owner) = type_name(&implementation.self_ty) else {
            continue;
        };
        for item in &implementation.items {
            if let syn::ImplItem::Fn(method) = item
                && !attrs_are_test_context(&method.attrs)
            {
                methods.insert((owner.clone(), method.sig.ident.to_string()), &method.block);
            }
        }
    }

    fn inspect_transitively(
        owner: &str,
        function: &str,
        block: &syn::Block,
        free_functions: &BTreeMap<String, &syn::Block>,
        methods: &BTreeMap<(String, String), &syn::Block>,
        visited: &mut BTreeSet<(String, String)>,
        found: &mut Vec<String>,
    ) {
        let mut pending = vec![(function.to_owned(), block)];
        while let Some((current, current_block)) = pending.pop() {
            if !visited.insert((owner.to_owned(), current.clone())) {
                continue;
            }
            let mut calls = AllocationCalls {
                found: Vec::new(),
                free_calls: BTreeSet::new(),
                self_calls: BTreeSet::new(),
            };
            calls.visit_block(current_block);
            found.extend(
                calls
                    .found
                    .into_iter()
                    .map(|call| format!("{owner}::drop reaches {current} -> {call}")),
            );
            for called in calls.free_calls {
                if let Some(block) = free_functions.get(&called) {
                    pending.push((called, *block));
                }
            }
            for called in calls.self_calls {
                if let Some(block) = methods.get(&(owner.to_owned(), called.clone())) {
                    pending.push((called, *block));
                }
            }
        }
    }

    let mut violations = Vec::new();
    for item in &syntax.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        if attrs_are_test_context(&implementation.attrs) {
            continue;
        }
        let is_drop = implementation.trait_.as_ref().is_some_and(|(path, _)| {
            path.segments
                .last()
                .is_some_and(|segment| segment.ident == "Drop")
        });
        let Some(owner) = is_drop
            .then(|| type_name(&implementation.self_ty))
            .flatten()
        else {
            continue;
        };
        for item in &implementation.items {
            let syn::ImplItem::Fn(method) = item else {
                continue;
            };
            if attrs_are_test_context(&method.attrs) {
                continue;
            }
            inspect_transitively(
                &owner,
                &method.sig.ident.to_string(),
                &method.block,
                &free_functions,
                &methods,
                &mut BTreeSet::new(),
                &mut violations,
            );
        }
    }
    violations
}

pub fn hot_path_direct_allocation_violations(
    syntax: &syn::File,
    hot_functions: &BTreeSet<&str>,
) -> Vec<String> {
    struct AllocationCalls {
        found: Vec<String>,
        free_calls: BTreeSet<String>,
        self_calls: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for AllocationCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref() {
                if let Some(segment) = path.path.segments.last() {
                    self.free_calls.insert(segment.ident.to_string());
                }
                if let Some(allocation) = allocating_call_identity(&path.path) {
                    self.found.push(allocation);
                }
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if matches!(call.receiver.as_ref(), syn::Expr::Path(path) if path.path.is_ident("self"))
            {
                self.self_calls.insert(call.method.to_string());
            }
            if allocating_or_lazy_method(call.method.to_string().as_str()) {
                self.found.push(call.method.to_string());
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            if let Some(name) = item
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                && matches!(name.as_str(), "format" | "vec")
            {
                self.found.push(format!("{name}!"));
            }
            syn::visit::visit_macro(self, item);
        }
    }

    let free_functions = syntax
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Fn(function) => {
                Some((function.sig.ident.to_string(), function.block.as_ref()))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut methods = BTreeMap::new();
    for item in &syntax.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        let Some(owner) = type_name(&implementation.self_ty) else {
            continue;
        };
        for item in &implementation.items {
            if let syn::ImplItem::Fn(method) = item {
                methods.insert((owner.clone(), method.sig.ident.to_string()), &method.block);
            }
        }
    }

    fn inspect_transitively(
        owner: &str,
        name: &str,
        block: &syn::Block,
        free_functions: &BTreeMap<String, &syn::Block>,
        methods: &BTreeMap<(String, String), &syn::Block>,
        visited: &mut BTreeSet<(String, String)>,
        violations: &mut Vec<String>,
    ) {
        let mut pending = vec![(name.to_owned(), block)];
        while let Some((current, current_block)) = pending.pop() {
            if !visited.insert((owner.to_owned(), current.clone())) {
                continue;
            }
            let mut calls = AllocationCalls {
                found: Vec::new(),
                free_calls: BTreeSet::new(),
                self_calls: BTreeSet::new(),
            };
            calls.visit_block(current_block);
            violations.extend(
                calls
                    .found
                    .into_iter()
                    .map(|call| format!("{owner}::{current} reaches {call}")),
            );
            for called in calls.free_calls {
                if let Some(block) = free_functions.get(&called) {
                    pending.push((called, *block));
                }
            }
            for called in calls.self_calls {
                if let Some(block) = methods.get(&(owner.to_owned(), called.clone())) {
                    pending.push((called, *block));
                }
            }
        }
    }

    let mut violations = Vec::new();
    for item in &syntax.items {
        match item {
            syn::Item::Fn(function)
                if hot_functions.contains(function.sig.ident.to_string().as_str()) =>
            {
                inspect_transitively(
                    "<free>",
                    &function.sig.ident.to_string(),
                    &function.block,
                    &free_functions,
                    &methods,
                    &mut BTreeSet::new(),
                    &mut violations,
                );
            }
            syn::Item::Impl(implementation) => {
                let owner =
                    type_name(&implementation.self_ty).unwrap_or_else(|| "<impl>".to_owned());
                for item in &implementation.items {
                    if let syn::ImplItem::Fn(method) = item
                        && hot_functions.contains(method.sig.ident.to_string().as_str())
                    {
                        inspect_transitively(
                            &owner,
                            &method.sig.ident.to_string(),
                            &method.block,
                            &free_functions,
                            &methods,
                            &mut BTreeSet::new(),
                            &mut violations,
                        );
                    }
                }
            }
            _ => {}
        }
    }
    violations
}

#[cfg(test)]
mod tests;
