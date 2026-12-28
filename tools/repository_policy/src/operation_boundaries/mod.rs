use crate::RustSemanticIndex;

#[cfg(test)]
mod tests;
use crate::rust_semantics::{
    attrs_are_test_context, type_identifiers, type_name, type_references_ident,
};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

fn operation_from_expression(expression: &syn::Expr) -> Option<String> {
    operation_from_expression_with_aliases(expression, &BTreeMap::new())
}

fn operation_from_expression_with_aliases(
    expression: &syn::Expr,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let syn::Expr::Path(path) = expression else {
        return None;
    };
    let segments = path.path.segments.iter().collect::<Vec<_>>();
    if segments.len() == 1
        && let Some(operation) = aliases.get(&segments[0].ident.to_string())
    {
        return Some(operation.clone());
    }
    if segments.len() < 2 || segments[segments.len() - 2].ident != "OperationId" {
        return None;
    }
    segments.last().map(|segment| segment.ident.to_string())
}

fn operation_import_aliases(syntax: &syn::File) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for item in &syntax.items {
        let syn::Item::Use(import) = item else {
            continue;
        };
        let mut pending = vec![(Vec::<String>::new(), &import.tree)];
        while let Some((prefix, tree)) = pending.pop() {
            match tree {
                syn::UseTree::Path(path) => {
                    let mut resolved = prefix;
                    resolved.push(path.ident.to_string());
                    pending.push((resolved, &path.tree));
                }
                syn::UseTree::Name(name) => {
                    let variant = name.ident.to_string();
                    if prefix.last().is_some_and(|owner| owner == "OperationId") {
                        aliases.insert(variant.clone(), variant);
                    }
                }
                syn::UseTree::Rename(rename) => {
                    if prefix.last().is_some_and(|owner| owner == "OperationId") {
                        aliases.insert(rename.rename.to_string(), rename.ident.to_string());
                    }
                }
                syn::UseTree::Group(group) => {
                    pending.extend(group.items.iter().rev().map(|item| (prefix.clone(), item)));
                }
                syn::UseTree::Glob(_) => {}
            }
        }
    }
    aliases
}

#[derive(Clone)]
struct ScopeBinding {
    name: String,
    operation: String,
    active: bool,
}

struct ScopedBoundaryAudit<'a> {
    source: &'a str,
    owner: Option<String>,
    function: String,
    active: BTreeMap<String, usize>,
    bindings: Vec<ScopeBinding>,
    typed_bindings: BTreeMap<String, BTreeSet<String>>,
    owner_field_types: &'a BTreeMap<String, BTreeSet<String>>,
    fixed_exit_owner_fields: &'a BTreeMap<String, Option<BTreeMap<String, BTreeSet<String>>>>,
    poll_wait_scope_owners: &'a BTreeSet<String>,
    fixed_exit_boundary: bool,
    blocking_operations: &'a BTreeSet<String>,
    operation_aliases: BTreeMap<String, String>,
    violations: Vec<String>,
}

#[derive(Clone, Copy)]
enum OperationRequirement {
    Exact(&'static str),
    AnyOf(&'static [&'static str]),
    AnyOfOrOwnedPollWait(&'static [&'static str]),
}

impl ScopedBoundaryAudit<'_> {
    fn enter_binding(&mut self, name: String, operation: String) {
        *self.active.entry(operation.clone()).or_default() += 1;
        self.bindings.push(ScopeBinding {
            name,
            operation,
            active: true,
        });
    }

    fn leave_binding(&mut self, index: usize) {
        let Some(binding) = self.bindings.get_mut(index) else {
            return;
        };
        if !binding.active {
            return;
        }
        binding.active = false;
        let operation = binding.operation.clone();
        if let Some(count) = self.active.get_mut(&operation) {
            *count -= 1;
            if *count == 0 {
                self.active.remove(&operation);
            }
        }
    }

    fn leave_named_binding_since(&mut self, name: &str, binding_start: usize) {
        if let Some(index) = self
            .bindings
            .iter()
            .enumerate()
            .rposition(|(_, binding)| binding.active && binding.name == name)
            && index >= binding_start
        {
            self.leave_binding(index);
        }
    }

    fn require(&mut self, operation: &'static str) {
        let supervisor_hint_declared =
            operation == "ChannelSend" && self.active.contains_key("SupervisorHintSend");
        let explicit_park_wait_declared = operation == "SleepWithRunnableWork"
            && self
                .active
                .keys()
                .any(|declared| self.blocking_operations.contains(declared));
        if !self.active.contains_key(operation)
            && !supervisor_hint_declared
            && !explicit_park_wait_declared
        {
            self.violations.push(format!(
                "{}::{} performs {operation} outside its lexical audited operation scope",
                self.source, self.function
            ));
        }
    }

    fn require_matching(&mut self, requirement: OperationRequirement) {
        if matches!(
            requirement,
            OperationRequirement::Exact("ProcessImmediateExit")
        ) && self.fixed_exit_boundary
        {
            return;
        }
        match requirement {
            OperationRequirement::Exact(operation) => self.require(operation),
            OperationRequirement::AnyOf(operations)
            | OperationRequirement::AnyOfOrOwnedPollWait(operations)
                if operations
                    .iter()
                    .any(|operation| self.active.contains_key(*operation)) => {}
            OperationRequirement::AnyOfOrOwnedPollWait(_)
                if self
                    .owner
                    .as_ref()
                    .is_some_and(|owner| self.poll_wait_scope_owners.contains(owner)) => {}
            OperationRequirement::AnyOf(operations)
            | OperationRequirement::AnyOfOrOwnedPollWait(operations) => {
                self.violations.push(format!(
                    "{}::{} performs {} outside its lexical audited operation scope; accepted causal operations: {}",
                    self.source,
                    self.function,
                    operations[0],
                    operations.join(", ")
                ));
            }
        }
    }

    fn inspect_call(&mut self, call: &syn::ExprCall) {
        let Some(operation) = raw_call_operation(call) else {
            return;
        };
        self.require_matching(operation);
    }

    fn inspect_method_call(&mut self, call: &syn::ExprMethodCall) {
        let Some(operation) = raw_method_operation(
            self.owner.as_deref(),
            call,
            &self.typed_bindings,
            self.owner_field_types,
        ) else {
            return;
        };
        self.require_matching(operation);
    }

    fn inspect_macro(&mut self, expression: &syn::ExprMacro) {
        let path = expression
            .mac
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        if path.len() > 1 && path.last().is_some_and(|name| name == "format") {
            self.require("Formatting");
        }
        if path.last().is_some_and(|name| name == "json") {
            self.require("JsonSerialization");
        }
    }

    fn visit_function(&mut self, signature: &'_ syn::Signature, block: &'_ syn::Block) {
        let previous_function = std::mem::replace(&mut self.function, signature.ident.to_string());
        let previous_fixed_exit = self.fixed_exit_boundary;
        self.fixed_exit_boundary = fixed_exit_boundary(
            self.owner.as_deref(),
            signature,
            block,
            self.fixed_exit_owner_fields,
        );
        let previous_bindings = std::mem::replace(
            &mut self.typed_bindings,
            signature_typed_bindings(signature),
        );
        self.visit_block(block);
        self.typed_bindings = previous_bindings;
        self.fixed_exit_boundary = previous_fixed_exit;
        self.function = previous_function;
    }

    fn visit_function_if_production(
        &mut self,
        attrs: &[syn::Attribute],
        signature: &'_ syn::Signature,
        block: &'_ syn::Block,
    ) {
        if !attrs_are_test_context(attrs) {
            self.visit_function(signature, block);
        }
    }
}

fn poll_wait_scope_owners(syntax: &syn::File) -> BTreeSet<String> {
    struct Visitor {
        owners: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for Visitor {
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            if !attrs_are_test_context(&item.attrs) {
                let owns_poll_wait = item
                    .fields
                    .iter()
                    .any(|field| type_references_ident(&field.ty, "AuditedPollWait"));
                // AuditedPollWait consumes and retains its exact permitted
                // AuditedOperationScope internally. Requiring a second outer
                // operation field would reject the actual non-duplicated
                // ownership shape and encourage split wait authority.
                if owns_poll_wait {
                    self.owners.insert(item.ident.to_string());
                }
            }
            syn::visit::visit_item_struct(self, item);
        }
    }

    let mut visitor = Visitor {
        owners: BTreeSet::new(),
    };
    visitor.visit_file(syntax);
    visitor.owners
}

fn fixed_exit_boundary(
    owner: Option<&str>,
    signature: &syn::Signature,
    block: &syn::Block,
    owner_fields: &BTreeMap<String, Option<BTreeMap<String, BTreeSet<String>>>>,
) -> bool {
    let consuming_receiver = signature.inputs.len() == 1
        && matches!(signature.inputs.first(), Some(syn::FnArg::Receiver(receiver)) if matches!(receiver.kind, syn::ReceiverKind::Value));
    let never_returns = matches!(&signature.output, syn::ReturnType::Type(_, ty) if matches!(ty.as_ref(), syn::Type::Never(_)));
    let Some(fields) = owner
        .and_then(|owner| owner_fields.get(owner))
        .and_then(Option::as_ref)
    else {
        return false;
    };
    if !consuming_receiver || !never_returns {
        return false;
    }

    #[derive(Default)]
    struct Shape {
        exits: usize,
        projected_members: BTreeSet<String>,
        invalid: bool,
    }
    impl Visit<'_> for Shape {
        fn visit_expr(&mut self, expression: &syn::Expr) {
            match expression {
                syn::Expr::Block(block) => self.visit_block(&block.block),
                syn::Expr::Unsafe(block) => self.visit_block(&block.block),
                syn::Expr::Paren(inner) => self.visit_expr(&inner.expr),
                syn::Expr::Group(inner) => self.visit_expr(&inner.expr),
                syn::Expr::Cast(cast) => self.visit_expr(&cast.expr),
                syn::Expr::Field(field) if matches!(field.base.as_ref(), syn::Expr::Path(path) if path.path.is_ident("self")) => {
                    if let syn::Member::Named(member) = &field.member {
                        self.projected_members.insert(member.to_string());
                    } else {
                        self.invalid = true;
                    }
                }
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(_),
                    ..
                }) => {}
                syn::Expr::Call(call) if fixed_exit_call(call) => {
                    self.exits += 1;
                    for argument in &call.args {
                        self.visit_expr(argument);
                    }
                }
                _ => self.invalid = true,
            }
        }

        fn visit_local(&mut self, _: &syn::Local) {
            self.invalid = true;
        }

        fn visit_expr_method_call(&mut self, _: &syn::ExprMethodCall) {
            self.invalid = true;
        }

        fn visit_expr_macro(&mut self, _: &syn::ExprMacro) {
            self.invalid = true;
        }

        fn visit_macro(&mut self, _: &syn::Macro) {
            self.invalid = true;
        }

        fn visit_item(&mut self, _: &syn::Item) {
            self.invalid = true;
        }
    }
    let mut shape = Shape::default();
    shape.visit_block(block);
    let projected_fields_are_direct_primitive = !shape.projected_members.is_empty()
        && shape.projected_members.iter().all(|member| {
            fields.get(member).is_some_and(|types| {
                types.len() == 1 && types.iter().all(|ty| is_primitive_integer(ty))
            })
        });
    shape.exits != 0 && !shape.invalid && projected_fields_are_direct_primitive
}

fn is_primitive_integer(ty: &str) -> bool {
    matches!(
        ty,
        "i8" | "i16"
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

fn fixed_exit_call(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(path) = call.func.as_ref() else {
        return false;
    };
    if path.path.leading_colon.is_none() {
        return false;
    }
    let segments = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>();
    matches!(segments.as_slice(), [library, function] if library == "libc" && function == "_exit")
        || matches!(segments.as_slice(), [library, win32, system, threading, function]
            if library == "windows_sys"
                && win32 == "Win32"
                && system == "System"
                && threading == "Threading"
                && function == "ExitProcess")
}

impl<'ast> Visit<'ast> for ScopedBoundaryAudit<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !attrs_are_test_context(&item.attrs) {
            syn::visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.visit_function_if_production(&item.attrs, &item.sig, &item.block);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let previous = std::mem::replace(&mut self.owner, type_name(&item.self_ty));
        syn::visit::visit_item_impl(self, item);
        self.owner = previous;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        self.visit_function(&item.sig, &item.block);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let Some(block) = &item.default else {
            return;
        };
        self.visit_function(&item.sig, block);
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let binding_start = self.bindings.len();
        let previous_typed_bindings = self.typed_bindings.clone();
        for statement in &block.stmts {
            if let syn::Stmt::Local(local) = statement {
                if let Some(initializer) = &local.init {
                    self.visit_expr(&initializer.expr);
                    if let Some((name, operation)) =
                        audited_scope_binding(local, &self.operation_aliases)
                    {
                        self.enter_binding(name, operation);
                    }
                    register_typed_local(local, &mut self.typed_bindings);
                }
                continue;
            }
            syn::visit::visit_stmt(self, statement);
            if let Some(name) = explicitly_terminalized_binding(statement) {
                self.leave_named_binding_since(&name, binding_start);
            }
        }
        for index in (binding_start..self.bindings.len()).rev() {
            self.leave_binding(index);
        }
        self.bindings.truncate(binding_start);
        self.typed_bindings = previous_typed_bindings;
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.inspect_call(call);
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        let segments = expression
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        if let Some(operation) = raw_refcount_path_operation(&segments) {
            self.require(operation);
        }
        syn::visit::visit_expr_path(self, expression);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.inspect_method_call(call);
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_macro(&mut self, expression: &'ast syn::ExprMacro) {
        self.inspect_macro(expression);
        syn::visit::visit_expr_macro(self, expression);
    }
}

fn audited_scope_binding(
    local: &syn::Local,
    operation_aliases: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let binding = audited_scope_pattern_binding(&local.pat)?;
    let initializer = local.init.as_ref()?;
    let call = audited_scope_constructor(&initializer.expr)?;
    let operation = call
        .args
        .iter()
        .find_map(|argument| operation_from_expression_with_aliases(argument, operation_aliases))?;
    Some((binding.to_string(), operation))
}

fn audited_scope_pattern_binding(mut pattern: &syn::Pat) -> Option<&syn::Ident> {
    loop {
        match pattern {
            syn::Pat::Ident(binding) => return Some(&binding.ident),
            syn::Pat::TupleStruct(tuple) if tuple.path.is_ident("Ok") && tuple.elems.len() == 1 => {
                pattern = tuple.elems.first()?;
            }
            syn::Pat::Type(typed) => pattern = &typed.pat,
            syn::Pat::Reference(reference) => pattern = &reference.pat,
            syn::Pat::Paren(paren) => pattern = &paren.pat,
            _ => return None,
        }
    }
}

fn audited_scope_constructor(mut expression: &syn::Expr) -> Option<&syn::ExprCall> {
    loop {
        match expression {
            syn::Expr::Call(call) => {
                let syn::Expr::Path(function) = call.func.as_ref() else {
                    return None;
                };
                let segments = function
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>();
                let modeled_operation = segments
                    .ends_with(&["authority".to_string(), "modeled_operation".to_string()])
                    && call.args.len() == 2;
                return (segments
                    .ends_with(&["AuditedOperationScope".to_string(), "enter".to_string()])
                    || matches!(
                        segments.last().map(String::as_str),
                        Some("audited_operation" | "socket_operation_scope")
                    )
                    || modeled_operation)
                    .then_some(call);
            }
            syn::Expr::Try(wrapped) => expression = &wrapped.expr,
            syn::Expr::MethodCall(method) => expression = &method.receiver,
            syn::Expr::Paren(wrapped) => expression = &wrapped.expr,
            syn::Expr::Group(wrapped) => expression = &wrapped.expr,
            syn::Expr::Reference(wrapped) => expression = &wrapped.expr,
            _ => return None,
        }
    }
}

fn explicitly_terminalized_binding(statement: &syn::Stmt) -> Option<String> {
    let syn::Stmt::Expr(expression, _) = statement else {
        return None;
    };
    match expression {
        syn::Expr::Call(call) => {
            let syn::Expr::Path(function) = call.func.as_ref() else {
                return None;
            };
            if !function.path.is_ident("drop") || call.args.len() != 1 {
                return None;
            }
            let syn::Expr::Path(argument) = call.args.first()? else {
                return None;
            };
            argument.path.get_ident().map(ToString::to_string)
        }
        syn::Expr::MethodCall(call)
            if call.method == "terminal_release" && call.args.is_empty() =>
        {
            let syn::Expr::Path(receiver) = call.receiver.as_ref() else {
                return None;
            };
            receiver.path.get_ident().map(ToString::to_string)
        }
        _ => None,
    }
}

fn signature_typed_bindings(signature: &syn::Signature) -> BTreeMap<String, BTreeSet<String>> {
    signature
        .inputs
        .iter()
        .filter_map(|argument| match argument {
            syn::FnArg::Typed(argument) => pattern_binding_name(&argument.pat)
                .map(|name| (name, type_identifiers(&argument.ty))),
            syn::FnArg::Receiver(_) => None,
        })
        .collect()
}

fn register_typed_local(local: &syn::Local, bindings: &mut BTreeMap<String, BTreeSet<String>>) {
    let syn::Pat::Type(typed) = &local.pat else {
        return;
    };
    if let Some(name) = pattern_binding_name(&typed.pat) {
        bindings.insert(name, type_identifiers(&typed.ty));
    }
}

fn pattern_binding_name(mut pattern: &syn::Pat) -> Option<String> {
    loop {
        match pattern {
            syn::Pat::Ident(binding) => return Some(binding.ident.to_string()),
            syn::Pat::Type(typed) => pattern = &typed.pat,
            syn::Pat::Reference(reference) => pattern = &reference.pat,
            syn::Pat::Paren(paren) => pattern = &paren.pat,
            _ => return None,
        }
    }
}

fn expression_root_identifier(mut expression: &syn::Expr) -> Option<String> {
    loop {
        expression = match expression {
            syn::Expr::Path(path) => return path.path.get_ident().map(ToString::to_string),
            syn::Expr::Field(field) => &field.base,
            syn::Expr::Reference(reference) => &reference.expr,
            syn::Expr::Paren(paren) => &paren.expr,
            syn::Expr::Group(group) => &group.expr,
            syn::Expr::Try(try_expression) => &try_expression.expr,
            syn::Expr::Await(await_expression) => &await_expression.base,
            syn::Expr::MethodCall(method) => &method.receiver,
            _ => return None,
        };
    }
}

fn owner_field_types(syntax: &syn::File) -> BTreeMap<String, BTreeSet<String>> {
    struct Collector(BTreeMap<String, BTreeSet<String>>);
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            let identifiers = item
                .fields
                .iter()
                .flat_map(|field| type_identifiers(&field.ty))
                .collect();
            self.0.insert(item.ident.to_string(), identifiers);
            syn::visit::visit_item_struct(self, item);
        }
    }
    let mut collector = Collector(BTreeMap::new());
    collector.visit_file(syntax);
    collector.0
}

/// Direct named fields keyed by the local nominal owner. Duplicate local
/// basenames are ambiguous because this pass has no module-qualified owner
/// identity; ambiguity therefore fails closed for the fixed-exit proof.
fn fixed_exit_owner_fields(
    syntax: &syn::File,
) -> BTreeMap<String, Option<BTreeMap<String, BTreeSet<String>>>> {
    struct Collector(BTreeMap<String, Option<BTreeMap<String, BTreeSet<String>>>>);
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            if !attrs_are_test_context(&item.attrs) {
                let fields = item
                    .fields
                    .iter()
                    .map(|field| {
                        field
                            .ident
                            .as_ref()
                            .map(|ident| (ident.to_string(), type_identifiers(&field.ty)))
                    })
                    .collect::<Option<BTreeMap<_, _>>>();
                let name = item.ident.to_string();
                match self.0.entry(name) {
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.insert(None);
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(fields);
                    }
                }
            }
            syn::visit::visit_item_struct(self, item);
        }
    }
    let mut collector = Collector(BTreeMap::new());
    collector.visit_file(syntax);
    collector.0
}

fn raw_call_operation(call: &syn::ExprCall) -> Option<OperationRequirement> {
    let syn::Expr::Path(path) = call.func.as_ref() else {
        return None;
    };
    let segments = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>();
    match segments.as_slice() {
        [prefix @ .., function]
            if function == "clone" && prefix.last().is_some_and(|owner| owner == "Arc") =>
        {
            Some(OperationRequirement::Exact("RefcountClone"))
        }
        [prefix @ .., function]
            if function == "upgrade" && prefix.last().is_some_and(|owner| owner == "Weak") =>
        {
            Some(OperationRequirement::Exact("RefcountUpgrade"))
        }
        [prefix @ .., function]
            if matches!(function.as_str(), "poll" | "ppoll" | "WSAPoll")
                && (function == "WSAPoll" || prefix.iter().any(|segment| segment == "libc")) =>
        {
            Some(OperationRequirement::AnyOfOrOwnedPollWait(&[
                "AllowedIngressWait",
                "AllowedReadinessWait",
                "AllowedShutdownWait",
            ]))
        }
        [prefix @ .., function]
            if function == "select" && prefix.last().is_some_and(|owner| owner == "WinSock") =>
        {
            Some(OperationRequirement::AnyOfOrOwnedPollWait(&[
                "AllowedIngressWait",
                "AllowedReadinessWait",
                "AllowedShutdownWait",
            ]))
        }
        [prefix @ .., function]
            if function == "connect" && prefix.iter().any(|segment| segment == "libc") =>
        {
            Some(OperationRequirement::AnyOf(&[
                "SocketConnect",
                "SocketDisconnect",
            ]))
        }
        [prefix @ .., function]
            if function == "sleep" && prefix.iter().any(|segment| segment == "thread") =>
        {
            Some(OperationRequirement::AnyOfOrOwnedPollWait(&[
                "AllowedReadinessWait",
                "SleepWithRunnableWork",
            ]))
        }
        [prefix @ .., function]
            if function == "park_timeout" && prefix.iter().any(|segment| segment == "thread") =>
        {
            Some(OperationRequirement::Exact("SleepWithRunnableWork"))
        }
        [_, function] if function == "WSAIoctl" => {
            Some(OperationRequirement::Exact("SocketCaptureEnable"))
        }
        [prefix @ .., function]
            if function == "_exit" && prefix.iter().any(|segment| segment == "libc") =>
        {
            Some(OperationRequirement::Exact("ProcessImmediateExit"))
        }
        [prefix @ .., function]
            if function == "ExitProcess" && prefix.iter().any(|segment| segment == "Threading") =>
        {
            Some(OperationRequirement::Exact("ProcessImmediateExit"))
        }
        [prefix @ .., function]
            if function == "new" && prefix.last().is_some_and(|segment| segment == "Socket") =>
        {
            Some(OperationRequirement::Exact("SocketCreate"))
        }
        [prefix @ .., function]
            if function == "bind"
                && prefix.last().is_some_and(|segment| segment == "UdpSocket") =>
        {
            Some(OperationRequirement::Exact("SocketBind"))
        }
        _ => None,
    }
}

fn raw_refcount_path_operation(segments: &[String]) -> Option<&'static str> {
    match segments {
        [prefix @ .., function]
            if function == "clone" && prefix.last().is_some_and(|owner| owner == "Arc") =>
        {
            Some("RefcountClone")
        }
        [prefix @ .., function]
            if function == "upgrade" && prefix.last().is_some_and(|owner| owner == "Weak") =>
        {
            Some("RefcountUpgrade")
        }
        _ => None,
    }
}

fn raw_method_operation(
    owner: Option<&str>,
    call: &syn::ExprMethodCall,
    typed_bindings: &BTreeMap<String, BTreeSet<String>>,
    owner_field_types: &BTreeMap<String, BTreeSet<String>>,
) -> Option<OperationRequirement> {
    let receiver_types =
        expression_root_identifier(&call.receiver).and_then(|binding| typed_bindings.get(&binding));
    let owner_types = owner.and_then(|owner| owner_field_types.get(owner));
    let has_type = |expected: &str| {
        receiver_types.is_some_and(|types| types.contains(expected))
            || owner_types.is_some_and(|types| types.contains(expected))
    };
    let socket = ["Socket", "UdpSocket", "TcpStream", "TcpListener"]
        .iter()
        .any(|expected| has_type(expected));
    let channel = ["Receiver", "SyncSender", "Sender"]
        .iter()
        .any(|expected| has_type(expected));
    match call.method.to_string().as_str() {
        "lock" if has_type("Mutex") => Some(OperationRequirement::Exact("MutexLock")),
        "wait_timeout" if has_type("Condvar") => Some(OperationRequirement::Exact("CondvarWait")),
        "notify_all" if has_type("Condvar") => Some(OperationRequirement::Exact("ConditionNotify")),
        "recv_timeout" if channel => Some(OperationRequirement::AnyOf(&[
            "ChannelReceive",
            "StatsDeadlineWait",
        ])),
        "bind" if socket => Some(OperationRequirement::Exact("SocketBind")),
        "connect" if socket => Some(OperationRequirement::AnyOf(&[
            "SocketConnect",
            "SocketDisconnect",
        ])),
        "local_addr" if socket => Some(OperationRequirement::Exact("SocketLocalInspection")),
        "peer_addr" if socket => Some(OperationRequirement::Exact("SocketPeerInspection")),
        method if socket && method.starts_with("set_") => {
            Some(OperationRequirement::Exact("SocketConfigure"))
        }
        "send" if socket => Some(OperationRequirement::AnyOf(&[
            "SocketSend",
            "WakeSocketSend",
        ])),
        "send" if channel => Some(OperationRequirement::AnyOf(&[
            "ChannelSend",
            "SupervisorHintSend",
        ])),
        "send_to" | "send_vectored" if socket => Some(OperationRequirement::Exact("SocketSend")),
        "recv" if socket => Some(OperationRequirement::AnyOf(&[
            "SocketReceive",
            "WakeSocketReceive",
        ])),
        "recv" if channel => Some(OperationRequirement::Exact("ChannelReceive")),
        "recv_from" | "recv_vectored" if socket => {
            Some(OperationRequirement::Exact("SocketReceive"))
        }
        "flush" => Some(OperationRequirement::Exact("StatsFlush")),
        "join" if has_type("JoinHandle") => Some(OperationRequirement::Exact("ThreadJoin")),
        "upgrade" if has_type("Weak") => Some(OperationRequirement::Exact("RefcountUpgrade")),
        _ => None,
    }
}

fn registered_blocking_operations(index: &RustSemanticIndex) -> BTreeSet<String> {
    struct Visitor {
        operations: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for Visitor {
        fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
            if expression
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "OperationRecord")
            {
                let mut operation = None;
                let mut blocking = false;
                for field in &expression.fields {
                    let syn::Member::Named(name) = &field.member else {
                        continue;
                    };
                    if name == "id" {
                        operation = operation_from_expression(&field.expr);
                    } else if name == "blocking"
                        && matches!(&field.expr, syn::Expr::Lit(value) if matches!(&value.lit, syn::Lit::Bool(value) if value.value))
                    {
                        blocking = true;
                    }
                }
                if blocking && let Some(operation) = operation {
                    self.operations.insert(operation);
                }
            }
            syn::visit::visit_expr_struct(self, expression);
        }
    }

    let catalogs = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .filter_map(|source| {
            let mut visitor = Visitor {
                operations: BTreeSet::new(),
            };
            visitor.visit_file(source.syntax());
            (!visitor.operations.is_empty())
                .then_some((source.relative().to_path_buf(), visitor.operations))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        catalogs.len(),
        1,
        "blocking OperationRecord catalog must have one unique AST owner: {:?}",
        catalogs
            .iter()
            .map(|(source, _)| source)
            .collect::<Vec<_>>()
    );
    let (_, operations) = catalogs.into_iter().next().expect("catalog count checked");
    assert!(
        operations.contains("ControlWakeWait")
            && operations.contains("StatsDeadlineWait")
            && operations.contains("MutexLock"),
        "blocking operation inventory did not resolve the canonical catalog: {:?}",
        operations
    );
    operations
}

#[must_use]
pub fn operation_boundary_violations(index: &RustSemanticIndex) -> Vec<String> {
    audit_production_boundaries(index)
}

fn audit_production_boundaries(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    let blocking_operations = registered_blocking_operations(index);
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let relative = source.relative().to_string_lossy();
        let syntax = source.syntax();
        let poll_wait_scope_owners = poll_wait_scope_owners(syntax);
        let owner_field_types = owner_field_types(syntax);
        let fixed_exit_owner_fields = fixed_exit_owner_fields(syntax);
        let mut scoped = ScopedBoundaryAudit {
            source: &relative,
            owner: None,
            function: String::new(),
            active: BTreeMap::new(),
            bindings: Vec::new(),
            typed_bindings: BTreeMap::new(),
            owner_field_types: &owner_field_types,
            fixed_exit_owner_fields: &fixed_exit_owner_fields,
            poll_wait_scope_owners: &poll_wait_scope_owners,
            fixed_exit_boundary: false,
            blocking_operations: &blocking_operations,
            operation_aliases: operation_import_aliases(syntax),
            violations: Vec::new(),
        };
        scoped.visit_file(syntax);
        violations.extend(scoped.violations);
    }
    violations
}
