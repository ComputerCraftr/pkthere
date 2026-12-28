//! AST-proven receiver identities used only to add exact positive call edges.
//!
//! Unknown values remain unknown. This pass never falls back to method names and
//! never turns a conservative graph edge into execution evidence.
use super::{CallReference, FunctionRecord, ProvenCallResolver, qualified_function_name};
use crate::attributes_require_test;
use crate::function_logic::call_collection::generic_qualifiers;
use quote::ToTokens as _;
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned as _;
use syn::visit::Visit;

pub(super) struct FieldDeclaration {
    pub(super) module: String,
    pub(super) qualifiers: BTreeSet<String>,
    pub(super) ty: syn::Type,
}

pub(super) fn concrete_owner_fields(
    sources: &[(String, &syn::File)],
    include_tests: bool,
) -> BTreeMap<(String, String), Vec<FieldDeclaration>> {
    let mut fields = BTreeMap::<(String, String), Vec<FieldDeclaration>>::new();
    for (source, syntax) in sources {
        let mut pending = vec![(source.clone(), syntax.items.as_slice())];
        while let Some((module, items)) = pending.pop() {
            for item in items {
                match item {
                    syn::Item::Struct(item)
                        if include_tests || !attributes_require_test(&item.attrs) =>
                    {
                        let owner = format!("{module}::{}", item.ident);
                        let qualifiers = generic_qualifiers(&item.generics);
                        for (position, field) in item.fields.iter().enumerate() {
                            let member = field
                                .ident
                                .as_ref()
                                .map_or_else(|| position.to_string(), ToString::to_string);
                            fields.entry((owner.clone(), member)).or_default().push(
                                FieldDeclaration {
                                    module: module.clone(),
                                    qualifiers: qualifiers.clone(),
                                    ty: field.ty.clone(),
                                },
                            );
                        }
                    }
                    syn::Item::Enum(item)
                        if include_tests || !attributes_require_test(&item.attrs) =>
                    {
                        let owner = format!("{module}::{}", item.ident);
                        let qualifiers = generic_qualifiers(&item.generics);
                        for variant in &item.variants {
                            if !include_tests && attributes_require_test(&variant.attrs) {
                                continue;
                            }
                            let variant_owner = format!("{owner}::{}", variant.ident);
                            for (position, field) in variant.fields.iter().enumerate() {
                                if !include_tests && attributes_require_test(&field.attrs) {
                                    continue;
                                }
                                let member = field
                                    .ident
                                    .as_ref()
                                    .map_or_else(|| position.to_string(), ToString::to_string);
                                fields
                                    .entry((variant_owner.clone(), member))
                                    .or_default()
                                    .push(FieldDeclaration {
                                        module: module.clone(),
                                        qualifiers: qualifiers.clone(),
                                        ty: field.ty.clone(),
                                    });
                            }
                        }
                    }
                    syn::Item::Mod(item)
                        if include_tests || !attributes_require_test(&item.attrs) =>
                    {
                        if let Some((_, items)) = &item.content {
                            pending.push((format!("{module}::{}", item.ident), items));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    fields
}

pub(super) fn proven_receiver_calls(
    function: &FunctionRecord,
    resolver: &ProvenCallResolver<'_>,
) -> BTreeSet<String> {
    let mut visitor = ReceiverProvenance {
        function,
        resolver,
        bindings: BTreeMap::new(),
        scopes: Vec::new(),
        calls: BTreeSet::new(),
    };
    for input in &function.signature.inputs {
        let syn::FnArg::Typed(argument) = input else {
            continue;
        };
        if let Some(name) = pattern_ident(&argument.pat) {
            let owner = visitor.type_owner(&argument.ty);
            visitor.set_binding(name, owner);
        }
    }
    visitor.visit_block(&function.syntax);
    visitor.calls
}

impl ProvenCallResolver<'_> {
    /// A method spelling is not an invariant check. For this narrow supported
    /// shape, its receiver is the result of one resolved synchronous function
    /// whose declared return is the actual standard Option/Result type.
    pub(crate) fn proves_standard_result_check(
        &self,
        context: &FunctionRecord,
        call: &syn::ExprMethodCall,
    ) -> bool {
        let (arguments, error_check) = match call.method.to_string().as_str() {
            "expect" => (1, false),
            "unwrap" => (0, false),
            "expect_err" => (1, true),
            "unwrap_err" => (0, true),
            _ => return false,
        };
        if call.args.len() != arguments || call.turbofish.is_some() {
            return false;
        }
        let mut receiver = call.receiver.as_ref();
        loop {
            match receiver {
                syn::Expr::Paren(inner) => receiver = &inner.expr,
                syn::Expr::Group(inner) => receiver = &inner.expr,
                _ => break,
            }
        }
        let syn::Expr::Call(operation) = receiver else {
            return false;
        };
        let syn::Expr::Path(path) = operation.func.as_ref() else {
            return false;
        };
        if path.qself.is_some() {
            return false;
        }
        let reference = CallReference::free(
            path.path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect(),
            operation.args.len(),
            path.path.leading_colon.is_some(),
        );
        let Some(target) = self
            .resolve(context, &reference)
            .and_then(|identity| self.function(&identity))
        else {
            return false;
        };
        if target.signature.asyncness.is_some() {
            return false;
        }
        let syn::ReturnType::Type(_, output) = &target.signature.output else {
            return false;
        };
        let syn::Type::Path(output) = output.as_ref() else {
            return false;
        };
        let mut segments = output.path.segments.iter();
        let Some(last) = segments.next_back() else {
            return false;
        };
        if output.qself.is_some()
            || segments.any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
            || output
                .path
                .segments
                .first()
                .is_some_and(|first| target.qualifier_bindings.contains(&first.ident.to_string()))
        {
            return false;
        }
        let syn::PathArguments::AngleBracketed(arguments) = &last.arguments else {
            return false;
        };
        if !arguments
            .args
            .iter()
            .all(|argument| matches!(argument, syn::GenericArgument::Type(_)))
        {
            return false;
        }
        let Some(resolved) = self.standard_path(
            target,
            &output
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>(),
            output.path.leading_colon.is_some(),
        ) else {
            return false;
        };
        match resolved
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["std" | "core", "result", "Result"] => arguments.args.len() == 2,
            ["std" | "core", "option", "Option"] => !error_check && arguments.args.len() == 1,
            _ => false,
        }
    }
}

struct ReceiverProvenance<'a, 'resolver> {
    function: &'a FunctionRecord,
    resolver: &'a ProvenCallResolver<'resolver>,
    bindings: BTreeMap<String, Option<ReceiverValue>>,
    scopes: Vec<BTreeMap<String, Option<Option<ReceiverValue>>>>,
    calls: BTreeSet<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceiverAccess {
    Owned,
    Shared,
    Mutable,
}

#[derive(Clone, Eq, PartialEq)]
struct ReceiverValue {
    owner: String,
    access: ReceiverAccess,
}

impl ReceiverValue {
    fn permits(&self, target: &FunctionRecord) -> bool {
        let Some(syn::FnArg::Receiver(receiver)) = target.signature.inputs.first() else {
            return false;
        };
        match receiver.kind {
            syn::ReceiverKind::Value => self.access == ReceiverAccess::Owned,
            syn::ReceiverKind::Reference(_, _, None) => true,
            syn::ReceiverKind::Reference(_, _, Some(_)) => self.access != ReceiverAccess::Shared,
            _ => false,
        }
    }
}

impl ReceiverProvenance<'_, '_> {
    fn enter_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    fn leave_scope(&mut self) {
        if let Some(previous) = self.scopes.pop() {
            for (name, value) in previous {
                if let Some(value) = value {
                    self.bindings.insert(name, value);
                } else {
                    self.bindings.remove(&name);
                }
            }
        }
    }

    fn declare_pattern(&mut self, pattern: &syn::Pat) {
        let mut names = super::BindingCollector::default();
        names.visit_pat(pattern);
        for name in names.names {
            if let Some(scope) = self.scopes.last_mut() {
                scope
                    .entry(name.clone())
                    .or_insert_with(|| self.bindings.get(&name).cloned());
            }
            self.set_binding(name, None);
        }
    }

    fn set_binding(&mut self, name: String, owner: Option<ReceiverValue>) {
        // Unknown is still a lexical binding: it must shadow a same-named
        // unit constructor rather than disappear from the value namespace.
        self.bindings.insert(name, owner);
    }

    fn type_owner(&self, ty: &syn::Type) -> Option<ReceiverValue> {
        self.type_value(self.function, ty)
    }

    fn type_value(&self, context: &FunctionRecord, ty: &syn::Type) -> Option<ReceiverValue> {
        let mut current = ty;
        let mut access = ReceiverAccess::Owned;
        loop {
            match current {
                syn::Type::Paren(inner) => current = &inner.elem,
                syn::Type::Group(inner) => current = &inner.elem,
                syn::Type::Reference(reference) => {
                    if access == ReceiverAccess::Shared || reference.mutability.is_none() {
                        access = ReceiverAccess::Shared;
                    } else {
                        access = ReceiverAccess::Mutable;
                    }
                    current = &reference.elem;
                }
                _ => break,
            }
        }
        let owner = if matches!(current, syn::Type::Path(path) if path.qself.is_none() && path.path.is_ident("Self"))
        {
            self.resolver.owner_for_function(context)
        } else {
            self.resolver
                .type_owner(&context.module, &context.qualifier_bindings, current)
        }?;
        Some(ReceiverValue { owner, access })
    }

    fn return_owner(&self, target: &FunctionRecord) -> Option<ReceiverValue> {
        let syn::ReturnType::Type(_, ty) = &target.signature.output else {
            return None;
        };
        self.type_value(target, ty)
    }

    // Decompose a receiver chain iteratively so repository recursion policy can
    // audit this machinery without granting it a special recursive exception.
    fn expression_owner(&self, expression: &syn::Expr) -> Option<ReceiverValue> {
        enum Step<'a> {
            Method(&'a syn::Ident, usize),
            Field(String),
            Borrow(ReceiverAccess),
        }
        let mut steps = Vec::new();
        let mut current = expression;
        let base = loop {
            match current {
                syn::Expr::Paren(inner) => current = &inner.expr,
                syn::Expr::Group(inner) => current = &inner.expr,
                syn::Expr::Reference(reference) => {
                    steps.push(Step::Borrow(if reference.mutability.is_some() {
                        ReceiverAccess::Mutable
                    } else {
                        ReceiverAccess::Shared
                    }));
                    current = &reference.expr;
                }
                syn::Expr::Try(inner) => current = &inner.expr,
                syn::Expr::Unary(inner) if matches!(inner.op, syn::UnOp::Deref(_)) => {
                    current = &inner.expr;
                }
                syn::Expr::MethodCall(call) => {
                    steps.push(Step::Method(&call.method, call.args.len()));
                    current = &call.receiver;
                }
                syn::Expr::Field(field) => {
                    let member = match &field.member {
                        syn::Member::Named(name) => name.to_string(),
                        syn::Member::Unnamed(position) => position.index.to_string(),
                    };
                    steps.push(Step::Field(member));
                    current = &field.base;
                }
                syn::Expr::Path(path) if path.qself.is_none() => {
                    if let Some(name) = path.path.get_ident() {
                        if name == "self" {
                            let Some(syn::FnArg::Receiver(receiver)) =
                                self.function.signature.inputs.first()
                            else {
                                break None;
                            };
                            let access = match receiver.kind {
                                syn::ReceiverKind::Value => ReceiverAccess::Owned,
                                syn::ReceiverKind::Reference(_, _, None) => ReceiverAccess::Shared,
                                syn::ReceiverKind::Reference(_, _, Some(_)) => {
                                    ReceiverAccess::Mutable
                                }
                                _ => break None,
                            };
                            break self
                                .resolver
                                .owner_for_function(self.function)
                                .map(|owner| ReceiverValue { owner, access });
                        }
                        if let Some(binding) = self.bindings.get(&name.to_string()) {
                            break binding.clone();
                        }
                    }
                    if path
                        .path
                        .segments
                        .iter()
                        .any(|part| !matches!(part.arguments, syn::PathArguments::None))
                    {
                        break None;
                    }
                    break self
                        .resolver
                        .unit_constructor(
                            &self.function.module,
                            &path
                                .path
                                .segments
                                .iter()
                                .map(|part| part.ident.to_string())
                                .collect::<Vec<_>>(),
                        )
                        .map(|owner| ReceiverValue {
                            owner,
                            access: ReceiverAccess::Owned,
                        });
                }
                syn::Expr::Struct(value) => {
                    let path = value
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect::<Vec<_>>();
                    break self
                        .resolver
                        .nominal_type(&self.function.module, &path)
                        .map(|owner| ReceiverValue {
                            owner,
                            access: ReceiverAccess::Owned,
                        });
                }
                syn::Expr::Call(call) => {
                    let syn::Expr::Path(path) = call.func.as_ref() else {
                        break None;
                    };
                    let absolute = path.path.leading_colon.is_some();
                    let path = path
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect::<Vec<_>>();
                    if let Some(target) =
                        self.resolver
                            .exact_call(self.function, &path, call.args.len(), absolute)
                    {
                        break self.return_owner(target);
                    }
                    // An unresolved value-namespace call is not a type
                    // constructor. An overlapping function declaration cannot
                    // borrow the nominal type's methods.
                    break None;
                }
                _ => break None,
            }
        }?;
        let mut owner = base;
        for step in steps.into_iter().rev() {
            match step {
                Step::Method(method, arguments) => {
                    let target = self.resolver.exact_method(
                        self.function,
                        &owner.owner,
                        &method.to_string(),
                        arguments,
                    )?;
                    if !owner.permits(target) {
                        return None;
                    }
                    owner = self.return_owner(target)?;
                }
                Step::Field(member) => {
                    let field = self.resolver.field_owner(&owner.owner, &member)?;
                    // A projected field cannot acquire stronger ownership than
                    // its base. Declared field references are checked below.
                    let access = self.resolver.field_is_reference(&owner.owner, &member)?;
                    owner.owner = field;
                    if access && owner.access == ReceiverAccess::Owned {
                        owner.access = ReceiverAccess::Shared;
                    }
                }
                Step::Borrow(access) => {
                    if owner.access != ReceiverAccess::Shared {
                        owner.access = access;
                    }
                }
            }
        }
        Some(owner)
    }
}

impl<'ast> Visit<'ast> for ReceiverProvenance<'_, '_> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.enter_scope();
        syn::visit::visit_block(self, block);
        self.leave_scope();
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(initializer) = &local.init {
            self.visit_expr(&initializer.expr);
            if let Some((_, diverge)) = &initializer.diverge {
                self.visit_expr(diverge);
            }
        }
        let (pattern, declared) = match &local.pat {
            syn::Pat::Type(typed) => (typed.pat.as_ref(), self.type_owner(&typed.ty)),
            pattern => (
                pattern,
                local
                    .init
                    .as_ref()
                    .and_then(|initializer| self.expression_owner(&initializer.expr)),
            ),
        };
        self.declare_pattern(pattern);
        if let Some(name) = pattern_ident(pattern) {
            self.set_binding(name, declared);
        } else if let Some(owner) = declared {
            self.bind_struct_pattern(owner, pattern);
        }
    }

    fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
        self.visit_expr(&assignment.left);
        self.visit_expr(&assignment.right);
        if let syn::Expr::Path(path) = assignment.left.as_ref()
            && let Some(name) = path.path.get_ident()
        {
            let owner = self.expression_owner(&assignment.right);
            self.set_binding(name.to_string(), owner);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.visit_expr(&call.receiver);
        for argument in &call.args {
            self.visit_expr(argument);
        }
        let start = call.span().start();
        if !self
            .function
            .execution_call_sites
            .contains(&(start.line, start.column))
        {
            return;
        }
        let Some(owner) = self.expression_owner(&call.receiver) else {
            return;
        };
        let Some(target) = self.resolver.exact_method(
            self.function,
            &owner.owner,
            &call.method.to_string(),
            call.args.len(),
        ) else {
            return;
        };
        if !owner.permits(target) {
            return;
        }
        // Execution and consumption are distinct facts. A uniquely resolved
        // borrowed method is real work too; lifecycle queries must separately
        // require a consuming terminal rather than erase its caller chain.
        self.calls.insert(qualified_function_name(target));
    }

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}

    fn visit_expr_if(&mut self, expression: &'ast syn::ExprIf) {
        self.visit_expr(&expression.cond);
        let before = self.bindings.clone();
        self.enter_scope();
        if let syn::Expr::Let(condition) = expression.cond.as_ref() {
            self.declare_pattern(&condition.pat);
        }
        self.visit_block(&expression.then_branch);
        self.leave_scope();
        let then = self.bindings.clone();
        self.bindings = before.clone();
        if let Some((_, alternate)) = &expression.else_branch {
            self.visit_expr(alternate);
        }
        self.bindings = merge_branch_bindings(then, &self.bindings);
    }

    fn visit_expr_for_loop(&mut self, expression: &'ast syn::ExprForLoop) {
        self.visit_expr(&expression.expr);
        let before = self.bindings.clone();
        self.enter_scope();
        self.declare_pattern(&expression.pat);
        self.visit_block(&expression.body);
        self.leave_scope();
        self.bindings = merge_branch_bindings(before, &self.bindings);
    }

    fn visit_expr_while(&mut self, expression: &'ast syn::ExprWhile) {
        self.visit_expr(&expression.cond);
        let before = self.bindings.clone();
        self.enter_scope();
        if let syn::Expr::Let(condition) = expression.cond.as_ref() {
            self.declare_pattern(&condition.pat);
        }
        self.visit_block(&expression.body);
        self.leave_scope();
        self.bindings = merge_branch_bindings(before, &self.bindings);
    }

    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        self.visit_expr(&expression.expr);
        let before = self.bindings.clone();
        let mut merged = before.clone();
        let scrutinee_owner = self.expression_owner(&expression.expr);
        for arm in &expression.arms {
            self.bindings = before.clone();
            self.enter_scope();
            self.declare_pattern(&arm.pat);
            if let Some(owner) = &scrutinee_owner {
                self.bind_variant_pattern(&owner.owner, &arm.pat);
            }
            if let syn::Pat::Guard(guarded) = &arm.pat {
                self.visit_expr(&guarded.guard);
            }
            self.visit_expr(&arm.body);
            self.leave_scope();
            merged = merge_branch_bindings(merged, &self.bindings);
        }
        self.bindings = merged;
    }
}

impl ReceiverProvenance<'_, '_> {
    fn bind_struct_pattern(&mut self, owner: ReceiverValue, pattern: &syn::Pat) {
        let mut pending = vec![(owner, pattern)];
        while let Some((owner, pattern)) = pending.pop() {
            if let Some(name) = pattern_ident(pattern) {
                self.set_binding(name, Some(owner));
                continue;
            }
            let syn::Pat::Struct(value) = pattern else {
                continue;
            };
            let resolved = if value.path.is_ident("Self") {
                self.resolver.owner_for_function(self.function)
            } else {
                self.resolver.nominal_type(
                    &self.function.module,
                    &value
                        .path
                        .segments
                        .iter()
                        .map(|part| part.ident.to_string())
                        .collect::<Vec<_>>(),
                )
            };
            if resolved.as_deref() != Some(owner.owner.as_str()) {
                continue;
            }
            for field in &value.fields {
                let member = field.member.to_token_stream().to_string();
                if let Some(field_owner) = self.resolver.field_owner(&owner.owner, &member)
                    && let Some(reference) = self.resolver.field_is_reference(&owner.owner, &member)
                {
                    pending.push((
                        ReceiverValue {
                            owner: field_owner,
                            access: if reference {
                                ReceiverAccess::Shared
                            } else {
                                owner.access
                            },
                        },
                        &field.pat,
                    ));
                }
            }
        }
    }

    fn bind_variant_pattern(&mut self, enum_owner: &str, pattern: &syn::Pat) {
        let (path, fields): (&syn::Path, Vec<(String, &syn::Pat)>) = match pattern {
            syn::Pat::TupleStruct(tuple) => (
                &tuple.path,
                tuple
                    .elems
                    .iter()
                    .enumerate()
                    .map(|(position, pattern)| (position.to_string(), pattern))
                    .collect(),
            ),
            syn::Pat::Struct(value) => (
                &value.path,
                value
                    .fields
                    .iter()
                    .map(|field| (field.member.to_token_stream().to_string(), &*field.pat))
                    .collect(),
            ),
            _ => return,
        };
        let Some(variant) = path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
        else {
            return;
        };
        if !self
            .resolver
            .variant_belongs_to(self.function, enum_owner, path)
        {
            return;
        }
        let variant_owner = format!("{enum_owner}::{variant}");
        for (member, pattern) in fields {
            let owner = self.resolver.field_owner(&variant_owner, &member);
            if let Some(name) = pattern_ident(pattern) {
                // Variant construction/borrowing has not been propagated;
                // nominal enum membership cannot establish owned payloads.
                self.set_binding(
                    name,
                    owner.map(|owner| ReceiverValue {
                        owner,
                        access: ReceiverAccess::Shared,
                    }),
                );
            }
        }
    }
}

fn merge_branch_bindings(
    mut left: BTreeMap<String, Option<ReceiverValue>>,
    right: &BTreeMap<String, Option<ReceiverValue>>,
) -> BTreeMap<String, Option<ReceiverValue>> {
    for (name, value) in &mut left {
        if right.get(name) != Some(value) {
            *value = None;
        }
    }
    for name in right.keys() {
        left.entry(name.clone()).or_insert(None);
    }
    left
}

fn pattern_ident(pattern: &syn::Pat) -> Option<String> {
    match pattern {
        syn::Pat::Ident(ident) if ident.subpat.is_none() && ident.by_ref.is_none() => {
            Some(ident.ident.to_string())
        }
        _ => None,
    }
}
