use super::{BindingCollector, CallReference, ImportPath};
use crate::rust_semantics::expression_attributes;
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned as _;
use syn::visit::Visit;

#[derive(Clone)]
pub(super) struct ImplOwnerBinding {
    pub nominal: Vec<String>,
    pub universal: bool,
    pub type_argument_count: usize,
    pub trait_implementation: bool,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum OwnerParameter {
    Type(String),
    Const(String),
    Lifetime(String),
}

fn plain_path_parameter(path: &syn::Path) -> Option<String> {
    (path.leading_colon.is_none()
        && path.segments.len() == 1
        && matches!(path.segments[0].arguments, syn::PathArguments::None))
    .then(|| path.segments[0].ident.to_string())
}

fn owner_argument(
    argument: &syn::GenericArgument,
    parameters: &[OwnerParameter],
) -> Option<OwnerParameter> {
    match argument {
        syn::GenericArgument::Lifetime(lifetime) => {
            Some(OwnerParameter::Lifetime(lifetime.ident.to_string()))
        }
        syn::GenericArgument::Type(syn::Type::Path(path)) if path.qself.is_none() => {
            let name = plain_path_parameter(&path.path)?;
            // A bare const parameter is syntactically a Type argument in syn.
            // Its declaration, not its spelling, determines the namespace.
            if parameters.contains(&OwnerParameter::Const(name.clone())) {
                Some(OwnerParameter::Const(name))
            } else {
                Some(OwnerParameter::Type(name))
            }
        }
        syn::GenericArgument::Const(syn::Expr::Path(path)) if path.qself.is_none() => {
            Some(OwnerParameter::Const(plain_path_parameter(&path.path)?))
        }
        _ => None,
    }
}

pub(super) fn generic_qualifiers(generics: &syn::Generics) -> BTreeSet<String> {
    generics
        .params
        .iter()
        .filter_map(|parameter| match parameter {
            syn::GenericParam::Type(parameter) => Some(parameter.ident.to_string()),
            syn::GenericParam::Const(parameter) => Some(parameter.ident.to_string()),
            syn::GenericParam::Lifetime(_) => None,
        })
        .collect()
}

pub(super) fn impl_owner_binding(item: &syn::ItemImpl) -> Option<ImplOwnerBinding> {
    let syn::Type::Path(owner) = item.self_ty.as_ref() else {
        return None;
    };
    if owner.qself.is_some() || owner.path.leading_colon.is_some() {
        return None;
    }
    let last = owner.path.segments.last()?;
    if owner
        .path
        .segments
        .iter()
        .take(owner.path.segments.len() - 1)
        .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
    {
        return None;
    }
    let parameters = item
        .generics
        .params
        .iter()
        .map(|parameter| match parameter {
            syn::GenericParam::Type(parameter) => OwnerParameter::Type(parameter.ident.to_string()),
            syn::GenericParam::Const(parameter) => {
                OwnerParameter::Const(parameter.ident.to_string())
            }
            syn::GenericParam::Lifetime(parameter) => {
                OwnerParameter::Lifetime(parameter.lifetime.ident.to_string())
            }
        })
        .collect::<Vec<_>>();
    let arguments = match &last.arguments {
        syn::PathArguments::None => Some(Vec::new()),
        syn::PathArguments::AngleBracketed(arguments) => arguments
            .args
            .iter()
            .filter(|argument| !matches!(argument, syn::GenericArgument::Lifetime(lifetime) if lifetime.ident == "_"))
            .map(|argument| owner_argument(argument, &parameters))
            .collect::<Option<Vec<_>>>(),
        syn::PathArguments::Parenthesized(_) => None,
    };
    let type_argument_count = arguments.as_ref().map_or(0, |arguments| {
        arguments
            .iter()
            .filter(|argument| matches!(argument, OwnerParameter::Type(_)))
            .count()
    });
    let universal = arguments.is_some_and(|arguments| arguments == parameters);
    Some(ImplOwnerBinding {
        type_argument_count,
        nominal: owner
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect(),
        universal,
        trait_implementation: item.trait_.is_some(),
    })
}

pub(super) fn collect_imports(items: &[syn::Item]) -> BTreeMap<String, BTreeSet<ImportPath>> {
    fn collect_tree(
        tree: &syn::UseTree,
        prefix: &[String],
        absolute: bool,
        imports: &mut BTreeMap<String, BTreeSet<ImportPath>>,
    ) {
        let mut pending = vec![(tree, prefix.to_vec())];
        while let Some((tree, prefix)) = pending.pop() {
            match tree {
                syn::UseTree::Path(path) => {
                    let mut nested = prefix;
                    nested.push(path.ident.to_string());
                    pending.push((&path.tree, nested));
                }
                syn::UseTree::Name(name) => {
                    let mut path = prefix;
                    let binding = if name.ident == "self" && !path.is_empty() {
                        path.last().expect("nonempty grouped import prefix").clone()
                    } else {
                        path.push(name.ident.to_string());
                        name.ident.to_string()
                    };
                    imports.entry(binding).or_default().insert(ImportPath {
                        parts: path,
                        absolute,
                    });
                }
                syn::UseTree::Rename(rename) => {
                    let mut path = prefix;
                    if rename.ident != "self" || path.is_empty() {
                        path.push(rename.ident.to_string());
                    }
                    imports
                        .entry(rename.rename.to_string())
                        .or_default()
                        .insert(ImportPath {
                            parts: path,
                            absolute,
                        });
                }
                syn::UseTree::Group(group) => {
                    pending.extend(
                        group
                            .items
                            .iter()
                            .rev()
                            .map(|nested| (nested, prefix.clone())),
                    );
                }
                syn::UseTree::Glob(_) => {}
            }
        }
    }

    struct Imports(BTreeMap<String, BTreeSet<ImportPath>>);
    impl Visit<'_> for Imports {
        fn visit_item_use(&mut self, item: &syn::ItemUse) {
            collect_tree(&item.tree, &[], item.leading_colon.is_some(), &mut self.0);
        }
    }
    let mut imports = Imports(BTreeMap::new());
    for item in items {
        if let syn::Item::Use(item) = item {
            imports.visit_item_use(item);
        }
    }
    imports.0
}

pub(super) fn collect_type_aliases(items: &[syn::Item]) -> BTreeMap<String, BTreeSet<String>> {
    struct Aliases(BTreeMap<String, BTreeSet<String>>);
    impl Visit<'_> for Aliases {
        fn visit_item_type(&mut self, item: &syn::ItemType) {
            if let syn::Type::Path(path) = item.ty.as_ref()
                && let Some(target) = path.path.segments.last()
            {
                self.0
                    .entry(item.ident.to_string())
                    .or_default()
                    .insert(target.ident.to_string());
            }
        }
    }
    let mut aliases = Aliases(BTreeMap::new());
    for item in items {
        if let syn::Item::Type(item) = item {
            aliases.visit_item_type(item);
        }
    }
    aliases.0
}

#[derive(Default)]
pub struct FunctionCallCollector {
    pub calls: BTreeSet<CallReference>,
    pub execution_calls: BTreeSet<CallReference>,
    pub execution_call_sites: BTreeSet<(usize, usize)>,
    pub(super) execution_macro_sites: BTreeSet<(usize, usize)>,
    pub(super) callback_invocations: Vec<CallbackInvocation>,
    pub(super) unreachable_depth: usize,
    pub(super) conditional_depth: usize,
    pub local_bindings: BTreeSet<String>,
    pub qualifier_bindings: BTreeSet<String>,
    pub receiver_bindings: BTreeMap<String, Vec<String>>,
    pub self_method_owner: Option<String>,
}

#[derive(Clone)]
pub(super) struct CallbackInvocation {
    pub callee: CallReference,
    pub receiver: Option<syn::Expr>,
    /// Lexical call-site identity within the owning normalized function.
    pub site: (usize, usize),
    pub argument: usize,
    pub calls: BTreeSet<CallReference>,
    pub body: Option<syn::Expr>,
    /// Exact path of a forwarded callable argument. Local parameters are kept
    /// here for structural wrapper proof, but never become direct call edges.
    pub argument_path: Option<Vec<String>>,
    /// A bare function item is not a call by itself. It becomes an executed
    /// edge only when the exact external callback contract is resolved.
    pub function_item: Option<CallReference>,
    pub nested: Vec<CallbackInvocation>,
    /// The invocation is evaluated whenever its enclosing body begins.
    pub guaranteed: bool,
}

impl FunctionCallCollector {
    fn collect_callback(
        &mut self,
        callee: &CallReference,
        receiver: Option<&syn::Expr>,
        site: (usize, usize),
        arguments: &syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>,
    ) {
        if self.unreachable_depth != 0 {
            return;
        }
        for (argument, expression) in arguments.iter().enumerate() {
            let function_item = match expression {
                syn::Expr::Path(path)
                    if path.qself.is_none()
                        && !path.path.segments.is_empty()
                        && !path.path.segments.first().is_some_and(|segment| {
                            self.qualifier_bindings.contains(&segment.ident.to_string())
                        })
                        && !path.path.segments.last().is_some_and(|segment| {
                            self.local_bindings.contains(&segment.ident.to_string())
                        }) =>
                {
                    Some(CallReference::free(
                        path.path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect(),
                        0,
                        path.path.leading_colon.is_some(),
                    ))
                }
                _ => None,
            };
            let argument_path = match expression {
                syn::Expr::Path(path) if path.qself.is_none() => Some(
                    path.path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect(),
                ),
                _ => None,
            };
            let Some(closure) = (match expression {
                syn::Expr::Closure(closure) => Some(closure),
                _ => None,
            }) else {
                if argument_path.is_some() {
                    self.callback_invocations.push(CallbackInvocation {
                        callee: callee.clone(),
                        receiver: receiver.cloned(),
                        site,
                        argument,
                        calls: BTreeSet::new(),
                        body: None,
                        argument_path,
                        function_item,
                        nested: Vec::new(),
                        guaranteed: self.conditional_depth == 0,
                    });
                }
                continue;
            };
            let mut bindings = BindingCollector::default();
            for input in &closure.inputs {
                bindings.visit_pat(input);
            }
            bindings.visit_expr(&closure.body);
            let mut child = Self {
                calls: BTreeSet::new(),
                execution_calls: BTreeSet::new(),
                execution_call_sites: BTreeSet::new(),
                execution_macro_sites: BTreeSet::new(),
                callback_invocations: Vec::new(),
                unreachable_depth: 0,
                conditional_depth: 0,
                local_bindings: self.local_bindings.clone(),
                qualifier_bindings: self.qualifier_bindings.clone(),
                receiver_bindings: self.receiver_bindings.clone(),
                self_method_owner: self.self_method_owner.clone(),
            };
            for binding in bindings.names {
                child.receiver_bindings.remove(&binding);
                child.local_bindings.insert(binding);
            }
            child.visit_expr(&closure.body);
            self.callback_invocations.push(CallbackInvocation {
                callee: callee.clone(),
                receiver: receiver.cloned(),
                site,
                argument,
                calls: child.execution_calls,
                body: Some((*closure.body).clone()),
                argument_path: None,
                function_item: None,
                nested: child.callback_invocations,
                guaranteed: self.conditional_depth == 0,
            });
        }
    }

    fn record_call(&mut self, reference: CallReference, span: proc_macro2::Span) {
        if self.unreachable_depth == 0 && self.conditional_depth == 0 {
            self.execution_calls.insert(reference.clone());
            let start = span.start();
            self.execution_call_sites.insert((start.line, start.column));
        }
        self.calls.insert(reference);
    }
}

fn constant_boolean(expression: &syn::Expr) -> Option<bool> {
    let mut expression = expression;
    let mut inverted = false;
    loop {
        match expression {
            syn::Expr::Paren(paren) => expression = &paren.expr,
            syn::Expr::Group(group) => expression = &group.expr,
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Not(_)) => {
                inverted = !inverted;
                expression = &unary.expr;
            }
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Bool(value),
                ..
            }) => return Some(value.value != inverted),
            _ => return None,
        }
    }
}

fn statement_may_skip_following(statement: &syn::Stmt) -> bool {
    #[derive(Default)]
    struct Divergence {
        found: bool,
    }

    impl<'ast> Visit<'ast> for Divergence {
        fn visit_expr_try(&mut self, _: &'ast syn::ExprTry) {
            self.found = true;
        }

        fn visit_expr_return(&mut self, _: &'ast syn::ExprReturn) {
            self.found = true;
        }

        fn visit_expr_loop(&mut self, _: &'ast syn::ExprLoop) {
            self.found = true;
        }

        fn visit_expr_while(&mut self, expression: &'ast syn::ExprWhile) {
            if constant_boolean(&expression.cond) != Some(false) {
                self.found = true;
            }
        }

        fn visit_expr_for_loop(&mut self, _: &'ast syn::ExprForLoop) {
            self.found = true;
        }

        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
        fn visit_item_fn(&mut self, _: &'ast syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _: &'ast syn::ImplItemFn) {}
    }

    let mut divergence = Divergence::default();
    divergence.visit_stmt(statement);
    divergence.found
}

/// Exact source-order invocations of immutable, zero-argument local closures.
/// Each observation retains the body bound at that call site, never a later
/// same-named initializer. Unsupported mutation or control flow earns no credit.
pub(crate) fn executed_local_closures(block: &syn::Block) -> Vec<(&syn::Expr, usize)> {
    let mut closures = BTreeMap::<String, &syn::Expr>::new();
    let mut executed = Vec::new();
    for statement in &block.stmts {
        if let syn::Stmt::Local(local) = statement {
            let mut bindings = BindingCollector::default();
            bindings.visit_pat(&local.pat);
            for name in bindings.names {
                closures.remove(&name);
            }
            if local.attrs.is_empty()
                && let syn::Pat::Ident(binding) = &local.pat
                && binding.mutability.is_none()
                && binding.by_ref.is_none()
                && binding.subpat.is_none()
                && let Some(initializer) = &local.init
                && initializer.diverge.is_none()
                && let syn::Expr::Closure(closure) = initializer.expr.as_ref()
                && closure.inputs.is_empty()
                && closure.asyncness.is_none()
            {
                closures.insert(binding.ident.to_string(), &closure.body);
            }
        } else if let syn::Stmt::Expr(syn::Expr::Call(call), _) = statement
            && call.attrs.is_empty()
            && call.args.is_empty()
            && let syn::Expr::Path(path) = call.func.as_ref()
            && path.qself.is_none()
            && let Some(name) = path.path.get_ident()
            && let Some(body) = closures.get(&name.to_string())
        {
            executed.push((*body, 1));
        }
        if statement_may_skip_following(statement) {
            break;
        }
    }
    executed
}

pub(crate) enum ExecutionBody<'a> {
    Block(&'a syn::Block),
    Expression(&'a syn::Expr),
}

pub(crate) struct GuaranteedExecutionSites {
    pub(crate) calls: BTreeSet<(usize, usize)>,
    pub(crate) macros: BTreeSet<(usize, usize)>,
}

pub(crate) fn guaranteed_execution_sites(body: ExecutionBody<'_>) -> GuaranteedExecutionSites {
    let mut collector = FunctionCallCollector::default();
    match body {
        ExecutionBody::Block(block) => collector.visit_block(block),
        ExecutionBody::Expression(expression) => collector.visit_expr(expression),
    }
    GuaranteedExecutionSites {
        calls: collector.execution_call_sites,
        macros: collector.execution_macro_sites,
    }
}

fn conditional_attributes(attributes: &[syn::Attribute]) -> usize {
    usize::from(
        attributes.iter().any(|attribute| {
            attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr")
        }),
    )
}

impl Visit<'_> for FunctionCallCollector {
    fn visit_expr(&mut self, expression: &syn::Expr) {
        let conditional = conditional_attributes(expression_attributes(expression));
        self.conditional_depth += conditional;
        syn::visit::visit_expr(self, expression);
        self.conditional_depth -= conditional;
    }

    fn visit_local(&mut self, local: &syn::Local) {
        let conditional = conditional_attributes(&local.attrs);
        self.conditional_depth += conditional;
        syn::visit::visit_local(self, local);
        self.conditional_depth -= conditional;
    }

    fn visit_stmt_macro(&mut self, statement: &syn::StmtMacro) {
        let conditional = conditional_attributes(&statement.attrs);
        self.conditional_depth += conditional;
        syn::visit::visit_stmt_macro(self, statement);
        self.conditional_depth -= conditional;
    }

    fn visit_macro(&mut self, invocation: &syn::Macro) {
        if self.unreachable_depth == 0 && self.conditional_depth == 0 {
            let start = invocation.span().start();
            self.execution_macro_sites
                .insert((start.line, start.column));
        }
    }

    fn visit_expr_closure(&mut self, expression: &syn::ExprClosure) {
        // Creating a closure does not execute it. Invocation/spawn authority
        // needs a separate bound call proof, not lexical nesting credit.
        self.unreachable_depth += 1;
        syn::visit::visit_expr_closure(self, expression);
        self.unreachable_depth -= 1;
    }

    fn visit_expr_async(&mut self, expression: &syn::ExprAsync) {
        // An unpolled future is likewise not an executed terminal path.
        self.unreachable_depth += 1;
        syn::visit::visit_expr_async(self, expression);
        self.unreachable_depth -= 1;
    }

    fn visit_expr_if(&mut self, expression: &syn::ExprIf) {
        self.visit_expr(&expression.cond);
        let condition = constant_boolean(&expression.cond);
        self.unreachable_depth += usize::from(condition == Some(false));
        self.conditional_depth += usize::from(condition.is_none());
        self.visit_block(&expression.then_branch);
        self.conditional_depth -= usize::from(condition.is_none());
        self.unreachable_depth -= usize::from(condition == Some(false));
        if let Some((_, alternate)) = &expression.else_branch {
            self.unreachable_depth += usize::from(condition == Some(true));
            self.conditional_depth += usize::from(condition.is_none());
            self.visit_expr(alternate);
            self.conditional_depth -= usize::from(condition.is_none());
            self.unreachable_depth -= usize::from(condition == Some(true));
        }
    }

    fn visit_expr_while(&mut self, expression: &syn::ExprWhile) {
        self.visit_expr(&expression.cond);
        let disabled = usize::from(constant_boolean(&expression.cond) == Some(false));
        self.unreachable_depth += disabled;
        self.conditional_depth += usize::from(constant_boolean(&expression.cond) != Some(true));
        self.visit_block(&expression.body);
        self.conditional_depth -= usize::from(constant_boolean(&expression.cond) != Some(true));
        self.unreachable_depth -= disabled;
    }

    fn visit_expr_for_loop(&mut self, expression: &syn::ExprForLoop) {
        self.visit_expr(&expression.expr);
        let guaranteed =
            matches!(expression.expr.as_ref(), syn::Expr::Array(array) if !array.elems.is_empty());
        self.conditional_depth += usize::from(!guaranteed);
        self.visit_block(&expression.body);
        self.conditional_depth -= usize::from(!guaranteed);
    }

    fn visit_expr_match(&mut self, expression: &syn::ExprMatch) {
        self.visit_expr(&expression.expr);
        self.conditional_depth += 1;
        for arm in &expression.arms {
            self.visit_arm(arm);
        }
        self.conditional_depth -= 1;
    }

    fn visit_expr_binary(&mut self, expression: &syn::ExprBinary) {
        self.visit_expr(&expression.left);
        let disabled = usize::from(matches!(
            (&expression.op, constant_boolean(&expression.left)),
            (syn::BinOp::And(_), Some(false)) | (syn::BinOp::Or(_), Some(true))
        ));
        let conditional = usize::from(
            matches!(expression.op, syn::BinOp::And(_) | syn::BinOp::Or(_))
                && constant_boolean(&expression.left).is_none(),
        );
        self.unreachable_depth += disabled;
        self.conditional_depth += conditional;
        self.visit_expr(&expression.right);
        self.conditional_depth -= conditional;
        self.unreachable_depth -= disabled;
    }

    fn visit_block(&mut self, block: &syn::Block) {
        let previous_unreachable = self.unreachable_depth;
        let previous_conditional = self.conditional_depth;
        let mut potentially_skipped = false;
        for statement in &block.stmts {
            self.conditional_depth = previous_conditional + usize::from(potentially_skipped);
            self.visit_stmt(statement);
            potentially_skipped |= statement_may_skip_following(statement);
            if matches!(
                statement,
                syn::Stmt::Expr(
                    syn::Expr::Return(_) | syn::Expr::Break(_) | syn::Expr::Continue(_),
                    _
                )
            ) {
                self.unreachable_depth += 1;
            }
        }
        self.unreachable_depth = previous_unreachable;
        self.conditional_depth = previous_conditional;
    }

    fn visit_expr_call(&mut self, call: &syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            if path.qself.is_none()
                && !segments
                    .first()
                    .is_some_and(|first| self.qualifier_bindings.contains(first))
                && let Some(callee) = segments.last()
                && !(segments.len() == 1 && self.local_bindings.contains(callee))
            {
                let reference = CallReference::free(
                    segments,
                    call.args.len(),
                    path.path.leading_colon.is_some(),
                );
                self.collect_callback(
                    &reference,
                    None,
                    {
                        let start = call.span().start();
                        (start.line, start.column)
                    },
                    &call.args,
                );
                self.record_call(reference, call.span());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        let reference = if matches!(
            call.receiver.as_ref(),
            syn::Expr::Path(path) if path.path.is_ident("self")
        ) {
            self.self_method_owner.as_ref().map_or_else(
                || {
                    CallReference::method(
                        vec!["Self".to_string(), call.method.to_string()],
                        call.args.len(),
                    )
                },
                |owner| {
                    CallReference::trait_adapter_method(
                        owner.clone(),
                        call.method.to_string(),
                        call.args.len(),
                    )
                },
            )
        } else {
            let mut receiver = self
                .concrete_receiver_path(&call.receiver)
                .unwrap_or_default();
            receiver.push(call.method.to_string());
            CallReference::method(receiver, call.args.len())
        };
        self.collect_callback(
            &reference,
            Some(&call.receiver),
            {
                let start = call.span().start();
                (start.line, start.column)
            },
            &call.args,
        );
        self.record_call(reference, call.span());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_assign(&mut self, assignment: &syn::ExprAssign) {
        self.visit_expr(&assignment.left);
        self.visit_expr(&assignment.right);
        if let syn::Expr::Path(path) = assignment.left.as_ref()
            && let Some(name) = path.path.get_ident()
        {
            self.receiver_bindings.remove(&name.to_string());
        }
    }

    fn visit_item_fn(&mut self, _item: &syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _item: &syn::ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _item: &syn::TraitItemFn) {}
}

impl FunctionCallCollector {
    fn concrete_receiver_path(&self, expression: &syn::Expr) -> Option<Vec<String>> {
        let mut expression = expression;
        loop {
            expression = match expression {
                syn::Expr::Paren(inner) => &inner.expr,
                syn::Expr::Group(inner) => &inner.expr,
                syn::Expr::Reference(inner) => &inner.expr,
                _ => break,
            };
        }
        match expression {
            syn::Expr::Path(path) if path.qself.is_none() => {
                let ident = path.path.get_ident().map(ToString::to_string);
                if let Some(name) = ident
                    .as_ref()
                    .filter(|name| self.local_bindings.contains(*name))
                {
                    self.receiver_bindings.get(name).cloned()
                } else {
                    plain_path(&path.path)
                }
            }
            syn::Expr::Struct(expression) => plain_path(&expression.path),
            _ => None,
        }
    }
}

fn plain_path(path: &syn::Path) -> Option<Vec<String>> {
    path.segments
        .iter()
        .all(|segment| matches!(segment.arguments, syn::PathArguments::None))
        .then(|| {
            path.segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect()
        })
}

pub(super) fn parameter_receiver_bindings(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    generics: &syn::Generics,
    block: &syn::Block,
) -> BTreeMap<String, Vec<String>> {
    let mut shadows = BindingCollector::default();
    shadows.visit_block(block);
    let parameters = generics
        .type_params()
        .map(|parameter| parameter.ident.to_string())
        .collect::<BTreeSet<_>>();
    inputs
        .iter()
        .filter_map(|input| {
            let syn::FnArg::Typed(argument) = input else {
                return None;
            };
            let syn::Pat::Ident(binding) = argument.pat.as_ref() else {
                return None;
            };
            let name = binding.ident.to_string();
            if shadows.names.contains(&name) {
                return None;
            }
            let mut ty = argument.ty.as_ref();
            while let syn::Type::Reference(reference) = ty {
                ty = &reference.elem;
            }
            let syn::Type::Path(path) = ty else {
                return None;
            };
            if path.qself.is_some() {
                return None;
            }
            let path = plain_path(&path.path)?;
            if path.first().is_some_and(|name| parameters.contains(name)) {
                return None;
            }
            Some((name, path))
        })
        .collect()
}
