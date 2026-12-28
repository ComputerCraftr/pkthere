//! Exact positive call resolution shared by graph and measured-scope queries.
use super::callback_contracts::LoomBuilderKind;
use super::graph::{absolute_symbol, module_imports_in_modules};
use super::{
    CallReceiver, CallReference, ExternalCallbackContracts, FunctionRecord, ModuleImports,
    module_scope_for_path, qualified_function_name,
};
use crate::attributes_require_test;
use crate::function_logic::receiver_provenance::{FieldDeclaration, concrete_owner_fields};
use quote::ToTokens as _;
use std::collections::{BTreeMap, BTreeSet};

fn is_standard_control_macro(name: &str) -> bool {
    matches!(
        name,
        "assert_eq"
            | "assert_ne"
            | "assert"
            | "matches"
            | "vec"
            | "panic"
            | "todo"
            | "unimplemented"
            | "unreachable"
    )
}

pub(crate) fn proven_function_call_graph_in_sources(
    functions: &[&FunctionRecord],
    sources: &[(String, &syn::File)],
) -> BTreeMap<String, BTreeSet<String>> {
    proven_function_call_graph_with_callbacks(
        functions,
        sources,
        &ExternalCallbackContracts::default(),
    )
}

pub(crate) fn proven_function_call_graph_with_callbacks(
    functions: &[&FunctionRecord],
    sources: &[(String, &syn::File)],
    callbacks: &ExternalCallbackContracts,
) -> BTreeMap<String, BTreeSet<String>> {
    let modules = sources
        .iter()
        .map(|(path, syntax)| (module_scope_for_path(path), *syntax))
        .collect::<Vec<_>>();
    proven_function_call_graph_in_modules_with_callbacks(
        functions,
        &modules,
        BTreeSet::new(),
        callbacks,
    )
}

pub(crate) fn proven_function_call_graph_in_modules_with_callbacks(
    functions: &[&FunctionRecord],
    modules: &[(String, &syn::File)],
    roots: BTreeSet<String>,
    callbacks: &ExternalCallbackContracts,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut resolver = ProvenCallResolver::with_roots(functions, modules, roots);
    let mut graph = BTreeMap::new();
    for function in functions {
        let callback_calls = resolver.executed_callback_calls(function, callbacks);
        let mut targets: BTreeSet<_> = function
            .execution_calls
            .iter()
            .chain(&callback_calls)
            // Method paths alone erase borrowing and field provenance. Only
            // the AST receiver pass below can establish their execution.
            .filter(|call| call.receiver == CallReceiver::FreeOrAssociated)
            .filter_map(|call| resolver.resolve(function, call))
            .collect();
        targets.extend(super::receiver_provenance::proven_receiver_calls(
            function, &resolver,
        ));
        graph.insert(qualified_function_name(function), targets);
    }
    graph
}

pub(crate) fn rooted_symbol(roots: &BTreeSet<String>, module: &str, path: &[String]) -> String {
    if path.first().is_some_and(|part| part == "crate")
        && let Some(root) = roots
            .iter()
            .find(|root| module == root.as_str() || module.starts_with(&format!("{root}::")))
    {
        return std::iter::once(root.clone())
            .chain(path[1..].iter().cloned())
            .collect::<Vec<_>>()
            .join("::");
    }
    absolute_symbol(module, path)
}

fn unique_prior_local_initializer<'a>(
    block: &'a syn::Block,
    name: &str,
    use_expression: &syn::Expr,
) -> Option<&'a syn::Expr> {
    use syn::spanned::Spanned as _;
    use syn::visit::Visit as _;

    struct Initializers<'a> {
        name: String,
        use_start: (usize, usize),
        found: Vec<&'a syn::Expr>,
        reassigned: bool,
    }

    impl<'ast> syn::visit::Visit<'ast> for Initializers<'ast> {
        fn visit_local(&mut self, local: &'ast syn::Local) {
            let start = local.span().start();
            if (start.line, start.column) < self.use_start
                && matches!(&local.pat, syn::Pat::Ident(binding) if binding.ident == self.name)
                && let Some(initializer) = &local.init
            {
                self.found.push(&initializer.expr);
            }
            syn::visit::visit_local(self, local);
        }

        fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
            let start = assignment.span().start();
            if (start.line, start.column) < self.use_start
                && matches!(assignment.left.as_ref(), syn::Expr::Path(path) if path.path.is_ident(&self.name))
            {
                self.reassigned = true;
            }
            syn::visit::visit_expr_assign(self, assignment);
        }

        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_item_fn(&mut self, _: &'ast syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _: &'ast syn::ImplItemFn) {}
    }

    let mut initializers = Initializers {
        name: name.to_owned(),
        use_start: {
            let start = use_expression.span().start();
            (start.line, start.column)
        },
        found: Vec::new(),
        reassigned: false,
    };
    initializers.visit_block(block);
    (!initializers.reassigned && initializers.found.len() == 1).then(|| initializers.found[0])
}

fn unique_physical_function<'a>(candidates: &[&'a FunctionRecord]) -> Option<&'a FunctionRecord> {
    let first = *candidates.first()?;
    let first_start = first.signature.ident.span().start();
    candidates
        .iter()
        .all(|candidate| {
            let start = candidate.signature.ident.span().start();
            candidate.line == first.line
                && start.column == first_start.column
                && candidate.cfg_domain == first.cfg_domain
                && candidate.body == first.body
        })
        .then_some(first)
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct CallbackProofIdentity {
    caller: (String, String, String),
    callee: CallReference,
    site: (usize, usize),
    receiver: Option<String>,
    argument: usize,
    argument_body: Option<String>,
    argument_path: Option<Vec<String>>,
    function_item: Option<CallReference>,
}

pub(crate) struct ProvenCallResolver<'a> {
    imports: ModuleImports,
    concrete_owners: BTreeSet<String>,
    identities: BTreeMap<String, Vec<&'a FunctionRecord>>,
    associated: BTreeMap<String, Vec<&'a FunctionRecord>>,
    roots: BTreeSet<String>,
    macro_globs: BTreeMap<String, Vec<Vec<String>>>,
    owner_fields: BTreeMap<(String, String), Vec<FieldDeclaration>>,
    executed_callback_cache: BTreeMap<CallbackProofIdentity, bool>,
}

impl<'a> ProvenCallResolver<'a> {
    pub(crate) fn with_roots(
        functions: &[&'a FunctionRecord],
        modules: &[(String, &syn::File)],
        roots: BTreeSet<String>,
    ) -> Self {
        let include_tests = functions.iter().any(|function| function.is_test);
        let mut imports = module_imports_in_modules(modules, include_tests);
        let (concrete_owners, aliases) = concrete_owner_bindings(modules, include_tests);
        for (module, bindings) in aliases {
            for (name, paths) in bindings {
                imports
                    .entry(module.clone())
                    .or_default()
                    .entry(name)
                    .or_default()
                    .extend(paths);
            }
        }
        let mut identities = BTreeMap::<String, Vec<&FunctionRecord>>::new();
        let mut associated = BTreeMap::<String, Vec<&FunctionRecord>>::new();
        for function in functions {
            identities
                .entry(qualified_function_name(function))
                .or_default()
                .push(function);
            if let Some(owner) = &function.impl_owner {
                let nominal = rooted_symbol(&roots, &function.module, &owner.nominal);
                associated
                    .entry(format!("{nominal}::{}", function.name))
                    .or_default()
                    .push(function);
            }
        }
        let mut resolver = Self {
            imports,
            concrete_owners,
            identities,
            associated,
            roots,
            macro_globs: macro_glob_scopes(modules),
            owner_fields: concrete_owner_fields(modules, include_tests),
            executed_callback_cache: BTreeMap::new(),
        };
        // An impl may name its owner through a lexical alias. Index that
        // declaration under the uniquely resolved nominal owner as well; an
        // unresolved or ambiguous alias earns no additional call edge.
        for function in functions {
            let Some(owner) = &function.impl_owner else {
                continue;
            };
            let Some(nominal) = resolver.nominal_type(&function.module, &owner.nominal) else {
                continue;
            };
            let candidates = resolver
                .associated
                .entry(format!("{nominal}::{}", function.name))
                .or_default();
            if !candidates
                .iter()
                .any(|candidate| std::ptr::eq(*candidate, *function))
            {
                candidates.push(function);
            }
        }
        resolver
    }

    /// Expand exact lexical imports/aliases. Any competing binding fails closed.
    pub(crate) fn symbols(
        &self,
        function: &FunctionRecord,
        path: &[String],
    ) -> Option<BTreeSet<String>> {
        if function.has_unresolved_local_imports {
            return None;
        }
        let initial = if path.first().is_some_and(|part| part == "Self") {
            let owner = function.impl_owner.as_ref()?;
            let nominal = rooted_symbol(&self.roots, &function.module, &owner.nominal);
            std::iter::once(nominal)
                .chain(path[1..].iter().cloned())
                .collect::<Vec<_>>()
                .join("::")
        } else {
            rooted_symbol(&self.roots, &function.module, path)
        };
        self.expand(initial)
    }

    fn expand(&self, initial: String) -> Option<BTreeSet<String>> {
        let expanded = super::graph::expand_imported_symbols(initial, &self.roots, &self.imports);
        (!expanded.ambiguous).then_some(expanded.symbols)
    }

    pub(crate) fn resolve(
        &self,
        function: &FunctionRecord,
        call: &CallReference,
    ) -> Option<String> {
        if function.has_unresolved_local_imports {
            return None;
        }
        if call.receiver == CallReceiver::TraitAdapterMethod
            || (call.receiver == CallReceiver::Method && call.path.len() < 2)
        {
            return None;
        }
        let mut matched = BTreeSet::new();
        let symbols = if call.absolute {
            self.expand(call.path.join("::"))
        } else if call.path.first().is_some_and(|part| part == "Self") {
            self.expand(format!("{}::{}", function.scope, call.path[1..].join("::")))
        } else {
            self.symbols(function, &call.path)
        };
        for symbol in symbols? {
            if call.receiver == CallReceiver::FreeOrAssociated
                && let Some(candidates) = self.associated.get(&symbol)
            {
                let candidates = candidates
                    .iter()
                    .copied()
                    .filter(|candidate| candidate.target_mask.overlaps(function.target_mask))
                    .collect::<Vec<_>>();
                if let Some(candidate) = unique_physical_function(&candidates)
                    && candidate.explicit_argument_count + usize::from(candidate.has_receiver)
                        == call.argument_count
                    && candidate
                        .impl_owner
                        .as_ref()
                        .is_some_and(|owner| owner.universal && !owner.trait_implementation)
                {
                    matched.insert(qualified_function_name(candidate));
                }
            } else if let Some(candidates) = self.identities.get(&symbol) {
                let candidates = candidates
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        let expected = candidate.explicit_argument_count
                            + usize::from(
                                candidate.has_receiver
                                    && call.receiver == CallReceiver::FreeOrAssociated,
                            );
                        candidate.target_mask.overlaps(function.target_mask)
                            && call.argument_count == expected
                            && (call.receiver != CallReceiver::Method
                                || candidate.consuming_receiver)
                            && (!candidate.has_receiver
                                || self.concrete_owners.contains(&candidate.scope))
                    })
                    .collect::<Vec<_>>();
                if unique_physical_function(&candidates).is_some() {
                    matched.insert(symbol.clone());
                }
            }
        }
        (matched.len() == 1).then(|| matched.pop_first()).flatten()
    }

    pub(crate) fn function(&self, identity: &str) -> Option<&'a FunctionRecord> {
        unique_physical_function(self.identities.get(identity)?)
    }

    pub(crate) fn execution_targets(
        &mut self,
        function: &FunctionRecord,
        callbacks: &ExternalCallbackContracts,
    ) -> BTreeSet<String> {
        let callback_calls = self.executed_callback_calls(function, callbacks);
        let mut targets: BTreeSet<String> = function
            .execution_calls
            .iter()
            .chain(&callback_calls)
            .filter_map(|call| self.resolve(function, call))
            .collect();
        targets.extend(super::receiver_provenance::proven_receiver_calls(
            function, self,
        ));
        targets
    }

    pub(crate) fn executed_callback_bodies<'function>(
        &mut self,
        function: &'function FunctionRecord,
        callbacks: &ExternalCallbackContracts,
    ) -> Vec<&'function syn::Expr> {
        self.executed_callback_invocations(function, callbacks)
            .into_iter()
            .filter_map(|invocation| invocation.body.as_ref())
            .collect()
    }

    pub(crate) fn executed_callback_calls(
        &mut self,
        function: &FunctionRecord,
        callbacks: &ExternalCallbackContracts,
    ) -> BTreeSet<CallReference> {
        self.executed_callback_invocations(function, callbacks)
            .into_iter()
            .flat_map(|invocation| {
                invocation
                    .calls
                    .iter()
                    .chain(invocation.function_item.iter())
                    .cloned()
            })
            .collect()
    }

    fn executed_callback_invocations<'function>(
        &mut self,
        function: &'function FunctionRecord,
        callbacks: &ExternalCallbackContracts,
    ) -> Vec<&'function super::call_collection::CallbackInvocation> {
        if function.has_unresolved_local_imports {
            return Vec::new();
        }
        let mut executed = Vec::new();
        let mut pending = function.callback_invocations.iter().collect::<Vec<_>>();
        while let Some(invocation) = pending.pop() {
            if invocation.guaranteed
                && self.callback_invocation_executes(function, invocation, callbacks)
            {
                executed.push(invocation);
                pending.extend(&invocation.nested);
            }
        }
        executed
    }

    fn callback_invocation_executes(
        &mut self,
        caller: &FunctionRecord,
        invocation: &super::call_collection::CallbackInvocation,
        callbacks: &ExternalCallbackContracts,
    ) -> bool {
        let proof_identity =
            |owner: &FunctionRecord, candidate: &super::call_collection::CallbackInvocation| {
                CallbackProofIdentity {
                    caller: (
                        qualified_function_name(owner),
                        owner.cfg_domain.clone(),
                        owner.body.clone(),
                    ),
                    callee: candidate.callee.clone(),
                    site: candidate.site,
                    receiver: candidate
                        .receiver
                        .as_ref()
                        .map(|receiver| receiver.to_token_stream())
                        .map(|tokens| tokens.to_string()),
                    argument: candidate.argument,
                    argument_body: candidate
                        .body
                        .as_ref()
                        .map(|body| body.to_token_stream())
                        .map(|tokens| tokens.to_string()),
                    argument_path: candidate.argument_path.clone(),
                    function_item: candidate.function_item.clone(),
                }
            };
        let root_key = proof_identity(caller, invocation);
        if let Some(executed) = self.executed_callback_cache.get(&root_key) {
            return *executed;
        }
        let mut pending = vec![(caller, invocation)];
        let mut visited = BTreeSet::new();
        let mut result = false;
        while let Some((owner, candidate)) = pending.pop() {
            let key = proof_identity(owner, candidate);
            if !visited.insert(key.clone()) {
                continue;
            }
            if let Some(executed) = self.executed_callback_cache.get(&key) {
                if *executed {
                    result = true;
                    break;
                }
                continue;
            }
            let exact_builder = candidate.callee.receiver == CallReceiver::Method
                && candidate.callee.path.len() == 1
                && matches!(candidate.callee.path[0].as_str(), "check" | "spawn")
                && candidate
                    .receiver
                    .as_ref()
                    .and_then(|receiver| self.callback_receiver_type(owner, receiver, callbacks))
                    .is_some_and(|kind| {
                        candidate.callee.argument_count == 1
                            && candidate.argument == 0
                            && matches!(
                                (kind, candidate.callee.path[0].as_str()),
                                (LoomBuilderKind::Model, "check")
                                    | (LoomBuilderKind::Thread, "spawn")
                            )
                    });
            if exact_builder
                || callbacks.invokes(owner, candidate, &self.imports, &self.concrete_owners)
            {
                result = true;
                break;
            }
            let Some(wrapper_identity) = self.resolve(owner, &candidate.callee) else {
                continue;
            };
            let Some(wrapper) = self.function(&wrapper_identity) else {
                continue;
            };
            let Some(parameter) = wrapper
                .signature
                .inputs
                .iter()
                .filter_map(|input| match input {
                    syn::FnArg::Typed(argument) => Some(argument.pat.as_ref()),
                    syn::FnArg::Receiver(_) => None,
                })
                .nth(candidate.argument)
                .and_then(|pattern| match pattern {
                    syn::Pat::Ident(name) => Some(name.ident.to_string()),
                    _ => None,
                })
            else {
                continue;
            };
            pending.extend(
                wrapper
                    .callback_invocations
                    .iter()
                    .filter(|forwarded| {
                        forwarded.guaranteed
                            && forwarded.argument_path.as_deref()
                                == Some(std::slice::from_ref(&parameter))
                    })
                    .map(|forwarded| (wrapper, forwarded)),
            );
        }
        self.executed_callback_cache.insert(root_key, result);
        result
    }

    fn callback_receiver_type(
        &self,
        caller: &FunctionRecord,
        expression: &syn::Expr,
        callbacks: &ExternalCallbackContracts,
    ) -> Option<LoomBuilderKind> {
        let mut expression = expression;
        let mut requires_thread_builder = false;
        loop {
            match expression {
                syn::Expr::Paren(inner) => expression = &inner.expr,
                syn::Expr::Group(inner) => expression = &inner.expr,
                syn::Expr::Reference(inner) => expression = &inner.expr,
                syn::Expr::Path(path) => {
                    let name = path.path.get_ident()?.to_string();
                    expression = unique_prior_local_initializer(&caller.syntax, &name, expression)?;
                }
                syn::Expr::MethodCall(call)
                    if matches!(call.method.to_string().as_str(), "stack_size" | "name") =>
                {
                    requires_thread_builder = true;
                    expression = &call.receiver;
                }
                _ => break,
            }
        }
        let kind = match expression {
            syn::Expr::Call(call) => {
                let syn::Expr::Path(path) = call.func.as_ref() else {
                    return None;
                };
                let parts = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>();
                if parts.last().is_some_and(|part| part == "new") && parts.len() > 1 {
                    return callbacks
                        .builder_kind(
                            caller,
                            &parts[..parts.len() - 1],
                            path.path.leading_colon.is_some(),
                            &self.imports,
                            &self.concrete_owners,
                        )
                        .filter(|kind| {
                            !requires_thread_builder || *kind == LoomBuilderKind::Thread
                        });
                }
                let target = self.resolve(
                    caller,
                    &CallReference::free(parts, call.args.len(), path.path.leading_colon.is_some()),
                )?;
                let function = self.function(&target)?;
                let syn::ReturnType::Type(_, ty) = &function.signature.output else {
                    return None;
                };
                let syn::Type::Path(path) = ty.as_ref() else {
                    return None;
                };
                (path.qself.is_none())
                    .then(|| {
                        path.path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect::<Vec<_>>()
                    })
                    .and_then(|path_parts| {
                        callbacks.builder_kind(
                            function,
                            &path_parts,
                            path.path.leading_colon.is_some(),
                            &self.imports,
                            &self.concrete_owners,
                        )
                    })
            }
            _ => None,
        }?;
        (!requires_thread_builder || kind == LoomBuilderKind::Thread).then_some(kind)
    }

    pub(super) fn nominal_type(&self, module: &str, path: &[String]) -> Option<String> {
        let initial = rooted_symbol(&self.roots, module, path);
        let expanded = self.expand(initial)?;
        let mut owners = expanded
            .into_iter()
            .filter(|owner| self.concrete_owners.contains(owner))
            .collect::<BTreeSet<_>>();
        (owners.len() == 1).then(|| owners.pop_first()).flatten()
    }

    pub(super) fn unit_constructor(&self, module: &str, path: &[String]) -> Option<String> {
        let owner = self.nominal_type(module, path)?;
        self.concrete_owners
            .contains(&format!("@unit::{owner}"))
            .then_some(owner)
    }

    fn nominal_type_from_declaration(
        &self,
        module: &str,
        qualifiers: &BTreeSet<String>,
        ty: &syn::Type,
    ) -> Option<String> {
        self.type_owner(module, qualifiers, ty)
    }

    pub(super) fn type_owner(
        &self,
        module: &str,
        qualifiers: &BTreeSet<String>,
        ty: &syn::Type,
    ) -> Option<String> {
        let mut ty = ty;
        loop {
            match ty {
                syn::Type::Paren(inner) => ty = &inner.elem,
                syn::Type::Group(inner) => ty = &inner.elem,
                syn::Type::Reference(inner) => ty = &inner.elem,
                _ => break,
            }
        }
        match ty {
            syn::Type::Path(path) if path.qself.is_none() => {
                let first = path.path.segments.first()?;
                if qualifiers.contains(&first.ident.to_string()) {
                    return None;
                }
                let final_segment = path.path.segments.last()?;
                if matches!(&final_segment.arguments, syn::PathArguments::None)
                    || matches!(&final_segment.arguments, syn::PathArguments::AngleBracketed(arguments)
                        if arguments.args.iter().all(|argument| matches!(argument, syn::GenericArgument::Lifetime(_))))
                {
                    return self.nominal_type(
                        module,
                        &path
                            .path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect::<Vec<_>>(),
                    );
                }
                // A wrapper's type argument is not an extracted receiver.
                // Projection requires value-flow proof of its exact operation
                // (and, for an enum, its constructed variant). Type spelling
                // alone must never donate successful ownership/execution.
                None
            }
            _ => None,
        }
    }

    pub(crate) fn field_owner(&self, owner: &str, member: &str) -> Option<String> {
        let declarations = self
            .owner_fields
            .get(&(owner.to_owned(), member.to_owned()))?;
        let owners = declarations
            .iter()
            .map(|field| {
                self.nominal_type_from_declaration(&field.module, &field.qualifiers, &field.ty)
            })
            .collect::<Option<BTreeSet<_>>>()?;
        (owners.len() == 1)
            .then(|| owners.into_iter().next())
            .flatten()
    }

    pub(crate) fn field_is_reference(&self, owner: &str, member: &str) -> Option<bool> {
        let declarations = self
            .owner_fields
            .get(&(owner.to_owned(), member.to_owned()))?;
        let mut borrowed = false;
        for field in declarations {
            let mut ty = &field.ty;
            loop {
                match ty {
                    syn::Type::Paren(inner) => ty = &inner.elem,
                    syn::Type::Group(inner) => ty = &inner.elem,
                    _ => break,
                }
            }
            borrowed |= matches!(ty, syn::Type::Reference(_));
        }
        Some(borrowed)
    }

    pub(super) fn variant_belongs_to(
        &self,
        caller: &FunctionRecord,
        enum_owner: &str,
        path: &syn::Path,
    ) -> bool {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        let Some((_, owner_path)) = segments.split_last() else {
            return false;
        };
        if owner_path.is_empty() {
            return false;
        }
        self.nominal_type(&caller.module, owner_path)
            .is_some_and(|resolved| resolved == enum_owner)
    }

    pub(super) fn exact_method(
        &self,
        caller: &FunctionRecord,
        owner: &str,
        name: &str,
        argument_count: usize,
    ) -> Option<&'a FunctionRecord> {
        let candidates = self.associated.get(&format!("{owner}::{name}"))?;
        let candidates = candidates
            .iter()
            .copied()
            .filter(|candidate| {
                candidate.target_mask.overlaps(caller.target_mask)
                    && candidate.has_receiver
                    && candidate.explicit_argument_count == argument_count
                    && candidate
                        .impl_owner
                        .as_ref()
                        .is_some_and(|binding| binding.universal && !binding.trait_implementation)
            })
            .collect::<Vec<_>>();
        match candidates.as_slice() {
            [candidate] => Some(*candidate),
            _ => None,
        }
    }

    pub(super) fn exact_call(
        &self,
        caller: &FunctionRecord,
        path: &[String],
        argument_count: usize,
        absolute: bool,
    ) -> Option<&'a FunctionRecord> {
        let reference = CallReference::free(path.to_vec(), argument_count, absolute);
        let identity = self.resolve(caller, &reference)?;
        self.function(&identity)
    }

    pub(super) fn owner_for_function(&self, function: &FunctionRecord) -> Option<String> {
        let owner = function.nominal_owner_path()?;
        Some(rooted_symbol(&self.roots, &function.module, owner))
    }

    /// The caller supplies an AST-proven nominal owned receiver, not a leaf
    /// method guess or a generic trait parameter. Specialized/competing impls
    /// still prevent a unique universal inherent dispatch proof.
    pub(crate) fn resolve_nominal_method(
        &self,
        caller: &FunctionRecord,
        call: &CallReference,
        allow_consuming: bool,
        allow_mutable: bool,
    ) -> Option<String> {
        if call.receiver != CallReceiver::Method {
            return None;
        }
        let mut matched = BTreeSet::new();
        for symbol in self.symbols(caller, &call.path)? {
            let Some(candidates) = self.associated.get(&symbol) else {
                continue;
            };
            let candidates = candidates
                .iter()
                .filter(|candidate| candidate.target_mask.overlaps(caller.target_mask))
                .collect::<Vec<_>>();
            if let [candidate] = candidates.as_slice()
                && (candidate.consuming_receiver && allow_consuming
                    || candidate.signature.receiver().is_some_and(|receiver| {
                        matches!(&receiver.kind, syn::ReceiverKind::Reference(_, _, mutable) if mutable.is_none() || allow_mutable)
                    }))
                && candidate.explicit_argument_count == call.argument_count
                && candidate
                    .impl_owner
                    .as_ref()
                    .is_some_and(|owner| owner.universal && !owner.trait_implementation)
            {
                matched.insert(qualified_function_name(candidate));
            }
        }
        (matched.len() == 1).then(|| matched.pop_first()).flatten()
    }

    /// Resolve direct external-prelude paths and exact lexical use aliases.
    /// Project facades, glob imports and competing declarations are not guessed.
    pub(crate) fn standard_path(
        &self,
        function: &FunctionRecord,
        path: &[String],
        mut absolute: bool,
    ) -> Option<Vec<String>> {
        if function.has_unresolved_local_imports {
            return None;
        }
        let mut path = path.to_vec();
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert((path.clone(), absolute)) {
                return None;
            }
            let first = path.first()?;
            let mut scope = function.module.as_str();
            loop {
                if self
                    .concrete_owners
                    .contains(&format!("@extern::{scope}::{first}"))
                {
                    return None;
                }
                if !absolute
                    && (self.concrete_owners.contains(&format!("{scope}::{first}"))
                        || self
                            .concrete_owners
                            .contains(&format!("@type::{scope}::{first}"))
                        || self
                            .concrete_owners
                            .contains(&format!("@macro::{scope}::{first}"))
                        || (scope != function.module
                            && self
                                .imports
                                .get(scope)
                                .is_some_and(|imports| imports.contains_key(first)))
                        || self.identities.contains_key(&format!("{scope}::{first}")))
                {
                    return None;
                }
                let Some((parent, _)) = scope.rsplit_once("::") else {
                    break;
                };
                scope = parent;
            }
            if !absolute
                && let Some(bindings) = self
                    .imports
                    .get(&function.module)
                    .and_then(|bindings| bindings.get(first))
            {
                if bindings.len() != 1 {
                    return None;
                }
                let binding = bindings.first()?;
                let mut expanded = binding.parts.clone();
                expanded.extend_from_slice(&path[1..]);
                if expanded != path || binding.absolute != absolute {
                    absolute = binding.absolute;
                    path = expanded;
                    continue;
                }
            }
            if matches!(first.as_str(), "std" | "core") {
                if !absolute
                    && path
                        .last()
                        .is_some_and(|name| is_standard_control_macro(name))
                    && !self.macro_globs_are_clear(&function.module, first)
                {
                    return None;
                }
                return Some(path);
            }
            if !absolute && matches!(first.as_str(), "Some" | "None") && path.len() == 1 {
                return Some(vec![
                    "core".into(),
                    "option".into(),
                    "Option".into(),
                    first.clone(),
                ]);
            }
            if !absolute && matches!(first.as_str(), "Result" | "Option") {
                let module = if first == "Result" {
                    "result"
                } else {
                    "option"
                };
                return Some([vec!["core".into(), module.into()], path].concat());
            }
            if !absolute && first == "drop" {
                return Some([vec!["core".into(), "mem".into()], path].concat());
            }
            if !absolute && is_standard_control_macro(first) {
                if !self.macro_globs_are_clear(&function.module, first) {
                    return None;
                }
                let mut ancestor = function.module.as_str();
                loop {
                    if self.macro_globs.get(ancestor).is_some_and(|paths| {
                        paths
                            .iter()
                            .filter(|path| path.first().is_some_and(|first| first.starts_with('@')))
                            .any(|path| !self.macro_import_is_clear(ancestor, path, first))
                    }) {
                        return None;
                    }
                    let Some((parent, _)) = ancestor.rsplit_once("::") else {
                        break;
                    };
                    ancestor = parent;
                }
                let origin = if first == "vec" { "std" } else { "core" };
                return Some([vec![origin.into()], path].concat());
            }
            return None;
        }
    }

    fn macro_globs_are_clear(&self, module: &str, name: &str) -> bool {
        let mut active = BTreeSet::new();
        let mut pending = vec![(module.to_owned(), false)];
        while let Some((module, leaving)) = pending.pop() {
            if leaving {
                active.remove(&module);
                continue;
            }
            if !active.insert(module.clone()) {
                return false;
            }
            let Some(paths) = self.macro_globs.get(&module) else {
                return false;
            };
            pending.push((module.clone(), true));
            for path in paths {
                let Some(target) = self.clear_macro_import_target(&module, path, name) else {
                    return false;
                };
                pending.push((target, false));
            }
        }
        true
    }

    fn macro_import_is_clear(&self, module: &str, path: &[String], name: &str) -> bool {
        self.clear_macro_import_target(module, path, name)
            .is_some_and(|target| self.macro_globs_are_clear(&target, name))
    }

    fn clear_macro_import_target(
        &self,
        module: &str,
        path: &[String],
        name: &str,
    ) -> Option<String> {
        let path = if path.first().is_some_and(|first| first == "@macro-use") {
            &path[1..]
        } else {
            path
        };
        let target = rooted_symbol(&self.roots, module, path);
        (!self
            .concrete_owners
            .contains(&format!("@macro::{target}::{name}"))
            && !self.concrete_owners.contains(&format!("{target}::{name}"))
            && !self
                .imports
                .get(&target)
                .is_some_and(|imports| imports.contains_key(name)))
        .then_some(target)
    }
}

// Only ordinary canonical module syntax participates. An external/cyclic glob
// or macro_use import is unresolved, not permission to assume a prelude macro.
fn macro_glob_scopes(sources: &[(String, &syn::File)]) -> BTreeMap<String, Vec<Vec<String>>> {
    fn globs(tree: &syn::UseTree, result: &mut Vec<Vec<String>>) {
        let mut pending = vec![(tree, Vec::new())];
        while let Some((tree, prefix)) = pending.pop() {
            match tree {
                syn::UseTree::Path(path) => {
                    let mut prefix = prefix;
                    prefix.push(path.ident.to_string());
                    pending.push((&path.tree, prefix));
                }
                syn::UseTree::Group(group) => {
                    pending.extend(group.items.iter().rev().map(|tree| (tree, prefix.clone())))
                }
                syn::UseTree::Glob(_) => result.push(prefix),
                _ => {}
            }
        }
    }
    let mut scopes = BTreeMap::<String, Vec<Vec<String>>>::new();
    for (module, syntax) in sources {
        let mut pending = vec![(module.clone(), syntax.items.as_slice())];
        while let Some((module, items)) = pending.pop() {
            let imports = scopes.entry(module.clone()).or_default();
            for item in items {
                match item {
                    syn::Item::Use(item) => globs(&item.tree, imports),
                    syn::Item::Mod(item) => {
                        if item
                            .attrs
                            .iter()
                            .any(|attr| attr.path().is_ident("macro_use"))
                        {
                            imports.push(vec![
                                "@macro-use".into(),
                                "self".into(),
                                item.ident.to_string(),
                            ]);
                        }
                        if let Some((_, items)) = &item.content {
                            pending.push((format!("{module}::{}", item.ident), items));
                        }
                    }
                    syn::Item::ExternCrate(item)
                        if item
                            .attrs
                            .iter()
                            .any(|attr| attr.path().is_ident("macro_use")) =>
                    {
                        imports.push(vec!["@unresolved-macro-use".into()])
                    }
                    _ => {}
                }
            }
        }
    }
    scopes
}

fn concrete_owner_bindings(
    sources: &[(String, &syn::File)],
    include_tests: bool,
) -> (BTreeSet<String>, ModuleImports) {
    let mut owners = BTreeSet::new();
    let mut aliases = ModuleImports::new();
    for (source, syntax) in sources {
        let mut pending = vec![(source.clone(), syntax.items.as_slice())];
        while let Some((module, items)) = pending.pop() {
            for item in items {
                if let syn::Item::Type(item) = item {
                    owners.insert(format!("@type::{module}::{}", item.ident));
                }
                match item {
                    syn::Item::Macro(item) => {
                        if let Some(name) = &item.ident {
                            owners.insert(format!("@macro::{module}::{name}"));
                            if item
                                .attrs
                                .iter()
                                .any(|attribute| attribute.path().is_ident("macro_export"))
                            {
                                let root = module.split("::").next().unwrap_or(&module);
                                owners.insert(format!("@macro::{root}::{name}"));
                            }
                        }
                    }
                    syn::Item::ExternCrate(item) => {
                        let binding = item.rename.as_ref().map_or(&item.ident, |(_, alias)| alias);
                        owners.insert(format!("@extern::{module}::{binding}"));
                    }
                    syn::Item::Struct(item)
                        if (include_tests || !attributes_require_test(&item.attrs))
                            && item.generics.params.is_empty() =>
                    {
                        owners.insert(format!("{module}::{}", item.ident));
                        if matches!(item.fields, syn::Fields::Unit) {
                            owners.insert(format!("@unit::{module}::{}", item.ident));
                        }
                    }
                    syn::Item::Enum(item)
                        if (include_tests || !attributes_require_test(&item.attrs))
                            && item.generics.params.is_empty() =>
                    {
                        owners.insert(format!("{module}::{}", item.ident));
                    }
                    syn::Item::Mod(item)
                        if include_tests || !attributes_require_test(&item.attrs) =>
                    {
                        owners.insert(format!("{module}::{}", item.ident));
                        if let Some((_, items)) = &item.content {
                            pending.push((format!("{module}::{}", item.ident), items));
                        }
                    }
                    syn::Item::Type(item)
                        if (include_tests || !attributes_require_test(&item.attrs))
                            && item.generics.params.is_empty() =>
                    {
                        if let syn::Type::Path(path) = item.ty.as_ref()
                            && path.qself.is_none()
                            && path.path.leading_colon.is_none()
                            && path.path.segments.iter().all(|segment| {
                                matches!(segment.arguments, syn::PathArguments::None)
                            })
                        {
                            aliases
                                .entry(module.clone())
                                .or_default()
                                .entry(item.ident.to_string())
                                .or_default()
                                .insert(super::ImportPath {
                                    parts: path
                                        .path
                                        .segments
                                        .iter()
                                        .map(|segment| segment.ident.to_string())
                                        .collect(),
                                    absolute: false,
                                });
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (owners, aliases)
}

#[cfg(test)]
mod tests {
    use super::{ProvenCallResolver, proven_function_call_graph_in_sources};
    use crate::function_logic::{
        collect_function_records, resolved_function_call_graph_in_sources,
    };

    use std::collections::{BTreeMap, BTreeSet};

    fn graphs(
        source: &str,
    ) -> (
        BTreeMap<String, BTreeSet<String>>,
        BTreeMap<String, BTreeSet<String>>,
    ) {
        let syntax = syn::parse_file(source).expect("qualified receiver fixture parses");
        let records = collect_function_records("src/lib.rs", &syntax, false);
        let references = records.iter().collect::<Vec<_>>();
        let sources = [("src/lib.rs".to_owned(), &syntax)];
        (
            proven_function_call_graph_in_sources(&references, &sources),
            resolved_function_call_graph_in_sources(&references, &sources),
        )
    }

    #[test]
    fn nested_macro_glob_diamonds_are_distinct_from_cycles_and_shadowing() {
        for (base, expected) in [
            ("mod leaf {}", true),
            ("mod leaf { use super::left::*; }", false),
            (
                "mod leaf { macro_rules! assert { ($($t:tt)*) => {} } }",
                false,
            ),
            ("mod leaf { use foreign_unknown::*; }", false),
        ] {
            let source = format!(
                "mod renamed {{ mod deeper {{
                    {base}
                    mod left {{ use super::leaf::*; }}
                    mod right {{ use super::leaf::*; }}
                    mod joined {{ use super::left::*; use super::right::*;
                        fn invoke() {{ assert!(true); }}
                    }}
                }} }}"
            );
            let syntax = syn::parse_file(&source).expect("nested glob fixture");
            let records = collect_function_records("src/lib.rs", &syntax, false);
            let references = records.iter().collect::<Vec<_>>();
            let resolver = ProvenCallResolver::with_roots(
                &references,
                &[("src".to_owned(), &syntax)],
                BTreeSet::new(),
            );
            let caller = records
                .iter()
                .find(|item| item.name == "invoke")
                .expect("caller");
            assert_eq!(
                resolver
                    .standard_path(caller, &["assert".to_owned()], false)
                    .is_some(),
                expected,
                "{base}"
            );
        }
    }

    #[test]
    fn unresolved_value_calls_and_unknown_bindings_cannot_impersonate_constructors() {
        let (proven, _) = graphs(
            "mod deep { mod renamed {
                struct Owner { value: u64 } struct Other;
                impl Owner { fn terminal(self) {} }
                #[cfg(unix)] fn Owner() -> Other { Other }
                #[cfg(feature = \"overlap\")] fn Owner() -> Other { Other }
                fn invoke() { Owner().terminal(); }
            } }",
        );
        assert!(proven["src::deep::renamed::invoke"].is_empty());
        for body in [
            "let Owner = unknown(); Owner.terminal();",
            "let mut Owner = Owner; if choose() { Owner = unknown(); } Owner.terminal();",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Owner; impl Owner {{ fn terminal(self) {{}} }}
                 fn invoke() {{ {body} }}"
            ));
            assert!(proven["src::invoke"].is_empty(), "{body}");
        }
        let (proven, _) = graphs(
            "struct Owner; impl Owner { fn terminal(self) {} }
             fn invoke() { { let Owner = unknown(); } Owner.terminal(); }",
        );
        assert_eq!(
            proven["src::invoke"],
            BTreeSet::from(["src::Owner::terminal".to_owned()])
        );
    }

    #[test]
    fn unique_generic_inherent_constructor_resolves_exact_alias_owner() {
        let (proven, _) = graphs(
            "mod owner_v73 { pub struct CoreV92<T>(T); impl<T> CoreV92<T> { pub fn mint_v61(value: T) -> Self { Self(value) } } }
             mod decoy_v84 { pub struct CoreV92<T>(T); impl<T> CoreV92<T> { pub fn mint_v61(value: T) -> Self { Self(value) } } }
             use owner_v73::CoreV92 as ActiveV83;
             fn main() { let _ = ActiveV83::<u64>::mint_v61(1); }",
        );
        assert_eq!(
            proven["src::main"],
            BTreeSet::from(["src::owner_v73::CoreV92 < T >::mint_v61".to_owned(),])
        );
    }

    #[test]
    fn explicit_generic_ufcs_transition_is_not_borrowed_method_dispatch() {
        let (proven, _) = graphs(
            "struct RenamedV13<T>(T); impl<T> RenamedV13<T> { fn advance(&self) {} }
             fn main() { RenamedV13::advance(&RenamedV13(1)); }",
        );
        assert_eq!(
            proven["src::main"],
            BTreeSet::from(["src::RenamedV13 < T >::advance".to_owned()])
        );
        let (ambiguous, _) = graphs(
            "struct RenamedV13<T>(T); impl<T> RenamedV13<T> { fn advance(&self) {} }
             trait AlternateV84 { fn advance(&self); } impl<T> AlternateV84 for RenamedV13<T> { fn advance(&self) {} }
             fn main() { RenamedV13::advance(&RenamedV13(1)); }",
        );
        assert!(ambiguous["src::main"].is_empty());
    }

    #[test]
    fn specialized_repeated_trait_or_cfg_competitors_cannot_prove_generic_constructor() {
        for declaration in [
            "struct Core<T>(T); impl Core<u64> { fn mint(_: u64) {} }",
            "struct Core<T, U>(T, U); impl<T> Core<T, T> { fn mint(_: T) {} }",
            "struct Core<T>(T); trait Factory { fn mint(_: u64); } impl<T> Factory for Core<T> { fn mint(_: u64) {} }",
            "struct Core<T>(T); impl<T> Core<T> { fn mint(_: u64) {} } trait Factory { fn mint(_: u64); } impl<T> Factory for Core<T> { fn mint(_: u64) {} }",
            "struct Core<T>(T); #[cfg(feature = \"first\")] impl<T> Core<T> { fn mint(_: u64) {} } #[cfg(not(feature = \"first\"))] impl<T> Core<T> { fn mint(_: u64) {} }",
            "struct Core<T>(T); impl<T> Core<T> { fn setup() { fn mint(_: u64) {} } }",
            "mod chosen { pub struct Core<T>(T); impl<T> Core<T> { pub fn mint(_: u64) {} } } #[cfg(feature = \"first\")] use chosen::Core; #[cfg(not(feature = \"first\"))] use unresolved_dependency::Core;",
        ] {
            let (proven, _) = graphs(&format!("{declaration} fn main() {{ Core::mint(1); }}"));
            assert!(
                proven["src::main"].is_empty(),
                "unresolved constructor credited: {declaration}"
            );
        }
    }

    #[test]
    fn renamed_generic_qualifier_cannot_impersonate_an_indexed_constructor() {
        let (proven, _) = graphs(
            "struct RenamedCoreV64; impl RenamedCoreV64 { fn mint_v82() {} }
             fn generic_v13<RenamedCoreV64>() { RenamedCoreV64::mint_v82(); }
             struct ShellV42<T>(T);
             impl<RenamedCoreV64> ShellV42<RenamedCoreV64> { fn execute_v73() { RenamedCoreV64::mint_v82(); } }
             trait DeepV91<RenamedCoreV64> { fn execute_v21() { RenamedCoreV64::mint_v82(); } }
             fn explicit_v51<RenamedCoreV64>() { crate::RenamedCoreV64::mint_v82(); }",
        );
        for identity in [
            "src::generic_v13",
            "src::ShellV42 < RenamedCoreV64 >::execute_v73",
            "src::DeepV91::execute_v21",
        ] {
            assert!(
                proven[identity].is_empty(),
                "generic qualifier credited: {identity}"
            );
        }
        assert_eq!(
            proven["src::explicit_v51"],
            BTreeSet::from(["src::RenamedCoreV64::mint_v82".to_owned()])
        );
    }

    #[test]
    fn unknown_receiver_does_not_borrow_same_named_possible_or_proven_reachability() {
        let (proven, conservative) = graphs(
            "mod deep { mod renamed { struct Owner; impl Owner { fn terminal(self) {} } } }
             fn main() { unknown.terminal(); }",
        );
        assert!(proven["src::main"].is_empty());
        assert!(conservative["src::main"].is_empty());
    }

    #[test]
    fn concrete_parameter_and_qualified_alias_bind_only_exact_sibling_owner() {
        let (proven, _) = graphs(
            "mod left { pub struct Owner; impl Owner { pub fn terminal(self) {} } }
             mod right { pub struct Owner; impl Owner { pub fn terminal(self) {} } }
             mod facade { pub use super::left::Owner as Export; }
             use crate::facade::Export as Renamed;
             type LocalAlias = Renamed;
             fn invoke(owner: LocalAlias) { owner.terminal(); }
             fn main() { invoke(Renamed); crate::right::Owner.terminal(); }",
        );
        assert_eq!(
            proven["src::invoke"],
            BTreeSet::from(["src::left::Owner::terminal".to_owned()])
        );
        assert_eq!(
            proven["src::main"],
            BTreeSet::from([
                "src::invoke".to_owned(),
                "src::right::Owner::terminal".to_owned()
            ])
        );
    }

    #[test]
    fn typed_local_constructor_chain_and_self_field_prove_exact_consuming_receivers() {
        let (proven, _) = graphs(
            "mod actual {
                 pub struct Permit; impl Permit { pub fn finish_v47(self) {} }
                 pub struct Transaction { pub permit: Permit }
                 impl Transaction {
                     pub fn mint_v47() -> Self { Self { permit: Permit } }
                     pub fn into_permit_v47(self) -> Permit { self.permit }
                     pub fn finish_field_v47(self) { self.permit.finish_v47(); }
                 }
             }
             mod unrelated {
                 pub struct Permit; impl Permit { pub fn finish_v47(self) {} }
             }
             use actual::Transaction as RenamedTransaction;
             fn invoke_v47() {
                 let typed_v47: RenamedTransaction = RenamedTransaction::mint_v47();
                 typed_v47.into_permit_v47().finish_v47();
                 RenamedTransaction::mint_v47().finish_field_v47();
             }",
        );
        assert!(proven["src::invoke_v47"].contains("src::actual::Permit::finish_v47"));
        assert!(
            proven["src::actual::Transaction::finish_field_v47"]
                .contains("src::actual::Permit::finish_v47")
        );
        assert!(
            !proven["src::invoke_v47"]
                .iter()
                .any(|target| target.contains("unrelated"))
        );
    }

    #[test]
    fn unknown_and_shadowed_local_receivers_cannot_borrow_exact_chain_proof() {
        let (proven, _) = graphs(
            "struct OwnerV58; impl OwnerV58 {
                 fn mint_v58() -> Self { Self }
                 fn finish_v58(self) {}
             }
             fn unknown_v58(owner_v58: OwnerV58) {
                 let owner_v58 = external_v58();
                 owner_v58.finish_v58();
             }
             fn reassigned_v58(mut owner_v58: OwnerV58) {
                 owner_v58 = external_v58();
                 owner_v58.finish_v58();
             }",
        );
        assert!(proven["src::unknown_v58"].is_empty());
        assert!(proven["src::reassigned_v58"].is_empty());
    }

    #[test]
    fn patterned_shadows_and_cfg_competing_provenance_fail_closed() {
        for body in [
            "for owner_v69 in values_v69 { owner_v69.finish_v69(); }",
            "if let Some(owner_v69) = value_v69 { owner_v69.finish_v69(); }",
            "while let Some(owner_v69) = next_v69() { owner_v69.finish_v69(); }",
            "match value_v69 { owner_v69 => owner_v69.finish_v69() }",
        ] {
            let (proven, _) = graphs(&format!(
                "struct OwnerV69; impl OwnerV69 {{ fn finish_v69(self) {{}} }}
                 fn invoke_v69(owner_v69: OwnerV69) {{ {body} }}"
            ));
            assert!(
                proven["src::invoke_v69"].is_empty(),
                "pattern shadow borrowed outer receiver proof: {body}"
            );
        }

        let (cfg_return, _) = graphs(
            "struct OwnerV69; struct LeftV69; struct RightV69;
             impl LeftV69 { fn finish_v69(self) {} }
             impl RightV69 { fn finish_v69(self) {} }
             #[cfg(target_os = \"linux\")] impl OwnerV69 { fn next_v69(self) -> LeftV69 { LeftV69 } }
             #[cfg(target_os = \"windows\")] impl OwnerV69 { fn next_v69(self) -> RightV69 { RightV69 } }
             fn invoke_v69(owner_v69: OwnerV69) { owner_v69.next_v69().finish_v69(); }",
        );
        assert!(cfg_return["src::invoke_v69"].is_empty());

        let (cfg_field, _) = graphs(
            "struct LeftV69; struct RightV69;
             impl LeftV69 { fn finish_v69(self) {} }
             impl RightV69 { fn finish_v69(self) {} }
             struct OwnerV69 {
                 #[cfg(target_os = \"linux\")] field_v69: LeftV69,
                 #[cfg(target_os = \"windows\")] field_v69: RightV69,
             }
             impl OwnerV69 { fn invoke_v69(self) { self.field_v69.finish_v69(); } }",
        );
        assert!(cfg_field["src::OwnerV69::invoke_v69"].is_empty());
    }

    #[test]
    fn generic_return_and_field_names_cannot_impersonate_concrete_nominals() {
        let (proven, _) = graphs(
            "struct T; impl T { fn finish_v81(self) {} }
             fn make_v81<T>() -> T { panic!() }
             fn invoke_v81() { make_v81::<T>().finish_v81(); }
             struct GenericV81<T> { field_v81: T }
             impl<T> GenericV81<T> {
                 fn finish_field_v81(self) { self.field_v81.finish_v81(); }
             }",
        );
        assert!(
            !proven["src::invoke_v81"]
                .iter()
                .any(|target| target.ends_with("T::finish_v81"))
        );
        assert!(
            !proven["src::GenericV81 < T >::finish_field_v81"]
                .iter()
                .any(|target| target.ends_with("T::finish_v81"))
        );
    }

    #[test]
    fn shadowed_generic_dynamic_and_unextracted_receivers_are_not_positive_proofs() {
        for declaration in [
            "fn invoke(owner: Owner) { let owner = unknown(); owner.terminal(); }",
            "fn invoke<Owner>(owner: Owner) { owner.terminal(); }",
            "fn invoke(owner: &dyn Unknown) { owner.terminal(); }",
            "fn invoke(owner: Box<Owner>) { owner.terminal(); }",
            "fn invoke(owner: Option<Owner>) { owner.terminal(); }",
            "fn invoke(owner: Result<Owner, ()>) { owner.terminal(); }",
            "fn invoke(owner: std::mem::ManuallyDrop<Owner>) { owner.terminal(); }",
            "fn invoke(owner: std::unrelated::Box<Owner>) { owner.terminal(); }",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Owner; impl Owner {{ fn terminal(self) {{}} }} {declaration}"
            ));
            assert!(
                proven["src::invoke"].is_empty(),
                "unresolved receiver proved: {declaration}"
            );
        }
    }

    #[test]
    fn borrowed_execution_and_exact_nested_struct_bindings_preserve_real_call_chains() {
        let (proven, _) = graphs(
            "mod deep {
                pub struct Permit; impl Permit { pub fn complete(self) {} }
                pub struct Inner { pub permit: Permit }
                pub struct Task { pub inner: Inner }
                impl Task {
                    pub fn serve(&mut self) { self.inspect(); }
                    fn inspect(&self) {}
                    pub fn finish(self) {
                        let Self { inner: Inner { permit: renamed } } = self;
                        renamed.complete();
                    }
                }
            }
            use deep::Task as Renamed;
            fn main(mut task: Renamed) { task.serve(); task.finish(); }",
        );
        assert_eq!(
            proven["src::main"],
            BTreeSet::from([
                "src::deep::Task::serve".into(),
                "src::deep::Task::finish".into()
            ])
        );
        assert!(proven["src::deep::Task::serve"].contains("src::deep::Task::inspect"));
        assert!(proven["src::deep::Task::finish"].contains("src::deep::Permit::complete"));
    }

    #[test]
    fn unknown_branches_and_struct_or_associated_decoys_donate_no_execution() {
        for body in [
            "if false { owner.finish(); }",
            "if opaque_condition() { finish(owner); }",
            "return; finish(owner);",
            "let Decoy { permit } = owner; permit.complete();",
            "let Owner { permit } = owner; let permit = unknown(); permit.complete();",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Permit; impl Permit {{ fn complete(self) {{}} }}
                 struct Owner {{ permit: Permit }}
                 impl Owner {{ fn finish(self) {{}} }}
                 struct Decoy {{ permit: Permit }}
                 fn finish(owner: Owner) {{}}
                 fn invoke(owner: Owner) {{ {body} }}"
            ));
            assert!(
                proven["src::invoke"].is_empty(),
                "unsupported flow credited: {body}"
            );
        }
        let (proven, _) = graphs(
            "struct Owner; impl Owner { fn finish() {} }
             fn invoke(owner: Owner) { owner.finish(); }",
        );
        assert!(proven["src::invoke"].is_empty());
    }

    #[test]
    fn borrowed_arguments_fields_returns_and_patterns_cannot_donate_consumption() {
        for invocation in [
            "fn invoke(owner: &Owner) { owner.finish(); }",
            "fn invoke(owner: &mut Owner) { owner.finish(); }",
            "fn invoke(owner: Owner) { (&owner).finish(); }",
            "fn invoke(owner: &Owner) { owner.permit.complete(); }",
            "fn invoke(owner: &Owner) { let Owner { permit } = owner; permit.complete(); }",
            "fn invoke(owner: Owner) { owner.borrow_permit().complete(); }",
            "fn invoke(owner: RefOwner) { owner.permit.complete(); }",
            "fn invoke(owner: RefOwner) { let RefOwner { permit } = owner; permit.complete(); }",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Permit; impl Permit {{ fn complete(self) {{}} }}
                 struct Owner {{ permit: Permit }}
                 impl Owner {{ fn finish(self) {{}} fn borrow_permit(&self) -> &Permit {{ &self.permit }} }}
                 struct RefOwner<'a> {{ permit: &'a Permit }}
                 {invocation}"
            ));
            assert!(
                !proven["src::invoke"].contains("src::Owner::finish"),
                "{invocation}"
            );
            assert!(
                !proven["src::invoke"].contains("src::Permit::complete"),
                "{invocation}"
            );
        }
        let (proven, _) = graphs(
            "struct Permit; impl Permit { fn complete(self) {} fn inspect(&self) {} }
             struct Owner { permit: Permit }
             impl Owner {
                 fn borrowed(&self) { self.permit.complete(); }
                 fn inspect(&self) { self.permit.inspect(); }
             }",
        );
        assert!(proven["src::Owner::borrowed"].is_empty());
        assert!(proven["src::Owner::inspect"].contains("src::Permit::inspect"));
    }

    #[test]
    fn branch_mutation_kills_provenance_but_scoped_shadowing_does_not() {
        for body in [
            "if condition() { owner = unknown(); }",
            "while condition() { owner = unknown(); }",
            "for item in items() { owner = unknown(); }",
            "match value() { Some(_) => owner = unknown(), _ => {} }",
            "match value() { _ if { owner = unknown(); true } => {}, _ => {} }",
            "{ owner = unknown(); }",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Owner; impl Owner {{ fn finish(self) {{}} }}
                 fn invoke(mut owner: Owner) {{ {body} owner.finish(); }}"
            ));
            assert!(
                !proven["src::invoke"].contains("src::Owner::finish"),
                "{body}"
            );
        }
        for body in [
            "{ let mut owner = unknown(); owner = other_unknown(); }",
            "if condition() { let mut owner = unknown(); owner = other_unknown(); }",
            "if let Some(mut owner) = value() { owner = unknown(); }",
            "match value() { Some(mut owner) => owner = unknown(), _ => {} }",
        ] {
            let (proven, _) = graphs(&format!(
                "struct Owner; impl Owner {{ fn finish(self) {{}} }}
                 fn invoke(owner: Owner) {{ {body} owner.finish(); }}"
            ));
            assert!(
                proven["src::invoke"].contains("src::Owner::finish"),
                "{body}"
            );
        }
    }

    #[test]
    fn ambiguous_same_identity_and_imports_cannot_donate_positive_edges() {
        for source in [
            "fn chosen() {} fn chosen() {} fn main() { chosen(); }",
            "mod a { pub fn chosen() {} } mod b { pub fn chosen() {} } use a::chosen; use b::chosen; fn main() { chosen(); }",
            "use recursive::nested as recursive; fn main() { recursive::chosen(); }",
            "mod deep { pub mod actual { pub fn chosen() {} } pub mod decoy { pub fn chosen() {} } } use deep::actual as compatibility; use deep::decoy as compatibility; fn main() { compatibility::chosen(); }",
        ] {
            let (proven, _) = graphs(source);
            assert!(proven["src::main"].is_empty());
        }
    }
}
