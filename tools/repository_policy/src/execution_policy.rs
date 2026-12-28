use crate::RustSemanticIndex;
use crate::function_logic::{
    BindingCollector, CallReference, CanonicalFunctionInput, ExecutionBody,
    ExternalCallbackContracts, FunctionRecord, GuaranteedExecutionSites, ProvenCallResolver,
    canonical_source_contexts, collect_function_records, executed_local_closures,
    guaranteed_execution_sites, proven_function_call_graph_in_sources, qualified_function_name,
    resolved_function_call_graph_in_sources,
};
use crate::rust_semantics::{expression_identifiers, has_attribute};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::spanned::Spanned as _;
use syn::visit::Visit;

#[derive(Clone, Copy, Debug)]
pub struct EvidenceExecutionSpec<'a> {
    pub source: &'a str,
    pub selector: &'a str,
    pub scheduler: &'a str,
    pub negative_control: bool,
}

#[derive(Clone, Default)]
struct ExecutionFacts {
    calls: usize,
    checks: usize,
    targets: BTreeSet<String>,
}

fn direct_execution_facts(
    resolver: &mut ProvenCallResolver<'_>,
    callbacks: &ExternalCallbackContracts,
    function: &FunctionRecord,
) -> ExecutionFacts {
    if function.has_unresolved_local_imports {
        return ExecutionFacts::default();
    }
    let mut facts = ExecutionFacts {
        calls: function.execution_calls.len(),
        checks: 0,
        targets: function
            .execution_calls
            .iter()
            .filter_map(|call| resolver.resolve(function, call))
            .collect(),
    };
    let callback_bodies = resolver.executed_callback_bodies(function, callbacks);
    let callback_calls = resolver.executed_callback_calls(function, callbacks);
    let mut macros = ExecutedControlMacros {
        function,
        resolver,
        facts: &mut facts,
        local_macros: BTreeSet::new(),
        deferred_macro_shadows: BTreeSet::new(),
        sites: guaranteed_execution_sites(ExecutionBody::Block(&function.syntax)),
    };
    macros.visit_block(&function.syntax);
    for body in callback_bodies {
        macros.local_macros = macros.deferred_macro_shadows.clone();
        macros.sites = guaranteed_execution_sites(ExecutionBody::Expression(body));
        macros.visit_expr(body);
    }
    for (body, invocations) in executed_local_closures(&function.syntax) {
        macros.local_macros = macros.deferred_macro_shadows.clone();
        macros.facts.calls += invocations;
        macros.sites = guaranteed_execution_sites(ExecutionBody::Expression(body));
        macros.visit_expr(body);
    }
    facts.calls += callback_calls.len();
    facts.targets.extend(
        callback_calls
            .iter()
            .filter_map(|call| resolver.resolve(function, call)),
    );
    facts
}

fn propagated_execution_fact(
    graph: &BTreeMap<String, BTreeSet<String>>,
    facts: &BTreeMap<String, ExecutionFacts>,
    selects: impl Fn(&ExecutionFacts) -> bool,
) -> BTreeSet<String> {
    let mut reverse = BTreeMap::<String, BTreeSet<String>>::new();
    for (caller, targets) in graph {
        for target in targets {
            reverse
                .entry(target.clone())
                .or_default()
                .insert(caller.clone());
        }
    }
    for (caller, direct) in facts {
        for target in &direct.targets {
            reverse
                .entry(target.clone())
                .or_default()
                .insert(caller.clone());
        }
    }
    let mut reached = facts
        .iter()
        .filter_map(|(identity, direct)| selects(direct).then_some(identity.clone()))
        .collect::<BTreeSet<_>>();
    let mut pending = reached.iter().cloned().collect::<Vec<_>>();
    while let Some(identity) = pending.pop() {
        for caller in reverse.get(&identity).into_iter().flatten() {
            if reached.insert(caller.clone()) {
                pending.push(caller.clone());
            }
        }
    }
    reached
}

struct ExecutedControlMacros<'a, 'facts> {
    function: &'a FunctionRecord,
    resolver: &'a ProvenCallResolver<'a>,
    facts: &'facts mut ExecutionFacts,
    local_macros: BTreeSet<String>,
    // Until closure-capture macro scopes are resolved, a deferred body cannot
    // claim a possibly shadowed macro. This may reject evidence; never mint it.
    deferred_macro_shadows: BTreeSet<String>,
    sites: GuaranteedExecutionSites,
}

impl ExecutedControlMacros<'_, '_> {
    fn inspect_expression(&mut self, expression: &syn::Expr) {
        let mut bindings = BindingCollector::default();
        bindings.visit_expr(expression);
        if bindings.has_local_imports {
            return;
        }
        struct Calls<'a, 'facts> {
            function: &'a FunctionRecord,
            resolver: &'a ProvenCallResolver<'a>,
            facts: &'facts mut ExecutionFacts,
            sites: GuaranteedExecutionSites,
        }
        impl Visit<'_> for Calls<'_, '_> {
            fn visit_expr_call(&mut self, call: &syn::ExprCall) {
                let start = call.span().start();
                let guaranteed = self.sites.calls.contains(&(start.line, start.column));
                self.facts.calls += usize::from(guaranteed);
                if guaranteed
                    && let syn::Expr::Path(path) = call.func.as_ref()
                    && path.qself.is_none()
                {
                    let reference = CallReference::free(
                        path.path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect(),
                        call.args.len(),
                        path.path.leading_colon.is_some(),
                    );
                    if let Some(target) = self.resolver.resolve(self.function, &reference) {
                        self.facts.targets.insert(target);
                    }
                }
                syn::visit::visit_expr_call(self, call);
            }

            fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
                let start = call.span().start();
                self.facts.calls +=
                    usize::from(self.sites.calls.contains(&(start.line, start.column)));
                syn::visit::visit_expr_method_call(self, call);
            }

            fn visit_expr_closure(&mut self, _: &syn::ExprClosure) {}
            fn visit_item_fn(&mut self, _: &syn::ItemFn) {}
            fn visit_impl_item_fn(&mut self, _: &syn::ImplItemFn) {}
        }
        Calls {
            function: self.function,
            resolver: self.resolver,
            facts: self.facts,
            sites: guaranteed_execution_sites(ExecutionBody::Expression(expression)),
        }
        .visit_expr(expression);
    }
}

impl Visit<'_> for ExecutedControlMacros<'_, '_> {
    fn visit_block(&mut self, block: &syn::Block) {
        let previous = self.local_macros.clone();
        syn::visit::visit_block(self, block);
        self.local_macros = previous;
    }

    fn visit_item_macro(&mut self, item: &syn::ItemMacro) {
        if let Some(name) = &item.ident {
            self.local_macros.insert(name.to_string());
            self.deferred_macro_shadows.insert(name.to_string());
        }
    }

    fn visit_macro(&mut self, item: &syn::Macro) {
        use syn::parse::Parser as _;
        let start = item.span().start();
        if !self.sites.macros.contains(&(start.line, start.column)) {
            return;
        }
        let Some(name) = item
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
        else {
            return;
        };
        if self.local_macros.contains(&name) {
            return;
        }
        let path = item
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        let Some(resolved) =
            self.resolver
                .standard_path(self.function, &path, item.path.leading_colon.is_some())
        else {
            return;
        };
        let Some(control) = resolved.last().map(String::as_str) else {
            return;
        };
        if !matches!(
            control,
            "assert" | "assert_eq" | "assert_ne" | "matches" | "panic"
        ) {
            return;
        }
        if control != "matches" {
            self.facts.checks += 1;
        }
        if control == "matches" {
            let parser = |input: syn::parse::ParseStream<'_>| input.parse::<syn::Expr>();
            if let Ok(expression) = parser.parse2(item.tokens.clone()) {
                self.inspect_expression(&expression);
            }
            return;
        }
        if let Ok(arguments) =
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                .parse2(item.tokens.clone())
        {
            let inspected = match control {
                "assert" => 1,
                "assert_eq" | "assert_ne" => 2,
                _ => 0,
            };
            for argument in arguments.iter().take(inspected) {
                self.inspect_expression(argument);
            }
        }
    }

    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        let start = call.span().start();
        if self.sites.calls.contains(&(start.line, start.column))
            && self
                .resolver
                .proves_standard_result_check(self.function, call)
        {
            self.facts.checks += 1;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_closure(&mut self, _: &syn::ExprClosure) {}
    fn visit_item_fn(&mut self, _: &syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _: &syn::ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _: &syn::TraitItemFn) {}
}

#[must_use]
pub fn evidence_execution_violations(
    index: &RustSemanticIndex,
    specs: &[EvidenceExecutionSpec<'_>],
) -> Vec<String> {
    let registered_negative = specs
        .iter()
        .filter(|spec| spec.negative_control)
        .map(|spec| (spec.source, spec.selector))
        .collect::<BTreeSet<_>>();
    let mut violations = Vec::new();
    let mut input = CanonicalFunctionInput::new(index);
    for function in &mut input.functions {
        function.calls = function.execution_calls.clone();
    }
    let modules = input
        .modules
        .iter()
        .map(|(module, syntax)| (module.clone(), syntax))
        .collect::<Vec<_>>();
    let roots = canonical_source_contexts(index)
        .into_iter()
        .map(|context| context.target)
        .collect();
    let mut resolver = ProvenCallResolver::with_roots(
        &input.functions.iter().collect::<Vec<_>>(),
        &modules,
        roots,
    );
    let callbacks = ExternalCallbackContracts::from_index(index);
    let mut selected = Vec::new();
    for spec in specs {
        if index.source(Path::new(spec.source)).is_none() {
            violations.push(format!(
                "{}::{}: evidence source is missing",
                spec.source, spec.selector
            ));
            continue;
        }
        let matches = input
            .functions
            .iter()
            .filter(|function| {
                function.path == spec.source
                    && function.is_test
                    && qualified_function_name(function)
                        .split_once("::")
                        .is_some_and(|(_, selector)| selector == spec.selector)
                    && (spec.scheduler == "loom")
                        == crate::loom_evidence::function_selects_loom(function)
            })
            .collect::<Vec<_>>();
        let distinct = matches
            .iter()
            .map(|function| {
                (
                    function.line,
                    function.cfg_domain.as_str(),
                    function.body.as_str(),
                )
            })
            .collect::<BTreeSet<_>>();
        if distinct.len() != 1 {
            violations.push(format!(
                "{}::{}: attributed evidence must resolve to exactly one parsed Rust test",
                spec.source, spec.selector
            ));
            continue;
        }
        selected.push((*spec, matches[0]));
    }

    // Evidence needs positive execution proof only for code reachable from an
    // exact attributed owner. Building a whole-workspace possible-call graph
    // both over-credits unrelated code and repeats expensive callback analysis.
    let mut graph = BTreeMap::<String, BTreeSet<String>>::new();
    let mut facts_by_identity = BTreeMap::<String, ExecutionFacts>::new();
    let mut pending = selected
        .iter()
        .map(|(_, function)| qualified_function_name(function))
        .collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    while let Some(identity) = pending.pop() {
        if !visited.insert(identity.clone()) {
            continue;
        }
        let Some(function) = resolver.function(&identity).or_else(|| {
            selected.iter().find_map(|(_, function)| {
                (qualified_function_name(function) == identity).then_some(*function)
            })
        }) else {
            continue;
        };
        let direct = direct_execution_facts(&mut resolver, &callbacks, function);
        let mut targets = resolver.execution_targets(function, &callbacks);
        targets.extend(direct.targets.iter().cloned());
        pending.extend(
            targets
                .iter()
                .filter(|target| !visited.contains(*target))
                .cloned(),
        );
        graph.insert(identity.clone(), targets);
        let combined = facts_by_identity.entry(identity).or_default();
        combined.calls += direct.calls;
        combined.checks += direct.checks;
        combined.targets.extend(direct.targets);
    }
    let reaches_call =
        propagated_execution_fact(&graph, &facts_by_identity, |facts| facts.calls != 0);
    let reaches_check =
        propagated_execution_fact(&graph, &facts_by_identity, |facts| facts.checks != 0);
    for (spec, function) in selected {
        let execution = direct_execution_facts(&mut resolver, &callbacks, function);
        let has_call = execution.calls != 0
            || execution
                .targets
                .iter()
                .any(|target| reaches_call.contains(target));
        let has_check = execution.checks != 0
            || execution
                .targets
                .iter()
                .any(|target| reaches_check.contains(target));
        if !has_call {
            violations.push(format!(
                "{}::{}: attributed evidence executes no call expression",
                spec.source, spec.selector
            ));
        }
        if !has_check && !spec.negative_control {
            violations.push(format!(
                "{}::{}: positive evidence has no parsed assertion or invariant check",
                spec.source, spec.selector
            ));
        }
    }
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        for function in collect_function_records("", source.syntax(), false) {
            if has_attribute(&function.attributes, "should_panic") {
                let relative = source.relative().to_string_lossy();
                let local = crate::loom_evidence::local_identity(&function);
                let selectors = source
                    .owners()
                    .iter()
                    .filter_map(|owner| {
                        crate::loom_evidence::target_test_identity(source, owner, &local)
                    })
                    .collect::<BTreeSet<_>>();
                let scheduler =
                    if crate::loom_evidence::function_selects_loom_in_source(source, &function) {
                        "loom"
                    } else {
                        "native"
                    };
                let registered = registered_negative.iter().any(|(path, selector)| {
                    *path == relative
                        && selectors.contains(*selector)
                        && specs.iter().any(|spec| {
                            spec.source == *path
                                && spec.selector == *selector
                                && spec.scheduler == scheduler
                        })
                });
                if !registered {
                    violations.push(format!(
                        "{}::{}: #[should_panic] test is not a registered negative control",
                        source.relative().display(),
                        local
                    ));
                }
                if let Some(expected) = crate::loom_evidence::function_failure_identity(&function) {
                    let mut laundering = JoinExpectedFailureLaundering::default();
                    laundering.visit_block(&function.syntax);
                    if laundering.messages.contains(&expected) {
                        violations.push(format!(
                            "{}::{local}: child join expect recreates the registered expected-failure identity instead of propagating the exact panic cause",
                            source.relative().display()
                        ));
                    }
                }
            }
        }
    }
    violations
}

#[derive(Default)]
struct JoinExpectedFailureLaundering {
    messages: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for JoinExpectedFailureLaundering {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "expect"
            && call.args.len() == 1
            && matches!(call.receiver.as_ref(), syn::Expr::MethodCall(join)
                if join.method == "join" && join.args.is_empty())
            && let Some(syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(message),
                ..
            })) = call.args.first()
        {
            self.messages.insert(message.value());
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_item_fn(&mut self, _: &'ast syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _: &'ast syn::ImplItemFn) {}
}

#[derive(Default)]
struct EarlyExitFacts {
    bare_return: bool,
    setup_abort: bool,
    permission_denied_loop_skip: bool,
}

impl<'ast> Visit<'ast> for EarlyExitFacts {
    fn visit_expr_return(&mut self, expression: &'ast syn::ExprReturn) {
        self.bare_return |= expression.expr.is_none();
        syn::visit::visit_expr_return(self, expression);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some((_, diverge)) = local.init.as_ref().and_then(|init| init.diverge.as_ref()) {
            let mut nested = EarlyExitFacts::default();
            nested.visit_expr(diverge);
            self.setup_abort |= nested.bare_return;
        }
        syn::visit::visit_local(self, local);
    }

    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        for arm in &expression.arms {
            let syn::Pat::Guard(guarded) = &arm.pat else {
                continue;
            };
            let permission_denied =
                expression_identifiers(&guarded.guard).contains("PermissionDenied");
            let mut skip = ContinueFacts(false);
            skip.visit_expr(&arm.body);
            self.permission_denied_loop_skip |= permission_denied && skip.0;
        }
        syn::visit::visit_expr_match(self, expression);
    }

    fn visit_expr_closure(&mut self, _expression: &'ast syn::ExprClosure) {}
    fn visit_item_fn(&mut self, _function: &'ast syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _function: &'ast syn::ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _function: &'ast syn::TraitItemFn) {}
}

struct ContinueFacts(bool);

impl Visit<'_> for ContinueFacts {
    fn visit_expr_continue(&mut self, _expression: &syn::ExprContinue) {
        self.0 = true;
    }
    fn visit_expr_closure(&mut self, _expression: &syn::ExprClosure) {}
    fn visit_item_fn(&mut self, _function: &syn::ItemFn) {}
}

#[must_use]
pub fn test_execution_violations(index: &RustSemanticIndex) -> Vec<String> {
    let sources = index
        .sources()
        .iter()
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax(),
            )
        })
        .collect::<Vec<_>>();
    early_exit_violations(&sources)
}

#[cfg(test)]
fn test_functions_reaching_early_exit(syntax: &syn::File) -> Vec<String> {
    early_exit_violations(&[("fixture.rs".to_owned(), syntax)])
        .into_iter()
        .map(|violation| {
            violation
                .split(" -> ")
                .map(|identity| identity.strip_prefix("fixture::").unwrap_or(identity))
                .collect::<Vec<_>>()
                .join(" -> ")
        })
        .collect()
}

fn early_exit_violations(sources: &[(String, &syn::File)]) -> Vec<String> {
    let functions = sources
        .iter()
        .flat_map(|(source, syntax)| collect_function_records(source, syntax, true))
        .collect::<Vec<_>>();
    // A rejection query uses the conservative canonical graph: possible
    // dispatch to an early-return helper must not be counted as behavioral
    // evidence. Positive execution proofs use the separate proven graph.
    let graph =
        resolved_function_call_graph_in_sources(&functions.iter().collect::<Vec<_>>(), sources);
    let proven =
        proven_function_call_graph_in_sources(&functions.iter().collect::<Vec<_>>(), sources);
    // Assertions over a call result do not prove completion of its callees.
    // Keep every possible edge until an exact causal return-flow proof exists;
    // an unrelated wrapper or harness return must never erase setup failure.
    let facts = functions
        .iter()
        .map(|function| {
            let mut exits = EarlyExitFacts::default();
            exits.visit_block(&function.syntax);
            let is_test = has_attribute(&function.attributes, "test");
            (
                qualified_function_name(function),
                FunctionExecutionClass {
                    test_root: is_test && !has_attribute(&function.attributes, "ignore"),
                    early_exit: (is_test && exits.bare_return)
                        || (!is_test && exits.setup_abort)
                        || exits.permission_denied_loop_skip,
                },
            )
        })
        .fold(
            BTreeMap::<_, FunctionExecutionClass>::new(),
            |mut facts, (name, fact)| {
                let combined = facts.entry(name).or_default();
                combined.test_root |= fact.test_root;
                combined.early_exit |= fact.early_exit;
                facts
            },
        );
    let mut reachability = EarlyExitReachability::new(&graph, &proven, &facts);
    let mut violations = Vec::new();
    let mut unresolved = BTreeMap::<String, BTreeSet<String>>::new();
    for (test, class) in &facts {
        if !class.test_root {
            continue;
        }
        if let Some((name, established)) = reachability.first_exit(test) {
            if established {
                violations.push(format!("{test} -> {name}"));
            } else {
                unresolved
                    .entry(name.to_owned())
                    .or_default()
                    .insert(test.clone());
            }
        }
    }
    for (helper, tests) in unresolved {
        violations.push(format!(
            "unresolved possible early-exit dispatch to {helper} from {} test roots (first: {}); conservative reachability is not proof of executed setup abandonment",
            tests.len(), tests.first().expect("nonempty unresolved roots")
        ));
    }
    violations
}

#[derive(Default)]
struct FunctionExecutionClass {
    test_root: bool,
    early_exit: bool,
}

struct EarlyExitReachability<'graph> {
    names: Vec<&'graph str>,
    identities: BTreeMap<&'graph str, usize>,
    possible: Vec<Vec<usize>>,
    proven_reverse: Vec<Vec<usize>>,
    early_exit: Vec<bool>,
    reaches_exit: Vec<bool>,
    proven_ancestors: BTreeMap<usize, Vec<bool>>,
    visited: Vec<bool>,
    pending: Vec<usize>,
}

impl<'graph> EarlyExitReachability<'graph> {
    fn new(
        possible: &'graph BTreeMap<String, BTreeSet<String>>,
        proven: &'graph BTreeMap<String, BTreeSet<String>>,
        facts: &'graph BTreeMap<String, FunctionExecutionClass>,
    ) -> Self {
        // Preserve exact graph identities and ascending adjacency order. Only
        // intern once: per-test traversal must not allocate/search string sets.
        let names = [possible, proven]
            .into_iter()
            .flat_map(|graph| graph.iter())
            .flat_map(|(name, targets)| {
                std::iter::once(name.as_str()).chain(targets.iter().map(String::as_str))
            })
            .chain(facts.keys().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let identities = names
            .iter()
            .enumerate()
            .map(|(id, name)| (*name, id))
            .collect::<BTreeMap<_, _>>();
        let possible = names
            .iter()
            .map(|name| {
                // The original rejection traversal stops at a node with no AST
                // fact. Proven reachability, in contrast, includes all graph nodes.
                if facts.contains_key(*name) {
                    possible
                        .get(*name)
                        .into_iter()
                        .flatten()
                        .map(|target| identities[target.as_str()])
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect::<Vec<_>>();
        let mut proven_reverse = vec![Vec::new(); names.len()];
        for (caller, targets) in proven {
            for target in targets {
                proven_reverse[identities[target.as_str()]].push(identities[caller.as_str()]);
            }
        }
        let early_exit = names
            .iter()
            .map(|name| facts.get(*name).is_some_and(|fact| fact.early_exit))
            .collect::<Vec<_>>();
        let mut possible_reverse = vec![Vec::new(); names.len()];
        for (caller, targets) in possible.iter().enumerate() {
            for target in targets {
                possible_reverse[*target].push(caller);
            }
        }
        let reaches_exit = reachable_nodes(
            &possible_reverse,
            early_exit
                .iter()
                .enumerate()
                .filter_map(|(node, exits)| exits.then_some(node)),
        );
        Self {
            visited: vec![false; names.len()],
            names,
            identities,
            possible,
            proven_reverse,
            early_exit,
            reaches_exit,
            proven_ancestors: BTreeMap::new(),
            pending: Vec::new(),
        }
    }

    fn first_exit(&mut self, root: &str) -> Option<(&'graph str, bool)> {
        let root = self.identities[root];
        if !self.reaches_exit[root] {
            return None;
        }
        self.visited.fill(false);
        self.pending.clear();
        self.pending.push(root);
        while let Some(node) = self.pending.pop() {
            if self.visited[node] {
                continue;
            }
            self.visited[node] = true;
            if self.early_exit[node] {
                // Many tests share the same helper. Reverse proof reachability
                // is computed once for that helper, not for every test root.
                let established = self
                    .proven_ancestors
                    .entry(node)
                    .or_insert_with(|| reachable_nodes(&self.proven_reverse, [node]))[root];
                return Some((self.names[node], established));
            }
            // Removing only branches with no reachable exit preserves the
            // original LIFO traversal's deterministic first-offender identity.
            self.pending.extend(
                self.possible[node]
                    .iter()
                    .copied()
                    .filter(|target| self.reaches_exit[*target]),
            );
        }
        None
    }
}

fn reachable_nodes(graph: &[Vec<usize>], roots: impl IntoIterator<Item = usize>) -> Vec<bool> {
    let mut reached = vec![false; graph.len()];
    let mut pending = Vec::new();
    for root in roots {
        if !reached[root] {
            reached[root] = true;
            pending.push(root);
        }
    }
    while let Some(node) = pending.pop() {
        for target in &graph[node] {
            if !reached[*target] {
                reached[*target] = true;
                pending.push(*target);
            }
        }
    }
    reached
}

#[cfg(test)]
mod exact_identity_tests {
    use super::{
        JoinExpectedFailureLaundering, direct_execution_facts, early_exit_violations,
        executed_local_closures, test_functions_reaching_early_exit,
    };
    use crate::function_logic::{
        ExternalCallbackContracts, ProvenCallResolver, collect_function_records,
    };
    use quote::ToTokens as _;
    use syn::visit::Visit as _;

    #[test]
    fn unresolved_local_imports_cannot_earn_raw_or_nested_call_credit() {
        for body in [
            "use crate::foreign::finish as local_finish; local_finish(); assert!(true);",
            "let action = || { use crate::foreign::finish as local_finish; local_finish(); assert!(true); }; action();",
            "assert!({ use crate::foreign::finish as local_finish; local_finish() });",
        ] {
            let syntax = syn::parse_file(&format!(
                "mod foreign {{ pub fn finish() -> bool {{ true }} }} mod renamed {{ mod deep {{ #[test] fn probe() {{ {body} }} }} }}",
            )).unwrap();
            let functions = collect_function_records("src/lib.rs", &syntax, true);
            let references = functions.iter().collect::<Vec<_>>();
            let modules = [("src".to_owned(), &syntax)];
            let mut resolver =
                ProvenCallResolver::with_roots(&references, &modules, Default::default());
            let function = functions
                .iter()
                .find(|function| function.name == "probe")
                .unwrap();
            let facts = direct_execution_facts(
                &mut resolver,
                &ExternalCallbackContracts::default(),
                function,
            );
            assert_eq!(facts.calls, 0, "{body}");
            assert!(facts.targets.is_empty(), "{body}");
        }
    }

    #[test]
    fn only_direct_top_level_local_closure_invocations_prove_execution() {
        let function: syn::ItemFn = syn::parse_str(
            "fn probe() { let renamed = || assert!(true); renamed(); if flag() { renamed(); } }",
        )
        .expect("local closure fixture parses");
        let executed = executed_local_closures(&function.block);
        assert_eq!(executed.len(), 1);
        assert_eq!(executed[0].1, 1);
    }

    #[test]
    fn local_closure_credit_binds_each_call_before_later_shadowing() {
        let cases = [
            (
                "let renamed = || 41; renamed(); let renamed = || 43;",
                vec!["41"],
            ),
            (
                "let renamed = || 41; renamed(); let renamed = || 43; renamed();",
                vec!["41", "43"],
            ),
            (
                "let renamed = || 41; let renamed = unrelated; renamed();",
                vec![],
            ),
            (
                "let renamed = || 41; let (renamed, _) = pair(); renamed();",
                vec![],
            ),
            (
                "let renamed = || 41; let renamed: fn() = unrelated; renamed();",
                vec![],
            ),
            (
                "let renamed = || 41; let renamed; renamed = unrelated; renamed();",
                vec![],
            ),
            (
                "let mut renamed = || 41; replace(&mut renamed); renamed();",
                vec![],
            ),
            ("let renamed = async || 41; renamed();", vec![]),
            ("let renamed = || 41; return; renamed();", vec![]),
            (
                "let renamed = || 41; if condition() { return; } renamed();",
                vec![],
            ),
            (
                "let renamed = || 41; { let renamed = || 43; renamed(); } renamed();",
                vec!["41"],
            ),
            (
                "let renamed = || 41; #[cfg(any())] let renamed = || 43; renamed();",
                vec![],
            ),
        ];
        for (body, expected) in cases {
            let function: syn::ItemFn = syn::parse_str(&format!("fn nested_probe() {{ {body} }}"))
                .expect("source-order closure fixture parses");
            let actual = executed_local_closures(&function.block)
                .into_iter()
                .map(|(body, count)| {
                    assert_eq!(count, 1);
                    body.to_token_stream().to_string()
                })
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "{body}");
        }
    }

    #[test]
    fn only_executed_exact_standard_checks_receive_evidence_credit() {
        let cases = [
            ("run_once(); if false { assert!(true); }", 0),
            ("run_once(); if condition() { assert!(true); }", 0),
            ("run_once(); #[cfg(any())] assert!(true);", 0),
            ("run_once(); if true { assert!(true); }", 1),
            ("run_once(); let unused = async { assert!(true); };", 0),
            ("run_once(); let unused = || assert!(true);", 0),
            (
                "let renamed = || {}; renamed(); let renamed = || assert!(true);",
                0,
            ),
            ("let value = Decoy; value.expect(\"not a check\");", 0),
            ("fake().expect(\"not a Result\");", 0),
            ("acquire().expect(\"actual Result\");", 1),
            ("acquire().is_ok();", 0),
            ("matches!(acquire(), Ok(_));", 0),
            ("if false { acquire().unwrap(); }", 0),
            ("run_once(); return; assert!(true);", 0),
            (
                "{ macro_rules! assert { ($($t:tt)*) => {} } assert!(true); } assert!(true);",
                1,
            ),
            (
                "macro_rules! assert { ($($t:tt)*) => {} } assert!(true);",
                0,
            ),
        ];
        for (body, expected) in cases {
            let syntax = syn::parse_file(&format!(
                "fn run_once() {{}} fn condition() -> bool {{ false }}
                 struct Decoy; impl Decoy {{ fn expect(&self, _: &str) {{}} }}
                 fn fake() -> Decoy {{ Decoy }}
                 fn acquire() -> Result<(), ()> {{ Ok(()) }}
                 mod renamed {{ mod nested {{ use crate::{{run_once, condition, Decoy, fake, acquire}};
                 #[test] fn probe() {{ {body} }} }} }}"
            )).expect("exact execution credit fixture parses");
            let functions = collect_function_records("src/lib.rs", &syntax, true);
            let references = functions.iter().collect::<Vec<_>>();
            let modules = [("src".to_owned(), &syntax)];
            let mut resolver =
                ProvenCallResolver::with_roots(&references, &modules, Default::default());
            let function = functions
                .iter()
                .find(|function| function.name == "probe")
                .expect("fixture test exists");
            let facts = direct_execution_facts(
                &mut resolver,
                &ExternalCallbackContracts::default(),
                function,
            );
            assert_eq!(facts.checks, expected, "{body}");
        }
    }

    #[test]
    fn child_join_cannot_relabel_an_arbitrary_panic_as_the_expected_control() {
        let function: syn::ItemFn = syn::parse_str(
            "#[test] #[should_panic(expected = \"renamed exact failure v97\")]
             fn negative_v97() {
                 let actor = spawn(|| panic!(\"unrelated\"));
                 actor.join().expect(\"renamed exact failure v97\");
             }",
        )
        .expect("join laundering fixture parses");
        let mut laundering = JoinExpectedFailureLaundering::default();
        laundering.visit_block(&function.block);
        assert_eq!(
            laundering.messages,
            ["renamed exact failure v97".to_owned()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn renamed_deep_and_colliding_tests_have_exact_cardinality() {
        let syntax = syn::parse_file(
            "mod outer { mod deep { #[test] fn neutral() { if missing() { return; } } } } mod sibling { #[test] fn neutral() { check(); } }",
        )
        .expect("fixture parses");
        assert_eq!(
            test_functions_reaching_early_exit(&syntax),
            ["outer::deep::neutral -> outer::deep::neutral"]
        );
    }

    #[test]
    fn cross_file_qualified_helper_cannot_hide_setup_abort() {
        let root =
            syn::parse_file("mod domain; #[test] fn renamed() { crate::domain::initialize(); }")
                .expect("root fixture parses");
        let domain = syn::parse_file(
            "pub fn initialize() { let Some(_resource) = acquire() else { return; }; }",
        )
        .expect("helper fixture parses");
        assert_eq!(
            early_exit_violations(&[
                ("src/lib.rs".to_owned(), &root),
                ("src/domain.rs".to_owned(), &domain)
            ]),
            ["src::renamed -> src::domain::initialize"]
        );
    }

    #[test]
    fn mutable_argument_syntax_cannot_prove_a_returning_callee_completed() {
        let root = syn::parse_file(
            "mod domain; #[test] fn renamed_v93() { let mut state = 0; crate::domain::initialize(&mut state); assert_eq!(state, 0); }",
        )
        .expect("root fixture parses");
        let domain = syn::parse_file(
            "pub fn initialize(state: &mut u64) { let Some(value) = acquire() else { return; }; *state = value; }",
        )
        .expect("helper fixture parses");
        let violations = early_exit_violations(&[
            ("src/lib.rs".to_owned(), &root),
            ("src/domain.rs".to_owned(), &domain),
        ]);
        assert_eq!(violations, ["src::renamed_v93 -> src::domain::initialize"]);
    }

    #[test]
    fn literal_or_unrelated_postconditions_cannot_hide_setup_abort() {
        for test_body in [
            "crate::domain::initialize(); assert!(true);",
            "crate::domain::initialize(); assert!(always_true());",
            "crate::domain::initialize(); let good = always_true(); assert!(good);",
            "let unrelated = always_true(); crate::domain::initialize(); assert!(unrelated);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert!(ignore_output(&out));",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); let observed = ignore_output(&out); assert!(observed);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert!(out.ignore_output());",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); let observed = out.ignore_output(); assert!(observed);",
            "let unrelated = 7; crate::domain::initialize(); assert_eq!(unrelated, 7);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); let out = KnownGood; assert!(out.ok());",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); out = KnownGood; assert!(out.ok());",
            "let mut output = Unknown; crate::domain::initialize_value(&mut output); assert!(true, \"{}\", output);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert!({ let _ = &out; true });",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert!(true || out.ok());",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert_eq!(out, out);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); assert!(out == out);",
            "let mut out = Unknown; crate::domain::initialize_value(&mut out); { out = KnownGood; } assert!(out.ok());",
            "crate::domain::initialize(); let observed = crate::domain::initialize(); assert_eq!(observed, expected);",
            "if enabled() { crate::domain::initialize(); } let observed = crate::domain::initialize(); assert_eq!(observed, expected);",
            "let observed = crate::domain::initialize(); assert_eq!(observed, expected); if enabled() { crate::domain::initialize(); }",
            "let observed = { let _discarded = crate::domain::initialize(); true }; assert!(observed);",
            "let (_, observed) = crate::domain::split_result(); assert!(observed);",
            "let pair = crate::domain::split_result(); assert!(pair.1);",
            "let pair = crate::domain::split_result(); let observed = pair.1; assert!(observed);",
            "let observed = true; { let observed = crate::domain::initialize(); } assert!(observed);",
            "let observed = crate::domain::initialize(); let alias = { let observed = true; observed }; assert!(alias);",
            "let mut observed = true; if enabled() { observed = crate::domain::initialize(); } assert!(observed);",
            "for _ in [()] { break; let observed = crate::domain::initialize(); assert_eq!(observed, expected); }",
            "match token { Some(_) if { let observed = crate::domain::initialize(); assert_eq!(observed, expected); true } => {}, _ => {} }",
            "assert_eq!(observe(), 0); crate::domain::initialize();",
        ] {
            let root = syn::parse_file(&format!(
                "mod domain; #[test] fn renamed_v61() {{ {test_body} }}"
            ))
            .expect("root fixture parses");
            let domain = syn::parse_file(
                "pub fn initialize() { let Some(_) = acquire() else { return; }; }
                 pub fn split_result() -> ((), bool) { initialize(); ((), true) }
                 pub fn initialize_value(output: &mut Value) { let Some(value) = acquire() else { return; }; *output = value; }",
            )
            .expect("helper fixture parses");
            let violations = early_exit_violations(&[
                ("src/lib.rs".to_owned(), &root),
                ("src/domain.rs".to_owned(), &domain),
            ]);
            let helper = if test_body.contains("initialize_value") {
                "initialize_value"
            } else {
                "initialize"
            };
            // Both cases reject this exact unobserved operation. Unknown
            // branch execution must remain unresolved, not be promoted to a
            // positive edge solely to retain the old diagnostic spelling.
            let direct = format!("src::renamed_v61 -> src::domain::{helper}");
            let unresolved = format!(
                "unresolved possible early-exit dispatch to src::domain::{helper} from 1 test roots (first: src::renamed_v61); conservative reachability is not proof of executed setup abandonment"
            );
            assert_eq!(violations.len(), 1, "{test_body}: {violations:?}");
            assert!(
                violations[0] == direct || violations[0] == unresolved,
                "{test_body}: {violations:?}"
            );
        }
    }

    #[test]
    fn shadowed_assertion_macro_cannot_observe_a_returning_helper() {
        let root = syn::parse_file(
            "mod domain; macro_rules! assert_eq { ($($token:tt)*) => {}; } #[test] fn renamed_v82() { let mut state = 0; crate::domain::initialize(&mut state); assert_eq!(state, 0); }",
        )
        .expect("root fixture parses");
        let domain = syn::parse_file(
            "pub fn initialize(state: &mut u64) { let Some(value) = acquire() else { return; }; *state = value; }",
        )
        .expect("helper fixture parses");
        assert_eq!(
            early_exit_violations(&[
                ("src/lib.rs".to_owned(), &root),
                ("src/domain.rs".to_owned(), &domain)
            ]),
            ["src::renamed_v82 -> src::domain::initialize"]
        );
    }

    #[test]
    fn method_setup_abort_is_not_lost_beside_same_named_sibling() {
        let syntax = syn::parse_file(
            "struct Owner; impl Owner { fn initialize(&self) { let Some(_resource) = acquire() else { return; }; } }
             mod sibling { fn initialize() { work(); } }
             #[test] fn renamed() { Owner.initialize(); }",
        ).expect("method fixture parses");
        let violations = test_functions_reaching_early_exit(&syntax);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].contains("Owner::initialize"));
    }

    #[test]
    fn local_uninvoked_method_does_not_become_the_enclosing_test_body() {
        let syntax = syn::parse_file(
            "#[test] fn genuine() {
                struct Local; impl Local { fn unused() { let Some(_) = acquire() else { return; }; } }
                verify();
             }",
        ).expect("nested method fixture parses");
        assert!(test_functions_reaching_early_exit(&syntax).is_empty());
    }
}

#[cfg(test)]
mod tests;
