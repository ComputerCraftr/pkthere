use super::production_sources;
use crate::RustSemanticIndex;
use crate::function_logic::{
    collect_function_records, qualified_function_name, resolved_function_call_graph,
};
use crate::rust_semantics::{
    attrs_are_test_context, collect_pattern_identifiers, nested_items, token_identifiers,
    type_identifiers,
};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

#[derive(Default)]
struct CallableShape {
    called_methods: BTreeSet<String>,
    calls_candidate_rmw: bool,
    calls_global_rmw: bool,
    global_atomic_escapes: bool,
    has_loop: bool,
}

struct BodyShape<'global> {
    shape: CallableShape,
    global_atomic_owners: &'global BTreeSet<String>,
    local_scopes: Vec<BTreeSet<String>>,
}

impl Visit<'_> for BodyShape<'_> {
    fn visit_block(&mut self, block: &syn::Block) {
        self.local_scopes.push(BTreeSet::new());
        syn::visit::visit_block(self, block);
        self.local_scopes.pop();
    }

    fn visit_local(&mut self, local: &syn::Local) {
        if let Some(initializer) = &local.init {
            self.visit_expr(&initializer.expr);
            if let Some((_, diverge)) = &initializer.diverge {
                self.visit_expr(diverge);
            }
        }
        let mut names = BTreeSet::new();
        collect_pattern_identifiers(&local.pat, &mut names);
        self.local_scopes
            .last_mut()
            .expect("function body owns one lexical binding scope")
            .extend(names);
    }

    fn visit_expr_path(&mut self, path: &syn::ExprPath) {
        self.shape.global_atomic_escapes |=
            exact_global_receiver(&syn::Expr::Path(path.clone()), self);
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        let method = call.method.to_string();
        self.shape.called_methods.insert(method.clone());
        let ordering_arguments = call
            .args
            .iter()
            .filter(|argument| token_identifiers(argument.to_token_stream()).contains("Ordering"))
            .count();
        self.shape.calls_candidate_rmw |=
            is_mutating_atomic_operation(&method) || ordering_arguments >= 2;
        if exact_global_receiver(&call.receiver, self) {
            self.shape.calls_global_rmw |= is_mutating_atomic_operation(&method);
            self.shape.global_atomic_escapes |=
                !is_non_rmw_atomic_operation(&method) && !is_mutating_atomic_operation(&method);
            for argument in &call.args {
                self.visit_expr(argument);
            }
            return;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_for_loop(&mut self, expression: &syn::ExprForLoop) {
        self.shape.has_loop = true;
        self.visit_expr(&expression.expr);
        let mut names = BTreeSet::new();
        collect_pattern_identifiers(&expression.pat, &mut names);
        self.local_scopes.push(names);
        self.visit_block(&expression.body);
        self.local_scopes.pop();
    }

    fn visit_expr_loop(&mut self, expression: &syn::ExprLoop) {
        self.shape.has_loop = true;
        syn::visit::visit_expr_loop(self, expression);
    }

    fn visit_expr_while(&mut self, expression: &syn::ExprWhile) {
        self.shape.has_loop = true;
        syn::visit::visit_expr_while(self, expression);
    }
}

fn exact_global_receiver(expression: &syn::Expr, shape: &BodyShape<'_>) -> bool {
    let mut expression = expression;
    loop {
        match expression {
            syn::Expr::Paren(parenthesized) => expression = &parenthesized.expr,
            syn::Expr::Group(grouped) => expression = &grouped.expr,
            syn::Expr::Reference(reference) => expression = &reference.expr,
            syn::Expr::Path(path) if path.qself.is_none() => {
                let Some(name) = path.path.segments.last() else {
                    return false;
                };
                let name = name.ident.to_string();
                let qualified = path.path.leading_colon.is_some() || path.path.segments.len() > 1;
                return shape.global_atomic_owners.contains(&name)
                    && (qualified
                        || !shape.local_scopes.iter().any(|scope| scope.contains(&name)));
            }
            _ => return false,
        }
    }
}

fn callable_shape(
    signature: &syn::Signature,
    block: &syn::Block,
    global_atomic_owners: &BTreeSet<String>,
) -> CallableShape {
    let mut parameter_bindings = BTreeSet::new();
    for input in &signature.inputs {
        if let syn::FnArg::Typed(input) = input {
            collect_pattern_identifiers(&input.pat, &mut parameter_bindings);
        }
    }
    let mut shape = BodyShape {
        shape: CallableShape::default(),
        global_atomic_owners,
        local_scopes: vec![parameter_bindings],
    };
    shape.visit_block(block);
    shape.shape
}

#[must_use]
pub fn shared_administrative_rmw_violations(index: &RustSemanticIndex) -> Vec<String> {
    let (global_rmw_callables, serving_reachable) = global_administrative_rmw_analysis(index);
    global_rmw_callables
        .intersection(&serving_reachable)
        .map(|callable| format!("serving/correctness call graph reaches nondirectional global administrative RMW in {callable}"))
        .collect()
}

#[must_use]
pub fn production_global_administrative_rmw_sites(index: &RustSemanticIndex) -> Vec<String> {
    let (global_rmw_callables, serving_reachable) = global_administrative_rmw_analysis(index);
    global_rmw_callables
        .into_iter()
        .map(|callable| {
            let domain = if serving_reachable.contains(&callable) {
                "serving/correctness"
            } else {
                "outside-serving"
            };
            format!("{callable}\t{domain}")
        })
        .collect()
}

fn global_administrative_rmw_analysis(
    index: &RustSemanticIndex,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let global_atomic_owners = production_sources(index)
        .flat_map(|source| nested_items(source.syntax()))
        .filter_map(|item| match item {
            syn::Item::Static(item)
                if !attrs_are_test_context(&item.attrs)
                    && type_identifiers(&item.ty)
                        .iter()
                        .any(|name| name.starts_with("Atomic")) =>
            {
                Some(item.ident.to_string())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if global_atomic_owners.is_empty() {
        return (BTreeSet::new(), BTreeSet::new());
    }

    let function_records = production_sources(index)
        .flat_map(|source| {
            collect_function_records(&source.relative().to_string_lossy(), source.syntax(), false)
        })
        .filter(|function| !function.is_test)
        .collect::<Vec<_>>();
    let function_identities = function_records
        .iter()
        .map(|function| {
            (
                (function.path.clone(), function.line, function.name.clone()),
                qualified_function_name(function),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut shapes = BTreeMap::<String, CallableShape>::new();
    for source in production_sources(index) {
        struct Functions<'shapes, 'identities, 'global> {
            source: String,
            shapes: &'shapes mut BTreeMap<String, CallableShape>,
            identities: &'identities BTreeMap<(String, usize, String), String>,
            global_atomic_owners: &'global BTreeSet<String>,
        }
        impl Visit<'_> for Functions<'_, '_, '_> {
            fn visit_item_impl(&mut self, implementation: &syn::ItemImpl) {
                if !attrs_are_test_context(&implementation.attrs) {
                    syn::visit::visit_item_impl(self, implementation);
                }
            }
            fn visit_item_fn(&mut self, function: &syn::ItemFn) {
                if attrs_are_test_context(&function.attrs) {
                    return;
                }
                self.record(&function.sig, &function.block);
                syn::visit::visit_item_fn(self, function);
            }
            fn visit_impl_item_fn(&mut self, function: &syn::ImplItemFn) {
                self.record(&function.sig, &function.block);
                syn::visit::visit_impl_item_fn(self, function);
            }
        }
        impl Functions<'_, '_, '_> {
            fn record(&mut self, signature: &syn::Signature, block: &syn::Block) {
                let shape = callable_shape(signature, block, self.global_atomic_owners);
                let key = (
                    self.source.clone(),
                    signature.ident.span().start().line,
                    signature.ident.to_string(),
                );
                if let Some(identity) = self.identities.get(&key) {
                    self.shapes.insert(identity.clone(), shape);
                }
            }
        }
        Functions {
            source: source.relative().to_string_lossy().into_owned(),
            shapes: &mut shapes,
            identities: &function_identities,
            global_atomic_owners: &global_atomic_owners,
        }
        .visit_file(source.syntax());
    }

    let graph = resolved_function_call_graph(&function_records.iter().collect::<Vec<_>>());
    let mut rmw_reachable = function_records
        .iter()
        .filter(|function| {
            function
                .calls
                .iter()
                .filter_map(|call| call.name())
                .any(is_mutating_atomic_operation)
        })
        .map(qualified_function_name)
        .collect::<BTreeSet<_>>();
    close_callers(&graph, &mut rmw_reachable);
    let rmw_method_names = function_records
        .iter()
        .filter(|function| rmw_reachable.contains(&qualified_function_name(function)))
        .map(|function| function.name.clone())
        .collect::<BTreeSet<_>>();
    let global_rmw_callables = shapes
        .iter()
        .filter(|(identity, shape)| {
            shape.calls_global_rmw
                || (shape.global_atomic_escapes
                    && (shape.calls_candidate_rmw
                        || rmw_reachable.contains(*identity)
                        || !shape.called_methods.is_disjoint(&rmw_method_names)))
        })
        .map(|(identity, _)| identity.clone())
        .collect::<BTreeSet<_>>();
    let mut serving_reachable = shapes
        .iter()
        .filter(|(_, shape)| shape.has_loop)
        .map(|(identity, _)| identity.clone())
        .collect::<BTreeSet<_>>();
    close_callees(&graph, &mut serving_reachable);
    (global_rmw_callables, serving_reachable)
}

fn is_mutating_atomic_operation(method: &str) -> bool {
    matches!(
        method,
        "swap"
            | "compare_exchange"
            | "compare_exchange_weak"
            | "compare_acqrel"
            | "compare_release"
            | "try_update"
    ) || method.starts_with("fetch_")
}

fn is_non_rmw_atomic_operation(method: &str) -> bool {
    matches!(method, "load" | "load_acquire" | "store" | "store_release")
}

fn close_callers(graph: &BTreeMap<String, BTreeSet<String>>, reachable: &mut BTreeSet<String>) {
    loop {
        let before = reachable.len();
        for (caller, callees) in graph {
            if !callees.is_disjoint(reachable) {
                reachable.insert(caller.clone());
            }
        }
        if reachable.len() == before {
            break;
        }
    }
}

fn close_callees(graph: &BTreeMap<String, BTreeSet<String>>, reachable: &mut BTreeSet<String>) {
    loop {
        let before = reachable.len();
        for (caller, callees) in graph {
            if reachable.contains(caller) {
                reachable.extend(callees.iter().cloned());
            }
        }
        if reachable.len() == before {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::callable_shape;
    use std::collections::BTreeSet;

    fn shape(source: &str) -> super::CallableShape {
        let syntax = syn::parse_file(source).expect("administrative RMW fixture parses");
        let syn::Item::Fn(function) = &syntax.items[0] else {
            panic!("fixture starts with one function");
        };
        callable_shape(
            &function.sig,
            &function.block,
            &BTreeSet::from(["GLOBAL_V61".to_owned()]),
        )
    }

    #[test]
    fn release_store_and_unrelated_local_rmw_do_not_impersonate_global_rmw() {
        let store = shape(
            "fn publish_v61(local_v61: &AtomicU64) {
                 GLOBAL_V61.store(true, Ordering::Release);
                 local_v61.fetch_add(1, Ordering::Relaxed);
             }",
        );
        assert!(!store.calls_global_rmw);
        assert!(!store.global_atomic_escapes);

        let shadow = shape(
            "fn publish_v61(GLOBAL_V61: &AtomicU64) {
                 GLOBAL_V61.fetch_add(1, Ordering::Relaxed);
             }",
        );
        assert!(!shadow.calls_global_rmw);
        assert!(!shadow.global_atomic_escapes);

        let ordered = shape(
            "fn publish_v61(local_v61: &AtomicU64) {
                 GLOBAL_V61.fetch_add(1, Ordering::Relaxed);
                 let GLOBAL_V61 = local_v61;
                 GLOBAL_V61.store(0, Ordering::Release);
             }",
        );
        assert!(ordered.calls_global_rmw);

        let nested = shape(
            "fn publish_v61(local_v61: &AtomicU64) {
                 { let GLOBAL_V61 = local_v61; GLOBAL_V61.fetch_add(1, Ordering::Relaxed); }
                 GLOBAL_V61.store(true, Ordering::Release);
             }",
        );
        assert!(!nested.calls_global_rmw);
    }

    #[test]
    fn exact_global_rmw_and_helper_escape_remain_visible() {
        let rmw = shape(
            "fn publish_v61() {
                 GLOBAL_V61.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
             }",
        );
        assert!(rmw.calls_global_rmw);

        let escaped = shape("fn publish_v61() { helper_v61(&GLOBAL_V61); }");
        assert!(escaped.global_atomic_escapes);
    }
}
