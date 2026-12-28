use super::release_evidence_contracts::{NEGATIVE_CONTROL_CONTRACTS, TEST_CONTRACTS};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use syn::visit::Visit;

#[derive(Clone, Copy)]
pub(super) struct TestContract {
    path: &'static str,
    function: &'static str,
    required_semantics: &'static [&'static str],
}

impl TestContract {
    pub(super) const fn new(
        path: &'static str,
        function: &'static str,
        required_semantics: &'static [&'static str],
    ) -> Self {
        Self {
            path,
            function,
            required_semantics,
        }
    }
}

#[derive(Clone, Default)]
struct FunctionSemantics {
    identifiers: BTreeSet<String>,
    calls: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for FunctionSemantics {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.identifiers.extend(
            path.segments
                .iter()
                .map(|segment| segment.ident.to_string()),
        );
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.identifiers.insert(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && path.qself.is_none()
            && path.path.segments.len() == 1
            && let Some(called) = path.path.segments.first()
        {
            self.calls.insert(called.ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_item_fn(&mut self, _function: &'ast syn::ItemFn) {
        // A nested function declaration does not execute its body. A direct
        // call is followed separately by the reachable-call traversal.
    }

    fn visit_impl_item_fn(&mut self, _function: &'ast syn::ImplItemFn) {
        // An implementation declared inside a block is likewise not executed
        // merely because the declaration is reachable.
    }

    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        collect_token_identifiers(item.tokens.clone(), &mut self.identifiers);
        syn::visit::visit_macro(self, item);
    }

    fn visit_expr_if(&mut self, expression: &'ast syn::ExprIf) {
        self.visit_expr(&expression.cond);
        match literal_bool(&expression.cond) {
            Some(true) => self.visit_block(&expression.then_branch),
            Some(false) => {
                if let Some((_, alternative)) = &expression.else_branch {
                    self.visit_expr(alternative);
                }
            }
            None => {
                self.visit_block(&expression.then_branch);
                if let Some((_, alternative)) = &expression.else_branch {
                    self.visit_expr(alternative);
                }
            }
        }
    }

    fn visit_expr_while(&mut self, expression: &'ast syn::ExprWhile) {
        self.visit_expr(&expression.cond);
        if literal_bool(&expression.cond) != Some(false) {
            self.visit_block(&expression.body);
        }
    }
}

fn literal_bool(expression: &syn::Expr) -> Option<bool> {
    let mut current = expression;
    loop {
        match current {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Bool(value),
                ..
            }) => return Some(value.value),
            syn::Expr::Group(group) => current = &group.expr,
            syn::Expr::Paren(paren) => current = &paren.expr,
            _ => return None,
        }
    }
}

fn collect_token_identifiers(tokens: proc_macro2::TokenStream, identifiers: &mut BTreeSet<String>) {
    let mut pending = vec![tokens];
    while let Some(tokens) = pending.pop() {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Group(group) => pending.push(group.stream()),
                proc_macro2::TokenTree::Ident(ident) => {
                    identifiers.insert(ident.to_string());
                }
                proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
            }
        }
    }
}

fn reachable_semantics(
    syntax: &syn::File,
    root: &str,
    initial: FunctionSemantics,
) -> Result<FunctionSemantics, String> {
    let mut combined = FunctionSemantics::default();
    let mut pending = vec![(root.to_owned(), initial, vec![root.to_owned()])];
    let mut visited = BTreeSet::new();
    while let Some((name, semantics, path)) = pending.pop() {
        if !visited.insert(name) {
            continue;
        }
        combined.identifiers.extend(semantics.identifiers);
        combined.calls.extend(semantics.calls.iter().cloned());
        for called in semantics.calls {
            if path.contains(&called) {
                let mut cycle = path.clone();
                cycle.push(called);
                return Err(format!(
                    "recursive release-evidence helper graph: {}",
                    cycle.join(" -> ")
                ));
            }
            if path.len() >= super::function_logic::MAX_RESOLVED_CALL_DEPTH {
                return Err(format!(
                    "release-evidence helper depth exceeds {}: {}",
                    super::function_logic::MAX_RESOLVED_CALL_DEPTH,
                    path.join(" -> ")
                ));
            }
            if visited.contains(&called) {
                continue;
            }
            let mut collector = NamedFunctionCollector {
                name: &called,
                matches: Vec::new(),
            };
            collector.visit_file(syntax);
            if let [called_semantics] = collector.matches.as_slice() {
                let mut called_path = path.clone();
                called_path.push(called.clone());
                pending.push((called, called_semantics.clone(), called_path));
            }
        }
    }
    Ok(combined)
}

struct NamedFunctionCollector<'a> {
    name: &'a str,
    matches: Vec<FunctionSemantics>,
}

impl NamedFunctionCollector<'_> {
    fn collect(&mut self, block: &syn::Block) {
        let mut semantics = FunctionSemantics::default();
        semantics.visit_block(block);
        self.matches.push(semantics);
    }
}

impl<'ast> Visit<'ast> for NamedFunctionCollector<'_> {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if function.sig.ident == self.name {
            self.collect(&function.block);
        }
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if function.sig.ident == self.name {
            self.collect(&function.block);
        }
        syn::visit::visit_impl_item_fn(self, function);
    }
}

#[derive(Default)]
struct ShouldPanicCollector {
    functions: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ShouldPanicCollector {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if function
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("should_panic"))
        {
            self.functions.insert(function.sig.ident.to_string());
        }
        syn::visit::visit_item_fn(self, function);
    }
}

fn unallowlisted_should_panic_controls(root: &Path) -> Vec<String> {
    let allowlisted = NEGATIVE_CONTROL_CONTRACTS
        .iter()
        .map(|contract| (contract.path, contract.function))
        .collect::<BTreeSet<_>>();
    let source_root = root.join("src");
    let mut violations = Vec::new();
    for source in &super::workspace_inventory().sources {
        if !source.starts_with(&source_root) {
            continue;
        }
        let relative = source
            .strip_prefix(root)
            .expect("workspace source must remain below repository root");
        let relative = relative
            .to_str()
            .expect("governed Rust source paths are UTF-8")
            .replace('\\', "/");
        let text =
            fs::read_to_string(source).unwrap_or_else(|error| panic!("read {relative}: {error}"));
        let syntax =
            syn::parse_file(&text).unwrap_or_else(|error| panic!("parse {relative}: {error}"));
        let mut collector = ShouldPanicCollector::default();
        collector.visit_file(&syntax);
        for function in collector.functions {
            if !allowlisted.contains(&(relative.as_str(), function.as_str())) {
                violations.push(format!(
                    "{relative}::{function}: #[should_panic] test is not an allowlisted negative control"
                ));
            }
        }
    }
    violations
}

pub(super) fn assert_release_evidence_tests_execute_required_semantics() {
    let root_path = crate::common::policy::repository_root();
    let root = root_path.as_path();
    let mut parsed = BTreeMap::<&str, syn::File>::new();
    for contract in TEST_CONTRACTS.iter().chain(NEGATIVE_CONTROL_CONTRACTS) {
        if parsed.contains_key(contract.path) {
            continue;
        }
        let source = fs::read_to_string(root.join(contract.path))
            .unwrap_or_else(|error| panic!("read {}: {error}", contract.path));
        let syntax = syn::parse_file(&source)
            .unwrap_or_else(|error| panic!("parse {}: {error}", contract.path));
        parsed.insert(contract.path, syntax);
    }
    let violations = validate_contracts(&parsed, TEST_CONTRACTS);
    let negative_control_violations = validate_contracts(&parsed, NEGATIVE_CONTROL_CONTRACTS);
    let negative_control_inventory_violations = unallowlisted_should_panic_controls(root);
    assert!(
        violations.is_empty()
            && negative_control_violations.is_empty()
            && negative_control_inventory_violations.is_empty(),
        "Release evidence or allowlisted negative controls lost required executable semantics:\n{}\n{}\n{}",
        violations.join("\n"),
        negative_control_violations.join("\n"),
        negative_control_inventory_violations.join("\n")
    );
}

pub(super) fn validate_contracts(
    parsed: &BTreeMap<&str, syn::File>,
    contracts: &[TestContract],
) -> Vec<String> {
    let mut violations = Vec::new();
    for contract in contracts {
        let Some(syntax) = parsed.get(contract.path) else {
            violations.push(format!("{}: source is missing", contract.path));
            continue;
        };
        let mut collector = NamedFunctionCollector {
            name: contract.function,
            matches: Vec::new(),
        };
        collector.visit_file(syntax);
        if collector.matches.len() != 1 {
            violations.push(format!(
                "{}::{}: expected one function, found {}",
                contract.path,
                contract.function,
                collector.matches.len()
            ));
            continue;
        }
        let semantics =
            match reachable_semantics(syntax, contract.function, collector.matches.remove(0)) {
                Ok(semantics) => semantics,
                Err(error) => {
                    violations.push(format!("{}::{}: {error}", contract.path, contract.function));
                    continue;
                }
            };
        for required in contract.required_semantics {
            if !semantics.identifiers.contains(*required) {
                violations.push(format!(
                    "{}::{}: missing semantic operation {required}",
                    contract.path, contract.function
                ));
            }
        }
    }
    violations
}
