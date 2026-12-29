use super::release_evidence_contracts::{NEGATIVE_CONTROL_CONTRACTS, TEST_CONTRACTS};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use syn::visit::Visit;

#[derive(Clone, Copy)]
pub(super) struct TestContract {
    path: &'static str,
    function: &'static str,
    helpers: &'static [&'static str],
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
            helpers: &[],
            required_semantics,
        }
    }

    pub(super) const fn through(mut self, helpers: &'static [&'static str]) -> Self {
        self.helpers = helpers;
        self
    }
}

#[derive(Clone, Default)]
struct FunctionSemantics {
    identifiers: BTreeSet<String>,
    calls: BTreeSet<String>,
    receivers: BTreeMap<String, String>,
    methods: BTreeSet<String>,
    bindings: BTreeSet<String>,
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

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let bindings = self.bindings.clone();
        let receivers = self.receivers.clone();
        for statement in &block.stmts {
            if let syn::Stmt::Item(syn::Item::Fn(nested)) = statement {
                self.bindings.insert(nested.sig.ident.to_string());
            }
        }
        syn::visit::visit_block(self, block);
        self.bindings = bindings;
        self.receivers = receivers;
    }

    fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
        let name = pattern.ident.to_string();
        self.receivers.remove(&name);
        self.bindings.insert(name);
        syn::visit::visit_pat_ident(self, pattern);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        // Rust evaluates the initializer outside the new binding's scope.
        let ty = local.init.as_ref().and_then(|init| {
            self.visit_local_init(init);
            match init.expr.as_ref() {
                syn::Expr::Struct(value) => value.path.get_ident().map(ToString::to_string),
                syn::Expr::Reference(reference) if reference.mutability.is_none() => {
                    let syn::Expr::Path(path) = reference.expr.as_ref() else {
                        return None;
                    };
                    self.receivers
                        .get(&path.path.get_ident()?.to_string())
                        .cloned()
                }
                _ => None,
            }
        });
        self.visit_pat(&local.pat);
        if let syn::Pat::Ident(binding) = &local.pat
            && binding.mutability.is_none()
            && let Some(ty) = ty
        {
            self.receivers.insert(binding.ident.to_string(), ty);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let syn::Expr::Path(path) = call.receiver.as_ref()
            && let Some(name) = path.path.get_ident()
            && let Some(ty) = self.receivers.get(&name.to_string())
        {
            self.methods.insert(format!("{ty}::{}", call.method));
        }
        self.identifiers.insert(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && path.qself.is_none()
            && path.path.segments.len() == 1
            && let Some(called) = path.path.segments.first()
            && !self.bindings.contains(&called.ident.to_string())
        {
            self.calls.insert(called.ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_item_fn(&mut self, _function: &'ast syn::ItemFn) {
        // Declarations never count as calls.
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
    module: &[syn::Item],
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
            let mut candidates = free_functions(module).filter(|item| item.sig.ident == called);
            if let (Some(helper), None) = (candidates.next(), candidates.next()) {
                let mut called_semantics = FunctionSemantics::default();
                called_semantics.visit_block(&helper.block);
                let mut called_path = path.clone();
                called_path.push(called.clone());
                pending.push((called, called_semantics, called_path));
            }
        }
    }
    Ok(combined)
}

fn free_functions(items: &[syn::Item]) -> impl Iterator<Item = &syn::ItemFn> {
    items.iter().filter_map(|item| match item {
        syn::Item::Fn(function) => Some(function),
        _ => None,
    })
}

fn helper_body<'a>(
    module: &'a [syn::Item],
    caller: &FunctionSemantics,
    helper: &str,
) -> Option<&'a syn::Block> {
    if let Some((owner, method)) = helper.split_once("::") {
        if !caller.methods.contains(helper) {
            return None;
        }
        let mut found = None;
        for item in module {
            if let syn::Item::Impl(implementation) = item
                && implementation.trait_.is_none()
                && let syn::Type::Path(path) = implementation.self_ty.as_ref()
                && path.path.segments.len() == 1
                && path.path.segments[0].ident == owner
            {
                for member in &implementation.items {
                    if let syn::ImplItem::Fn(function) = member
                        && function.sig.ident == method
                        && function.sig.receiver().is_some()
                        && found.replace(&function.block).is_some()
                    {
                        return None;
                    }
                }
            }
        }
        return found;
    }
    if !caller.calls.contains(helper) {
        return None;
    }
    let mut matches = free_functions(module).filter(|item| item.sig.ident == helper);
    let target = matches.next()?;
    matches.next().is_none().then_some(&target.block)
}

fn contract_semantics(
    syntax: &syn::File,
    contract: &TestContract,
) -> Result<FunctionSemantics, String> {
    let (function, module) = test_owner(syntax, contract.function)?;
    let mut initial = FunctionSemantics::default();
    initial.visit_block(&function.block);
    let mut name = contract.function;
    for helper in contract.helpers {
        let block = helper_body(module, &initial, helper)
            .ok_or_else(|| format!("unresolved evidence call {name} -> {helper}"))?;
        initial = FunctionSemantics::default();
        initial.visit_block(block);
        name = helper;
    }
    reachable_semantics(module, name, initial)
}

// Only module-level functions can be harness entries. Looking inside function
// bodies or impl blocks would also credit nested declarations and methods.
fn test_owner<'a>(
    syntax: &'a syn::File,
    name: &str,
) -> Result<(&'a syn::ItemFn, &'a [syn::Item]), &'static str> {
    let mut pending = vec![syntax.items.as_slice()];
    let mut owner = None;
    while let Some(module) = pending.pop() {
        for item in module {
            match item {
                syn::Item::Mod(child) => {
                    if let Some((_, items)) = &child.content {
                        pending.push(items);
                    }
                }
                syn::Item::Fn(function) if function.sig.ident == name => {
                    if owner.replace((function, module)).is_some() {
                        return Err("ambiguous test owner");
                    }
                }
                _ => {}
            }
        }
    }
    let (function, module) = owner.ok_or("missing module-level test")?;
    let tests = function
        .attrs
        .iter()
        .filter(|attr| attr.path().is_ident("test") && matches!(attr.meta, syn::Meta::Path(_)));
    if tests.count() != 1
        || function.attrs.iter().any(|attr| {
            attr.path().is_ident("ignore")
                || super::policy_syntax::cfg_attr_has_ident(attr, "ignore")
        })
    {
        return Err("expected one non-ignored #[test]");
    }
    Ok((function, module))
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
    let contracts = [TEST_CONTRACTS, NEGATIVE_CONTROL_CONTRACTS].concat();
    for contract in &contracts {
        if parsed.contains_key(contract.path) {
            continue;
        }
        let source = fs::read_to_string(root.join(contract.path))
            .unwrap_or_else(|error| panic!("read {}: {error}", contract.path));
        let syntax = syn::parse_file(&source)
            .unwrap_or_else(|error| panic!("parse {}: {error}", contract.path));
        parsed.insert(contract.path, syntax);
    }
    let mut violations = validate_contracts(&parsed, &contracts);
    violations.extend(unallowlisted_should_panic_controls(root));
    assert!(
        violations.is_empty(),
        "Release evidence or allowlisted negative controls lost required executable semantics:\n{}",
        violations.join("\n")
    );
}

pub(super) fn validate_contracts(
    parsed: &BTreeMap<&str, syn::File>,
    contracts: &[TestContract],
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut owners = BTreeSet::new();
    for contract in contracts {
        if !owners.insert((contract.path, contract.function, contract.helpers)) {
            violations.push(format!(
                "{}::{}: duplicate test contract",
                contract.path, contract.function
            ));
            continue;
        }
        let Some(syntax) = parsed.get(contract.path) else {
            violations.push(format!("{}: source is missing", contract.path));
            continue;
        };
        let semantics = match contract_semantics(syntax, contract) {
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
