use super::release_evidence_contracts::OBLIGATIONS;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;
use verified_tooling_test_owners::{Owner, collect};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Positive,
    Rejection,
    ExpectedPanic(&'static str),
}

#[derive(Clone, Copy)]
pub(super) struct Obligation {
    id: &'static str,
    outcome: Outcome,
    helpers: &'static [&'static str],
    required_semantics: &'static [&'static str],
}

impl Obligation {
    pub(super) const fn positive(
        id: &'static str,
        required_semantics: &'static [&'static str],
    ) -> Self {
        Self {
            id,
            outcome: Outcome::Positive,
            helpers: &[],
            required_semantics,
        }
    }

    pub(super) const fn rejection(id: &'static str, operations: &'static [&'static str]) -> Self {
        Self {
            outcome: Outcome::Rejection,
            ..Self::positive(id, operations)
        }
    }

    pub(super) const fn panic(
        id: &'static str,
        operations: &'static [&'static str],
        expected: &'static str,
    ) -> Self {
        Self {
            outcome: Outcome::ExpectedPanic(expected),
            ..Self::positive(id, operations)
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
    function: &syn::ItemFn,
    module: &[syn::Item],
    contract: &Obligation,
) -> Result<FunctionSemantics, String> {
    let mut initial = FunctionSemantics::default();
    initial.visit_block(&function.block);
    let owner = function.sig.ident.to_string();
    let mut name = owner.as_str();
    for helper in contract.helpers {
        let block = helper_body(module, &initial, helper)
            .ok_or_else(|| format!("unresolved evidence call {name} -> {helper}"))?;
        initial = FunctionSemantics::default();
        initial.visit_block(block);
        name = helper;
    }
    reachable_semantics(module, name, initial)
}

struct PanicControls<'a> {
    owners: &'a [Owner<'a>],
    missing: Vec<String>,
}

impl Visit<'_> for PanicControls<'_> {
    fn visit_item_fn(&mut self, function: &syn::ItemFn) {
        if function.attrs.iter().any(|attr| {
            attr.path().is_ident("should_panic")
                || super::policy_syntax::cfg_attr_has_ident(attr, "should_panic")
        }) && !self
            .owners
            .iter()
            .any(|owner| std::ptr::eq(owner.function, function))
        {
            self.missing.push(function.sig.ident.to_string());
        }
        syn::visit::visit_item_fn(self, function);
    }
}

/// One definition can have several independently required call paths. Neither
/// the presence of a tag nor calls in a sibling path satisfy those requirements.
#[derive(Default)]
pub(super) struct EvidenceAudit {
    obligations: BTreeMap<&'static str, Vec<Obligation>>,
    owners: BTreeMap<String, String>,
    violations: Vec<String>,
}

impl EvidenceAudit {
    pub(super) fn workspace() -> Self {
        Self::new(OBLIGATIONS)
    }

    fn new(requirements: &[Obligation]) -> Self {
        let mut audit = Self::default();
        if requirements.is_empty() {
            audit.violations.push("empty evidence requirements".into());
        }
        for &requirement in requirements {
            let id = requirement.id;
            let paths = audit.obligations.entry(id).or_default();
            if id.is_empty()
                || requirement.required_semantics.is_empty()
                || paths.iter().any(|other| {
                    other.helpers == requirement.helpers || other.outcome != requirement.outcome
                })
            {
                audit.violations.push(format!(
                    "{id}: empty, inconsistent or duplicate test obligation"
                ));
            }
            paths.push(requirement);
        }
        audit
    }

    pub(super) fn inspect(&mut self, path: &str, syntax: &syn::File) {
        let owners = match collect(syntax) {
            Ok(owners) => owners,
            Err(error) => {
                self.violations.push(format!("{path}: {error}"));
                return;
            }
        };
        if path.starts_with("src/") {
            let mut controls = PanicControls {
                owners: &owners,
                missing: Vec::new(),
            };
            controls.visit_file(syntax);
            self.violations.extend(
                controls
                    .missing
                    .into_iter()
                    .map(|name| format!("{path}::{name}: untagged panic control")),
            );
        }
        for owner in &owners {
            self.check_owner(path, owner);
        }
    }

    fn check_owner(&mut self, path: &str, owner: &Owner<'_>) {
        let id = owner.id.as_str();
        let function = owner.function;
        let module = owner.items;
        let location = format!(
            "{path}:{}::{}",
            super::line(function.sig.ident.span()),
            function.sig.ident
        );
        if owner.ignored
            || function.attrs.iter().any(|attr| {
                super::policy_syntax::cfg_attr_has_ident(attr, "ignore")
                    || super::policy_syntax::cfg_attr_has_ident(attr, "should_panic")
                    || attr.path().is_ident("cfg")
            })
        {
            self.violations.push(format!(
                "{location}: ignored or conditional evidence owner {id}"
            ));
        }
        if let Some(first) = self.owners.insert(id.to_owned(), location.clone()) {
            self.violations
                .push(format!("{id}: duplicate owners {first} and {location}"));
            return;
        }
        let Some(paths) = self.obligations.get(id) else {
            self.violations
                .push(format!("{location}: unexpected evidence owner {id}"));
            return;
        };
        for requirement in paths {
            let expected = match requirement.outcome {
                Outcome::ExpectedPanic(text) => Some(Some(text)),
                Outcome::Positive | Outcome::Rejection => None,
            };
            if owner.should_panic.as_ref().map(|text| text.as_deref()) != expected {
                self.violations
                    .push(format!("{location}: wrong panic expectation for {id}"));
            }
            let semantics = match contract_semantics(function, module, requirement) {
                Ok(semantics) => semantics,
                Err(error) => {
                    self.violations.push(format!("{location} ({id}): {error}"));
                    continue;
                }
            };
            for required in requirement.required_semantics {
                if !semantics.identifiers.contains(*required) {
                    self.violations.push(format!(
                        "{location} ({id}): missing semantic operation {required}"
                    ));
                }
            }
        }
    }

    pub(super) fn finish(mut self) -> Vec<String> {
        for &id in self.obligations.keys() {
            if !self.owners.contains_key(id) {
                self.violations
                    .push(format!("{id}: missing evidence owner"));
            }
        }
        self.violations
    }
}

pub fn assert_release_evidence_tests_execute_required_semantics() {
    let violations = &super::workspace_analysis().evidence_violations;
    assert!(
        violations.is_empty(),
        "Release evidence or negative controls lost required executable semantics:\n{}",
        violations.join("\n")
    );
}

#[cfg(test)]
pub(super) fn validate_contracts(
    parsed: &BTreeMap<&str, syn::File>,
    requirements: &[Obligation],
) -> Vec<String> {
    let mut audit = EvidenceAudit::new(requirements);
    for (path, syntax) in parsed {
        audit.inspect(path, syntax);
    }
    audit.finish()
}
