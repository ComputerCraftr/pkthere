use crate::function_logic::{
    TargetMask, collect_function_records, module_scope_for_path,
    proven_function_call_graph_in_sources, qualified_function_name,
    resolved_function_call_graph_in_sources,
};
use crate::rust_semantics::{collect_pattern_identifiers, nested_items, type_name};
use crate::semantic_ownership::implicit_armed_drop_violations;
use crate::{RustSemanticIndex, attributes_require_test};
use quote::ToTokens as _;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::spanned::Spanned as _;
use syn::visit::Visit as _;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DropProof {
    body_hash: String,
    calls: String,
    conditional_guard: bool,
}

pub fn check_drop_proofs(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let mut violations = policy_hygiene_violations(index);
    let production_sources = index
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
    let mut proofs = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .flat_map(|source| collect_drop_proofs(source.syntax()))
        .collect::<Vec<_>>();
    proofs.sort();
    proofs.dedup();
    for (source, syntax) in &production_sources {
        let mut collector = DropCollector::default();
        collector.visit_file(syntax);
        violations.extend(
            collector
                .violations
                .into_iter()
                .map(|violation| format!("{source}: {violation}")),
        );
    }
    let entry_sources = index.sources().iter().filter(|source| {
        source.is_production()
            && source
                .owners()
                .iter()
                .any(|owner| owner.kinds.contains("bin") && owner.source == source.absolute())
    });
    let entrypoints = entry_sources
        .flat_map(|source| {
            let path = source.relative().to_string_lossy();
            collect_function_records(&path, source.syntax(), false)
                .into_iter()
                .filter(move |record| {
                    !record.is_test
                        && record.name == "main"
                        && record.scope == module_scope_for_path(&path)
                })
                .map(|record| qualified_function_name(&record))
        })
        .collect();
    violations.extend(consuming_suppression_reachability_violations(
        &production_sources,
        &entrypoints,
    ));
    violations.extend(transitive_drop_argument_violations(&production_sources));
    violations.extend(implicit_armed_drop_violations(index));
    violations.sort();
    violations.dedup();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

pub fn policy_hygiene_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| !source.is_production())
    {
        let mut collector = HandwrittenPolicyCollector::default();
        collector.visit_file(source.syntax());
        violations.extend(
            collector
                .violations
                .into_iter()
                .map(|violation| format!("{}: {violation}", source.relative().display())),
        );
    }
    violations.sort();
    violations.dedup();
    violations
}

fn collect_drop_proofs(syntax: &syn::File) -> Vec<DropProof> {
    let mut collector = DropCollector::default();
    collector.visit_file(syntax);
    collector.proofs
}

#[derive(Default)]
struct DropCollector {
    proofs: Vec<DropProof>,
    violations: Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for DropCollector {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !attributes_require_test(&module.attrs) {
            syn::visit::visit_item_mod(self, module);
        }
    }
    fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
        let is_drop = implementation.trait_.as_ref().is_some_and(|(path, _)| {
            path.segments
                .last()
                .is_some_and(|segment| segment.ident == "Drop")
        });
        if is_drop && !attributes_require_test(&implementation.attrs) {
            for item in &implementation.items {
                let syn::ImplItem::Fn(method) = item else {
                    continue;
                };
                if method.sig.ident != "drop" || attributes_require_test(&method.attrs) {
                    continue;
                }
                let mut effects = DropEffects::default();
                let owner = type_name(&implementation.self_ty)
                    .unwrap_or_else(|| implementation.self_ty.to_token_stream().to_string());
                effects.live_state = LiveStateBindings::from_block(&method.block);
                effects.visit_block(&method.block);
                self.violations.extend(
                    effects
                        .live_self_arguments
                        .iter()
                        .map(|call| format!("{owner}::drop passes live self state to {call}")),
                );
                let body = method.block.to_token_stream().to_string();
                let body_hash = Sha256::digest(body.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                self.proofs.push(DropProof {
                    body_hash,
                    calls: effects.calls.into_iter().collect::<Vec<_>>().join(","),
                    conditional_guard: effects.conditional_guard,
                });
            }
        }
        syn::visit::visit_item_impl(self, implementation);
    }
}

#[derive(Default)]
struct DropEffects {
    calls: BTreeSet<String>,
    conditional_guard: bool,
    live_state: LiveStateBindings,
    live_self_arguments: BTreeSet<String>,
}

/// Monotone local provenance: changing a live value's type or spelling does
/// not turn it into fixed abandonment evidence. Conservatively retain taint
/// across reassignment, destructuring, loops and references.
#[derive(Default)]
struct LiveStateBindings(BTreeSet<String>);

impl LiveStateBindings {
    fn from_block(block: &syn::Block) -> Self {
        let mut bindings = Self(BTreeSet::from(["self".to_owned()]));
        loop {
            let before = bindings.0.len();
            bindings.visit_block(block);
            if before == bindings.0.len() {
                return bindings;
            }
        }
    }

    fn references(&self, expression: &syn::Expr) -> bool {
        struct Reference<'a> {
            bindings: &'a BTreeSet<String>,
            found: bool,
        }
        impl<'ast> syn::visit::Visit<'ast> for Reference<'_> {
            fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
                self.found |= path
                    .path
                    .get_ident()
                    .is_some_and(|identifier| self.bindings.contains(&identifier.to_string()));
                syn::visit::visit_expr_path(self, path);
            }
        }
        let mut reference = Reference {
            bindings: &self.0,
            found: false,
        };
        reference.visit_expr(expression);
        reference.found
    }

    fn bind(&mut self, pattern: &syn::Pat) {
        collect_pattern_identifiers(pattern, &mut self.0);
    }
}

impl<'ast> syn::visit::Visit<'ast> for LiveStateBindings {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if local
            .init
            .as_ref()
            .is_some_and(|init| self.references(&init.expr))
        {
            self.bind(&local.pat);
        }
        syn::visit::visit_local(self, local);
    }

    fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
        if self.references(&assignment.right)
            && let syn::Expr::Path(path) = assignment.left.as_ref()
            && let Some(identifier) = path.path.get_ident()
        {
            self.0.insert(identifier.to_string());
        }
        syn::visit::visit_expr_assign(self, assignment);
    }

    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        if self.references(&expression.expr) {
            for arm in &expression.arms {
                self.bind(&arm.pat);
            }
        }
        syn::visit::visit_expr_match(self, expression);
    }

    fn visit_expr_let(&mut self, expression: &'ast syn::ExprLet) {
        if self.references(&expression.expr) {
            self.bind(&expression.pat);
        }
        syn::visit::visit_expr_let(self, expression);
    }
}

#[derive(Default)]
struct HandwrittenPolicyCollector {
    violations: Vec<String>,
}

impl<'ast> syn::visit::Visit<'ast> for HandwrittenPolicyCollector {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !attributes_require_test(&function.attrs) {
            syn::visit::visit_item_fn(self, function);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !attributes_require_test(&function.attrs) {
            syn::visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_expr_tuple(&mut self, tuple: &'ast syn::ExprTuple) {
        if tuple.elems.len() == 2 {
            let values = tuple
                .elems
                .iter()
                .filter_map(|expression| match expression {
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(value),
                        ..
                    }) => Some(value.value()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            if values.len() == 2
                && Path::new(&values[0])
                    .extension()
                    .is_some_and(|extension| extension == "rs")
            {
                self.violations.push(
                    "handwritten source-path plus symbol tuple defines policy scope".to_owned(),
                );
            }
        }
        syn::visit::visit_expr_tuple(self, tuple);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "contains"
            && call.args.iter().any(|argument| {
                matches!(argument, syn::Expr::Path(path) if path.path.get_ident().is_some_and(|name| matches!(name.to_string().as_str(), "fragment" | "term" | "verb")))
            })
        {
            self.violations
                .push("name-fragment classifier defines semantic policy".to_owned());
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

impl<'ast> syn::visit::Visit<'ast> for DropEffects {
    fn visit_expr_block(&mut self, block: &'ast syn::ExprBlock) {
        if !attributes_require_test(&block.attrs) {
            syn::visit::visit_expr_block(self, block);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if attributes_require_test(&call.attrs) {
            return;
        }
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(segment) = path.path.segments.last()
        {
            let name = segment.ident.to_string();
            if call
                .args
                .iter()
                .any(|argument| self.live_state.references(argument))
            {
                self.live_self_arguments.insert(name.clone());
            }
            self.calls.insert(name);
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if attributes_require_test(&call.attrs) {
            return;
        }
        let name = call.method.to_string();
        if call
            .args
            .iter()
            .any(|argument| self.live_state.references(argument))
        {
            self.live_self_arguments.insert(name.clone());
        }
        self.calls.insert(name);
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_if(&mut self, expression: &'ast syn::ExprIf) {
        self.conditional_guard = true;
        syn::visit::visit_expr_if(self, expression);
    }

    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        self.conditional_guard = true;
        syn::visit::visit_expr_match(self, expression);
    }
}

/// A reviewed Drop helper is not a trust boundary. Follow the canonical call
/// graph so moving a live-state terminal decision into a helper cannot turn
/// it into fixed abandonment evidence.
fn transitive_drop_argument_violations(sources: &[(String, &syn::File)]) -> Vec<String> {
    #[derive(Default)]
    struct Blocks<'ast> {
        drop_implementation: bool,
        blocks: BTreeMap<(usize, String), Vec<&'ast syn::Block>>,
        roots: BTreeSet<(usize, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Blocks<'ast> {
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            if !attributes_require_test(&module.attrs) {
                syn::visit::visit_item_mod(self, module);
            }
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if attributes_require_test(&item.attrs) {
                return;
            }
            let previous = self.drop_implementation;
            self.drop_implementation = item.trait_.as_ref().is_some_and(|(path, _)| {
                path.segments
                    .last()
                    .is_some_and(|segment| segment.ident == "Drop")
            });
            syn::visit::visit_item_impl(self, item);
            self.drop_implementation = previous;
        }
        fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
            if attributes_require_test(&method.attrs) {
                return;
            }
            let key = (
                method.sig.ident.span().start().line,
                method.sig.ident.to_string(),
            );
            if self.drop_implementation {
                self.roots.insert(key.clone());
            }
            self.blocks.entry(key).or_default().push(&method.block);
            syn::visit::visit_impl_item_fn(self, method);
        }
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            if attributes_require_test(&function.attrs) {
                return;
            }
            self.blocks
                .entry((
                    function.sig.ident.span().start().line,
                    function.sig.ident.to_string(),
                ))
                .or_default()
                .push(&function.block);
            syn::visit::visit_item_fn(self, function);
        }
    }
    let records = sources
        .iter()
        .flat_map(|(path, syntax)| collect_function_records(path, syntax, false))
        .filter(|record| !record.is_test)
        .map(|mut record| {
            record.calls = record.execution_calls.clone();
            record
        })
        .collect::<Vec<_>>();
    let graph =
        resolved_function_call_graph_in_sources(&records.iter().collect::<Vec<_>>(), sources);
    let mut bodies = BTreeMap::<String, Vec<&syn::Block>>::new();
    let mut roots = BTreeSet::new();
    for (path, syntax) in sources {
        let mut blocks = Blocks::default();
        blocks.visit_file(syntax);
        for record in records.iter().filter(|record| &record.path == path) {
            let key = (record.line, record.name.clone());
            let identity = qualified_function_name(record);
            if blocks.roots.contains(&key) {
                roots.insert(identity.clone());
            }
            if let Some(found) = blocks.blocks.get(&key) {
                bodies.entry(identity).or_default().extend(found);
            }
        }
    }
    let mut pending = roots.iter().cloned().collect::<Vec<_>>();
    let mut visited = BTreeSet::new();
    let mut violations = BTreeSet::new();
    while let Some(identity) = pending.pop() {
        if !visited.insert(identity.clone()) {
            continue;
        }
        pending.extend(graph.get(&identity).into_iter().flatten().cloned());
        if roots.contains(&identity) {
            continue;
        }
        for block in bodies.get(&identity).into_iter().flatten() {
            let mut effects = DropEffects {
                live_state: LiveStateBindings::from_block(block),
                ..DropEffects::default()
            };
            effects.visit_block(block);
            for call in effects.live_self_arguments {
                violations.insert(format!(
                    "{identity}: abandonment helper passes live self state to {call}"
                ));
            }
        }
    }
    violations.into_iter().collect()
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ConsumingSuppression {
    path: String,
    owner: String,
    implementation_scope: String,
    method: String,
    sites: BTreeSet<(usize, usize)>,
}

fn consuming_suppressions(path: &str, syntax: &syn::File) -> Vec<ConsumingSuppression> {
    struct SuppressionCall(BTreeSet<(usize, usize)>);
    impl<'ast> syn::visit::Visit<'ast> for SuppressionCall {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            let syn::Expr::Path(path) = call.func.as_ref() else {
                return syn::visit::visit_expr_call(self, call);
            };
            let segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            let suppresses = matches!(
                segments.as_slice(),
                [prefix @ .., terminal]
                    if (terminal == "forget"
                        && (matches!(prefix, [module] if module == "mem")
                        || matches!(prefix, [root, module] if matches!(root.as_str(), "std" | "core") && module == "mem")))
                        || (terminal == "new"
                            && prefix.last().is_some_and(|name| name == "ManuallyDrop"))
            ) && call.args.first().is_some_and(
                |argument| matches!(argument, syn::Expr::Path(path) if path.path.is_ident("self")),
            );
            if suppresses {
                let start = call.span().start();
                self.0.insert((start.line, start.column));
            }
            syn::visit::visit_expr_call(self, call);
        }
    }

    nested_items(syntax)
        .into_iter()
        .filter_map(|item| {
            let syn::Item::Impl(implementation) = item else {
                return None;
            };
            if implementation.trait_.is_some() || attributes_require_test(&implementation.attrs) {
                return None;
            }
            let owner = type_name(&implementation.self_ty)?;
            let methods = implementation
                .items
                .iter()
                .filter_map(|item| {
                    let syn::ImplItem::Fn(method) = item else {
                        return None;
                    };
                    if attributes_require_test(&method.attrs)
                        || !method.sig.inputs.first().is_some_and(|input| {
                            matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value))
                        })
                    {
                        return None;
                    }
                    let mut suppression = SuppressionCall(BTreeSet::new());
                    suppression.visit_block(&method.block);
                    (!suppression.0.is_empty())
                        .then(|| ConsumingSuppression {
                            path: path.to_owned(),
                            owner: owner.clone(),
                            implementation_scope: implementation.self_ty.to_token_stream().to_string(),
                            method: method.sig.ident.to_string(),
                            sites: suppression.0,
                        })
                })
                .collect::<Vec<_>>();
            Some(methods)
        })
        .flatten()
        .collect()
}

fn consuming_suppression_reachability_violations(
    sources: &[(String, &syn::File)],
    entrypoints: &BTreeSet<String>,
) -> Vec<String> {
    let records = sources
        .iter()
        .flat_map(|(path, syntax)| collect_function_records(path, syntax, false))
        .filter(|record| !record.is_test)
        .map(|mut record| {
            record.calls = record.execution_calls.clone();
            record
        })
        .collect::<Vec<_>>();
    // An incoming edge proves nothing when its caller is itself unreachable.
    // Only walk outward from Cargo-owned executable entrypoints. In particular
    // a private terminal/caller cycle is not its own finality proof.
    // Prove a path independently in each compilation domain. A union graph
    // incorrectly joins a Linux caller to a shared helper to a Windows-only
    // terminal, even though no binary can contain that complete path.
    let mut reachable = BTreeMap::<String, TargetMask>::new();
    for bit in 0..u8::BITS {
        let domain = TargetMask::from_bits(1 << bit);
        let references = records
            .iter()
            .filter(|record| record.target_mask.overlaps(domain))
            .collect::<Vec<_>>();
        let graph = proven_function_call_graph_in_sources(&references, sources);
        let mut visited = BTreeSet::new();
        let mut pending = entrypoints
            .iter()
            .filter(|identity| graph.contains_key(*identity))
            .cloned()
            .collect::<Vec<_>>();
        while let Some(identity) = pending.pop() {
            if visited.insert(identity.clone()) {
                reachable
                    .entry(identity.clone())
                    .and_modify(|mask| *mask = mask.union(domain))
                    .or_insert(domain);
                pending.extend(graph.get(&identity).into_iter().flatten().cloned());
            }
        }
    }
    let mut violations = Vec::new();
    for suppression in sources
        .iter()
        .flat_map(|(path, syntax)| consuming_suppressions(path, syntax))
    {
        let matching = records
            .iter()
            .filter(|record| {
                record.path == suppression.path
                    && record.name == suppression.method
                    && record.scope.strip_prefix(&format!("{}::", record.module))
                        == Some(suppression.implementation_scope.as_str())
            })
            .collect::<Vec<_>>();
        if matching.is_empty()
            || matching.iter().any(|record| {
                record.execution_call_sites.is_disjoint(&suppression.sites)
                    || reachable
                        .get(&qualified_function_name(record))
                        .is_none_or(|mask| mask.intersect(record.target_mask) != record.target_mask)
            })
        {
            violations.push(format!(
                "{}::{}::{} suppresses Drop but is not reachable from a production entrypoint",
                suppression.path, suppression.owner, suppression.method
            ));
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

#[cfg(test)]
mod tests {
    use super::{
        DropCollector, HandwrittenPolicyCollector, collect_drop_proofs,
        consuming_suppression_reachability_violations, transitive_drop_argument_violations,
    };
    use std::collections::BTreeSet;
    use syn::visit::Visit as _;

    #[test]
    fn renamed_and_deep_owner_identity_does_not_define_drop_proof_scope() {
        let first = syn::parse_file(
            "struct First; impl Drop for First { fn drop(&mut self) { if self.armed() { self.latch(); } } }",
        )
        .expect("first fixture parses");
        let renamed = syn::parse_file(
            "mod deep { struct RenamedV41; impl Drop for RenamedV41 { fn drop(&mut self) { if self.armed() { self.latch(); } } } }",
        )
        .expect("renamed fixture parses");
        assert_eq!(collect_drop_proofs(&first), collect_drop_proofs(&renamed));
    }

    #[test]
    fn changed_drop_body_cannot_reuse_a_reviewed_proof() {
        let fixed = syn::parse_file(
            "struct Owner; impl Drop for Owner { fn drop(&mut self) { if self.armed() { self.latch(); } } }",
        )
        .expect("fixed fixture parses");
        let rich = syn::parse_file(
            "struct Owner; impl Drop for Owner { fn drop(&mut self) { if self.armed() { self.format_and_lock(); } } }",
        )
        .expect("rich fixture parses");
        assert_ne!(collect_drop_proofs(&fixed), collect_drop_proofs(&rich));
    }

    #[test]
    fn renamed_deep_handwritten_inventory_and_fragment_classifier_fail() {
        let syntax = syn::parse_file(
            r#"
            fn renamed_policy(name: &str) {
                let _scope = [
                    ("deep/renamed/source.rs", "NeutralV41"),
                    ("deep/renamed/other.rs", "NeutralV42"),
                ];
                let _classified = ["NeutralV41", "NeutralV42"]
                    .iter().any(|fragment| name.contains(fragment));
            }
            "#,
        )
        .expect("fixture parses");
        let mut collector = HandwrittenPolicyCollector::default();
        collector.visit_file(&syntax);
        assert!(
            collector
                .violations
                .iter()
                .any(|violation| violation.contains("tuple"))
        );
        assert!(
            collector
                .violations
                .iter()
                .any(|violation| violation.contains("name-fragment"))
        );
    }

    #[test]
    fn renamed_unused_consuming_suppression_is_not_normal_terminal_evidence() {
        let unused = syn::parse_file(
            "struct RenamedV73; impl RenamedV73 { fn fake_terminal(self) { let _ = std::mem::ManuallyDrop::new(self); } } impl Drop for RenamedV73 { fn drop(&mut self) {} }",
        )
        .expect("unused fixture parses");
        let sources = vec![("src/deep/renamed.rs".to_owned(), &unused)];
        assert_eq!(
            consuming_suppression_reachability_violations(&sources, &BTreeSet::new()),
            vec![
                "src/deep/renamed.rs::RenamedV73::fake_terminal suppresses Drop but is not reachable from a production entrypoint"
            ]
        );

        let reached = syn::parse_file(
            "struct RenamedV73; impl RenamedV73 { fn real_terminal(self) { let _ = std::mem::ManuallyDrop::new(self); } } impl Drop for RenamedV73 { fn drop(&mut self) {} } fn production_owner(owner: RenamedV73) { owner.real_terminal(); } fn main() { production_owner(RenamedV73); }",
        )
        .expect("reached fixture parses");
        let sources = vec![("src/deep/renamed.rs".to_owned(), &reached)];
        let entries = BTreeSet::from(["src::deep::renamed::main".to_owned()]);
        assert!(consuming_suppression_reachability_violations(&sources, &entries).is_empty());
    }

    #[test]
    fn unreachable_caller_chain_cycle_and_test_only_calls_do_not_prove_finality() {
        for calls in [
            "fn unused(owner: Renamed) { owner.terminal(); }",
            "fn unused(owner: Renamed) { indirect(owner); } fn indirect(owner: Renamed) { owner.terminal(); unused(Renamed); }",
            "#[cfg(test)] fn test_only(owner: Renamed) { owner.terminal(); }",
            "mod unrelated { fn main() { Renamed.terminal(); } }",
        ] {
            let syntax = syn::parse_file(&format!(
                "struct Renamed; impl Renamed {{ fn terminal(self) {{ let _ = std::mem::ManuallyDrop::new(self); }} }} fn main() {{}} {calls}"
            )).expect("fixture parses");
            let sources = vec![("deep/renamed.rs".to_owned(), &syntax)];
            let entries = BTreeSet::from(["deep::renamed::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).len(),
                1,
                "unreachable terminal was accepted: {calls}"
            );
        }
    }

    #[test]
    fn disabled_branches_and_short_circuits_cannot_prove_normal_terminal_reachability() {
        for body in [
            "if false { RenamedV947.terminal(); }",
            "if !true { RenamedV947.terminal(); }",
            "if true {} else { RenamedV947.terminal(); }",
            "while false { RenamedV947.terminal(); }",
            "return; RenamedV947.terminal();",
            "let _ = false && { RenamedV947.terminal(); true };",
            "let _ = true || { RenamedV947.terminal(); false };",
        ] {
            let syntax = syn::parse_file(&format!(
                "struct RenamedV947; impl RenamedV947 {{ fn terminal(self) {{ let _ = std::mem::ManuallyDrop::new(self); }} }} fn main() {{ {body} }}"
            )).expect("disabled terminal fixture parses");
            let sources = [("src/renamed.rs".to_owned(), &syntax)];
            let entries = BTreeSet::from(["src::renamed::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).len(),
                1,
                "{body}"
            );
        }
    }

    #[test]
    fn reachable_dummy_terminal_with_disabled_suppression_is_not_finality() {
        for body in [
            "if false { let _ = std::mem::ManuallyDrop::new(self); }",
            "return; std::mem::forget(self);",
            "let _ = std::mem::ManuallyDrop::new(3); if false { let _ = std::mem::ManuallyDrop::new(self); }",
        ] {
            let syntax = syn::parse_file(&format!(
                "struct RenamedV948; impl RenamedV948 {{ fn terminal(self) {{ {body} }} }} fn main() {{ RenamedV948.terminal(); }}"
            )).expect("unexecuted suppression fixture parses");
            let sources = [("src/renamed.rs".to_owned(), &syntax)];
            let entries = BTreeSet::from(["src::renamed::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).len(),
                1,
                "{body}"
            );
        }
    }

    #[test]
    fn ordinary_mem_operations_are_not_manually_drop_suppression() {
        let syntax = syn::parse_file(
            "struct RenamedV949; impl RenamedV949 { fn terminal(self) { std::mem::drop(self); } }",
        )
        .expect("ordinary consuming drop fixture parses");
        assert!(super::consuming_suppressions("src/renamed.rs", &syntax).is_empty());
    }

    #[test]
    fn unrelated_receiver_cannot_make_a_same_named_suppression_reachable() {
        for caller in [
            "fn main() { unknown.terminal(); }",
            "fn invoke(owner: Other) { owner.terminal(); } fn main() { invoke(Other); }",
            "fn invoke<Renamed>(owner: Renamed) { owner.terminal(); } fn main() { invoke(Other); }",
            "fn invoke(owner: Renamed) { let owner = Other; owner.terminal(); } fn main() { invoke(Renamed); }",
            "fn main() { let _unused = || Renamed.terminal(); }",
            "fn main() { let _unused = async { Renamed.terminal(); }; }",
        ] {
            let syntax = syn::parse_file(&format!(
                "struct Renamed; impl Renamed {{ fn terminal(self) {{ let _ = std::mem::ManuallyDrop::new(self); }} }} struct Other; impl Other {{ fn terminal(self) {{}} }} {caller}"
            )).expect("renamed concrete receiver fixture parses");
            let sources = [("src/renamed.rs".to_owned(), &syntax)];
            let entries = BTreeSet::from(["src::renamed::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).len(),
                1,
                "{caller}"
            );
        }
    }

    #[test]
    fn production_entry_reachability_follows_renamed_reexports_through_empty_facades() {
        let facade = syn::parse_file("pub use super::implementation::invoke as exported;")
            .expect("facade parses");
        let implementation = syn::parse_file(
            "struct Renamed; impl Renamed { fn terminal(self) { let _ = std::mem::ManuallyDrop::new(self); } } pub fn invoke() { Renamed.terminal(); }",
        ).expect("implementation parses");
        for (body, reachable) in [("entry();", true), ("", false)] {
            let main = syn::parse_file(&format!(
                "use crate::facade::exported as entry; fn main() {{ {body} }}"
            ))
            .expect("entrypoint parses");
            let sources = vec![
                ("src/main.rs".to_owned(), &main),
                ("src/facade.rs".to_owned(), &facade),
                ("src/implementation.rs".to_owned(), &implementation),
            ];
            let entries = BTreeSet::from(["src::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).is_empty(),
                reachable,
                "re-export existence cannot substitute for an entrypoint call"
            );
        }
    }

    #[test]
    fn incompatible_cfg_edges_cannot_form_a_normal_terminal_proof() {
        for caller in [
            "#[cfg(target_os = \"linux\")] fn main() { bridge(); }",
            "fn main() {} #[cfg(target_os = \"linux\")] fn unused() { bridge(); }",
        ] {
            let syntax = syn::parse_file(&format!(
                "struct Renamed; impl Renamed {{ #[cfg(target_os = \"windows\")] fn terminal(self) {{ let _ = std::mem::ManuallyDrop::new(self); }} }} fn bridge() {{ Renamed.terminal(); }} {caller}"
            )).expect("cross-domain fixture parses");
            let sources = vec![("deep/renamed.rs".to_owned(), &syntax)];
            let entries = BTreeSet::from(["deep::renamed::main".to_owned()]);
            assert_eq!(
                consuming_suppression_reachability_violations(&sources, &entries).len(),
                1
            );
        }
    }

    #[test]
    fn drop_call_cannot_derive_terminal_argument_from_live_self_state() {
        let syntax = syn::parse_file(
            "struct RenamedV81 { status: i32 } impl Drop for RenamedV81 { fn drop(&mut self) { publish(self.status); } }",
        )
        .expect("self-derived fixture parses");
        let mut collector = DropCollector::default();
        collector.visit_file(&syntax);
        assert_eq!(
            collector.violations,
            vec!["RenamedV81::drop passes live self state to publish"]
        );
    }

    #[test]
    fn renamed_multi_helper_chain_cannot_choose_terminal_reason_from_live_state() {
        for reason in ["self.reason", "{ let aliased = self.reason; aliased }"] {
            let syntax = syn::parse_file(&format!(
                "struct Hidden {{ reason: i32 }} impl Drop for Hidden {{ fn drop(&mut self) {{ self.first(); }} }} impl Hidden {{ fn first(&mut self) {{ self.second(); }} fn second(&mut self) {{ publish({reason}); }} }} fn publish(reason: i32) {{}}"
            )).expect("helper fixture parses");
            let errors =
                transitive_drop_argument_violations(&[("src/deep/hidden.rs".to_owned(), &syntax)]);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(
                errors[0].contains(
                    "Hidden::second: abandonment helper passes live self state to publish"
                )
            );
        }
    }

    #[test]
    fn renamed_nested_abandonment_reasons_cannot_be_laundered_through_bindings() {
        for body in [
            "publish(self.reason);",
            "let renamed = self.reason; publish(renamed);",
            "let renamed = &self.reason; let borrowed = &renamed; publish(borrowed);",
            "let Renamed { reason: renamed, .. } = self; publish(renamed);",
            "let (renamed, _) = (self.reason, 0); publish(renamed);",
            "let renamed; renamed = self.reason; publish(renamed);",
            "let renamed = translate(self.reason); publish(renamed);",
            "match &self.reason { Some(renamed) => publish(renamed), _ => {} }",
            "if let Some(renamed) = &self.reason { publish(renamed); }",
            "let renamed = if self.armed { Reason::One } else { Reason::Two }; publish(renamed);",
            "let renamed = &self; let reason = renamed.reason; publish(reason);",
        ] {
            let source = format!(
                "mod outer {{ mod inner {{ struct Renamed {{ reason: Reason, armed: bool }} impl Drop for Renamed {{ fn drop(&mut self) {{ {body} }} }} }} }}"
            );
            let syntax = syn::parse_file(&source).expect("fixture parses");
            let mut collector = DropCollector::default();
            collector.visit_file(&syntax);
            assert!(
                collector.violations.iter().any(|violation| {
                    violation == "Renamed::drop passes live self state to publish"
                }),
                "live-state reason escaped through {body}"
            );
        }
    }

    #[test]
    fn armed_state_can_gate_fixed_abandonment_without_selecting_its_reason() {
        let syntax = syn::parse_file(
            "struct Renamed { armed: bool } impl Drop for Renamed { fn drop(&mut self) { let armed = self.armed; if armed { publish(FIXED_ABANDONMENT); } } }",
        )
        .expect("fixture parses");
        let mut collector = DropCollector::default();
        collector.visit_file(&syntax);
        assert!(collector.violations.is_empty());
    }
}
