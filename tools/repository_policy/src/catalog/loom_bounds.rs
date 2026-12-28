use super::EvidenceRow;
use super::loom_reachability::ProductionReachabilityIndex;
use crate::function_logic::qualified_function_name;
use std::collections::BTreeSet;
use syn::visit::Visit as _;

pub(super) fn explicit_cap_callables(index: &ProductionReachabilityIndex) -> BTreeSet<String> {
    index
        .functions
        .iter()
        .filter(|function| block_has_explicit_cap(&function.syntax))
        .map(qualified_function_name)
        .collect()
}

pub(super) fn record_reaches_explicit_bound(
    index: &ProductionReachabilityIndex,
    row: &EvidenceRow,
    capped: &BTreeSet<String>,
) -> bool {
    let Some(entry) = index.entry_function(row) else {
        return false;
    };
    capped.contains(&qualified_function_name(entry))
        || !index.reached_identities(row).is_disjoint(capped)
}

fn local_name(expr: &syn::Expr) -> Option<&syn::Ident> {
    let syn::Expr::Path(path) = expr else {
        return None;
    };
    path.path.get_ident()
}

fn builder_binding(local: &syn::Local) -> Option<syn::Ident> {
    let syn::Pat::Ident(binding) = &local.pat else {
        return None;
    };
    let syn::Expr::Call(call) = local.init.as_ref()?.expr.as_ref() else {
        return None;
    };
    let syn::Expr::Path(constructor) = call.func.as_ref() else {
        return None;
    };
    (constructor
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .eq(["loom", "model", "Builder", "new"].map(str::to_owned))
        && call.args.is_empty()
        && binding.mutability.is_some())
    .then(|| binding.ident.clone())
}

fn block_has_explicit_cap(block: &syn::Block) -> bool {
    #[derive(Default)]
    struct CapAssignments(bool);
    impl syn::visit::Visit<'_> for CapAssignments {
        fn visit_item(&mut self, _: &syn::Item) {}

        fn visit_block(&mut self, block: &syn::Block) {
            let mut builders = std::collections::BTreeMap::new();
            for stmt in &block.stmts {
                match stmt {
                    syn::Stmt::Local(local) => {
                        if let syn::Pat::Ident(binding) = &local.pat {
                            builders.remove(&binding.ident);
                        }
                        if let Some(name) = builder_binding(local) {
                            builders.insert(name, false);
                        }
                    }
                    syn::Stmt::Expr(syn::Expr::Assign(assign), _) => {
                        if let Some(name) = local_name(&assign.left) {
                            builders.remove(name);
                        }
                        if let syn::Expr::Field(field) = assign.left.as_ref()
                            && matches!(&field.member, syn::Member::Named(name)
                                if name == "max_permutations" || name == "preemption_bound")
                            && let Some(binding) = local_name(&field.base)
                            && let Some(capped) = builders.get_mut(binding)
                        {
                            *capped = matches!(assign.right.as_ref(), syn::Expr::Call(call)
                                if local_name(&call.func).is_some_and(|name| name == "Some")
                                && call.args.len() == 1);
                        }
                    }
                    syn::Stmt::Expr(syn::Expr::MethodCall(call), _) if call.method == "check" => {
                        self.0 |= local_name(&call.receiver)
                            .is_some_and(|name| builders.get(name) == Some(&true));
                    }
                    syn::Stmt::Expr(
                        syn::Expr::Return(_) | syn::Expr::Break(_) | syn::Expr::Continue(_),
                        _,
                    ) => break,
                    syn::Stmt::Expr(expr, None) => {
                        self.0 |=
                            local_name(expr).is_some_and(|name| builders.get(name) == Some(&true));
                    }
                    _ => {}
                }
                self.visit_stmt(stmt);
            }
        }
    }
    let mut assignments = CapAssignments::default();
    assignments.visit_block(block);
    assignments.0
}

#[cfg(test)]
mod tests {
    use super::block_has_explicit_cap;

    #[test]
    fn renamed_bound_is_structural_and_literal_lookalikes_do_not_count() {
        let capped: syn::ItemFn = syn::parse_str(
            r#"fn renamed_deep_model_v83() {
                let mut renamed_builder = loom::model::Builder::new();
                renamed_builder.preemption_bound = Some(3);
                renamed_builder.check(|| {});
            }"#,
        )
        .expect("renamed capped model parses");
        assert!(block_has_explicit_cap(&capped.block));

        let uncapped: syn::ItemFn = syn::parse_str(
            r#"fn renamed_uncapped_model_v84() {
                fn dormant(mut other: Builder) { other.preemption_bound = Some(1); }
                let mut fake = Other::new();
                fake.preemption_bound = Some(2);
                fake.check(|| {});
                let mut real = loom::model::Builder::new();
                real.preemption_bound = Some(2);
                real.preemption_bound = None;
                real.check(|| {});
                let decoy = ".max_permutations = Some(1)";
                loom::model(|| consume(decoy));
            }"#,
        )
        .expect("renamed uncapped model parses");
        assert!(!block_has_explicit_cap(&uncapped.block));
    }
}
