use syn::spanned::Spanned;
use syn::visit::Visit;

pub fn fence_import_aliases(syntax: &syn::File) -> std::collections::BTreeSet<String> {
    let mut aliases = std::collections::BTreeSet::from(["fence".to_string()]);
    let mut pending = syntax
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Use(item) => Some(&item.tree),
            _ => None,
        })
        .collect::<Vec<_>>();

    while let Some(tree) = pending.pop() {
        match tree {
            syn::UseTree::Path(path) => pending.push(&path.tree),
            syn::UseTree::Name(name) if name.ident == "fence" => {
                aliases.insert(name.ident.to_string());
            }
            syn::UseTree::Rename(rename) if rename.ident == "fence" => {
                aliases.insert(rename.rename.to_string());
            }
            syn::UseTree::Group(group) => {
                pending.extend(&group.items);
            }
            syn::UseTree::Name(_) | syn::UseTree::Rename(_) | syn::UseTree::Glob(_) => {}
        }
    }
    aliases
}

pub fn fence_call_uses_seq_cst(
    call: &syn::ExprCall,
    aliases: &std::collections::BTreeSet<String>,
) -> bool {
    matches!(call.func.as_ref(), syn::Expr::Path(function)
        if function.path.segments.last().is_some_and(|segment| aliases.contains(&segment.ident.to_string())))
        && call.args.iter().any(expression_uses_seq_cst)
}

pub fn atomic_operation_method(name: &str) -> bool {
    matches!(
        name,
        "load" | "store" | "swap" | "compare_exchange" | "compare_exchange_weak" | "try_update"
    ) || name.starts_with("fetch_")
}

pub fn expression_uses_seq_cst(expression: &syn::Expr) -> bool {
    struct OrderingFinder(bool);

    impl<'ast> Visit<'ast> for OrderingFinder {
        fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
            let mut segments = expression.path.segments.iter().rev();
            self.0 |= segments
                .next()
                .is_some_and(|segment| segment.ident == "SeqCst")
                && segments
                    .next()
                    .is_some_and(|segment| segment.ident == "Ordering");
            if !self.0 {
                syn::visit::visit_expr_path(self, expression);
            }
        }
    }

    let mut finder = OrderingFinder(false);
    finder.visit_expr(expression);
    finder.0
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeqCstAtomicCall {
    pub line: usize,
    pub function: String,
    pub operation: String,
    pub kind: SeqCstOperationKind,
    pub test_context: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeqCstOperationKind {
    AtomicAccess,
    Fence,
}

pub fn seq_cst_atomic_calls(syntax: &syn::File) -> Vec<SeqCstAtomicCall> {
    struct Collector {
        functions: Vec<String>,
        calls: Vec<SeqCstAtomicCall>,
        fence_aliases: std::collections::BTreeSet<String>,
        test_depth: usize,
    }

    impl Collector {
        fn visit_function(
            &mut self,
            attrs: &[syn::Attribute],
            name: &syn::Ident,
            body: &syn::Block,
        ) {
            let test = super::attrs_are_test_context(attrs);
            self.test_depth += usize::from(test);
            self.enter_function(name, body);
            self.test_depth -= usize::from(test);
        }

        fn enter_function(&mut self, name: &syn::Ident, body: &syn::Block) {
            self.functions.push(name.to_string());
            self.visit_block(body);
            self.functions.pop();
        }

        fn record(
            &mut self,
            span: proc_macro2::Span,
            operation: String,
            kind: SeqCstOperationKind,
        ) {
            self.calls.push(SeqCstAtomicCall {
                line: span.start().line,
                function: self
                    .functions
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "<module>".to_string()),
                operation,
                kind,
                test_context: self.test_depth != 0,
            });
        }
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            self.visit_function(&function.attrs, &function.sig.ident, &function.block);
        }

        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            self.visit_function(&function.attrs, &function.sig.ident, &function.block);
        }

        fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
            let test = super::attrs_are_test_context(&function.attrs);
            self.test_depth += usize::from(test);
            if let Some(body) = &function.default {
                self.enter_function(&function.sig.ident, body);
            }
            self.test_depth -= usize::from(test);
        }

        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            let test = super::attrs_are_test_context(&module.attrs);
            self.test_depth += usize::from(test);
            syn::visit::visit_item_mod(self, module);
            self.test_depth -= usize::from(test);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            let method = call.method.to_string();
            if atomic_operation_method(&method) && call.args.iter().any(expression_uses_seq_cst) {
                self.record(call.span(), method, SeqCstOperationKind::AtomicAccess);
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if fence_call_uses_seq_cst(call, &self.fence_aliases) {
                self.record(call.span(), "fence".to_string(), SeqCstOperationKind::Fence);
            }
            syn::visit::visit_expr_call(self, call);
        }
    }

    let mut collector = Collector {
        functions: Vec::new(),
        calls: Vec::new(),
        fence_aliases: fence_import_aliases(syntax),
        test_depth: 0,
    };
    collector.visit_file(syntax);
    collector.calls
}

#[must_use]
pub fn production_seq_cst_atomic_calls(
    syntax: &syn::File,
    production_source: bool,
) -> Vec<SeqCstAtomicCall> {
    if !production_source {
        return Vec::new();
    }
    seq_cst_atomic_calls(syntax)
        .into_iter()
        .filter(|call| !call.test_context)
        .collect()
}
