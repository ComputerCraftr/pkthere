use super::attrs_are_test_context;
use syn::visit::Visit;

/// Returns production functions that install an unwind-catching boundary.
/// Test/Loom unwind injection is deliberately excluded by syntax attributes;
/// production panics must cross the concrete thread boundary instead.
pub fn production_unwind_boundary_calls(syntax: &syn::File) -> Vec<(String, String)> {
    #[derive(Default)]
    struct CallCollector {
        calls: Vec<(String, String)>,
        function: String,
    }

    impl<'ast> Visit<'ast> for CallCollector {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref()
                && let Some(called) = path.path.segments.last()
                && matches!(
                    called.ident.to_string().as_str(),
                    "catch_unwind" | "AssertUnwindSafe"
                )
            {
                self.calls
                    .push((self.function.clone(), called.ident.to_string()));
            }
            syn::visit::visit_expr_call(self, call);
        }
    }

    fn scan_body(
        name: &proc_macro2::Ident,
        attrs: &[syn::Attribute],
        body: &syn::Block,
        calls: &mut Vec<(String, String)>,
    ) {
        if attrs_are_test_context(attrs) {
            return;
        }
        let mut collector = CallCollector {
            function: name.to_string(),
            calls: Vec::new(),
        };
        collector.visit_block(body);
        calls.append(&mut collector.calls);
    }

    fn scan_items(items: &[syn::Item], calls: &mut Vec<(String, String)>) {
        let mut pending = vec![items];
        while let Some(items) = pending.pop() {
            for item in items {
                match item {
                    syn::Item::Fn(function) => {
                        scan_body(&function.sig.ident, &function.attrs, &function.block, calls);
                    }
                    syn::Item::Impl(item_impl) => {
                        for member in &item_impl.items {
                            if let syn::ImplItem::Fn(function) = member {
                                scan_body(
                                    &function.sig.ident,
                                    &function.attrs,
                                    &function.block,
                                    calls,
                                );
                            }
                        }
                    }
                    syn::Item::Mod(module) if !attrs_are_test_context(&module.attrs) => {
                        if let Some((_, nested)) = &module.content {
                            pending.push(nested);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut calls = Vec::new();
    scan_items(&syntax.items, &mut calls);
    calls
}
