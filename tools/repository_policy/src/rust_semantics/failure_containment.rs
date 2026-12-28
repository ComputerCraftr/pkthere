use super::{
    ScopeDepth, expression_attributes, is_production_scope, visit_const_scoped_item,
    visit_const_scoped_static, visit_test_scoped_module,
};
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailureContainmentSite {
    pub line: usize,
    pub item: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PanicSurfaceSite {
    pub line: usize,
    pub item: String,
    pub detail: String,
}

#[must_use]
pub fn failure_containment_sites(block: &syn::Block, is_test: bool) -> Vec<FailureContainmentSite> {
    if is_test {
        return Vec::new();
    }
    let mut visitor = FailureVisitor {
        sites: Vec::new(),
        saw_join: None,
        saw_join_authority: false,
    };
    visitor.visit_block(block);
    visitor.inspect_statement_order(block);
    if let Some(span) = visitor.saw_join
        && !visitor.saw_join_authority
    {
        visitor.record(
            span,
            "join()",
            "a supervised blocking join requires authoritative terminal evidence",
        );
    }
    visitor.sites
}

struct FailureVisitor {
    sites: Vec<FailureContainmentSite>,
    saw_join: Option<proc_macro2::Span>,
    saw_join_authority: bool,
}

impl FailureVisitor {
    fn record(&mut self, span: proc_macro2::Span, item: &str, detail: &str) {
        self.sites.push(FailureContainmentSite {
            line: span.start().line,
            item: item.to_owned(),
            detail: detail.to_owned(),
        });
    }

    fn inspect_statement_order(&mut self, block: &syn::Block) {
        for (index, statement) in block.stmts.iter().enumerate() {
            let syn::Stmt::Expr(expression, semicolon) = statement else {
                continue;
            };
            if semicolon.is_some() && is_ignored_validation(expression) {
                self.record(
                    expression.span(),
                    "validate()",
                    "reservation validation must be propagated before mutation",
                );
            }
            if expression_calls_fatal_publisher(expression)
                && block.stmts[index.saturating_add(1)..]
                    .iter()
                    .any(statement_returns_normal_authority)
            {
                self.record(
                    expression.span(),
                    "fatal publication",
                    "fatal publication cannot be followed by a usable authority value",
                );
            }
        }
    }
}

impl<'ast> Visit<'ast> for FailureVisitor {
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "is_finished")
        {
            self.record(
                path.span(),
                "is_finished",
                "thread completion polling is not correctness-bearing terminal evidence",
            );
        } else if path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "terminal_outcome")
        {
            self.saw_join_authority = true;
        }
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident == "terminal_outcome"))
        {
            self.saw_join_authority = true;
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if method == "ok" && is_audited_operation_entry(&call.receiver) {
            self.record(
                call.span(),
                "AuditedOperationScope::enter(...).ok()",
                "an operation-scope rejection must stop or classify the operation, not erase the authority failure",
            );
        }
        if method == "join" {
            self.saw_join = Some(call.span());
        } else if method == "is_finished" {
            self.record(
                call.span(),
                "is_finished()",
                "thread completion polling is not correctness-bearing terminal evidence",
            );
        } else if method == "terminal_outcome" {
            self.saw_join_authority = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

#[must_use]
pub fn panic_surface_sites(syntax: &syn::File, production_source: bool) -> Vec<PanicSurfaceSite> {
    struct Collector {
        production_source: bool,
        test_depth: ScopeDepth,
        const_depth: ScopeDepth,
        sites: Vec<PanicSurfaceSite>,
    }
    impl Collector {
        fn production(&self) -> bool {
            is_production_scope(self.production_source, &self.test_depth, &self.const_depth)
        }
    }
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let test = self.test_depth.enter_test(&item.attrs);
            syn::visit::visit_item_impl(self, item);
            self.test_depth.leave_test(test);
        }
        fn visit_expr(&mut self, expression: &'ast syn::Expr) {
            let test = self
                .test_depth
                .enter_test(expression_attributes(expression));
            syn::visit::visit_expr(self, expression);
            self.test_depth.leave_test(test);
        }
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            let test = self.test_depth.enter_test(&arm.attrs);
            syn::visit::visit_arm(self, arm);
            self.test_depth.leave_test(test);
        }
        fn visit_local(&mut self, local: &'ast syn::Local) {
            let test = self.test_depth.enter_test(&local.attrs);
            syn::visit::visit_local(self, local);
            self.test_depth.leave_test(test);
        }
        fn visit_stmt_macro(&mut self, statement: &'ast syn::StmtMacro) {
            let test = self.test_depth.enter_test(&statement.attrs);
            syn::visit::visit_stmt_macro(self, statement);
            self.test_depth.leave_test(test);
        }
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            visit_test_scoped_module(self.test_depth.clone(), self, item);
        }
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            syn::visit::visit_item_fn(self, item);
            self.test_depth.leave_test(test);
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            syn::visit::visit_impl_item_fn(self, item);
            self.test_depth.leave_test(test);
        }
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            visit_const_scoped_item(self.const_depth.clone(), self, item);
        }
        fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
            visit_const_scoped_static(self.const_depth.clone(), self, item);
        }
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if self.production() && matches!(call.method.to_string().as_str(), "unwrap" | "expect")
            {
                self.sites.push(PanicSurfaceSite {
                    line: call.method.span().start().line,
                    item: format!("{}()", call.method),
                    detail: "production Result/Option handling must be typed or fail-closed"
                        .to_owned(),
                });
            }
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            if self.production()
                && item.path.segments.last().is_some_and(|segment| {
                    matches!(
                        segment.ident.to_string().as_str(),
                        "assert"
                            | "assert_eq"
                            | "assert_ne"
                            | "panic"
                            | "unreachable"
                            | "todo"
                            | "unimplemented"
                    )
                })
            {
                self.sites.push(PanicSurfaceSite {
                    line: item.span().start().line,
                    item: "macro".to_owned(),
                    detail: format!(
                        "{}! is forbidden in production runtime context",
                        quote::ToTokens::to_token_stream(&item.path)
                    ),
                });
            }
            syn::visit::visit_macro(self, item);
        }
    }
    let mut collector = Collector {
        production_source,
        test_depth: ScopeDepth::default(),
        const_depth: ScopeDepth::default(),
        sites: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.sites
}

fn is_audited_operation_entry(expression: &syn::Expr) -> bool {
    let syn::Expr::Call(call) = expression else {
        return false;
    };
    let syn::Expr::Path(function) = call.func.as_ref() else {
        return false;
    };
    let segments = function.path.segments.iter().collect::<Vec<_>>();
    matches!(segments.as_slice(), [.., owner, method] if owner.ident == "AuditedOperationScope" && method.ident == "enter")
}

fn is_ignored_validation(expression: &syn::Expr) -> bool {
    matches!(expression, syn::Expr::MethodCall(call) if call.method == "validate")
}

fn expression_calls_fatal_publisher(expression: &syn::Expr) -> bool {
    matches!(
        expression,
        syn::Expr::Call(_) | syn::Expr::MethodCall(_) | syn::Expr::Macro(_)
    ) && (expression_calls_named(expression, "publish_process_fatal")
        || expression_calls_named(expression, "request_current_fatal"))
}

fn statement_returns_normal_authority(statement: &syn::Stmt) -> bool {
    let syn::Stmt::Expr(expression, _) = statement else {
        return false;
    };
    let expression = match expression {
        syn::Expr::Return(returned) => returned.expr.as_deref(),
        expression => Some(expression),
    };
    expression.is_some_and(|expression| matches!(expression, syn::Expr::Call(call) if matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.is_ident("Ok") || path.path.is_ident("Some"))))
}

fn expression_calls_named(expression: &syn::Expr, expected: &str) -> bool {
    struct Visitor<'a> {
        expected: &'a str,
        found: bool,
    }
    impl Visit<'_> for Visitor<'_> {
        fn visit_expr_call(&mut self, call: &syn::ExprCall) {
            self.found |= matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident == self.expected));
            if !self.found {
                syn::visit::visit_expr_call(self, call);
            }
        }
        fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
            self.found |= call.method == self.expected;
            if !self.found {
                syn::visit::visit_expr_method_call(self, call);
            }
        }
    }
    let mut visitor = Visitor {
        expected,
        found: false,
    };
    visitor.visit_expr(expression);
    visitor.found
}

#[cfg(test)]
mod tests {
    use super::{failure_containment_sites, panic_surface_sites};
    use crate::rust_semantics::parse_source;

    #[test]
    fn renamed_deep_failure_surfaces_are_discovered() {
        let syntax = parse_source(
            "mod outer { mod inner { fn renamed() { panic!(\"x\") } } }",
            "failure-fixture",
        );
        assert_eq!(panic_surface_sites(&syntax, true).len(), 1);
        let block: syn::Block = syn::parse_str("{ renamed_join.join(); }").unwrap();
        assert_eq!(failure_containment_sites(&block, false).len(), 1);
    }

    #[test]
    fn test_only_impls_and_expression_scopes_do_not_hide_production_siblings() {
        let syntax = parse_source(
            r#"mod renamed { mod deep {
                #[cfg(test)] impl Fixture { fn probe() { panic!("fixture"); } }
                fn runtime() {
                    #[cfg(test)] if true { panic!("fixture if"); }
                    #[cfg(test)] { panic!("fixture block"); }
                    #[cfg(test)] let x = None::<u8>.unwrap();
                    #[cfg(test)] assert!(false);
                    match 1 { #[cfg(test)] 0 => panic!("fixture arm"), _ => () }
                    panic!("live sibling");
                }
                #[cfg(not(test))] fn negative() { panic!("live negation"); }
                #[cfg(any(test, unix))] fn mixed() { panic!("live disjunction"); }
                #[cfg(all(test, unix))] fn only_test() { panic!("fixture conjunction"); }
            } }"#,
            "scoped-panic-fixture",
        );
        assert_eq!(panic_surface_sites(&syntax, true).len(), 3);
    }
}
