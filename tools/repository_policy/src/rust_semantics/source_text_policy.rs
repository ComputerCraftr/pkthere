use syn::parse::Parser;
use syn::visit::Visit;

/// Reports semantic string operations performed directly on Rust source text.
///
/// Reading source is only an input step. Policies that reason about Rust must
/// parse that text and inspect syntax; otherwise comments and literals can
/// satisfy or hide the purported invariant.
pub fn raw_rust_source_semantic_scans(syntax: &syn::File) -> Vec<String> {
    let readers = source_text_reader_functions(syntax, &std::collections::BTreeSet::new());
    raw_rust_source_semantic_scans_with_readers(syntax, &readers)
}

pub fn source_text_reader_functions(
    syntax: &syn::File,
    known_readers: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    struct ReaderCalls<'a> {
        known_readers: &'a std::collections::BTreeSet<String>,
        found: bool,
    }

    impl Visit<'_> for ReaderCalls<'_> {
        fn visit_expr_call(&mut self, call: &syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref()
                && path.path.segments.last().is_some_and(|segment| {
                    segment.ident == "read_to_string"
                        || self.known_readers.contains(&segment.ident.to_string())
                })
            {
                self.found = true;
            }
            if !self.found {
                syn::visit::visit_expr_call(self, call);
            }
        }

        fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
            self.found |= call.method == "read_to_string";
            if !self.found {
                syn::visit::visit_expr_method_call(self, call);
            }
        }

        fn visit_item_fn(&mut self, _item: &syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _item: &syn::ImplItemFn) {}
        fn visit_trait_item_fn(&mut self, _item: &syn::TraitItemFn) {}
    }

    fn returns_text(output: &syn::ReturnType) -> bool {
        let syn::ReturnType::Type(_, ty) = output else {
            return false;
        };
        let mut pending = vec![ty.as_ref()];
        while let Some(current) = pending.pop() {
            match current {
                syn::Type::Reference(reference) => pending.push(&reference.elem),
                syn::Type::Path(path) => {
                    let Some(segment) = path.path.segments.last() else {
                        continue;
                    };
                    if matches!(segment.ident.to_string().as_str(), "String" | "str") {
                        return true;
                    }
                    if !matches!(
                        segment.ident.to_string().as_str(),
                        "Box" | "Option" | "Result"
                    ) {
                        continue;
                    }
                    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
                        continue;
                    };
                    if let Some(syn::GenericArgument::Type(nested)) = arguments.args.first() {
                        pending.push(nested);
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn body_reads_source(
        block: &syn::Block,
        known_readers: &std::collections::BTreeSet<String>,
    ) -> bool {
        let mut calls = ReaderCalls {
            known_readers,
            found: false,
        };
        calls.visit_block(block);
        calls.found
    }

    let mut readers = std::collections::BTreeSet::new();
    for item in &syntax.items {
        match item {
            syn::Item::Fn(function)
                if returns_text(&function.sig.output)
                    && body_reads_source(&function.block, known_readers) =>
            {
                readers.insert(function.sig.ident.to_string());
            }
            syn::Item::Impl(implementation) => {
                for method in &implementation.items {
                    if let syn::ImplItem::Fn(method) = method
                        && returns_text(&method.sig.output)
                        && body_reads_source(&method.block, known_readers)
                    {
                        readers.insert(method.sig.ident.to_string());
                    }
                }
            }
            syn::Item::Trait(trait_item) => {
                for method in &trait_item.items {
                    if let syn::TraitItem::Fn(method) = method
                        && returns_text(&method.sig.output)
                        && method
                            .default
                            .as_ref()
                            .is_some_and(|block| body_reads_source(block, known_readers))
                    {
                        readers.insert(method.sig.ident.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    readers
}

pub fn raw_rust_source_semantic_scans_with_readers(
    syntax: &syn::File,
    source_readers: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    struct Audit<'a> {
        local_bindings: std::collections::BTreeSet<String>,
        source_bindings: std::collections::BTreeSet<String>,
        source_readers: &'a std::collections::BTreeSet<String>,
        violations: Vec<String>,
    }

    impl Visit<'_> for Audit<'_> {
        fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
            if expression_is_source_text(
                call.receiver.as_ref(),
                &self.source_bindings,
                self.source_readers,
                &self.local_bindings,
            ) && !text_preserving_method(&call.method)
            {
                self.violations
                    .push(format!("{}() on unparsed Rust source", call.method));
            }
            if matches!(
                call.method.to_string().as_str(),
                "captures"
                    | "captures_iter"
                    | "find"
                    | "find_iter"
                    | "is_match"
                    | "replace"
                    | "replace_all"
                    | "split"
            ) && call.args.iter().any(|argument| {
                expression_is_source_text(
                    argument,
                    &self.source_bindings,
                    self.source_readers,
                    &self.local_bindings,
                )
            }) {
                self.violations
                    .push(format!("{}() receives unparsed Rust source", call.method));
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_macro(&mut self, item: &syn::Macro) {
            let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
            if let Ok(expressions) = parser.parse2(item.tokens.clone()) {
                for expression in expressions {
                    self.visit_expr(&expression);
                }
            }
            syn::visit::visit_macro(self, item);
        }

        fn visit_block(&mut self, block: &syn::Block) {
            let outer_bindings = self.source_bindings.clone();
            let outer_locals = self.local_bindings.clone();
            for statement in &block.stmts {
                let syn::Stmt::Local(local) = statement else {
                    self.visit_stmt(statement);
                    continue;
                };
                let Some(initializer) = &local.init else {
                    if let Some(binding) = pattern_binding(&local.pat) {
                        self.source_bindings.remove(&binding);
                    }
                    continue;
                };
                self.visit_expr(&initializer.expr);
                if let Some((_, diverging)) = &initializer.diverge {
                    self.visit_expr(diverging);
                }
                if let Some(binding) = pattern_binding(&local.pat) {
                    self.local_bindings.insert(binding.clone());
                    if expression_is_source_text(
                        &initializer.expr,
                        &self.source_bindings,
                        self.source_readers,
                        &self.local_bindings,
                    ) {
                        self.source_bindings.insert(binding);
                    } else {
                        self.source_bindings.remove(&binding);
                    }
                }
            }
            self.source_bindings = outer_bindings;
            self.local_bindings = outer_locals;
        }

        fn visit_item_fn(&mut self, _item: &syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _item: &syn::ImplItemFn) {}
        fn visit_trait_item_fn(&mut self, _item: &syn::TraitItemFn) {}
    }

    fn expression_is_source_text(
        expression: &syn::Expr,
        source_bindings: &std::collections::BTreeSet<String>,
        source_readers: &std::collections::BTreeSet<String>,
        local_bindings: &std::collections::BTreeSet<String>,
    ) -> bool {
        let mut current = expression;
        loop {
            current = match current {
                syn::Expr::Path(path) => {
                    return path.path.segments.last().is_some_and(|segment| {
                        source_bindings.contains(&segment.ident.to_string())
                    });
                }
                syn::Expr::Call(call) => {
                    return matches!(call.func.as_ref(), syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|segment| {
                        let name = segment.ident.to_string();
                        segment.ident == "read_to_string"
                            || (!local_bindings.contains(&name) && source_readers.contains(&name))
                    }));
                }
                syn::Expr::MethodCall(call) if call.method == "read_to_string" => return true,
                syn::Expr::MethodCall(call) if text_preserving_method(&call.method) => {
                    call.receiver.as_ref()
                }
                syn::Expr::Reference(reference) => reference.expr.as_ref(),
                syn::Expr::Paren(paren) => &paren.expr,
                syn::Expr::Group(group) => &group.expr,
                syn::Expr::Try(try_expression) => &try_expression.expr,
                _ => return false,
            };
        }
    }

    fn text_preserving_method(method: &syn::Ident) -> bool {
        matches!(
            method.to_string().as_str(),
            "as_ref"
                | "as_str"
                | "borrow"
                | "clone"
                | "expect"
                | "map_err"
                | "ok"
                | "to_owned"
                | "to_string"
                | "unwrap"
                | "unwrap_or_else"
        )
    }

    fn pattern_binding(pattern: &syn::Pat) -> Option<String> {
        let mut current = pattern;
        loop {
            match current {
                syn::Pat::Ident(binding) => return Some(binding.ident.to_string()),
                syn::Pat::Type(typed) => current = &typed.pat,
                _ => return None,
            }
        }
    }

    fn scan_block(
        block: &syn::Block,
        source_readers: &std::collections::BTreeSet<String>,
    ) -> Vec<String> {
        let mut audit = Audit {
            source_bindings: std::collections::BTreeSet::new(),
            local_bindings: std::collections::BTreeSet::new(),
            source_readers,
            violations: Vec::new(),
        };
        audit.visit_block(block);
        audit.violations
    }

    #[derive(Default)]
    struct FunctionAudit {
        source_readers: std::collections::BTreeSet<String>,
        violations: Vec<String>,
    }

    impl FunctionAudit {
        fn scan_function_block(&mut self, block: &syn::Block) {
            self.violations
                .extend(scan_block(block, &self.source_readers));
            syn::visit::visit_block(self, block);
        }
    }

    impl Visit<'_> for FunctionAudit {
        fn visit_item_fn(&mut self, item: &syn::ItemFn) {
            self.scan_function_block(&item.block);
        }

        fn visit_impl_item_fn(&mut self, item: &syn::ImplItemFn) {
            self.scan_function_block(&item.block);
        }

        fn visit_trait_item_fn(&mut self, item: &syn::TraitItemFn) {
            if let Some(block) = &item.default {
                self.scan_function_block(block);
            }
        }
    }

    let mut audit = FunctionAudit {
        source_readers: source_readers.clone(),
        violations: Vec::new(),
    };
    audit.visit_file(syntax);
    audit.violations.sort();
    audit.violations.dedup();
    audit.violations
}

pub(super) fn path_ends_with(path: &syn::Path, expected: &[&str]) -> bool {
    let actual = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>();
    actual.len() >= expected.len()
        && actual[actual.len() - expected.len()..]
            .iter()
            .map(String::as_str)
            .eq(expected.iter().copied())
}
