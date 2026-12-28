use crate::RustSemanticIndex;
use syn::visit::Visit as _;

pub(super) fn violations(index: &RustSemanticIndex) -> Vec<String> {
    let sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax().clone(),
            )
        })
        .collect::<Vec<_>>();
    violations_in_sources(&sources)
}

pub(super) fn violations_in_sources(sources: &[(String, syn::File)]) -> Vec<String> {
    #[derive(Clone, Default)]
    struct ThreadImports {
        modules: std::collections::BTreeSet<String>,
        builders: std::collections::BTreeSet<String>,
    }

    impl ThreadImports {
        fn from_file(syntax: &syn::File) -> Self {
            struct Imports(ThreadImports);
            impl Imports {
                fn collect(&mut self, tree: &syn::UseTree, prefix: Vec<String>) {
                    let mut pending = vec![(tree, prefix)];
                    while let Some((tree, prefix)) = pending.pop() {
                        match tree {
                            syn::UseTree::Path(path) => {
                                let mut nested = prefix;
                                nested.push(path.ident.to_string());
                                pending.push((&path.tree, nested));
                            }
                            syn::UseTree::Name(name) => {
                                self.classify(&prefix, &name.ident.to_string(), None);
                            }
                            syn::UseTree::Rename(rename) => self.classify(
                                &prefix,
                                &rename.ident.to_string(),
                                Some(rename.rename.to_string()),
                            ),
                            syn::UseTree::Group(group) => {
                                for item in &group.items {
                                    pending.push((item, prefix.clone()));
                                }
                            }
                            syn::UseTree::Glob(_) => {}
                        }
                    }
                }

                fn classify(&mut self, prefix: &[String], source: &str, alias: Option<String>) {
                    let bound = alias.unwrap_or_else(|| source.to_owned());
                    if prefix == ["std"] && source == "thread" {
                        self.0.modules.insert(bound);
                    } else if prefix == ["std", "thread"] && source == "Builder" {
                        self.0.builders.insert(bound);
                    }
                }
            }
            impl<'ast> syn::visit::Visit<'ast> for Imports {
                fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
                    self.collect(&item.tree, Vec::new());
                }
            }
            let mut imports = Imports(Self::default());
            imports.visit_file(syntax);
            imports.0
        }
    }

    struct SpawnAudit<'a> {
        source: &'a str,
        test_depth: usize,
        imports: ThreadImports,
        violations: Vec<String>,
    }

    impl SpawnAudit<'_> {
        fn is_guard_constructor(call: &syn::ExprCall) -> bool {
            let syn::Expr::Path(path) = call.func.as_ref() else {
                return false;
            };
            path.path
                .segments
                .iter()
                .rev()
                .take(2)
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>()
                == ["new", "PanicTerminalGuardV1"]
        }

        fn guard_calls(expression: &syn::Expr) -> usize {
            #[derive(Default)]
            struct Guards(usize);
            impl<'ast> syn::visit::Visit<'ast> for Guards {
                fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                    if SpawnAudit::is_guard_constructor(call) {
                        self.0 += 1;
                    }
                    syn::visit::visit_expr_call(self, call);
                }
            }
            let mut guards = Guards::default();
            guards.visit_expr(expression);
            guards.0
        }

        fn inspect_spawn(&mut self, call: &syn::ExprMethodCall) {
            let Some(syn::Expr::Closure(closure)) = call.args.first() else {
                self.violations.push(format!(
                    "{}:{}: supervised thread spawn has no lexically inspectable closure",
                    self.source,
                    call.method.span().start().line
                ));
                return;
            };
            let syn::Expr::Block(body) = closure.body.as_ref() else {
                self.violations.push(format!(
                    "{}:{}: supervised thread closure has no lexical guard block",
                    self.source,
                    call.method.span().start().line
                ));
                return;
            };
            let all_guards = body
                .block
                .stmts
                .iter()
                .map(statement_guard_calls)
                .sum::<usize>();
            let first_is_guard = body
                .block
                .stmts
                .iter()
                .find(|statement| !matches!(statement, syn::Stmt::Item(_)))
                .is_some_and(first_statement_is_guard_initialization);
            if all_guards != 1 || !first_is_guard {
                self.violations.push(format!(
                    "{}:{}: supervised thread spawn requires exactly one panic terminal guard as its first executable statement; found {all_guards} total and first-statement-initialization={first_is_guard}",
                    self.source,
                    call.method.span().start().line
                ));
            }
        }

        fn thread_builder_receiver(&self, expression: &syn::Expr) -> bool {
            let mut current = expression;
            loop {
                match current {
                    syn::Expr::MethodCall(call) => current = &call.receiver,
                    syn::Expr::Paren(paren) => current = &paren.expr,
                    syn::Expr::Reference(reference) => current = &reference.expr,
                    syn::Expr::Call(call) => {
                        let syn::Expr::Path(path) = call.func.as_ref() else {
                            return false;
                        };
                        let segments = path
                            .path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect::<Vec<_>>();
                        return segments == ["std", "thread", "Builder", "new"]
                            || (segments.len() == 3
                                && segments[1..] == ["Builder", "new"]
                                && self.imports.modules.contains(&segments[0]))
                            || (segments.len() == 2
                                && segments[1] == "new"
                                && self.imports.builders.contains(&segments[0]));
                    }
                    _ => return false,
                }
            }
        }
    }

    fn statement_guard_calls(statement: &syn::Stmt) -> usize {
        match statement {
            syn::Stmt::Expr(expression, _) => SpawnAudit::guard_calls(expression),
            syn::Stmt::Local(local) => local
                .init
                .as_ref()
                .map_or(0, |init| SpawnAudit::guard_calls(&init.expr)),
            syn::Stmt::Item(_) | syn::Stmt::Macro(_) => 0,
        }
    }

    fn first_statement_is_guard_initialization(statement: &syn::Stmt) -> bool {
        let syn::Stmt::Local(local) = statement else {
            return false;
        };
        let Some(initializer) = &local.init else {
            return false;
        };
        let mut expression = initializer.expr.as_ref();
        loop {
            match expression {
                syn::Expr::MethodCall(call) if call.args.is_empty() => {
                    expression = &call.receiver;
                }
                syn::Expr::Paren(paren) => expression = &paren.expr,
                syn::Expr::Call(call) => return SpawnAudit::is_guard_constructor(call),
                _ => return false,
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for SpawnAudit<'_> {
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            let test = crate::attributes_require_test(&module.attrs);
            self.test_depth += usize::from(test);
            syn::visit::visit_item_mod(self, module);
            self.test_depth -= usize::from(test);
        }

        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            let test = crate::attributes_require_test(&function.attrs);
            self.test_depth += usize::from(test);
            syn::visit::visit_item_fn(self, function);
            self.test_depth -= usize::from(test);
        }

        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            let test = crate::attributes_require_test(&function.attrs);
            self.test_depth += usize::from(test);
            syn::visit::visit_impl_item_fn(self, function);
            self.test_depth -= usize::from(test);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if self.test_depth == 0
                && call.method == "spawn"
                && self.thread_builder_receiver(&call.receiver)
            {
                self.inspect_spawn(call);
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }

    let mut violations = Vec::new();
    for (source_name, syntax) in sources {
        let mut audit = SpawnAudit {
            source: source_name,
            test_depth: 0,
            imports: ThreadImports::from_file(syntax),
            violations: Vec::new(),
        };
        audit.visit_file(syntax);
        violations.extend(audit.violations);
    }
    violations.sort();
    violations.dedup();
    violations
}
