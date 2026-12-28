use crate::python_semantics::source_line_at_offset;
use crate::{PolicyViolation, PythonSemanticIndex, PythonSource};
use rustpython_ast::{ExprContext, Fold, Identifier, Ranged, Stmt, Visitor, fold};
use rustpython_parser::ast;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

#[derive(Debug)]
struct PythonFunctionRecord {
    path: std::path::PathBuf,
    line: usize,
    qualified_name: String,
    is_test: bool,
    body: String,
}

pub(crate) fn duplicate_logic_violations(index: &PythonSemanticIndex) -> Vec<PolicyViolation> {
    let mut groups = BTreeMap::<(bool, String), Vec<PythonFunctionRecord>>::new();
    for source in index.sources() {
        let mut collector = FunctionCollector {
            source,
            scope: Vec::new(),
            records: Vec::new(),
        };
        for statement in source.syntax().clone() {
            collector.visit_stmt(statement);
        }
        for record in collector.records {
            groups
                .entry((record.is_test, record.body.clone()))
                .or_default()
                .push(record);
        }
    }
    groups
        .into_values()
        .filter(|records| records.len() > 1)
        .flat_map(|records| {
            let category = if records[0].is_test {
                "test"
            } else {
                "function"
            };
            let identities = records
                .iter()
                .map(|record| {
                    format!(
                        "{}:{}:{}",
                        record.path.display(),
                        record.line,
                        record.qualified_name
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            records.into_iter().map(move |record| PolicyViolation {
                path: record.path,
                line: record.line,
                rule: "python-duplicate-function-logic",
                detail: format!("alpha-equivalent duplicate {category} logic: {identities}"),
            })
        })
        .collect()
}

struct FunctionCollector<'a> {
    source: &'a PythonSource,
    scope: Vec<String>,
    records: Vec<PythonFunctionRecord>,
}

impl FunctionCollector<'_> {
    fn record(&mut self, name: &str, arguments: &ast::Arguments, body: &[Stmt], start: usize) {
        if trivial_adapter(body) {
            return;
        }
        let bindings = callable_local_bindings(arguments, body);
        let canonical_bindings = bindings
            .names
            .into_iter()
            .enumerate()
            .map(|(index, name)| (name, format!("__local_{index}")))
            .collect();
        let mut canonicalizer = AlphaCanonicalizer {
            bindings: canonical_bindings,
        };
        let canonical = body
            .iter()
            .cloned()
            .map(|statement| canonicalizer.fold(statement))
            .collect::<Result<Vec<_>, Infallible>>()
            .expect("infallible Python AST canonicalization");
        let qualified_name = self
            .scope
            .iter()
            .chain(std::iter::once(&name.to_owned()))
            .cloned()
            .collect::<Vec<_>>()
            .join(".");
        self.records.push(PythonFunctionRecord {
            path: self.source.relative().to_path_buf(),
            line: source_line_at_offset(self.source.text(), start),
            qualified_name,
            is_test: name.starts_with("test_"),
            body: format!("{canonical:?}"),
        });
    }
}

impl Visitor for FunctionCollector<'_> {
    fn visit_stmt_function_def(&mut self, node: ast::StmtFunctionDef) {
        self.record(
            node.name.as_str(),
            &node.args,
            &node.body,
            usize::from(node.start()),
        );
        self.scope.push(node.name.to_string());
        self.generic_visit_stmt_function_def(node);
        self.scope.pop();
    }

    fn visit_stmt_async_function_def(&mut self, node: ast::StmtAsyncFunctionDef) {
        self.record(
            node.name.as_str(),
            &node.args,
            &node.body,
            usize::from(node.start()),
        );
        self.scope.push(node.name.to_string());
        self.generic_visit_stmt_async_function_def(node);
        self.scope.pop();
    }

    fn visit_stmt_class_def(&mut self, node: ast::StmtClassDef) {
        self.scope.push(node.name.to_string());
        self.generic_visit_stmt_class_def(node);
        self.scope.pop();
    }
}

#[derive(Debug)]
pub(crate) struct CallableLocalBindings {
    pub(crate) names: Vec<String>,
    pub(crate) unsupported_scope_declarations: BTreeSet<String>,
}

pub(crate) fn callable_local_bindings(
    arguments: &ast::Arguments,
    body: &[Stmt],
) -> CallableLocalBindings {
    let mut collector = LocalBindingCollector::default();
    collector.collect_arguments(arguments);
    for statement in body.iter().cloned() {
        collector.visit_stmt(statement);
    }
    CallableLocalBindings {
        names: collector.names,
        unsupported_scope_declarations: collector.unsupported_scope_declarations,
    }
}

#[derive(Default)]
struct LocalBindingCollector {
    names: Vec<String>,
    unsupported_scope_declarations: BTreeSet<String>,
}

impl LocalBindingCollector {
    fn insert(&mut self, name: String) {
        if !self.names.contains(&name) {
            self.names.push(name);
        }
    }

    fn collect_arguments(&mut self, arguments: &ast::Arguments) {
        for argument in arguments
            .posonlyargs
            .iter()
            .chain(&arguments.args)
            .chain(&arguments.kwonlyargs)
        {
            self.insert(argument.def.arg.to_string());
        }
        if let Some(argument) = &arguments.vararg {
            self.insert(argument.arg.to_string());
        }
        if let Some(argument) = &arguments.kwarg {
            self.insert(argument.arg.to_string());
        }
    }
}

impl Visitor for LocalBindingCollector {
    fn visit_expr_name(&mut self, node: ast::ExprName) {
        if node.ctx == ExprContext::Store {
            self.insert(node.id.to_string());
        }
        self.generic_visit_expr_name(node);
    }

    fn visit_stmt_function_def(&mut self, node: ast::StmtFunctionDef) {
        self.insert(node.name.to_string());
    }

    fn visit_stmt_async_function_def(&mut self, node: ast::StmtAsyncFunctionDef) {
        self.insert(node.name.to_string());
    }

    fn visit_stmt_class_def(&mut self, node: ast::StmtClassDef) {
        self.insert(node.name.to_string());
    }

    fn visit_expr_lambda(&mut self, _node: ast::ExprLambda) {}

    fn visit_expr_list_comp(&mut self, _node: ast::ExprListComp) {}

    fn visit_expr_set_comp(&mut self, _node: ast::ExprSetComp) {}

    fn visit_expr_dict_comp(&mut self, _node: ast::ExprDictComp) {}

    fn visit_expr_generator_exp(&mut self, _node: ast::ExprGeneratorExp) {}

    fn visit_stmt_import(&mut self, node: ast::StmtImport) {
        for alias in node.names {
            let local = alias.asname.map_or_else(
                || {
                    alias
                        .name
                        .as_str()
                        .split('.')
                        .next()
                        .unwrap_or_default()
                        .to_owned()
                },
                |name| name.to_string(),
            );
            self.insert(local);
        }
    }

    fn visit_stmt_import_from(&mut self, node: ast::StmtImportFrom) {
        for alias in node.names {
            if alias.name.as_str() != "*" {
                self.insert(alias.asname.unwrap_or(alias.name).to_string());
            }
        }
    }

    fn visit_stmt_global(&mut self, node: ast::StmtGlobal) {
        self.unsupported_scope_declarations
            .extend(node.names.into_iter().map(|name| name.to_string()));
    }

    fn visit_stmt_nonlocal(&mut self, node: ast::StmtNonlocal) {
        self.unsupported_scope_declarations
            .extend(node.names.into_iter().map(|name| name.to_string()));
    }

    fn visit_excepthandler_except_handler(&mut self, node: ast::ExceptHandlerExceptHandler) {
        if let Some(name) = &node.name {
            self.insert(name.to_string());
        }
        self.generic_visit_excepthandler_except_handler(node);
    }

    fn visit_pattern_match_mapping(&mut self, node: ast::PatternMatchMapping) {
        if let Some(rest) = &node.rest {
            self.insert(rest.to_string());
        }
        self.generic_visit_pattern_match_mapping(node);
    }

    fn visit_pattern_match_star(&mut self, node: ast::PatternMatchStar) {
        if let Some(name) = node.name {
            self.insert(name.to_string());
        }
    }

    fn visit_pattern_match_as(&mut self, node: ast::PatternMatchAs) {
        if let Some(name) = &node.name {
            self.insert(name.to_string());
        }
        self.generic_visit_pattern_match_as(node);
    }
}

struct AlphaCanonicalizer {
    bindings: BTreeMap<String, String>,
}

impl AlphaCanonicalizer {
    fn identifier(&self, identifier: Identifier) -> Identifier {
        self.bindings
            .get(identifier.as_str())
            .map_or(identifier.clone(), |canonical| canonical.clone().into())
    }
}

impl Fold<rustpython_ast::text_size::TextRange> for AlphaCanonicalizer {
    type TargetU = ();
    type Error = Infallible;
    type UserContext = ();

    fn will_map_user(&mut self, _user: &rustpython_ast::text_size::TextRange) {}

    fn map_user(
        &mut self,
        _user: rustpython_ast::text_size::TextRange,
        _context: (),
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn fold_expr_name(&mut self, node: ast::ExprName) -> Result<ast::ExprName<()>, Self::Error> {
        Ok(ast::ExprName {
            range: (),
            id: self.identifier(node.id),
            ctx: node.ctx,
        })
    }

    fn fold_arg(&mut self, node: ast::Arg) -> Result<ast::Arg<()>, Self::Error> {
        Ok(ast::Arg {
            range: (),
            arg: self.identifier(node.arg),
            annotation: self.fold(node.annotation)?,
            type_comment: node.type_comment,
        })
    }

    fn fold_stmt_function_def(
        &mut self,
        node: ast::StmtFunctionDef,
    ) -> Result<ast::StmtFunctionDef<()>, Self::Error> {
        let name = self.identifier(node.name.clone());
        let mut mapped = fold::fold_stmt_function_def(self, node)?;
        mapped.name = name;
        Ok(mapped)
    }

    fn fold_stmt_async_function_def(
        &mut self,
        node: ast::StmtAsyncFunctionDef,
    ) -> Result<ast::StmtAsyncFunctionDef<()>, Self::Error> {
        let name = self.identifier(node.name.clone());
        let mut mapped = fold::fold_stmt_async_function_def(self, node)?;
        mapped.name = name;
        Ok(mapped)
    }

    fn fold_stmt_class_def(
        &mut self,
        node: ast::StmtClassDef,
    ) -> Result<ast::StmtClassDef<()>, Self::Error> {
        let name = self.identifier(node.name.clone());
        let mut mapped = fold::fold_stmt_class_def(self, node)?;
        mapped.name = name;
        Ok(mapped)
    }
}

fn trivial_adapter(body: &[Stmt]) -> bool {
    let [statement] = body else {
        return false;
    };
    match statement {
        Stmt::Pass(_) => true,
        Stmt::Expr(expression) => matches!(
            expression.value.as_ref(),
            ast::Expr::Call(_)
                | ast::Expr::Constant(ast::ExprConstant {
                    value: rustpython_ast::Constant::Ellipsis,
                    ..
                })
        ),
        Stmt::Return(returned) => returned.value.as_deref().is_none_or(|expression| {
            matches!(
                expression,
                ast::Expr::Call(_) | ast::Expr::Name(_) | ast::Expr::Attribute(_)
            )
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::duplicate_logic_violations;
    use crate::{PythonSemanticIndex, discover_git_candidate};
    use std::process::Command;

    #[test]
    fn deeply_nested_renamed_python_functions_cannot_hide_duplicate_logic() {
        let fixture = std::env::temp_dir().join(format!(
            "pkthere-python-duplicate-fixture-{}",
            std::process::id()
        ));
        if let Err(error) = std::fs::remove_dir_all(&fixture)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            panic!("remove prior fixture: {error}");
        }
        std::fs::create_dir_all(fixture.join("hidden/deep")).expect("create fixture tree");
        let status = Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&fixture)
            .status()
            .expect("initialize fixture repository");
        assert!(status.success(), "fixture git init failed: {status}");
        std::fs::write(fixture.join("hidden/__init__.py"), "").expect("write marker");
        std::fs::write(fixture.join("hidden/deep/__init__.py"), "").expect("write marker");
        std::fs::write(
            fixture.join("hidden/deep/renamed.py"),
            "class First:\n    def calculate(self, left):\n        answer = left + 1\n        return answer * 2\n\nclass Second:\n    def transformed(self, value):\n        result = value + 1\n        return result * 2\n",
        )
        .expect("write renamed duplicate fixture");
        let candidate = discover_git_candidate(&fixture).expect("discover fixture candidate");
        let python = PythonSemanticIndex::from_candidate(&candidate).expect("parse fixture");
        let violations = duplicate_logic_violations(&python);
        assert_eq!(violations.len(), 2);
        assert!(
            violations
                .iter()
                .all(|violation| violation.rule == "python-duplicate-function-logic")
        );
        std::fs::remove_dir_all(&fixture).expect("remove fixture");
    }
}
