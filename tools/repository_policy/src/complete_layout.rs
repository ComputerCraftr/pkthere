use crate::python_function_logic::duplicate_logic_violations;
use crate::python_semantics::source_line_at_offset;
use crate::{
    CandidateSourceKind, LayoutConfig, PolicyViolation, PythonSource, RepositorySemanticIndex,
};
use ruff_python_stdlib::sys::is_known_standard_library;
use rustpython_ast::{Expr, Ranged, Stmt, Visitor};
use rustpython_parser::ast;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct CompleteRepositoryPolicyReport {
    violations: Vec<PolicyViolation>,
}

impl CompleteRepositoryPolicyReport {
    #[must_use]
    pub fn violations(&self) -> &[PolicyViolation] {
        &self.violations
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn assert_clean(&self) {
        assert!(
            self.is_clean(),
            "complete repository policy violations:\n{}",
            self.violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

#[must_use]
pub fn evaluate_complete(
    repository: &RepositorySemanticIndex,
    config: LayoutConfig,
) -> CompleteRepositoryPolicyReport {
    let mut violations = crate::evaluate(repository.rust(), config)
        .violations()
        .to_vec();
    let mut source_paths = repository
        .rust()
        .sources()
        .iter()
        .map(|source| source.relative().to_path_buf())
        .collect::<BTreeSet<_>>();
    let python_facades = repository
        .python()
        .sources()
        .iter()
        .filter(|source| source.is_package_marker() || is_python_entrypoint(source))
        .map(|source| source.relative().to_path_buf())
        .collect::<BTreeSet<_>>();
    for source in repository
        .candidate()
        .sources()
        .iter()
        .filter(|source| source.kind() != CandidateSourceKind::Rust)
    {
        source_paths.insert(source.relative().to_path_buf());
        evaluate_physical_source(
            source.relative(),
            source.text(),
            source.kind(),
            python_facades.contains(source.relative()),
            config,
            &mut violations,
        );
    }
    evaluate_combined_fanout(&source_paths, config, &mut violations);
    let python_minor = configured_python_minor(repository, &mut violations);
    for source in repository.python().sources() {
        evaluate_python_source(
            source,
            repository.python().project_roots(),
            python_minor,
            config,
            &mut violations,
        );
    }
    violations.extend(duplicate_logic_violations(repository.python()));
    violations.sort();
    violations.dedup();
    CompleteRepositoryPolicyReport { violations }
}

fn evaluate_physical_source(
    path: &Path,
    text: &str,
    kind: CandidateSourceKind,
    structural_facade: bool,
    config: LayoutConfig,
    violations: &mut Vec<PolicyViolation>,
) {
    let depth = path
        .parent()
        .unwrap_or(Path::new(""))
        .components()
        .count()
        .saturating_sub(1);
    if depth > config.maximum_directory_depth {
        violations.push(PolicyViolation::new(
            path,
            1,
            "layout-directory-depth",
            format!(
                "source-directory depth is {depth}; maximum is {}",
                config.maximum_directory_depth
            ),
        ));
    }
    let lines = physical_lines(text);
    if lines > config.maximum_file_lines {
        violations.push(PolicyViolation::new(
            path,
            1,
            "layout-file-lines",
            format!(
                "file has {lines} physical lines; maximum is {}",
                config.maximum_file_lines
            ),
        ));
    }
    let facade = structural_facade
        || kind == CandidateSourceKind::Dockerfile
        || matches!(
            kind,
            CandidateSourceKind::Python | CandidateSourceKind::PythonStub
        ) && path
            .file_stem()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "__init__");
    let code_lines = substantive_lines(text, kind);
    if !facade && code_lines < config.minimum_non_facade_code_lines {
        violations.push(PolicyViolation::new(
            path,
            1,
            "layout-tiny-fragment",
            format!(
                "non-facade file has {code_lines} substantive lines; minimum is {}",
                config.minimum_non_facade_code_lines
            ),
        ));
    }
}

fn is_python_entrypoint(source: &PythonSource) -> bool {
    source.syntax().iter().any(|statement| {
        let Stmt::If(node) = statement else {
            return false;
        };
        let Expr::Compare(compare) = node.test.as_ref() else {
            return false;
        };
        matches!(compare.left.as_ref(), Expr::Name(name) if name.id.as_str() == "__name__")
            && compare.ops.len() == 1
            && matches!(compare.ops[0], ast::CmpOp::Eq)
            && matches!(
                compare.comparators.first(),
                Some(Expr::Constant(constant))
                    if matches!(&constant.value, rustpython_ast::Constant::Str(value) if value == "__main__")
            )
    })
}

fn evaluate_combined_fanout(
    paths: &BTreeSet<PathBuf>,
    config: LayoutConfig,
    violations: &mut Vec<PolicyViolation>,
) {
    let mut direct_files = BTreeMap::<PathBuf, usize>::new();
    let mut children = BTreeMap::<PathBuf, BTreeSet<PathBuf>>::new();
    for path in paths {
        let parent = path.parent().unwrap_or(Path::new("")).to_path_buf();
        *direct_files.entry(parent.clone()).or_default() += 1;
        let mut current = PathBuf::new();
        for component in parent.components() {
            let child = current.join(component.as_os_str());
            children.entry(current).or_default().insert(child.clone());
            current = child;
        }
    }
    for (directory, count) in direct_files {
        if count > config.maximum_direct_files {
            violations.push(PolicyViolation::new(
                &directory,
                1,
                "layout-direct-file-fanout",
                format!(
                    "directory has {count} direct source files; maximum is {}",
                    config.maximum_direct_files
                ),
            ));
        }
    }
    for (directory, source_children) in children {
        if source_children.len() > config.maximum_child_directories {
            violations.push(PolicyViolation::new(
                &directory,
                1,
                "layout-child-directory-fanout",
                format!(
                    "directory has {} source-bearing child directories; maximum is {}",
                    source_children.len(),
                    config.maximum_child_directories
                ),
            ));
        }
    }
}

fn evaluate_python_source(
    source: &PythonSource,
    project_roots: &BTreeSet<String>,
    python_minor: u8,
    config: LayoutConfig,
    violations: &mut Vec<PolicyViolation>,
) {
    let top_level_imports = source
        .syntax()
        .iter()
        .filter(|statement| matches!(statement, Stmt::Import(_) | Stmt::ImportFrom(_)))
        .map(|statement| usize::from(statement.start()))
        .collect::<BTreeSet<_>>();
    check_import_grouping(source, project_roots, python_minor, violations);
    let mut visitor = PythonPolicyVisitor {
        source,
        config,
        top_level_imports,
        violations,
    };
    for statement in source.syntax().clone() {
        visitor.visit_stmt(statement);
    }
}

struct PythonPolicyVisitor<'a> {
    source: &'a PythonSource,
    config: LayoutConfig,
    top_level_imports: BTreeSet<usize>,
    violations: &'a mut Vec<PolicyViolation>,
}

impl PythonPolicyVisitor<'_> {
    fn check_function(&mut self, name: &str, range: rustpython_ast::text_size::TextRange) {
        let lines = range_lines(self.source.text(), range);
        if lines > self.config.maximum_function_lines {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), usize::from(range.start())),
                "layout-function-lines",
                format!(
                    "function {name} has {lines} physical lines; maximum is {}",
                    self.config.maximum_function_lines
                ),
            ));
        }
    }

    fn check_import_scope(&mut self, start: usize) {
        if !self.top_level_imports.contains(&start) {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), start),
                "python-import-module-scope",
                "imports must be at module scope",
            ));
        }
    }
}

impl Visitor for PythonPolicyVisitor<'_> {
    fn visit_stmt_function_def(&mut self, node: ast::StmtFunctionDef) {
        self.check_function(node.name.as_str(), node.range);
        self.generic_visit_stmt_function_def(node);
    }

    fn visit_stmt_async_function_def(&mut self, node: ast::StmtAsyncFunctionDef) {
        self.check_function(node.name.as_str(), node.range);
        self.generic_visit_stmt_async_function_def(node);
    }

    fn visit_stmt_import(&mut self, node: ast::StmtImport) {
        self.check_import_scope(usize::from(node.range.start()));
        if node.names.iter().any(|alias| alias.name.as_str() == "*") {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), usize::from(node.range.start())),
                "python-import-no-wildcard",
                "wildcard imports are prohibited",
            ));
        }
        self.generic_visit_stmt_import(node);
    }

    fn visit_stmt_import_from(&mut self, node: ast::StmtImportFrom) {
        self.check_import_scope(usize::from(node.range.start()));
        if node.level.is_some_and(|level| level.to_usize() > 0) {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), usize::from(node.range.start())),
                "python-import-absolute",
                "relative project imports are prohibited",
            ));
        }
        if node.names.iter().any(|alias| alias.name.as_str() == "*") {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), usize::from(node.range.start())),
                "python-import-no-wildcard",
                "wildcard imports are prohibited",
            ));
        }
        self.generic_visit_stmt_import_from(node);
    }

    fn visit_expr_attribute(&mut self, node: ast::ExprAttribute) {
        if node.attr.as_str() == "path"
            && matches!(node.value.as_ref(), Expr::Name(name) if name.id.as_str() == "sys")
        {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                source_line_at_offset(self.source.text(), usize::from(node.range.start())),
                "python-no-sys-path",
                "sys.path access or mutation is prohibited",
            ));
        }
        self.generic_visit_expr_attribute(node);
    }
}

fn check_import_grouping(
    source: &PythonSource,
    project_roots: &BTreeSet<String>,
    python_minor: u8,
    violations: &mut Vec<PolicyViolation>,
) {
    let imports = source
        .syntax()
        .iter()
        .filter_map(|statement| {
            import_group(statement, project_roots, python_minor).map(|group| (statement, group))
        })
        .collect::<Vec<_>>();
    for window in imports.windows(2) {
        let (prior, prior_group) = window[0];
        let (current, current_group) = window[1];
        let line = source_line_at_offset(source.text(), usize::from(current.start()));
        if current_group < prior_group {
            violations.push(PolicyViolation::new(
                source.relative(),
                line,
                "python-import-group-order",
                "import groups must be future, standard-library, third-party, then project",
            ));
        }
        if current_group != prior_group {
            let between = &source.text()[usize::from(prior.end())..usize::from(current.start())];
            if !between.contains("\n\n") {
                violations.push(PolicyViolation::new(
                    source.relative(),
                    line,
                    "python-import-group-separation",
                    "distinct import groups require a blank line",
                ));
            }
        }
    }
}

fn import_group(
    statement: &Stmt,
    project_roots: &BTreeSet<String>,
    python_minor: u8,
) -> Option<u8> {
    let module = match statement {
        Stmt::Import(node) => node.names.first()?.name.as_str(),
        Stmt::ImportFrom(node) => node.module.as_ref()?.as_str(),
        _ => return None,
    };
    if module == "__future__" {
        return Some(0);
    }
    let root = module.split('.').next().unwrap_or(module);
    Some(if is_known_standard_library(python_minor, root) {
        1
    } else if project_roots.contains(root) {
        3
    } else {
        2
    })
}

fn configured_python_minor(
    repository: &RepositorySemanticIndex,
    violations: &mut Vec<PolicyViolation>,
) -> u8 {
    const FALLBACK_MINOR: u8 = 13;
    let configured = repository
        .candidate()
        .entries()
        .iter()
        .find(|file| file.relative() == Path::new("pyproject.toml"))
        .and_then(|file| file.utf8_text())
        .and_then(python_minor_from_pyproject);
    match configured {
        Some(minor) => minor,
        None => {
            violations.push(PolicyViolation::new(
                Path::new("pyproject.toml"),
                1,
                "python-target-version-authority",
                "tool.ruff.target-version must declare the authoritative py3 minor version",
            ));
            FALLBACK_MINOR
        }
    }
}

fn python_minor_from_pyproject(text: &str) -> Option<u8> {
    toml::from_str::<toml::Value>(text)
        .ok()
        .as_ref()
        .and_then(|value| value.get("tool"))
        .and_then(|value| value.get("ruff"))
        .and_then(|value| value.get("target-version"))
        .and_then(toml::Value::as_str)
        .and_then(|value| value.strip_prefix("py3"))
        .and_then(|minor| minor.parse::<u8>().ok())
}

fn physical_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.bytes().filter(|byte| *byte == b'\n').count() + usize::from(!text.ends_with('\n'))
    }
}

fn substantive_lines(text: &str, kind: CandidateSourceKind) -> usize {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty()
                && match kind {
                    CandidateSourceKind::Python | CandidateSourceKind::PythonStub => {
                        !trimmed.starts_with('#')
                    }
                    CandidateSourceKind::Shell => {
                        !trimmed.starts_with('#') || trimmed.starts_with("#!")
                    }
                    CandidateSourceKind::Dockerfile => !trimmed.starts_with('#'),
                    CandidateSourceKind::Rust => true,
                }
        })
        .count()
}

fn range_lines(text: &str, range: rustpython_ast::text_size::TextRange) -> usize {
    let start = usize::from(range.start());
    let end = usize::from(range.end());
    physical_lines(text.get(start..end).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::{evaluate_physical_source, evaluate_python_source, python_minor_from_pyproject};
    use crate::{CandidateSourceKind, LayoutConfig, PythonSemanticIndex, discover_git_candidate};
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn configured_python_version_is_structurally_parsed() {
        assert_eq!(
            python_minor_from_pyproject("[tool.ruff]\ntarget-version = \"py314\"\n"),
            Some(14)
        );
        assert_eq!(
            python_minor_from_pyproject("[tool.ruff]\ntarget-version = \"latest\"\n"),
            None
        );
    }

    #[test]
    fn deep_renamed_sources_cannot_escape_physical_layout_policy() {
        let mut violations = Vec::new();
        evaluate_physical_source(
            Path::new("outer/renamed/deep/further/hidden_runner.sh"),
            "#!/bin/sh\nexec true\n",
            CandidateSourceKind::Shell,
            false,
            LayoutConfig::default(),
            &mut violations,
        );
        let rules = violations
            .iter()
            .map(|violation| violation.rule)
            .collect::<BTreeSet<_>>();
        assert!(rules.contains("layout-directory-depth"));
        assert!(rules.contains("layout-tiny-fragment"));
    }

    #[test]
    fn renamed_nested_python_imports_and_sys_path_fail_structurally() {
        let fixture = std::env::temp_dir().join(format!(
            "pkthere-complete-layout-fixture-{}",
            std::process::id()
        ));
        if let Err(error) = std::fs::remove_dir_all(&fixture)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            panic!("remove prior fixture: {error}");
        }
        std::fs::create_dir_all(fixture.join("renamed_policy"))
            .expect("create Python policy fixture");
        assert!(
            Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&fixture)
                .status()
                .expect("initialize fixture repository")
                .success()
        );
        std::fs::write(fixture.join("renamed_policy/__init__.py"), "")
            .expect("write package marker");
        std::fs::write(
            fixture.join("renamed_policy/hidden_owner.py"),
            "import sys\n\ndef hidden_owner():\n    import os\n    sys.path.append(str(os.getcwd()))\n",
        )
        .expect("write renamed Python owner");
        let candidate = discover_git_candidate(&fixture).expect("discover fixture candidate");
        let python = PythonSemanticIndex::from_candidate(&candidate).expect("parse fixture Python");
        let source = python
            .sources()
            .iter()
            .find(|source| source.relative() == Path::new("renamed_policy/hidden_owner.py"))
            .expect("find renamed Python owner");
        let mut violations = Vec::new();
        evaluate_python_source(
            source,
            python.project_roots(),
            13,
            LayoutConfig::default(),
            &mut violations,
        );
        let rules = violations
            .iter()
            .map(|violation| violation.rule)
            .collect::<BTreeSet<_>>();
        assert!(rules.contains("python-import-module-scope"));
        assert!(rules.contains("python-no-sys-path"));
        std::fs::remove_dir_all(&fixture).expect("remove fixture");
    }

    #[test]
    fn renamed_imports_distinguish_standard_library_from_third_party() {
        let fixture = std::env::temp_dir().join(format!(
            "pkthere-python-import-groups-fixture-{}",
            std::process::id()
        ));
        if let Err(error) = std::fs::remove_dir_all(&fixture)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            panic!("remove prior fixture: {error}");
        }
        std::fs::create_dir_all(fixture.join("renamed_policy"))
            .expect("create Python policy fixture");
        assert!(
            Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&fixture)
                .status()
                .expect("initialize fixture repository")
                .success()
        );
        std::fs::write(fixture.join("renamed_policy/__init__.py"), "")
            .expect("write package marker");
        std::fs::write(
            fixture.join("renamed_policy/hidden_owner.py"),
            "import pytest\n\nimport pathlib\n\nfrom renamed_policy import helper\n",
        )
        .expect("write renamed import owner");
        let candidate = discover_git_candidate(&fixture).expect("discover fixture candidate");
        let python = PythonSemanticIndex::from_candidate(&candidate).expect("parse fixture Python");
        let source = python
            .sources()
            .iter()
            .find(|source| source.relative() == Path::new("renamed_policy/hidden_owner.py"))
            .expect("find renamed Python owner");
        let mut violations = Vec::new();
        evaluate_python_source(
            source,
            python.project_roots(),
            13,
            LayoutConfig::default(),
            &mut violations,
        );
        assert!(
            violations
                .iter()
                .any(|violation| violation.rule == "python-import-group-order")
        );
        std::fs::remove_dir_all(&fixture).expect("remove fixture");
    }
}
