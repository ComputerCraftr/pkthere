use crate::candidate::{
    CandidateSourceKind, GitCandidateTree, VERIFIED_TOOLING_PATH, discover_git_candidate,
};
use rustpython_ast::{Constant, Visitor};
use rustpython_parser::{Parse, ast};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

pub(crate) fn source_line_at_offset(text: &str, offset: usize) -> usize {
    text.as_bytes()
        .get(..offset)
        .unwrap_or_default()
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PythonCatalogRow {
    pub path: String,
    pub module: String,
    pub imports: Vec<String>,
    pub import_closure: Vec<String>,
    pub resource_references: Vec<String>,
}

pub struct PythonSource {
    relative: PathBuf,
    text: String,
    syntax: ast::Suite,
    row: PythonCatalogRow,
    package_marker: bool,
    required_modules: BTreeSet<String>,
}

impl PythonSource {
    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
    #[must_use]
    pub fn syntax(&self) -> &ast::Suite {
        &self.syntax
    }
    #[must_use]
    pub fn module(&self) -> &str {
        &self.row.module
    }
    #[must_use]
    pub const fn is_package_marker(&self) -> bool {
        self.package_marker
    }
    #[must_use]
    pub fn imports(&self) -> &[String] {
        &self.row.imports
    }
    #[must_use]
    pub fn import_closure(&self) -> &[String] {
        &self.row.import_closure
    }
    #[must_use]
    pub fn catalog_row(&self) -> &PythonCatalogRow {
        &self.row
    }
}

pub struct PythonSemanticIndex {
    sources: Vec<PythonSource>,
    dependencies: Vec<PythonSource>,
    project_roots: BTreeSet<String>,
}

impl PythonSemanticIndex {
    #[must_use]
    pub fn sources(&self) -> &[PythonSource] {
        &self.sources
    }
    #[must_use]
    pub fn project_roots(&self) -> &BTreeSet<String> {
        &self.project_roots
    }

    // Dependency modules participate in imports and staging. Their owning
    // repository independently governs their layout and test discovery.
    fn modules(&self) -> impl Iterator<Item = &PythonSource> {
        self.sources.iter().chain(&self.dependencies)
    }

    pub fn runtime_source_paths(
        &self,
        candidate: &GitCandidateTree,
        entrypoint: &str,
    ) -> Result<Vec<String>, String> {
        let Some(entry) = self.modules().find(|source| source.module() == entrypoint) else {
            return Err(format!("runtime entrypoint {entrypoint} is not tracked"));
        };
        let modules = std::iter::once(entry.module())
            .chain(entry.import_closure().iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        let mut paths = self
            .modules()
            .filter(|source| modules.contains(source.module()))
            .map(|source| source.relative().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>();
        let tracked = candidate
            .entries()
            .iter()
            .map(|file| file.relative().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>();
        for source in self
            .modules()
            .filter(|source| modules.contains(source.module()))
        {
            for resource in &source.row.resource_references {
                if !tracked.contains(resource) {
                    return Err(format!(
                        "{}: runtime resource {resource} is not a tracked candidate file",
                        source.row.path
                    ));
                }
                paths.insert(resource.clone());
            }
        }
        Ok(paths.into_iter().collect())
    }
}

pub fn load_python_index(root: &Path) -> Result<PythonSemanticIndex, Vec<String>> {
    let candidate = discover_git_candidate(root).map_err(|violations| {
        violations
            .into_iter()
            .map(|violation| violation.to_string())
            .collect::<Vec<_>>()
    })?;
    PythonSemanticIndex::from_candidate(&candidate)
}

impl PythonSemanticIndex {
    pub fn from_candidate(candidate: &GitCandidateTree) -> Result<Self, Vec<String>> {
        let mut sources = Vec::new();
        let mut errors = Vec::new();
        let mut module_paths = BTreeMap::new();
        let candidate_roots = candidate
            .entries()
            .iter()
            .filter_map(|file| file.relative().components().next())
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect::<BTreeSet<_>>();
        let dependency_paths = candidate
            .dependency_sources()
            .iter()
            .map(|source| source.relative())
            .collect::<BTreeSet<_>>();
        for candidate_source in candidate
            .sources()
            .iter()
            .chain(candidate.dependency_sources())
            .filter(|source| {
                matches!(
                    source.kind(),
                    CandidateSourceKind::Python | CandidateSourceKind::PythonStub
                )
            })
        {
            let relative = candidate_source.relative().to_path_buf();
            let text = candidate_source.text().to_owned();
            let syntax = match ast::Suite::parse(&text, &relative.to_string_lossy()) {
                Ok(syntax) => syntax,
                Err(error) => {
                    errors.push(format!(
                        "{}: Python parse failed: {error}",
                        relative.display()
                    ));
                    continue;
                }
            };
            let module = module_identity(&relative);
            if let Some(prior) = module_paths.insert(module.clone(), relative.clone()) {
                errors.push(format!(
                    "conflicting Python module {module}: {} and {}",
                    prior.display(),
                    relative.display()
                ));
            }
            let mut collector = ImportCollector::new(&module, &relative);
            for statement in syntax.clone() {
                collector.visit_stmt(statement);
            }
            let package_marker =
                relative.file_name().and_then(|name| name.to_str()) == Some("__init__.py");
            let resource_references = ResourceCollector::collect(&syntax, &candidate_roots);
            sources.push(PythonSource {
                relative: relative.clone(),
                text,
                syntax,
                package_marker,
                row: PythonCatalogRow {
                    path: relative.to_string_lossy().into_owned(),
                    module,
                    imports: collector.imports.into_iter().collect(),
                    import_closure: Vec::new(),
                    resource_references,
                },
                required_modules: collector.required_modules,
            });
        }
        sources.sort_by(|left, right| left.module().cmp(right.module()));
        let project_roots = validate_import_closure(&mut sources, &mut errors);
        if sources.is_empty() {
            errors.push("tracked Python source universe is empty".to_owned());
        }
        if errors.is_empty() {
            let (dependencies, sources) = sources
                .into_iter()
                .partition(|source| dependency_paths.contains(source.relative()));
            Ok(Self {
                dependencies,
                sources,
                project_roots,
            })
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }
}

struct ResourceCollector {
    references: BTreeSet<String>,
    candidate_roots: BTreeSet<String>,
}

impl ResourceCollector {
    fn collect(syntax: &ast::Suite, candidate_roots: &BTreeSet<String>) -> Vec<String> {
        let mut collector = Self {
            references: BTreeSet::new(),
            candidate_roots: candidate_roots.clone(),
        };
        for statement in syntax.clone() {
            collector.visit_stmt(statement);
        }
        collector.references.into_iter().collect()
    }
}

impl Visitor for ResourceCollector {
    fn visit_expr_constant(&mut self, node: ast::ExprConstant) {
        if let Constant::Str(value) = node.value {
            let value = value.to_string();
            let path = Path::new(&value);
            let root = path
                .components()
                .next()
                .map(|component| component.as_os_str().to_string_lossy().into_owned());
            if !path.is_absolute()
                && path.extension().is_some()
                && root.is_some_and(|root| self.candidate_roots.contains(&root))
            {
                self.references.insert(value);
            }
        }
    }
}

fn module_identity(path: &Path) -> String {
    let mut components = path
        .with_extension("")
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if components.last().is_some_and(|name| name == "__init__") {
        components.pop();
    }
    components.join(".")
}

struct ImportCollector {
    package: Vec<String>,
    imports: BTreeSet<String>,
    required_modules: BTreeSet<String>,
}
impl ImportCollector {
    fn new(module: &str, path: &Path) -> Self {
        let mut package = module.split('.').map(str::to_owned).collect::<Vec<_>>();
        if path.file_name().and_then(|name| name.to_str()) != Some("__init__.py") {
            package.pop();
        }
        Self {
            package,
            imports: BTreeSet::new(),
            required_modules: BTreeSet::new(),
        }
    }
}

pub(crate) fn canonical_import_from_prefix(
    module: &str,
    is_package_marker: bool,
    node: &ast::StmtImportFrom,
) -> Vec<String> {
    let mut package = module.split('.').map(str::to_owned).collect::<Vec<_>>();
    if !is_package_marker {
        package.pop();
    }
    let level = node.level.map_or(0, |level| level.to_usize());
    let retained = package.len().saturating_sub(level.saturating_sub(1));
    let mut prefix = if level == 0 {
        Vec::new()
    } else {
        package[..retained].to_vec()
    };
    if let Some(imported) = &node.module {
        prefix.extend(imported.as_str().split('.').map(str::to_owned));
    }
    prefix
}

impl Visitor for ImportCollector {
    fn visit_stmt_import(&mut self, node: ast::StmtImport) {
        for alias in node.names {
            let module = alias.name.to_string();
            self.imports.insert(module.clone());
            self.required_modules.insert(module);
        }
    }
    fn visit_stmt_import_from(&mut self, node: ast::StmtImportFrom) {
        let module = self.package.join(".");
        let prefix = canonical_import_from_prefix(&module, true, &node);
        if !prefix.is_empty() {
            let module = prefix.join(".");
            self.imports.insert(module.clone());
            self.required_modules.insert(module);
        }
        for alias in node.names {
            if alias.name.as_str() != "*" {
                let mut candidate = prefix.clone();
                candidate.push(alias.name.to_string());
                self.imports.insert(candidate.join("."));
            }
        }
    }
}

fn validate_import_closure(
    sources: &mut [PythonSource],
    errors: &mut Vec<String>,
) -> BTreeSet<String> {
    let modules = sources
        .iter()
        .map(|source| source.row.module.clone())
        .collect::<BTreeSet<_>>();
    let project_roots = modules
        .iter()
        .filter_map(|module| module.split('.').next().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    for source in sources.iter() {
        for required in &source.required_modules {
            let root = required.split('.').next().unwrap_or_default();
            if (project_roots.contains(root) || root == VERIFIED_TOOLING_PATH)
                && !modules.contains(required)
            {
                errors.push(format!(
                    "{}: internal import target {required} is not a tracked module",
                    source.row.path
                ));
            }
        }
    }
    let graph = sources
        .iter()
        .map(|source| {
            let edges = source
                .row
                .imports
                .iter()
                .flat_map(|imported| {
                    // Python executes every regular parent package on import.
                    imported
                        .match_indices('.')
                        .map(|(end, _)| &imported[..end])
                        .chain(std::iter::once(imported.as_str()))
                })
                .filter(|imported| modules.contains(*imported))
                .map(str::to_owned)
                .collect::<BTreeSet<_>>();
            (source.row.module.clone(), edges)
        })
        .collect::<BTreeMap<_, _>>();
    for source in sources {
        source.row.import_closure = transitive_import_closure(&source.row.module, &graph);
    }
    project_roots
}

fn transitive_import_closure(
    entrypoint: &str,
    graph: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let mut pending = VecDeque::from([entrypoint.to_owned()]);
    let mut visited = BTreeSet::new();
    while let Some(module) = pending.pop_front() {
        if !visited.insert(module.clone()) {
            continue;
        }
        if let Some(imports) = graph.get(&module) {
            pending.extend(imports.iter().cloned());
        }
    }
    visited.remove(entrypoint);
    visited.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::{
        ImportCollector, PythonCatalogRow, PythonSource, module_identity, validate_import_closure,
    };
    use rustpython_ast::Visitor;
    use rustpython_parser::{Parse, ast};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    #[test]
    fn renamed_deep_python_module_imports_are_structural() {
        let syntax = ast::Suite::parse(
            "def nested():\n    from ..shared.deep import RenamedThing\n",
            "pkg/deep/renamed.py",
        )
        .expect("fixture parses");
        let mut collector =
            ImportCollector::new("pkg.deep.renamed", Path::new("pkg/deep/renamed.py"));
        for statement in syntax {
            collector.visit_stmt(statement);
        }
        assert!(collector.imports.contains("pkg.shared.deep"));
        assert!(collector.imports.contains("pkg.shared.deep.RenamedThing"));
    }

    #[test]
    fn pyi_and_package_modules_have_canonical_identities() {
        assert_eq!(
            module_identity(Path::new("deep/types/value.pyi")),
            "deep.types.value"
        );
        assert_eq!(
            module_identity(Path::new("deep/types/__init__.py")),
            "deep.types"
        );
    }

    #[test]
    fn renamed_deep_missing_internal_import_is_not_shortened_to_a_parent() {
        let source = |module: &str, required_modules: BTreeSet<String>| PythonSource {
            relative: PathBuf::from(format!("{}.py", module.replace('.', "/"))),
            text: String::new(),
            syntax: Vec::new(),
            package_marker: false,
            row: PythonCatalogRow {
                path: format!("{}.py", module.replace('.', "/")),
                module: module.to_owned(),
                imports: required_modules.iter().cloned().collect(),
                import_closure: Vec::new(),
                resource_references: Vec::new(),
            },
            required_modules,
        };
        let mut sources = vec![
            source("pkg", BTreeSet::new()),
            source(
                "pkg.consumer",
                BTreeSet::from(["pkg.missing.renamed".to_owned()]),
            ),
        ];
        let mut errors = Vec::new();
        validate_import_closure(&mut sources, &mut errors);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("pkg.missing.renamed"));
        let mut consumer = [source(
            "nested.consumer",
            BTreeSet::from(["verified_tooling.deep.adapter".to_owned()]),
        )];
        errors.clear();
        validate_import_closure(&mut consumer, &mut errors);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("verified_tooling.deep.adapter"));
        let [consumer] = consumer;
        let mut complete = vec![
            consumer,
            source("verified_tooling.deep", BTreeSet::new()),
            source("verified_tooling.deep.adapter", BTreeSet::new()),
        ];
        errors.clear();
        validate_import_closure(&mut complete, &mut errors);
        assert!(errors.is_empty());
        assert_eq!(
            complete[0].import_closure(),
            ["verified_tooling.deep", "verified_tooling.deep.adapter"]
        );
    }
}
