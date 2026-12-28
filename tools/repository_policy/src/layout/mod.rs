use crate::{RustSemanticIndex, RustSource};
use proc_macro2::Span;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Applies repository layout and import rules to an already parsed index.
#[must_use]
pub fn evaluate(index: &RustSemanticIndex, config: LayoutConfig) -> RepositoryPolicyReport {
    RepositoryPolicyReport::evaluate(index, config)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutConfig {
    pub maximum_directory_depth: usize,
    pub maximum_direct_files: usize,
    pub maximum_child_directories: usize,
    pub maximum_file_lines: usize,
    pub maximum_function_lines: usize,
    pub minimum_non_facade_code_lines: usize,
    pub maximum_inline_crate_segments: usize,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            maximum_directory_depth: 2,
            maximum_direct_files: 24,
            maximum_child_directories: 12,
            maximum_file_lines: 1_000,
            maximum_function_lines: 300,
            minimum_non_facade_code_lines: 40,
            // Bodies and signatures may use only `crate::item`; domain-qualified
            // symbols must become exact module-level imports.
            maximum_inline_crate_segments: 2,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PolicyViolation {
    pub path: PathBuf,
    pub line: usize,
    pub rule: &'static str,
    pub detail: String,
}

impl PolicyViolation {
    pub(crate) fn new(
        path: &Path,
        line: usize,
        rule: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            path: path.to_path_buf(),
            line,
            rule,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{} [{}] {}",
            self.path.display(),
            self.line,
            self.rule,
            self.detail
        )
    }
}

#[derive(Debug)]
pub struct RepositoryPolicyReport {
    violations: Vec<PolicyViolation>,
    macro_expansions: Vec<MacroExpansionRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacroExpansionRecord {
    pub source: PathBuf,
    pub line: usize,
    pub macro_identity: String,
    pub generated_signatures: Vec<String>,
}

impl RepositoryPolicyReport {
    #[must_use]
    pub fn evaluate(index: &RustSemanticIndex, config: LayoutConfig) -> Self {
        let mut violations = Vec::new();
        let macro_expansions = index_macro_expansions(index, &mut violations);
        let mut direct_files = BTreeMap::<PathBuf, usize>::new();
        let mut child_directories = BTreeMap::<PathBuf, BTreeSet<PathBuf>>::new();

        for source in index.sources() {
            *direct_files
                .entry(
                    source
                        .relative()
                        .parent()
                        .unwrap_or(Path::new(""))
                        .to_path_buf(),
                )
                .or_insert(0) += 1;
            collect_child_directories(index.root(), source, &mut child_directories);
            evaluate_source(source, config, &mut violations);
        }
        for (directory, count) in direct_files {
            if count > config.maximum_direct_files {
                violations.push(PolicyViolation::new(
                    &directory,
                    1,
                    "layout-direct-file-fanout",
                    format!(
                        "directory has {count} direct Rust files; maximum is {}",
                        config.maximum_direct_files
                    ),
                ));
            }
        }
        for (directory, children) in child_directories {
            if children.len() > config.maximum_child_directories {
                violations.push(PolicyViolation::new(
                    &directory,
                    1,
                    "layout-child-directory-fanout",
                    format!(
                        "directory has {} source-bearing child directories; maximum is {}",
                        children.len(),
                        config.maximum_child_directories
                    ),
                ));
            }
        }
        violations.sort();
        violations.dedup();
        Self {
            violations,
            macro_expansions,
        }
    }

    #[must_use]
    pub fn violations(&self) -> &[PolicyViolation] {
        &self.violations
    }

    #[must_use]
    pub fn macro_expansions(&self) -> &[MacroExpansionRecord] {
        &self.macro_expansions
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn assert_clean(&self) {
        assert!(
            self.is_clean(),
            "repository policy violations:\n{}",
            self.violations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

fn collect_child_directories(
    repository_root: &Path,
    source: &RustSource,
    output: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
) {
    if let Ok(relative_to_root) = source.absolute().strip_prefix(source.source_root()) {
        let directories = relative_to_root
            .parent()
            .unwrap_or(Path::new(""))
            .components()
            .map(|component| component.as_os_str().to_owned())
            .collect::<Vec<_>>();
        let root_relative = source
            .source_root()
            .strip_prefix(repository_root)
            .unwrap_or(source.source_root());
        let mut current = root_relative.to_path_buf();
        for directory in directories {
            let child = current.join(&directory);
            output.entry(current).or_default().insert(child.clone());
            current = child;
        }
    }
}

#[derive(Clone)]
struct MacroInvocation {
    source: PathBuf,
    line: usize,
    name: String,
    input: proc_macro2::TokenStream,
}

#[derive(Default)]
struct MacroSurfaceCollector {
    function_depth: usize,
    definitions: Vec<(String, proc_macro2::TokenStream)>,
    invocations: Vec<(usize, String, proc_macro2::TokenStream)>,
}

impl Visit<'_> for MacroSurfaceCollector {
    fn visit_item_macro(&mut self, item: &syn::ItemMacro) {
        if self.function_depth > 0 {
            return;
        }
        if let Some(identity) = &item.ident {
            if item.mac.path.is_ident("macro_rules") {
                self.definitions
                    .push((identity.to_string(), item.mac.tokens.clone()));
            }
        } else if let Some(identity) = item.mac.path.segments.last() {
            self.invocations.push((
                item.span().start().line,
                identity.ident.to_string(),
                item.mac.tokens.clone(),
            ));
        }
        syn::visit::visit_item_macro(self, item);
    }

    fn visit_item_fn(&mut self, item: &syn::ItemFn) {
        self.function_depth += 1;
        syn::visit::visit_item_fn(self, item);
        self.function_depth -= 1;
    }

    fn visit_impl_item_fn(&mut self, item: &syn::ImplItemFn) {
        self.function_depth += 1;
        syn::visit::visit_impl_item_fn(self, item);
        self.function_depth -= 1;
    }

    fn visit_trait_item_fn(&mut self, item: &syn::TraitItemFn) {
        self.function_depth += 1;
        syn::visit::visit_trait_item_fn(self, item);
        self.function_depth -= 1;
    }
}

fn index_macro_expansions(
    index: &RustSemanticIndex,
    violations: &mut Vec<PolicyViolation>,
) -> Vec<MacroExpansionRecord> {
    let mut definitions = BTreeMap::<(PathBuf, String), Vec<proc_macro2::TokenStream>>::new();
    let mut invocations = Vec::new();
    for source in index.sources() {
        let mut collector = MacroSurfaceCollector::default();
        collector.visit_file(source.syntax());
        for (name, template) in collector.definitions {
            definitions
                .entry((source.relative().to_path_buf(), name))
                .or_default()
                .push(template);
        }
        invocations.extend(
            collector
                .invocations
                .into_iter()
                .map(|(line, name, input)| MacroInvocation {
                    source: source.relative().to_path_buf(),
                    line,
                    name,
                    input,
                }),
        );
    }
    invocations
        .into_iter()
        .filter_map(|invocation| {
            let definition_key = (invocation.source.clone(), invocation.name.clone());
            let Some(templates) = definitions.get(&definition_key) else {
                return match external_macro_item_signatures(&invocation.name, invocation.input) {
                    ExternalMacroExpansion::Items(generated_signatures) => {
                        Some(MacroExpansionRecord {
                            source: invocation.source,
                            line: invocation.line,
                            macro_identity: format!("external::{}", invocation.name),
                            generated_signatures,
                        })
                    }
                    ExternalMacroExpansion::NonItemBuiltin => None,
                    ExternalMacroExpansion::Unproven => {
                        violations.push(PolicyViolation::new(
                            &invocation.source,
                            invocation.line,
                            "semantic-item-macro-expansion",
                            format!(
                                "external item-position macro {} has no structural expansion adapter",
                                invocation.name
                            ),
                        ));
                        None
                    }
                };
            };
            let mut signatures = templates
                .iter()
                .flat_map(|template| macro_template_item_signatures(template.clone()))
                .collect::<BTreeSet<_>>();
            signatures.extend(macro_template_item_signatures(invocation.input.clone()));
            if signatures.is_empty() {
                violations.push(PolicyViolation::new(
                    &invocation.source,
                    invocation.line,
                    "semantic-item-macro-expansion",
                    format!(
                        "local macro_rules {} from {} has no structurally indexed item signature",
                        invocation.name,
                        invocation.source.display()
                    ),
                ));
                return None;
            }
            Some(MacroExpansionRecord {
                source: invocation.source,
                line: invocation.line,
                macro_identity: format!("{}::{}", definition_key.0.display(), invocation.name),
                generated_signatures: signatures.into_iter().collect(),
            })
        })
        .collect()
}

enum ExternalMacroExpansion {
    Items(Vec<String>),
    NonItemBuiltin,
    Unproven,
}

fn external_macro_item_signatures(
    name: &str,
    input: proc_macro2::TokenStream,
) -> ExternalMacroExpansion {
    match name {
        // This builtin deliberately emits a diagnostic, never an item. Treating it
        // as an expansion would invent an item identity from its message tokens.
        "compile_error" => ExternalMacroExpansion::NonItemBuiltin,
        // The standard and Loom protocols accept a sequence of ordinary `static`
        // declarations and emit a thread-local wrapper with the same declared
        // names. The declaration signatures are therefore the structural output.
        "thread_local" => {
            let signatures = macro_template_item_signatures(input)
                .into_iter()
                .filter(|signature| signature.starts_with("static "))
                .collect::<Vec<_>>();
            if signatures.is_empty() {
                ExternalMacroExpansion::Unproven
            } else {
                ExternalMacroExpansion::Items(signatures)
            }
        }
        // Criterion documents these two item protocols: `criterion_group!`
        // declares the named benchmark-group function and `criterion_main!`
        // declares the benchmark binary's `main` function.
        "criterion_group" => first_macro_identifier(input)
            .map(|identity| ExternalMacroExpansion::Items(vec![format!("fn {identity}")]))
            .unwrap_or(ExternalMacroExpansion::Unproven),
        "criterion_main" => {
            if first_macro_identifier(input).is_some() {
                ExternalMacroExpansion::Items(vec!["fn main".to_string()])
            } else {
                ExternalMacroExpansion::Unproven
            }
        }
        _ => ExternalMacroExpansion::Unproven,
    }
}

fn first_macro_identifier(input: proc_macro2::TokenStream) -> Option<String> {
    input.into_iter().find_map(|token| match token {
        proc_macro2::TokenTree::Ident(identity) => Some(identity.to_string()),
        _ => None,
    })
}

fn macro_template_item_signatures(tokens: proc_macro2::TokenStream) -> Vec<String> {
    let mut pending = vec![tokens];
    let mut signatures = BTreeSet::new();
    while let Some(tokens) = pending.pop() {
        let trees = tokens.into_iter().collect::<Vec<_>>();
        for (index, token) in trees.iter().enumerate() {
            if let proc_macro2::TokenTree::Group(group) = token {
                pending.push(group.stream());
            }
            let proc_macro2::TokenTree::Ident(keyword) = token else {
                continue;
            };
            if matches!(
                keyword.to_string().as_str(),
                "const" | "enum" | "fn" | "impl" | "static" | "struct" | "trait" | "type" | "union"
            ) {
                let tail = trees
                    .iter()
                    .skip(index)
                    .take(6)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                signatures.insert(tail);
            }
        }
    }
    signatures.into_iter().collect()
}

fn evaluate_source(
    source: &RustSource,
    config: LayoutConfig,
    violations: &mut Vec<PolicyViolation>,
) {
    for (line, alias, detail) in redundant_import_aliases(source.syntax()) {
        violations.push(PolicyViolation::new(
            source.relative(),
            line,
            "imports-no-redundant-alias",
            format!("import alias {alias} is prohibited: {detail}"),
        ));
    }
    let relative_to_root = source
        .absolute()
        .strip_prefix(source.source_root())
        .unwrap_or(source.absolute());
    let depth = relative_to_root
        .parent()
        .unwrap_or(Path::new(""))
        .components()
        .count();
    if depth > config.maximum_directory_depth {
        violations.push(PolicyViolation::new(
            source.relative(),
            1,
            "layout-directory-depth",
            format!(
                "module-directory depth is {depth}; maximum is {}",
                config.maximum_directory_depth
            ),
        ));
    }
    let file_lines = physical_lines(source.text());
    if file_lines > config.maximum_file_lines {
        violations.push(PolicyViolation::new(
            source.relative(),
            1,
            "layout-file-lines",
            format!(
                "file has {file_lines} physical lines; maximum is {}",
                config.maximum_file_lines
            ),
        ));
    }
    let code_lines = substantive_lines(source.text());
    if !is_structural_facade(source) && code_lines < config.minimum_non_facade_code_lines {
        violations.push(PolicyViolation::new(
            source.relative(),
            1,
            "layout-tiny-fragment",
            format!(
                "non-facade file has {code_lines} substantive lines; minimum is {}",
                config.minimum_non_facade_code_lines
            ),
        ));
    }
    let mut visitor = SourcePolicyVisitor {
        source,
        config,
        function_depth: 0,
        violations,
    };
    visitor.visit_file(source.syntax());
}

struct SourcePolicyVisitor<'a> {
    source: &'a RustSource,
    config: LayoutConfig,
    function_depth: usize,
    violations: &'a mut Vec<PolicyViolation>,
}

impl SourcePolicyVisitor<'_> {
    fn check_function(&mut self, name: &syn::Ident, span: Span) {
        let lines = span_lines(span);
        if lines > self.config.maximum_function_lines {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                span.start().line,
                "layout-function-lines",
                format!(
                    "function {name} has {lines} physical lines; maximum is {}",
                    self.config.maximum_function_lines
                ),
            ));
        }
    }
}

impl<'ast> Visit<'ast> for SourcePolicyVisitor<'_> {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.check_function(&item.sig.ident, item.span());
        self.function_depth += 1;
        syn::visit::visit_item_fn(self, item);
        self.function_depth -= 1;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.check_function(&item.sig.ident, item.span());
        self.function_depth += 1;
        syn::visit::visit_impl_item_fn(self, item);
        self.function_depth -= 1;
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if item.default.is_some() {
            self.check_function(&item.sig.ident, item.span());
        }
        syn::visit::visit_trait_item_fn(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if self.function_depth > 0 {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                item.span().start().line,
                "imports-module-scope",
                "function-local imports are prohibited",
            ));
        }
        if use_tree_has_glob(&item.tree) {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                item.span().start().line,
                "imports-no-glob",
                "glob imports are prohibited",
            ));
        }
        for alias in generated_import_aliases(&item.tree) {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                item.span().start().line,
                "imports-no-generated-alias",
                format!("generated/hash-suffixed import alias {alias} is prohibited"),
            ));
        }
        for path in use_tree_paths(&item.tree) {
            self.check_super_path(&path, item.span());
        }
        // Do not visit paths inside imports: exact module-level imports are the
        // approved replacement for qualified project paths in item bodies.
    }

    fn visit_visibility(&mut self, _visibility: &'ast syn::Visibility) {
        // Restricted visibility names a module boundary rather than a project
        // symbol consumed by a body, signature, field, pattern, or impl header.
        // Rust requires this path to start with `crate`, `self`, or `super`, so
        // replacing it with an imported alias would be invalid syntax.
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let rendered = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        self.check_super_path(&rendered, path.span());
        let is_crate_path = path
            .segments
            .first()
            .is_some_and(|segment| segment.ident == "crate");
        if is_crate_path && path.segments.len() > self.config.maximum_inline_crate_segments {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                path.span().start().line,
                "imports-no-long-inline-crate-path",
                format!(
                    "inline project path has {} segments; import it at module scope",
                    path.segments.len()
                ),
            ));
        }
        syn::visit::visit_path(self, path);
    }
}

impl SourcePolicyVisitor<'_> {
    fn check_super_path(&mut self, path: &[String], span: Span) {
        if path.first().is_none_or(|segment| segment != "super") {
            return;
        }
        if path.get(1).is_some_and(|segment| segment == "super") {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                span.start().line,
                "imports-no-ancestor-climb",
                "super::super ancestor climbs are prohibited",
            ));
        } else if path.len() > 2 {
            self.violations.push(PolicyViolation::new(
                self.source.relative(),
                span.start().line,
                "imports-super-immediate-only",
                "super paths may name only one immediate-parent private item",
            ));
        }
    }
}

fn use_tree_has_glob(tree: &syn::UseTree) -> bool {
    let mut pending = vec![tree];
    while let Some(current) = pending.pop() {
        match current {
            syn::UseTree::Glob(_) => return true,
            syn::UseTree::Path(path) => pending.push(&path.tree),
            syn::UseTree::Group(group) => pending.extend(group.items.iter()),
            syn::UseTree::Name(_) | syn::UseTree::Rename(_) => {}
        }
    }
    false
}

fn generated_import_aliases(tree: &syn::UseTree) -> Vec<String> {
    let mut pending = vec![tree];
    let mut aliases = Vec::new();
    while let Some(current) = pending.pop() {
        match current {
            syn::UseTree::Rename(rename) => {
                let alias = rename.rename.to_string();
                if alias.rsplit_once("Import").is_some_and(|(_, suffix)| {
                    suffix.len() == 8 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) || malformed_concatenated_alias(&rename.ident.to_string(), &alias)
                {
                    aliases.push(alias);
                }
            }
            syn::UseTree::Path(path) => pending.push(&path.tree),
            syn::UseTree::Group(group) => pending.extend(group.items.iter()),
            syn::UseTree::Glob(_) | syn::UseTree::Name(_) => {}
        }
    }
    aliases
}

fn malformed_concatenated_alias(leaf: &str, alias: &str) -> bool {
    alias.strip_suffix(leaf).is_some_and(|prefix| {
        !prefix.is_empty()
            && !prefix.ends_with('_')
            && (leaf.starts_with(prefix)
                || prefix
                    .chars()
                    .last()
                    .zip(leaf.chars().next())
                    .is_some_and(|(left, right)| left.is_lowercase() && right.is_lowercase()))
    })
}

fn redundant_import_aliases(syntax: &syn::File) -> Vec<(usize, String, String)> {
    let mut output = Vec::new();
    let mut pending = vec![syntax.items.as_slice()];
    while let Some(items) = pending.pop() {
        let mut imported_leaves = BTreeMap::<String, usize>::new();
        let mut aliases = Vec::<(usize, String, String)>::new();
        let mut local_items = BTreeSet::new();
        for item in items {
            if let syn::Item::Use(item_use) = item {
                collect_import_bindings(
                    &item_use.tree,
                    item_use.span().start().line,
                    &mut aliases,
                    &mut imported_leaves,
                );
            }
            if let Some(identity) = item_identity(item) {
                local_items.insert(identity);
            }
        }
        for (line, leaf, alias) in aliases {
            if alias == "_" {
                continue;
            }
            if alias == leaf {
                output.push((line, alias, "alias repeats the imported leaf".to_string()));
            } else if imported_leaves.get(&leaf).copied().unwrap_or_default() < 2
                && !local_items.contains(&leaf)
            {
                output.push((
                    line,
                    alias,
                    format!("{leaf} has no same-scope collision requiring an alias"),
                ));
            }
        }
        for item in items {
            if let syn::Item::Mod(syn::ItemMod {
                content: Some((_, nested)),
                ..
            }) = item
            {
                pending.push(nested);
            }
        }
    }
    output
}

fn collect_import_bindings(
    tree: &syn::UseTree,
    line: usize,
    aliases: &mut Vec<(usize, String, String)>,
    imported_leaves: &mut BTreeMap<String, usize>,
) {
    let mut pending = vec![tree];
    while let Some(tree) = pending.pop() {
        match tree {
            syn::UseTree::Path(path) => {
                pending.push(&path.tree);
            }
            syn::UseTree::Name(name) => {
                *imported_leaves.entry(name.ident.to_string()).or_default() += 1;
            }
            syn::UseTree::Rename(rename) => {
                let leaf = rename.ident.to_string();
                *imported_leaves.entry(leaf.clone()).or_default() += 1;
                aliases.push((line, leaf, rename.rename.to_string()));
            }
            syn::UseTree::Group(group) => {
                pending.extend(group.items.iter());
            }
            syn::UseTree::Glob(_) => {}
        }
    }
}

fn item_identity(item: &syn::Item) -> Option<String> {
    match item {
        syn::Item::Const(item) => Some(item.ident.to_string()),
        syn::Item::Enum(item) => Some(item.ident.to_string()),
        syn::Item::ExternCrate(item) => Some(item.ident.to_string()),
        syn::Item::Fn(item) => Some(item.sig.ident.to_string()),
        syn::Item::Macro(item) => item.ident.as_ref().map(ToString::to_string),
        syn::Item::Mod(item) => Some(item.ident.to_string()),
        syn::Item::Static(item) => Some(item.ident.to_string()),
        syn::Item::Struct(item) => Some(item.ident.to_string()),
        syn::Item::Trait(item) => Some(item.ident.to_string()),
        syn::Item::TraitAlias(item) => Some(item.ident.to_string()),
        syn::Item::Type(item) => Some(item.ident.to_string()),
        syn::Item::Union(item) => Some(item.ident.to_string()),
        _ => None,
    }
}

fn use_tree_paths(tree: &syn::UseTree) -> Vec<Vec<String>> {
    let mut paths = Vec::new();
    let mut pending = vec![(tree, Vec::<String>::new())];
    while let Some((tree, mut prefix)) = pending.pop() {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                pending.push((&path.tree, prefix));
            }
            syn::UseTree::Name(name) => {
                prefix.push(name.ident.to_string());
                paths.push(prefix);
            }
            syn::UseTree::Rename(rename) => {
                prefix.push(rename.ident.to_string());
                paths.push(prefix);
            }
            syn::UseTree::Glob(_) => paths.push(prefix),
            syn::UseTree::Group(group) => {
                pending.extend(group.items.iter().map(|item| (item, prefix.clone())));
            }
        }
    }
    paths
}

fn is_structural_facade(source: &RustSource) -> bool {
    let name = source.relative().file_name().and_then(|name| name.to_str());
    if matches!(name, Some("lib.rs" | "main.rs" | "mod.rs" | "build.rs")) {
        return true;
    }
    source.syntax().items.iter().all(|item| {
        matches!(
            item,
            syn::Item::Use(_)
                | syn::Item::ExternCrate(_)
                | syn::Item::Type(_)
                | syn::Item::Mod(syn::ItemMod { content: None, .. })
        )
    })
}

fn substantive_lines(source: &str) -> usize {
    source
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty()
                && !line.starts_with("//")
                && !line.starts_with("/*")
                && !line.starts_with('*')
                && line != "*/"
        })
        .count()
}

fn physical_lines(source: &str) -> usize {
    if source.is_empty() {
        0
    } else {
        source.lines().count()
    }
}

fn span_lines(span: Span) -> usize {
    span.end()
        .line
        .saturating_sub(span.start().line)
        .saturating_add(1)
}

#[cfg(test)]
mod tests;
