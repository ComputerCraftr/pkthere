//! Canonical Python callable resolution for generated local-runner ownership.
//!
//! This module proves exact callable identities. It deliberately does not map
//! phase labels to behavior, emit candidate-plan rows, or treat a possible call
//! as guaranteed execution.

use crate::python_function_logic::callable_local_bindings;
use crate::python_semantics::canonical_import_from_prefix;
use crate::{PythonSemanticIndex, PythonSource};
use rustpython_ast::{Expr, Stmt, Visitor};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod body_analysis;
#[cfg(test)]
mod tests;

use body_analysis::BodyAnalyzer;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PythonCallableIdentity {
    module: String,
    scope: Vec<String>,
}

impl PythonCallableIdentity {
    #[must_use]
    pub fn new(
        module: impl Into<String>,
        scope: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            module: module.into(),
            scope: scope.into_iter().map(Into::into).collect(),
        }
    }

    #[must_use]
    pub fn module(&self) -> &str {
        &self.module
    }

    #[must_use]
    pub fn scope(&self) -> &[String] {
        &self.scope
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonPlannedCallGraph {
    entry: PythonCallableIdentity,
    reachable: BTreeSet<PythonCallableIdentity>,
    edges: BTreeMap<PythonCallableIdentity, BTreeSet<PythonCallableIdentity>>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PythonPlannedOperationV1 {
    ordinal: usize,
    operation_id: String,
    callable: PythonCallableIdentity,
}

impl PythonPlannedOperationV1 {
    #[must_use]
    pub fn ordinal(&self) -> usize {
        self.ordinal
    }

    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    #[must_use]
    pub fn callable(&self) -> &PythonCallableIdentity {
        &self.callable
    }
}

impl PythonPlannedCallGraph {
    #[must_use]
    pub fn entry(&self) -> &PythonCallableIdentity {
        &self.entry
    }

    #[must_use]
    pub fn reachable(&self) -> &BTreeSet<PythonCallableIdentity> {
        &self.reachable
    }

    #[must_use]
    pub fn edges(&self) -> &BTreeMap<PythonCallableIdentity, BTreeSet<PythonCallableIdentity>> {
        &self.edges
    }
}

#[derive(Clone)]
struct CallableDefinition {
    identity: PythonCallableIdentity,
    owner_class: Option<ClassIdentity>,
    parameters: Vec<String>,
    lexical_locals: Vec<String>,
    unsupported_scope_declarations: BTreeSet<String>,
    body: Vec<Stmt>,
    is_async: bool,
    decorated: bool,
}

struct CallableDeclaration<'a> {
    name: String,
    arguments: &'a rustpython_ast::Arguments,
    body: &'a [Stmt],
    is_async: bool,
    decorated: bool,
}

impl<'a> CallableDeclaration<'a> {
    fn synchronous(node: &'a rustpython_ast::StmtFunctionDef) -> Self {
        Self {
            name: node.name.to_string(),
            arguments: &node.args,
            body: &node.body,
            is_async: false,
            decorated: !node.decorator_list.is_empty(),
        }
    }

    fn asynchronous(node: &'a rustpython_ast::StmtAsyncFunctionDef) -> Self {
        Self {
            name: node.name.to_string(),
            arguments: &node.args,
            body: &node.body,
            is_async: true,
            decorated: !node.decorator_list.is_empty(),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ClassIdentity {
    module: String,
    scope: Vec<String>,
}

#[derive(Clone)]
struct ClassDefinition {
    identity: ClassIdentity,
    bases: Vec<Vec<String>>,
    instance_attributes: BTreeSet<String>,
    has_runtime_replacement: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum BoundValue {
    Callable(PythonCallableIdentity),
    Class(ClassIdentity),
    Instance(ClassIdentity),
    Module(Vec<String>),
    Lambda(Expr),
    Sequence(Vec<BoundValue>),
    Tuple(Vec<BoundValue>),
    String(String),
    CallResult(PythonCallableIdentity),
    UnsupportedInternal(String),
    Unknown,
}

struct Resolver {
    callables: BTreeMap<PythonCallableIdentity, CallableDefinition>,
    classes: BTreeMap<ClassIdentity, ClassDefinition>,
    module_bindings: BTreeMap<(String, String), ModuleBinding>,
    static_cli_choices: BTreeSet<Vec<String>>,
    static_cli_choice_candidates: Vec<(String, String, Expr)>,
    modules: BTreeSet<String>,
    errors: Vec<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum ModuleBinding {
    Path(Vec<String>),
    Shadowed,
}

impl PythonSemanticIndex {
    /// Discover callable scheduling on the entry's clean fallthrough path.
    ///
    /// This is not proof that any callable executed: exceptions and other
    /// terminals can stop the runner. Only a separately validated execution
    /// receipt can establish behavior.
    pub fn planned_callable_closure(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<PythonPlannedCallGraph, Vec<String>> {
        Resolver::from_index(self).closure(entry)
    }

    /// Discover exact direct scheduling sites while preserving multiplicity.
    /// The result is an expected-owner input, never an execution outcome.
    pub fn planned_direct_calls(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<Vec<PythonCallableIdentity>, Vec<String>> {
        Resolver::from_index(self).direct_calls(entry)
    }

    /// Discover the exact finite `(identity, callable)` operations consumed by
    /// a runner entry. These rows describe scheduling only; execution still
    /// requires a separately validated receipt.
    pub fn planned_operations(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<Vec<PythonPlannedOperationV1>, Vec<String>> {
        Resolver::from_index(self).operations(entry)
    }

    /// Resolve the unique callable invoked by an exact literal CLI dispatch
    /// arm. The dispatch location is discovered across the semantic index;
    /// callers provide no source, class, or method inventory.
    pub fn literal_dispatch_target(
        &self,
        entry: &PythonCallableIdentity,
        selector_attribute: &str,
        selector: &str,
    ) -> Result<PythonCallableIdentity, Vec<String>> {
        Resolver::from_index(self).literal_dispatch_target(entry, selector_attribute, selector)
    }
}

impl Resolver {
    fn from_index(index: &PythonSemanticIndex) -> Self {
        let modules = index
            .sources()
            .iter()
            .map(|source| source.module().to_owned())
            .collect::<BTreeSet<_>>();
        let mut resolver = Self {
            callables: BTreeMap::new(),
            classes: BTreeMap::new(),
            module_bindings: BTreeMap::new(),
            static_cli_choices: BTreeSet::new(),
            static_cli_choice_candidates: Vec::new(),
            modules,
            errors: Vec::new(),
        };
        for source in index.sources() {
            resolver.collect_module(source);
        }
        for (module, name, value) in std::mem::take(&mut resolver.static_cli_choice_candidates) {
            if resolver.is_static_cli_choices(&module, &value) {
                let mut identity = module.split('.').map(str::to_owned).collect::<Vec<_>>();
                identity.push(name);
                resolver.static_cli_choices.insert(identity);
            }
        }
        resolver
    }

    fn collect_module(&mut self, source: &PythonSource) {
        let module = source.module();
        for statement in source.syntax() {
            match statement {
                Stmt::Import(node) => {
                    for alias in &node.names {
                        let imported = alias
                            .name
                            .as_str()
                            .split('.')
                            .map(str::to_owned)
                            .collect::<Vec<_>>();
                        let local = alias.asname.as_ref().map_or_else(
                            || imported.first().cloned().unwrap_or_default(),
                            ToString::to_string,
                        );
                        let bound = if alias.asname.is_some() {
                            imported
                        } else {
                            imported.into_iter().take(1).collect()
                        };
                        self.insert_module_binding(module, local, ModuleBinding::Path(bound));
                    }
                }
                Stmt::ImportFrom(node) => {
                    let prefix =
                        canonical_import_from_prefix(module, source.is_package_marker(), node);
                    for alias in &node.names {
                        if alias.name.as_str() == "*" {
                            continue;
                        }
                        let local = alias.asname.as_ref().unwrap_or(&alias.name).to_string();
                        let mut target = prefix.clone();
                        target.push(alias.name.to_string());
                        self.insert_module_binding(module, local, ModuleBinding::Path(target));
                    }
                }
                Stmt::FunctionDef(node) => {
                    self.collect_callable(
                        module,
                        Vec::new(),
                        CallableDeclaration::synchronous(node),
                        None,
                    );
                }
                Stmt::AsyncFunctionDef(node) => {
                    self.collect_callable(
                        module,
                        Vec::new(),
                        CallableDeclaration::asynchronous(node),
                        None,
                    );
                }
                Stmt::ClassDef(node) => self.collect_class(module, Vec::new(), node),
                Stmt::Assign(node) => {
                    for target in &node.targets {
                        if let Expr::Name(name) = target {
                            if node.targets.len() == 1 {
                                self.static_cli_choice_candidates.push((
                                    module.to_owned(),
                                    name.id.to_string(),
                                    node.value.as_ref().clone(),
                                ));
                            }
                            self.insert_module_binding(
                                module,
                                name.id.to_string(),
                                ModuleBinding::Shadowed,
                            );
                        }
                    }
                }
                Stmt::AnnAssign(node) => {
                    if let Expr::Name(name) = node.target.as_ref() {
                        if let Some(value) = node.value.as_deref() {
                            self.static_cli_choice_candidates.push((
                                module.to_owned(),
                                name.id.to_string(),
                                value.clone(),
                            ));
                        }
                        self.insert_module_binding(
                            module,
                            name.id.to_string(),
                            ModuleBinding::Shadowed,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn insert_module_binding(&mut self, module: &str, local: String, binding: ModuleBinding) {
        let key = (module.to_owned(), local);
        let conflicts_definition = self.callables.keys().any(|identity| {
            identity.module == key.0 && identity.scope.len() == 1 && identity.scope[0] == key.1
        }) || self.classes.keys().any(|identity| {
            identity.module == key.0 && identity.scope.len() == 1 && identity.scope[0] == key.1
        });
        if self.module_bindings.insert(key.clone(), binding).is_some() || conflicts_definition {
            self.errors.push(format!(
                "conflicting Python module binding {}.{}",
                key.0, key.1
            ));
        }
    }

    fn collect_class(
        &mut self,
        module: &str,
        parent_scope: Vec<String>,
        node: &rustpython_ast::StmtClassDef,
    ) {
        let mut class_scope = parent_scope;
        class_scope.push(node.name.to_string());
        let identity = ClassIdentity {
            module: module.to_owned(),
            scope: class_scope.clone(),
        };
        if self
            .module_bindings
            .contains_key(&(module.to_owned(), node.name.to_string()))
        {
            self.errors.push(format!(
                "conflicting Python module definition {module}.{}",
                node.name
            ));
        }
        let bases = node
            .bases
            .iter()
            .map(expression_path)
            .collect::<Option<Vec<_>>>();
        let unsupported_base = bases.is_none();
        let bases = bases.unwrap_or_default();
        let instance_attributes = node
            .body
            .iter()
            .filter_map(|statement| match statement {
                Stmt::FunctionDef(method) => Some((method.args.as_ref(), method.body.as_slice())),
                Stmt::AsyncFunctionDef(method) => {
                    Some((method.args.as_ref(), method.body.as_slice()))
                }
                _ => None,
            })
            .filter_map(|(arguments, body)| {
                argument_names(arguments)
                    .first()
                    .cloned()
                    .map(|receiver| (receiver, body))
            })
            .flat_map(|(receiver, body)| direct_instance_attributes(&receiver, body))
            .collect();
        if bases.iter().collect::<BTreeSet<_>>().len() != bases.len() {
            self.errors
                .push(format!("duplicate Python class base {identity:?}"));
        }
        if self
            .classes
            .insert(
                identity.clone(),
                ClassDefinition {
                    identity: identity.clone(),
                    bases,
                    instance_attributes,
                    has_runtime_replacement: unsupported_base
                        || !node.decorator_list.is_empty()
                        || node.keywords.iter().any(|keyword| {
                            keyword
                                .arg
                                .as_ref()
                                .is_some_and(|arg| arg.as_str() == "metaclass")
                        }),
                },
            )
            .is_some()
        {
            self.errors
                .push(format!("duplicate Python class definition {identity:?}"));
        }
        let mut class_members = BTreeSet::new();
        for statement in &node.body {
            match statement {
                Stmt::FunctionDef(method) => {
                    if !class_members.insert(method.name.to_string()) {
                        self.errors.push(format!(
                            "conflicting Python class member {identity:?}.{}",
                            method.name
                        ));
                    }
                    self.collect_callable(
                        module,
                        class_scope.clone(),
                        CallableDeclaration::synchronous(method),
                        Some(identity.clone()),
                    );
                }
                Stmt::AsyncFunctionDef(method) => {
                    if !class_members.insert(method.name.to_string()) {
                        self.errors.push(format!(
                            "conflicting Python class member {identity:?}.{}",
                            method.name
                        ));
                    }
                    self.collect_callable(
                        module,
                        class_scope.clone(),
                        CallableDeclaration::asynchronous(method),
                        Some(identity.clone()),
                    );
                }
                Stmt::ClassDef(nested) => self.collect_class(module, class_scope.clone(), nested),
                Stmt::Assign(assignment) => {
                    for target in &assignment.targets {
                        if let Expr::Name(name) = target
                            && !class_members.insert(name.id.to_string())
                        {
                            self.errors.push(format!(
                                "conflicting Python class member {identity:?}.{}",
                                name.id
                            ));
                        }
                    }
                }
                Stmt::AnnAssign(assignment) => {
                    if let Expr::Name(name) = assignment.target.as_ref()
                        && !class_members.insert(name.id.to_string())
                    {
                        self.errors.push(format!(
                            "conflicting Python class member {identity:?}.{}",
                            name.id
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_callable(
        &mut self,
        module: &str,
        mut scope: Vec<String>,
        declaration: CallableDeclaration<'_>,
        owner_class: Option<ClassIdentity>,
    ) {
        scope.push(declaration.name);
        let identity = PythonCallableIdentity::new(module, scope);
        if identity.scope.len() == 1
            && self
                .module_bindings
                .contains_key(&(module.to_owned(), identity.scope[0].clone()))
        {
            self.errors
                .push(format!("conflicting Python module definition {identity:?}"));
        }
        let lexical = callable_local_bindings(declaration.arguments, declaration.body);
        let definition = CallableDefinition {
            identity: identity.clone(),
            owner_class,
            parameters: argument_names(declaration.arguments),
            lexical_locals: lexical.names,
            unsupported_scope_declarations: lexical.unsupported_scope_declarations,
            body: declaration.body.to_vec(),
            is_async: declaration.is_async,
            decorated: declaration.decorated,
        };
        if self
            .callables
            .insert(identity.clone(), definition)
            .is_some()
        {
            self.errors
                .push(format!("duplicate Python callable definition {identity:?}"));
        }
    }

    fn closure(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<PythonPlannedCallGraph, Vec<String>> {
        if !self.callables.contains_key(entry) {
            return Err(vec![format!("unknown Python entry callable {entry:?}")]);
        }
        let mut errors = self.errors.clone();
        let mut edges = BTreeMap::new();
        let mut reachable = BTreeSet::new();
        let mut pending = VecDeque::from([entry.clone()]);
        while let Some(identity) = pending.pop_front() {
            if !reachable.insert(identity.clone()) {
                continue;
            }
            let definition = &self.callables[&identity];
            if definition.is_async || definition.decorated {
                errors.push(format!(
                    "Python callable has unsupported runtime transformation {identity:?}"
                ));
                continue;
            }
            if !definition.unsupported_scope_declarations.is_empty() {
                errors.push(format!(
                    "Python callable has unsupported global/nonlocal declarations {identity:?}: {:?}",
                    definition.unsupported_scope_declarations
                ));
            }
            let mut bindings = definition
                .lexical_locals
                .iter()
                .cloned()
                .map(|name| (name, BoundValue::Unknown))
                .collect::<BTreeMap<_, _>>();
            if let (Some(class), Some(receiver)) =
                (&definition.owner_class, definition.parameters.first())
            {
                bindings.insert(receiver.clone(), BoundValue::Instance(class.clone()));
            }
            let mut analyzer = BodyAnalyzer {
                resolver: self,
                definition,
                bindings,
                calls: Vec::new(),
                operations: Vec::new(),
                errors: Vec::new(),
            };
            analyzer.analyze_statements(&definition.body);
            errors.extend(analyzer.errors);
            pending.extend(analyzer.calls.iter().cloned());
            edges.insert(identity, analyzer.calls.into_iter().collect());
        }
        if errors.is_empty() {
            Ok(PythonPlannedCallGraph {
                entry: entry.clone(),
                reachable,
                edges,
            })
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }

    fn direct_calls(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<Vec<PythonCallableIdentity>, Vec<String>> {
        let Some(definition) = self.callables.get(entry) else {
            return Err(vec![format!("unknown Python entry callable {entry:?}")]);
        };
        let mut errors = self.errors.clone();
        if definition.is_async || definition.decorated {
            errors.push(format!(
                "Python callable has unsupported runtime transformation {entry:?}"
            ));
        }
        if !definition.unsupported_scope_declarations.is_empty() {
            errors.push(format!(
                "Python callable has unsupported global/nonlocal declarations {entry:?}: {:?}",
                definition.unsupported_scope_declarations
            ));
        }
        let mut bindings = definition
            .lexical_locals
            .iter()
            .cloned()
            .map(|name| (name, BoundValue::Unknown))
            .collect::<BTreeMap<_, _>>();
        if let (Some(class), Some(receiver)) =
            (&definition.owner_class, definition.parameters.first())
        {
            bindings.insert(receiver.clone(), BoundValue::Instance(class.clone()));
        }
        let mut analyzer = BodyAnalyzer {
            resolver: self,
            definition,
            bindings,
            calls: Vec::new(),
            operations: Vec::new(),
            errors: Vec::new(),
        };
        analyzer.analyze_statements(&definition.body);
        errors.extend(analyzer.errors);
        if errors.is_empty() {
            Ok(analyzer.calls)
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }

    fn operations(
        &self,
        entry: &PythonCallableIdentity,
    ) -> Result<Vec<PythonPlannedOperationV1>, Vec<String>> {
        let Some(definition) = self.callables.get(entry) else {
            return Err(vec![format!("unknown Python entry callable {entry:?}")]);
        };
        let mut errors = self.errors.clone();
        if !definition.unsupported_scope_declarations.is_empty() {
            errors.push(format!(
                "Python callable has unsupported global/nonlocal declarations {entry:?}: {:?}",
                definition.unsupported_scope_declarations
            ));
        }
        let mut bindings = definition
            .lexical_locals
            .iter()
            .cloned()
            .map(|name| (name, BoundValue::Unknown))
            .collect::<BTreeMap<_, _>>();
        if let (Some(class), Some(receiver)) =
            (&definition.owner_class, definition.parameters.first())
        {
            bindings.insert(receiver.clone(), BoundValue::Instance(class.clone()));
        }
        let mut analyzer = BodyAnalyzer {
            resolver: self,
            definition,
            bindings,
            calls: Vec::new(),
            operations: Vec::new(),
            errors,
        };
        analyzer.analyze_statements(&definition.body);
        let mut labels = BTreeSet::new();
        for operation in &analyzer.operations {
            if !labels.insert(operation.operation_id.clone()) {
                analyzer.errors.push(format!(
                    "duplicate Python planned operation {}",
                    operation.operation_id
                ));
            }
        }
        if analyzer.operations.is_empty() {
            analyzer.errors.push(format!(
                "Python entry has zero planned operations {entry:?}"
            ));
        }
        if analyzer.errors.is_empty() {
            Ok(analyzer.operations)
        } else {
            analyzer.errors.sort();
            analyzer.errors.dedup();
            Err(analyzer.errors)
        }
    }

    fn literal_dispatch_target(
        &self,
        entry: &PythonCallableIdentity,
        selector_attribute: &str,
        selector: &str,
    ) -> Result<PythonCallableIdentity, Vec<String>> {
        let Some(definition) = self.callables.get(entry) else {
            return Err(vec![format!("unknown Python CLI entry callable {entry:?}")]);
        };
        let mut errors = self.errors.clone();
        if definition.is_async || definition.decorated {
            errors.push(format!(
                "Python CLI entry has unsupported runtime transformation {entry:?}"
            ));
        }
        if !definition.unsupported_scope_declarations.is_empty() {
            errors.push(format!(
                "Python CLI entry has unsupported global/nonlocal declarations {entry:?}: {:?}",
                definition.unsupported_scope_declarations
            ));
        }
        let bindings = definition
            .lexical_locals
            .iter()
            .cloned()
            .map(|name| (name, BoundValue::Unknown))
            .collect::<BTreeMap<_, _>>();
        let mut analyzer = BodyAnalyzer {
            resolver: self,
            definition,
            bindings,
            calls: Vec::new(),
            operations: Vec::new(),
            errors: Vec::new(),
        };
        let matches =
            analyzer.literal_dispatch_targets(&definition.body, selector_attribute, selector);
        errors.extend(analyzer.errors);
        if matches.len() != 1 {
            errors.push(format!(
                "literal Python dispatch {selector_attribute}={selector} resolved {} targets",
                matches.len()
            ));
        }
        if errors.is_empty() {
            Ok(matches.into_iter().next().expect("one dispatch target"))
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }

    fn resolve_path(&self, module: &str, path: &[String]) -> Result<ResolvedSymbol, String> {
        if path.is_empty() {
            return Err("empty Python symbol path".to_owned());
        }
        let (expanded, project_bound) = if let Some(binding) = self
            .module_bindings
            .get(&(module.to_owned(), path[0].clone()))
        {
            match binding {
                ModuleBinding::Path(binding) => (
                    binding
                        .iter()
                        .chain(path.iter().skip(1))
                        .cloned()
                        .collect::<Vec<_>>(),
                    true,
                ),
                ModuleBinding::Shadowed => return Ok(ResolvedSymbol::External),
            }
        } else {
            let mut local = module.split('.').map(str::to_owned).collect::<Vec<_>>();
            local.extend(path.iter().cloned());
            (local, false)
        };
        self.resolve_expanded_path(expanded, project_bound)
    }

    fn resolve_absolute_path(&self, path: &[String]) -> Result<ResolvedSymbol, String> {
        self.resolve_expanded_path(path.to_vec(), true)
    }

    fn resolve_expanded_path(
        &self,
        mut expanded: Vec<String>,
        project_bound: bool,
    ) -> Result<ResolvedSymbol, String> {
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(expanded.clone()) {
                return Err(format!("cyclic Python symbol alias {}", expanded.join(".")));
            }
            if let Some(symbol) = self.definition_for_path(&expanded) {
                return Ok(symbol);
            }
            let Some((prefix_len, module_name)) = longest_module_prefix(&expanded, &self.modules)
            else {
                return Ok(ResolvedSymbol::External);
            };
            if prefix_len == expanded.len() {
                return Ok(ResolvedSymbol::Module);
            }
            let local = expanded[prefix_len].clone();
            let Some(alias) = self.module_bindings.get(&(module_name.clone(), local)) else {
                return if project_bound {
                    Err(format!(
                        "unresolved internal Python symbol {}",
                        expanded.join(".")
                    ))
                } else {
                    Ok(ResolvedSymbol::External)
                };
            };
            expanded = match alias {
                ModuleBinding::Path(alias) => alias
                    .iter()
                    .chain(expanded.iter().skip(prefix_len + 1))
                    .cloned()
                    .collect(),
                ModuleBinding::Shadowed => return Ok(ResolvedSymbol::External),
            };
        }
    }

    fn expanded_path(&self, module: &str, path: &[String]) -> Option<Vec<String>> {
        let first = path.first()?;
        match self
            .module_bindings
            .get(&(module.to_owned(), first.clone()))
        {
            Some(ModuleBinding::Path(binding)) => {
                Some(binding.iter().chain(path.iter().skip(1)).cloned().collect())
            }
            Some(ModuleBinding::Shadowed) => None,
            None => Some(path.to_vec()),
        }
    }

    fn returns_cli_arguments(&self, callable: &PythonCallableIdentity) -> bool {
        let Some(definition) = self.callables.get(callable) else {
            return false;
        };
        if definition.is_async
            || definition.decorated
            || !definition.parameters.is_empty()
            || self.modules.contains("argparse")
        {
            return false;
        }
        let mut parser = None::<String>;
        for (index, statement) in definition.body.iter().enumerate() {
            match statement {
                Stmt::Assign(node) if node.targets.len() == 1 => {
                    let Expr::Name(target) = &node.targets[0] else {
                        return false;
                    };
                    let Expr::Call(constructor) = node.value.as_ref() else {
                        return false;
                    };
                    let Some(path) = expression_path(&constructor.func) else {
                        return false;
                    };
                    if definition.lexical_locals.contains(&path[0])
                        || self.expanded_path(&definition.identity.module, &path)
                            != Some(vec!["argparse".to_owned(), "ArgumentParser".to_owned()])
                        || !constructor.args.is_empty()
                        || !constructor.keywords.is_empty()
                        || parser.replace(target.id.to_string()).is_some()
                    {
                        return false;
                    }
                }
                Stmt::Expr(node) => {
                    let Some(parser) = parser.as_deref() else {
                        return false;
                    };
                    if !self.supported_cli_configuration(definition, parser, &node.value) {
                        return false;
                    }
                }
                Stmt::Return(node) if index + 1 == definition.body.len() => {
                    let (Some(parser), Some(Expr::Call(call))) =
                        (parser.as_deref(), node.value.as_deref())
                    else {
                        return false;
                    };
                    let Expr::Attribute(method) = call.func.as_ref() else {
                        return false;
                    };
                    return call.args.is_empty()
                        && call.keywords.is_empty()
                        && method.attr.as_str() == "parse_args"
                        && matches!(
                            method.value.as_ref(),
                            Expr::Name(receiver) if receiver.id.as_str() == parser
                        );
                }
                _ => return false,
            }
        }
        false
    }

    fn supported_cli_configuration(
        &self,
        definition: &CallableDefinition,
        parser: &str,
        expression: &Expr,
    ) -> bool {
        let Expr::Call(call) = expression else {
            return matches!(expression, Expr::Constant(_));
        };
        let Expr::Attribute(method) = call.func.as_ref() else {
            return false;
        };
        if method.attr.as_str() != "add_argument"
            || !matches!(method.value.as_ref(), Expr::Name(receiver) if receiver.id.as_str() == parser)
            || !call
                .args
                .iter()
                .all(|value| matches!(value, Expr::Constant(_)))
        {
            return false;
        }
        call.keywords.iter().all(|keyword| {
            let Some(name) = keyword.arg.as_ref().map(ToString::to_string) else {
                return false;
            };
            match name.as_str() {
                "required" => matches!(
                    &keyword.value,
                    Expr::Constant(constant)
                        if matches!(&constant.value, rustpython_ast::Constant::Bool(_))
                ),
                "default" => {
                    matches!(&keyword.value, Expr::Constant(_))
                        || self.supported_path_construction(definition, &keyword.value)
                }
                "choices" => self.supported_cli_choices(definition, &keyword.value),
                "type" => self.expression_has_canonical_path(
                    definition,
                    &keyword.value,
                    &["pathlib", "Path"],
                ),
                _ => false,
            }
        })
    }

    fn supported_cli_choices(&self, definition: &CallableDefinition, expression: &Expr) -> bool {
        match expression {
            Expr::Tuple(tuple) => tuple
                .elts
                .iter()
                .all(|value| matches!(value, Expr::Constant(_))),
            Expr::List(list) => list
                .elts
                .iter()
                .all(|value| matches!(value, Expr::Constant(_))),
            Expr::Call(call) => {
                call.keywords.is_empty()
                    && call.args.len() == 1
                    && self.expression_has_canonical_path(definition, &call.func, &["sorted"])
                    && self.expression_resolves_static_cli_choices(definition, &call.args[0])
            }
            _ => false,
        }
    }

    fn supported_path_construction(
        &self,
        definition: &CallableDefinition,
        expression: &Expr,
    ) -> bool {
        let Expr::Call(call) = expression else {
            return false;
        };
        call.keywords.is_empty()
            && call.args.len() == 1
            && matches!(&call.args[0], Expr::Constant(_))
            && self.expression_has_canonical_path(definition, &call.func, &["pathlib", "Path"])
    }

    fn expression_has_canonical_path(
        &self,
        definition: &CallableDefinition,
        expression: &Expr,
        expected: &[&str],
    ) -> bool {
        let Some(path) = expression_path(expression) else {
            return false;
        };
        let expected = expected
            .iter()
            .map(|component| (*component).to_owned())
            .collect::<Vec<_>>();
        !definition.lexical_locals.contains(&path[0])
            && self
                .expanded_path(&definition.identity.module, &path)
                .as_deref()
                == Some(expected.as_slice())
    }

    fn expression_resolves_static_cli_choices(
        &self,
        definition: &CallableDefinition,
        expression: &Expr,
    ) -> bool {
        let Some(path) = expression_path(expression) else {
            return false;
        };
        if definition.lexical_locals.contains(&path[0]) {
            return false;
        }
        self.expanded_path(&definition.identity.module, &path)
            .is_some_and(|expanded| self.static_cli_choices.contains(&expanded))
    }

    fn is_static_cli_choices(&self, module: &str, expression: &Expr) -> bool {
        match expression {
            Expr::Tuple(tuple) => tuple
                .elts
                .iter()
                .all(|value| matches!(value, Expr::Constant(_))),
            Expr::List(list) => list
                .elts
                .iter()
                .all(|value| matches!(value, Expr::Constant(_))),
            Expr::Call(call) => {
                let builtin_is_unshadowed = !self
                    .module_bindings
                    .contains_key(&(module.to_owned(), "frozenset".to_owned()))
                    && !self
                        .callables
                        .contains_key(&PythonCallableIdentity::new(module, ["frozenset"]));
                call.keywords.is_empty()
                    && call.args.len() == 1
                    && builtin_is_unshadowed
                    && matches!(
                        expression_path(&call.func).as_deref(),
                        Some([name]) if name == "frozenset"
                    )
                    && matches!(
                        &call.args[0],
                        Expr::Set(set)
                            if set.elts.iter().all(|value| matches!(value, Expr::Constant(_)))
                    )
            }
            _ => false,
        }
    }

    fn definition_for_path(&self, path: &[String]) -> Option<ResolvedSymbol> {
        for split in (1..path.len()).rev() {
            let module = path[..split].join(".");
            if !self.modules.contains(&module) {
                continue;
            }
            let scope = path[split..].to_vec();
            let callable = PythonCallableIdentity::new(&module, scope.clone());
            if self.callables.contains_key(&callable) {
                return Some(ResolvedSymbol::Callable(callable));
            }
            let class = ClassIdentity { module, scope };
            if self.classes.contains_key(&class) {
                return Some(ResolvedSymbol::Class(class));
            }
        }
        None
    }

    fn resolve_method(
        &self,
        class: &ClassIdentity,
        method: &str,
    ) -> Result<PythonCallableIdentity, String> {
        for candidate in self.class_mro(class)? {
            let mut scope = candidate.scope.clone();
            scope.push(method.to_owned());
            let callable = PythonCallableIdentity::new(&candidate.module, scope);
            if self.callables.contains_key(&callable) {
                if &candidate != class
                    && callable_uses_receiver_dispatch(&self.callables[&callable])
                {
                    return Err(format!(
                        "inherited Python method requires runtime receiver dispatch {callable:?}"
                    ));
                }
                return Ok(callable);
            }
        }
        Err(format!("unresolved method {class:?}.{method}"))
    }

    fn is_instance_attribute(
        &self,
        class: &ClassIdentity,
        attribute: &str,
    ) -> Result<bool, String> {
        Ok(self.class_mro(class)?.iter().any(|candidate| {
            self.classes[candidate]
                .instance_attributes
                .contains(attribute)
        }))
    }

    fn class_mro(&self, class: &ClassIdentity) -> Result<Vec<ClassIdentity>, String> {
        self.class_mro_inner(class, &mut BTreeSet::new())
    }

    fn class_mro_inner(
        &self,
        class: &ClassIdentity,
        visiting: &mut BTreeSet<ClassIdentity>,
    ) -> Result<Vec<ClassIdentity>, String> {
        if !visiting.insert(class.clone()) {
            return Err(format!("cyclic Python class inheritance at {class:?}"));
        }
        let definition = self
            .classes
            .get(class)
            .ok_or_else(|| format!("unknown class {class:?}"))?;
        if definition.has_runtime_replacement {
            return Err(format!(
                "Python class has decorator or metaclass replacement {class:?}"
            ));
        }
        let mut bases = Vec::new();
        for base in &definition.bases {
            match self.resolve_path(&class.module, base)? {
                ResolvedSymbol::Class(base) => bases.push(base),
                ResolvedSymbol::External => {
                    return Err(format!("unresolved base {}", base.join(".")));
                }
                _ => return Err(format!("non-class base {}", base.join("."))),
            }
        }
        let mut sequences = bases
            .iter()
            .map(|base| self.class_mro_inner(base, visiting))
            .collect::<Result<Vec<_>, _>>()?;
        visiting.remove(class);
        sequences.push(bases);
        let mut result = vec![definition.identity.clone()];
        result.extend(c3_merge(sequences)?);
        Ok(result)
    }
}

fn callable_uses_receiver_dispatch(definition: &CallableDefinition) -> bool {
    let Some(receiver) = definition.parameters.first() else {
        return false;
    };
    let mut collector = ReceiverDispatchCollector {
        receiver,
        found: false,
    };
    for statement in definition.body.clone() {
        collector.visit_stmt(statement);
    }
    collector.found
}

struct ReceiverDispatchCollector<'a> {
    receiver: &'a str,
    found: bool,
}

impl Visitor for ReceiverDispatchCollector<'_> {
    fn visit_expr_attribute(&mut self, node: rustpython_ast::ExprAttribute) {
        if let Expr::Name(name) = node.value.as_ref()
            && name.id.as_str() == self.receiver
        {
            self.found = true;
        }
        self.generic_visit_expr_attribute(node);
    }
}

#[derive(Debug)]
enum ResolvedSymbol {
    Callable(PythonCallableIdentity),
    Class(ClassIdentity),
    Module,
    External,
}

fn expression_path(expression: &Expr) -> Option<Vec<String>> {
    match expression {
        Expr::Name(name) => Some(vec![name.id.to_string()]),
        Expr::Attribute(attribute) => {
            let mut path = expression_path(&attribute.value)?;
            path.push(attribute.attr.to_string());
            Some(path)
        }
        _ => None,
    }
}

fn direct_instance_attributes(receiver: &str, body: &[Stmt]) -> BTreeSet<String> {
    body.iter()
        .flat_map(|statement| match statement {
            Stmt::Assign(node) => node.targets.iter().collect::<Vec<_>>(),
            Stmt::AnnAssign(node) => vec![node.target.as_ref()],
            _ => Vec::new(),
        })
        .filter_map(|target| match target {
            Expr::Attribute(attribute)
                if matches!(attribute.value.as_ref(), Expr::Name(name) if name.id.as_str() == receiver) =>
            {
                Some(attribute.attr.to_string())
            }
            _ => None,
        })
        .collect()
}

fn argument_names(arguments: &rustpython_ast::Arguments) -> Vec<String> {
    arguments
        .posonlyargs
        .iter()
        .chain(&arguments.args)
        .chain(&arguments.kwonlyargs)
        .map(|argument| argument.def.arg.to_string())
        .chain(
            arguments
                .vararg
                .iter()
                .map(|argument| argument.arg.to_string()),
        )
        .chain(
            arguments
                .kwarg
                .iter()
                .map(|argument| argument.arg.to_string()),
        )
        .collect()
}

fn longest_module_prefix(path: &[String], modules: &BTreeSet<String>) -> Option<(usize, String)> {
    (1..=path.len()).rev().find_map(|length| {
        let module = path[..length].join(".");
        modules.contains(&module).then_some((length, module))
    })
}

fn c3_merge(mut sequences: Vec<Vec<ClassIdentity>>) -> Result<Vec<ClassIdentity>, String> {
    let mut result = Vec::new();
    loop {
        sequences.retain(|sequence| !sequence.is_empty());
        if sequences.is_empty() {
            return Ok(result);
        }
        let candidate = sequences.iter().find_map(|sequence| {
            let head = &sequence[0];
            sequences
                .iter()
                .all(|other| !other.iter().skip(1).any(|item| item == head))
                .then(|| head.clone())
        });
        let Some(candidate) = candidate else {
            return Err("inconsistent Python class MRO".to_owned());
        };
        result.push(candidate.clone());
        for sequence in &mut sequences {
            if sequence.first() == Some(&candidate) {
                sequence.remove(0);
            }
        }
    }
}
