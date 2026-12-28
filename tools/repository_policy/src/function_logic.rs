use crate::rust_semantics::{attrs_are_test_context, cfg_fragments};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use syn::visit::Visit;
use syn::visit_mut::VisitMut;

mod call_collection;
mod callback_contracts;
mod canonical;
mod graph;
mod proven_graph;
mod receiver_provenance;
pub use call_collection::FunctionCallCollector;
pub(crate) use call_collection::executed_local_closures;
pub(crate) use call_collection::{
    ExecutionBody, GuaranteedExecutionSites, guaranteed_execution_sites,
};
use call_collection::{
    ImplOwnerBinding, collect_imports, collect_type_aliases, impl_owner_binding,
};
pub(crate) use canonical::{CanonicalFunctionInput, canonical_source_contexts};
pub(crate) use proven_graph::ProvenCallResolver;
mod target_mask;
pub(crate) use callback_contracts::ExternalCallbackContracts;
pub(crate) use graph::expand_imported_symbols;
#[cfg(test)]
pub(crate) use graph::expand_imported_type_names;
pub(crate) use graph::lexical_rooted_symbol;
pub(crate) use graph::resolve_imported_symbol_candidates;
pub use graph::resolved_function_call_graph_in_sources;
pub(crate) use graph::{ModuleImports, module_imports};
pub(crate) use graph::{expand_imported_type_names_in_modules, module_imports_in_modules};
use graph::{overlong_path, recursive_components};
pub(crate) use proven_graph::proven_function_call_graph_in_modules_with_callbacks;
pub(crate) use proven_graph::proven_function_call_graph_in_sources;
#[cfg(test)]
pub(crate) use proven_graph::proven_function_call_graph_with_callbacks;
pub(crate) use proven_graph::rooted_symbol;
pub(crate) use target_mask::{CfgTargetDomain, cfg_target_domain};
pub(crate) use target_mask::{cfg_target_mask, loom_condition_requirements};

const TARGET_LINUX: u8 = 1 << 0;
const TARGET_MACOS: u8 = 1 << 1;
const TARGET_WINDOWS: u8 = 1 << 2;
const TARGET_FREEBSD: u8 = 1 << 3;
const TARGET_ALL: u8 = TARGET_LINUX | TARGET_MACOS | TARGET_WINDOWS | TARGET_FREEBSD;
pub const MAX_FUNCTION_AST_DEPTH: usize = 64;
pub const MAX_RESOLVED_CALL_DEPTH: usize = 64;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ImportPath {
    pub(crate) parts: Vec<String>,
    pub(crate) absolute: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetMask(u8);

impl TargetMask {
    pub const fn all() -> Self {
        Self(TARGET_ALL)
    }

    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & TARGET_ALL)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Candidate scheduling compatibility only. A possible cfg domain never
    /// substitutes for an execution receipt from that target.
    pub(crate) fn possible_target_os_values(self) -> BTreeSet<String> {
        [
            (TARGET_FREEBSD, "freebsd"),
            (TARGET_LINUX, "linux"),
            (TARGET_MACOS, "macos"),
            (TARGET_WINDOWS, "windows"),
        ]
        .into_iter()
        .filter(|(bit, _)| self.0 & bit != 0)
        .map(|(_, platform)| platform.to_owned())
        .collect()
    }
}

#[derive(Clone)]
pub struct FunctionRecord {
    pub path: String,
    pub line: usize,
    pub name: String,
    pub cfg_domain: String,
    pub target_mask: TargetMask,
    pub is_test: bool,
    pub duplicate_body_kind: DuplicateBodyKind,
    pub explicit_argument_count: usize,
    pub has_receiver: bool,
    pub(crate) consuming_receiver: bool,
    impl_owner: Option<ImplOwnerBinding>,
    pub module: String,
    pub(crate) local_module: Vec<String>,
    pub scope: String,
    pub calls: BTreeSet<CallReference>,
    pub(crate) execution_calls: BTreeSet<CallReference>,
    pub(crate) execution_call_sites: BTreeSet<(usize, usize)>,
    pub(crate) qualifier_bindings: BTreeSet<String>,
    // Module imports are indexed; block imports still require a lexical scope
    // index. Never let their shadows inherit module-level execution credit.
    pub(crate) has_unresolved_local_imports: bool,
    callback_invocations: Vec<call_collection::CallbackInvocation>,
    imports: BTreeMap<String, BTreeSet<ImportPath>>,
    aliases: BTreeMap<String, BTreeSet<String>>,
    pub ast_depth: usize,
    pub body: String,
    /// Parsed query inputs; never reparse normalized text or rediscover by leaf name.
    pub(crate) syntax: syn::Block,
    pub(crate) attributes: Vec<syn::Attribute>,
    pub(crate) context_attributes: Vec<syn::Attribute>,
    pub(crate) signature: syn::Signature,
    /// Parsed impl header retains generic bounds and the exact trait path.
    pub(crate) implementation_header: Option<syn::ItemImpl>,
}

impl FunctionRecord {
    pub(crate) fn has_universal_inherent_owner(&self, type_argument_count: usize) -> bool {
        self.impl_owner.as_ref().is_some_and(|owner| {
            owner.universal
                && !owner.trait_implementation
                && owner.type_argument_count == type_argument_count
        })
    }

    pub(crate) fn declared_owner_path(&self) -> Option<&[String]> {
        self.impl_owner
            .as_ref()
            .map(|owner| owner.nominal.as_slice())
    }
    pub(crate) fn review_binding_context(&self) -> String {
        format!(
            "imports={:?};aliases={:?};implementation={}",
            self.imports,
            self.aliases,
            self.implementation_header
                .as_ref()
                .map(|header| header.to_token_stream().to_string())
                .unwrap_or_default()
        )
    }
    pub(crate) fn nominal_owner_path(&self) -> Option<&[String]> {
        self.impl_owner
            .as_ref()
            .filter(|owner| !owner.trait_implementation)
            .map(|owner| owner.nominal.as_slice())
    }
}

impl fmt::Debug for FunctionRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FunctionRecord")
            .field("path", &self.path)
            .field("scope", &self.scope)
            .field("name", &self.name)
            .field("line", &self.line)
            .field("cfg_domain", &self.cfg_domain)
            .finish_non_exhaustive()
    }
}

pub fn module_scope_for_path(path: &str) -> String {
    let mut components = path
        .trim_end_matches(".rs")
        .split('/')
        .map(str::to_string)
        .collect::<Vec<_>>();
    if matches!(
        components.last().map(String::as_str),
        Some("lib" | "main" | "mod")
    ) {
        components.pop();
    }
    components.join("::")
}

/// Collects every free function, inherent/trait method, and default trait
/// method from one already-parsed source. Nested inline modules are traversed
/// in the same pass; nested function items are not mistaken for calls made by
/// their enclosing function.
pub fn collect_function_records(
    path: &str,
    syntax: &syn::File,
    source_is_test: bool,
) -> Vec<FunctionRecord> {
    collect_function_records_in_module(path, syntax, source_is_test, module_scope_for_path(path))
}

pub(crate) fn collect_function_records_in_module(
    path: &str,
    syntax: &syn::File,
    source_is_test: bool,
    module: String,
) -> Vec<FunctionRecord> {
    let imports = collect_imports(&syntax.items);
    let aliases = collect_type_aliases(&syntax.items);
    let mut collector = WorkspaceFunctionCollector {
        path,
        source_is_test,
        records: Vec::new(),
        cfg_stack: Vec::new(),
        attribute_stack: Vec::new(),
        target_mask: TargetMask::all(),
        test_depth: usize::from(source_is_test),
        scope: vec![module],
        module_depth: 1,
        trait_impl_depth: 0,
        impl_owner: None,
        implementation_header: None,
        generic_qualifiers: BTreeSet::new(),
        imports,
        aliases,
    };
    let file_state = collector.enter_attrs(&syntax.attrs);
    collector.visit_file(syntax);
    collector.leave_attrs(file_state);
    collector.records
}

struct WorkspaceFunctionCollector<'a> {
    path: &'a str,
    source_is_test: bool,
    records: Vec<FunctionRecord>,
    cfg_stack: Vec<String>,
    attribute_stack: Vec<syn::Attribute>,
    target_mask: TargetMask,
    test_depth: usize,
    scope: Vec<String>,
    module_depth: usize,
    trait_impl_depth: usize,
    impl_owner: Option<ImplOwnerBinding>,
    implementation_header: Option<syn::ItemImpl>,
    generic_qualifiers: BTreeSet<String>,
    imports: BTreeMap<String, BTreeSet<ImportPath>>,
    aliases: BTreeMap<String, BTreeSet<String>>,
}

impl WorkspaceFunctionCollector<'_> {
    fn enter_attrs(&mut self, attrs: &[syn::Attribute]) -> (usize, usize, TargetMask, usize) {
        let state = (
            self.cfg_stack.len(),
            self.test_depth,
            self.target_mask,
            self.attribute_stack.len(),
        );
        self.cfg_stack.extend(cfg_fragments(attrs));
        self.attribute_stack.extend_from_slice(attrs);
        self.target_mask = self.target_mask.intersect(cfg_target_mask(attrs));
        if attrs.iter().any(attr_is_test_context) {
            self.test_depth += 1;
        }
        state
    }

    fn leave_attrs(&mut self, state: (usize, usize, TargetMask, usize)) {
        self.cfg_stack.truncate(state.0);
        self.test_depth = state.1;
        self.target_mask = state.2;
        self.attribute_stack.truncate(state.3);
    }

    fn record(
        &mut self,
        attributes: &[syn::Attribute],
        signature: &syn::Signature,
        block: &syn::Block,
    ) {
        let ident = &signature.ident;
        let inputs = &signature.inputs;
        let generics = &signature.generics;
        let explicit_argument_count = inputs
            .iter()
            .filter(|input| matches!(input, syn::FnArg::Typed(_)))
            .count();
        let has_receiver = inputs
            .iter()
            .any(|input| matches!(input, syn::FnArg::Receiver(_)));
        let mut bindings = BindingCollector::default();
        for input in inputs {
            if let syn::FnArg::Typed(argument) = input {
                bindings.visit_pat(&argument.pat);
            }
        }
        bindings.visit_block(block);
        let mut calls = FunctionCallCollector {
            calls: BTreeSet::new(),
            execution_calls: BTreeSet::new(),
            execution_call_sites: BTreeSet::new(),
            execution_macro_sites: BTreeSet::new(),
            callback_invocations: Vec::new(),
            unreachable_depth: 0,
            conditional_depth: 0,
            local_bindings: bindings.names.into_iter().collect(),
            qualifier_bindings: self
                .generic_qualifiers
                .iter()
                .cloned()
                .chain(call_collection::generic_qualifiers(generics))
                .collect(),
            receiver_bindings: if self.scope.last().is_some_and(|scope| scope.contains('<')) {
                BTreeMap::new()
            } else {
                call_collection::parameter_receiver_bindings(inputs, generics, block)
            },
            self_method_owner: (self.trait_impl_depth != 0)
                .then(|| self.scope.last())
                .flatten()
                .and_then(|scope| scope.split_once(" as ").map(|(owner, _)| owner.to_string())),
        };
        calls.visit_block(block);
        let mut cfg_domain = self.cfg_stack.clone();
        cfg_domain.sort();
        self.records.push(FunctionRecord {
            path: self.path.to_string(),
            line: ident.span().start().line,
            name: ident.to_string(),
            cfg_domain: cfg_domain.join(" && "),
            target_mask: self.target_mask,
            is_test: self.source_is_test || self.test_depth != 0,
            duplicate_body_kind: duplicate_body_kind(block),
            explicit_argument_count,
            has_receiver,
            consuming_receiver: inputs.iter().any(|input| matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value))),
            impl_owner: self.impl_owner.clone(),
            module: self.scope[..self.module_depth].join("::"),
            local_module: self.scope[1..self.module_depth].to_vec(),
            scope: self.scope.join("::"),
            calls: calls.calls,
            execution_calls: calls.execution_calls,
            execution_call_sites: calls.execution_call_sites,
            qualifier_bindings: calls.qualifier_bindings,
            has_unresolved_local_imports: bindings.has_local_imports,
            callback_invocations: calls.callback_invocations,
            imports: self.imports.clone(),
            aliases: self.aliases.clone(),
            ast_depth: expression_ast_depth(block),
            body: canonical_function_body(inputs, block),
            syntax: block.clone(),
            attributes: attributes.to_vec(),
            context_attributes: self.attribute_stack.clone(),
            signature: signature.clone(),
            implementation_header: self.implementation_header.clone(),
        });
    }
}

impl<'ast> Visit<'ast> for WorkspaceFunctionCollector<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let state = self.enter_attrs(&item.attrs);
        let items = item
            .content
            .as_ref()
            .map_or(&[][..], |(_, items)| items.as_slice());
        let previous_imports = std::mem::replace(&mut self.imports, collect_imports(items));
        let previous_aliases = std::mem::replace(&mut self.aliases, collect_type_aliases(items));
        self.scope.push(item.ident.to_string());
        self.module_depth += 1;
        syn::visit::visit_item_mod(self, item);
        self.module_depth -= 1;
        self.scope.pop();
        self.imports = previous_imports;
        self.aliases = previous_aliases;
        self.leave_attrs(state);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let state = self.enter_attrs(&item.attrs);
        let previous_generics = std::mem::replace(
            &mut self.generic_qualifiers,
            call_collection::generic_qualifiers(&item.generics),
        );
        let previous_owner = std::mem::replace(&mut self.impl_owner, impl_owner_binding(item));
        let mut declaration = item.clone();
        declaration.items.clear();
        let previous_header = self.implementation_header.replace(declaration);
        let scope = item.trait_.as_ref().map_or_else(
            || item.self_ty.to_token_stream().to_string(),
            |(trait_path, _)| {
                format!(
                    "{} as {}",
                    item.self_ty.to_token_stream(),
                    trait_path.to_token_stream()
                )
            },
        );
        self.scope.push(scope);
        self.trait_impl_depth += usize::from(item.trait_.is_some());
        syn::visit::visit_item_impl(self, item);
        self.trait_impl_depth -= usize::from(item.trait_.is_some());
        self.scope.pop();
        self.impl_owner = previous_owner;
        self.implementation_header = previous_header;
        self.generic_qualifiers = previous_generics;
        self.leave_attrs(state);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        let state = self.enter_attrs(&item.attrs);
        let previous_generics = std::mem::replace(
            &mut self.generic_qualifiers,
            call_collection::generic_qualifiers(&item.generics),
        );
        self.scope.push(item.ident.to_string());
        syn::visit::visit_item_trait(self, item);
        self.scope.pop();
        self.generic_qualifiers = previous_generics;
        self.leave_attrs(state);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let state = self.enter_attrs(&item.attrs);
        let previous_owner = self.impl_owner.take();
        self.record(&item.attrs, &item.sig, &item.block);
        self.scope.push(item.sig.ident.to_string());
        syn::visit::visit_item_fn(self, item);
        self.scope.pop();
        self.impl_owner = previous_owner;
        self.leave_attrs(state);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        let state = self.enter_attrs(&item.attrs);
        self.record(&item.attrs, &item.sig, &item.block);
        self.scope.push(item.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, item);
        self.scope.pop();
        self.leave_attrs(state);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        let state = self.enter_attrs(&item.attrs);
        if let Some(block) = &item.default {
            self.record(&item.attrs, &item.sig, block);
        }
        self.scope.push(item.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, item);
        self.scope.pop();
        self.leave_attrs(state);
    }
}

fn attr_is_test_context(attribute: &syn::Attribute) -> bool {
    attrs_are_test_context(std::slice::from_ref(attribute))
}

pub fn qualified_function_name(function: &FunctionRecord) -> String {
    format!("{}::{}", function.scope, function.name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DuplicateBodyKind {
    TrivialAdapter,
    Substantive,
}

pub fn duplicate_body_kind(block: &syn::Block) -> DuplicateBodyKind {
    if block.stmts.is_empty() {
        return DuplicateBodyKind::TrivialAdapter;
    }
    let [statement] = block.stmts.as_slice() else {
        return DuplicateBodyKind::Substantive;
    };
    let expression = match statement {
        syn::Stmt::Expr(expression, _) => expression,
        syn::Stmt::Local(_) | syn::Stmt::Item(_) | syn::Stmt::Macro(_) => {
            return DuplicateBodyKind::Substantive;
        }
    };
    if is_trivial_adapter_expression(expression) {
        DuplicateBodyKind::TrivialAdapter
    } else {
        DuplicateBodyKind::Substantive
    }
}

pub fn duplicate_logic_violations<'a>(
    functions: impl IntoIterator<Item = &'a FunctionRecord>,
) -> Vec<String> {
    let mut groups = BTreeMap::<(bool, String), Vec<&FunctionRecord>>::new();
    for function in functions {
        if function.duplicate_body_kind == DuplicateBodyKind::TrivialAdapter {
            continue;
        }
        groups
            .entry((function.is_test, function.body.clone()))
            .or_default()
            .push(function);
    }
    groups
        .into_values()
        .filter(|records| {
            records.iter().enumerate().any(|(index, left)| {
                records[index + 1..]
                    .iter()
                    .any(|right| left.target_mask.overlaps(right.target_mask))
            })
        })
        .map(|records| {
            let category = if records[0].is_test {
                "test"
            } else {
                "function"
            };
            let locations = records
                .iter()
                .map(|record| format!("{}:{}: {}()", record.path, record.line, record.name))
                .collect::<Vec<_>>()
                .join("\n  ");
            format!("alpha-equivalent duplicate {category} logic in one cfg domain:\n  {locations}")
        })
        .collect()
}

fn is_trivial_adapter_expression(expression: &syn::Expr) -> bool {
    enum Node<'a> {
        Expression(&'a syn::Expr),
        Statement(&'a syn::Stmt),
    }
    let mut pending = vec![Node::Expression(expression)];
    while let Some(node) = pending.pop() {
        let expression = match node {
            Node::Statement(syn::Stmt::Expr(expression, _)) => expression,
            Node::Statement(syn::Stmt::Local(_) | syn::Stmt::Item(_) | syn::Stmt::Macro(_)) => {
                return false;
            }
            Node::Expression(expression) => expression,
        };
        match expression {
            syn::Expr::Array(array) => pending.extend(array.elems.iter().map(Node::Expression)),
            syn::Expr::Block(block) => {
                pending.extend(block.block.stmts.iter().map(Node::Statement));
            }
            syn::Expr::Call(call) => {
                pending.push(Node::Expression(&call.func));
                pending.extend(call.args.iter().map(Node::Expression));
            }
            syn::Expr::Cast(cast) => pending.push(Node::Expression(&cast.expr)),
            syn::Expr::Field(field) => pending.push(Node::Expression(&field.base)),
            syn::Expr::Group(group) => pending.push(Node::Expression(&group.expr)),
            syn::Expr::If(expression) => {
                pending.push(Node::Expression(&expression.cond));
                pending.extend(expression.then_branch.stmts.iter().map(Node::Statement));
                if let Some((_, alternate)) = &expression.else_branch {
                    pending.push(Node::Expression(alternate));
                }
            }
            syn::Expr::Index(index) => {
                pending.push(Node::Expression(&index.expr));
                pending.push(Node::Expression(&index.index));
            }
            syn::Expr::Lit(_) | syn::Expr::Path(_) => {}
            syn::Expr::MethodCall(call) => {
                pending.push(Node::Expression(&call.receiver));
                pending.extend(call.args.iter().map(Node::Expression));
            }
            syn::Expr::Paren(paren) => pending.push(Node::Expression(&paren.expr)),
            syn::Expr::Macro(expression) if expression.mac.path.is_ident("matches") => {}
            syn::Expr::Reference(reference) => pending.push(Node::Expression(&reference.expr)),
            syn::Expr::Return(returned) => {
                if let Some(returned) = returned.expr.as_deref() {
                    pending.push(Node::Expression(returned));
                }
            }
            syn::Expr::Tuple(tuple) => pending.extend(tuple.elems.iter().map(Node::Expression)),
            syn::Expr::Unary(unary) => pending.push(Node::Expression(&unary.expr)),
            _ => return false,
        }
    }
    true
}

pub fn canonical_function_body(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    block: &syn::Block,
) -> String {
    let mut bindings = BindingCollector::default();
    for input in inputs {
        if let syn::FnArg::Typed(argument) = input {
            bindings.visit_pat(&argument.pat);
        }
    }
    bindings.visit_block(block);
    let mut canonical = block.clone();
    AlphaCanonicalizer {
        bindings: bindings
            .names
            .into_iter()
            .enumerate()
            .map(|(index, name)| (name, format!("__local_{index}")))
            .collect(),
    }
    .visit_block_mut(&mut canonical);
    canonical.to_token_stream().to_string()
}

#[derive(Default)]
pub struct BindingCollector {
    pub names: Vec<String>,
    pub(crate) has_local_imports: bool,
}

impl Visit<'_> for BindingCollector {
    fn visit_item_use(&mut self, _item: &syn::ItemUse) {
        self.has_local_imports = true;
    }

    fn visit_pat_ident(&mut self, pattern: &syn::PatIdent) {
        let name = pattern.ident.to_string();
        if name != "self" && !self.names.contains(&name) {
            self.names.push(name);
        }
        syn::visit::visit_pat_ident(self, pattern);
    }
}

struct AlphaCanonicalizer {
    bindings: BTreeMap<String, String>,
}

impl VisitMut for AlphaCanonicalizer {
    fn visit_pat_ident_mut(&mut self, pattern: &mut syn::PatIdent) {
        if let Some(canonical) = self.bindings.get(&pattern.ident.to_string()) {
            pattern.ident = syn::Ident::new(canonical, pattern.ident.span());
        }
        syn::visit_mut::visit_pat_ident_mut(self, pattern);
    }

    fn visit_expr_path_mut(&mut self, expression: &mut syn::ExprPath) {
        if expression.qself.is_none()
            && let Some(first) = expression.path.segments.first_mut()
            && let Some(canonical) = self.bindings.get(&first.ident.to_string())
        {
            first.ident = syn::Ident::new(canonical, first.ident.span());
        }
        syn::visit_mut::visit_expr_path_mut(self, expression);
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CallReference {
    path: Vec<String>,
    argument_count: usize,
    receiver: CallReceiver,
    absolute: bool,
}

impl CallReference {
    pub(crate) fn free(path: Vec<String>, argument_count: usize, absolute: bool) -> Self {
        Self {
            path,
            argument_count,
            receiver: CallReceiver::FreeOrAssociated,
            absolute,
        }
    }

    pub(crate) fn method(path: Vec<String>, argument_count: usize) -> Self {
        Self {
            path,
            argument_count,
            receiver: CallReceiver::Method,
            absolute: false,
        }
    }

    fn trait_adapter_method(owner: String, name: String, argument_count: usize) -> Self {
        Self {
            path: vec![owner, name],
            argument_count,
            receiver: CallReceiver::TraitAdapterMethod,
            absolute: false,
        }
    }

    pub fn name(&self) -> Option<&str> {
        self.path.last().map(String::as_str)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CallReceiver {
    FreeOrAssociated,
    Method,
    TraitAdapterMethod,
}

pub fn contains_direct_recursion(
    name: &str,
    is_method: bool,
    is_trait_adapter: bool,
    has_receiver: bool,
    explicit_argument_count: usize,
    block: &syn::Block,
) -> bool {
    let mut visitor = RecursionVisitor {
        name,
        is_method,
        is_trait_adapter,
        has_receiver,
        explicit_argument_count,
        found: false,
    };
    visitor.visit_block(block);
    visitor.found
}

struct RecursionVisitor<'a> {
    name: &'a str,
    is_method: bool,
    is_trait_adapter: bool,
    has_receiver: bool,
    explicit_argument_count: usize,
    found: bool,
}

impl<'ast> Visit<'ast> for RecursionVisitor<'_> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            let segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            let bare_free = !self.is_method && segments.as_slice() == [self.name];
            let self_free = !self.is_method
                && segments.len() == 2
                && segments[0] == "self"
                && segments[1] == self.name;
            let expected_associated_arguments = self
                .explicit_argument_count
                .saturating_add(usize::from(self.has_receiver));
            let self_associated = self.is_method
                && segments.len() == 2
                && segments[0] == "Self"
                && segments[1] == self.name
                && (!self.is_trait_adapter || call.args.len() == expected_associated_arguments);
            self.found |= bare_free || self_free || self_associated;
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let self_receiver = matches!(
            &*call.receiver,
            syn::Expr::Path(path) if path.path.is_ident("self")
        );
        self.found |=
            self.is_method && !self.is_trait_adapter && self_receiver && call.method == self.name;
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_item_fn(&mut self, _item: &'ast syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _item: &'ast syn::ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _item: &'ast syn::TraitItemFn) {}
}

pub fn function_graph_violations<'a>(
    functions: impl IntoIterator<Item = &'a FunctionRecord>,
) -> Vec<String> {
    let functions = functions.into_iter().collect::<Vec<_>>();
    let mut violations = functions
        .iter()
        .filter(|function| function.ast_depth > MAX_FUNCTION_AST_DEPTH)
        .map(|function| {
            format!(
                "{} has expression AST depth {}; maximum is {}",
                qualified_function_name(function),
                function.ast_depth,
                MAX_FUNCTION_AST_DEPTH
            )
        })
        .collect::<Vec<_>>();
    let graph = resolved_function_call_graph(&functions);
    violations.extend(recursive_components(&graph).into_iter().map(|component| {
        format!(
            "recursive call cycle component: {}",
            component.into_iter().collect::<Vec<_>>().join(" -> ")
        )
    }));
    if let Some(overlong) = overlong_path(&graph, MAX_RESOLVED_CALL_DEPTH) {
        violations.push(format!(
            "resolved call depth exceeds {MAX_RESOLVED_CALL_DEPTH}: {}",
            overlong.join(" -> ")
        ));
    }
    violations.sort();
    violations.dedup();
    violations
}

/// Possible dispatch graph. Exact successful execution is established only by
/// the separate provenance query, never by a caller-selected graph mode.
pub fn resolved_function_call_graph(
    functions: &[&FunctionRecord],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut aliases = BTreeMap::<String, BTreeSet<String>>::new();
    for function in functions {
        for (alias, targets) in &function.aliases {
            aliases
                .entry(alias.clone())
                .or_default()
                .extend(targets.iter().cloned());
        }
    }
    let mut graph = functions
        .iter()
        .map(|function| (qualified_function_name(function), BTreeSet::new()))
        .collect::<BTreeMap<_, _>>();
    let mut functions_by_name = BTreeMap::<&str, Vec<&FunctionRecord>>::new();
    for function in functions {
        functions_by_name
            .entry(&function.name)
            .or_default()
            .push(function);
    }
    for function in functions {
        let source = qualified_function_name(function);
        for call in &function.calls {
            let named = call
                .name()
                .and_then(|name| functions_by_name.get(name))
                .into_iter()
                .flatten()
                .copied();
            let mut candidates = named
                .filter(|candidate| function.target_mask.overlaps(candidate.target_mask))
                .filter(|candidate| call_matches(function, call, candidate, &aliases))
                .collect::<Vec<_>>();
            if candidates.is_empty() && call.receiver == CallReceiver::TraitAdapterMethod {
                candidates = call
                    .name()
                    .and_then(|name| functions_by_name.get(name))
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|candidate| function.target_mask.overlaps(candidate.target_mask))
                    .filter(|candidate| {
                        candidate.has_receiver
                            && candidate.scope == function.scope
                            && candidate.name == call.name().unwrap_or_default()
                            && candidate.explicit_argument_count == call.argument_count
                    })
                    .collect();
            }
            for candidate in candidates {
                graph
                    .entry(source.clone())
                    .or_default()
                    .insert(qualified_function_name(candidate));
            }
        }
    }
    graph
}

fn call_matches(
    source: &FunctionRecord,
    call: &CallReference,
    candidate: &FunctionRecord,
    aliases: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let Some(name) = call.name() else {
        return false;
    };
    if candidate.name != name {
        return false;
    }
    let expected_arguments = match call.receiver {
        CallReceiver::Method | CallReceiver::TraitAdapterMethod => {
            if !candidate.has_receiver {
                return false;
            }
            candidate.explicit_argument_count
        }
        CallReceiver::FreeOrAssociated if call.path.len() == 1 => {
            if candidate.has_receiver {
                return false;
            }
            candidate.explicit_argument_count
        }
        CallReceiver::FreeOrAssociated => candidate
            .explicit_argument_count
            .saturating_add(usize::from(candidate.has_receiver)),
    };
    if call.argument_count != expected_arguments {
        return false;
    }
    if call.absolute {
        return qualified_function_name(candidate) == call.path.join("::");
    }
    match call.path.as_slice() {
        [_] if call.receiver == CallReceiver::Method => false,
        [name] => {
            (candidate.scope == source.module && candidate.module == source.module)
                || imported_callable_matches(source, name, candidate)
        }
        [owner, _] if owner == "Self" => candidate.scope == source.scope,
        [owner, _] if owner == "self" => {
            candidate.scope == source.module && candidate.module == source.module
        }
        [owner, _] if owner == "super" => candidate.module == parent_module(&source.module),
        [owner, rest @ ..] if owner == "crate" => {
            let module_path = rest.get(..rest.len().saturating_sub(1)).unwrap_or_default();
            let root = crate_root_module(&source.module);
            let expected = if module_path.is_empty() {
                root
            } else {
                format!("{root}::{}", module_path.join("::"))
            };
            candidate.module == expected
        }
        segments => {
            let owner_path = &segments[..segments.len().saturating_sub(1)];
            module_ends_with(&candidate.module, owner_path)
                || candidate.scope.split("::").last().is_some_and(|owner| {
                    let owner = owner.split('<').next().unwrap_or(owner).trim();
                    owner_path.last().is_some_and(|expected| {
                        owner == expected
                            || aliases
                                .get(expected)
                                .is_some_and(|targets| targets.contains(owner))
                    })
                })
        }
    }
}

fn imported_callable_matches(
    source: &FunctionRecord,
    name: &str,
    candidate: &FunctionRecord,
) -> bool {
    source.imports.get(name).is_some_and(|paths| {
        paths.iter().any(|path| {
            let Some((imported_name, module_path)) = path.parts.split_last() else {
                return false;
            };
            // An external-root import cannot be credited to a same-named
            // nested project module by the conservative suffix matcher.
            if path.absolute {
                return imported_name == name && candidate.module == module_path.join("::");
            }
            if imported_name != name {
                return false;
            }
            let expected = match module_path {
                [first, rest @ ..] if first == "crate" => {
                    let root = crate_root_module(&source.module);
                    if rest.is_empty() {
                        root
                    } else {
                        format!("{root}::{}", rest.join("::"))
                    }
                }
                [first, rest @ ..] if first == "super" => {
                    let parent = parent_module(&source.module);
                    if rest.is_empty() {
                        parent
                    } else {
                        format!("{parent}::{}", rest.join("::"))
                    }
                }
                [first, rest @ ..] if first == "self" => {
                    if rest.is_empty() {
                        source.module.clone()
                    } else {
                        format!("{}::{}", source.module, rest.join("::"))
                    }
                }
                _ => module_path.join("::"),
            };
            candidate.module == expected || candidate.module.ends_with(&format!("::{expected}"))
        })
    })
}

fn parent_module(module: &str) -> String {
    module
        .rsplit_once("::")
        .map_or_else(String::new, |(parent, _)| parent.to_string())
}

fn crate_root_module(module: &str) -> String {
    let components = module.split("::").collect::<Vec<_>>();
    let root_index = components
        .iter()
        .rposition(|component| matches!(*component, "src" | "tests" | "benches" | "examples"))
        .unwrap_or(components.len().saturating_sub(1));
    components[..=root_index].join("::")
}

fn module_ends_with(module: &str, expected: &[String]) -> bool {
    if expected.is_empty() {
        return true;
    }
    let actual = module.split("::").collect::<Vec<_>>();
    actual.len() >= expected.len()
        && actual[actual.len() - expected.len()..]
            .iter()
            .copied()
            .eq(expected.iter().map(String::as_str))
}

pub fn expression_ast_depth(block: &syn::Block) -> usize {
    struct Depth {
        current: usize,
        maximum: usize,
    }

    impl<'ast> Visit<'ast> for Depth {
        fn visit_expr(&mut self, expression: &'ast syn::Expr) {
            self.current = self.current.saturating_add(1);
            self.maximum = self.maximum.max(self.current);
            syn::visit::visit_expr(self, expression);
            self.current -= 1;
        }

        fn visit_item_fn(&mut self, _function: &'ast syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _function: &'ast syn::ImplItemFn) {}
        fn visit_trait_item_fn(&mut self, _function: &'ast syn::TraitItemFn) {}
    }

    let mut depth = Depth {
        current: 0,
        maximum: 0,
    };
    depth.visit_block(block);
    depth.maximum
}

#[cfg(test)]
mod tests;
