mod parsing;
pub use parsing::{nested_items, parse_file, parse_source};
mod allocation_queries;
pub(crate) use allocation_queries::AllocationBindings;
mod authority_identity;
pub use authority_identity::{authority_identity_syntax_violations, authority_identity_violations};
mod failure_containment;
pub use failure_containment::{
    FailureContainmentSite, PanicSurfaceSite, failure_containment_sites, panic_surface_sites,
};
mod non_null_policy;
pub use non_null_policy::{NonNullOwnershipFact, NonNullSurfaceFacts, non_null_surface_facts};
mod synchronization_generators;
mod traversal_scope;
use syn::parse::Parser;
use syn::spanned::Spanned;
use syn::visit::Visit;
pub use synchronization_generators::{
    SynchronizationGeneratorFacts, atomic_protocol_owner_names, synchronization_generator_facts,
};
pub use traversal_scope::{
    ScopeDepth, attrs_are_test_context, cfg_fragments, collect_pattern_identifiers,
    expression_attributes, has_attribute, is_production_scope, semantic_classifications,
    visit_const_scoped_item, visit_const_scoped_static, visit_test_scoped_module,
};

mod call_sites;
pub use call_sites::{
    call_argument_sequence, call_sequence, call_sites, call_sites_with_owner,
    qualified_call_sites_with_owner,
};

mod callback_surfaces;
pub use callback_surfaces::type_has_callback_surface;

mod phase_contracts;
pub(crate) use phase_contracts::phase_receiver_kind;
pub use phase_contracts::{PhaseReceiverKind, phase_contract_methods};

mod seq_cst;
pub use seq_cst::{
    SeqCstOperationKind, atomic_operation_method, expression_uses_seq_cst, fence_call_uses_seq_cst,
    fence_import_aliases, production_seq_cst_atomic_calls, seq_cst_atomic_calls,
};

mod structural_shapes;
pub use structural_shapes::{
    impl_references_any_member, projection_references_are_permit_bound, type_contains_reference,
    type_references_lifetime,
};

mod unwind_boundaries;
pub use unwind_boundaries::production_unwind_boundary_calls;

#[derive(Default)]
struct IdentifierCollector(std::collections::BTreeSet<String>);

impl Visit<'_> for IdentifierCollector {
    fn visit_ident(&mut self, ident: &proc_macro2::Ident) {
        self.0.insert(ident.to_string());
    }
}

#[must_use]
pub fn strict_lint_suppression_sites(syntax: &syn::File) -> Vec<(usize, String)> {
    struct Collector(Vec<(usize, String)>);
    impl syn::visit::Visit<'_> for Collector {
        fn visit_attribute(&mut self, attribute: &syn::Attribute) {
            if attribute.path().is_ident("allow") || attribute.path().is_ident("expect") {
                let mut selectors = Vec::new();
                drop(attribute.parse_nested_meta(|meta| {
                    selectors.push(
                        meta.path
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::"),
                    );
                    Ok(())
                }));
                if selectors.is_empty() {
                    selectors.push("unparsed lint selector".to_owned());
                }
                self.0.push((
                    attribute.path().span().start().line,
                    format!(
                        "{}({}) is forbidden",
                        attribute
                            .path()
                            .segments
                            .iter()
                            .map(|segment| segment.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::"),
                        selectors.join(", ")
                    ),
                ));
            }
            syn::visit::visit_attribute(self, attribute);
        }
    }
    let mut collector = Collector(Vec::new());
    collector.visit_file(syntax);
    collector.0
}

#[must_use]
pub fn wildcard_import_sites(syntax: &syn::File) -> Vec<usize> {
    fn has_glob(tree: &syn::UseTree) -> bool {
        let mut pending = vec![tree];
        while let Some(tree) = pending.pop() {
            match tree {
                syn::UseTree::Glob(_) => return true,
                syn::UseTree::Group(group) => pending.extend(group.items.iter()),
                syn::UseTree::Path(path) => pending.push(&path.tree),
                syn::UseTree::Name(_) | syn::UseTree::Rename(_) => {}
            }
        }
        false
    }
    struct Collector(Vec<usize>);
    impl syn::visit::Visit<'_> for Collector {
        fn visit_item_use(&mut self, item: &syn::ItemUse) {
            if has_glob(&item.tree) {
                self.0.push(item.span().start().line);
            }
            syn::visit::visit_item_use(self, item);
        }
    }
    let mut collector = Collector(Vec::new());
    collector.visit_file(syntax);
    collector.0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiteralPolicyKind {
    HardcodedTemporaryRoot,
    LoopbackAlias,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiteralPolicySite {
    pub line: usize,
    pub kind: LiteralPolicyKind,
    pub literal: String,
}

/// Structurally visits every string literal and parses only the two reviewed
/// lexical protocols whose meaning is the spelling itself: filesystem paths
/// and IP address literals.
#[must_use]
pub fn literal_policy_sites(syntax: &syn::File) -> Vec<LiteralPolicySite> {
    struct Collector(Vec<LiteralPolicySite>);
    impl Visit<'_> for Collector {
        fn visit_lit_str(&mut self, value: &syn::LitStr) {
            let literal = value.value();
            let path = std::path::Path::new(&literal);
            let mut components = path.components();
            let hardcoded_temporary_root = matches!(
                components.next(),
                Some(std::path::Component::RootDir)
            ) && matches!(components.next(), Some(std::path::Component::Normal(component)) if component == "tmp")
                || {
                    let mut components = path.components();
                    matches!(components.next(), Some(std::path::Component::RootDir))
                        && matches!(components.next(), Some(std::path::Component::Normal(component)) if component == "private")
                        && matches!(components.next(), Some(std::path::Component::Normal(component)) if component == "tmp")
                };
            if hardcoded_temporary_root {
                self.0.push(LiteralPolicySite {
                    line: value.span().start().line,
                    kind: LiteralPolicyKind::HardcodedTemporaryRoot,
                    literal: literal.clone(),
                });
            }

            let has_loopback_alias = literal
                .split(|character: char| !character.is_ascii_digit() && character != '.')
                .filter(|candidate| !candidate.is_empty())
                .filter_map(|candidate| candidate.parse::<std::net::Ipv4Addr>().ok())
                .any(|address| address.is_loopback() && address != std::net::Ipv4Addr::LOCALHOST);
            if has_loopback_alias {
                self.0.push(LiteralPolicySite {
                    line: value.span().start().line,
                    kind: LiteralPolicyKind::LoopbackAlias,
                    literal,
                });
            }
            syn::visit::visit_lit_str(self, value);
        }
    }
    let mut collector = Collector(Vec::new());
    collector.visit_file(syntax);
    collector.0
}

#[must_use]
pub fn explicit_discard_sites(syntax: &syn::File) -> Vec<usize> {
    struct Collector(Vec<usize>);
    impl Visit<'_> for Collector {
        fn visit_local(&mut self, local: &syn::Local) {
            if matches!(local.pat, syn::Pat::Wild(_)) {
                self.0.push(local.span().start().line);
            }
            syn::visit::visit_local(self, local);
        }
    }
    let mut collector = Collector(Vec::new());
    collector.visit_file(syntax);
    collector.0
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnusedApiParameterSite {
    pub line: usize,
    pub function: String,
    pub parameter: String,
}

/// Finds unnamed or underscore-prefixed parameters on every free function,
/// inherent method, and trait declaration, at any inline-module depth. Trait
/// implementation parameters are excluded because their shape is imposed by
/// the implemented trait rather than selected by the implementation API.
#[must_use]
pub fn unused_api_parameter_sites(syntax: &syn::File) -> Vec<UnusedApiParameterSite> {
    #[derive(Default)]
    struct Collector {
        trait_impl_depth: usize,
        sites: Vec<UnusedApiParameterSite>,
    }

    impl Collector {
        fn inspect(&mut self, signature: &syn::Signature) {
            if self.trait_impl_depth != 0 {
                return;
            }
            for argument in &signature.inputs {
                let syn::FnArg::Typed(argument) = argument else {
                    continue;
                };
                let parameter = match argument.pat.as_ref() {
                    syn::Pat::Wild(_) => Some("_".to_owned()),
                    syn::Pat::Ident(pattern) if pattern.ident.to_string().starts_with('_') => {
                        Some(pattern.ident.to_string())
                    }
                    _ => None,
                };
                if let Some(parameter) = parameter {
                    self.sites.push(UnusedApiParameterSite {
                        line: argument.span().start().line,
                        function: signature.ident.to_string(),
                        parameter,
                    });
                }
            }
        }
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let was_trait = item.trait_.is_some();
            self.trait_impl_depth += usize::from(was_trait);
            syn::visit::visit_item_impl(self, item);
            self.trait_impl_depth -= usize::from(was_trait);
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            self.inspect(&item.sig);
            syn::visit::visit_item_fn(self, item);
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            self.inspect(&item.sig);
            syn::visit::visit_impl_item_fn(self, item);
        }

        fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
            self.inspect(&item.sig);
            syn::visit::visit_trait_item_fn(self, item);
        }
    }

    let mut collector = Collector::default();
    collector.visit_file(syntax);
    collector.sites
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnonymousOutcomeSite {
    pub line: usize,
    pub item: String,
    pub width: usize,
    pub alias: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IgnoredErrorBindingSite {
    pub line: usize,
    pub binding: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApiContractFacts {
    pub anonymous_outcomes: Vec<AnonymousOutcomeSite>,
    pub ignored_error_bindings: Vec<IgnoredErrorBindingSite>,
}

fn anonymous_outcome_tuple_width(output: &syn::Type) -> Option<usize> {
    let mut pending = vec![output];
    while let Some(candidate) = pending.pop() {
        let syn::Type::Path(path) = candidate else {
            continue;
        };
        let Some(container) = path.path.segments.last() else {
            continue;
        };
        if !matches!(container.ident.to_string().as_str(), "Result" | "Option") {
            continue;
        }
        let syn::PathArguments::AngleBracketed(arguments) = &container.arguments else {
            continue;
        };
        for argument in &arguments.args {
            let syn::GenericArgument::Type(argument) = argument else {
                continue;
            };
            if let syn::Type::Tuple(tuple) = argument
                && tuple.elems.len() >= 3
            {
                return Some(tuple.elems.len());
            }
            pending.push(argument);
        }
    }
    None
}

#[must_use]
pub fn api_contract_facts(syntax: &syn::File) -> ApiContractFacts {
    #[derive(Default)]
    struct Collector(ApiContractFacts);
    impl Collector {
        fn signature(&mut self, signature: &syn::Signature) {
            let syn::ReturnType::Type(_, output) = &signature.output else {
                return;
            };
            if let Some(width) = anonymous_outcome_tuple_width(output) {
                self.0.anonymous_outcomes.push(AnonymousOutcomeSite {
                    line: output.span().start().line,
                    item: signature.ident.to_string(),
                    width,
                    alias: false,
                });
            }
        }
    }
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            self.signature(&item.sig);
            syn::visit::visit_item_fn(self, item);
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            self.signature(&item.sig);
            syn::visit::visit_impl_item_fn(self, item);
        }
        fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
            self.signature(&item.sig);
            syn::visit::visit_trait_item_fn(self, item);
        }
        fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
            let width = match item.ty.as_ref() {
                syn::Type::Tuple(tuple) if tuple.elems.len() >= 3 => Some(tuple.elems.len()),
                other => anonymous_outcome_tuple_width(other),
            };
            if let Some(width) = width {
                self.0.anonymous_outcomes.push(AnonymousOutcomeSite {
                    line: item.ty.span().start().line,
                    item: item.ident.to_string(),
                    width,
                    alias: true,
                });
            }
            syn::visit::visit_item_type(self, item);
        }
        fn visit_pat_tuple_struct(&mut self, pattern: &'ast syn::PatTupleStruct) {
            if pattern
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "Err")
            {
                let mut pending = pattern.elems.iter().collect::<Vec<_>>();
                while let Some(candidate) = pending.pop() {
                    match candidate {
                        syn::Pat::Ident(binding) if binding.ident.to_string().starts_with('_') => {
                            self.0.ignored_error_bindings.push(IgnoredErrorBindingSite {
                                line: binding.span().start().line,
                                binding: binding.ident.to_string(),
                            });
                        }
                        syn::Pat::Tuple(tuple) => pending.extend(tuple.elems.iter()),
                        syn::Pat::TupleStruct(tuple) => pending.extend(tuple.elems.iter()),
                        syn::Pat::Slice(slice) => pending.extend(slice.elems.iter()),
                        syn::Pat::Reference(reference) => pending.push(reference.pat.as_ref()),
                        syn::Pat::Type(typed) => pending.push(typed.pat.as_ref()),
                        syn::Pat::Paren(paren) => pending.push(paren.pat.as_ref()),
                        _ => {}
                    }
                }
            }
            syn::visit::visit_pat_tuple_struct(self, pattern);
        }
    }
    let mut collector = Collector::default();
    collector.visit_file(syntax);
    collector.0
}

pub fn defines(syntax: &syn::File, expected: &str) -> bool {
    let mut visitor = DefinitionVisitor {
        expected,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn macro_tagged_ident_arguments(syntax: &syn::File, expected: &str) -> Vec<Vec<String>> {
    nested_items(syntax)
        .into_iter()
        .filter_map(|item| {
            let syn::Item::Macro(item) = item else {
                return None;
            };
            item.mac
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == expected)
                .then_some(&item.mac.tokens)
        })
        .filter_map(|tokens| {
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                .parse2(tokens.clone())
                .ok()
        })
        .filter_map(|arguments| {
            arguments
                .iter()
                .map(|argument| match argument {
                    syn::Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
                    syn::Expr::Call(call) => match call.func.as_ref() {
                        syn::Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
        })
        .collect()
}

pub fn defines_type(syntax: &syn::File, expected: &str) -> bool {
    struct TypeDefinition<'a> {
        expected: &'a str,
        found: bool,
    }

    impl Visit<'_> for TypeDefinition<'_> {
        fn visit_item(&mut self, item: &syn::Item) {
            self.found |= match item {
                syn::Item::Enum(item) => item.ident == self.expected,
                syn::Item::Struct(item) => item.ident == self.expected,
                syn::Item::Union(item) => item.ident == self.expected,
                _ => false,
            };
            if !self.found {
                syn::visit::visit_item(self, item);
            }
        }
    }

    let mut visitor = TypeDefinition {
        expected,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn references_ident(syntax: &syn::File, expected: &str) -> bool {
    let mut visitor = ReferenceVisitor {
        expected,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn function_names_with_prefix(syntax: &syn::File, prefix: &str) -> Vec<String> {
    struct Collector<'prefix> {
        prefix: &'prefix str,
        names: Vec<String>,
    }

    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            if !attrs_are_test_context(&function.attrs)
                && function.sig.ident.to_string().starts_with(self.prefix)
            {
                self.names.push(function.sig.ident.to_string());
            }
            syn::visit::visit_item_fn(self, function);
        }

        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            if !attrs_are_test_context(&function.attrs)
                && function.sig.ident.to_string().starts_with(self.prefix)
            {
                self.names.push(function.sig.ident.to_string());
            }
            syn::visit::visit_impl_item_fn(self, function);
        }

        fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
            if !attrs_are_test_context(&function.attrs)
                && function.sig.ident.to_string().starts_with(self.prefix)
            {
                self.names.push(function.sig.ident.to_string());
            }
            syn::visit::visit_trait_item_fn(self, function);
        }
    }

    let mut collector = Collector {
        prefix,
        names: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.names
}

pub fn expression_identifiers(expression: &syn::Expr) -> std::collections::BTreeSet<String> {
    let mut visitor = IdentifierCollector::default();
    visitor.visit_expr(expression);
    visitor.0
}

pub fn type_identifiers(ty: &syn::Type) -> std::collections::BTreeSet<String> {
    let mut visitor = IdentifierCollector::default();
    visitor.visit_type(ty);
    visitor.0
}

pub fn token_identifiers(tokens: proc_macro2::TokenStream) -> std::collections::BTreeSet<String> {
    let mut identifiers = std::collections::BTreeSet::new();
    let mut pending = vec![tokens];
    while let Some(tokens) = pending.pop() {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    identifiers.insert(ident.to_string());
                }
                proc_macro2::TokenTree::Group(group) => pending.push(group.stream()),
                proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
            }
        }
    }
    identifiers
}

pub fn calls(syntax: &syn::File, expected: &[&str]) -> bool {
    let mut visitor = CallVisitor {
        expected,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn struct_has_field_type(
    syntax: &syn::File,
    structure: &str,
    field: &str,
    expected_type_path: &[&str],
) -> bool {
    let mut visitor = StructFieldVisitor {
        structure,
        field,
        expected_type_path,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn has_nested_type(syntax: &syn::File, outer: &str, inner: &str) -> bool {
    let mut visitor = NestedTypeVisitor {
        outer,
        inner,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn has_unsafe_impl(syntax: &syn::File, trait_name: &str) -> bool {
    let mut visitor = UnsafeImplVisitor {
        trait_name,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

pub fn enum_variant_names(
    syntax: &syn::File,
    enum_name: &str,
) -> std::collections::BTreeSet<String> {
    nested_items(syntax)
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Enum(item) if item.ident == enum_name => Some(
                item.variants
                    .iter()
                    .map(|variant| variant.ident.to_string())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

pub fn type_name(ty: &syn::Type) -> Option<String> {
    let syn::Type::Path(path) = ty else {
        return None;
    };
    path.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

pub fn named_struct_fields(syntax: &syn::File, owner: &str) -> std::collections::BTreeSet<String> {
    syntax
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Struct(item) if item.ident == owner => Some(
                item.fields
                    .iter()
                    .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

pub fn parameter_is_consumed(
    syntax: &syn::File,
    function_name: &str,
    parameter_name: &str,
    method: bool,
) -> bool {
    struct Finder<'a> {
        function_name: &'a str,
        parameter_name: &'a str,
        method: bool,
        found: bool,
    }

    impl Finder<'_> {
        fn inspect(&mut self, signature: &syn::Signature) {
            if signature.ident != self.function_name {
                return;
            }
            self.found |= signature.inputs.iter().any(|argument| {
                let syn::FnArg::Typed(argument) = argument else {
                    return false;
                };
                let syn::Pat::Ident(identifier) = argument.pat.as_ref() else {
                    return false;
                };
                identifier.ident == self.parameter_name
                    && !matches!(argument.ty.as_ref(), syn::Type::Reference(_))
            });
        }
    }

    impl<'ast> Visit<'ast> for Finder<'_> {
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !self.method {
                self.inspect(&item.sig);
            }
            syn::visit::visit_item_fn(self, item);
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if self.method {
                self.inspect(&item.sig);
            }
            syn::visit::visit_impl_item_fn(self, item);
        }
    }

    let mut finder = Finder {
        function_name,
        parameter_name,
        method,
        found: false,
    };
    finder.visit_file(syntax);
    finder.found
}

mod source_text_policy;
use source_text_policy::path_ends_with;
pub use source_text_policy::{
    raw_rust_source_semantic_scans, raw_rust_source_semantic_scans_with_readers,
    source_text_reader_functions,
};

struct DefinitionVisitor<'a> {
    expected: &'a str,
    found: bool,
}

impl Visit<'_> for DefinitionVisitor<'_> {
    fn visit_item(&mut self, item: &syn::Item) {
        self.found |= match item {
            syn::Item::Const(item) => item.ident == self.expected,
            syn::Item::Enum(item) => item.ident == self.expected,
            syn::Item::Fn(item) => item.sig.ident == self.expected,
            syn::Item::Static(item) => item.ident == self.expected,
            syn::Item::Struct(item) => item.ident == self.expected,
            syn::Item::Trait(item) => item.ident == self.expected,
            syn::Item::TraitAlias(item) => item.ident == self.expected,
            syn::Item::Type(item) => item.ident == self.expected,
            syn::Item::Union(item) => item.ident == self.expected,
            _ => false,
        };
        if !self.found {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &syn::ImplItemFn) {
        self.found |= item.sig.ident == self.expected;
        if !self.found {
            syn::visit::visit_impl_item_fn(self, item);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &syn::TraitItemFn) {
        self.found |= item.sig.ident == self.expected;
        if !self.found {
            syn::visit::visit_trait_item_fn(self, item);
        }
    }
}

struct ReferenceVisitor<'a> {
    expected: &'a str,
    found: bool,
}

impl Visit<'_> for ReferenceVisitor<'_> {
    fn visit_path(&mut self, path: &syn::Path) {
        self.found |= path
            .segments
            .iter()
            .any(|segment| segment.ident == self.expected);
        if !self.found {
            syn::visit::visit_path(self, path);
        }
    }

    fn visit_ident(&mut self, ident: &proc_macro2::Ident) {
        self.found |= ident == self.expected;
    }
}

struct CallVisitor<'a> {
    expected: &'a [&'a str],
    found: bool,
}

impl Visit<'_> for CallVisitor<'_> {
    fn visit_expr_call(&mut self, call: &syn::ExprCall) {
        self.found |= matches!(call.func.as_ref(), syn::Expr::Path(path) if path_ends_with(&path.path, self.expected));
        if !self.found {
            syn::visit::visit_expr_call(self, call);
        }
    }

    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        self.found |= self
            .expected
            .last()
            .is_some_and(|expected| call.method == expected);
        if !self.found {
            syn::visit::visit_expr_method_call(self, call);
        }
    }
}

struct StructFieldVisitor<'a> {
    structure: &'a str,
    field: &'a str,
    expected_type_path: &'a [&'a str],
    found: bool,
}

impl Visit<'_> for StructFieldVisitor<'_> {
    fn visit_item_struct(&mut self, item: &syn::ItemStruct) {
        if item.ident == self.structure {
            self.found = item.fields.iter().any(|field| {
                field
                    .ident
                    .as_ref()
                    .is_some_and(|ident| ident == self.field)
                    && type_references_path(&field.ty, self.expected_type_path)
            });
        }
        if !self.found {
            syn::visit::visit_item_struct(self, item);
        }
    }
}

fn type_references_path(ty: &syn::Type, expected: &[&str]) -> bool {
    fn matches_nested_type(ty: &syn::Type, expected: &[&str]) -> bool {
        let syn::Type::Path(path) = ty else {
            return false;
        };
        let Some(segment) = path.path.segments.last() else {
            return false;
        };
        if segment.ident != expected[0] {
            return false;
        }
        if expected.len() == 1 {
            return true;
        }
        let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
            return false;
        };
        arguments.args.iter().any(|argument| {
            matches!(argument, syn::GenericArgument::Type(inner) if matches_nested_type(inner, &expected[1..]))
        })
    }

    if !expected.is_empty() && matches_nested_type(ty, expected) {
        return true;
    }
    struct Visitor<'a> {
        expected: &'a [&'a str],
        found: bool,
    }
    impl Visit<'_> for Visitor<'_> {
        fn visit_path(&mut self, path: &syn::Path) {
            self.found |= path_ends_with(path, self.expected);
            if !self.found {
                syn::visit::visit_path(self, path);
            }
        }
    }
    let mut visitor = Visitor {
        expected,
        found: false,
    };
    visitor.visit_type(ty);
    visitor.found
}

pub fn type_references_ident(ty: &syn::Type, expected: &str) -> bool {
    type_references_path(ty, &[expected])
}

pub fn pattern_references_ident(pattern: &syn::Pat, expected: &str) -> bool {
    let mut visitor = ReferenceVisitor {
        expected,
        found: false,
    };
    visitor.visit_pat(pattern);
    visitor.found
}

struct NestedTypeVisitor<'a> {
    outer: &'a str,
    inner: &'a str,
    found: bool,
}

impl Visit<'_> for NestedTypeVisitor<'_> {
    fn visit_type_path(&mut self, ty: &syn::TypePath) {
        if ty
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == self.outer)
        {
            self.found |= ty
                .path
                .segments
                .last()
                .and_then(|segment| match &segment.arguments {
                    syn::PathArguments::AngleBracketed(arguments) => Some(arguments),
                    _ => None,
                })
                .is_some_and(|arguments| {
                    arguments.args.iter().any(|argument| {
                        matches!(argument, syn::GenericArgument::Type(inner) if type_references_path(inner, &[self.inner]))
                    })
                });
        }
        if !self.found {
            syn::visit::visit_type_path(self, ty);
        }
    }
}

struct UnsafeImplVisitor<'a> {
    trait_name: &'a str,
    found: bool,
}

impl Visit<'_> for UnsafeImplVisitor<'_> {
    fn visit_item_impl(&mut self, item: &syn::ItemImpl) {
        self.found |= item.unsafety.is_some()
            && item
                .trait_
                .as_ref()
                .is_some_and(|(path, _)| path_ends_with(path, &[self.trait_name]));
        if !self.found {
            syn::visit::visit_item_impl(self, item);
        }
    }
}
