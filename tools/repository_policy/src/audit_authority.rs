use crate::rust_semantics::{
    ScopeDepth, attrs_are_test_context, collect_pattern_identifiers, is_production_scope,
    type_identifiers, type_references_ident, visit_const_scoped_item, visit_const_scoped_static,
    visit_test_scoped_module,
};
use proc_macro2::Span;
use quote::ToTokens;
use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditAuthorityKind {
    CoherentStatsAuthority,
    InteriorMutabilityAuthority,
    TestStateAuthority,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditAuthorityFinding {
    pub kind: AuditAuthorityKind,
    pub path: String,
    pub line: usize,
    pub item: String,
    pub cfg_domain: String,
    pub detail: String,
}

fn source_line(span: Span) -> usize {
    span.start().line
}

fn attribute_requires_test(attribute: &syn::Attribute) -> bool {
    crate::attributes_require_test(std::slice::from_ref(attribute))
}

fn attribute_is_test_context(attribute: &syn::Attribute) -> bool {
    attrs_are_test_context(std::slice::from_ref(attribute))
}

fn cfg_attribute_has_string(attribute: &syn::Attribute, expected: &str) -> bool {
    let mut pending = vec![attribute.meta.clone()];
    while let Some(meta) = pending.pop() {
        match meta {
            syn::Meta::NameValue(value)
                if matches!(
                &value.value,
                    syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(value), .. })
                        if value.value() == expected
                ) =>
            {
                return true;
            }
            syn::Meta::List(list) => {
                if let Ok(nested) = list.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                ) {
                    pending.extend(nested);
                }
            }
            syn::Meta::NameValue(_) | syn::Meta::Path(_) => {}
        }
    }
    false
}
fn interior_mutability_name(name: &str) -> bool {
    matches!(name, "Cell" | "RefCell")
}
fn unsafe_cell_name(name: &str) -> bool {
    name == "UnsafeCell"
}
pub fn reviewed_synchronization_owner_names(syntax: &syn::File) -> BTreeSet<String> {
    struct Collector(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
            let Some((trait_path, _)) = implementation.trait_.as_ref() else {
                syn::visit::visit_item_impl(self, implementation);
                return;
            };
            let classified = trait_path.segments.last().is_some_and(|segment| {
                matches!(
                    segment.ident.to_string().as_str(),
                    "ReviewedSynchronizationOwnerV1" | "SealedConsumingTransactionV1"
                )
            });
            if classified
                && let syn::Type::Path(owner) = implementation.self_ty.as_ref()
                && let Some(segment) = owner.path.segments.last()
            {
                self.0.insert(segment.ident.to_string());
            }
            syn::visit::visit_item_impl(self, implementation);
        }
    }
    let mut collector = Collector(BTreeSet::new());
    collector.visit_file(syntax);
    collector.0
}

/// Discovers production interior-mutability surfaces over the complete nested syntax tree.
#[must_use]
pub fn analyze_interior_mutability_file(
    path: &str,
    syntax: &syn::File,
    production_source: bool,
) -> Vec<AuditAuthorityFinding> {
    struct Collector<'a> {
        path: &'a str,
        production_source: bool,
        test_depth: ScopeDepth,
        const_depth: ScopeDepth,
        function_depth: usize,
        generic_scopes: Vec<BTreeSet<String>>,
        findings: Vec<AuditAuthorityFinding>,
    }
    impl Collector<'_> {
        fn production(&self) -> bool {
            is_production_scope(self.production_source, &self.test_depth, &self.const_depth)
        }
        fn enter_generics(&mut self, generics: &syn::Generics) {
            self.generic_scopes.push(
                generics
                    .params
                    .iter()
                    .filter_map(|parameter| match parameter {
                        syn::GenericParam::Type(parameter) => Some(parameter.ident.to_string()),
                        _ => None,
                    })
                    .collect(),
            );
        }
        fn generic_shadows(&self, path: &syn::Path) -> bool {
            path.leading_colon.is_none()
                && path.segments.len() == 1
                && self.generic_scopes.iter().rev().any(|scope| {
                    path.segments
                        .first()
                        .is_some_and(|segment| scope.contains(&segment.ident.to_string()))
                })
        }
    }
    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            visit_test_scoped_module(self.test_depth.clone(), self, item);
        }
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            self.enter_generics(&item.generics);
            syn::visit::visit_item_struct(self, item);
            self.generic_scopes.pop();
        }
        fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
            self.enter_generics(&item.generics);
            syn::visit::visit_item_enum(self, item);
            self.generic_scopes.pop();
        }
        fn visit_field(&mut self, field: &'ast syn::Field) {
            let test = self.test_depth.enter_test(&field.attrs);
            syn::visit::visit_field(self, field);
            self.test_depth.leave_test(test);
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let test = self.test_depth.enter_test(&item.attrs);
            self.enter_generics(&item.generics);
            syn::visit::visit_item_impl(self, item);
            self.generic_scopes.pop();
            self.test_depth.leave_test(test);
        }
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            self.enter_generics(&item.sig.generics);
            self.function_depth += 1;
            syn::visit::visit_item_fn(self, item);
            self.function_depth -= 1;
            self.generic_scopes.pop();
            self.test_depth.leave_test(test);
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            self.enter_generics(&item.sig.generics);
            self.function_depth += 1;
            syn::visit::visit_impl_item_fn(self, item);
            self.function_depth -= 1;
            self.generic_scopes.pop();
            self.test_depth.leave_test(test);
        }
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            visit_const_scoped_item(self.const_depth.clone(), self, item);
        }
        fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
            visit_const_scoped_static(self.const_depth.clone(), self, item);
        }
        fn visit_path(&mut self, candidate: &'ast syn::Path) {
            if self.production()
                && self.function_depth == 0
                && !self.generic_shadows(candidate)
                && let Some(finding) =
                    analyze_interior_mutability_path(self.path, String::new(), candidate)
            {
                self.findings.push(finding);
            }
            syn::visit::visit_path(self, candidate);
        }
        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            if self.production()
                && let Some(finding) =
                    analyze_interior_mutability_macro(self.path, String::new(), item)
            {
                self.findings.push(finding);
            }
            syn::visit::visit_macro(self, item);
        }
    }
    let mut collector = Collector {
        path,
        production_source,
        test_depth: ScopeDepth::default(),
        const_depth: ScopeDepth::default(),
        function_depth: 0,
        generic_scopes: Vec::new(),
        findings: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.findings
}
pub fn analyze_test_only_mutator(
    path: &str,
    source_is_test_support: bool,
    cfg_domain: String,
    attrs: &[syn::Attribute],
    signature: &syn::Signature,
    block: &syn::Block,
) -> Option<AuditAuthorityFinding> {
    let mut mutation = TestMutationSurface::new(signature);
    mutation.visit_block(block);
    if source_is_test_support
        || attrs.iter().any(|attr| attr.path().is_ident("test"))
        || !attrs.iter().any(attribute_requires_test)
        || !mutation.found
    {
        return None;
    }
    Some(AuditAuthorityFinding {
        kind: AuditAuthorityKind::TestStateAuthority,
        path: path.to_string(),
        line: source_line(signature.span()),
        item: signature.ident.to_string(),
        cfg_domain,
        detail: "test-only state mutation belongs in a test-support module and must enter through production lifecycle APIs"
            .to_string(),
    })
}
struct TestMutationSurface {
    found: bool,
    mutable_inputs: BTreeSet<String>,
    authority_bindings: BTreeSet<String>,
}
impl TestMutationSurface {
    fn new(signature: &syn::Signature) -> Self {
        let mut mutable_inputs = BTreeSet::new();
        for input in &signature.inputs {
            match input {
                syn::FnArg::Receiver(receiver)
                    if receiver.mutability.is_some()
                        || matches!(receiver.kind, syn::ReceiverKind::Reference(_, _, Some(_))) =>
                {
                    mutable_inputs.insert("self".to_string());
                }
                syn::FnArg::Typed(argument) if type_is_mutable_reference(&argument.ty) => {
                    collect_pattern_identifiers(&argument.pat, &mut mutable_inputs);
                }
                _ => {}
            }
        }
        let found = !mutable_inputs.is_empty();
        Self {
            found,
            mutable_inputs,
            authority_bindings: BTreeSet::new(),
        }
    }
    fn externally_mutable_root(&self, expression: &syn::Expr) -> bool {
        expression_root_identifier(expression).is_some_and(|root| {
            self.mutable_inputs.contains(&root) || self.authority_bindings.contains(&root)
        })
    }
    fn protocol_mutation_receiver(&self, expression: &syn::Expr) -> bool {
        self.externally_mutable_root(expression)
            || expression_root_identifier(expression).as_deref() == Some("self")
    }
}
impl<'ast> Visit<'ast> for TestMutationSurface {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if local_acquires_authority(local) {
            collect_pattern_identifiers(&local.pat, &mut self.authority_bindings);
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
        self.found |= self.externally_mutable_root(&assignment.left);
        syn::visit::visit_expr_assign(self, assignment);
    }
    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if matches!(
            binary.op,
            syn::BinOp::AddAssign(_)
                | syn::BinOp::SubAssign(_)
                | syn::BinOp::MulAssign(_)
                | syn::BinOp::DivAssign(_)
                | syn::BinOp::RemAssign(_)
                | syn::BinOp::BitXorAssign(_)
                | syn::BinOp::BitAndAssign(_)
                | syn::BinOp::BitOrAssign(_)
                | syn::BinOp::ShlAssign(_)
                | syn::BinOp::ShrAssign(_)
        ) {
            self.found |= self.externally_mutable_root(&binary.left);
        }
        syn::visit::visit_expr_binary(self, binary);
    }
    fn visit_expr_reference(&mut self, reference: &'ast syn::ExprReference) {
        self.found |=
            reference.mutability.is_some() && self.externally_mutable_root(&reference.expr);
        syn::visit::visit_expr_reference(self, reference);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        let root = expression_root_identifier(&call.receiver);
        self.found |= root
            .as_ref()
            .is_some_and(|root| self.mutable_inputs.contains(root))
            || (is_known_interior_mutation(&name)
                && self.protocol_mutation_receiver(&call.receiver));
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.found |= call.args.iter().any(|argument| {
            self.externally_mutable_root(argument)
                || matches!(argument, syn::Expr::Reference(reference)
                    if reference.mutability.is_some()
                        && self.externally_mutable_root(&reference.expr))
        });
        syn::visit::visit_expr_call(self, call);
    }
}
fn local_acquires_authority(local: &syn::Local) -> bool {
    let Some(initializer) = &local.init else {
        return false;
    };
    initializer_acquires_authority(&initializer.expr)
}
fn type_is_mutable_reference(ty: &syn::Type) -> bool {
    let mut current = ty;
    loop {
        match current {
            syn::Type::Reference(reference) => return reference.mutability.is_some(),
            syn::Type::Group(group) => current = &group.elem,
            syn::Type::Paren(paren) => current = &paren.elem,
            _ => return false,
        }
    }
}
fn initializer_acquires_authority(expression: &syn::Expr) -> bool {
    struct Acquisition(bool);
    impl<'ast> Visit<'ast> for Acquisition {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref() {
                self.0 |= path.path.segments.last().is_some_and(|segment| {
                    matches!(
                        segment.ident.to_string().as_str(),
                        "lock_authority" | "lock_authority_or_shutdown"
                    )
                });
            }
            syn::visit::visit_expr_call(self, call);
        }
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.0 |= matches!(call.method.to_string().as_str(), "lock" | "try_lock");
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    let mut acquisition = Acquisition(false);
    acquisition.visit_expr(expression);
    acquisition.0
}
fn expression_root_identifier(expression: &syn::Expr) -> Option<String> {
    let mut current = expression;
    loop {
        match current {
            syn::Expr::Path(path) => {
                return path
                    .path
                    .segments
                    .first()
                    .map(|segment| segment.ident.to_string());
            }
            syn::Expr::Field(field) => current = &field.base,
            syn::Expr::Index(index) => current = &index.expr,
            syn::Expr::Paren(paren) => current = &paren.expr,
            syn::Expr::Group(group) => current = &group.expr,
            syn::Expr::Reference(reference) => current = &reference.expr,
            syn::Expr::Unary(unary) => current = &unary.expr,
            _ => return None,
        }
    }
}
fn is_known_interior_mutation(name: &str) -> bool {
    matches!(
        name,
        "store"
            | "swap"
            | "compare_exchange"
            | "compare_exchange_weak"
            | "set"
            | "replace"
            | "take"
    ) || name.starts_with("fetch_")
}
fn interior_mutability_finding(
    path: &str,
    cfg_domain: String,
    span: proc_macro2::Span,
    item: String,
) -> AuditAuthorityFinding {
    AuditAuthorityFinding {
        kind: AuditAuthorityKind::InteriorMutabilityAuthority,
        path: path.to_string(),
        line: source_line(span),
        item,
        cfg_domain,
        detail: "Cell/RefCell/UnsafeCell authority must be removed or registered in the reviewed inventory"
            .to_string(),
    }
}
pub fn analyze_interior_mutability_path(
    path: &str,
    cfg_domain: String,
    candidate: &syn::Path,
) -> Option<AuditAuthorityFinding> {
    let segment = candidate
        .segments
        .iter()
        .find(|segment| interior_mutability_name(&segment.ident.to_string()))?;
    Some(interior_mutability_finding(
        path,
        cfg_domain,
        segment.ident.span(),
        segment.ident.to_string(),
    ))
}
fn token_stream_interior_mutability(tokens: proc_macro2::TokenStream) -> Vec<syn::Ident> {
    let mut found = Vec::new();
    let mut pending = vec![tokens];
    while let Some(tokens) = pending.pop() {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident)
                    if interior_mutability_name(&ident.to_string())
                        || unsafe_cell_name(&ident.to_string()) =>
                {
                    found.push(ident)
                }
                proc_macro2::TokenTree::Group(group) => pending.push(group.stream()),
                proc_macro2::TokenTree::Ident(_)
                | proc_macro2::TokenTree::Punct(_)
                | proc_macro2::TokenTree::Literal(_) => {}
            }
        }
    }
    found
}
pub fn analyze_interior_mutability_macro(
    path: &str,
    cfg_domain: String,
    item: &syn::Macro,
) -> Option<AuditAuthorityFinding> {
    let identifiers = token_stream_interior_mutability(item.tokens.clone());
    let first = identifiers.first()?.clone();
    let macro_name = item
        .path
        .segments
        .last()
        .map(|segment| segment.ident.to_string());
    let is_thread_local = matches!(
        macro_name.as_deref(),
        Some("thread_local" | "authority_thread_local")
    );
    if !is_thread_local {
        return Some(interior_mutability_finding(
            path,
            cfg_domain,
            first.span(),
            format!("{}! interior-mutability token", item.path.to_token_stream()),
        ));
    }
    let parsed = match syn::parse2::<syn::File>(item.tokens.clone()) {
        Ok(parsed) => parsed,
        Err(_) => {
            return Some(interior_mutability_finding(
                path,
                cfg_domain,
                first.span(),
                "unparseable thread_local! authority".to_string(),
            ));
        }
    };
    for parsed_item in parsed.items {
        let syn::Item::Static(_) = parsed_item else {
            return Some(interior_mutability_finding(
                path,
                cfg_domain,
                first.span(),
                "thread_local! non-static item".to_string(),
            ));
        };
        // `Cell` and `RefCell` are permitted only because the parsed
        // declaration is physically thread-local. Cross-thread interior
        // mutability and every `UnsafeCell` remain governed by the separate
        // structural unsafe/safety-contract audit.
    }
    None
}
pub fn analyze_struct(
    path: &str,
    cfg_domain: String,
    item: &syn::ItemStruct,
    reviewed_synchronization_owners: &BTreeSet<String>,
) -> Vec<AuditAuthorityFinding> {
    let mut authority_findings = Vec::new();
    for field in &item.fields {
        let mut surface = MutableAuthoritySurface::default();
        surface.visit_type(&field.ty);
        if surface.ref_cell {
            authority_findings.push(AuditAuthorityFinding {
                kind: AuditAuthorityKind::InteriorMutabilityAuthority,
                path: path.to_string(),
                line: source_line(field.span()),
                item: item.ident.to_string(),
                cfg_domain: cfg_domain.clone(),
                detail: "reservation ownership must use consuming typestate, not RefCell"
                    .to_string(),
            });
        }
        if type_references_ident(&field.ty, "UnsafeCell")
            && !reviewed_synchronization_owners.contains(&item.ident.to_string())
        {
            authority_findings.push(interior_mutability_finding(
                path,
                cfg_domain.clone(),
                field.span(),
                item.ident.to_string(),
            ));
        }
        if field.attrs.iter().any(attribute_is_test_context)
            && !field
                .attrs
                .iter()
                .any(|attr| cfg_attribute_has_string(attr, "authority-audit"))
            && surface.mutable_authority
        {
            authority_findings.push(AuditAuthorityFinding {
                kind: AuditAuthorityKind::TestStateAuthority,
                path: path.to_string(),
                line: source_line(field.span()),
                item: item.ident.to_string(),
                cfg_domain: cfg_domain.clone(),
                detail: "cfg(test) mutable fields may not duplicate production authority"
                    .to_string(),
            });
        }
    }
    if item.ident != "Snapshot" {
        return authority_findings;
    }
    authority_findings.extend(
        item.fields
            .iter()
            .filter(|field| {
                type_identifiers(&field.ty)
                    .iter()
                    .any(|identifier| identifier.starts_with("Atomic"))
            })
            .map(|field| AuditAuthorityFinding {
                kind: AuditAuthorityKind::CoherentStatsAuthority,
                path: path.to_string(),
                line: source_line(field.span()),
                item: item.ident.to_string(),
                cfg_domain: cfg_domain.clone(),
                detail: "stats snapshots require mutex-protected plain fields".to_string(),
            }),
    );
    authority_findings
}

#[derive(Default)]
struct MutableAuthoritySurface {
    mutable_authority: bool,
    ref_cell: bool,
}
impl<'ast> Visit<'ast> for MutableAuthoritySurface {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        for segment in &path.segments {
            let name = segment.ident.to_string();
            if name == "RefCell" {
                self.ref_cell = true;
            }
            if interior_mutability_name(&name)
                || name.starts_with("Atomic")
                || name.ends_with("Mutex")
            {
                self.mutable_authority = true;
            }
        }
        syn::visit::visit_path(self, path);
    }
}

#[cfg(test)]
mod tests {
    use super::{AuditAuthorityKind, analyze_struct, analyze_test_only_mutator};
    use std::collections::BTreeSet;

    #[test]
    fn renamed_deep_test_mutator_cannot_hide_external_authority() {
        let syntax = syn::parse_file(
            "#[cfg(all(test, unix))] fn renamed_hidden(owner: &mut u64) { *owner += 1; }",
        )
        .expect("parse renamed authority fixture");
        let function = syntax
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(function) => Some(function),
                _ => None,
            })
            .expect("fixture function");
        let finding = analyze_test_only_mutator(
            "renamed/deep/authority.rs",
            false,
            String::new(),
            &function.attrs,
            &function.sig,
            &function.block,
        )
        .expect("test mutator must be rejected");
        assert_eq!(finding.kind, AuditAuthorityKind::TestStateAuthority);
    }

    #[test]
    fn renamed_deep_owner_cannot_hide_ref_cell_authority() {
        let syntax = syn::parse_file("struct ArbitraryLease { hidden: std::cell::RefCell<u64> }")
            .expect("parse renamed RefCell fixture");
        let item = match &syntax.items[0] {
            syn::Item::Struct(item) => item,
            _ => panic!("fixture must be a struct"),
        };
        let findings = analyze_struct(
            "renamed/deep/lease.rs",
            String::new(),
            item,
            &BTreeSet::new(),
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.detail.contains("consuming typestate")),
            "RefCell authority escaped after its owner was renamed"
        );
    }
}
