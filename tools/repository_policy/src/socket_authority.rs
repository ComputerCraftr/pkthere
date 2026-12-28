use crate::rust_semantics::{self, ScopeDepth, attrs_are_test_context, visit_test_scoped_module};
use proc_macro2::Span;
use quote::ToTokens;
use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketAuthorityKind {
    SocketLifecycleAuthority,
    ManagerVersionAuthority,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocketAuthorityFinding {
    pub kind: SocketAuthorityKind,
    pub path: String,
    pub line: usize,
    pub item: String,
    pub cfg_domain: String,
    pub detail: String,
}
fn source_line(span: Span) -> usize {
    span.start().line
}
pub fn socket_type_aliases(file: &syn::File) -> BTreeSet<String> {
    let mut aliases = BTreeSet::from(["Socket".to_string()]);
    for item in &file.items {
        if let syn::Item::Use(item_use) = item {
            collect_socket_aliases(&item_use.tree, &[], &mut aliases);
        }
    }
    aliases
}
fn collect_socket_aliases(
    tree: &syn::UseTree,
    initial_prefix: &[String],
    aliases: &mut BTreeSet<String>,
) {
    let mut pending = vec![(tree, initial_prefix.to_owned())];
    while let Some((tree, mut prefix)) = pending.pop() {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                pending.push((&path.tree, prefix));
            }
            syn::UseTree::Name(name)
                if prefix.as_slice() == ["socket2"] && name.ident == "Socket" =>
            {
                aliases.insert(name.ident.to_string());
            }
            syn::UseTree::Rename(rename)
                if prefix.as_slice() == ["socket2"] && rename.ident == "Socket" =>
            {
                aliases.insert(rename.rename.to_string());
            }
            syn::UseTree::Group(group) => {
                pending.extend(group.items.iter().map(|item| (item, prefix.clone())));
            }
            syn::UseTree::Glob(_) | syn::UseTree::Name(_) | syn::UseTree::Rename(_) => {}
        }
    }
}
pub struct FunctionAnalysis<'a> {
    pub path: &'a str,
    pub owner: Option<&'a str>,
    pub function: &'a str,
    pub is_test: bool,
    pub cfg_domain: String,
    pub inputs: &'a syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    pub socket_aliases: &'a BTreeSet<String>,
    pub block: &'a syn::Block,
}
pub fn analyze_function(analysis: FunctionAnalysis<'_>) -> Vec<SocketAuthorityFinding> {
    let FunctionAnalysis {
        path,
        owner,
        function,
        is_test,
        cfg_domain,
        inputs,
        socket_aliases,
        block,
    } = analysis;
    let managed_receive_boundary =
        function == "receive" && inputs_reference_ident(inputs, "ReceiveBuffer");
    let mut findings = Vec::new();
    if !is_test
        && owner == Some("SocketManager")
        && function == "publish_prechecked"
        && !inputs_reference_ident(inputs, "VersionCapacityGuard")
    {
        findings.push(SocketAuthorityFinding {
            kind: SocketAuthorityKind::ManagerVersionAuthority,
            path: path.to_string(),
            line: source_line(block.brace_token.span.open()),
            item: format!("{function}()"),
            cfg_domain: cfg_domain.clone(),
            detail: "manager publication requires its consuming version-capacity token".to_string(),
        });
    }
    let mut visitor = SocketAuthorityVisitor {
        path,
        function,
        managed_receive_boundary,
        is_test,
        cfg_domain,
        findings,
        socket_aliases: socket_aliases.clone(),
        socket_value_names: socket_value_parameters(inputs, socket_aliases),
        receive_buffer_names: receive_buffer_parameters(inputs),
        connection_state_names: connection_bool_parameters(inputs),
        socket_send_seen: false,
        version_reservations: Vec::new(),
        version_publications: Vec::new(),
    };
    visitor.visit_block(block);
    if visitor.socket_send_seen && !visitor.connection_state_names.is_empty() {
        visitor.record(
            block.brace_token.span.open(),
            "Boolean connection-state inputs must not select socket send paths",
        );
    }
    if !visitor.version_reservations.is_empty() && !visitor.version_publications.is_empty() {
        for span in visitor
            .version_reservations
            .clone()
            .into_iter()
            .chain(visitor.version_publications.clone())
        {
            visitor.record_kind(
                SocketAuthorityKind::ManagerVersionAuthority,
                span,
                "manager version reservation and publication must be one consuming transaction",
            );
        }
    }
    visitor.findings
}
pub fn analyze_struct(
    path: &str,
    is_test_context: bool,
    cfg_domain: String,
    item: &syn::ItemStruct,
    reviewed_synchronization_owners: &BTreeSet<String>,
) -> Vec<SocketAuthorityFinding> {
    if item.ident == "SocketManager" {
        let test_only_fields = item
            .fields
            .iter()
            .filter(|field| {
                field.attrs.iter().any(|attribute| {
                    attribute.path().is_ident("cfg")
                        && attribute
                            .meta
                            .to_token_stream()
                            .to_string()
                            .split(|character: char| !character.is_ascii_alphanumeric())
                            .any(|token| token == "test")
                })
            })
            .map(|field| {
                field
                    .ident
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "<unnamed>".to_string())
            })
            .collect::<Vec<_>>();
        if !test_only_fields.is_empty() {
            return vec![SocketAuthorityFinding {
                kind: SocketAuthorityKind::SocketLifecycleAuthority,
                path: path.to_string(),
                line: source_line(item.ident.span()),
                item: item.ident.to_string(),
                cfg_domain,
                detail: format!(
                    "SocketManager cannot carry test-only lifecycle authority fields: {}",
                    test_only_fields.join(", ")
                ),
            }];
        }
    }
    if !is_test_context
        && !reviewed_synchronization_owners.contains(&item.ident.to_string())
        && item
            .fields
            .iter()
            .any(|field| rust_semantics::type_references_ident(&field.ty, "MutexGuard"))
    {
        return vec![SocketAuthorityFinding {
            kind: SocketAuthorityKind::SocketLifecycleAuthority,
            path: path.to_string(),
            line: source_line(item.ident.span()),
            item: item.ident.to_string(),
            cfg_domain,
            detail: "topology and client-flow reservations must be logical tokens, never retained mutex guards"
                .to_string(),
        }];
    }
    Vec::new()
}

/// Applies socket sequencing and retention policy over every nested production item.
#[must_use]
pub fn analyze_socket_file(
    path: &str,
    syntax: &syn::File,
    production_source: bool,
    reviewed_synchronization_owners: &BTreeSet<String>,
) -> Vec<SocketAuthorityFinding> {
    struct Collector<'a> {
        path: &'a str,
        production_source: bool,
        test_depth: ScopeDepth,
        owner: Vec<String>,
        aliases: BTreeSet<String>,
        reviewed: &'a BTreeSet<String>,
        findings: Vec<SocketAuthorityFinding>,
    }
    impl Collector<'_> {
        fn is_test(&self, attrs: &[syn::Attribute]) -> bool {
            !self.production_source || self.test_depth.get() != 0 || attrs_are_test_context(attrs)
        }
        fn inspect_function(
            &mut self,
            signature: &syn::Signature,
            block: &syn::Block,
            is_test: bool,
        ) {
            self.findings.extend(analyze_function(FunctionAnalysis {
                path: self.path,
                owner: self.owner.last().map(String::as_str),
                function: &signature.ident.to_string(),
                is_test,
                cfg_domain: String::new(),
                inputs: &signature.inputs,
                socket_aliases: &self.aliases,
                block,
            }));
        }
    }
    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            visit_test_scoped_module(self.test_depth.clone(), self, item);
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let test = self.test_depth.enter_test(&item.attrs);
            let owner = match item.self_ty.as_ref() {
                syn::Type::Path(owner) => owner
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string()),
                _ => None,
            };
            if let Some(owner) = owner {
                self.owner.push(owner);
            }
            syn::visit::visit_item_impl(self, item);
            if matches!(item.self_ty.as_ref(), syn::Type::Path(_)) {
                self.owner.pop();
            }
            self.test_depth.leave_test(test);
        }
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            let is_test = self.is_test(&item.attrs);
            self.findings.extend(analyze_struct(
                self.path,
                is_test,
                String::new(),
                item,
                self.reviewed,
            ));
            if item.ident != "SocketStateSnapshot" {
                for field in &item.fields {
                    if field.ident.as_ref().is_some_and(|ident| {
                        ident == "listener_connected" || ident == "upstream_connected"
                    }) {
                        self.findings.push(SocketAuthorityFinding {
                            kind: SocketAuthorityKind::SocketLifecycleAuthority,
                            path: self.path.to_owned(),
                            line: source_line(field.span()),
                            item: item.ident.to_string(),
                            cfg_domain: String::new(),
                            detail:
                                "live connection state must come from ManagedSocket association"
                                    .to_owned(),
                        });
                    }
                }
            }
            syn::visit::visit_item_struct(self, item);
        }
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            let is_test = self.is_test(&[]);
            self.inspect_function(&item.sig, &item.block, is_test);
            syn::visit::visit_item_fn(self, item);
            self.test_depth.leave_test(test);
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            let is_test = self.is_test(&[]);
            self.inspect_function(&item.sig, &item.block, is_test);
            syn::visit::visit_impl_item_fn(self, item);
            self.test_depth.leave_test(test);
        }
        fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
            let test = self.test_depth.enter_test(&item.attrs);
            if let Some(block) = &item.default {
                let is_test = self.is_test(&[]);
                self.inspect_function(&item.sig, block, is_test);
            }
            syn::visit::visit_trait_item_fn(self, item);
            self.test_depth.leave_test(test);
        }
    }
    let mut collector = Collector {
        path,
        production_source,
        test_depth: ScopeDepth::default(),
        owner: Vec::new(),
        aliases: socket_type_aliases(syntax),
        reviewed: reviewed_synchronization_owners,
        findings: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.findings
}
fn connection_bool_parameters(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
) -> BTreeSet<String> {
    inputs
        .iter()
        .filter_map(|argument| {
            let syn::FnArg::Typed(argument) = argument else {
                return None;
            };
            let syn::Pat::Ident(pattern) = argument.pat.as_ref() else {
                return None;
            };
            let syn::Type::Path(ty) = argument.ty.as_ref() else {
                return None;
            };
            ty.path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "bool")
                .then(|| pattern.ident.to_string())
        })
        .collect()
}
fn socket_value_parameters(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    socket_aliases: &BTreeSet<String>,
) -> BTreeSet<String> {
    inputs
        .iter()
        .filter_map(|argument| {
            let syn::FnArg::Typed(argument) = argument else {
                return None;
            };
            let syn::Pat::Ident(pattern) = argument.pat.as_ref() else {
                return None;
            };
            let path = match argument.ty.as_ref() {
                syn::Type::Path(path) => Some(&path.path),
                syn::Type::Reference(reference) => match reference.elem.as_ref() {
                    syn::Type::Path(path) => Some(&path.path),
                    _ => None,
                },
                _ => None,
            }?;
            path.segments
                .last()
                .is_some_and(|segment| socket_aliases.contains(&segment.ident.to_string()))
                .then(|| pattern.ident.to_string())
        })
        .collect()
}
fn receive_buffer_parameters(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
) -> BTreeSet<String> {
    inputs
        .iter()
        .filter_map(|argument| {
            let syn::FnArg::Typed(argument) = argument else {
                return None;
            };
            let syn::Pat::Ident(pattern) = argument.pat.as_ref() else {
                return None;
            };
            (rust_semantics::type_references_ident(&argument.ty, "MaybeUninit")
                || rust_semantics::type_references_ident(&argument.ty, "ReceiveBuffer"))
            .then(|| pattern.ident.to_string())
        })
        .collect()
}
fn inputs_reference_ident(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    expected: &str,
) -> bool {
    inputs.iter().any(|argument| match argument {
        syn::FnArg::Receiver(_) => false,
        syn::FnArg::Typed(argument) => {
            let pattern_has = rust_semantics::pattern_references_ident(&argument.pat, expected);
            pattern_has || rust_semantics::type_references_ident(&argument.ty, expected)
        }
    })
}
struct SocketAuthorityVisitor<'a> {
    path: &'a str,
    function: &'a str,
    managed_receive_boundary: bool,
    is_test: bool,
    cfg_domain: String,
    findings: Vec<SocketAuthorityFinding>,
    socket_aliases: BTreeSet<String>,
    socket_value_names: BTreeSet<String>,
    receive_buffer_names: BTreeSet<String>,
    connection_state_names: BTreeSet<String>,
    socket_send_seen: bool,
    version_reservations: Vec<Span>,
    version_publications: Vec<Span>,
}
impl SocketAuthorityVisitor<'_> {
    fn record(&mut self, span: proc_macro2::Span, detail: &str) {
        self.record_kind(SocketAuthorityKind::SocketLifecycleAuthority, span, detail);
    }

    fn record_kind(&mut self, kind: SocketAuthorityKind, span: Span, detail: &str) {
        self.findings.push(SocketAuthorityFinding {
            kind,
            path: self.path.to_string(),
            line: source_line(span),
            item: format!("{}()", self.function),
            cfg_domain: self.cfg_domain.clone(),
            detail: detail.to_string(),
        });
    }
}
impl<'ast> Visit<'ast> for SocketAuthorityVisitor<'_> {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        if !self.is_test
            && matches!(
                ident.to_string().as_str(),
                "reopen_after_io_drain_timeout" | "IoDrainTimedOut"
            )
        {
            self.record(
                ident.span(),
                "I/O quiescence loss must poison topology and remain a typed fatal invariant",
            );
        }
        syn::visit::visit_ident(self, ident);
    }
    fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
        if self.is_test
            && expression
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "AdmittedWirePacket")
        {
            self.record(
                expression.path.span(),
                "test-only code cannot construct admitted packets; tests must invoke production parsing and admission",
            );
        }
        syn::visit::visit_expr_struct(self, expression);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let production_source = !self.is_test;
        if production_source && call.method == "try_update" {
            self.version_reservations.push(call.method.span());
        }
        if production_source && call.method == "publish_prechecked" {
            self.version_publications.push(call.method.span());
        }
        if production_source && call.method == "parse" && {
            let receiver = rust_semantics::expression_identifiers(&call.receiver);
            receiver.contains("socket") && receiver.contains("parser")
        } {
            self.record(
                call.method.span(),
                "parse_network must admit wire bytes before socket lifecycle authority is created",
            );
        }
        if production_source
            && !self.is_test
            && matches!(
                call.method.to_string().as_str(),
                "set_read_timeout" | "set_write_timeout"
            )
            && rust_semantics::expression_identifiers(&call.receiver)
                .iter()
                .any(|name| self.socket_value_names.contains(name))
        {
            self.record(
                call.method.span(),
                "production data-plane blocking is governed by bounded readiness polling",
            );
        }
        if production_source
            && !self.is_test
            && matches!(
                call.method.to_string().as_str(),
                "try_clone" | "into_raw_fd" | "into_raw_socket"
            )
        {
            self.record(
                call.method.span(),
                "runtime socket descriptors must not be cloned or escape ManagedSocket ownership",
            );
        }
        if production_source
            && !self.is_test
            && (call.method == "recv" || call.method == "recv_from")
            && rust_semantics::expression_identifiers(&call.receiver)
                .iter()
                .any(|name| self.socket_value_names.contains(name))
            && !self.managed_receive_boundary
        {
            self.record(
                call.method.span(),
                "production receive syscalls belong to ManagedSocket::receive",
            );
        }
        if production_source
            && !self.is_test
            && matches!(
                call.method.to_string().as_str(),
                "send" | "send_to" | "send_vectored" | "send_to_vectored"
            )
        {
            self.socket_send_seen = true;
        }
        if production_source
            && call.method == "set_port"
            && self.function != "resolve_route_local_ip"
        {
            self.record(
                call.method.span(),
                "logical endpoint IDs must not be synchronized through port mutation",
            );
        }
        if production_source
            && !self.is_test
            && call.method == "reconcile_destination_required"
            && self.function != "reconcile_stale_send_association_control_plane"
        {
            self.record(
                call.method.span(),
                "socket association reconciliation must complete inside ManagedSocket",
            );
        }
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let production_source = !self.is_test;
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let segments = &path.path.segments;
            let called = segments.last().map(|segment| segment.ident.to_string());
            if production_source
                && called.as_deref() == Some("drop")
                && call.args.iter().any(|argument| {
                    matches!(argument, syn::Expr::MethodCall(method) if method.method == "disconnect")
                })
            {
                self.record(
                    path.path.span(),
                    "disconnect completion cannot be discarded before its postcondition is observed",
                );
            }
            if called.as_deref() == Some("from_raw_parts")
                && self.function != "initialized_prefix"
                && call.args.first().is_some_and(|argument| {
                    rust_semantics::expression_identifiers(argument)
                        .iter()
                        .any(|name| self.receive_buffer_names.contains(name))
                })
            {
                self.record(
                    path.path.span(),
                    "initialized receive-prefix conversion belongs to an audited receive buffer",
                );
            }
            if !production_source {
                syn::visit::visit_expr_call(self, call);
                return;
            }
            if called
                .as_deref()
                .is_some_and(|name| matches!(name, "dup" | "dup2" | "dup3" | "DuplicateHandle"))
            {
                self.record(
                    path.path.span(),
                    "production descriptor duplication is forbidden outside the audited managed socket platform owner",
                );
            }
            let raw_receive = called
                .as_deref()
                .is_some_and(|name| name == "recv" || name == "recv_from")
                && (segments.iter().any(|segment| segment.ident == "socket2")
                    || segments.iter().rev().nth(1).is_some_and(|owner| {
                        self.socket_aliases.contains(&owner.ident.to_string())
                    }));
            if raw_receive && !self.managed_receive_boundary {
                self.record(
                    path.path.span(),
                    "raw socket receive APIs belong to the audited managed receive boundary",
                );
            }
            let passes_connection_state = call.args.iter().any(|argument| {
                    matches!(
                        argument,
                        syn::Expr::Path(argument_path)
                            if argument_path
                                .path
                                .get_ident()
                                .is_some_and(|ident| self.connection_state_names.contains(&ident.to_string()))
                    )
                });
            let passes_socket_authority = call.args.iter().any(|argument| {
                rust_semantics::expression_identifiers(argument)
                    .iter()
                    .any(|name| self.socket_value_names.contains(name))
            });
            if passes_connection_state && passes_socket_authority {
                self.record(
                    path.path.span(),
                    "Boolean connection-state values must not be passed into send helpers",
                );
            }
            if segments.len() == 2
                && segments[0].ident == "ManagedSocket"
                && (segments[1].ident == "new" || segments[1].ident == "from")
            {
                self.record(
                    segments[1].ident.span(),
                    "ManagedSocket adoption must use a checked explicit-state constructor",
                );
            }
            if called.as_deref() == Some("reconcile_destination_required")
                && self.function != "reconcile_stale_send_association_control_plane"
            {
                self.record(
                    path.path.span(),
                    "socket association reconciliation must complete inside ManagedSocket",
                );
            }
            if segments
                .last()
                .is_some_and(|segment| segment.ident == "send_payload")
                && call.args.iter().any(|argument| {
                    matches!(
                        argument,
                        syn::Expr::MethodCall(method)
                            if method.method == "listener_connected"
                                || method.method == "upstream_connected"
                    )
                })
            {
                self.record(
                    path.path.span(),
                    "send path selection must come atomically from ManagedSocket association",
                );
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let syn::Pat::Type(pattern) = &local.pat
            && rust_semantics::type_references_ident(&pattern.ty, "Socket")
            && let syn::Pat::Ident(identifier) = pattern.pat.as_ref()
        {
            self.socket_value_names.insert(identifier.ident.to_string());
        }
        if let Some(initializer) = &local.init
            && let syn::Expr::MethodCall(call) = initializer.expr.as_ref()
            && matches!(
                call.method.to_string().as_str(),
                "is_connected" | "listener_connected" | "upstream_connected"
            )
            && let syn::Pat::Ident(pattern) = &local.pat
        {
            self.connection_state_names
                .insert(pattern.ident.to_string());
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        collect_socket_aliases(&item.tree, &[], &mut self.socket_aliases);
        syn::visit::visit_item_use(self, item);
    }
    fn visit_item_fn(&mut self, _item: &'ast syn::ItemFn) {}
    fn visit_impl_item_fn(&mut self, _item: &'ast syn::ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _item: &'ast syn::TraitItemFn) {}
}

#[cfg(test)]
mod tests {
    use super::{FunctionAnalysis, analyze_function, analyze_struct, socket_type_aliases};

    #[test]
    fn renamed_nested_socket_owner_cannot_hide_descriptor_or_boolean_authority() {
        let syntax = syn::parse_file(
            "use socket2::Socket as RenamedSocket; fn deeply_renamed(owner: &RenamedSocket, switch: bool, bytes: &[u8]) { let _ = owner.try_clone(); forward(owner, switch, bytes); }",
        )
        .expect("parse renamed socket fixture");
        let aliases = socket_type_aliases(&syntax);
        let function = syntax
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(function) => Some(function),
                _ => None,
            })
            .expect("fixture function");
        let findings = analyze_function(FunctionAnalysis {
            path: "renamed/deep/owner.rs",
            owner: None,
            function: &function.sig.ident.to_string(),
            is_test: false,
            cfg_domain: String::new(),
            inputs: &function.sig.inputs,
            socket_aliases: &aliases,
            block: &function.block,
        });
        assert!(
            findings
                .iter()
                .any(|finding| finding.detail.contains("descriptors"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| { finding.detail.contains("Boolean connection-state values") })
        );
    }

    #[test]
    fn renamed_lifecycle_owner_cannot_retain_a_mutex_guard() {
        let syntax =
            syn::parse_file("struct ArbitraryLease<'a> { held: std::sync::MutexGuard<'a, ()> }")
                .expect("parse renamed retained-guard fixture");
        let item = match &syntax.items[0] {
            syn::Item::Struct(item) => item,
            _ => panic!("fixture must be a struct"),
        };
        let findings = analyze_struct(
            "renamed/deep/lease.rs",
            false,
            String::new(),
            item,
            &std::collections::BTreeSet::new(),
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.detail.contains("logical tokens")),
            "retained mutex authority escaped after its owner was renamed"
        );
    }
}
