use crate::audit_authority::{
    AuditAuthorityKind, analyze_interior_mutability_file, analyze_struct,
    analyze_test_only_mutator, reviewed_synchronization_owner_names,
};
use crate::function_logic::contains_direct_recursion;
use crate::rust_semantics::{
    ScopeDepth, attrs_are_test_context, cfg_fragments, failure_containment_sites, type_identifiers,
    visit_const_scoped_item, visit_const_scoped_static,
};
use crate::{SocketAuthorityKind, analyze_socket_file};
use quote::ToTokens;
use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

fn attr_is_test_context(attribute: &syn::Attribute) -> bool {
    attrs_are_test_context(std::slice::from_ref(attribute))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeneralPolicyKind {
    SyntacticDirectRecursion,
    SocketLifecycleAuthority,
    ManagerVersionAuthority,
    CoherentStatsAuthority,
    ProductionDebugAssertion,
    FailureContainmentAuthority,
    InteriorMutabilityAuthority,
    TestStateAuthority,
    ReplySequenceProvenance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneralPolicyFinding {
    pub kind: GeneralPolicyKind,
    pub path: String,
    pub line: usize,
    pub item: String,
    pub cfg_domain: String,
    pub detail: String,
}

pub fn general_policy_findings(
    path: &str,
    syntax: &syn::File,
    production_source: bool,
) -> Vec<GeneralPolicyFinding> {
    let reviewed = reviewed_synchronization_owner_names(syntax);
    let mut collector = Collector::new(path, production_source, reviewed);
    let state = collector.enter_attrs(&syntax.attrs);
    collector.visit_file(syntax);
    collector.leave_attrs(state);
    collector.findings.extend(
        analyze_interior_mutability_file(path, syntax, production_source)
            .into_iter()
            .map(map_audit),
    );
    let socket_findings = analyze_socket_file(path, syntax, production_source, &collector.reviewed);
    collector.findings.extend(
        socket_findings
            .into_iter()
            .map(|finding| GeneralPolicyFinding {
                kind: match finding.kind {
                    SocketAuthorityKind::SocketLifecycleAuthority => {
                        GeneralPolicyKind::SocketLifecycleAuthority
                    }
                    SocketAuthorityKind::ManagerVersionAuthority => {
                        GeneralPolicyKind::ManagerVersionAuthority
                    }
                },
                path: finding.path,
                line: finding.line,
                item: finding.item,
                cfg_domain: finding.cfg_domain,
                detail: finding.detail,
            }),
    );
    collector.findings
}

fn map_audit(finding: crate::AuditAuthorityFinding) -> GeneralPolicyFinding {
    GeneralPolicyFinding {
        kind: match finding.kind {
            AuditAuthorityKind::CoherentStatsAuthority => GeneralPolicyKind::CoherentStatsAuthority,
            AuditAuthorityKind::InteriorMutabilityAuthority => {
                GeneralPolicyKind::InteriorMutabilityAuthority
            }
            AuditAuthorityKind::TestStateAuthority => GeneralPolicyKind::TestStateAuthority,
        },
        path: finding.path,
        line: finding.line,
        item: finding.item,
        cfg_domain: finding.cfg_domain,
        detail: finding.detail,
    }
}

fn reply_sequence_finding(
    path: &str,
    cfg_domain: String,
    signature: &syn::Signature,
) -> Option<GeneralPolicyFinding> {
    let syn::ReturnType::Type(_, output) = &signature.output else {
        return None;
    };
    if !type_identifiers(output).contains("OutboundReplySequence") {
        return None;
    }
    let inputs = signature.inputs.iter().filter_map(|input| match input {
        syn::FnArg::Typed(argument) => Some(argument.ty.as_ref()),
        syn::FnArg::Receiver(_) => None,
    });
    let inputs = inputs.collect::<Vec<_>>();
    let admitted = inputs
        .iter()
        .any(|input| type_identifiers(input).contains("AdmittedReplySequenceV1"));
    let scalar = inputs.iter().any(|input| {
        direct_type_name(input)
            .is_some_and(|name| matches!(name.as_str(), "u16" | "u64" | "SessionId"))
    });
    (!admitted || scalar).then(|| GeneralPolicyFinding {
        kind: GeneralPolicyKind::ReplySequenceProvenance,
        path: path.to_owned(),
        line: signature.span().start().line,
        item: signature.ident.to_string(),
        cfg_domain,
        detail: "reply reservations must consume AdmittedReplySequenceV1 and cannot accept scalar session/sequence identity".to_owned(),
    })
}

fn direct_type_name(mut ty: &syn::Type) -> Option<String> {
    loop {
        match ty {
            syn::Type::Path(path) => {
                return path
                    .path
                    .segments
                    .last()
                    .map(|segment| segment.ident.to_string());
            }
            syn::Type::Reference(reference) => ty = &reference.elem,
            syn::Type::Group(group) => ty = &group.elem,
            syn::Type::Paren(paren) => ty = &paren.elem,
            _ => return None,
        }
    }
}

struct Collector<'a> {
    path: &'a str,
    production: bool,
    findings: Vec<GeneralPolicyFinding>,
    cfg: Vec<String>,
    test_depth: usize,
    const_depth: ScopeDepth,
    trait_impl_depth: usize,
    reviewed: BTreeSet<String>,
}

impl<'a> Collector<'a> {
    fn new(path: &'a str, production: bool, reviewed: BTreeSet<String>) -> Self {
        Self {
            path,
            production,
            findings: Vec::new(),
            cfg: Vec::new(),
            test_depth: 0,
            const_depth: ScopeDepth::default(),
            trait_impl_depth: 0,
            reviewed,
        }
    }

    fn enter_attrs(&mut self, attrs: &[syn::Attribute]) -> (usize, usize) {
        let state = (self.cfg.len(), self.test_depth);
        self.cfg.extend(cfg_fragments(attrs));
        if attrs.iter().any(attr_is_test_context) {
            self.test_depth += 1;
        }
        state
    }

    fn leave_attrs(&mut self, state: (usize, usize)) {
        self.cfg.truncate(state.0);
        self.test_depth = state.1;
    }

    fn visit_module(&mut self, item: &syn::ItemMod) {
        let state = self.enter_attrs(&item.attrs);
        syn::visit::visit_item_mod(self, item);
        self.leave_attrs(state);
    }

    fn cfg_domain(&self) -> String {
        let mut cfg = self.cfg.clone();
        cfg.sort();
        cfg.join(" && ")
    }

    fn record_function(&mut self, signature: &syn::Signature, block: &syn::Block, method: bool) {
        let explicit = signature
            .inputs
            .iter()
            .filter(|input| matches!(input, syn::FnArg::Typed(_)))
            .count();
        let receiver = signature
            .inputs
            .iter()
            .any(|input| matches!(input, syn::FnArg::Receiver(_)));
        if contains_direct_recursion(
            &signature.ident.to_string(),
            method,
            self.trait_impl_depth != 0,
            receiver,
            explicit,
            block,
        ) {
            self.findings.push(GeneralPolicyFinding {
                kind: GeneralPolicyKind::SyntacticDirectRecursion,
                path: self.path.to_owned(),
                line: signature.ident.span().start().line,
                item: format!("{}()", signature.ident),
                cfg_domain: self.cfg_domain(),
                detail: "the body contains a syntactically self-directed call".to_owned(),
            });
        }
        let is_test = !self.production || self.test_depth != 0 || self.const_depth.get() != 0;
        let cfg_domain = self.cfg_domain();
        self.findings.extend(
            failure_containment_sites(block, is_test)
                .into_iter()
                .map(|site| GeneralPolicyFinding {
                    kind: GeneralPolicyKind::FailureContainmentAuthority,
                    path: self.path.to_owned(),
                    line: site.line,
                    item: site.item,
                    cfg_domain: cfg_domain.clone(),
                    detail: site.detail,
                }),
        );
    }

    fn visit_function(
        &mut self,
        attrs: &[syn::Attribute],
        signature: &syn::Signature,
        block: &syn::Block,
        method: bool,
    ) {
        if let Some(finding) = analyze_test_only_mutator(
            self.path,
            !self.production,
            self.cfg_domain(),
            attrs,
            signature,
            block,
        ) {
            self.findings.push(map_audit(finding));
        }
        let state = self.enter_attrs(attrs);
        if let Some(finding) = reply_sequence_finding(self.path, self.cfg_domain(), signature) {
            self.findings.push(finding);
        }
        self.record_function(signature, block, method);
        self.leave_attrs(state);
    }
}

impl<'ast> Visit<'ast> for Collector<'_> {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        let tokens = attribute.meta.to_token_stream().to_string();
        if self.production
            && tokens
                .split(|character: char| !character.is_alphanumeric() && character != '_')
                .any(|token| token == "debug_assertions")
        {
            self.findings.push(GeneralPolicyFinding {
                kind: GeneralPolicyKind::ProductionDebugAssertion,
                path: self.path.to_owned(),
                line: attribute.span().start().line,
                item: "cfg(debug_assertions)".to_owned(),
                cfg_domain: self.cfg_domain(),
                detail: "production behavior and invariant checking must not disappear from release builds".to_owned(),
            });
        }
        syn::visit::visit_attribute(self, attribute);
    }

    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        let name = item
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string());
        if self.production
            && name.as_deref().is_some_and(|name| {
                matches!(name, "debug_assert" | "debug_assert_eq" | "debug_assert_ne")
            })
        {
            self.findings.push(GeneralPolicyFinding {
                kind: GeneralPolicyKind::ProductionDebugAssertion,
                path: self.path.to_owned(),
                line: item.span().start().line,
                item: name.unwrap_or_default(),
                cfg_domain: self.cfg_domain(),
                detail:
                    "a production invariant must return a typed error or use a release assertion"
                        .to_owned(),
            });
        }
        syn::visit::visit_macro(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.findings.extend(
            analyze_struct(self.path, self.cfg_domain(), item, &self.reviewed)
                .into_iter()
                .map(map_audit),
        );
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.visit_module(item);
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        visit_const_scoped_item(self.const_depth.clone(), self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.const_depth.enter_const();
        syn::visit::visit_impl_item_const(self, item);
        self.const_depth.leave_const();
    }

    fn visit_trait_item_const(&mut self, item: &'ast syn::TraitItemConst) {
        self.const_depth.enter_const();
        syn::visit::visit_trait_item_const(self, item);
        self.const_depth.leave_const();
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        visit_const_scoped_static(self.const_depth.clone(), self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let state = self.enter_attrs(&item.attrs);
        self.trait_impl_depth += usize::from(item.trait_.is_some());
        syn::visit::visit_item_impl(self, item);
        self.trait_impl_depth -= usize::from(item.trait_.is_some());
        self.leave_attrs(state);
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        let state = self.enter_attrs(&field.attrs);
        syn::visit::visit_field(self, field);
        self.leave_attrs(state);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        let state = self.enter_attrs(&item.attrs);
        syn::visit::visit_item_trait(self, item);
        self.leave_attrs(state);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.visit_function(&item.attrs, &item.sig, &item.block, false);
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.visit_function(&item.attrs, &item.sig, &item.block, true);
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        let state = self.enter_attrs(&item.attrs);
        if let Some(finding) = reply_sequence_finding(self.path, self.cfg_domain(), &item.sig) {
            self.findings.push(finding);
        }
        if let Some(block) = &item.default {
            self.record_function(&item.sig, block, true);
        }
        syn::visit::visit_trait_item_fn(self, item);
        self.leave_attrs(state);
    }
}

#[cfg(test)]
mod tests {
    use super::{GeneralPolicyKind, general_policy_findings};

    #[test]
    fn renamed_deep_reply_sequence_fixture_is_discovered() {
        let syntax = syn::parse_quote! {
            mod renamed { mod deep {
                fn neutral(value: u16) -> Result<OutboundReplySequence, Error> { todo!() }
            }}
        };
        assert!(
            general_policy_findings("src/renamed.rs", &syntax, true)
                .iter()
                .any(|finding| finding.kind == GeneralPolicyKind::ReplySequenceProvenance)
        );
    }

    #[test]
    fn canonical_socket_query_retains_function_and_manager_semantics() {
        let rollback: syn::File = syn::parse_quote! {
            fn rollback_inner(&self, descriptor: &Socket) {
                drop(self.backend.disconnect(descriptor));
            }
        };
        assert!(
            general_policy_findings("src/net/managed_socket/association.rs", &rollback, true)
                .iter()
                .any(|finding| finding.kind == GeneralPolicyKind::SocketLifecycleAuthority)
        );

        let manager: syn::File = syn::parse_quote! {
            struct Manager { version_counter: AtomicU64 }
            impl Manager {
                fn publish(&self, prev_ver: u64) -> u64 {
                    self.version_counter.try_update(Ordering::Release, Ordering::Relaxed, |value| value.checked_add(1)).unwrap();
                    self.version.publish_prechecked(capacity);
                    prev_ver + 1
                }
            }
        };
        assert!(
            general_policy_findings("src/net/sock_mgr/fixture.rs", &manager, true)
                .iter()
                .any(|finding| finding.kind == GeneralPolicyKind::ManagerVersionAuthority)
        );
    }
}
