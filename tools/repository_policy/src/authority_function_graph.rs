use crate::rust_semantics::{
    attrs_are_test_context, token_identifiers, type_identifiers, type_name,
};
use std::collections::BTreeSet;
use syn::visit::Visit;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityFunctionFact {
    pub name: String,
    pub owner: Option<String>,
    pub source: String,
    pub body_identifiers: BTreeSet<String>,
    pub calls: Vec<String>,
    pub direct_calls: Vec<(String, usize)>,
    pub events: Vec<String>,
    pub directional_permit_bindings: BTreeSet<String>,
    pub operation_classes: BTreeSet<String>,
    pub uses_blocking_shared_authority: bool,
    pub performs_refcount_operation: bool,
    pub performs_atomic_cas: bool,
    pub uses_sequential_consistency: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityItemMacroFact {
    pub operation_classes: BTreeSet<String>,
    pub identifiers: BTreeSet<String>,
}

#[must_use]
pub fn authority_item_macro_facts(syntax: &syn::File) -> Vec<AuthorityItemMacroFact> {
    struct Collector(Vec<AuthorityItemMacroFact>);
    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            let classes = operation_classes(&item.attrs);
            self.0.push(AuthorityItemMacroFact {
                operation_classes: classes,
                identifiers: token_identifiers(item.mac.tokens.clone()),
            });
            syn::visit::visit_item_macro(self, item);
        }
    }
    let mut collector = Collector(Vec::new());
    collector.visit_file(syntax);
    collector.0
}

#[must_use]
pub fn authority_function_facts(
    source: &str,
    syntax: &syn::File,
    directional_permit_types: &BTreeSet<String>,
) -> Vec<AuthorityFunctionFact> {
    struct Collector<'a> {
        source: &'a str,
        directional_permit_types: &'a BTreeSet<String>,
        functions: Vec<AuthorityFunctionFact>,
        owner: Option<String>,
    }
    impl Collector<'_> {
        fn record_with_attrs(
            &mut self,
            attrs: &[syn::Attribute],
            signature: &syn::Signature,
            block: &syn::Block,
        ) {
            let mut body = SyntaxFacts::default();
            body.visit_block(block);
            let directional_permit_bindings = signature
                .inputs
                .iter()
                .filter_map(|input| match input {
                    syn::FnArg::Typed(argument)
                        if !type_identifiers(&argument.ty)
                            .is_disjoint(self.directional_permit_types) =>
                    {
                        match argument.pat.as_ref() {
                            syn::Pat::Ident(binding) => Some(binding.ident.to_string()),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect();
            let uses_blocking_shared_authority = body
                .identifiers
                .iter()
                .any(|identifier| blocking_authority_identifier(identifier))
                || body.calls.iter().any(|call| blocking_authority_call(call));
            let performs_refcount_operation = body
                .identifiers
                .iter()
                .any(|identifier| matches!(identifier.as_str(), "Arc" | "Weak"))
                && body.calls.iter().any(|call| {
                    matches!(call.as_str(), "clone" | "upgrade" | "downgrade" | "drop")
                });
            let performs_atomic_cas = body.calls.iter().any(|call| call == "compare_acqrel");
            let uses_sequential_consistency = body.identifiers.contains("SeqCst");
            self.functions.push(AuthorityFunctionFact {
                name: signature.ident.to_string(),
                owner: self.owner.clone(),
                source: self.source.to_owned(),
                body_identifiers: body.identifiers,
                calls: body.calls,
                direct_calls: body.direct_calls,
                events: body.events,
                directional_permit_bindings,
                operation_classes: operation_classes(attrs),
                uses_blocking_shared_authority,
                performs_refcount_operation,
                performs_atomic_cas,
                uses_sequential_consistency,
            });
        }
    }
    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !attrs_are_test_context(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if attrs_are_test_context(&item.attrs) {
                return;
            }
            let previous = self.owner.take();
            self.owner = type_name(&item.self_ty);
            syn::visit::visit_item_impl(self, item);
            self.owner = previous;
        }
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            if attrs_are_test_context(&function.attrs) {
                return;
            }
            self.record_with_attrs(&function.attrs, &function.sig, &function.block);
            syn::visit::visit_item_fn(self, function);
        }
        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            if attrs_are_test_context(&function.attrs) {
                return;
            }
            self.record_with_attrs(&function.attrs, &function.sig, &function.block);
            syn::visit::visit_impl_item_fn(self, function);
        }
    }
    let mut collector = Collector {
        source,
        directional_permit_types,
        functions: Vec::new(),
        owner: None,
    };
    collector.visit_file(syntax);
    collector.functions
}

fn operation_classes(attrs: &[syn::Attribute]) -> BTreeSet<String> {
    attrs
        .iter()
        .filter_map(|attribute| {
            let syn::Meta::NameValue(value) = &attribute.meta else {
                return None;
            };
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(value),
                ..
            }) = &value.value
            else {
                return None;
            };
            value
                .value()
                .strip_prefix("pkthere-authority-operation|")
                .map(str::to_owned)
        })
        .collect()
}

fn blocking_authority_identifier(identifier: &str) -> bool {
    matches!(
        identifier,
        "ArcSwap"
            | "AuthorityCondvar"
            | "AuthorityMutex"
            | "Condvar"
            | "FlowSessionState"
            | "Mutex"
            | "Weak"
            | "crossbeam_channel"
            | "crossbeam_queue"
    )
}

fn blocking_authority_call(call: &str) -> bool {
    matches!(
        call,
        "lock_authority_or_shutdown" | "lock" | "recv_timeout" | "try_lock"
    )
}

#[derive(Default)]
struct SyntaxFacts {
    identifiers: BTreeSet<String>,
    calls: Vec<String>,
    direct_calls: Vec<(String, usize)>,
    events: Vec<String>,
}
impl SyntaxFacts {
    fn record_call(&mut self, name: String) {
        self.identifiers.insert(name.clone());
        self.calls.push(name.clone());
        self.events.push(name);
    }
    fn record_direct_call(&mut self, name: String) {
        self.direct_calls.push((name.clone(), self.events.len()));
        self.record_call(name);
    }
}
impl<'ast> Visit<'ast> for SyntaxFacts {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.identifiers.extend(
            path.segments
                .iter()
                .map(|segment| segment.ident.to_string()),
        );
        syn::visit::visit_path(self, path);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(segment) = path.path.segments.last()
        {
            let name = segment.ident.to_string();
            if name == "drop"
                && let Some(syn::Expr::Path(argument)) = call.args.first()
                && let Some(target) = argument.path.segments.last()
            {
                self.events.push(format!("drop:{}", target.ident));
            }
            if name == "checkpoint"
                && let Some(syn::Expr::Path(stage)) = call.args.iter().nth(1)
                && let Some(stage) = stage.path.segments.last()
            {
                self.events.push(format!("checkpoint:{}", stage.ident));
            }
            self.record_direct_call(name);
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        syn::visit::visit_expr_method_call(self, call);
        self.record_call(call.method.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::authority_function_facts;
    use crate::rust_semantics::parse_source;
    use std::collections::BTreeSet;

    #[test]
    fn renamed_deep_directional_permit_and_ordered_events_are_discovered() {
        let syntax = parse_source(
            "mod outer { mod inner { fn renamed(p: RenamedPermit) { checkpoint(x, RenamedStage); drop(p); } } }",
            "authority-event-fixture",
        );
        let facts = authority_function_facts(
            "fixture.rs",
            &syntax,
            &BTreeSet::from(["RenamedPermit".to_owned()]),
        );
        assert_eq!(facts[0].directional_permit_bindings.len(), 1);
        assert_eq!(
            facts[0].events,
            ["checkpoint:RenamedStage", "checkpoint", "drop:p", "drop"]
        );
    }
}
