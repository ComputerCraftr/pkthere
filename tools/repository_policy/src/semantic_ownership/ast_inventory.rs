use crate::RustSource;
use crate::function_logic::{
    CfgTargetDomain, TargetMask, canonical_source_contexts, cfg_target_domain,
};
use crate::rust_semantics::expression_attributes;
use crate::{CargoSourceDomain, RustSemanticIndex};
use quote::ToTokens;
use std::collections::BTreeSet;
use syn::visit::Visit;

/// Exact syntactic conjuncts from each canonical Cargo/module context. These
/// normalized parsed cfg attributes do not assume enabled features or prove
/// implication between differently spelled Boolean formulas.
#[derive(Clone)]
pub(crate) struct CfgRequirements {
    contexts: Vec<BTreeSet<String>>,
}

impl CfgRequirements {
    fn from_contexts<'a>(contexts: impl Iterator<Item = &'a [syn::Attribute]>) -> Self {
        Self {
            contexts: contexts.map(Self::predicates).collect(),
        }
    }

    fn predicates(attrs: &[syn::Attribute]) -> BTreeSet<String> {
        attrs
            .iter()
            .filter(|attr| attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr"))
            .map(|attr| attr.meta.to_token_stream().to_string())
            .collect()
    }

    fn extend(&self, attrs: &[syn::Attribute]) -> Self {
        let predicates = Self::predicates(attrs);
        Self {
            contexts: self
                .contexts
                .iter()
                .map(|context| context.union(&predicates).cloned().collect())
                .collect(),
        }
    }

    pub(super) fn is_guaranteed_by(&self, caller: &Self) -> bool {
        !caller.contexts.is_empty()
            && caller.contexts.iter().all(|context| {
                self.contexts
                    .iter()
                    .any(|required| required.is_subset(context))
            })
    }
}

pub(super) struct TypeDefinition<'syntax> {
    pub(super) name: String,
    pub(super) field_types: Vec<&'syntax syn::Type>,
    pub(super) attrs: &'syntax [syn::Attribute],
    pub(super) generics: &'syntax syn::Generics,
}

pub(crate) fn nested_items_with_modules(syntax: &syn::File) -> Vec<(String, &syn::Item)> {
    nested_items_with_modules_and_target_domains(syntax)
        .into_iter()
        .map(|(module, _, item)| (module, item))
        .collect()
}

pub(crate) fn nested_items_with_modules_and_target_domains(
    syntax: &syn::File,
) -> Vec<(String, CfgTargetDomain, &syn::Item)> {
    nested_items_in_domain(
        syntax,
        cfg_target_domain(&syntax.attrs),
        CfgRequirements::from_contexts(std::iter::once(syntax.attrs.as_slice())),
    )
    .into_iter()
    .map(|(module, domain, _, item)| (module, domain, item))
    .collect()
}

pub(crate) fn source_items_with_target_domains(
    source: &RustSource,
) -> Vec<(String, CfgTargetDomain, CfgRequirements, &syn::Item)> {
    let mut domain = CfgTargetDomain {
        possible: TargetMask::from_bits(0),
        guaranteed: TargetMask::all(),
    };
    let mut found = false;
    for context in source.module_contexts().iter().filter(|context| {
        context.target.source_domain == crate::CargoSourceDomain::Runtime
            && !crate::attributes_require_test(&context.attributes)
    }) {
        found = true;
        let inherited = cfg_target_domain(&context.attributes);
        domain.possible = domain.possible.union(inherited.possible);
        // Physical-source identity cannot select a caller's Cargo/module
        // context. Exact credit must therefore hold in every context.
        domain.guaranteed = domain.guaranteed.intersect(inherited.guaranteed);
    }
    if !found {
        domain = CfgTargetDomain {
            possible: TargetMask::all(),
            guaranteed: TargetMask::from_bits(0),
        };
    }
    nested_items_in_domain(
        source.syntax(),
        domain.intersect(cfg_target_domain(&source.syntax().attrs)),
        CfgRequirements::from_contexts(
            source
                .module_contexts()
                .iter()
                .filter(|context| {
                    context.target.source_domain == CargoSourceDomain::Runtime
                        && !crate::attributes_require_test(&context.attributes)
                })
                .map(|context| context.attributes.as_slice()),
        )
        .extend(&source.syntax().attrs),
    )
}

pub(crate) struct ScopedProductionItem<'syntax> {
    pub(crate) target: String,
    pub(crate) source: String,
    pub(crate) module: String,
    pub(crate) local_scope: String,
    pub(crate) domain: CfgTargetDomain,
    pub(crate) item: &'syntax syn::Item,
}

/// Enumerates every production item, including item declarations nested in
/// function, method, const, and expression bodies. The traversal begins from
/// canonical Cargo/module contexts so a test-only parent or cfg-restricted
/// external module cannot grant production identity to a nested item.
pub(crate) fn scoped_production_items(index: &RustSemanticIndex) -> Vec<ScopedProductionItem<'_>> {
    let mut output = Vec::new();
    for context in canonical_source_contexts(index) {
        if context.context.target.source_domain != CargoSourceDomain::Runtime
            || !context
                .context
                .target
                .kinds
                .iter()
                .any(|kind| matches!(kind.as_str(), "lib" | "bin"))
            || crate::attributes_require_test(&context.context.attributes)
        {
            continue;
        }
        let domain = cfg_target_domain(&context.context.attributes)
            .intersect(cfg_target_domain(&context.source.syntax().attrs));
        let test_context = crate::attributes_require_test(&context.source.syntax().attrs);
        output.extend(scoped_items_in_context(
            context.source.syntax(),
            context.target,
            context.source.relative().to_string_lossy().into_owned(),
            context.module,
            domain,
            test_context,
        ));
    }
    output
}

fn scoped_items_in_context(
    syntax: &syn::File,
    target: String,
    source: String,
    module: String,
    domain: CfgTargetDomain,
    test_context: bool,
) -> Vec<ScopedProductionItem<'_>> {
    let mut collector = ScopedProductionItemCollector {
        target,
        source,
        module,
        local_scope: Vec::new(),
        domain,
        test_context,
        output: Vec::new(),
        next_expression: 0,
    };
    collector.visit_file(syntax);
    collector.output
}

struct ScopedProductionItemCollector<'syntax> {
    target: String,
    source: String,
    module: String,
    local_scope: Vec<String>,
    domain: CfgTargetDomain,
    test_context: bool,
    output: Vec<ScopedProductionItem<'syntax>>,
    next_expression: usize,
}

impl ScopedProductionItemCollector<'_> {
    fn local_scope(&self) -> String {
        self.local_scope.join("::")
    }

    fn enter_attrs(&mut self, attrs: &[syn::Attribute]) -> (CfgTargetDomain, bool) {
        let previous = (self.domain, self.test_context);
        self.domain = self.domain.intersect(cfg_target_domain(attrs));
        self.test_context |= crate::attributes_require_test(attrs);
        previous
    }

    fn leave_attrs(&mut self, previous: (CfgTargetDomain, bool)) {
        (self.domain, self.test_context) = previous;
    }
}

impl<'syntax> Visit<'syntax> for ScopedProductionItemCollector<'syntax> {
    fn visit_item(&mut self, item: &'syntax syn::Item) {
        let previous = self.enter_attrs(item_attrs(item));
        if !self.test_context && self.domain.possible.overlaps(TargetMask::all()) {
            self.output.push(ScopedProductionItem {
                target: self.target.clone(),
                source: self.source.clone(),
                module: self.module.clone(),
                local_scope: self.local_scope(),
                domain: self.domain,
                item,
            });
        }

        let previous_module = self.module.clone();
        let previous_scope = self.local_scope.len();
        match item {
            syn::Item::Mod(module) => {
                self.module = format!("{}::{}", self.module, module.ident);
            }
            syn::Item::Fn(function) => self
                .local_scope
                .push(format!("fn:stat:{}", function.sig.ident)),
            syn::Item::Impl(implementation) => self
                .local_scope
                .push(format!("impl:{}", implementation.self_ty.to_token_stream())),
            syn::Item::Const(item) => self.local_scope.push(format!("const:{}", item.ident)),
            syn::Item::Static(item) => self.local_scope.push(format!("static:{}", item.ident)),
            syn::Item::Trait(item) => self.local_scope.push(format!("trait:{}", item.ident)),
            _ => {}
        }
        syn::visit::visit_item(self, item);
        self.local_scope.truncate(previous_scope);
        self.module = previous_module;
        self.leave_attrs(previous);
    }

    fn visit_impl_item_fn(&mut self, item: &'syntax syn::ImplItemFn) {
        let previous = self.enter_attrs(&item.attrs);
        let previous_scope = self.local_scope.len();
        self.local_scope.push(format!("fn:impl:{}", item.sig.ident));
        syn::visit::visit_impl_item_fn(self, item);
        self.local_scope.truncate(previous_scope);
        self.leave_attrs(previous);
    }

    fn visit_trait_item_fn(&mut self, item: &'syntax syn::TraitItemFn) {
        let previous = self.enter_attrs(&item.attrs);
        let previous_scope = self.local_scope.len();
        self.local_scope
            .push(format!("fn:trait:{}", item.sig.ident));
        syn::visit::visit_trait_item_fn(self, item);
        self.local_scope.truncate(previous_scope);
        self.leave_attrs(previous);
    }

    fn visit_expr(&mut self, expression: &'syntax syn::Expr) {
        let previous = self.enter_attrs(expression_attributes(expression));
        let previous_scope = self.local_scope.len();
        let expression_ordinal = self.next_expression;
        self.next_expression += 1;
        self.local_scope.push(format!("expr:{expression_ordinal}"));
        syn::visit::visit_expr(self, expression);
        self.local_scope.truncate(previous_scope);
        self.leave_attrs(previous);
    }
}

fn nested_items_in_domain(
    syntax: &syn::File,
    root_domain: CfgTargetDomain,
    root_requirements: CfgRequirements,
) -> Vec<(String, CfgTargetDomain, CfgRequirements, &syn::Item)> {
    let mut pending = syntax
        .items
        .iter()
        .rev()
        .map(|item| {
            (
                item,
                "<root>".to_owned(),
                crate::attributes_require_test(&syntax.attrs),
                root_domain,
                root_requirements.clone(),
            )
        })
        .collect::<Vec<_>>();
    let mut items = Vec::new();
    while let Some((item, module, inherited_test, inherited_mask, inherited_requirements)) =
        pending.pop()
    {
        let test_context = inherited_test || item_requires_test(item);
        let target_mask = inherited_mask.intersect(cfg_target_domain(item_attrs(item)));
        let requirements = inherited_requirements.extend(item_attrs(item));
        if !test_context {
            items.push((module.clone(), target_mask, requirements.clone(), item));
        }
        if let syn::Item::Mod(item_module) = item
            && let Some((_, nested)) = &item_module.content
        {
            let nested_module = if module == "<root>" {
                item_module.ident.to_string()
            } else {
                format!("{module}::{}", item_module.ident)
            };
            pending.extend(nested.iter().rev().map(|item| {
                (
                    item,
                    nested_module.clone(),
                    test_context,
                    target_mask,
                    requirements.clone(),
                )
            }));
        }
    }
    items
}

pub(super) fn type_definition(item: &syn::Item) -> Option<TypeDefinition<'_>> {
    match item {
        syn::Item::Struct(item) => Some(TypeDefinition {
            name: item.ident.to_string(),
            field_types: item.fields.iter().map(|field| &field.ty).collect(),
            attrs: &item.attrs,
            generics: &item.generics,
        }),
        syn::Item::Enum(item) => Some(TypeDefinition {
            name: item.ident.to_string(),
            field_types: item
                .variants
                .iter()
                .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                .collect(),
            attrs: &item.attrs,
            generics: &item.generics,
        }),
        syn::Item::Union(item) => Some(TypeDefinition {
            name: item.ident.to_string(),
            field_types: item.fields.named.iter().map(|field| &field.ty).collect(),
            attrs: &item.attrs,
            generics: &item.generics,
        }),
        syn::Item::Type(item) => Some(TypeDefinition {
            name: item.ident.to_string(),
            field_types: vec![item.ty.as_ref()],
            attrs: &item.attrs,
            generics: &item.generics,
        }),
        _ => None,
    }
}

fn item_requires_test(item: &syn::Item) -> bool {
    crate::attributes_require_test(item_attrs(item))
}

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::ExternCrate(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::ForeignMod(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        syn::Item::Macro(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Static(item) => &item.attrs,
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Trait(item) => &item.attrs,
        syn::Item::TraitAlias(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        syn::Item::Use(item) => &item.attrs,
        syn::Item::Verbatim(_) => &[],
        _ => &[],
    }
}
pub(super) fn canonical_classification(classification: &str) -> Option<&'static str> {
    // Reviewed domain labels are normalized to the smaller set of structural
    // queries below. The label never defines discovery scope, and every
    // accepted spelling therefore executes a concrete structural policy.
    Some(match classification {
        "authority-instance-identity" => "authority-instance-identity",
        "consuming-transaction"
        | "active-io-borrow"
        | "directional-forward-permit"
        | "prepared-receiver-publication"
        | "prepared-worker-send-publication"
        | "receiver-resource-claim"
        | "retired-receiver-publication"
        | "retired-worker-send-publication"
        | "topology-authority-lease" => "consuming-transaction",
        "lifecycle-finality-owner"
        | "bounded-diagnostic-consumer"
        | "bounded-diagnostic-producer"
        | "diagnostic-publication-owner"
        | "sequence-rx-lifecycle"
        | "sequence-tx-lifecycle"
        | "worker-send-publication" => "lifecycle-finality-owner",
        "manual-resource-owner"
        | "receiver-worker-resource"
        | "socket-descriptor-projection"
        | "socket-inner-owner"
        | "socket-owner"
        | "worker-socket-physical-owner" => "manual-resource-owner",
        "packet-finality-owner" | "physical-receive-owner" | "stable-send-resource-bundle" => {
            "packet-finality-owner"
        }
        "registered-authority-owner"
        | "sequence-rx-state"
        | "sequence-tx-state"
        | "transitive-authority-owner" => "registered-authority-owner",
        "sealed-causal-evidence" => "sealed-causal-evidence",
        "synchronization-owner" | "atomic-authority-owner" => "synchronization-owner",
        "terminal-state-store" => "terminal-state-store",
        "typestate-marker" => "typestate-marker",
        "workspace-capacity-authority" => "workspace-capacity-authority",
        _ => return None,
    })
}

pub(super) fn typestate_marker_shape_is_valid(item: &syn::Item) -> bool {
    matches!(item, syn::Item::Struct(item) if item.fields.is_empty() && item.generics.params.is_empty())
}

pub(super) fn has_caller_selected_variants(item: &syn::ItemEnum) -> bool {
    !matches!(item.vis, syn::Visibility::Inherited)
}

pub(super) fn field_is_private(field: &syn::Field) -> bool {
    matches!(field.vis, syn::Visibility::Inherited)
}

pub(super) fn validate_sealed_causal_fields(
    source: &RustSource,
    owner: &str,
    fields: &syn::Fields,
    externally_visible: bool,
    errors: &mut Vec<String>,
) {
    for field in caller_constructible_sealed_fields(fields, externally_visible) {
        if let Some(field) = field {
            errors.push(format!(
                "{}::{owner}::{field}: sealed causal evidence exposes caller-constructible state",
                source.relative().display()
            ));
        } else {
            errors.push(format!("{}::{owner}: visible sealed evidence has a caller-constructible empty variant or constructor", source.relative().display()));
        }
    }
}

pub(super) fn caller_constructible_sealed_fields(
    fields: &syn::Fields,
    externally_visible: bool,
) -> Vec<Option<String>> {
    let mut violations = Vec::new();
    if externally_visible && fields.is_empty() {
        violations.push(None);
    }
    for (position, field) in fields.iter().enumerate() {
        if !field_is_private(field) {
            violations.push(Some(
                field
                    .ident
                    .as_ref()
                    .map_or_else(|| position.to_string(), ToString::to_string),
            ));
        }
    }
    violations
}

#[cfg(test)]
mod scoped_item_tests {
    use super::{CfgTargetDomain, TargetMask, scoped_items_in_context};
    use quote::ToTokens;

    #[test]
    fn production_scoped_items_include_local_impls_and_exclude_nested_test_impls() {
        let syntax: syn::File = syn::parse_quote! {
            trait Sink {}
            struct Process;
            impl Sink for Process {}

            fn wrapper() {
                struct Local;
                impl Sink for Local {}
                { struct Twin; impl Sink for Twin {} }
                { struct Twin; impl Sink for Twin {} }
                #[cfg(test)]
                { struct ExpressionOnly; impl Sink for ExpressionOnly {} }
            }

            #[cfg(test)]
            mod tests { struct Observed; impl Sink for Observed {} }
        };
        let impls = scoped_items_in_context(
            &syntax,
            "target0".to_owned(),
            "src/example.rs".to_owned(),
            "target0::crate".to_owned(),
            CfgTargetDomain {
                possible: TargetMask::all(),
                guaranteed: TargetMask::all(),
            },
            false,
        )
        .into_iter()
        .filter_map(|scoped| match scoped.item {
            syn::Item::Impl(item) => Some((
                item.self_ty.to_token_stream().to_string(),
                scoped.local_scope,
            )),
            _ => None,
        })
        .collect::<Vec<_>>();

        assert_eq!(impls[0], ("Process".to_owned(), String::new()));
        assert_eq!(impls[1], ("Local".to_owned(), "fn:stat:wrapper".to_owned()));
        let twins = impls
            .iter()
            .filter(|(owner, _)| owner == "Twin")
            .collect::<Vec<_>>();
        assert_eq!(twins.len(), 2);
        assert_ne!(twins[0].1, twins[1].1);
        assert!(impls.iter().all(|(owner, _)| owner != "ExpressionOnly"));
        assert!(impls.iter().all(|(owner, _)| owner != "Observed"));
    }
}
