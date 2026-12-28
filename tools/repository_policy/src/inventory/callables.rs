use super::{CallableIdentity, CallableRecord, CargoTargetIdentity, RustSource};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::Visit;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct CanonicalOwnerIdentity {
    pub target: CargoTargetIdentity,
    pub module: Vec<String>,
    pub name: String,
}

#[derive(Clone)]
pub(crate) struct OwnerFieldDefinition {
    pub identity: CanonicalOwnerIdentity,
    pub fields: BTreeSet<String>,
    pub attributes: Vec<syn::Attribute>,
    pub declaration: String,
    pub field_types: BTreeMap<String, syn::Type>,
    pub field_alternatives: BTreeMap<String, Vec<syn::Field>>,
    pub generics: syn::Generics,
}

impl std::fmt::Debug for OwnerFieldDefinition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnerFieldDefinition")
            .field("identity", &self.identity)
            .field("fields", &self.fields)
            .finish_non_exhaustive()
    }
}

struct LocalOwnerDefinition {
    module: Vec<String>,
    name: String,
    fields: BTreeSet<String>,
    attributes: Vec<syn::Attribute>,
    declaration: String,
    field_types: BTreeMap<String, syn::Type>,
    field_alternatives: BTreeMap<String, Vec<syn::Field>>,
    generics: syn::Generics,
}

pub(crate) struct CallableCollector<'a> {
    source: &'a Path,
    modules: Vec<String>,
    owner: Option<String>,
    pub(super) records: Vec<CallableRecord>,
    definitions: Vec<LocalOwnerDefinition>,
    attributes: Vec<syn::Attribute>,
}

impl<'a> CallableCollector<'a> {
    pub(crate) fn new(source: &'a Path) -> Self {
        Self {
            source,
            modules: Vec::new(),
            owner: None,
            records: Vec::new(),
            definitions: Vec::new(),
            attributes: Vec::new(),
        }
    }

    pub(super) fn bound_owner_fields(&self, source: &RustSource) -> Vec<OwnerFieldDefinition> {
        source
            .module_contexts()
            .iter()
            .flat_map(|context| self.owner_fields_in_context(context))
            .collect()
    }

    pub(crate) fn owner_fields_in_context(
        &self,
        context: &super::RustModuleContext,
    ) -> Vec<OwnerFieldDefinition> {
        self.definitions
            .iter()
            .map(|definition| {
                let mut module = context.module.clone();
                module.extend(definition.module.iter().cloned());
                let mut attributes = context.attributes.clone();
                attributes.extend(definition.attributes.iter().cloned());
                OwnerFieldDefinition {
                    identity: CanonicalOwnerIdentity {
                        target: context.target.clone(),
                        module,
                        name: definition.name.clone(),
                    },
                    fields: definition.fields.clone(),
                    attributes,
                    declaration: definition.declaration.clone(),
                    field_types: definition.field_types.clone(),
                    field_alternatives: definition.field_alternatives.clone(),
                    generics: definition.generics.clone(),
                }
            })
            .collect()
    }

    fn record(&mut self, signature: &syn::Signature, block: &syn::Block) {
        let mut calls = CallCollector::default();
        calls.visit_block(block);
        self.records.push(CallableRecord {
            identity: CallableIdentity {
                source: self.source.to_path_buf(),
                module: self.modules.join("::"),
                owner: self.owner.clone(),
                name: signature.ident.to_string(),
                line: signature.ident.span().start().line,
            },
            parameter_types: signature
                .inputs
                .iter()
                .filter_map(|input| match input {
                    syn::FnArg::Receiver(_) => None,
                    syn::FnArg::Typed(typed) => Some(tokens(&typed.ty)),
                })
                .collect(),
            return_type: match &signature.output {
                syn::ReturnType::Default => "()".to_owned(),
                syn::ReturnType::Type(_, ty) => tokens(ty),
            },
            calls: calls.calls,
        });
    }
}

impl<'ast> Visit<'ast> for CallableCollector<'_> {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        let mut attributes = self.attributes.clone();
        attributes.extend(item.attrs.iter().cloned());
        let mut field_alternatives = BTreeMap::<_, Vec<_>>::new();
        for field in &item.fields {
            if let Some(name) = &field.ident {
                field_alternatives
                    .entry(name.to_string())
                    .or_default()
                    .push(field.clone());
            }
        }
        self.definitions.push(LocalOwnerDefinition {
            module: self.modules.clone(),
            name: item.ident.to_string(),
            fields: item
                .fields
                .iter()
                .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                .collect(),
            attributes,
            declaration: tokens(item),
            generics: item.generics.clone(),
            field_alternatives,
            field_types: item
                .fields
                .iter()
                .filter_map(|field| {
                    field
                        .ident
                        .as_ref()
                        .map(|ident| (ident.to_string(), field.ty.clone()))
                })
                .collect(),
        });
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let prior_attributes = self.attributes.len();
        self.attributes.extend(item.attrs.iter().cloned());
        self.modules.push(item.ident.to_string());
        if let Some((_, items)) = &item.content {
            for nested in items {
                self.visit_item(nested);
            }
        }
        self.modules.pop();
        self.attributes.truncate(prior_attributes);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.record(&item.sig, &item.block);
        let prior_attributes = self.attributes.len();
        self.attributes.extend(item.attrs.iter().cloned());
        self.modules.push(item.sig.ident.to_string());
        syn::visit::visit_block(self, &item.block);
        self.modules.pop();
        self.attributes.truncate(prior_attributes);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let prior = self.owner.replace(tokens(&item.self_ty));
        syn::visit::visit_item_impl(self, item);
        self.owner = prior;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.record(&item.sig, &item.block);
        for statement in &item.block.stmts {
            self.visit_stmt(statement);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(block) = &item.default {
            self.record(&item.sig, block);
        }
        syn::visit::visit_trait_item_fn(self, item);
    }
}

#[derive(Default)]
struct CallCollector {
    calls: BTreeSet<String>,
}

impl CallCollector {
    fn record_method(&mut self, method: &syn::Ident) {
        self.calls.insert(method.to_string());
    }
}

impl Visit<'_> for CallCollector {
    fn visit_expr_call(&mut self, call: &syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            self.calls.insert(
                path.path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
            );
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
        self.record_method(&call.method);
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn tokens(value: &impl quote::ToTokens) -> String {
    quote::ToTokens::to_token_stream(value).to_string()
}
