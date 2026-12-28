//! Function contexts derived from actual Cargo/module traversal, not filenames.
use super::{FunctionRecord, collect_function_records_in_module};
use crate::inventory::RustModuleContext;
use crate::{RustSemanticIndex, RustSource};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

pub(crate) struct CanonicalFunctionInput {
    pub functions: Vec<FunctionRecord>,
    pub modules: Vec<(String, syn::File)>,
    pub types: BTreeMap<String, usize>,
    pub enum_variants: BTreeMap<String, BTreeSet<String>>,
    pub standard_library_targets: BTreeSet<String>,
}

pub(crate) struct CanonicalSourceContext<'index> {
    pub source: &'index RustSource,
    pub context: &'index RustModuleContext,
    pub target: String,
    pub module: String,
}

pub(crate) fn canonical_source_contexts(
    index: &RustSemanticIndex,
) -> Vec<CanonicalSourceContext<'_>> {
    let mut targets = BTreeMap::new();
    let mut result = Vec::new();
    for source in index.sources() {
        for context in source.module_contexts() {
            let next = targets.len();
            let ordinal = *targets.entry(context.target.clone()).or_insert(next);
            let target = format!("target{ordinal}");
            let module = std::iter::once(target.clone())
                .chain(context.module.iter().cloned())
                .collect::<Vec<_>>()
                .join("::");
            result.push(CanonicalSourceContext {
                source,
                context,
                target,
                module,
            });
        }
    }
    result
}

impl CanonicalFunctionInput {
    pub fn new(index: &RustSemanticIndex) -> Self {
        let contexts = canonical_source_contexts(index);
        let mut type_declarations = BTreeMap::<String, BTreeSet<String>>::new();
        let mut result = Self {
            functions: Vec::new(),
            modules: Vec::new(),
            types: BTreeMap::new(),
            enum_variants: BTreeMap::new(),
            standard_library_targets: BTreeSet::new(),
        };
        for CanonicalSourceContext {
            source,
            context,
            target,
            module,
        } in contexts
        {
            if context.module.is_empty()
                && !source
                    .syntax()
                    .attrs
                    .iter()
                    .any(|attribute| disables_standard_library(&attribute.meta))
                && !context
                    .target
                    .resolved_dependencies
                    .iter()
                    .any(|dependency| matches!(dependency.alias.as_str(), "std" | "core"))
            {
                result.standard_library_targets.insert(target);
            }
            let mut syntax = source.syntax().clone();
            syntax.attrs.extend(context.attributes.iter().cloned());
            result.functions.extend(collect_function_records_in_module(
                &source.relative().to_string_lossy(),
                &syntax,
                !source.is_production(),
                module.clone(),
            ));
            NominalTypeCollector {
                source: source.relative().to_string_lossy().into_owned(),
                module: module.clone(),
                types: &mut type_declarations,
                enum_variants: &mut result.enum_variants,
            }
            .visit_file(&syntax);
            result.modules.push((module, syntax));
        }
        result.types = type_declarations
            .into_iter()
            .map(|(identity, declarations)| (identity, declarations.len()))
            .collect();
        result
    }
}

struct NominalTypeCollector<'types> {
    source: String,
    module: String,
    types: &'types mut BTreeMap<String, BTreeSet<String>>,
    enum_variants: &'types mut BTreeMap<String, BTreeSet<String>>,
}

impl NominalTypeCollector<'_> {
    fn record(&mut self, name: &syn::Ident) {
        let start = name.span().start();
        self.types
            .entry(format!("{}::{name}", self.module))
            .or_default()
            .insert(format!("{}:{}:{}", self.source, start.line, start.column));
    }

    fn nested(&mut self, name: &syn::Ident, visit: impl FnOnce(&mut Self)) {
        let nested = format!("{}::{name}", self.module);
        let previous = std::mem::replace(&mut self.module, nested);
        visit(self);
        self.module = previous;
    }
}

impl<'ast> Visit<'ast> for NominalTypeCollector<'_> {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.record(&item.ident);
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.record(&item.ident);
        self.enum_variants
            .entry(format!("{}::{}", self.module, item.ident))
            .or_default()
            .extend(
                item.variants
                    .iter()
                    .map(|variant| variant.ident.to_string()),
            );
        syn::visit::visit_item_enum(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        self.record(&item.ident);
        syn::visit::visit_item_union(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.nested(&item.ident, |collector| {
            if let Some((_, items)) = &item.content {
                for item in items {
                    collector.visit_item(item);
                }
            }
        });
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.nested(&item.sig.ident, |collector| {
            collector.visit_block(&item.block)
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.nested(&item.sig.ident, |collector| {
            collector.visit_block(&item.block)
        });
    }
}

fn disables_standard_library(meta: &syn::Meta) -> bool {
    if meta.path().is_ident("no_std") || meta.path().is_ident("no_implicit_prelude") {
        return true;
    }
    if let syn::Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        return list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .map_or(true, |items| {
                items.iter().skip(1).any(disables_standard_library)
            });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::NominalTypeCollector;
    use std::collections::BTreeMap;
    use syn::visit::Visit as _;

    #[test]
    fn nominal_inventory_includes_deep_renamed_kinds_and_preserves_ambiguity() {
        let syntax = syn::parse_file(
            "struct RootV81; mod deep { enum ChoiceV82 { A } union StorageV83 { x: u64 } \
             #[cfg(unix)] struct CollisionV84; #[cfg(windows)] struct CollisionV84; }",
        )
        .expect("nominal inventory fixture parses");
        let mut types = BTreeMap::new();
        NominalTypeCollector {
            source: "src/lib.rs".into(),
            module: "target0".into(),
            types: &mut types,
            enum_variants: &mut BTreeMap::new(),
        }
        .visit_file(&syntax);
        assert_eq!(types["target0::RootV81"].len(), 1);
        assert_eq!(types["target0::deep::ChoiceV82"].len(), 1);
        assert_eq!(types["target0::deep::StorageV83"].len(), 1);
        assert_eq!(types["target0::deep::CollisionV84"].len(), 2);
    }
}
