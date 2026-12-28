use crate::rust_semantics::{attrs_are_test_context, token_identifiers, type_name};
use std::collections::BTreeSet;
use syn::parse::Parser;
use syn::visit::Visit;

#[derive(Default)]
struct GeneratorAudit {
    aliases: Vec<String>,
    macros: Vec<String>,
    raw_sites: Vec<(Option<String>, String)>,
    catalog_sites: Vec<(Option<String>, String)>,
    raw_imports: std::collections::BTreeSet<String>,
    owner: Option<String>,
    project_traits: std::collections::BTreeSet<String>,
    atomic_catalog_owners: std::collections::BTreeSet<String>,
    atomic_aliases: std::collections::BTreeSet<String>,
    catalog_bound_atomic_aliases: std::collections::BTreeSet<String>,
    borrowed_sync_views: std::collections::BTreeSet<String>,
    catalog_owner_stack: Vec<String>,
    storage_type_depth: usize,
}

fn synchronization_path(path: &syn::Path, imports: &std::collections::BTreeSet<String>) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if !is_raw_synchronization_type(&name) {
        return false;
    }
    if path.segments.len() == 1 {
        return imports.contains(&name);
    }
    matches!(
        path.segments
            .first()
            .map(|segment| segment.ident.to_string())
            .as_deref(),
        Some("std" | "core" | "crossbeam_channel" | "crossbeam_queue")
    )
}

fn is_raw_synchronization_type(name: &str) -> bool {
    name.starts_with("Atomic")
        || matches!(
            name,
            "Mutex"
                | "RwLock"
                | "Condvar"
                | "OnceLock"
                | "ArrayQueue"
                | "SegQueue"
                | "Sender"
                | "Receiver"
        )
}

fn collect_raw_imports(syntax: &syn::File) -> std::collections::BTreeSet<String> {
    struct ImportCollector {
        imports: std::collections::BTreeSet<String>,
    }

    fn collect_use_tree(tree: &syn::UseTree, imports: &mut std::collections::BTreeSet<String>) {
        let mut pending = vec![(tree, Vec::<String>::new())];
        while let Some((tree, mut prefix)) = pending.pop() {
            match tree {
                syn::UseTree::Path(path) => {
                    prefix.push(path.ident.to_string());
                    pending.push((&path.tree, prefix));
                }
                syn::UseTree::Name(name) => {
                    prefix.push(name.ident.to_string());
                    if prefix.len() > 1
                        && matches!(
                            prefix.first().map(String::as_str),
                            Some("std" | "core" | "crossbeam_channel" | "crossbeam_queue")
                        )
                        && is_raw_synchronization_type(&name.ident.to_string())
                    {
                        imports.insert(name.ident.to_string());
                    }
                }
                syn::UseTree::Rename(rename) => {
                    prefix.push(rename.ident.to_string());
                    if prefix.len() > 1
                        && matches!(
                            prefix.first().map(String::as_str),
                            Some("std" | "core" | "crossbeam_channel" | "crossbeam_queue")
                        )
                        && is_raw_synchronization_type(&rename.ident.to_string())
                    {
                        imports.insert(rename.rename.to_string());
                    }
                }
                syn::UseTree::Group(group) => {
                    for item in &group.items {
                        pending.push((item, prefix.clone()));
                    }
                }
                syn::UseTree::Glob(_) => {}
            }
        }
    }

    impl<'ast> Visit<'ast> for ImportCollector {
        fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
            collect_use_tree(&item.tree, &mut self.imports);
        }
    }

    let mut collector = ImportCollector {
        imports: std::collections::BTreeSet::new(),
    };
    collector.visit_file(syntax);
    collector.imports
}

impl<'ast> syn::visit::Visit<'ast> for GeneratorAudit {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !attrs_are_test_context(&item.attrs) {
            syn::visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let previous = self.owner.replace(item.ident.to_string());
        syn::visit::visit_item_struct(self, item);
        self.owner = previous;
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let previous = self.owner.replace(item.ident.to_string());
        syn::visit::visit_item_union(self, item);
        self.owner = previous;
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let previous = self.owner.take();
        let self_type = type_name(item.self_ty.as_ref());
        let trait_name = item
            .trait_
            .as_ref()
            .and_then(|(path, _)| path.segments.last())
            .map(|segment| segment.ident.to_string());
        self.owner = match (self_type, trait_name) {
            (Some(owner), Some(trait_name))
                if is_raw_synchronization_type(&owner)
                    && self.project_traits.contains(&trait_name) =>
            {
                Some(format!("@reviewed-backend:{trait_name}"))
            }
            (owner, _) => owner,
        };
        syn::visit::visit_item_impl(self, item);
        self.owner = previous;
    }

    fn visit_item_type(&mut self, item: &syn::ItemType) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let direct_raw_alias = match item.ty.as_ref() {
            syn::Type::Path(path) => synchronization_path(&path.path, &self.raw_imports),
            _ => false,
        };
        if direct_raw_alias {
            self.aliases.push(item.ident.to_string());
        }
        if self.atomic_aliases.contains(&item.ident.to_string()) {
            return;
        }
        syn::visit::visit_item_type(self, item);
    }

    fn visit_item_macro(&mut self, item: &syn::ItemMacro) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        if let Some(name) = item.ident.as_ref() {
            let identifiers = token_identifiers(item.mac.tokens.clone());
            let qualified = ["std", "core", "crossbeam_channel", "crossbeam_queue"]
                .iter()
                .any(|namespace| identifiers.contains(*namespace));
            let imported = self.raw_imports.iter().any(|raw| identifiers.contains(raw));
            if identifiers
                .iter()
                .any(|identifier| is_raw_synchronization_type(identifier))
                && (qualified || imported)
            {
                self.macros.push(name.to_string());
            }
        }
        syn::visit::visit_item_macro(self, item);
    }

    fn visit_item_fn(&mut self, item: &syn::ItemFn) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &syn::ImplItemFn) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_field(&mut self, field: &syn::Field) {
        if attrs_are_test_context(&field.attrs) {
            return;
        }
        self.storage_type_depth += 1;
        syn::visit::visit_field(self, field);
        self.storage_type_depth -= 1;
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if attrs_are_test_context(&item.attrs) {
            return;
        }
        let previous = self.owner.replace(format!("static {}", item.ident));
        self.storage_type_depth += 1;
        syn::visit::visit_type(self, item.ty.as_ref());
        self.storage_type_depth -= 1;
        syn::visit::visit_expr(self, item.expr.as_ref());
        self.owner = previous;
    }

    fn visit_type_path(&mut self, item: &syn::TypePath) {
        let Some(last) = item.path.segments.last() else {
            return;
        };
        let name = last.ident.to_string();
        // Synchronization ownership is a property of physical storage. A
        // typestate token, function signature, or generic argument may carry
        // the concrete atomic backend without owning another atomic. Fields
        // and statics are checked here; constructor calls remain checked by
        // `visit_expr_call`, and aliases are expanded before this visitor.
        if self.storage_type_depth == 0 {
            syn::visit::visit_type_path(self, item);
            return;
        }
        // Phantom ownership markers and callback signatures do not contain
        // physical synchronization storage. Their referenced concrete types
        // remain governed at the place that actually stores them.
        if name == "PhantomData" {
            return;
        }
        if self.borrowed_sync_views.contains(&name) {
            return;
        }
        if self.atomic_catalog_owners.contains(&name) {
            self.catalog_owner_stack.push(name);
            syn::visit::visit_type_path(self, item);
            self.catalog_owner_stack.pop();
            return;
        }
        if self.catalog_bound_atomic_aliases.contains(&name) {
            return;
        }
        if matches!(name.as_str(), "AuthorityAtomic" | "CounterAtomic")
            || self.atomic_aliases.contains(&name)
        {
            if self.catalog_owner_stack.is_empty() {
                self.catalog_sites
                    .push((self.owner.clone(), quote::quote!(#item).to_string()));
            }
            return;
        }
        if matches!(
            name.as_str(),
            "AuthorityMutex"
                | "AuthorityCondvar"
                | "AuthorityOnceLock"
                | "DeferredQueueV1"
                | "AuthorityChannelSender"
                | "AuthorityChannelReceiver"
                | "ThreadOwned"
        ) {
            return;
        }
        if synchronization_path(&item.path, &self.raw_imports) {
            self.raw_sites.push((
                self.catalog_owner_stack
                    .last()
                    .cloned()
                    .or_else(|| self.owner.clone()),
                quote::quote!(#item).to_string(),
            ));
        }
        syn::visit::visit_type_path(self, item);
    }

    fn visit_type_reference(&mut self, _item: &syn::TypeReference) {
        // A reference field borrows storage owned elsewhere; recursing into
        // its target would falsely register transaction views as additional
        // physical synchronization owners.
    }

    fn visit_type_ptr(&mut self, _item: &syn::TypePtr) {
        // Raw pointer use is governed by the unsafe/resource policy. A pointer
        // does not physically own synchronization storage merely because its
        // pointee type is an atomic or lock.
    }

    fn visit_type_fn_ptr(&mut self, _item: &syn::TypeFnPtr) {}

    fn visit_expr_call(&mut self, item: &syn::ExprCall) {
        if let syn::Expr::Path(path) = item.func.as_ref()
            && synchronization_path(&path.path, &self.raw_imports)
        {
            self.raw_sites
                .push((self.owner.clone(), quote::quote!(#item.func).to_string()));
        }
        syn::visit::visit_expr_call(self, item);
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SynchronizationGeneratorFacts {
    pub aliases: Vec<String>,
    pub macros: Vec<String>,
    pub raw_sites: Vec<(Option<String>, String)>,
    pub catalog_sites: Vec<(Option<String>, String)>,
}

#[must_use]
pub fn synchronization_generator_facts(
    syntax: &syn::File,
    project_traits: BTreeSet<String>,
    atomic_catalog_owners: BTreeSet<String>,
    atomic_aliases: BTreeSet<String>,
    catalog_bound_atomic_aliases: BTreeSet<String>,
    borrowed_sync_views: BTreeSet<String>,
) -> SynchronizationGeneratorFacts {
    let mut audit = GeneratorAudit {
        raw_imports: collect_raw_imports(syntax),
        project_traits,
        atomic_catalog_owners,
        atomic_aliases,
        catalog_bound_atomic_aliases,
        borrowed_sync_views,
        ..GeneratorAudit::default()
    };
    audit.visit_file(syntax);
    SynchronizationGeneratorFacts {
        aliases: audit.aliases,
        macros: audit.macros,
        raw_sites: audit.raw_sites,
        catalog_sites: audit.catalog_sites,
    }
}

#[must_use]
pub fn atomic_protocol_owner_names(syntax: &syn::File) -> BTreeSet<String> {
    struct Collector(BTreeSet<String>);
    impl Collector {
        fn record(&mut self, protocol: &syn::Macro) {
            let arguments =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(protocol.tokens.clone())
                    .expect("protocol catalog arguments must be valid expressions");
            if let Some(owner) = arguments.iter().nth(1).and_then(|argument| match argument {
                syn::Expr::Path(path) => path.path.get_ident(),
                syn::Expr::Call(call)
                    if matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.is_ident("exact")) =>
                {
                    call.args.first().and_then(|argument| match argument {
                        syn::Expr::Path(path) => path.path.segments.last().map(|segment| &segment.ident),
                        _ => None,
                    })
                }
                _ => None,
            }) {
                self.0.insert(owner.to_string());
            }
        }
    }
    impl Visit<'_> for Collector {
        fn visit_expr_macro(&mut self, expression: &syn::ExprMacro) {
            if expression.mac.path.is_ident("protocol") {
                self.record(&expression.mac);
            }
            syn::visit::visit_expr_macro(self, expression);
        }
        fn visit_item_macro(&mut self, item: &syn::ItemMacro) {
            if item.mac.path.is_ident("define_atomic_protocols") {
                let protocols =
                    syn::punctuated::Punctuated::<syn::ExprMacro, syn::Token![,]>::parse_terminated
                        .parse2(item.mac.tokens.clone())
                        .expect("atomic protocol declaration must contain protocol expressions");
                for protocol in protocols {
                    self.record(&protocol.mac);
                }
            }
            syn::visit::visit_item_macro(self, item);
        }
    }
    let mut collector = Collector(BTreeSet::new());
    collector.visit_file(syntax);
    collector.0
}

#[cfg(test)]
mod tests {
    use super::{atomic_protocol_owner_names, synchronization_generator_facts};
    use crate::rust_semantics::parse_source;
    use std::collections::BTreeSet;

    #[test]
    fn renamed_deep_physical_storage_and_catalog_owner_are_discovered() {
        let physical = parse_source(
            "mod renamed { mod deep { struct PhysicalV9 { field: crate::authority::AuthorityAtomic<Tag, AtomicU64> } } }",
            "synchronization-generator-fixture",
        );
        let facts = synchronization_generator_facts(
            &physical,
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        assert_eq!(facts.catalog_sites.len(), 1);

        let catalog = parse_source(
            "mod renamed { define_atomic_protocols!(protocol!(Id, RenamedPhysicalV9, State)); }",
            "atomic-protocol-owner-fixture",
        );
        assert_eq!(
            atomic_protocol_owner_names(&catalog),
            BTreeSet::from(["RenamedPhysicalV9".to_owned()]),
        );

        let exact_catalog = parse_source(
            "define_atomic_protocols!(protocol!(Id, exact(crate::renamed::deep::RenamedPhysicalV9), State));",
            "exact-atomic-protocol-owner-fixture",
        );
        assert_eq!(
            atomic_protocol_owner_names(&exact_catalog),
            BTreeSet::from(["RenamedPhysicalV9".to_owned()]),
        );
    }
}
