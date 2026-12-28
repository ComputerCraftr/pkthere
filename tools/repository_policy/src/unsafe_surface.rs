use crate::function_logic::{
    ModuleImports, module_imports, module_scope_for_path, resolve_imported_symbol_candidates,
};
use crate::reviewed_facts::{UnsafeReview, read};
use crate::rust_semantics::type_name;
use crate::{RustSemanticIndex, attributes_require_test};
use quote::ToTokens;
use quote::quote;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;
use syn::spanned::Spanned;
use syn::visit::Visit;
mod site_identity;
use site_identity::{CallableContext, UnsafeSite, normalized_site};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct UnsafeSurfaceRow {
    target: String,
    source: String,
    line: usize,
    owner: String,
    pub kind: String,
    site_fingerprint: String,
    site_fingerprint_ordinal: usize,
    normalized_ast: String,
}

impl UnsafeSurfaceRow {
    pub fn review_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.target,
            self.owner,
            self.kind,
            self.site_fingerprint,
            self.site_fingerprint_ordinal
        )
    }
}

#[derive(Default)]
pub struct UnsafeSurfaceCollector {
    target: String,
    source: String,
    pub rows: Vec<UnsafeSurfaceRow>,
    context: Vec<String>,
    impl_owner: Option<String>,
    site_fingerprint_ordinals: BTreeMap<(String, String, String), usize>,
    import_scopes: Vec<BTreeMap<String, String>>,
    resolved_imports: Arc<ModuleImports>,
    module: String,
    callable_context: Vec<CallableContext>,
    enclosing_declarations: Vec<proc_macro2::TokenStream>,
}

impl UnsafeSurfaceCollector {
    pub fn new(source: String) -> Self {
        Self {
            target: "fixture/fixture/test".to_owned(),
            source,
            import_scopes: vec![BTreeMap::new()],
            ..Self::default()
        }
    }

    fn for_target(source: String, target: String) -> Self {
        Self {
            target,
            source,
            import_scopes: vec![BTreeMap::new()],
            ..Self::default()
        }
    }

    fn owner(&self) -> String {
        self.context
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_owned())
    }

    fn push(&mut self, span: proc_macro2::Span, kind: &str, owner: String, site: UnsafeSite<'_>) {
        let owner = format!("{}::{owner}", self.module);
        let normalized_ast =
            normalized_site(site, &self.import_scopes, self.callable_context.last());
        let digest = Sha256::digest(normalized_ast.as_bytes());
        let mut site_fingerprint = String::with_capacity(digest.len() * 2);
        for byte in digest {
            write!(&mut site_fingerprint, "{byte:02x}")
                .expect("writing a SHA-256 digest into String cannot fail");
        }
        let site_fingerprint_ordinal = self
            .site_fingerprint_ordinals
            .entry((owner.clone(), kind.to_owned(), site_fingerprint.clone()))
            .and_modify(|ordinal| *ordinal = ordinal.saturating_add(1))
            .or_insert(1);
        self.rows.push(UnsafeSurfaceRow {
            target: self.target.clone(),
            source: self.source.clone(),
            line: span.start().line,
            owner,
            kind: kind.to_owned(),
            site_fingerprint,
            site_fingerprint_ordinal: *site_fingerprint_ordinal,
            normalized_ast,
        });
    }

    fn record_use_tree(scope: &mut BTreeMap<String, String>, tree: &syn::UseTree) {
        let mut pending = vec![(Vec::<String>::new(), tree)];
        while let Some((prefix, tree)) = pending.pop() {
            match tree {
                syn::UseTree::Path(path) => {
                    let mut resolved = prefix;
                    resolved.push(path.ident.to_string());
                    pending.push((resolved, &path.tree));
                }
                syn::UseTree::Name(name) => {
                    let imported = name.ident.to_string();
                    if imported == "self" {
                        if let Some(alias) = prefix.last() {
                            scope.insert(alias.clone(), prefix.join("::"));
                        }
                    } else {
                        let mut resolved = prefix;
                        resolved.push(imported.clone());
                        scope.insert(imported, resolved.join("::"));
                    }
                }
                syn::UseTree::Rename(rename) => {
                    let mut resolved = prefix;
                    resolved.push(rename.ident.to_string());
                    scope.insert(rename.rename.to_string(), resolved.join("::"));
                }
                syn::UseTree::Group(group) => {
                    pending.extend(group.items.iter().rev().map(|item| (prefix.clone(), item)));
                }
                syn::UseTree::Glob(_) => {}
            }
        }
    }

    fn preload_imports(&mut self, items: &[syn::Item]) {
        let scope = self
            .import_scopes
            .last_mut()
            .expect("module import scope exists");
        for item in items {
            if let syn::Item::Use(item) = item
                && !attributes_require_test(&item.attrs)
            {
                Self::record_use_tree(scope, &item.tree);
            }
        }
    }

    fn collect_storage_type(
        &mut self,
        ty: &syn::Type,
        span: proc_macro2::Span,
        owner: &str,
        site: UnsafeSite<'_>,
    ) {
        let governed = governed_storage_kinds(ty, &self.module, &self.resolved_imports);
        if governed.contains("unsafe-cell-owner") {
            self.push(span, "unsafe-cell-owner", owner.to_owned(), site);
        }
        if governed.contains("manually-drop-field") {
            self.push(span, "manually-drop-field", owner.to_owned(), site);
        }
        let mut raw = RawPointerType(false);
        raw.visit_type(ty);
        if raw.0 || governed.contains("raw-pointer-field") {
            self.push(span, "raw-pointer-field", owner.to_owned(), site);
        }
    }

    fn collect_signature_abi(&mut self, signature: &syn::Signature, owner: &str) {
        if signature.abi.is_some() {
            self.push(
                signature.span(),
                "ffi-function-definition",
                owner.to_owned(),
                UnsafeSite::Signature(signature),
            );
        }
    }
}

impl<'ast> Visit<'ast> for UnsafeSurfaceCollector {
    fn visit_file(&mut self, syntax: &'ast syn::File) {
        self.module = module_scope_for_path(&self.source);
        if self.resolved_imports.is_empty() {
            self.resolved_imports = Arc::new(module_imports(&[(self.source.clone(), syntax)]));
        }
        self.preload_imports(&syntax.items);
        syn::visit::visit_file(self, syntax);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if !attributes_require_test(&item.attrs) {
            let scope = self.import_scopes.last_mut().unwrap_or_else(|| {
                panic!("unsafe surface import scope must exist before visiting items")
            });
            Self::record_use_tree(scope, &item.tree);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !attributes_require_test(&item.attrs)
            && let Some((_, items)) = &item.content
        {
            let parent = self.module.clone();
            self.module = format!("{parent}::{}", item.ident);
            self.import_scopes.push(BTreeMap::new());
            self.preload_imports(items);
            for item in items {
                self.visit_item(item);
            }
            self.import_scopes.pop();
            self.module = parent;
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = item.ident.to_string();
        for field in item
            .fields
            .iter()
            .filter(|field| !attributes_require_test(&field.attrs))
        {
            self.collect_storage_type(&field.ty, field.span(), &owner, UnsafeSite::Field(field));
        }
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = item.ident.to_string();
        for field in item
            .variants
            .iter()
            .filter(|variant| !attributes_require_test(&variant.attrs))
            .flat_map(|variant| variant.fields.iter())
            .filter(|field| !attributes_require_test(&field.attrs))
        {
            self.collect_storage_type(&field.ty, field.span(), &owner, UnsafeSite::Field(field));
        }
        syn::visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        self.collect_storage_type(
            &item.ty,
            item.ty.span(),
            &item.ident.to_string(),
            UnsafeSite::TypeAlias(item),
        );
        syn::visit::visit_item_type(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = item.ident.to_string();
        self.collect_storage_type(&item.ty, item.ty.span(), &owner, UnsafeSite::Static(item));
        if matches!(item.mutability, syn::StaticMutability::Mut(_)) {
            self.push(
                item.static_token.span(),
                "unsafe-static-mut",
                owner,
                UnsafeSite::Static(item),
            );
        }
        syn::visit::visit_item_static(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = item.ident.to_string();
        self.push(
            item.union_token.span(),
            "union-declaration",
            owner.clone(),
            UnsafeSite::Union(item),
        );
        for field in item
            .fields
            .named
            .iter()
            .filter(|field| !attributes_require_test(&field.attrs))
        {
            self.collect_storage_type(&field.ty, field.span(), &owner, UnsafeSite::Field(field));
        }
        syn::visit::visit_item_union(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        if item.unsafety.is_some() {
            self.push(
                item.trait_token.span(),
                "unsafe-trait",
                item.ident.to_string(),
                UnsafeSite::Trait(item),
            );
        }
        let previous = self.impl_owner.replace(format!("<trait>::{}", item.ident));
        let generics = &item.generics;
        let where_clause = &generics.where_clause;
        let supertraits = &item.supertraits;
        let attributes = &item.attrs;
        self.enclosing_declarations
            .push(quote!(#(#attributes)* #generics #where_clause #supertraits));
        syn::visit::visit_item_trait(self, item);
        self.enclosing_declarations.pop();
        self.impl_owner = previous;
    }

    fn visit_item_foreign_mod(&mut self, item: &'ast syn::ItemForeignMod) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        self.push(
            item.abi.span(),
            "unsafe-extern-block",
            "<foreign-module>".to_owned(),
            UnsafeSite::ForeignModule(item),
        );
        syn::visit::visit_item_foreign_mod(self, item);
    }

    fn visit_foreign_item_fn(&mut self, item: &'ast syn::ForeignItemFn) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        self.push(
            item.sig.span(),
            "ffi-declaration",
            format!("<foreign>::{}", item.sig.ident),
            UnsafeSite::ForeignFunction(item),
        );
        syn::visit::visit_foreign_item_fn(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = format!("<free>::{}", item.sig.ident);
        self.callable_context.push(CallableContext {
            signature: item.sig.clone(),
            body: *item.block.clone(),
            attributes: item.attrs.clone(),
            enclosing_declaration: self.enclosing_declarations.last().cloned(),
        });
        self.collect_signature_abi(&item.sig, &owner);
        if matches!(item.sig.safety, syn::Safety::Unsafe(_)) {
            self.push(
                item.sig.span(),
                "unsafe-fn",
                owner.clone(),
                UnsafeSite::Signature(&item.sig),
            );
        }
        self.context.push(owner);
        syn::visit::visit_item_fn(self, item);
        self.callable_context.pop();
        self.context.pop();
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let prior = self.impl_owner.replace(
            type_name(&item.self_ty).unwrap_or_else(|| item.self_ty.to_token_stream().to_string()),
        );
        let generics = &item.generics;
        let where_clause = &generics.where_clause;
        let owner_type = &item.self_ty;
        let trait_path = item.trait_.as_ref().map(|(path, _)| path);
        let attributes = &item.attrs;
        self.enclosing_declarations
            .push(quote!(#(#attributes)* #generics #where_clause #owner_type #trait_path));
        if item.unsafety.is_some() {
            let trait_name = item.trait_.as_ref().and_then(|(path, _)| {
                path.segments
                    .last()
                    .map(|segment| segment.ident.to_string())
            });
            let kind = match trait_name.as_deref() {
                Some("Send") => "unsafe-impl-Send",
                Some("Sync") => "unsafe-impl-Sync",
                _ => "unsafe-impl-other",
            };
            self.push(
                item.impl_token.span(),
                kind,
                self.impl_owner.clone().expect("impl owner"),
                UnsafeSite::Implementation(item),
            );
        }
        syn::visit::visit_item_impl(self, item);
        self.enclosing_declarations.pop();
        self.impl_owner = prior;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = format!(
            "{}::{}",
            self.impl_owner.as_deref().unwrap_or("<impl>"),
            item.sig.ident
        );
        self.callable_context.push(CallableContext {
            signature: item.sig.clone(),
            body: item.block.clone(),
            attributes: item.attrs.clone(),
            enclosing_declaration: self.enclosing_declarations.last().cloned(),
        });
        self.collect_signature_abi(&item.sig, &owner);
        if matches!(item.sig.safety, syn::Safety::Unsafe(_)) {
            self.push(
                item.sig.span(),
                "unsafe-fn",
                owner.clone(),
                UnsafeSite::Signature(&item.sig),
            );
        }
        self.context.push(owner);
        syn::visit::visit_impl_item_fn(self, item);
        self.callable_context.pop();
        self.context.pop();
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if attributes_require_test(&item.attrs) {
            return;
        }
        let owner = format!(
            "{}::{}",
            self.impl_owner.as_deref().unwrap_or("<trait>"),
            item.sig.ident
        );
        if let Some(body) = &item.default {
            self.callable_context.push(CallableContext {
                signature: item.sig.clone(),
                body: body.clone(),
                attributes: item.attrs.clone(),
                enclosing_declaration: self.enclosing_declarations.last().cloned(),
            });
        }
        self.collect_signature_abi(&item.sig, &owner);
        if matches!(item.sig.safety, syn::Safety::Unsafe(_)) {
            self.push(
                item.sig.span(),
                "unsafe-fn",
                owner.clone(),
                UnsafeSite::TraitFunction(item),
            );
        }
        self.context.push(owner);
        syn::visit::visit_trait_item_fn(self, item);
        self.context.pop();
        if item.default.is_some() {
            self.callable_context.pop();
        }
    }

    fn visit_expr_unsafe(&mut self, item: &'ast syn::ExprUnsafe) {
        self.push(
            item.unsafe_token.span(),
            "unsafe-block",
            self.owner(),
            UnsafeSite::UnsafeBlock(item),
        );
        syn::visit::visit_expr_unsafe(self, item);
    }

    fn visit_attribute(&mut self, item: &'ast syn::Attribute) {
        if item.path().is_ident("unsafe") {
            self.push(
                item.span(),
                "unsafe-attribute",
                self.owner(),
                UnsafeSite::Attribute(item),
            );
        }
        syn::visit::visit_attribute(self, item);
    }

    fn visit_foreign_item_static(&mut self, item: &'ast syn::ForeignItemStatic) {
        if !attributes_require_test(&item.attrs) {
            self.push(
                item.static_token.span(),
                "ffi-declaration",
                format!("<foreign>::{}", item.ident),
                UnsafeSite::ForeignStatic(item),
            );
        }
        syn::visit::visit_foreign_item_static(self, item);
    }

    fn visit_foreign_item_type(&mut self, item: &'ast syn::ForeignItemType) {
        if !attributes_require_test(&item.attrs) {
            self.push(
                item.type_token.span(),
                "ffi-declaration",
                format!("<foreign>::{}", item.ident),
                UnsafeSite::ForeignType(item),
            );
        }
        syn::visit::visit_foreign_item_type(self, item);
    }
}

fn governed_storage_kinds(
    ty: &syn::Type,
    module: &str,
    imports: &ModuleImports,
) -> std::collections::BTreeSet<&'static str> {
    struct Paths(Vec<Vec<String>>);
    impl<'ast> Visit<'ast> for Paths {
        fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
            if path.qself.is_none() {
                self.0.push(
                    path.path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.to_string())
                        .collect(),
                );
            }
            syn::visit::visit_type_path(self, path);
        }
    }

    let mut paths = Paths(Vec::new());
    paths.visit_type(ty);
    let mut kinds = std::collections::BTreeSet::new();
    for path in paths.0 {
        let resolved = resolve_imported_symbol_candidates(module, &path, imports);
        for symbol in resolved.symbols {
            match symbol.as_str() {
                "std::cell::UnsafeCell" | "core::cell::UnsafeCell" => {
                    kinds.insert("unsafe-cell-owner");
                }
                "std::mem::ManuallyDrop" | "core::mem::ManuallyDrop" => {
                    kinds.insert("manually-drop-field");
                }
                "std::ptr::NonNull" | "core::ptr::NonNull" => {
                    kinds.insert("raw-pointer-field");
                }
                _ => {}
            }
        }
    }
    kinds
}

struct RawPointerType(bool);

impl<'ast> Visit<'ast> for RawPointerType {
    fn visit_type_ptr(&mut self, pointer: &'ast syn::TypePtr) {
        self.0 = true;
        syn::visit::visit_type_ptr(self, pointer);
    }
}

pub fn collect(index: &RustSemanticIndex) -> Vec<UnsafeSurfaceRow> {
    let mut rows = Vec::new();
    let sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax(),
            )
        })
        .collect::<Vec<_>>();
    let imports = Arc::new(module_imports(&sources));
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let target = source
            .owners()
            .iter()
            .map(|owner| {
                format!(
                    "{}/{}/{}",
                    owner.package,
                    owner.name,
                    owner.kinds.iter().cloned().collect::<Vec<_>>().join("+")
                )
            })
            .collect::<Vec<_>>()
            .join("+");
        let mut collector = UnsafeSurfaceCollector::for_target(
            source.relative().to_string_lossy().into_owned(),
            target,
        );
        collector.resolved_imports = Arc::clone(&imports);
        collector.visit_file(source.syntax());
        rows.extend(collector.rows);
    }
    rows.sort();
    rows
}

/// Diagnostic review inputs, never a source-scope or approval inventory.
#[derive(Serialize)]
pub struct UnsafeReviewDiff {
    discovered_count: usize,
    reviewed_count: usize,
    missing: BTreeMap<String, UnsafeSurfaceRow>,
    stale: BTreeMap<String, UnsafeReview>,
}

pub fn review_diff(
    root: &Path,
    index: &RustSemanticIndex,
) -> Result<UnsafeReviewDiff, Vec<String>> {
    let reviewed = read(root)?;
    let mut actual = BTreeMap::new();
    for row in collect(index) {
        let identity = row.review_key();
        if actual.insert(identity.clone(), row).is_some() {
            return Err(vec![format!(
                "duplicate discovered unsafe identity {identity}"
            )]);
        }
    }
    let discovered_keys = actual
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    Ok(UnsafeReviewDiff {
        discovered_count: actual.len(),
        reviewed_count: reviewed.unsafe_reviews.len(),
        missing: actual
            .into_iter()
            .filter(|(identity, _)| !reviewed.unsafe_reviews.contains_key(identity))
            .collect(),
        stale: reviewed
            .unsafe_reviews
            .into_iter()
            .filter(|(identity, _)| !discovered_keys.contains(identity))
            .collect(),
    })
}

pub fn check_inventory(root: &Path, index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let expected = read(root)?;
    let mut actual = BTreeMap::new();
    for row in collect(index) {
        let identity = row.review_key();
        if actual.insert(identity.clone(), row).is_some() {
            return Err(vec![format!(
                "UNSAFE-SURFACE-CARDINALITY-001: duplicate discovered unsafe identity {identity}"
            )]);
        }
    }
    if actual.keys().collect::<Vec<_>>() != expected.unsafe_reviews.keys().collect::<Vec<_>>() {
        let missing = actual
            .keys()
            .filter(|key| !expected.unsafe_reviews.contains_key(*key))
            .take(5)
            .cloned()
            .collect::<Vec<_>>();
        let stale = expected
            .unsafe_reviews
            .keys()
            .filter(|key| !actual.contains_key(*key))
            .take(5)
            .cloned()
            .collect::<Vec<_>>();
        return Err(vec![format!(
            "UNSAFE-SURFACE-CARDINALITY-001: discovered unsafe sites do not reconcile exactly with semantic unsafe reviews (actual={}, reviewed={}, missing={missing:?}, stale={stale:?})",
            actual.len(),
            expected.unsafe_reviews.len()
        )]);
    }
    for identity in actual.keys() {
        let reviewed = &expected.unsafe_reviews[identity];
        if [
            &reviewed.protected_resource,
            &reviewed.exclusivity_proof,
            &reviewed.unwind_behavior,
            &reviewed.evidence,
        ]
        .iter()
        .any(|field| field.is_empty() || field.as_str() == "UNREVIEWED")
        {
            return Err(vec![format!(
                "UNSAFE-SURFACE-CARDINALITY-001: unsafe review is incomplete for {identity}"
            )]);
        }
    }
    Ok(())
}

pub fn assert_inventory_is_complete(root: &Path, index: &RustSemanticIndex) {
    check_inventory(root, index).unwrap_or_else(|errors| panic!("{}", errors.join("\n")));
}

#[cfg(test)]
mod tests;
