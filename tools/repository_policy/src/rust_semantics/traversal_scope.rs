use std::collections::BTreeSet;
use syn::visit::Visit;

pub fn collect_pattern_identifiers(pattern: &syn::Pat, identifiers: &mut BTreeSet<String>) {
    struct Collector<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for Collector<'_> {
        fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
            self.0.insert(pattern.ident.to_string());
            syn::visit::visit_pat_ident(self, pattern);
        }
    }
    Collector(identifiers).visit_pat(pattern);
}

pub fn attrs_are_test_context(attrs: &[syn::Attribute]) -> bool {
    // Mentioning `test` is not implication: not(test) and any(test, unix)
    // both include production. All policy adapters use the inventory's proof.
    crate::attributes_require_test(attrs)
}

/// Attributes belong to the exact expression, not any nested child. Unknown
/// future syntax stays in production analysis rather than gaining skip credit.
pub fn expression_attributes(expression: &syn::Expr) -> &[syn::Attribute] {
    match expression {
        syn::Expr::Array(node) => &node.attrs,
        syn::Expr::Assign(node) => &node.attrs,
        syn::Expr::Async(node) => &node.attrs,
        syn::Expr::Await(node) => &node.attrs,
        syn::Expr::Binary(node) => &node.attrs,
        syn::Expr::Block(node) => &node.attrs,
        syn::Expr::Break(node) => &node.attrs,
        syn::Expr::Call(node) => &node.attrs,
        syn::Expr::Cast(node) => &node.attrs,
        syn::Expr::Closure(node) => &node.attrs,
        syn::Expr::Const(node) => &node.attrs,
        syn::Expr::Continue(node) => &node.attrs,
        syn::Expr::Field(node) => &node.attrs,
        syn::Expr::ForLoop(node) => &node.attrs,
        syn::Expr::Group(node) => &node.attrs,
        syn::Expr::If(node) => &node.attrs,
        syn::Expr::Index(node) => &node.attrs,
        syn::Expr::Infer(node) => &node.attrs,
        syn::Expr::Let(node) => &node.attrs,
        syn::Expr::Lit(node) => &node.attrs,
        syn::Expr::Loop(node) => &node.attrs,
        syn::Expr::Macro(node) => &node.attrs,
        syn::Expr::Match(node) => &node.attrs,
        syn::Expr::MethodCall(node) => &node.attrs,
        syn::Expr::Paren(node) => &node.attrs,
        syn::Expr::Path(node) => &node.attrs,
        syn::Expr::Range(node) => &node.attrs,
        syn::Expr::RawAddr(node) => &node.attrs,
        syn::Expr::Reference(node) => &node.attrs,
        syn::Expr::Repeat(node) => &node.attrs,
        syn::Expr::Return(node) => &node.attrs,
        syn::Expr::Struct(node) => &node.attrs,
        syn::Expr::Try(node) => &node.attrs,
        syn::Expr::TryBlock(node) => &node.attrs,
        syn::Expr::Tuple(node) => &node.attrs,
        syn::Expr::Unary(node) => &node.attrs,
        syn::Expr::Unsafe(node) => &node.attrs,
        syn::Expr::While(node) => &node.attrs,
        syn::Expr::Yield(node) => &node.attrs,
        _ => &[],
    }
}

#[must_use]
pub fn has_attribute(attrs: &[syn::Attribute], expected: &str) -> bool {
    attrs
        .iter()
        .any(|attribute| attribute.path().is_ident(expected))
}

#[must_use]
pub fn cfg_fragments(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|attribute| {
            attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr")
        })
        .map(|attribute| quote::ToTokens::to_token_stream(&attribute.meta).to_string())
        .collect()
}

#[must_use]
pub fn semantic_classifications(attrs: &[syn::Attribute]) -> std::collections::BTreeSet<String> {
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
                .strip_prefix("pkthere-semantic-classification|")
                .map(str::to_owned)
        })
        .collect()
}

#[derive(Clone, Default)]
pub struct ScopeDepth(std::rc::Rc<std::cell::Cell<usize>>);

impl ScopeDepth {
    #[must_use]
    pub fn get(&self) -> usize {
        self.0.get()
    }
    pub fn enter_test(&self, attrs: &[syn::Attribute]) -> bool {
        let entered = attrs_are_test_context(attrs);
        self.0.set(self.get() + usize::from(entered));
        entered
    }
    pub fn leave_test(&self, entered: bool) {
        self.0.set(self.get() - usize::from(entered));
    }
    pub fn enter_const(&self) {
        self.0.set(self.get() + 1);
    }
    pub fn leave_const(&self) {
        self.0.set(self.get() - 1);
    }
}

pub fn visit_test_scoped_module<'ast, V: Visit<'ast>>(
    depth: ScopeDepth,
    visitor: &mut V,
    item: &'ast syn::ItemMod,
) {
    let entered = depth.enter_test(&item.attrs);
    syn::visit::visit_item_mod(visitor, item);
    depth.leave_test(entered);
}

pub fn visit_const_scoped_item<'ast, V: Visit<'ast>>(
    depth: ScopeDepth,
    visitor: &mut V,
    item: &'ast syn::ItemConst,
) {
    depth.enter_const();
    syn::visit::visit_item_const(visitor, item);
    depth.leave_const();
}

pub fn visit_const_scoped_static<'ast, V: Visit<'ast>>(
    depth: ScopeDepth,
    visitor: &mut V,
    item: &'ast syn::ItemStatic,
) {
    depth.enter_const();
    syn::visit::visit_item_static(visitor, item);
    depth.leave_const();
}

#[must_use]
pub fn is_production_scope(
    production_source: bool,
    test_depth: &ScopeDepth,
    const_depth: &ScopeDepth,
) -> bool {
    production_source && test_depth.get() == 0 && const_depth.get() == 0
}
