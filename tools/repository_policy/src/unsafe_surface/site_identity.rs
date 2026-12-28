//! Unsafe identity follows parsed paths and callable bindings. An import alias
//! must never rewrite a local variable, field, pattern, or method spelling.

use crate::function_logic::BindingCollector;
use quote::ToTokens;
use std::collections::BTreeMap;
use std::fmt::Write;
use syn::visit::Visit;

#[derive(Clone, Copy)]
pub(super) enum UnsafeSite<'a> {
    Field(&'a syn::Field),
    TypeAlias(&'a syn::ItemType),
    Static(&'a syn::ItemStatic),
    Union(&'a syn::ItemUnion),
    Trait(&'a syn::ItemTrait),
    ForeignModule(&'a syn::ItemForeignMod),
    ForeignFunction(&'a syn::ForeignItemFn),
    ForeignStatic(&'a syn::ForeignItemStatic),
    ForeignType(&'a syn::ForeignItemType),
    Signature(&'a syn::Signature),
    TraitFunction(&'a syn::TraitItemFn),
    Implementation(&'a syn::ItemImpl),
    UnsafeBlock(&'a syn::ExprUnsafe),
    Attribute(&'a syn::Attribute),
}

impl<'ast> UnsafeSite<'ast> {
    fn visit<V: Visit<'ast>>(self, visitor: &mut V) {
        match self {
            Self::Field(node) => visitor.visit_field(node),
            Self::TypeAlias(node) => visitor.visit_item_type(node),
            Self::Static(node) => visitor.visit_item_static(node),
            Self::Union(node) => visitor.visit_item_union(node),
            Self::Trait(node) => visitor.visit_item_trait(node),
            Self::ForeignModule(node) => visitor.visit_item_foreign_mod(node),
            Self::ForeignFunction(node) => visitor.visit_foreign_item_fn(node),
            Self::ForeignStatic(node) => visitor.visit_foreign_item_static(node),
            Self::ForeignType(node) => visitor.visit_foreign_item_type(node),
            Self::Signature(node) => visitor.visit_signature(node),
            Self::TraitFunction(node) => visitor.visit_trait_item_fn(node),
            Self::Implementation(node) => visitor.visit_item_impl(node),
            Self::UnsafeBlock(node) => visitor.visit_expr_unsafe(node),
            Self::Attribute(node) => visitor.visit_attribute(node),
        }
    }

    fn tokens(self) -> proc_macro2::TokenStream {
        match self {
            Self::Field(node) => node.to_token_stream(),
            Self::TypeAlias(node) => node.to_token_stream(),
            Self::Static(node) => node.to_token_stream(),
            Self::Union(node) => node.to_token_stream(),
            Self::Trait(node) => node.to_token_stream(),
            Self::ForeignModule(node) => node.to_token_stream(),
            Self::ForeignFunction(node) => node.to_token_stream(),
            Self::ForeignStatic(node) => node.to_token_stream(),
            Self::ForeignType(node) => node.to_token_stream(),
            Self::Signature(node) => node.to_token_stream(),
            Self::TraitFunction(node) => node.to_token_stream(),
            Self::Implementation(node) => node.to_token_stream(),
            Self::UnsafeBlock(node) => node.to_token_stream(),
            Self::Attribute(node) => node.to_token_stream(),
        }
    }
}

pub(super) struct CallableContext {
    pub(super) signature: syn::Signature,
    pub(super) body: syn::Block,
    pub(super) attributes: Vec<syn::Attribute>,
    pub(super) enclosing_declaration: Option<proc_macro2::TokenStream>,
}

struct ImportedPaths<'a> {
    imports: &'a [BTreeMap<String, String>],
    bindings: &'a [String],
    replacements: BTreeMap<(usize, usize), String>,
}

impl<'ast> Visit<'ast> for ImportedPaths<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_none()
            && let Some(root) = path.segments.first()
            && !self.bindings.contains(&root.ident.to_string())
            && let Some(resolved) = self
                .imports
                .last()
                .and_then(|scope| scope.get(&root.ident.to_string()))
        {
            let position = root.ident.span().start();
            self.replacements
                .insert((position.line, position.column), resolved.clone());
        }
        syn::visit::visit_path(self, path);
    }
}

pub(super) fn normalized_site(
    site: UnsafeSite<'_>,
    imports: &[BTreeMap<String, String>],
    context: Option<&CallableContext>,
) -> String {
    let mut bindings = BindingCollector::default();
    site.visit(&mut bindings);
    if let Some(context) = context {
        bindings.visit_signature(&context.signature);
        bindings.visit_block(&context.body);
        bindings.names.extend(
            context
                .signature
                .generics
                .type_params()
                .map(|parameter| parameter.ident.to_string()),
        );
    }
    let mut paths = ImportedPaths {
        imports,
        bindings: &bindings.names,
        replacements: BTreeMap::new(),
    };
    site.visit(&mut paths);
    if let Some(context) = context {
        paths.visit_signature(&context.signature);
        paths.visit_block(&context.body);
    }
    let mut output = normalized_tokens(site.tokens(), &paths.replacements);
    if let Some(context) = context {
        // Changes to a pointer parameter, local type/initializer, branch or
        // ownership transfer invalidate the proof even when block text is
        // unchanged. Whole callable context is conservative, not a claim of
        // minimal slicing or inferred semantic equivalence.
        output.push_str(" callable-context-v1(");
        for attribute in &context.attributes {
            output.push_str(&normalized_tokens(
                attribute.to_token_stream(),
                &BTreeMap::new(),
            ));
        }
        if let Some(declaration) = &context.enclosing_declaration {
            output.push_str(&normalized_tokens(declaration.clone(), &BTreeMap::new()));
        }
        output.push_str(&normalized_tokens(
            context.signature.to_token_stream(),
            &paths.replacements,
        ));
        output.push_str(&normalized_tokens(
            context.body.to_token_stream(),
            &paths.replacements,
        ));
        output.push(')');
    }
    output
}

fn normalized_tokens(
    stream: proc_macro2::TokenStream,
    replacements: &BTreeMap<(usize, usize), String>,
) -> String {
    enum TokenWork {
        Token(proc_macro2::TokenTree),
        CloseGroup,
    }
    let mut output = String::new();
    let mut pending = stream.into_iter().map(TokenWork::Token).collect::<Vec<_>>();
    pending.reverse();
    while let Some(work) = pending.pop() {
        match work {
            TokenWork::Token(proc_macro2::TokenTree::Group(group)) => {
                write!(output, "{:?}", group.delimiter())
                    .expect("write token delimiter into String");
                output.push('(');
                pending.push(TokenWork::CloseGroup);
                let mut nested = group
                    .stream()
                    .into_iter()
                    .map(TokenWork::Token)
                    .collect::<Vec<_>>();
                nested.reverse();
                pending.extend(nested);
            }
            TokenWork::Token(proc_macro2::TokenTree::Ident(ident)) => {
                let position = ident.span().start();
                let name = ident.to_string();
                let resolved = replacements
                    .get(&(position.line, position.column))
                    .map_or(name.as_str(), String::as_str);
                for (index, segment) in resolved.split("::").enumerate() {
                    if index > 0 {
                        output.push_str(": : ");
                    }
                    output.push_str(segment);
                    output.push(' ');
                }
            }
            TokenWork::Token(other) => {
                output.push_str(&other.to_string());
                output.push(' ');
            }
            TokenWork::CloseGroup => {
                output.push(')');
                output.push(' ');
            }
        }
    }
    output
}
