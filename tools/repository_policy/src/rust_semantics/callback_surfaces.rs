use quote::ToTokens;
use std::collections::BTreeSet;

pub fn type_has_callback_surface(syntax: &syn::File, owner: &str) -> bool {
    let owns_callback = syntax.items.iter().any(|item| match item {
        syn::Item::Struct(item) if item.ident == owner => {
            let callbacks = callback_generics(&item.generics);
            item.fields
                .iter()
                .any(|field| type_is_callback(&field.ty, &callbacks))
        }
        syn::Item::Enum(item) if item.ident == owner => {
            let callbacks = callback_generics(&item.generics);
            item.variants.iter().any(|variant| {
                variant
                    .fields
                    .iter()
                    .any(|field| type_is_callback(&field.ty, &callbacks))
            })
        }
        _ => false,
    });
    owns_callback
        || syntax.items.iter().any(|item| {
            let syn::Item::Impl(implementation) = item else {
                return false;
            };
            if super::type_name(&implementation.self_ty).as_deref() != Some(owner) {
                return false;
            }
            implementation.items.iter().any(|item| {
                matches!(item, syn::ImplItem::Fn(function) if {
                    let callbacks = callback_generics(&function.sig.generics);
                    function.sig.inputs.iter().any(|input| {
                        matches!(input, syn::FnArg::Typed(argument) if type_is_callback(&argument.ty, &callbacks))
                    })
                })
            })
        })
}

fn callback_generics(generics: &syn::Generics) -> BTreeSet<String> {
    let mut callbacks = BTreeSet::new();
    for parameter in &generics.params {
        if let syn::GenericParam::Type(parameter) = parameter
            && bounds_contain_fn_trait(&parameter.bounds)
        {
            callbacks.insert(parameter.ident.to_string());
        }
    }
    if let Some(where_clause) = &generics.where_clause {
        for predicate in &where_clause.predicates {
            if let syn::WherePredicate::Type(predicate) = predicate
                && bounds_contain_fn_trait(&predicate.bounds)
                && let syn::Type::Path(path) = &predicate.bounded_ty
                && path.qself.is_none()
                && path.path.segments.len() == 1
            {
                callbacks.insert(path.path.segments[0].ident.to_string());
            }
        }
    }
    callbacks
}

fn type_is_callback(ty: &syn::Type, callback_generics: &BTreeSet<String>) -> bool {
    if matches!(ty, syn::Type::FnPtr(_)) {
        return true;
    }
    if let syn::Type::Path(path) = ty
        && path.qself.is_none()
        && path.path.segments.len() == 1
        && callback_generics.contains(&path.path.segments[0].ident.to_string())
    {
        return true;
    }
    ty.to_token_stream().into_iter().any(|token| {
        matches!(token, proc_macro2::TokenTree::Ident(ident) if matches!(ident.to_string().as_str(), "Fn" | "FnMut" | "FnOnce"))
    })
}

fn bounds_contain_fn_trait(
    bounds: &syn::punctuated::Punctuated<syn::TypeParamBound, syn::token::Plus>,
) -> bool {
    bounds.iter().any(|bound| {
        matches!(bound, syn::TypeParamBound::Trait(bound) if bound.path.segments.last().is_some_and(|segment| matches!(segment.ident.to_string().as_str(), "Fn" | "FnMut" | "FnOnce")))
    })
}
