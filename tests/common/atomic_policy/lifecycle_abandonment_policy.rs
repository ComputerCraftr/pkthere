pub(in crate::common::atomic_policy) use super::{BTreeMap, BTreeSet};
pub(in crate::common::atomic_policy) mod lifecycle_surface_abandonment_classification {
    use super::{BTreeMap, BTreeSet};
    use crate::common::atomic_policy::semantic_ownership_index::attrs_require_test;
    use crate::common::rust_semantics::nested_items;
    use crate::common::rust_semantics::type_identifiers;
    use crate::common::rust_semantics::type_name;

    pub(in crate::common::atomic_policy) fn structurally_abandonment_sensitive_types(
        syntax: &syn::File,
    ) -> BTreeSet<String> {
        fn attrs_make_obligation(attrs: &[syn::Attribute]) -> bool {
            attrs.iter().any(|attr| {
                if attr.path().is_ident("must_use") {
                    return true;
                }
                let syn::Meta::NameValue(value) = &attr.meta else {
                    return false;
                };
                if !value.path.is_ident("doc") {
                    return false;
                }
                let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }) = &value.value
                else {
                    return false;
                };
                let value = value.value();
                value.contains("pkthere-semantic-classification|consuming-transaction")
                    || value.contains("pkthere-semantic-classification|lifecycle-finality-owner")
                    || value.contains("pkthere-semantic-classification|manual-resource-owner")
                    || value.contains("pkthere-semantic-classification|packet-finality-owner")
            })
        }

        nested_items(syntax)
            .into_iter()
            .filter_map(|item| {
                let (name, attrs, fields) = match item {
                    syn::Item::Struct(item) => (
                        item.ident.to_string(),
                        item.attrs.as_slice(),
                        item.fields
                            .iter()
                            .map(|field| &field.ty)
                            .collect::<Vec<_>>(),
                    ),
                    syn::Item::Enum(item) => (
                        item.ident.to_string(),
                        item.attrs.as_slice(),
                        item.variants
                            .iter()
                            .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                            .collect::<Vec<_>>(),
                    ),
                    _ => return None,
                };
                if attrs_require_test(attrs) {
                    return None;
                }
                let manual_resource = fields.iter().any(|field| {
                    type_identifiers(field).iter().any(|identifier| {
                        matches!(
                            identifier.as_str(),
                            "Arc"
                                | "Box"
                                | "ManuallyDrop"
                                | "OwnedFd"
                                | "OwnedHandle"
                                | "Socket"
                                | "String"
                                | "UdpSocket"
                                | "Vec"
                                | "Weak"
                        )
                    })
                });
                (manual_resource || attrs_make_obligation(attrs)).then_some(name)
            })
            .collect()
    }

    pub(in crate::common::atomic_policy) fn unclassified_sensitive_drop_owners(
        sources: &[(String, syn::File)],
        owners: &BTreeMap<(&str, &str), BTreeSet<&str>>,
    ) -> Vec<(String, String)> {
        let mut sensitive = BTreeSet::<(String, String)>::new();
        let mut drop_owners = BTreeSet::<(String, String)>::new();
        for (source, syntax) in sources {
            sensitive.extend(
                structurally_abandonment_sensitive_types(syntax)
                    .into_iter()
                    .map(|owner| (source.clone(), owner)),
            );
            drop_owners.extend(nested_items(syntax).into_iter().filter_map(|item| {
                let syn::Item::Impl(implementation) = item else {
                    return None;
                };
                implementation
                    .trait_
                    .as_ref()
                    .is_some_and(|(path, _)| {
                        path.segments
                            .last()
                            .is_some_and(|segment| segment.ident == "Drop")
                    })
                    .then(|| type_name(&implementation.self_ty))
                    .flatten()
                    .map(|owner| (source.clone(), owner))
            }));
        }
        sensitive
            .intersection(&drop_owners)
            .filter(|(source, owner)| !owners.contains_key(&(source.as_str(), owner.as_str())))
            .cloned()
            .collect()
    }
}
pub(in crate::common::atomic_policy) mod lifecycle_surface_runtime_assertions {
    use crate::common::rust_semantics::call_sites_with_owner;

    pub(in crate::common::atomic_policy) fn lazy_initialization_violations(
        syntax: &syn::File,
    ) -> Vec<String> {
        let forbidden = std::collections::BTreeSet::from([
            "get_or_init",
            "get_or_insert",
            "get_or_insert_with",
            "get_or_try_init",
            "or_default",
            "or_insert",
            "or_insert_with",
        ]);
        call_sites_with_owner(syntax, &forbidden)
            .into_iter()
            .map(|(owner, operation, function)| format!("{owner}::{function} calls {operation}"))
            .collect()
    }
}
