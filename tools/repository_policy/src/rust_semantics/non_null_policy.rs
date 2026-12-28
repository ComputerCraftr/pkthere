use crate::rust_semantics::{
    attrs_are_test_context, nested_items, type_identifiers, type_references_ident,
};
use std::collections::BTreeSet;
use syn::visit::Visit;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonNullOwnershipFact {
    pub owner: String,
    pub target: String,
    pub target_defined: bool,
    pub target_has_reviewed_storage: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NonNullSurfaceFacts {
    pub occurrences: usize,
    pub owners: Vec<NonNullOwnershipFact>,
}

#[must_use]
pub fn non_null_surface_facts(syntax: &syn::File) -> NonNullSurfaceFacts {
    struct Surface {
        test_depth: usize,
        occurrences: usize,
    }
    impl<'ast> Visit<'ast> for Surface {
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            let test = attrs_are_test_context(&module.attrs);
            self.test_depth += usize::from(test);
            syn::visit::visit_item_mod(self, module);
            self.test_depth -= usize::from(test);
        }
        fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
            if !attrs_are_test_context(&implementation.attrs) {
                syn::visit::visit_item_impl(self, implementation);
            }
        }
        fn visit_path(&mut self, path: &'ast syn::Path) {
            if self.test_depth == 0 {
                self.occurrences += usize::from(
                    path.segments
                        .iter()
                        .any(|segment| segment.ident == "NonNull"),
                );
            }
            syn::visit::visit_path(self, path);
        }
    }
    let mut surface = Surface {
        test_depth: 0,
        occurrences: 0,
    };
    surface.visit_file(syntax);
    let owners = non_null_owner_pairs(syntax)
        .into_iter()
        .map(|(owner, target)| NonNullOwnershipFact {
            target_defined: nested_items(syntax).into_iter().any(
                |item| matches!(item, syn::Item::Struct(structure) if structure.ident == target),
            ),
            target_has_reviewed_storage: type_reaches_ident(syntax, &target, "UnsafeCell")
                || has_reviewed_owner_impl(syntax, &target),
            owner,
            target,
        })
        .collect();
    NonNullSurfaceFacts {
        occurrences: surface.occurrences,
        owners,
    }
}

fn non_null_owner_pairs(syntax: &syn::File) -> Vec<(String, String)> {
    let mut owners = Vec::new();
    for item in nested_items(syntax) {
        match item {
            syn::Item::Struct(structure) => owners.extend(
                structure
                    .fields
                    .iter()
                    .filter_map(non_null_target)
                    .map(|target| (structure.ident.to_string(), target)),
            ),
            syn::Item::Enum(enumeration) => {
                for variant in &enumeration.variants {
                    owners.extend(
                        variant
                            .fields
                            .iter()
                            .filter_map(non_null_target)
                            .map(|target| (enumeration.ident.to_string(), target)),
                    );
                }
            }
            _ => {}
        }
    }
    owners
}

fn non_null_target(field: &syn::Field) -> Option<String> {
    let syn::Type::Path(path) = &field.ty else {
        return None;
    };
    let segment = path
        .path
        .segments
        .iter()
        .find(|segment| segment.ident == "NonNull")?;
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };
    arguments.args.iter().find_map(|argument| match argument {
        syn::GenericArgument::Type(syn::Type::Path(target)) => target
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    })
}

fn type_reaches_ident(syntax: &syn::File, current: &str, expected: &str) -> bool {
    let mut pending = vec![current.to_owned()];
    let mut visited = BTreeSet::new();
    while let Some(candidate) = pending.pop() {
        if !visited.insert(candidate.clone()) {
            continue;
        }
        let Some(fields) = nested_items(syntax)
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Struct(structure) if structure.ident == candidate => {
                    Some(&structure.fields)
                }
                _ => None,
            })
        else {
            continue;
        };
        for field in fields {
            if type_references_ident(&field.ty, expected) {
                return true;
            }
            pending.extend(type_identifiers(&field.ty));
        }
    }
    false
}

fn has_reviewed_owner_impl(syntax: &syn::File, target: &str) -> bool {
    nested_items(syntax).into_iter().any(|item| {
        let syn::Item::Impl(implementation) = item else { return false };
        implementation.trait_.as_ref().is_some_and(|(trait_path, _)| trait_path.segments.last().is_some_and(|segment| segment.ident == "ReviewedSynchronizationOwnerV1"))
            && matches!(implementation.self_ty.as_ref(), syn::Type::Path(owner) if owner.path.segments.last().is_some_and(|segment| segment.ident == target))
    })
}

#[cfg(test)]
mod tests {
    use super::non_null_surface_facts;
    use crate::rust_semantics::parse_source;

    #[test]
    fn renamed_deep_enum_owner_is_discovered() {
        let syntax = parse_source(
            "mod outer { mod inner { struct Core { cell: UnsafeCell<u8> } enum Handle { Retained(NonNull<Core>) } } }",
            "non-null-fixture",
        );
        let facts = non_null_surface_facts(&syntax);
        assert_eq!(facts.owners.len(), 1);
        assert!(facts.owners[0].target_has_reviewed_storage);
    }
}
