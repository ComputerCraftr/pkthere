use std::collections::BTreeSet;
use syn::visit::Visit;

#[must_use]
pub fn impl_references_any_member(
    implementation: &syn::ItemImpl,
    members: &BTreeSet<String>,
) -> bool {
    struct Collector<'a> {
        members: &'a BTreeSet<String>,
        found: bool,
    }
    impl Visit<'_> for Collector<'_> {
        fn visit_member(&mut self, member: &syn::Member) {
            self.found |= matches!(member, syn::Member::Named(ident) if self.members.contains(&ident.to_string()));
            syn::visit::visit_member(self, member);
        }
    }
    let mut collector = Collector {
        members,
        found: false,
    };
    collector.visit_item_impl(implementation);
    collector.found
}

#[must_use]
pub fn type_contains_reference(ty: &syn::Type) -> bool {
    struct Collector(bool);
    impl Visit<'_> for Collector {
        fn visit_type_reference(&mut self, reference: &syn::TypeReference) {
            self.0 = true;
            syn::visit::visit_type_reference(self, reference);
        }
    }
    let mut collector = Collector(false);
    collector.visit_type(ty);
    collector.0
}

#[must_use]
pub fn type_references_lifetime(ty: &syn::Type, expected: &str) -> bool {
    struct Collector<'a> {
        expected: &'a str,
        found: bool,
    }
    impl Visit<'_> for Collector<'_> {
        fn visit_lifetime(&mut self, lifetime: &syn::Lifetime) {
            self.found |= lifetime.ident == self.expected;
            syn::visit::visit_lifetime(self, lifetime);
        }
    }
    let mut collector = Collector {
        expected,
        found: false,
    };
    collector.visit_type(ty);
    collector.found
}

/// Every projected reference must share the receiver's explicit borrow and an
/// authorization input. Other owned arguments may have independent lifetimes.
#[must_use]
pub fn projection_references_are_permit_bound(signature: &syn::Signature) -> bool {
    let Some(syn::FnArg::Receiver(receiver)) = signature.inputs.first() else {
        return false;
    };
    let syn::ReceiverKind::Reference(_, Some(permit), _) = &receiver.kind else {
        return false;
    };
    let authorized = signature.inputs.iter().skip(1).any(|input| {
        matches!(input, syn::FnArg::Typed(argument)
            if matches!(argument.ty.as_ref(), syn::Type::Reference(reference)
                if reference.lifetime.as_ref() == Some(permit)))
    });
    let syn::ReturnType::Type(_, output) = &signature.output else {
        return false;
    };
    struct References<'a> {
        permit: &'a syn::Lifetime,
        found: bool,
        all_bound: bool,
    }
    impl Visit<'_> for References<'_> {
        fn visit_type_reference(&mut self, reference: &syn::TypeReference) {
            self.found = true;
            self.all_bound &= reference.lifetime.as_ref() == Some(self.permit);
            syn::visit::visit_type_reference(self, reference);
        }
    }
    let mut references = References {
        permit,
        found: false,
        all_bound: true,
    };
    references.visit_type(output);
    authorized && references.found && references.all_bound
}

#[cfg(test)]
mod tests {
    use super::{
        impl_references_any_member, projection_references_are_permit_bound,
        type_contains_reference, type_references_lifetime,
    };
    use crate::rust_semantics::{nested_items, parse_source};
    use std::collections::BTreeSet;

    #[test]
    fn renamed_deep_shapes_are_discovered() {
        let syntax = parse_source(
            "mod deep { struct Owner { renamed_projection: u8 } impl Owner { fn project<'permit>(&'permit self) -> &'permit u8 { &self.renamed_projection } } }",
            "structural-shapes-fixture",
        );
        let implementation = nested_items(&syntax)
            .into_iter()
            .find_map(|item| match item {
                syn::Item::Impl(implementation) => Some(implementation),
                _ => None,
            })
            .expect("deep implementation");
        assert!(impl_references_any_member(
            implementation,
            &BTreeSet::from(["renamed_projection".to_owned()]),
        ));
        let function = implementation
            .items
            .iter()
            .find_map(|item| match item {
                syn::ImplItem::Fn(function) => Some(function),
                _ => None,
            })
            .expect("projection function");
        let syn::ReturnType::Type(_, output) = &function.sig.output else {
            panic!("projection return type")
        };
        assert!(type_contains_reference(output));
        assert!(type_references_lifetime(output, "permit"));
    }

    #[test]
    fn every_projection_reference_requires_the_exact_permit_lifetime() {
        let cases = [
            (
                "fn project<'p>(&'p self, access: &'p Access) -> Option<&'p Resource>",
                true,
            ),
            (
                "fn timed<'p, 's>(&'p self, access: &'p Access, slot: Slot<'s>) -> Result<(&'p Resource, Entered<'s>), Failure>",
                true,
            ),
            (
                "fn hidden<'p, 's>(&'p self, access: &'p Access) -> Option<(&'p Resource, &'s Resource)>",
                false,
            ),
            (
                "fn static_escape<'p>(&'p self, access: &'p Access) -> (&'p Resource, &'static Resource)",
                false,
            ),
            (
                "fn unrelated<'p, 's>(&'p self, access: &'s Access) -> &'p Resource",
                false,
            ),
            (
                "fn elided<'p>(&'p self, access: &'p Access) -> &Resource",
                false,
            ),
        ];
        for (source, expected) in cases {
            let signature = syn::parse_str(source).expect("projection signature");
            assert_eq!(
                projection_references_are_permit_bound(&signature),
                expected,
                "{source}"
            );
        }
    }
}
