use crate::RustSemanticIndex;
use crate::rust_semantics::{expression_identifiers, nested_items, semantic_classifications};
use std::collections::BTreeSet;
use syn::visit::Visit;

#[must_use]
pub fn authority_identity_violations(index: &RustSemanticIndex) -> Vec<String> {
    let identity_types = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .flat_map(|source| nested_items(source.syntax()))
        .filter_map(|item| {
            let syn::Item::Struct(structure) = item else {
                return None;
            };
            semantic_classifications(&structure.attrs)
                .contains("authority-instance-identity")
                .then(|| structure.ident.to_string())
        })
        .collect::<BTreeSet<_>>();
    let mut violations = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let mut collector = Collector {
            source: &source.relative().to_string_lossy(),
            identity_types: &identity_types,
            violations: Vec::new(),
        };
        collector.visit_file(source.syntax());
        violations.extend(collector.violations);
    }
    violations
}

#[must_use]
pub fn authority_identity_syntax_violations(source: &str, syntax: &syn::File) -> Vec<String> {
    let identity_types = nested_items(syntax)
        .into_iter()
        .filter_map(|item| {
            let syn::Item::Struct(structure) = item else {
                return None;
            };
            semantic_classifications(&structure.attrs)
                .contains("authority-instance-identity")
                .then(|| structure.ident.to_string())
        })
        .collect::<BTreeSet<_>>();
    let mut collector = Collector {
        source,
        identity_types: &identity_types,
        violations: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.violations
}

struct Collector<'a> {
    source: &'a str,
    identity_types: &'a BTreeSet<String>,
    violations: Vec<String>,
}

impl Visit<'_> for Collector<'_> {
    fn visit_expr_struct(&mut self, expression: &syn::ExprStruct) {
        if expression
            .path
            .segments
            .last()
            .is_some_and(|segment| self.identity_types.contains(&segment.ident.to_string()))
        {
            for field in &expression.fields {
                let identifiers = expression_identifiers(&field.expr);
                if identifiers.iter().any(|identifier| {
                    matches!(
                        identifier.as_str(),
                        "as_ptr"
                            | "addr"
                            | "addr_of"
                            | "expose_provenance"
                            | "as_raw_fd"
                            | "as_raw_socket"
                    )
                }) {
                    self.violations.push(format!(
                        "{} derives classified authority identity field {} from a pointer or raw descriptor",
                        self.source,
                        match &field.member {
                            syn::Member::Named(name) => name.to_string(),
                            syn::Member::Unnamed(index) => index.index.to_string(),
                        }
                    ));
                }
            }
        }
        syn::visit::visit_expr_struct(self, expression);
    }
}

#[cfg(test)]
mod tests {
    use super::{Collector, semantic_classifications};
    use crate::rust_semantics::parse_source;
    use std::collections::BTreeSet;
    use syn::visit::Visit;

    #[test]
    fn renamed_deep_identity_rejects_pointer_derivation() {
        let syntax = parse_source(
            r#"
            #[doc = "pkthere-semantic-classification|authority-instance-identity"]
            struct RenamedIdentityV82 { arbitrary: u64 }
            fn renamed(value: &u8) -> RenamedIdentityV82 {
                RenamedIdentityV82 { arbitrary: std::ptr::addr_of!(*value) as usize as u64 }
            }
            "#,
            "renamed identity fixture",
        );
        let attrs = match &syntax.items[0] {
            syn::Item::Struct(structure) => &structure.attrs,
            _ => panic!("fixture identity"),
        };
        let identities = semantic_classifications(attrs);
        let mut collector = Collector {
            source: "fixture.rs",
            identity_types: &BTreeSet::from(["RenamedIdentityV82".to_owned()]),
            violations: Vec::new(),
        };
        collector.visit_file(&syntax);
        assert!(identities.contains("authority-instance-identity"));
        assert_eq!(collector.violations.len(), 1);
    }
}
