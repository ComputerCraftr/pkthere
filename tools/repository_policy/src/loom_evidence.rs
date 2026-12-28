use crate::function_logic::{FunctionRecord, collect_function_records, qualified_function_name};
use crate::inventory::{CargoTargetIdentity, RustSource};
use crate::rust_semantics::has_attribute;
use syn::parse::Parser as _;
use syn::punctuated::Punctuated;
use syn::visit::Visit;

fn test_records(syntax: &syn::File) -> Vec<FunctionRecord> {
    collect_function_records("", syntax, false)
        .into_iter()
        .filter(|function| has_attribute(&function.attributes, "test"))
        .collect()
}

pub(crate) fn local_identity(function: &FunctionRecord) -> String {
    qualified_function_name(function)
        .trim_start_matches("::")
        .to_owned()
}

pub(crate) fn target_test_identity(
    source: &RustSource,
    target: &CargoTargetIdentity,
    local: &str,
) -> Option<String> {
    let identities = source
        .module_contexts()
        .iter()
        .filter(|context| &context.target == target)
        .map(|context| {
            if context.module.is_empty() {
                local.to_owned()
            } else {
                format!("{}::{local}", context.module.join("::"))
            }
        })
        .collect::<std::collections::BTreeSet<_>>();
    (identities.len() == 1)
        .then(|| identities.into_iter().next())
        .flatten()
}

#[must_use]
pub fn loom_test_names(syntax: &syn::File) -> Vec<String> {
    test_records(syntax)
        .into_iter()
        .map(|function| local_identity(&function))
        .collect()
}

#[must_use]
pub fn loom_candidate_test_names(syntax: &syn::File) -> Vec<String> {
    test_records(syntax)
        .into_iter()
        .filter(function_selects_loom)
        .map(|function| local_identity(&function))
        .collect()
}

pub(crate) fn function_selects_loom(function: &FunctionRecord) -> bool {
    let mut visitor = LoomPathVisitor { found: false };
    visitor.visit_block(&function.syntax);
    function
        .context_attributes
        .iter()
        .any(attribute_selects_loom)
        || visitor.found
}

pub(crate) fn function_selects_loom_in_source(
    source: &RustSource,
    function: &FunctionRecord,
) -> bool {
    function_selects_loom(function)
        || source
            .module_contexts()
            .iter()
            .any(|context| context.attributes.iter().any(attribute_selects_loom))
}

pub(crate) fn loom_source_candidate_test_names(source: &RustSource) -> Vec<String> {
    test_records(source.syntax())
        .into_iter()
        .filter(|function| function_selects_loom_in_source(source, function))
        .map(|function| local_identity(&function))
        .collect()
}

#[must_use]
pub fn loom_test_failure_identity(syntax: &syn::File, test: &str) -> Option<String> {
    let records = test_records(syntax);
    let matches = records
        .iter()
        .filter(|function| local_identity(function) == test)
        .collect::<Vec<_>>();
    let [function] = matches.as_slice() else {
        return None;
    };
    function_failure_identity(function)
}

pub(crate) fn function_failure_identity(function: &FunctionRecord) -> Option<String> {
    function.attributes.iter().find_map(|attribute| {
        if !attribute.path().is_ident("should_panic") {
            return None;
        }
        let mut expected = None;
        attribute
            .parse_nested_meta(|meta| {
                if meta.path.is_ident("expected") {
                    expected = Some(meta.value()?.parse::<syn::LitStr>()?.value());
                }
                Ok(())
            })
            .ok()?;
        expected
    })
}

pub(crate) fn function_expects_failure(function: &FunctionRecord) -> bool {
    has_attribute(&function.attributes, "should_panic")
}

fn attribute_selects_loom(attribute: &syn::Attribute) -> bool {
    if !attribute.path().is_ident("cfg") && !attribute.path().is_ident("cfg_attr") {
        return false;
    }
    let mut pending = vec![(attribute.meta.clone(), false)];
    while let Some((meta, negated)) = pending.pop() {
        match meta {
            syn::Meta::Path(path) if path.is_ident("loom") && !negated => return true,
            syn::Meta::List(list) => {
                let child_negated = negated ^ list.path.is_ident("not");
                if let Ok(nested) = Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
                    .parse2(list.tokens.clone())
                {
                    pending.extend(nested.into_iter().map(|meta| (meta, child_negated)));
                }
            }
            syn::Meta::NameValue(value) => {
                if !negated
                    && matches!(&value.value, syn::Expr::Path(path) if path.path.is_ident("loom"))
                {
                    return true;
                }
            }
            syn::Meta::Path(_) => {}
        }
    }
    false
}

struct LoomPathVisitor {
    found: bool,
}

impl<'ast> Visit<'ast> for LoomPathVisitor {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.found |= path.segments.len() > 1
            && path
                .segments
                .first()
                .is_some_and(|segment| segment.ident == "loom");
        syn::visit::visit_path(self, path);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        function_expects_failure, loom_candidate_test_names, loom_test_failure_identity,
        loom_test_names, test_records,
    };

    #[test]
    fn exact_failure_requires_a_test_attribute_and_literal_failure_identity() {
        let literal = syn::parse_file(r#"#[test] fn weakened() { let _ = "should_panic"; }"#)
            .expect("literal fixture parses");
        assert!(loom_test_failure_identity(&literal, "weakened").is_none());
        let attributed = syn::parse_file(
            r#"#[test] #[should_panic(expected = "exact bad state")] fn weakened() { panic!() }"#,
        )
        .expect("attributed fixture parses");
        assert_eq!(
            loom_test_failure_identity(&attributed, "weakened").as_deref(),
            Some("exact bad state")
        );
        let bare = syn::parse_file(r#"#[test] #[should_panic] fn weakened() { panic!() }"#)
            .expect("unqualified panic fixture parses");
        assert!(loom_test_failure_identity(&bare, "weakened").is_none());
        assert!(function_expects_failure(&test_records(&bare)[0]));
        let not_test =
            syn::parse_file(r#"#[should_panic(expected = "not executable")] fn weakened() {}"#)
                .expect("non-test failure fixture parses");
        assert!(loom_test_failure_identity(&not_test, "weakened").is_none());
    }

    #[test]
    fn renamed_deep_nested_and_colliding_tests_are_exhaustive() {
        let syntax = syn::parse_file(
            r#"
            mod one { #[test] fn renamed() { loom::model(|| {}); } }
            mod two { #[test] #[should_panic(expected = "exact failure")] fn renamed() {} }
            #[cfg(loom)] mod deeply { mod nested { #[test] fn neutral_v91() {} } }
            "#,
        )
        .expect("fixture parses");
        assert_eq!(
            loom_test_names(&syntax),
            [
                "one::renamed",
                "two::renamed",
                "deeply::nested::neutral_v91"
            ]
        );
        assert_eq!(
            loom_candidate_test_names(&syntax),
            ["one::renamed", "deeply::nested::neutral_v91"]
        );
        assert_eq!(
            loom_test_failure_identity(&syntax, "renamed"),
            None,
            "colliding bare selectors cannot borrow another test's failure identity"
        );
        assert_eq!(
            loom_test_failure_identity(&syntax, "two::renamed").as_deref(),
            Some("exact failure")
        );
        assert_eq!(loom_test_failure_identity(&syntax, "one::renamed"), None);
    }

    #[test]
    fn reversed_sibling_order_cannot_lend_failure_or_loom_selection() {
        let syntax = syn::parse_file(
            r#"
            mod first_v91 { mod deep_v72 {
                #[test] #[should_panic(expected = "different failed invariant")]
                fn neutral_v63() { loom::model(|| {}); }
            } }
            mod next_v82 { mod deep_v72 {
                #[test] fn neutral_v63() {}
            } }
        "#,
        )
        .expect("renamed reversed fixture parses");
        assert_eq!(loom_test_failure_identity(&syntax, "neutral_v63"), None);
        assert_eq!(
            loom_test_failure_identity(&syntax, "next_v82::deep_v72::neutral_v63"),
            None
        );
        assert_eq!(
            loom_test_failure_identity(&syntax, "first_v91::deep_v72::neutral_v63").as_deref(),
            Some("different failed invariant")
        );
        assert_eq!(
            loom_candidate_test_names(&syntax),
            ["first_v91::deep_v72::neutral_v63"]
        );
        let local = syn::parse_file(
            "#[test] fn local_v73() { let loom = resource(); loom.source = None; loom.clone(); }",
        )
        .expect("local identifier fixture parses");
        assert!(loom_candidate_test_names(&local).is_empty());
    }

    #[test]
    fn duplicate_qualified_cfg_definitions_cannot_lend_failure_evidence() {
        let syntax = syn::parse_file(
            r#"
            mod nested_v93 {
                #[cfg(loom)] #[test] #[should_panic(expected = "one invariant")]
                fn repeated_v61() {}
                #[cfg(not(loom))] #[test] fn repeated_v61() {}
            }
        "#,
        )
        .expect("cfg-overlapping identity fixture parses");
        assert_eq!(
            loom_test_failure_identity(&syntax, "nested_v93::repeated_v61"),
            None
        );
    }
}
