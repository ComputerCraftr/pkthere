use std::fs;
use std::path::Path;

pub fn parse_file(path: &Path) -> syn::File {
    let source =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    parse_source(&source, &path.display().to_string())
}

/// Parse in-memory Rust through the canonical semantic parser.
///
/// Repository policies obtain this text from [`crate::RustSemanticIndex`];
/// fixture callers may pass synthetic source directly.
#[must_use]
pub fn parse_source(source: &str, identity: &str) -> syn::File {
    syn::parse_file(source).unwrap_or_else(|error| panic!("parse {identity}: {error}"))
}

/// Return every item in a parsed file, including items declared in inline
/// modules. File-backed modules are represented by their own canonical source.
#[must_use]
pub fn nested_items(syntax: &syn::File) -> Vec<&syn::Item> {
    let mut output = Vec::new();
    let mut pending = syntax.items.iter().rev().collect::<Vec<_>>();
    while let Some(item) = pending.pop() {
        output.push(item);
        if let syn::Item::Mod(module) = item
            && let Some((_, nested)) = &module.content
        {
            pending.extend(nested.iter().rev());
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::parse_source;
    use crate::rust_semantics::{api_contract_facts, unused_api_parameter_sites};

    #[test]
    fn unused_parameter_discovery_reaches_renamed_deep_inline_modules() {
        let syntax = parse_source(
            r#"
                mod renamed_outer {
                    mod renamed_inner {
                        fn execute(_forgotten_authority: u64) {}
                        trait Contract { fn apply(_: u8); }
                        impl Contract for u8 { fn apply(_required_by_trait: u8) {} }
                    }
                }
            "#,
            "unused-parameter-deep-fixture",
        );
        let sites = unused_api_parameter_sites(&syntax);
        assert_eq!(sites.len(), 2);
        assert!(sites.iter().any(|site| site.function == "execute"));
        assert!(
            sites
                .iter()
                .any(|site| site.function == "apply" && site.parameter == "_")
        );
        assert!(
            !sites
                .iter()
                .any(|site| site.parameter == "_required_by_trait")
        );
    }

    #[test]
    fn api_contract_discovery_reaches_renamed_deep_inline_modules() {
        let syntax = parse_source(
            r#"
                mod renamed_outer {
                    mod renamed_inner {
                        type HiddenOutcome = Result<(u8, u16, u32), ()>;
                        fn execute() -> Option<(PermitV1, TokenV1, EvidenceV1)> {
                            if let Err(_hidden_resource) = Err::<(), _>(7_u8) {}
                            None
                        }
                    }
                }
            "#,
            "api-contract-deep-fixture",
        );
        let facts = api_contract_facts(&syntax);
        assert_eq!(facts.anonymous_outcomes.len(), 2);
        assert_eq!(facts.ignored_error_bindings.len(), 1);
    }
}
