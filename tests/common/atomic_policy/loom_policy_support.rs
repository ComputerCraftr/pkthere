#[cfg(test)]
mod tests {
    use pkthere_repository_policy::{
        LoomCallPattern, has_forbidden_loom_model_name, loom_syntax_facts, syntax_defines_symbol,
    };

    #[test]
    fn loom_detection_ignores_comments_literals_and_decorative_names() {
        let syntax = syn::parse_file(
            r#"fn evidence() { let _text = "loom::model Core::new should_panic"; }"#,
        )
        .expect("parse literal fixture");
        assert!(!loom_syntax_facts(&syntax).loom_reference);
        assert!(!syntax_defines_symbol(&syntax, "Core"));
        assert!(!has_forbidden_loom_model_name(&syntax));
    }

    #[test]
    fn associated_call_detection_requires_an_ast_call() {
        let decorative = syn::parse_file(r#"struct Core; fn evidence() { let _ = "Core::new"; }"#)
            .expect("parse decorative fixture");
        assert!(!loom_syntax_facts(&decorative).calls(LoomCallPattern::associated("Core", "new")));
        let called = syn::parse_file(r#"fn production() { Core::new(); }"#)
            .expect("parse production call fixture");
        assert!(loom_syntax_facts(&called).calls(LoomCallPattern::associated("Core", "new")));
    }

    #[test]
    fn renamed_deep_model_name_cannot_escape_the_tool_query() {
        let syntax = syn::parse_file(
            r#"
            mod sibling_v17 {
                mod deep_v29 {
                    fn model_only_renamed_v83() { loom::model(|| {}); }
                }
            }
            "#,
        )
        .expect("parse deep renamed model fixture");
        assert!(loom_syntax_facts(&syntax).loom_reference);
        assert!(has_forbidden_loom_model_name(&syntax));
    }
}
