use crate::common::rust_semantics::{
    LiteralPolicyKind, PhaseReceiverKind, call_argument_sequence, call_sequence, call_sites,
    call_sites_with_owner, calls, defines, explicit_discard_sites, expression_identifiers,
    function_names_with_prefix, literal_policy_sites, phase_contract_methods,
    qualified_call_sites_with_owner, raw_rust_source_semantic_scans,
    raw_rust_source_semantic_scans_with_readers, references_ident, source_text_reader_functions,
    strict_lint_suppression_sites, token_identifiers, type_identifiers, wildcard_import_sites,
};
use std::collections::BTreeSet;

#[test]
fn call_sites_ignore_comments_literals_and_other_methods() {
    let syntax = syn::parse_file(
        r#"
        fn owner(value: Token) {
            let _lookalike = "value.finish()";
            // value.finish();
            value.finish();
            Token::finish();
            value.unrelated();
        }
        "#,
    )
    .expect("parse fixture");
    let targets = BTreeSet::from(["finish"]);
    assert_eq!(
        call_sites(&syntax, &targets),
        BTreeSet::from([("finish".to_owned(), "owner".to_owned())])
    );
}

#[test]
fn qualified_call_sites_distinguish_associated_function_owners() {
    let syntax = syn::parse_file(
        r#"
        fn install() {
            Expected::new();
            Unrelated::new();
            let _decoy = "Expected::new()";
        }
        "#,
    )
    .expect("parse qualified-call fixture");
    assert_eq!(
        qualified_call_sites_with_owner(&syntax, "Expected", "new"),
        BTreeSet::from([("<free>".to_owned(), "install".to_owned())]),
    );
}

#[test]
fn call_sites_with_owner_distinguishes_identically_named_transaction_methods() {
    let syntax = syn::parse_file(
        r#"
        struct Closed;
        impl Closed {
            fn execute(self, state: &State) { state.finish(); }
        }
        struct Fragmented;
        impl Fragmented {
            fn execute(self, state: &State) { state.finish(); }
        }
        "#,
    )
    .expect("parse owner-aware call fixture");
    let targets = BTreeSet::from(["finish"]);
    assert_eq!(
        call_sites_with_owner(&syntax, &targets),
        BTreeSet::from([
            (
                "Closed".to_owned(),
                "finish".to_owned(),
                "execute".to_owned(),
            ),
            (
                "Fragmented".to_owned(),
                "finish".to_owned(),
                "execute".to_owned(),
            ),
        ])
    );
}

#[test]
fn call_sequence_preserves_ast_order_for_one_exact_owner() {
    let syntax = syn::parse_file(
        r#"
        struct Transaction;
        impl Transaction {
            fn execute(self, state: &State) {
                state.acquire();
                let _decoy = "state.complete()";
                state.publish();
                state.complete();
            }
        }
        "#,
    )
    .expect("parse call-order fixture");
    assert_eq!(
        call_sequence(
            &syntax,
            "Transaction",
            "execute",
            &BTreeSet::from(["acquire", "publish", "complete"]),
        ),
        ["acquire", "publish", "complete"],
    );
}

#[test]
fn call_argument_sequence_tracks_direct_identifiers_without_text_lookalikes() {
    let syntax = syn::parse_file(
        r#"
        fn finish() {
            let _decoy = "drop(authority);";
            drop(authority);
            drop(payload);
            drop(wrapper(payload));
        }
        "#,
    )
    .expect("parse call-argument fixture");
    assert_eq!(
        call_argument_sequence(&syntax, "<free>", "finish", "drop"),
        ["authority", "payload", "<expression>"],
    );
}

#[test]
fn fragmented_phase_api_policy_uses_function_ast_not_text() {
    let syntax = syn::parse_file(
        r#"
            // fn refresh_comment_decoy() {}
            const TEXT: &str = "fn refresh_literal_decoy() {}";
            struct Owner;
            impl Owner {
                fn refresh_actual_phase(&mut self) {}
                fn current_version(&self) -> u64 { 0 }
                fn ensure_transaction(&mut self) {}
            }
        "#,
    )
    .expect("parse fragmented phase API fixture");
    assert_eq!(
        function_names_with_prefix(&syntax, "refresh"),
        ["refresh_actual_phase"]
    );
    assert_eq!(
        function_names_with_prefix(&syntax, "current_version"),
        ["current_version"]
    );
}

#[test]
fn phase_contract_inventory_uses_receivers_drop_and_callable_ast() {
    let syntax = syn::parse_file(
        r#"
            struct Owner;
            impl Owner {
                pub(crate) fn consume(self) {}
                fn mutate(&mut self, callback: impl FnOnce()) { callback(); }
                fn inspect(&self, callback: fn()) { callback(); }
                fn shared_arc(self: &std::sync::Arc<Self>) {}
            }
            impl Drop for Owner { fn drop(&mut self) {} }
            const DECOY: &str = "impl Owner { fn hidden(&mut self) {} }";
        "#,
    )
    .expect("parse phase-contract fixture");
    let rows = phase_contract_methods("src/owner.rs", &syntax);
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|row| row.owner_has_drop));
    assert!(
        rows.iter()
            .any(|row| { row.method == "consume" && row.receiver == PhaseReceiverKind::Consuming })
    );
    assert!(rows.iter().any(|row| {
        row.method == "mutate"
            && row.receiver == PhaseReceiverKind::Mutable
            && row.has_callable_parameter
    }));
    assert!(rows.iter().any(|row| {
        row.method == "inspect"
            && row.receiver == PhaseReceiverKind::Shared
            && row.has_callable_parameter
    }));
    assert!(
        rows.iter()
            .any(|row| { row.method == "shared_arc" && row.receiver == PhaseReceiverKind::Shared })
    );
    assert!(rows.iter().all(|row| row.method != "hidden"));
}

#[test]
fn comments_and_literals_are_not_semantic_evidence() {
    let syntax = syn::parse_file(
        r#"
            // fn required() {}
            const TEXT: &str = "required(); ForbiddenType";
            fn actual() {}
        "#,
    )
    .expect("parse semantic fixture");
    assert!(!defines(&syntax, "required"));
    assert!(!calls(&syntax, &["required"]));
    assert!(!references_ident(&syntax, "ForbiddenType"));
    assert!(defines(&syntax, "actual"));
}

#[test]
fn consumed_parameter_match_is_not_erased_by_a_later_same_named_method() {
    let syntax = syn::parse_file(
        r#"
        struct First;
        struct Second;

        impl First {
            fn execute(self, transaction: String) {
                drop(transaction);
            }
        }

        impl Second {
            fn execute(&self, transaction: &str) {
                let _ = transaction;
            }
        }
        "#,
    )
    .expect("parse consumption fixture");

    assert!(super::rust_semantics::parameter_is_consumed(
        &syntax,
        "execute",
        "transaction",
        true,
    ));
}

#[test]
fn semantic_identifier_scans_ignore_literal_text_and_follow_nested_syntax() {
    let expression: syn::Expr =
        syn::parse_str(r#"actual.socket("backend Mutex")"#).expect("parse expression fixture");
    let expression_names = expression_identifiers(&expression);
    assert!(expression_names.contains("actual"));
    assert!(expression_names.contains("socket"));
    assert!(!expression_names.contains("backend"));
    assert!(!expression_names.contains("Mutex"));

    let ty: syn::Type = syn::parse_str("Option<Box<AtomicU64>>").expect("parse type fixture");
    let type_names = type_identifiers(&ty);
    assert!(type_names.contains("AtomicU64"));

    let tokens: proc_macro2::TokenStream = "generated!(Mutex, \"AtomicU64\")"
        .parse()
        .expect("parse token fixture");
    let token_names = token_identifiers(tokens);
    assert!(token_names.contains("Mutex"));
    assert!(!token_names.contains("AtomicU64"));
}

#[test]
fn rust_source_semantics_must_not_use_substring_scans() {
    let invalid = syn::parse_file(
        r#"
            fn audit(path: &Path) {
                let source = std::fs::read_to_string(path).unwrap();
                assert!(source.contains("required_call()"));
            }
        "#,
    )
    .expect("parse raw semantic scan fixture");
    assert_eq!(
        raw_rust_source_semantic_scans(&invalid),
        ["contains() on unparsed Rust source"]
    );

    let valid = syn::parse_file(
        r#"
            fn audit(path: &Path) {
                let source = std::fs::read_to_string(path).map_err(drop).ok().unwrap();
                let syntax = syn::parse_file(&source).unwrap();
                assert!(calls(&syntax, "required_call"));
                let decoy = "source.contains(\"required_call()\")";
                drop(decoy);
            }
        "#,
    )
    .expect("parse AST-backed semantic scan fixture");
    assert!(raw_rust_source_semantic_scans(&valid).is_empty());

    let unlisted_scanner = syn::parse_file(
        r#"
            fn audit(path: &Path) {
                let source = std::fs::read_to_string(path).unwrap();
                assert!(source.lines().next().is_some());
            }
        "#,
    )
    .expect("parse default-deny semantic scan fixture");
    assert_eq!(
        raw_rust_source_semantic_scans(&unlisted_scanner),
        ["lines() on unparsed Rust source"]
    );

    let lexical_shadow = syn::parse_file(
        r#"
            fn audit(path: &Path, parsed_source: CanonicalRustSource) {
                let source = std::fs::read_to_string(path).unwrap();
                let syntax = syn::parse_file(&source).unwrap();
                {
                    let source = parsed_source;
                    source.parse();
                }
                inspect(syntax);
            }
        "#,
    )
    .expect("parse lexical source-shadow fixture");
    assert!(raw_rust_source_semantic_scans(&lexical_shadow).is_empty());
}

#[test]
fn renamed_deep_lint_suppression_and_glob_import_are_structural() {
    let syntax = syn::parse_file(
        r#"
        mod renamed_outer_v93 {
            mod renamed_inner_v93 {
                #[expect(renamed_lint_v93)]
                use crate::renamed_domain_v93::*;
            }
        }
        "#,
    )
    .expect("parse renamed deep lint fixture");
    assert_eq!(strict_lint_suppression_sites(&syntax).len(), 1);
    assert_eq!(wildcard_import_sites(&syntax).len(), 1);
}

#[test]
fn renamed_deep_literal_protocols_are_parsed_structurally() {
    let source = [
        r#"
        mod renamed_outer_v94 {
            mod renamed_inner_v94 {
                const ENDPOINT: &str = "http://127."#,
        r#"23.45.67:9000/path";
                const WORKSPACE: &str = "/private/"#,
        r#"tmp/renamed-v94";
                const LOCALHOST: &str = "127.0.0.1";
            }
        }
        "#,
    ]
    .concat();
    let syntax = syn::parse_file(&source).expect("parse renamed deep literal fixture");
    let sites = literal_policy_sites(&syntax);
    assert_eq!(sites.len(), 2);
    assert!(
        sites
            .iter()
            .any(|site| site.kind == LiteralPolicyKind::LoopbackAlias)
    );
    assert!(
        sites
            .iter()
            .any(|site| site.kind == LiteralPolicyKind::HardcodedTemporaryRoot)
    );
}

#[test]
fn renamed_deep_explicit_discard_is_structurally_discovered() {
    let syntax = syn::parse_file(
        r#"
        mod renamed_outer_v98 {
            mod renamed_inner_v98 {
                fn consume_v98(result_v98: Result<(), ()>) {
                    let _ = result_v98;
                }
            }
        }
        "#,
    )
    .expect("parse renamed deep discard fixture");
    assert_eq!(explicit_discard_sites(&syntax).len(), 1);
}

#[test]
fn rust_source_semantic_scan_audit_follows_chains_and_borrowed_aliases() {
    let syntax = syn::parse_file(
        r#"
            fn chained(path: &Path) {
                assert!(std::fs::read_to_string(path).unwrap().contains("required_call()"));
            }

            fn aliased(path: &Path) {
                let source = std::fs::read_to_string(path).unwrap();
                let borrowed = &source;
                let forwarded: &str = borrowed.as_str();
                assert!(forwarded.find("required_call()").is_some());
            }
        "#,
    )
    .expect("parse chained raw-source fixture");
    assert_eq!(
        raw_rust_source_semantic_scans(&syntax),
        [
            "contains() on unparsed Rust source",
            "find() on unparsed Rust source",
        ]
    );
}

#[test]
fn rust_source_semantic_scan_follows_reader_helpers_but_stops_at_parsers() {
    let syntax = syn::parse_file(
        r#"
            fn read(path: &Path) -> String {
                std::fs::read_to_string(path).unwrap()
            }

            fn audit(path: &Path) {
                assert!(read(path).starts_with("fn required_call"));
                let syntax = syn::parse_file(&read(path)).unwrap();
                assert!(syntax.items.iter().any(|item| matches!(item, syn::Item::Fn(_))));
            }
        "#,
    )
    .expect("parse helper-reader fixture");
    assert_eq!(
        raw_rust_source_semantic_scans(&syntax),
        ["starts_with() on unparsed Rust source"]
    );
}

#[test]
fn rust_source_semantic_scan_follows_cross_module_reader_helpers() {
    let reader = syn::parse_file(
        r#"fn read(path: &Path) -> String { std::fs::read_to_string(path).unwrap() }"#,
    )
    .expect("parse source-reader module");
    let consumer = syn::parse_file(
        r#"fn audit(path: &Path) { assert!(super::read(path).contains("required")); }"#,
    )
    .expect("parse source-reader consumer");
    let readers = source_text_reader_functions(&reader, &std::collections::BTreeSet::new());
    assert_eq!(
        raw_rust_source_semantic_scans_with_readers(&consumer, &readers),
        ["contains() on unparsed Rust source"]
    );
}

#[test]
fn rust_source_semantic_scan_rejects_renamed_regex_adapter_arguments() {
    let syntax = syn::parse_file(
        r#"
            fn renamed_policy_v92(path: &Path, matcher: RenamedMatcherV92) {
                let candidate_source_v92 = std::fs::read_to_string(path).unwrap();
                assert!(matcher.is_match(&candidate_source_v92));
            }
        "#,
    )
    .expect("parse renamed regex semantic scanner fixture");
    assert_eq!(
        raw_rust_source_semantic_scans(&syntax),
        ["is_match() receives unparsed Rust source"]
    );
}
