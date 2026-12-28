use super::AllocationBindings;
use crate::function_logic::{CanonicalFunctionInput, collect_function_records_in_module};
use std::collections::BTreeMap;

fn fixture(body: &str) -> CanonicalFunctionInput {
    let source = format!(
        r#"
        mod arbitrary {{ mod nested {{
            #[doc = "pkthere-allocation-provider|allocation-count|closure-argument-0"]
            pub fn observe_heap<T>(operation: impl FnOnce() -> T) -> (T, usize) {{ (operation(), 0) }}
        }}
        }}
        mod actual {{
            pub struct Owner;
            impl Owner {{
                pub fn mint() -> Self {{ Self }}
                #[doc = "pkthere-allocation-owner|actual-invoke|hot"]
                pub fn execute(self) {{}}
            }}
            impl Drop for Owner {{
                #[doc = "pkthere-allocation-owner|actual-drop|drop"]
                fn drop(&mut self) {{}}
            }}
        }}
        mod decoy {{ pub struct Owner; impl Owner {{ pub fn execute(self) {{}} }} }}
        mod deep {{ mod renamed {{
            use crate::arbitrary::nested::observe_heap as raw_measure;
            pub enum Scenario {{ Measure, Skip }}
            fn measured<T>(operation: impl FnOnce() -> T) -> (T, usize) {{
                let (value, count) = raw_measure(operation);
                assert_eq!(count, 0);
                (value, count)
            }}
            use crate::actual::Owner as Active;
            {body}
        }} }}
    "#
    );
    let syntax = syn::parse_file(&source).expect("allocation binding fixture parses");
    CanonicalFunctionInput {
        functions: collect_function_records_in_module(
            "odd/location.rs",
            &syntax,
            false,
            "target0".into(),
        ),
        modules: vec![("target0".into(), syntax)],
        types: BTreeMap::from([
            ("target0::actual::Owner".into(), 1),
            ("target0::decoy::Owner".into(), 1),
            ("target0::deep::renamed::Scenario".into(), 1),
        ]),
        enum_variants: BTreeMap::from([(
            "target0::deep::renamed::Scenario".into(),
            ["Measure".into(), "Skip".into()].into_iter().collect(),
        )]),
        standard_library_targets: ["target0".into()].into(),
    }
}

fn binds(body: &str, binding: &str) -> bool {
    let input = fixture(body);
    let resolver = AllocationBindings::new(&input);
    let test = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    resolver.binds(
        &resolver.measure(test),
        test,
        &format!("actual-{binding}"),
        binding,
    )
}

#[test]
fn unsupported_deep_destructuring_cannot_reuse_shadowed_owner_or_count_credit() {
    for body in [
        "#[test] fn proof() { let owner = Active; let (owner, ..) = (crate::decoy::Owner, 1, 2); measured(|| owner.execute()); }",
        "#[test] fn proof() { let owner = Active; let [owner] = [crate::decoy::Owner]; measured(|| owner.execute()); }",
        "struct Envelope { inner: crate::decoy::Owner } #[test] fn proof() { let owner = Active; let Envelope { inner: owner } = Envelope { inner: crate::decoy::Owner }; measured(|| owner.execute()); }",
        "#[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); let [count] = [1]; assert_eq!(count, 0); }",
        "#[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); let (count, ..) = (1, 2, 3); assert_eq!(count, 0); }",
    ] {
        assert!(!binds(body, "invoke"), "{body}");
    }
    assert!(binds(
        "#[test] fn proof() { let (unused, (owner,)) = (1, (Active,)); measured(|| owner.execute()); }",
        "invoke",
    ));
    for pattern in ["ref owner", "ref mut owner", "owner @ _"] {
        for binding in ["invoke", "drop"] {
            let operation = if binding == "drop" {
                "drop(owner)"
            } else {
                "owner.execute()"
            };
            let body = format!(
                "#[test] fn proof() {{ let {pattern} = Active; measured(|| {operation}); }}"
            );
            assert!(!binds(&body, binding), "{body}");
        }
    }
}

#[test]
fn exact_renamed_owner_is_measured_through_a_shared_helper() {
    assert!(binds(
        "fn shared(owner: Active) { measured(|| owner.execute()); } #[test] fn proof() { shared(Active); }",
        "invoke"
    ));
    assert!(binds(
        "fn shared(owner: Active) { measured(|| drop(owner)); } #[test] fn proof() { shared(Active); }",
        "drop"
    ));
}

#[test]
fn self_returning_constructor_binds_only_its_canonical_owner() {
    assert!(binds(
        "#[test] fn proof() { let owner = Active::mint(); measured(|| drop(owner)); }",
        "drop"
    ));
    assert!(!binds(
        "impl crate::decoy::Owner { fn mint() -> Self { Self } } #[test] fn proof() { let owner = crate::decoy::Owner::mint(); measured(|| drop(owner)); }",
        "drop"
    ));
    assert!(!binds(
        "fn mint() -> Self { Self } #[test] fn proof() { let owner = mint(); measured(|| drop(owner)); }",
        "drop"
    ));
    let mut input =
        fixture("#[test] fn proof() { let owner = Active::mint(); measured(|| drop(owner)); }");
    input.types.insert("target0::actual::Owner".into(), 2);
    let binding = AllocationBindings::new(&input);
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    assert!(!binding.binds(&binding.measure(proof), proof, "actual-drop", "drop"));
}

#[test]
fn typed_callback_is_counted_only_after_exact_scoped_worker_join() {
    let prefix = "fn harness<F: FnOnce(Active) + Send>(callback: F) { std::thread::scope(|scope| {";
    let suffix =
        "}); } #[test] fn proof() { harness(|owner| { let _ = measured(|| owner.execute()); }); }";
    assert!(binds(
        &format!(
            "{prefix} let worker = scope.spawn(|| callback(Active)); worker.join().unwrap(); {suffix}"
        ),
        "invoke"
    ));
    assert!(!binds(
        &format!("{prefix} let _worker = scope.spawn(|| callback(Active)); {suffix}"),
        "invoke"
    ));
    assert!(!binds(
        &format!(
            "{prefix} let worker = scope.spawn(|| callback(Active)); let _ = worker.join(); {suffix}"
        ),
        "invoke"
    ));
    assert!(!binds(
        &format!("{prefix} let worker = scope.spawn(|| {{}}); worker.join().unwrap(); {suffix}"),
        "invoke"
    ));
    let wrong = format!("{prefix} let worker = scope.spawn(|| callback(crate::decoy::Owner)); worker.join().unwrap(); {suffix}").replace("FnOnce(Active)", "FnOnce(crate::decoy::Owner)");
    assert!(!binds(&wrong, "invoke"));
    assert!(!binds(
        &format!(
            "{prefix} let worker = scope.spawn(|| callback(Active)); if false {{ worker.join().unwrap(); }} {suffix}"
        ),
        "invoke"
    ));
}

#[test]
fn parameterized_closure_does_not_gain_owner_from_unrelated_argument() {
    assert!(binds(
        "#[test] fn proof() { let callback = |owner| measured(|| owner.execute()); callback(Active); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] fn proof() { let callback = |owner| measured(|| owner.execute()); callback(crate::decoy::Owner); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] fn proof() { let callback = |owner| measured(|| owner.execute()); }",
        "invoke"
    ));
}

#[test]
fn exact_helper_runs_inside_measurement_not_just_in_test_reachability() {
    assert!(binds(
        "fn shared(owner: Active) { owner.execute(); } #[test] fn proof() { measured(|| shared(Active)); }",
        "invoke"
    ));
    assert!(!binds(
        "fn shared(owner: Active) { owner.execute(); } #[test] fn proof() { shared(Active); measured(|| {}); }",
        "invoke"
    ));
}

#[test]
fn finite_enum_iteration_selects_exact_equality_branches_before_measurement() {
    assert!(binds(
        "#[test] fn proof() { for scenario in [Scenario::Measure, Scenario::Skip] { let owner = Active; if scenario == Scenario::Measure { assert!(true); } else { assert!(true); } let (_, count) = raw_measure(|| drop(owner)); assert_eq!(count, 0); } }",
        "drop"
    ));
}

#[test]
fn exact_enum_variant_selects_only_its_measured_helper_arm() {
    assert!(binds(
        "enum Scenario { Measure, Skip }
         fn helper(scenario: Scenario) { match scenario { Scenario::Measure => measured(|| drop(Active)), Scenario::Skip => {} } }
         #[test] fn proof() { helper(Scenario::Measure); }",
        "drop"
    ));
    assert!(!binds(
        "enum Scenario { Measure, Skip }
         fn helper(scenario: Scenario) { match scenario { Scenario::Measure => measured(|| drop(Active)), Scenario::Skip => {} } }
         #[test] fn proof() { helper(Scenario::Skip); }",
        "drop"
    ));
}

#[test]
fn duplicate_nominal_enum_identity_cannot_select_a_measured_arm() {
    let mut input = fixture(
        "enum Scenario { Measure, Skip }
         fn helper(scenario: Scenario) { match scenario { Scenario::Measure => measured(|| drop(Active)), Scenario::Skip => {} } }
         #[test] fn proof() { helper(Scenario::Measure); }",
    );
    input
        .types
        .insert("target0::deep::renamed::Scenario".into(), 2);
    let resolver = AllocationBindings::new(&input);
    let test = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .expect("proof fixture exists");
    assert!(!resolver.binds(&resolver.measure(test), test, "actual-drop", "drop"));
}

#[test]
fn constructor_and_owner_mentions_cannot_donate_drop_credit() {
    for body in [
        "let mention: Option<Active> = None; measured(|| drop(17));",
        "let owner = Active; measured(|| drop(&owner));",
        "let owner = crate::decoy::Owner; measured(|| drop(owner));",
        "measured(|| Active::mint().execute());",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "drop"),
            "{body}"
        );
    }
}

#[test]
fn exact_factory_return_binds_drop_and_method_receiver() {
    assert!(binds(
        "#[test] fn proof() { let owner = Active::mint(); measured(|| drop(owner)); }",
        "drop"
    ));
    assert!(binds(
        "#[test] fn proof() { let owner = Active::mint(); measured(|| owner.execute()); }",
        "invoke"
    ));
}

#[test]
fn unrelated_same_named_method_and_qualified_function_are_rejected() {
    assert!(!binds(
        "#[test] fn proof() { measured(|| crate::decoy::Owner.execute()); }",
        "invoke"
    ));
    assert!(!binds(
        "mod other { pub fn shared() {} } fn shared() { Active.execute(); } #[test] fn proof() { measured(|| other::shared()); }",
        "invoke"
    ));
}

#[test]
fn dormant_closures_helpers_branches_and_post_return_code_do_not_count() {
    for body in [
        "let dormant = || measured(|| Active.execute());",
        "measured(|| { let dormant = || Active.execute(); });",
        "fn dormant() { crate::actual::Owner.execute(); } measured(|| {});",
        "if false { measured(|| Active.execute()); }",
        "if true { return; } measured(|| Active.execute());",
        "measured(|| { return; Active.execute(); });",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn called_closure_and_callback_helper_preserve_the_exact_measurement_scope() {
    assert!(binds(
        "#[test] fn proof() { let action = || Active.execute(); measured(|| action()); }",
        "invoke"
    ));
    assert!(binds(
        "fn shared(action: impl FnOnce()) { measured(|| action()); } #[test] fn proof() { shared(|| Active.execute()); }",
        "invoke"
    ));
    assert!(!binds(
        "fn defer(action: impl FnOnce()) {} #[test] fn proof() { measured(|| defer(|| Active.execute())); }",
        "invoke"
    ));
}

#[test]
fn nested_shadow_function_and_counter_decoy_do_not_impersonate_bindings() {
    assert!(!binds(
        "fn work() { Active.execute(); } #[test] fn proof() { fn work() {} measured(|| work()); }",
        "invoke"
    ));
    assert!(!binds(
        "fn count_allocations<F>(_: F) {} #[test] fn proof() { count_allocations(|| Active.execute()); }",
        "invoke"
    ));
}

#[test]
fn local_import_and_qualified_lexical_shadow_cannot_donate_credit() {
    for body in [
        "use crate::decoy::Owner as Active; measured(|| Active.execute());",
        "mod Active { pub fn mint() -> crate::decoy::Owner { crate::decoy::Owner } } measured(|| drop(Active::mint()));",
        "use crate::decoy::*; measured(|| Owner.execute());",
    ] {
        assert!(!binds(
            &format!("#[test] fn proof() {{ {body} }}"),
            "invoke"
        ));
        assert!(!binds(&format!("#[test] fn proof() {{ {body} }}"), "drop"));
    }
}

#[test]
fn provider_and_owner_ambiguity_fail_closed() {
    let mut input = fixture("#[test] fn proof() { measured(|| Active.execute()); }");
    let provider = input
        .functions
        .iter()
        .find(|function| function.name == "observe_heap")
        .unwrap()
        .clone();
    input.functions.push(provider);
    let bindings = AllocationBindings::new(&input);
    assert!(
        bindings
            .provider_errors()
            .iter()
            .any(|error| error.contains("ambiguous"))
    );
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    assert!(bindings.measure(proof).counters.is_empty());

    let mut input = fixture("#[test] fn proof() { measured(|| drop(Active)); }");
    input.types.insert("target0::actual::Owner".into(), 2);
    let bindings = AllocationBindings::new(&input);
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    assert!(!bindings.binds(&bindings.measure(proof), proof, "actual-drop", "drop"));
}

#[test]
fn external_module_context_not_physical_path_binds_shared_measurement() {
    let mut input =
        fixture("#[test] fn proof() { crate::elsewhere::shared(crate::actual::Owner); }");
    let syntax = syn::parse_file(
        r#"
        use crate::arbitrary::nested::observe_heap as sample;
        use crate::actual::Owner as Renamed;
        pub fn shared(owner: Renamed) { let (_, count) = sample(|| owner.execute()); assert_eq!(count, 0); }
    "#,
    )
    .unwrap();
    input.functions.extend(collect_function_records_in_module(
        "physical/deep/unrelated_filename.rs",
        &syntax,
        false,
        "target0::elsewhere".into(),
    ));
    input.modules.push(("target0::elsewhere".into(), syntax));
    let binding = AllocationBindings::new(&input);
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    assert!(binding.binds(&binding.measure(proof), proof, "actual-invoke", "invoke"));
}

#[test]
fn allocation_zero_assertion_follows_exact_count_alias_and_tuple_origin() {
    for body in [
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!((3, (count, 7)), (3, (0, 7)));",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0);",
        "let observed = raw_measure(|| Active.execute()); let count = observed.1; let alias = count; assert_eq!(0usize, alias);",
        "let (_, count): ((), usize) = raw_measure(|| Active.execute()); assert!(count == 0);",
        "let (_, count) = raw_measure(|| Active.execute()); if true { assert_eq!(count, 0); }",
    ] {
        assert!(
            binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn allocation_ignored_unrelated_nonzero_or_other_measurement_count_is_not_proof() {
    for body in [
        "let (_, count) = raw_measure(|| Active.execute()); assert_ne!((count, 0), (0, 1));",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!((0, count), (0, 1));",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!((3, count), (4, 0));",
        "raw_measure(|| Active.execute());",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!(0, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 1);",
        "let (_, count) = raw_measure(|| Active.execute()); assert!(count > 0);",
        "let (_, count) = raw_measure(|| Active.execute()); let (_, unrelated) = raw_measure(|| {}); assert_eq!(unrelated, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); let count = 0; assert_eq!(count, 0);",
        "let (_, mut count) = raw_measure(|| Active.execute()); count = 0; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); let (_, other) = (count, 0); assert_eq!(other, 0);",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn allocation_zero_assertion_must_execute_in_actual_helper_or_closure() {
    for setup in [
        "fn setup() -> Active { opaque_production_macro!(); Active }",
        "fn setup() -> Active { while unknown() { work(); } Active }",
        "fn setup() -> Active { loop { if unknown() { break; } } Active }",
        "fn setup() -> Active { match unknown() { _ => work() } Active }",
    ] {
        assert!(
            binds(
                &format!(
                    "{setup} #[test] fn proof() {{ let owner = setup(); let (_, count) = raw_measure(|| owner.execute()); assert_eq!(count, 0); }}"
                ),
                "invoke"
            ),
            "{setup}"
        );
    }
    assert!(binds(
        "fn setup() { if unknown() { return; } } #[test] fn proof() { setup(); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(binds(
        "fn check(value: usize) { assert_eq!(value, 0); } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); check(count); }",
        "invoke"
    ));
    assert!(binds(
        "fn transfer() -> ((), usize) { raw_measure(|| Active.execute()) } #[test] fn proof() { let result = transfer(); assert_eq!(result.1, 0); }",
        "invoke"
    ));
    assert!(binds(
        "#[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); let check = || assert_eq!(count, 0); check(); }",
        "invoke"
    ));
    for body in [
        "let (_, count) = raw_measure(|| Active.execute()); let check = || assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); if false { assert_eq!(count, 0); }",
        "let (_, count) = raw_measure(|| Active.execute()); if unknown() { assert_eq!(count, 0); }",
        "let (_, count) = raw_measure(|| Active.execute()); if unknown() { return; } assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); return; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); panic!(); assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); loop {} assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); while true {} assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); debug_assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, { opaque!(); 0 });",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
    assert!(!binds(
        "fn check(value: usize) { if false { assert_eq!(value, 0); } } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); check(count); }",
        "invoke"
    ));
    assert!(!binds(
        "fn stop() { panic!(); } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); stop(); assert_eq!(count, 0); }",
        "invoke"
    ));
}

#[test]
fn allocation_zero_assertion_rejects_shadowed_macros_and_expected_panic() {
    assert!(binds(
        "#[macro_use] mod renamed { #[macro_use] mod deeper { macro_rules! unrelated { () => {} } } } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "#[macro_use] mod renamed { #[macro_use] mod deeper { macro_rules! assert_eq { ($($tokens:tt)*) => {} } } } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "fn stop() { loop {} } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); stop(); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "fn check(count: usize) { opaque!(); assert_eq!(count, 0); } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); check(count); }",
        "invoke"
    ));
    assert!(!binds(
        "fn check(count: usize) { while unknown() { assert_eq!(count, 0); } } #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); check(count); }",
        "invoke"
    ));
    for prefix in [
        "macro_rules! assert_eq { ($($tokens:tt)*) => {} }",
        "mod fake { pub use std::println as assert_eq; } use fake::assert_eq;",
        "mod fake { pub use std::println as assert_eq; } use fake::*;",
        "use external::opaque::*;",
    ] {
        assert!(!binds(
            &format!(
                "{prefix} #[test] fn proof() {{ let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }}"
            ),
            "invoke"
        ));
    }
    assert!(!binds(
        "#[test] fn proof() { macro_rules! assert_eq { ($($tokens:tt)*) => {} } let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] #[should_panic] fn proof() { let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(binds(
        "use std::assert_eq as exact_zero; #[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); exact_zero!(count, 0); }",
        "invoke"
    ));
}

#[test]
fn allocation_zero_assertion_preserves_nested_and_joined_counter_scope() {
    assert!(binds(
        "#[test] fn proof() { let (result, _) = raw_measure(|| raw_measure(|| Active.execute())); assert_eq!(result.1, 0); }",
        "invoke"
    ));
    assert!(binds(
        "#[test] fn proof() { let (_, count) = raw_measure(|| raw_measure(|| Active.execute())); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(binds(
        "#[test] fn proof() { let result = std::thread::spawn(|| raw_measure(|| Active.execute())).join().unwrap(); assert_eq!(result.1, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] fn proof() { let (_, parent) = raw_measure(|| std::thread::spawn(|| raw_measure(|| Active.execute())).join().unwrap()); assert_eq!(parent, 0); }",
        "invoke"
    ));
}

#[test]
fn allocation_standard_nonzero_assertion_preserves_but_does_not_prove_zero_scope() {
    assert!(binds(
        "#[test] fn proof() { assert_ne!(unknown(), 0); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(binds(
        "use std::assert_ne as different; #[test] fn proof() { different!(1, 2); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] fn proof() { let (_, count) = raw_measure(|| Active.execute()); assert_ne!(count, 1); }",
        "invoke"
    ));
    assert!(!binds(
        "#[test] fn proof() { assert_ne!(1, 1); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    assert!(!binds(
        "macro_rules! assert_ne { ($($args:tt)*) => { return; } } #[test] fn proof() { assert_ne!(1, 2); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
}

#[test]
fn allocation_pattern_macro_requires_standard_origin_and_no_unknown_guard() {
    assert!(binds(
        "#[test] fn proof() { assert!(matches!(unknown(), Some(_))); let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }",
        "invoke"
    ));
    for before in [
        "assert!(matches!(false, true));",
        "assert_ne!(false, false);",
        "assert!(matches!(unknown(), Some(_) if { return; true }));",
        "macro_rules! matches { ($($args:tt)*) => { return; } } matches!(unknown(), _);",
    ] {
        assert!(!binds(
            &format!(
                "#[test] fn proof() {{ {before} let (_, count) = raw_measure(|| Active.execute()); assert_eq!(count, 0); }}"
            ),
            "invoke"
        ));
    }
}

#[test]
fn allocation_value_match_continuation_never_donates_unproved_arm_evidence() {
    assert!(binds(
        "#[test] fn proof() { let owner: Active = match unknown() { Some(value) => value, None => panic!(\"missing\") }; let (_, count) = raw_measure(|| drop(owner)); assert_eq!(count, 0); }",
        "drop"
    ));
    for value in ["()", "((1, (2, 3)), 4)", "{ ((1, 2),) }"] {
        assert!(binds(
            &format!(
                "#[test] fn proof() {{ match unknown() {{ _ => {value} }}; measured(|| Active.execute()); }}"
            ),
            "invoke",
        ));
    }
    for body in [
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { true => assert_eq!(count, 0), false => () };",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { true => return, false => () }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { _ => opaque!() }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { _ => panic!() }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| match unknown() { _ => Active.execute() }); assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { _ => diverging_helper() }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match true { true => panic!(), false => () }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { _ if { return; true } => (), _ => () }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { true => (1, (panic!(),)), false => () }; assert_eq!(count, 0);",
        "let (_, count) = raw_measure(|| Active.execute()); match unknown() { _ => (((opaque!(),),),) }; assert_eq!(count, 0);",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn unknown_or_conflicting_provider_roles_are_not_measurement_authority() {
    for marker in [
        "pkthere-allocation-provider|allocation-count|closure-argument-1",
        "pkthere-allocation-provider|invented|closure-argument-0",
    ] {
        let mut input = fixture("#[test] fn proof() { measured(|| Active.execute()); }");
        let provider = input
            .functions
            .iter_mut()
            .find(|function| function.name == "observe_heap")
            .unwrap();
        provider.attributes = vec![syn::parse_quote!(#[doc = #marker])];
        let binding = AllocationBindings::new(&input);
        let proof = input
            .functions
            .iter()
            .find(|function| function.name == "proof")
            .unwrap();
        assert!(!binding.provider_errors().is_empty());
        assert!(binding.measure(proof).counters.is_empty());
    }
}

#[test]
fn typed_local_resolves_exact_owner_without_borrow_or_decoy_credit() {
    assert!(binds(
        "fn produce() -> Option<Active> { Some(Active) } #[test] fn proof() { let owner: Active = produce().unwrap(); measured(|| drop(owner)); }",
        "drop"
    ));
    assert!(binds(
        "fn produce() -> Option<Active> { Some(Active) } #[test] fn proof() { let owner: Active = produce().unwrap(); measured(|| owner.execute()); }",
        "invoke"
    ));
    for ty in ["&Active", "crate::decoy::Owner"] {
        assert!(!binds(
            &format!(
                "#[test] fn proof() {{ let owner: {ty} = produce().unwrap(); measured(|| drop(owner)); }}"
            ),
            "drop"
        ));
    }
    for body in [
        "struct Active; let owner: Active = Active; measured(|| drop(owner));",
        "struct Active {} let owner = Active {}; measured(|| drop(owner));",
        "type Active = crate::decoy::Owner; let owner: Active = crate::decoy::Owner; measured(|| drop(owner));",
    ] {
        assert!(!binds(&format!("#[test] fn proof() {{ {body} }}"), "drop"));
    }
}

#[test]
fn exact_generic_inherent_owner_dispatch_rejects_competing_impls() {
    for competing in [false, true] {
        let extra = if competing {
            "trait Unrelated { fn perform(self); } impl<T> Unrelated for Container<T> { fn perform(self) {} }"
        } else {
            ""
        };
        let mut input = fixture(&format!(
            r#"
            struct Container<T>(T);
            impl<T> Container<T> {{
                #[doc = "pkthere-allocation-owner|generic-operation|hot"]
                fn perform(self) {{}}
            }}
            {extra}
            fn produce() -> Option<Container<u8>> {{ Some(Container(3)) }}
            #[test] fn proof() {{ let owner: Container<u8> = produce().unwrap(); measured(|| owner.perform()); }}
        "#
        ));
        input
            .types
            .insert("target0::deep::renamed::Container".into(), 1);
        let binding = AllocationBindings::new(&input);
        let proof = input
            .functions
            .iter()
            .find(|function| function.name == "proof")
            .unwrap();
        assert_eq!(
            binding.binds(
                &binding.measure(proof),
                proof,
                "generic-operation",
                "invoke"
            ),
            !competing
        );
    }
}

#[test]
fn tuple_and_standard_result_projection_keep_exact_payload_origin() {
    for body in [
        "fn produce() -> (Active, crate::decoy::Owner) { (Active, crate::decoy::Owner) } #[test] fn proof() { let (owner, _) = produce(); measured(|| drop(owner)); }",
        "fn produce() -> (Active, crate::decoy::Owner) { (Active, crate::decoy::Owner) } #[test] fn proof() { let owner = produce().0; measured(|| drop(owner)); }",
        "fn produce() -> Result<Active, ()> { Ok(Active) } #[test] fn proof() { let owner = produce().expect(\"actual payload\"); measured(|| drop(owner)); }",
        "fn produce() -> Option<Active> { Some(Active) } #[test] fn proof() { let owner = produce().unwrap(); measured(|| drop(owner)); }",
    ] {
        assert!(binds(body, "drop"), "{body}");
    }
    for body in [
        "fn produce() -> (Active, crate::decoy::Owner) { (Active, crate::decoy::Owner) } #[test] fn proof() { let (_, owner) = produce(); measured(|| drop(owner)); }",
        "type Result<T> = crate::decoy::Owner; fn produce() -> Result<Active> { crate::decoy::Owner } #[test] fn proof() { let owner = produce().unwrap(); measured(|| drop(owner)); }",
    ] {
        assert!(!binds(body, "drop"), "{body}");
    }
}

#[test]
fn exact_standard_drop_alias_rejects_project_namespace_impostors() {
    assert!(binds(
        "use std::mem::drop as retire; #[test] fn proof() { measured(|| retire(Active)); }",
        "drop"
    ));
    assert!(!binds(
        "mod std { pub mod mem { pub fn drop<T>(_: T) {} } } #[test] fn proof() { measured(|| std::mem::drop(Active)); }",
        "drop"
    ));
}

#[test]
fn tuple_drop_visits_owned_fields_but_not_references_or_unchecked_payloads() {
    assert!(binds(
        "#[test] fn proof() { measured(|| drop((crate::decoy::Owner, Active))); }",
        "drop"
    ));
    assert!(!binds(
        "#[test] fn proof() { measured(|| drop((crate::decoy::Owner, &Active))); }",
        "drop"
    ));
    assert!(!binds(
        "fn produce() -> Option<Active> { None } #[test] fn proof() { measured(|| drop(produce())); }",
        "drop"
    ));
}

#[test]
fn discarded_tail_value_cannot_impersonate_returned_counter_payload() {
    assert!(!binds(
        "trait Dummy { fn execute(self); } impl Dummy for () { fn execute(self) {} } fn produce() -> Active { Active } #[test] fn proof() { let (owner, _) = measured(|| { produce(); }); measured(|| owner.execute()); }",
        "invoke"
    ));
}

#[test]
fn exact_borrowed_receiver_does_not_turn_borrow_into_drop_ownership() {
    let mut input = fixture("#[test] fn proof() { measured(|| (&Active).inspect()); }");
    let syntax = syn::parse_file(r#"impl Owner { #[doc = "pkthere-allocation-owner|borrowed-operation|hot"] fn inspect(&self) {} }"#).unwrap();
    input.functions.extend(collect_function_records_in_module(
        "other/borrow.rs",
        &syntax,
        false,
        "target0::actual".into(),
    ));
    input.modules.push(("target0::actual".into(), syntax));
    let binding = AllocationBindings::new(&input);
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    let measurement = binding.measure(proof);
    assert!(binding.binds(&measurement, proof, "borrowed-operation", "invoke"));
    assert!(!binding.binds(&measurement, proof, "actual-drop", "drop"));
    assert!(!binds(
        "#[test] fn proof() { measured(|| (&Active).execute()); }",
        "invoke"
    ));
}

#[test]
fn anonymous_lifetime_impl_is_universal_but_static_specialization_is_not() {
    for lifetime in ["'_", "'static"] {
        let mut input = fixture(&format!(
            r#"
            struct Holder<'a>(&'a ());
            impl Holder<{lifetime}> {{ #[doc = "pkthere-allocation-owner|lifetime-operation|hot"] fn inspect(&self) {{}} }}
            #[test] fn proof() {{ let owner: Holder<'_> = Holder(&()); measured(|| owner.inspect()); }}
        "#
        ));
        input
            .types
            .insert("target0::deep::renamed::Holder".into(), 1);
        let binding = AllocationBindings::new(&input);
        let proof = input
            .functions
            .iter()
            .find(|function| function.name == "proof")
            .unwrap();
        assert_eq!(
            binding.binds(
                &binding.measure(proof),
                proof,
                "lifetime-operation",
                "invoke"
            ),
            lifetime == "'_"
        );
    }
}

#[test]
fn joined_standard_thread_executes_only_its_own_measured_closure() {
    for body in [
        "#[test] fn proof() { std::thread::spawn(|| measured(|| Active.execute())).join().unwrap(); }",
        "use std::thread::spawn as launch; #[test] fn proof() { let actor = launch(|| measured(|| Active.execute())); actor.join().expect(\"joined\"); }",
    ] {
        assert!(binds(body, "invoke"), "{body}");
    }
    for body in [
        "#[test] fn proof() { std::thread::spawn(|| measured(|| Active.execute())); }",
        "#[test] fn proof() { let _ = std::thread::spawn(|| measured(|| Active.execute())).join(); }",
        "#[test] fn proof() { measured(|| std::thread::spawn(|| Active.execute()).join().unwrap()); }",
        "mod std { pub mod thread { pub fn spawn<F>(_: F) {} } } #[test] fn proof() { std::thread::spawn(|| measured(|| Active.execute())).join(); }",
        "#[test] fn proof() { let std = (); std::thread::spawn(|| measured(|| Active.execute())).join(); }",
    ] {
        assert!(!binds(body, "invoke"), "{body}");
    }
    let mut input = fixture(
        "#[test] fn proof() { std::thread::spawn(|| measured(|| Active.execute())).join().unwrap(); }",
    );
    input.standard_library_targets.clear();
    let binding = AllocationBindings::new(&input);
    let proof = input
        .functions
        .iter()
        .find(|function| function.name == "proof")
        .unwrap();
    assert!(binding.measure(proof).counters.is_empty());
}

#[test]
fn finite_literal_array_iteration_does_not_execute_empty_or_broken_paths() {
    assert!(binds(
        "#[test] fn proof() { for (flag, _) in [(true, 1)] { if flag { measured(|| Active.execute()); } } }",
        "invoke"
    ));
    for body in [
        "for _ in [] { measured(|| Active.execute()); }",
        "for _ in [1] { if true { break; } measured(|| Active.execute()); }",
        "for flag in [false] { if flag { measured(|| Active.execute()); } }",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn fixed_exit_counter_requires_exact_drop_and_checked_count() {
    let provider = r#"#[doc = "pkthere-allocation-provider|exit-allocation-count|closure-argument-0"]
    fn terminating(operation: impl FnOnce()) -> ((), usize) { (operation(), 0) }"#;
    for (body, expected) in [
        (
            "let (_, n) = terminating(|| drop(Active)); assert_eq!(n, 0);",
            true,
        ),
        (
            "let (_, n) = terminating(|| drop(crate::decoy::Owner)); assert_eq!(n, 0);",
            false,
        ),
        (
            "let (_, n) = terminating(|| drop(Active)); assert_eq!(n, 1);",
            false,
        ),
        (
            "let (_, n) = terminating(|| ()); drop(Active); assert_eq!(n, 0);",
            false,
        ),
    ] {
        assert_eq!(
            binds(
                &format!("{provider} #[test] fn proof() {{ {body} }}"),
                "drop"
            ),
            expected
        );
    }
    let input = fixture(&format!(
        "{provider} {}",
        provider.replace("terminating", "other")
    ));
    assert!(!AllocationBindings::new(&input).provider_errors().is_empty());
}

#[test]
fn resolved_enum_alternatives_credit_only_the_executed_measurement() {
    for (selected, expected) in [("Measure", true), ("Skip", false)] {
        let body = format!(
            r#"
            fn probe(mode: Scenario) {{
                if matches!(mode, Scenario::Skip | Scenario::Measure) {{
                    if matches!(mode, Scenario::Skip) {{ return; }}
                    measured(|| Active.execute());
                }}
            }}
            #[test] fn proof() {{ probe(Scenario::{selected}); }}"#
        );
        assert_eq!(binds(&body, "invoke"), expected);
    }
}

#[test]
fn named_field_projection_requires_exact_owner_and_preserves_borrows() {
    fn check(body: &str, owner: &str, binding: &str) -> bool {
        let mut input = fixture(body);
        input
            .types
            .insert("target0::deep::renamed::Holder".into(), 1);
        let resolver = AllocationBindings::new(&input);
        let test = input.functions.iter().find(|f| f.name == "proof").unwrap();
        resolver.binds(&resolver.measure(test), test, owner, binding)
    }
    let definition = r#"
        struct Holder<'a> { inner: Active, reference: &'a Active }
        impl Active {
            #[doc = "pkthere-allocation-owner|field-inspect|hot"]
            fn inspect(&self) {}
        }
    "#;
    for body in [
        "let h = Holder { inner: Active, reference: &Active }; measured(|| h.inner.inspect());",
        "let h = Holder { inner: Active, reference: &Active }; measured(|| (&h).inner.inspect());",
        "let h = Holder { inner: Active, reference: &Active }; measured(|| h.reference.inspect());",
    ] {
        let source = format!("{definition} #[test] fn proof() {{ {body} }}");
        assert!(check(&source, "field-inspect", "invoke"), "{body}");
    }
    for body in [
        "let h = Holder { inner: Active, reference: &Active }; measured(|| drop((&h).inner));",
        "let h = Holder { inner: Active, reference: &Active }; measured(|| drop(h.reference));",
        "let h = Holder { inner: Active, reference: &Active }; measured(|| (&h).inner.execute());",
    ] {
        let source = format!("{definition} #[test] fn proof() {{ {body} }}");
        assert!(!check(&source, "actual-drop", "drop"), "{body}");
        assert!(!check(&source, "actual-invoke", "invoke"), "{body}");
    }
    let decoy = r#"
        struct Holder<'a> { inner: crate::decoy::Owner, reference: &'a Active }
        #[test] fn proof() { let h = Holder { inner: crate::decoy::Owner, reference: &Active }; measured(|| h.inner.execute()); }
    "#;
    assert!(!check(decoy, "actual-invoke", "invoke"));
    let generic = r#"
        struct Holder<T> { inner: T }
        #[test] fn proof() { let h = Holder { inner: Active }; measured(|| h.inner.execute()); }
    "#;
    assert!(!check(generic, "actual-invoke", "invoke"));
}

#[test]
fn struct_destructuring_requires_matching_nominal_owner_and_retains_borrow() {
    fn check(body: &str, binding: &str) -> bool {
        let mut input = fixture(body);
        input
            .types
            .insert("target0::deep::renamed::Holder".into(), 1);
        let resolver = AllocationBindings::new(&input);
        let test = input.functions.iter().find(|f| f.name == "proof").unwrap();
        resolver.binds(
            &resolver.measure(test),
            test,
            &format!("actual-{binding}"),
            binding,
        )
    }
    let positive = r#"
        struct Holder { inner: Active }
        #[test] fn proof() { let Holder { inner: renamed } = Holder { inner: Active }; measured(|| drop(renamed)); }
    "#;
    assert!(check(positive, "drop"));
    for source in [
        r#"struct Holder<'a> { inner: &'a Active } #[test] fn proof() { let Holder { inner } = Holder { inner: &Active }; measured(|| drop(inner)); }"#,
        r#"struct Holder { inner: crate::decoy::Owner } #[test] fn proof() { let Holder { inner } = Holder { inner: crate::decoy::Owner }; measured(|| inner.execute()); }"#,
        r#"struct Holder<T> { inner: T } #[test] fn proof() { let Holder { inner } = Holder { inner: Active }; measured(|| inner.execute()); }"#,
        r#"struct Holder { inner: Active } #[test] fn proof() { let Holder { inner } = &Holder { inner: Active }; measured(|| drop(inner)); }"#,
    ] {
        assert!(!check(source, "drop"), "{source}");
        assert!(!check(source, "invoke"), "{source}");
    }
}

#[test]
fn option_branch_requires_exact_constructor_and_known_variant() {
    for body in [
        "#[test] fn proof() { let value = Some(Active); if let Some(owner) = value { measured(|| owner.execute()); } }",
        "#[test] fn proof() { let mut value = None; if true { value = Some(Active); } if let Some(owner) = value { measured(|| owner.execute()); } }",
        "#[test] fn proof() { if let None = None { measured(|| Active.execute()); } }",
        "#[test] fn proof() { let value = None; if let Some(owner) = value { measured(|| owner.execute()); } else { measured(|| Active.execute()); } }",
    ] {
        assert!(binds(body, "invoke"), "{body}");
    }
    for body in [
        "#[test] fn proof() { if let Some(owner) = None { measured(|| owner.execute()); } }",
        "#[test] fn proof() { if let None = Some(Active) { measured(|| Active.execute()); } }",
        "#[test] fn proof() { let mut value = None; if false { value = Some(Active); } if let Some(owner) = value { measured(|| owner.execute()); } }",
        "#[test] fn proof() { let value = None; if true { let value = Some(Active); } if let Some(owner) = value { measured(|| owner.execute()); } }",
        "fn unknown() -> Option<Active> { None } #[test] fn proof() { if let Some(owner) = unknown() { measured(|| owner.execute()); } }",
        "fn mutate(_: &mut Option<Active>) {} #[test] fn proof() { let mut value = Some(Active); mutate(&mut value); if let Some(owner) = value { measured(|| owner.execute()); } }",
        "fn Some(_: Active) -> () {} #[test] fn proof() { if let Some(owner) = Some(Active) { measured(|| owner.execute()); } }",
        "#[test] fn proof() { let value = Some(crate::decoy::Owner); if let Some(owner) = value { measured(|| owner.execute()); } }",
    ] {
        assert!(!binds(body, "invoke"), "{body}");
    }
}

#[test]
fn nested_deallocation_wrapper_preserves_only_the_exact_asserted_allocation_scope() {
    let helper = r#"
        fn observe_frees<T>(operation: impl FnOnce() -> T) -> (T, usize) {
            let result = operation();
            (result, 0)
        }
    "#;
    for body in [
        "let (((), allocations), frees) = observe_frees(|| raw_measure(|| drop(Active))); assert_eq!((allocations, frees), (0, 0));",
        "let (((), frees), allocations) = raw_measure(|| observe_frees(|| drop(Active))); assert_eq!((allocations, frees), (0, 0));",
        "let (nested, _) = observe_frees(|| raw_measure(|| drop(Active))); assert_eq!(nested.1, 0);",
    ] {
        let source = format!("{helper} #[test] fn proof() {{ {body} }}");
        assert!(binds(&source, "drop"), "{body}");
    }
    for body in [
        "let ((), frees) = observe_frees(|| drop(Active)); assert_eq!(frees, 0);",
        "let (((), _allocations), frees) = observe_frees(|| raw_measure(|| drop(Active))); assert_eq!(frees, 0);",
        "let (((), allocations), frees) = observe_frees(|| raw_measure(|| drop(crate::decoy::Owner))); assert_eq!((allocations, frees), (0, 0));",
        "let (((), allocations), frees) = observe_frees(|| raw_measure(|| drop(Active))); assert_ne!((allocations, frees), (0, 0));",
        "let (((), allocations), frees) = observe_frees(|| raw_measure(|| drop(Active))); assert_eq!((allocations, frees), (0, 1));",
    ] {
        let source = format!("{helper} #[test] fn proof() {{ {body} }}");
        assert!(!binds(&source, "drop"), "{body}");
    }
    let skipped = r#"
        fn ignore<F>(_: F) -> ((), usize) { ((), 0) }
        #[test] fn proof() { let (_, frees) = ignore(|| raw_measure(|| drop(Active))); assert_eq!(frees, 0); }
    "#;
    assert!(!binds(skipped, "drop"));
}

#[test]
fn exact_array_iterations_carry_only_proven_outer_writes() {
    for body in [
        "let mut flag = true; for _ in [1, 2] { if flag { flag = false; } else { measured(|| Active.execute()); } }",
        "let flag = true; for _ in [] {} if flag { measured(|| Active.execute()); }",
        "let flag = true; for flag in [false] { if flag { panic!(); } } if flag { measured(|| Active.execute()); }",
    ] {
        assert!(
            binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
    for body in [
        "let mut flag = true; for _ in [1, 2] { if flag { flag = false; } } if flag { measured(|| Active.execute()); }",
        "for _ in unknown_iterator() {} measured(|| Active.execute());",
        "let mut flag = true; touch(&mut flag); for _ in [1] { if flag { measured(|| Active.execute()); } }",
        "let mut flag = true; for _ in [1] { flag = false; let mut flag = true; flag = false; } if flag { measured(|| Active.execute()); }",
        "for flag in [false] { if flag { measured(|| Active.execute()); } }",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn exact_enum_methods_follow_the_selected_variant_and_first_match_arm() {
    let methods = r#"
        impl Scenario {
            fn chosen(self) -> bool { matches!(self, Self::Measure) }
            fn skipped(self) -> bool { match self { Self::Skip => true, _ => false } }
        }
    "#;
    for body in [
        "for scenario in [Scenario::Skip, Scenario::Measure] { if scenario.chosen() { measured(|| Active.execute()); } }",
        "if !Scenario::Measure.skipped() { measured(|| Active.execute()); }",
    ] {
        assert!(
            binds(
                &format!("{methods} #[test] fn proof() {{ {body} }}"),
                "invoke"
            ),
            "{body}"
        );
    }
    for body in [
        "if Scenario::Skip.chosen() { measured(|| Active.execute()); }",
        "if !Scenario::Skip.skipped() { measured(|| Active.execute()); }",
    ] {
        assert!(
            !binds(
                &format!("{methods} #[test] fn proof() {{ {body} }}"),
                "invoke"
            ),
            "{body}"
        );
    }
    let early_binding = r#"
        impl Scenario { fn chosen(self) -> bool { match self { value => false, Self::Measure => true } } }
        #[test] fn proof() { if Scenario::Measure.chosen() { measured(|| Active.execute()); } }
    "#;
    assert!(!binds(early_binding, "invoke"));
    let guarded = r#"
        impl Scenario { fn chosen(self) -> bool { match self { Self::Measure if unknown() => true, _ => false } } }
        #[test] fn proof() { if Scenario::Measure.chosen() { measured(|| Active.execute()); } }
    "#;
    assert!(!binds(guarded, "invoke"));
    let wildcard = r#"
        impl Scenario { fn chosen(self) -> bool { match self { _ => false, Self::Measure => true } } }
        #[test] fn proof() { if Scenario::Measure.chosen() { measured(|| Active.execute()); } }
    "#;
    assert!(!binds(wildcard, "invoke"));
}

#[test]
fn exact_option_presence_only_selects_its_proven_branch() {
    for body in [
        "if Some(Active).is_some() { measured(|| Active.execute()); }",
        "if None.is_none() { measured(|| Active.execute()); }",
        "if !actual().is_some() { measured(|| Active.execute()); }",
    ] {
        assert!(
            binds(
                &format!(
                    "fn actual() -> Option<Active> {{ None }} #[test] fn proof() {{ {body} }}"
                ),
                "invoke"
            ),
            "{body}"
        );
    }
    for body in [
        "if None.is_some() { measured(|| Active.execute()); }",
        "if Some(Active).is_none() { measured(|| Active.execute()); }",
        "if unknown_option().is_some() { measured(|| Active.execute()); }",
    ] {
        assert!(
            !binds(&format!("#[test] fn proof() {{ {body} }}"), "invoke"),
            "{body}"
        );
    }
}

#[test]
fn allocation_vector_setup_requires_eager_unshadowed_elements() {
    for proof in [
        "#[test] fn proof() { let items = vec![Active::mint(),]; measured(|| Active.execute()); }",
        "use std::vec as collect_items; #[test] fn proof() { let items = collect_items![1, 2]; measured(|| Active.execute()); }",
    ] {
        assert!(binds(proof, "invoke"), "{proof}");
    }
    for setup in [
        "let items = vec![return];",
        "let items = vec![panic!(), Active.execute()];",
        "let items = vec![1; 2];",
        "macro_rules! vec { ($($items:tt)*) => { return; } } vec![1];",
    ] {
        assert!(
            !binds(
                &format!("#[test] fn proof() {{ {setup} measured(|| Active.execute()); }}"),
                "invoke"
            ),
            "{setup}"
        );
    }
}

#[test]
fn measured_tuple_fills_only_unknown_nominal_leaves() {
    for (factory, expected) in [
        ("opaque()", true),
        ("crate::decoy::Owner", false),
        ("&Active", false),
    ] {
        let proof = format!(
            "#[test] fn proof() {{ let (owner, setup): (Active, usize) = raw_measure(|| {factory}); let (_, count) = raw_measure(|| drop(owner)); assert_eq!(count, 0); }}"
        );
        assert_eq!(binds(&proof, "drop"), expected, "{proof}");
    }
    assert!(!binds(
        "#[test] fn proof() { let (owner, setup): (Active, usize) = raw_measure(|| opaque()); let (_, count) = raw_measure(|| drop(owner)); assert_eq!(setup, 0); }",
        "drop",
    ));
}
