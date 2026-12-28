use crate::common::atomic_policy::lifecycle_surface::{
    collect_supervised_thread_boundaries, fixed_abandonment_drop_violations,
    hot_path_cross_module_allocation_violations, hot_path_direct_allocation_violations,
    structurally_abandonment_sensitive_types, transitive_implicit_drop_cascade_violations,
    unclassified_sensitive_drop_owners,
};

#[test]
fn unconditional_fixed_evidence_drop_cannot_fake_green() {
    let syntax = syn::parse_file(
        r#"
        #[must_use]
        struct RenamedArmedOwnerV101 { armed: bool }
        impl Drop for RenamedArmedOwnerV101 {
            fn drop(&mut self) {
                self.failure.latch(fixed_code_v101());
            }
        }
        "#,
    )
    .expect("unconditional fixed-evidence fixture");
    let owners = std::collections::BTreeMap::from([(
        ("src/renamed_v101.rs", "RenamedArmedOwnerV101"),
        std::collections::BTreeSet::from(["latch", "fixed_code_v101"]),
    )]);

    assert_eq!(
        fixed_abandonment_drop_violations("src/renamed_v101.rs", &syntax, &owners),
        vec![
            "RenamedArmedOwnerV101::drop publishes evidence without a self-owned armed/live guard"
                .to_owned()
        ]
    );
}

#[test]
fn unconditional_self_derived_evidence_argument_cannot_fake_green() {
    let syntax = syn::parse_file(
        r#"
        #[must_use]
        struct RenamedArmedOwnerV103 { owner: Option<u8> }
        impl Drop for RenamedArmedOwnerV103 {
            fn drop(&mut self) {
                publish_fixed_v103(self.owner.is_some());
            }
        }
        "#,
    )
    .expect("unconditional self-derived evidence fixture");
    let owners = std::collections::BTreeMap::from([(
        ("src/renamed_v103.rs", "RenamedArmedOwnerV103"),
        std::collections::BTreeSet::from(["is_some", "publish_fixed_v103"]),
    )]);

    assert_eq!(
        fixed_abandonment_drop_violations("src/renamed_v103.rs", &syntax, &owners),
        vec![
            "RenamedArmedOwnerV103::drop publishes evidence without a self-owned armed/live guard"
                .to_owned()
        ]
    );
}

#[test]
fn guarded_drop_cannot_publish_a_caller_selected_terminal_reason() {
    let syntax = syn::parse_file(
        r#"
        #[must_use]
        struct RenamedArmedOwnerV105 { armed: bool, reason: u8 }
        impl Drop for RenamedArmedOwnerV105 {
            fn drop(&mut self) {
                if self.armed {
                    publish_fixed_v105(self.reason);
                }
            }
        }
        "#,
    )
    .expect("caller-selected Drop evidence fixture");
    let owners = std::collections::BTreeMap::from([(
        ("src/renamed_v105.rs", "RenamedArmedOwnerV105"),
        std::collections::BTreeSet::from(["publish_fixed_v105"]),
    )]);

    assert_eq!(
        fixed_abandonment_drop_violations("src/renamed_v105.rs", &syntax, &owners),
        vec![
            "RenamedArmedOwnerV105::drop passes caller-selected terminal evidence to publish_fixed_v105"
                .to_owned()
        ]
    );
}

#[test]
fn consuming_terminal_that_suppresses_drop_remains_valid() {
    let syntax = syn::parse_file(
        r#"
        #[must_use]
        struct RenamedRetainedOwnerV102 { resource: ManuallyDrop<Box<u8>> }
        impl RenamedRetainedOwnerV102 {
            fn terminalize(self) {
                let mut terminal = ManuallyDrop::new(self);
                release_exact(&mut terminal.resource);
            }
        }
        impl Drop for RenamedRetainedOwnerV102 {
            fn drop(&mut self) {
                publish_fixed_v102();
            }
        }
        "#,
    )
    .expect("consuming Drop-suppression fixture");
    let owners = std::collections::BTreeMap::from([(
        ("src/renamed_v102.rs", "RenamedRetainedOwnerV102"),
        std::collections::BTreeSet::from(["publish_fixed_v102"]),
    )]);

    assert!(fixed_abandonment_drop_violations("src/renamed_v102.rs", &syntax, &owners).is_empty());
}

#[test]
fn unrelated_forget_helper_cannot_fake_consuming_drop_suppression() {
    let syntax = syn::parse_file(
        r#"
        #[must_use]
        struct RenamedRetainedOwnerV104;
        impl RenamedRetainedOwnerV104 {
            fn pretend_terminal(self) { unrelated::forget(self); }
        }
        impl Drop for RenamedRetainedOwnerV104 {
            fn drop(&mut self) { publish_fixed_v104(); }
        }
        "#,
    )
    .expect("unrelated forget helper fixture");
    let owners = std::collections::BTreeMap::from([(
        ("src/renamed_v104.rs", "RenamedRetainedOwnerV104"),
        std::collections::BTreeSet::from(["publish_fixed_v104"]),
    )]);

    assert_eq!(
        fixed_abandonment_drop_violations("src/renamed_v104.rs", &syntax, &owners),
        vec![
            "RenamedRetainedOwnerV104::drop publishes evidence without a self-owned armed/live guard"
                .to_owned()
        ]
    );
}

#[test]
fn renamed_supervised_spawn_boundary_is_classified_by_structure() {
    let syntax = syn::parse_file(
        r#"
        struct RenamedSupervisorV9;
        impl RenamedSupervisorV9 {
            fn launch_exact_role_v9(&self) {
                std::thread::Builder::new().spawn(move || {
                    let _guard = PanicTerminalGuardV1::new();
                });
            }
        }
        "#,
    )
    .expect("renamed supervised boundary fixture");
    let mut boundaries = Vec::new();
    collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);
    assert_eq!(boundaries, vec![(1, 1)]);
}

#[test]
fn iterative_supervised_boundary_discovery_unwraps_builder_chains_in_nested_modules() {
    let syntax = syn::parse_file(
        r#"
        mod outer_v10 {
            mod inner_v10 {
                fn launch_v10() {
                    std::thread::Builder::new().name("role".to_owned()).spawn(move || {
                        let _guard = PanicTerminalGuardV1::new();
                    });
                }
            }
        }
        "#,
    )
    .expect("nested supervised builder-chain fixture");
    let mut boundaries = Vec::new();

    collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);

    assert_eq!(boundaries, vec![(1, 1)]);
}

#[test]
fn renamed_loom_thread_builder_in_modeled_source_is_not_a_production_boundary() {
    let syntax = syn::parse_file(
        r#"
        use loom::thread as model_actor;
        fn modeled_only_v9() {
            model_actor::Builder::new().spawn(move || {});
        }
        "#,
    )
    .expect("Loom-only boundary fixture");
    let mut boundaries = Vec::new();
    collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);
    assert!(boundaries.is_empty());
}

#[test]
fn renamed_production_thread_builder_still_requires_the_terminal_guard() {
    let syntax = syn::parse_file(
        r#"
        use std::thread as model_actor;
        fn production_role_v10() {
            model_actor::Builder::new().spawn(move || {});
        }
        "#,
    )
    .expect("renamed production thread boundary fixture");
    let mut boundaries = Vec::new();
    collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);
    assert_eq!(boundaries, vec![(1, 0)]);
}

#[test]
fn test_and_loom_gated_inline_module_does_not_create_a_production_boundary() {
    let syntax = syn::parse_file(
        r#"
        #[cfg(all(test, loom))]
        mod modeled_v11 {
            use loom::thread;
            fn actor_v11() {
                thread::Builder::new().spawn(move || {});
            }
        }
        "#,
    )
    .expect("test-and-Loom gated module fixture");
    let mut boundaries = Vec::new();
    collect_supervised_thread_boundaries(&syntax.items, &mut boundaries);
    assert!(boundaries.is_empty());
}

#[test]
fn renamed_manual_resource_drop_requires_fixed_evidence_classification() {
    let syntax = syn::parse_file(
        r#"
        struct HiddenOwnerV9 { resource: std::mem::ManuallyDrop<Box<u8>> }
        "#,
    )
    .expect("manual-resource owner fixture");
    assert_eq!(
        structurally_abandonment_sensitive_types(&syntax),
        std::collections::BTreeSet::from(["HiddenOwnerV9".to_owned()])
    );
}

#[test]
fn implicit_destructor_bearing_drop_requires_exact_classification() {
    let syntax = syn::parse_file(
        r#"
        struct HiddenDestructorV9 { resource: Box<String> }
        impl Drop for HiddenDestructorV9 { fn drop(&mut self) {} }
        "#,
    )
    .expect("implicit destructor fixture");
    assert_eq!(
        unclassified_sensitive_drop_owners(
            &[("hidden.rs".to_owned(), syntax)],
            &std::collections::BTreeMap::new(),
        ),
        vec![("hidden.rs".to_owned(), "HiddenDestructorV9".to_owned())]
    );
}

#[test]
fn classified_drop_cannot_hide_an_implicit_destructor_cascade() {
    let syntax = syn::parse_file(
        r#"
        struct ClassifiedDestructorV9 { resource: Box<String> }
        impl Drop for ClassifiedDestructorV9 { fn drop(&mut self) {} }
        "#,
    )
    .expect("classified implicit destructor fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "ClassifiedDestructorV9"),
        std::collections::BTreeSet::new(),
    )]);
    let violations = fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners);
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("implicit destructor cascade"));
}

#[test]
fn classified_drop_cannot_hide_a_transitive_destructor_cascade() {
    let syntax = syn::parse_file(
        r#"
        struct NestedResourceV9 { values: Vec<String> }
        struct OuterGuardV9 { nested: Option<NestedResourceV9> }
        impl Drop for OuterGuardV9 { fn drop(&mut self) {} }
        "#,
    )
    .expect("transitive implicit destructor fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "OuterGuardV9"),
        std::collections::BTreeSet::new(),
    )]);
    let violations =
        transitive_implicit_drop_cascade_violations(&[("fixture.rs".to_owned(), syntax)], &owners);
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("NestedResourceV9"));
}

#[test]
fn classified_drop_does_not_treat_a_borrowed_container_as_owned_cleanup() {
    let syntax = syn::parse_file(
        r#"
        struct BorrowedStorageV9<'a> { storage: &'a mut Vec<String> }
        impl Drop for BorrowedStorageV9<'_> { fn drop(&mut self) {} }
        "#,
    )
    .expect("borrowed container fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "BorrowedStorageV9"),
        std::collections::BTreeSet::new(),
    )]);
    assert!(
        fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners).is_empty(),
        "a reference cannot cascade destruction of its pointee"
    );
}

#[test]
fn classified_drop_does_not_treat_a_nested_borrow_as_owned_cleanup() {
    let syntax = syn::parse_file(
        r#"
        struct NestedBorrowV9<'a> { storage: Option<&'a mut Vec<String>> }
        impl Drop for NestedBorrowV9<'_> { fn drop(&mut self) {} }
        "#,
    )
    .expect("nested borrowed container fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "NestedBorrowV9"),
        std::collections::BTreeSet::new(),
    )]);
    assert!(
        transitive_implicit_drop_cascade_violations(&[("fixture.rs".to_owned(), syntax)], &owners,)
            .is_empty(),
        "a nested reference cannot cascade destruction of its pointee",
    );
}

#[test]
fn consuming_transaction_cannot_implicitly_drop_a_generic_resource_owner() {
    let syntax = syn::parse_file(
        r#"
        #[doc = "pkthere-semantic-classification|consuming-transaction"]
        struct HiddenTransactionV9<PhysicalOwner> { owner: PhysicalOwner }
        "#,
    )
    .expect("implicit generic cleanup fixture");
    let violations = transitive_implicit_drop_cascade_violations(
        &[("fixture.rs".to_owned(), syntax)],
        &std::collections::BTreeMap::new(),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("PhysicalOwner"), "{violations:?}");
}

#[test]
fn successful_partial_move_cannot_drop_a_residual_lifecycle_owner_vector() {
    let syntax = syn::parse_file(
        r#"
        struct RenamedArmedTopologyV44;
        impl Drop for RenamedArmedTopologyV44 { fn drop(&mut self) { latch_fixed_v44(); } }
        struct RenamedPreparedV44 { journal: Vec<u8> }
        #[must_use = "transaction must publish or retire every exact owner"]
        #[doc = "pkthere-semantic-classification|consuming-transaction"]
        struct RenamedTransactionV44 {
            journal: Vec<u8>,
            residual: Vec<Option<RenamedArmedTopologyV44>>,
        }
        impl RenamedTransactionV44 {
            fn succeed(self) -> RenamedPreparedV44 {
                RenamedPreparedV44 { journal: self.journal }
            }
        }
        "#,
    )
    .expect("partial-move residual lifecycle fixture");
    let violations = transitive_implicit_drop_cascade_violations(
        &[("fixture.rs".to_owned(), syntax)],
        &std::collections::BTreeMap::new(),
    );
    assert!(
        violations.iter().any(|violation| {
            violation.contains("RenamedTransactionV44")
                && violation.contains("RenamedArmedTopologyV44")
        }),
        "{violations:?}"
    );
}

#[test]
fn retaining_drop_with_manually_drop_resource_does_not_poison_outer_owner() {
    let syntax = syn::parse_file(
        r#"
        struct RetainedInnerV9 { storage: std::mem::ManuallyDrop<Vec<String>> }
        impl Drop for RetainedInnerV9 { fn drop(&mut self) {} }
        struct OuterGuardV9 { retained: Option<RetainedInnerV9> }
        impl Drop for OuterGuardV9 { fn drop(&mut self) {} }
        "#,
    )
    .expect("retained nested resource fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "OuterGuardV9"),
        std::collections::BTreeSet::new(),
    )]);
    assert!(
        transitive_implicit_drop_cascade_violations(&[("fixture.rs".to_owned(), syntax)], &owners,)
            .is_empty(),
        "an evidence-only inner Drop retaining ManuallyDrop storage cannot cascade cleanup",
    );
}

#[test]
fn same_named_drop_owners_require_source_exact_classification() {
    let first = syn::parse_file(
        "#[must_use] struct SameNameV9; impl Drop for SameNameV9 { fn drop(&mut self) {} }",
    )
    .expect("first exact-owner fixture");
    let second = syn::parse_file(
        "#[must_use] struct SameNameV9; impl Drop for SameNameV9 { fn drop(&mut self) {} }",
    )
    .expect("second exact-owner fixture");
    let owners = std::collections::BTreeMap::from([(
        ("first.rs", "SameNameV9"),
        std::collections::BTreeSet::new(),
    )]);
    assert_eq!(
        unclassified_sensitive_drop_owners(
            &[
                ("first.rs".to_owned(), first),
                ("second.rs".to_owned(), second)
            ],
            &owners,
        ),
        vec![("second.rs".to_owned(), "SameNameV9".to_owned())]
    );
}

#[test]
fn renamed_hot_path_rich_error_is_rejected() {
    let syntax = syn::parse_file(
        r#"
        fn acquire_io_lease() -> std::io::Result<()> {
            Err(std::io::Error::other(format!("renamed {}", 9)))
        }
        "#,
    )
    .expect("hot-path rich-error fixture");
    let violations = hot_path_direct_allocation_violations(
        &syntax,
        &std::collections::BTreeSet::from(["acquire_io_lease"]),
    );
    assert_eq!(
        violations,
        vec![
            "<free>::acquire_io_lease reaches Error::other".to_owned(),
            "<free>::acquire_io_lease reaches format!".to_owned(),
        ]
    );
}

#[test]
fn renamed_hot_path_bounded_format_arguments_are_not_heap_allocation() {
    let syntax = syn::parse_file(
        r#"
        fn authorize_syscall() {
            publish_process_fatal(format_args!("backend {}", 9));
        }
        "#,
    )
    .expect("hot-path bounded-format fixture");
    let violations = hot_path_direct_allocation_violations(
        &syntax,
        &std::collections::BTreeSet::from(["authorize_syscall"]),
    );
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn renamed_hot_path_lazy_initialization_is_rejected() {
    let syntax = syn::parse_file(
        r#"
        fn run_serving_iteration(slot: &mut Option<Vec<u8>>) {
            let _storage = slot.get_or_insert_with(Vec::new);
        }
        "#,
    )
    .expect("hot-path lazy-initialization fixture");
    let violations = hot_path_direct_allocation_violations(
        &syntax,
        &std::collections::BTreeSet::from(["run_serving_iteration"]),
    );
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("get_or_insert_with")),
        "lazy hot-path initialization escaped policy: {violations:?}",
    );
}

#[test]
fn renamed_hot_path_alternate_heap_constructors_are_rejected() {
    let syntax = syn::parse_file(
        r#"
        fn service_watchdog_control_plane_v1(path: &std::path::Path, bytes: &[u8]) {
            let _pinned = Box::pin(9_u8);
            let _copied = bytes.to_vec();
            let _path = path.to_path_buf();
            let _map = std::collections::HashMap::<u8, u8>::from_iter([(1, 2)]);
        }
        "#,
    )
    .expect("alternate allocation fixture");
    let violations = hot_path_direct_allocation_violations(
        &syntax,
        &std::collections::BTreeSet::from(["service_watchdog_control_plane_v1"]),
    );
    assert_eq!(violations.len(), 4, "{violations:?}");
    assert!(violations.iter().any(|row| row.contains("Box::pin")));
    assert!(violations.iter().any(|row| row.contains("to_vec")));
    assert!(violations.iter().any(|row| row.contains("to_path_buf")));
    assert!(
        violations
            .iter()
            .any(|row| row.contains("HashMap::from_iter"))
    );
}

#[test]
fn fixed_drop_classification_cannot_retain_unused_cleanup_names() {
    let syntax =
        syn::parse_file("struct ExactDropV9; impl Drop for ExactDropV9 { fn drop(&mut self) {} }")
            .expect("stale fixed-drop classification fixture");
    let owners = std::collections::BTreeMap::from([(
        ("fixture.rs", "ExactDropV9"),
        std::collections::BTreeSet::from(["take"]),
    )]);
    assert_eq!(
        fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners),
        vec!["ExactDropV9::drop classification permits stale call take".to_owned()]
    );
}

#[test]
fn renamed_hot_path_allocation_hidden_behind_helpers_is_rejected() {
    let syntax = syn::parse_file(
        r#"
        fn hidden_hot_failure() -> std::io::Error {
            std::io::Error::other("hidden".to_owned())
        }
        struct HiddenServingV9;
        impl HiddenServingV9 {
            fn hidden_method(&self) -> Vec<u8> { Vec::new() }
            fn acquire_io_lease(&self) -> std::io::Result<()> {
                let _storage = self.hidden_method();
                Err(hidden_hot_failure())
            }
        }
        "#,
    )
    .expect("transitive hot-path fixture");
    let violations = hot_path_direct_allocation_violations(
        &syntax,
        &std::collections::BTreeSet::from(["acquire_io_lease"]),
    );
    assert_eq!(violations.len(), 3, "{violations:?}");
}

#[test]
fn renamed_hot_path_allocation_hidden_in_another_module_is_rejected() {
    let entry = syn::parse_file(
        r#"
        fn authorize_syscall() { renamed_backend_helper(); }
        "#,
    )
    .expect("cross-module hot entry fixture");
    let helper = syn::parse_file(
        r#"
        fn renamed_backend_helper() { let _message = String::from("allocated"); }
        "#,
    )
    .expect("cross-module allocating helper fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/entry.rs".to_owned(), entry),
            ("src/helper.rs".to_owned(), helper),
        ],
        &std::collections::BTreeSet::from(["authorize_syscall"]),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("String::from"));
}

#[test]
fn renamed_structural_serving_root_reaches_cross_module_allocation() {
    let entry = syn::parse_file(
        r#"
        fn entirely_renamed_v9(readiness: WorkerBootstrapTokenV1, socket: &mut SocketV9) {
            let _ = readiness;
            loop {
                socket.receive();
                renamed_backend_v9();
            }
        }
        "#,
    )
    .expect("structural serving-root fixture");
    let helper =
        syn::parse_file(r#"fn renamed_backend_v9() { let _message = String::from("allocated"); }"#)
            .expect("structural serving helper fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/renamed_entry.rs".to_owned(), entry),
            ("src/renamed_helper.rs".to_owned(), helper),
        ],
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("String::from"), "{violations:?}");
}

#[test]
fn renamed_inline_module_drop_cannot_hide_associated_rich_cleanup() {
    let syntax = syn::parse_file(
        r#"
        mod renamed_nested_v9 {
            struct HiddenCleanupV9;
            impl HiddenCleanupV9 {
                fn perform_v9() {
                    let _storage = Box::pin(9_u8);
                }
            }
            struct HiddenGuardV9;
            impl Drop for HiddenGuardV9 {
                fn drop(&mut self) { HiddenCleanupV9::perform_v9(); }
            }
        }
        "#,
    )
    .expect("inline-module Drop fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[("src/inline.rs".to_owned(), syntax)],
        &std::collections::BTreeSet::from(["<Drop>"]),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("Box::pin"), "{violations:?}");
}

#[test]
fn renamed_cross_file_drop_helper_cannot_hide_locking_cleanup() {
    let drop_source = syn::parse_file(
        r#"
        struct HiddenGuardV10;
        impl Drop for HiddenGuardV10 {
            fn drop(&mut self) { HiddenCleanupV10::perform_v10(); }
        }
        "#,
    )
    .expect("cross-file Drop root fixture");
    let helper_source = syn::parse_file(
        r#"
        struct HiddenCleanupV10;
        impl HiddenCleanupV10 {
            fn perform_v10() { global_mutex_v10().lock(); }
        }
        "#,
    )
    .expect("cross-file Drop helper fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/drop.rs".to_owned(), drop_source),
            ("src/helper.rs".to_owned(), helper_source),
        ],
        &std::collections::BTreeSet::from(["<Drop>"]),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("rich cleanup method lock"));
}

#[test]
fn renamed_cross_file_drop_helper_cannot_hide_rich_abandonment_work() {
    let drop_source = syn::parse_file(
        r#"
        struct HiddenGuardV11;
        impl Drop for HiddenGuardV11 {
            fn drop(&mut self) { hidden_cleanup_v11(); }
        }
        "#,
    )
    .expect("cross-file rich Drop root fixture");
    let helper_source = syn::parse_file(
        r#"
        fn hidden_cleanup_v11() {
            let owner = opaque_owner_v11();
            let _copy = owner.to_owned();
            let _lazy = owner.get_or_init(build_owner_v11);
            let _refcount = std::sync::Arc::clone(global_owner_v11());
            owner.terminalize();
            std::thread::sleep(deadline_v11());
            socket_v11().shutdown();
            eprintln!("rich abandonment cleanup");
        }
        "#,
    )
    .expect("cross-file rich Drop helper fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/drop.rs".to_owned(), drop_source),
            ("src/helper.rs".to_owned(), helper_source),
        ],
        &std::collections::BTreeSet::from(["<Drop>"]),
    );
    for expected in [
        "to_owned",
        "get_or_init",
        "rich cleanup call clone",
        "rich cleanup method terminalize",
        "rich cleanup call sleep",
        "rich cleanup method shutdown",
        "eprintln!",
    ] {
        assert!(
            violations.iter().any(|row| row.contains(expected)),
            "{expected} escaped cross-file Drop reachability: {violations:?}",
        );
    }
}

#[test]
fn renamed_structural_hot_root_rejects_opaque_lazy_and_owned_helpers() {
    let entry = syn::parse_file(
        r#"
        fn orbit_v12(readiness: WorkerBootstrapTokenV1) {
            let _ = readiness;
            opaque_hot_helper_v12();
        }
        "#,
    )
    .expect("opaque structural hot root fixture");
    let helper = syn::parse_file(
        r#"
        fn opaque_hot_helper_v12() {
            let owner = opaque_owner_v12();
            let _copy = owner.to_owned();
            let _lazy = owner.get_or_try_init(build_owner_v12);
        }
        "#,
    )
    .expect("opaque structural hot helper fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/entry.rs".to_owned(), entry),
            ("src/helper.rs".to_owned(), helper),
        ],
        &std::collections::BTreeSet::new(),
    );
    assert!(
        violations.iter().any(|row| row.contains("to_owned")),
        "opaque owned conversion escaped hot-root reachability: {violations:?}",
    );
    assert!(
        violations.iter().any(|row| row.contains("get_or_try_init")),
        "opaque lazy initialization escaped hot-root reachability: {violations:?}",
    );
}
