use super::hot_path_cross_module_allocation_violations;
use std::collections::BTreeSet;

#[test]
fn canonical_generic_wrapper_must_resolve_to_exact_preallocated_thread_wake() {
    let root = std::env::temp_dir().join(format!(
        "repository-policy-wake-shape-{}",
        std::process::id()
    ));
    std::fs::create_dir(&root).expect("exclusively claim wake-shape fixture directory");
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='wake-shape-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        r#"
        #[cfg(target_os = "linux")]
        mod inherited_linux;
        mod own_file_cfg;
        mod unrestricted;
        mod primitive {
            use std::marker::PhantomData;
            use std::sync::OnceLock as RenamedCellV131;
            pub(super) use std::thread::Thread as RenamedThreadV131;
            pub(super) struct RenamedWakeCellV131<Tag, T> {
                inner: RenamedCellV131<T>,
                tag: PhantomData<Tag>,
            }
            impl<Tag, T> RenamedWakeCellV131<Tag, T> {
                fn get(&self) -> Option<&T> { self.inner.get() }
            }
        }
        mod consumer {
            use super::primitive::{RenamedThreadV131, RenamedWakeCellV131};
            struct RenamedTagV131;
            struct RenamedOwnerV131 {
                wake: RenamedWakeCellV131<RenamedTagV131, RenamedThreadV131>,
            }
            impl RenamedOwnerV131 {
                fn notify(&self) {
                    if let Some(thread) = self.wake.get() { thread.unpark(); }
                }
            }
            impl Drop for RenamedOwnerV131 {
                fn drop(&mut self) { self.notify(); }
            }
            struct ShadowedOwnerV132 {
                wake: RenamedWakeCellV131<RenamedTagV131, RenamedThreadV131>,
            }
            fn replacement_v132() -> RenamedThreadV131 { loop {} }
            impl ShadowedOwnerV132 {
                fn notify(&self) {
                    if let Some(thread) = self.wake.get() {
                        let thread = replacement_v132();
                        thread.unpark();
                    }
                }
            }
            impl Drop for ShadowedOwnerV132 {
                fn drop(&mut self) { self.notify(); }
            }
        }
        mod decoy {
            struct OnceLock<T>(T);
            struct Thread;
            impl Thread { fn unpark(&self) {} }
            struct FalseWakeV133 { inner: OnceLock<Thread> }
            impl FalseWakeV133 { fn get(&self) -> Option<&Thread> { None } }
            struct FalseOwnerV133 { wake: FalseWakeV133 }
        }
        mod retained {
            use std::option::Option as Maybe;
            use std::mem::{self as storage};
            use std::thread::{self};
            struct BorrowedWakeV151 { wake: Maybe<storage::ManuallyDrop<thread::Thread>> }
            impl Drop for BorrowedWakeV151 {
                fn drop(&mut self) {
                    if let Some(thread) = self.wake.as_deref() { thread.unpark(); }
                }
            }
            struct ManuallyDrop<T>(T);
            struct DecoyWakeV152 { wake: Maybe<ManuallyDrop<thread::Thread>> }
            impl Drop for DecoyWakeV152 {
                fn drop(&mut self) {
                    if let Some(thread) = self.wake.as_deref() { thread.unpark(); }
                }
            }
            struct WrongProjectionV153 { wake: Maybe<storage::ManuallyDrop<thread::Thread>> }
            impl Drop for WrongProjectionV153 {
                fn drop(&mut self) {
                    if let Some(thread) = self.wake.get() { thread.unpark(); }
                }
            }
        }
        mod mutating {
            use std::sync::OnceLock;
            use std::thread::Thread;
            struct MutatingWakeV134 { inner: OnceLock<Thread> }
            impl MutatingWakeV134 {
                fn get(&self) -> Option<&Thread> {
                    let observed = self.inner.get();
                    observed
                }
            }
            struct MutatingOwnerV134 { wake: MutatingWakeV134 }
        }
        mod trait_decoy {
            use std::sync::OnceLock;
            use std::thread::Thread;
            trait GetterV135 { fn get(&self) -> Option<&Thread>; }
            struct TraitDecoyWakeV135 { inner: OnceLock<Thread> }
            impl GetterV135 for TraitDecoyWakeV135 {
                fn get(&self) -> Option<&Thread> { self.inner.get() }
            }
            impl TraitDecoyWakeV135 {
                fn get(&self) -> Option<&Thread> {
                    let _rich = String::from("trait impl must not mask inherent get");
                    let observed = self.inner.get();
                    observed
                }
            }
            struct TraitDecoyOwnerV135 { wake: TraitDecoyWakeV135 }
            impl Drop for TraitDecoyOwnerV135 {
                fn drop(&mut self) {
                    if let Some(thread) = self.wake.get() { thread.unpark(); }
                }
            }
        }
        mod foreign_owner {
            use std::sync::OnceLock;
            use std::thread::Thread;
            pub(super) struct SameWakeV136 { inner: OnceLock<Thread> }
        }
        mod foreign_impl_decoy {
            struct SameWakeV136;
            impl SameWakeV136 {
                fn get(&self) -> Option<&std::thread::Thread> { loop {} }
            }
            struct QualifiedOwnerV136 {
                wake: super::foreign_owner::SameWakeV136,
            }
        }
        mod alternatives {
            mod deep {
                struct Marker;
                struct Different;
                #[cfg(target_os = "linux")]
                struct Aligned<T> { value: T }
                #[cfg(not(target_os = "linux"))]
                struct Aligned<T> { value: T }
                #[cfg(target_os = "linux")]
                struct Conflicting<T> { value: T }
                #[cfg(not(target_os = "linux"))]
                struct Conflicting<T> { value: Different }
                struct Overlapping<T> { value: T }
                #[cfg(target_os = "linux")]
                struct Overlapping<T> { value: T }
                struct Constant<const SIZE: usize> { value: Marker }
                #[cfg(target_os = "linux")]
                struct OnlyLinux { value: Marker }
                struct ConditionalField { #[cfg(target_os = "linux")] value: Marker }
                #[cfg_attr(target_os = "linux", cfg(any()))]
                mod conditional_module { struct Hidden { value: super::Marker } }
            }
        }
        "#,
    )
    .unwrap();
    for (file, attributes) in [
        ("inherited_linux.rs", ""),
        ("own_file_cfg.rs", "#![cfg(target_os = \"linux\")]"),
        ("unrestricted.rs", ""),
    ] {
        std::fs::write(
            root.join("src").join(file),
            format!("{attributes}\nstruct External {{ value: u64 }}\n"),
        )
        .unwrap();
    }
    for arguments in [
        vec!["init", "--quiet"],
        vec!["add", "--all"],
        vec![
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "fixture",
        ],
    ] {
        assert!(
            std::process::Command::new("git")
                .args(arguments)
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let index = crate::load(&root).expect("canonical wake fixture");
    assert_canonical_alternative_bindings(&index);
    let wakes = super::indexed_preallocated_wake_fields(&index);
    assert!(wakes.statics.is_empty());
    assert_eq!(
        wakes.owners,
        BTreeSet::from([
            (
                "src/lib.rs::consumer".to_owned(),
                "RenamedOwnerV131".to_owned(),
                "wake".to_owned(),
                "get".to_owned(),
            ),
            (
                "src/lib.rs::consumer".to_owned(),
                "ShadowedOwnerV132".to_owned(),
                "wake".to_owned(),
                "get".to_owned(),
            ),
            (
                "src/lib.rs::mutating".to_owned(),
                "MutatingWakeV134".to_owned(),
                "inner".to_owned(),
                "get".to_owned(),
            ),
            (
                "src/lib.rs::trait_decoy".to_owned(),
                "TraitDecoyWakeV135".to_owned(),
                "inner".to_owned(),
                "get".to_owned(),
            ),
            (
                "src/lib.rs::foreign_owner".to_owned(),
                "SameWakeV136".to_owned(),
                "inner".to_owned(),
                "get".to_owned(),
            ),
            (
                "src/lib.rs::retained".to_owned(),
                "BorrowedWakeV151".to_owned(),
                "wake".to_owned(),
                "as_deref".to_owned()
            ),
            (
                "src/lib.rs::retained".to_owned(),
                "WrongProjectionV153".to_owned(),
                "wake".to_owned(),
                "as_deref".to_owned()
            ),
        ])
    );
    let violations = super::indexed_hot_path_cross_module_allocation_violations(
        &index,
        &BTreeSet::from(["<Drop>"]),
    );
    assert_eq!(violations.len(), 4, "{violations:?}");
    for expected in ["DecoyWakeV152", "WrongProjectionV153"] {
        assert!(
            violations.iter().any(|row| row.contains(expected)),
            "{violations:?}"
        );
    }
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("ShadowedOwnerV132")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("TraitDecoyOwnerV135")),
        "{violations:?}"
    );
    let mut separate_queries = violations;
    separate_queries.extend(super::indexed_hot_path_cross_module_allocation_violations(
        &index,
        &BTreeSet::new(),
    ));
    separate_queries.sort();
    separate_queries.dedup();
    assert_eq!(
        super::indexed_serving_and_drop_allocation_violations(&index),
        separate_queries,
        "sharing immutable analysis must preserve both root domains and missing-root failures"
    );
    drop(index);
    std::fs::remove_dir_all(&root).expect("retire exclusively owned wake-shape fixture");
}

fn assert_canonical_alternative_bindings(index: &crate::RustSemanticIndex) {
    let bindings = crate::semantic_ownership::CanonicalTypeBindings::new(index);
    for source in [
        "src/inherited_linux.rs",
        "src/own_file_cfg.rs",
        "src/unrestricted.rs",
    ] {
        let owner = bindings
            .resolve_shape(source, "<root>", &syn::parse_str("External").unwrap())
            .unwrap();
        let field = bindings.resolve_field(&owner, "value");
        assert_eq!(
            field.is_ok(),
            source == "src/unrestricted.rs",
            "{source}: {field:?}"
        );
    }
    let shape = |spelling: &str| {
        bindings.resolve_shape(
            "src/lib.rs",
            "alternatives::deep",
            &syn::parse_str(spelling).unwrap(),
        )
    };
    let aligned = shape("Aligned<Marker>").expect("disjoint alternative owner");
    let nested_spelling = format!("{}Marker{}", "Aligned<".repeat(32), ">".repeat(32));
    let mut nested = shape(&nested_spelling).expect("deep concrete generic ownership");
    for _ in 0..32 {
        assert_eq!(nested.unique_owner(), aligned.unique_owner());
        assert_eq!(nested.arguments().len(), 1);
        nested = bindings.resolve_field(&nested, "value").unwrap();
    }
    assert_eq!(nested, shape("Marker").unwrap());
    let invalid_nested = format!(
        "{}Aligned<'static, Marker>{}",
        "Aligned<".repeat(32),
        ">".repeat(32)
    );
    assert!(
        shape(&invalid_nested).is_err(),
        "nested unsupported arguments must not disappear"
    );
    assert_eq!(
        bindings.resolve_field(&aligned, "value").unwrap(),
        shape("Marker").unwrap(),
        "every cfg alternative must prove the same concrete authority"
    );
    let conflicting = shape("Conflicting<Marker>").unwrap();
    assert!(bindings.resolve_field(&conflicting, "value").is_err());
    let overlapping = shape("Overlapping<Marker>").unwrap();
    assert!(bindings.resolve_field(&overlapping, "value").is_err());
    assert!(bindings.field_names(&overlapping).is_err());
    let implementation = syn::parse_str("impl<T> Overlapping<T> {}").unwrap();
    assert!(!bindings.inherent_impl_matches_shape(
        "src/lib.rs",
        "alternatives::deep",
        &implementation,
        &overlapping,
    ));
    for erased_argument in [
        "Constant<1>",
        "Constant<2>",
        "Aligned<'static, Marker>",
        "Aligned<Item = Marker>",
        "Aligned<Marker>::Projection<Marker>",
    ] {
        assert!(shape(erased_argument).is_err(), "{erased_argument}");
    }
    let unresolved_const_name = shape("Constant<Marker>").unwrap();
    assert!(
        bindings
            .resolve_field(&unresolved_const_name, "value")
            .is_err()
    );
    for domainless in [
        "OnlyLinux",
        "ConditionalField",
        "conditional_module::Hidden",
    ] {
        let owner = shape(domainless).unwrap();
        assert!(
            bindings.resolve_field(&owner, "value").is_err(),
            "{domainless}"
        );
        assert!(bindings.field_names(&owner).is_err(), "{domainless}");
    }
}

#[test]
fn wake_evidence_is_lexical_and_cannot_survive_pattern_shadows() {
    let rejected = [
        "let (thread, ..) = unrelated(); thread.unpark();",
        "let [thread, ..] = unrelated(); thread.unpark();",
        "let Hidden { thread } = unrelated(); thread.unpark();",
        "if let Some(thread) = unrelated() { thread.unpark(); }",
        "if let Some(thread) = self.nested.wake.get() { thread.unpark(); }",
        "if let Some(thread) = unrelated() && ready() { thread.unpark(); }",
        "match unrelated() { Some(thread) => thread.unpark(), None => {} }",
        "for thread in unrelated() { thread.unpark(); }",
        "invoke(|thread| thread.unpark());",
    ];
    for body in rejected {
        let syntax = syn::parse_file(&format!(
            "mod outer {{ mod inner {{ struct Custody {{ wake: External }} impl Drop for Custody {{ fn drop(&mut self) {{ if let Some(thread) = self.wake.get() {{ {body} }} }} }} }} }}"
        ))
        .unwrap();
        let violations = super::hot_path_cross_module_allocation_violations_with_wakes(
            &[("renamed.rs".to_owned(), &syntax)],
            &[&BTreeSet::from(["<Drop>"])],
            &BTreeSet::from([(
                "renamed.rs::outer::inner".to_owned(),
                "Custody".to_owned(),
                "wake".to_owned(),
                "get".to_owned(),
            )]),
            &BTreeSet::new(),
        );
        assert!(
            violations
                .iter()
                .any(|row| row.contains("rich cleanup method unpark")),
            "{body}: {violations:?}"
        );
    }
    for (body, rejected) in [
        (
            "let thread = unrelated(); if let Some(thread) = self.wake.get() { thread.unpark(); } else { thread.unpark(); }",
            true,
        ),
        (
            "if let Some(thread) = self.wake.get() { { let thread = unrelated(); } thread.unpark(); }",
            false,
        ),
    ] {
        let syntax = syn::parse_file(&format!(
            "struct Custody {{ wake: External }} impl Drop for Custody {{ fn drop(&mut self) {{ {body} }} }}"
        )).unwrap();
        let violations = super::hot_path_cross_module_allocation_violations_with_wakes(
            &[("renamed.rs".to_owned(), &syntax)],
            &[&BTreeSet::from(["<Drop>"])],
            &BTreeSet::from([(
                "renamed.rs".to_owned(),
                "Custody".to_owned(),
                "wake".to_owned(),
                "get".to_owned(),
            )]),
            &BTreeSet::new(),
        );
        assert_eq!(
            violations
                .iter()
                .any(|row| row.contains("rich cleanup method unpark")),
            rejected,
            "{body}: {violations:?}"
        );
    }
}

#[test]
fn shared_allocation_analysis_visits_renamed_nested_roots_in_each_domain() {
    let syntax = syn::parse_file(
        r#"
        mod outer {
            mod inner {
                struct Custody;
                fn serve(readiness: WorkerBootstrapTokenV1) { shared(); }
                impl Drop for Custody { fn drop(&mut self) { shared(); } }
                fn shared() { let text = String::from("still allocating"); }
            }
        }
        "#,
    )
    .expect("nested serving and abandonment roots");
    let sources = [("renamed.rs".to_owned(), syntax)];
    let serving = BTreeSet::new();
    let abandonment = BTreeSet::from(["<Drop>"]);
    let mut separate = hot_path_cross_module_allocation_violations(&sources, &serving);
    assert_eq!(separate.len(), 1, "serving allocation must be discovered");
    let dropped = hot_path_cross_module_allocation_violations(&sources, &abandonment);
    assert_eq!(
        dropped.len(),
        1,
        "abandonment allocation must be discovered"
    );
    separate.extend(dropped);
    separate.sort();
    separate.dedup();
    let borrowed = sources
        .iter()
        .map(|(source, syntax)| (source.clone(), syntax))
        .collect::<Vec<_>>();
    let together = super::hot_path_cross_module_allocation_violations_with_wakes(
        &borrowed,
        &[&serving, &abandonment],
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert_eq!(together, separate);
    assert_eq!(
        together.len(),
        2,
        "root-specific call chains remain separate"
    );
}

#[test]
fn shared_allocation_analysis_rejects_missing_serving_and_drop_roots() {
    let syntax = syn::parse_file("mod deep { mod renamed { fn inert() {} } }").unwrap();
    let sources = [("renamed.rs".to_owned(), &syntax)];
    let serving = BTreeSet::new();
    let abandonment = BTreeSet::from(["<Drop>"]);
    let violations = super::hot_path_cross_module_allocation_violations_with_wakes(
        &sources,
        &[&serving, &abandonment],
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert_eq!(violations.len(), 2);
    assert!(
        violations
            .iter()
            .any(|error| error.starts_with("<structural-drop-root>"))
    );
    assert!(
        violations
            .iter()
            .any(|error| error.starts_with("<structural-hot-root>"))
    );
}

#[test]
fn deep_renamed_serving_root_cannot_hide_cross_file_allocation() {
    let root = syn::parse_file(
        r#"
        mod renamed_outer_v81 {
            mod renamed_inner_v81 {
                fn orbit_v81(readiness: WorkerBootstrapTokenV1) {
                    let _ = readiness;
                    renamed_helper_v81();
                }
            }
        }
        "#,
    )
    .expect("deep renamed hot root");
    let helper =
        syn::parse_file("fn renamed_helper_v81() { let _ = String::from(\"allocation\"); }")
            .expect("renamed allocating helper");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/renamed/deep/root.rs".to_owned(), root),
            ("src/renamed/deep/helper.rs".to_owned(), helper),
        ],
        &BTreeSet::new(),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("String::from"), "{violations:?}");
}

#[test]
fn deep_renamed_drop_cannot_hide_cross_file_rich_cleanup() {
    let root = syn::parse_file(
        "mod deep { struct RenamedGuardV82; impl Drop for RenamedGuardV82 { fn drop(&mut self) { renamed_cleanup_v82(); } } }",
    )
    .expect("deep renamed Drop root");
    let helper =
        syn::parse_file("fn renamed_cleanup_v82() { socket_v82().send_to(&[1], peer_v82()); }")
            .expect("renamed rich cleanup helper");
    let violations = hot_path_cross_module_allocation_violations(
        &[
            ("src/renamed/deep/drop.rs".to_owned(), root),
            ("src/renamed/deep/helper.rs".to_owned(), helper),
        ],
        &BTreeSet::from(["<Drop>"]),
    );
    assert!(violations.iter().any(|row| row.contains("send_to")));
}

#[test]
fn syntax_only_once_lock_spelling_cannot_claim_preallocated_wake_authority() {
    let syntax = syn::parse_file(
        r#"
        struct RenamedPendingWakeV91;
        impl RenamedPendingWakeV91 { fn publish_v91(&self) {} }
        struct RenamedWakeV91 {
            pending: RenamedPendingWakeV91,
            thread: OnceLock<Thread>,
        }
        impl RenamedWakeV91 {
            fn notify(&self) {
                self.pending.publish_v91();
                if let Some(thread) = self.thread.get() { thread.unpark(); }
            }
        }
        struct RenamedGuardV91 { wake: RenamedWakeV91 }
        impl Drop for RenamedGuardV91 {
            fn drop(&mut self) { self.wake.notify(); }
        }
        "#,
    )
    .expect("renamed preallocated wake fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[("src/renamed/deep/wake.rs".to_owned(), syntax)],
        &BTreeSet::from(["<Drop>"]),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("unpark"));
}

#[test]
fn renamed_external_condition_wake_remains_rich_cleanup() {
    let syntax = syn::parse_file(
        r#"
        struct RenamedGuardV92 { wake: Condvar }
        impl Drop for RenamedGuardV92 {
            fn drop(&mut self) { self.wake.notify_one(); }
        }
        "#,
    )
    .expect("renamed condition wake fixture");
    let violations = hot_path_cross_module_allocation_violations(
        &[("src/renamed/deep/condition.rs".to_owned(), syntax)],
        &BTreeSet::from(["<Drop>"]),
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("notify_one"), "{violations:?}");
}
