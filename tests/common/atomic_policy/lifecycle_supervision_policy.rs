pub(in crate::common::atomic_policy) use super::lifecycle_surface;
pub(in crate::common::atomic_policy) mod lifecycle_surface_supervised_threads {
    pub(in crate::common::atomic_policy) use pkthere_repository_policy::lifecycle_policy::collect_supervised_thread_boundaries;
}
#[cfg(test)]
pub(in crate::common::atomic_policy) mod lifecycle_surface_additional_reachability_tests {
    use crate::common::atomic_policy::lifecycle_supervision_policy::lifecycle_surface::{
        hot_path_cross_module_allocation_violations, lazy_initialization_violations,
        transitive_implicit_drop_cascade_violations,
    };

    #[test]
    fn renamed_lazy_initialization_variants_are_rejected() {
        let syntax = syn::parse_file(
            r#"
            fn renamed_lazy_v9(option: &mut Option<Vec<u8>>, map: &mut MapV9) {
                option.get_or_insert(Vec::new());
                option.get_or_insert_with(Vec::new);
                map.entry(1).or_insert(Vec::new());
                map.entry(2).or_insert_with(Vec::new);
                map.entry(3).or_default();
            }
            "#,
        )
        .expect("renamed lazy initialization fixture");
        let violations = lazy_initialization_violations(&syntax);
        assert_eq!(violations.len(), 5, "{violations:?}");
    }

    #[test]
    fn unclassified_drop_cannot_hide_a_transitive_destructor_cascade() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedNestedResourceV14 { values: Vec<String> }
            struct RenamedOuterGuardV14 { nested: Option<RenamedNestedResourceV14> }
            impl Drop for RenamedOuterGuardV14 { fn drop(&mut self) {} }
            "#,
        )
        .expect("unclassified transitive implicit destructor fixture");
        let violations = transitive_implicit_drop_cascade_violations(
            &[("fixture.rs".to_owned(), syntax)],
            &std::collections::BTreeMap::new(),
        );
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations[0].contains("RenamedNestedResourceV14"),
            "{violations:?}"
        );
    }

    #[test]
    fn unclassified_drop_does_not_treat_transitive_borrow_as_owned_cleanup() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedNestedBorrowV14<'a> { storage: &'a mut Vec<String> }
            struct RenamedBorrowingGuardV14<'a> { nested: Option<RenamedNestedBorrowV14<'a>> }
            impl Drop for RenamedBorrowingGuardV14<'_> { fn drop(&mut self) {} }
            "#,
        )
        .expect("unclassified transitive borrowed destructor fixture");
        assert!(
            transitive_implicit_drop_cascade_violations(
                &[("fixture.rs".to_owned(), syntax)],
                &std::collections::BTreeMap::new(),
            )
            .is_empty(),
            "a transitive borrowed container cannot cascade destruction of its pointee",
        );
    }

    #[test]
    fn renamed_returned_receiver_cannot_hide_cross_file_drop_allocation() {
        let drop_source = syn::parse_file(
            r#"
            struct ReturnedGuardV13;
            impl Drop for ReturnedGuardV13 {
                fn drop(&mut self) {
                    let helper = build_returned_helper_v13();
                    helper.observe_v13();
                }
            }
            "#,
        )
        .expect("returned-receiver Drop root fixture");
        let helper_source = syn::parse_file(
            r#"
            struct ReturnedHelperV13;
            fn build_returned_helper_v13() -> ReturnedHelperV13 { ReturnedHelperV13 }
            impl ReturnedHelperV13 {
                fn observe_v13(&self) { let _storage = Vec::<u8>::new(); }
            }
            "#,
        )
        .expect("returned-receiver allocating helper fixture");
        let violations = hot_path_cross_module_allocation_violations(
            &[
                ("src/drop.rs".to_owned(), drop_source),
                ("src/helper.rs".to_owned(), helper_source),
            ],
            &std::collections::BTreeSet::from(["<Drop>"]),
        );
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("Vec::new"), "{violations:?}");
    }

    #[test]
    fn renamed_typed_local_receiver_cannot_hide_hot_path_allocation() {
        let entry = syn::parse_file(
            r#"
            fn orbit_v13(readiness: WorkerBootstrapTokenV1) {
                let _ = readiness;
                let helper: TypedHelperV13 = TypedHelperV13::new();
                helper.observe_v13();
            }
            "#,
        )
        .expect("typed-local structural hot root fixture");
        let helper = syn::parse_file(
            r#"
            struct TypedHelperV13;
            impl TypedHelperV13 {
                fn new() -> Self { Self }
                fn observe_v13(&self) { let _message = String::from("allocated"); }
            }
            "#,
        )
        .expect("typed-local allocating helper fixture");
        let violations = hot_path_cross_module_allocation_violations(
            &[
                ("src/entry.rs".to_owned(), entry),
                ("src/helper.rs".to_owned(), helper),
            ],
            &std::collections::BTreeSet::new(),
        );
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("String::from"), "{violations:?}");
    }
}
#[cfg(test)]
pub(in crate::common::atomic_policy) mod lifecycle_surface_tests_drop_and_packet_fixtures {
    use crate::common::atomic_policy::lifecycle_supervision_policy::lifecycle_surface::{
        cross_thread_lane_packet_violations_in_sources, fixed_abandonment_drop_violations,
        hot_path_cross_module_allocation_violations, packet_finality_surface_violation,
        production_drop_allocation_violations, structurally_packet_finality_owners,
        transitive_implicit_drop_cascade_violations,
    };

    #[test]
    fn renamed_rich_drop_cleanup_is_rejected() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedGuardV9;
            impl Drop for RenamedGuardV9 {
                fn drop(&mut self) {
                    self.publish_terminal_response();
                    format!("rich cleanup");
                }
            }
            "#,
        )
        .expect("rich Drop fixture");
        let owners = std::collections::BTreeMap::from([(
            ("fixture.rs", "RenamedGuardV9"),
            std::collections::BTreeSet::from(["latch_fixed_code"]),
        )]);
        let violations = fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners);
        assert_eq!(
            violations,
            vec![
                "RenamedGuardV9::drop calls publish_terminal_response".to_owned(),
                "RenamedGuardV9::drop calls format!".to_owned(),
                "RenamedGuardV9::drop classification permits stale call latch_fixed_code"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn allowed_drop_method_name_on_foreign_receiver_is_rejected() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedGuardV10;
            impl Drop for RenamedGuardV10 {
                fn drop(&mut self) {
                    let foreign = ForeignAuthorityV10::new();
                    foreign.store(1);
                }
            }
            "#,
        )
        .expect("wrong-receiver Drop fixture");
        let owners = std::collections::BTreeMap::from([(
            ("fixture.rs", "RenamedGuardV10"),
            std::collections::BTreeSet::from(["new", "store"]),
        )]);
        let violations = fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations[0].contains("non-self authority"),
            "{violations:?}"
        );
    }

    #[test]
    fn match_bound_owner_from_self_remains_exact_self_authority() {
        let syntax = syn::parse_file(
            r#"
            enum ExactGuardV11 { Armed { owner: Option<ExactOwnerV11> } }
            struct ExactOwnerV11;
            impl Drop for ExactGuardV11 {
                fn drop(&mut self) {
                    let armed = match self {
                        Self::Armed { owner } => owner.is_some(),
                    };
                    if armed { publish_fixed(); }
                }
            }
            "#,
        )
        .expect("self match-bound Drop fixture");
        let owners = std::collections::BTreeMap::from([(
            ("fixture.rs", "ExactGuardV11"),
            std::collections::BTreeSet::from(["is_some", "publish_fixed"]),
        )]);
        assert!(fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners).is_empty());
    }

    #[test]
    fn fixed_drop_may_publish_through_an_immutable_alias_of_its_own_field() {
        let syntax = syn::parse_file(
            r#"
            struct FixedEvidenceV9 { owner: Option<FixedSinkV9> }
            struct FixedSinkV9;
            impl FixedSinkV9 { fn publish_fixed(&self) {} }
            impl Drop for FixedEvidenceV9 {
                fn drop(&mut self) {
                    if let Some(owner) = self.owner.as_ref() {
                        owner.publish_fixed();
                    }
                }
            }
            "#,
        )
        .expect("fixed borrowed evidence fixture");
        let owners = std::collections::BTreeMap::from([(
            ("fixture.rs", "FixedEvidenceV9"),
            std::collections::BTreeSet::from(["as_ref", "publish_fixed"]),
        )]);
        assert!(
            fixed_abandonment_drop_violations("fixture.rs", &syntax, &owners).is_empty(),
            "an immutable alias of a self-owned evidence sink is not foreign authority"
        );
    }

    #[test]
    fn renamed_allocating_drop_is_rejected_production_wide() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedDropV9;
            impl Drop for RenamedDropV9 {
                fn drop(&mut self) {
                    let _message = format!("rich");
                    let _arguments = format_args!("rich");
                    let _storage = Box::new(1_u8);
                    let _owned = "drop".to_string();
                    let mut retained = Vec::new();
                    retained.push(1_u8);
                    let _collected = [1_u8].into_iter().collect::<Vec<_>>();
                }
            }
            "#,
        )
        .expect("allocating Drop fixture");
        let violations = production_drop_allocation_violations(&syntax);
        assert_eq!(violations.len(), 7, "{violations:?}");
    }

    #[test]
    fn renamed_drop_alternate_heap_constructors_are_rejected_production_wide() {
        let syntax = syn::parse_file(
            r#"
            struct AlternateDropV9 { bytes: Vec<u8> }
            impl Drop for AlternateDropV9 {
                fn drop(&mut self) {
                    let _pinned = Box::pin(9_u8);
                    let _copy = self.bytes.to_vec();
                    let _set = std::collections::BTreeSet::<u8>::from_iter([1]);
                }
            }
            "#,
        )
        .expect("alternate Drop allocation fixture");
        let violations = production_drop_allocation_violations(&syntax);
        assert_eq!(violations.len(), 3, "{violations:?}");
    }

    #[test]
    fn renamed_default_and_from_heap_constructors_are_rejected_production_wide() {
        let syntax = syn::parse_file(
            r#"
            struct ConstructorDropV10;
            impl Drop for ConstructorDropV10 {
                fn drop(&mut self) {
                    let _queue = VecDeque::from([1_u8]);
                    let _map = HashMap::<u8, u8>::default();
                    let _heap = BinaryHeap::from([1_u8]);
                }
            }
            "#,
        )
        .expect("default/from Drop allocation fixture");
        let violations = production_drop_allocation_violations(&syntax);
        assert_eq!(violations.len(), 3, "{violations:?}");
    }

    #[test]
    fn renamed_drop_allocation_hidden_behind_helpers_is_rejected() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedDropV10;
            fn hidden_free_cleanup() { let _storage = Vec::<u8>::new(); }
            impl RenamedDropV10 {
                fn hidden_method_cleanup(&self) { let _message = "drop".to_owned(); }
            }
            impl Drop for RenamedDropV10 {
                fn drop(&mut self) {
                    hidden_free_cleanup();
                    self.hidden_method_cleanup();
                }
            }
            "#,
        )
        .expect("transitively allocating Drop fixture");
        let violations = production_drop_allocation_violations(&syntax);
        assert_eq!(violations.len(), 2, "{violations:?}");
    }

    #[test]
    fn renamed_drop_helper_cannot_hide_lock_wake_or_socket_io() {
        let syntax = syn::parse_file(
            r#"
            struct RenamedAuthorityV12 { armed: bool }
            fn hidden_rich_abandonment() {
                let _guard = authority.lock();
                signal.wake();
                socket.send_to(&[1], peer);
                unsafe { libc::ioctl(fd, operation); }
            }
            impl Drop for RenamedAuthorityV12 {
                fn drop(&mut self) {
                    if self.armed { hidden_rich_abandonment(); }
                }
            }
            "#,
        )
        .expect("transitive rich Drop-effect fixture");
        let sources = vec![("src/renamed.rs".to_owned(), syntax)];
        let violations = hot_path_cross_module_allocation_violations(
            &sources,
            &std::collections::BTreeSet::from(["<Drop>"]),
        );
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("lock")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("wake")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("send_to")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("libc::ioctl")),
            "{violations:?}"
        );
    }

    #[test]
    fn prepared_bound_publication_typestates_are_allocation_free_and_latch_only() {
        let syntax = syn::parse_file(
            r#"
            struct PreparedPublicationV17 {
                resource: ManuallyDrop<Vec<u8>>,
                terminal: bool,
            }
            struct LifecycleV17;
            struct BoundPublicationV17 {
                prepared: ManuallyDrop<PreparedPublicationV17>,
                lifecycle: ManuallyDrop<LifecycleV17>,
                terminal: bool,
            }
            impl PreparedPublicationV17 {
                fn bind(self, lifecycle: LifecycleV17) -> BoundPublicationV17 {
                    BoundPublicationV17 {
                        prepared: ManuallyDrop::new(self),
                        lifecycle: ManuallyDrop::new(lifecycle),
                        terminal: false,
                    }
                }
            }
            impl BoundPublicationV17 {
                fn activate(mut self) {
                    self.terminal = true;
                    core::mem::forget(self);
                }
            }
            impl Drop for PreparedPublicationV17 {
                fn drop(&mut self) {
                    if !self.terminal { latch_fixed(); }
                }
            }
            impl Drop for BoundPublicationV17 {
                fn drop(&mut self) {
                    if !self.terminal { latch_fixed(); }
                }
            }
            "#,
        )
        .expect("prepared/bound publication positive fixture");
        let sources = vec![("src/renamed_publication.rs".to_owned(), syntax.clone())];
        assert!(
            hot_path_cross_module_allocation_violations(
                &sources,
                &std::collections::BTreeSet::from(["activate"]),
            )
            .is_empty(),
            "bound publication activation must be allocation-free"
        );
        let owners = std::collections::BTreeMap::from([
            (
                ("src/renamed_publication.rs", "PreparedPublicationV17"),
                std::collections::BTreeSet::from(["latch_fixed"]),
            ),
            (
                ("src/renamed_publication.rs", "BoundPublicationV17"),
                std::collections::BTreeSet::from(["latch_fixed"]),
            ),
        ]);
        assert!(
            fixed_abandonment_drop_violations("src/renamed_publication.rs", &syntax, &owners,)
                .is_empty(),
            "prepared/bound abandonment may only latch fixed evidence"
        );
    }

    #[test]
    fn prepared_bound_publication_cannot_allocate_or_cleanup_from_activate_or_drop() {
        let syntax = syn::parse_file(
            r#"
            struct PreparedPublicationV18 { terminal: bool }
            struct BoundPublicationV18 { terminal: bool }
            impl BoundPublicationV18 {
                fn activate(self) { let _late = Vec::<u8>::new(); }
            }
            impl Drop for PreparedPublicationV18 {
                fn drop(&mut self) { if !self.terminal { finish_protocol(); } }
            }
            impl Drop for BoundPublicationV18 {
                fn drop(&mut self) { if !self.terminal { socket.send_to(&[1], peer); } }
            }
            "#,
        )
        .expect("prepared/bound publication negative fixture");
        let sources = vec![("src/renamed_publication.rs".to_owned(), syntax.clone())];
        let hot = hot_path_cross_module_allocation_violations(
            &sources,
            &std::collections::BTreeSet::from(["activate"]),
        );
        assert!(
            hot.iter().any(|violation| violation.contains("Vec::new")),
            "{hot:?}"
        );
        let owners = std::collections::BTreeMap::from([
            (
                ("src/renamed_publication.rs", "PreparedPublicationV18"),
                std::collections::BTreeSet::new(),
            ),
            (
                ("src/renamed_publication.rs", "BoundPublicationV18"),
                std::collections::BTreeSet::new(),
            ),
        ]);
        let drop_violations =
            fixed_abandonment_drop_violations("src/renamed_publication.rs", &syntax, &owners);
        assert!(
            drop_violations
                .iter()
                .any(|violation| violation.contains("finish_protocol")),
            "{drop_violations:?}"
        );
        assert!(
            drop_violations
                .iter()
                .any(|violation| violation.contains("send_to")),
            "{drop_violations:?}"
        );
    }

    #[test]
    fn failed_prepare_bind_or_activate_cannot_implicitly_destroy_retained_publication_owners() {
        let syntax = syn::parse_file(
            r#"
            #[doc = "pkthere-semantic-classification|consuming-transaction"]
            struct RenamedPreparedPublicationV19 { physical: Vec<u8> }
            #[doc = "pkthere-semantic-classification|consuming-transaction"]
            struct RenamedBoundPublicationV19 { lifecycle: Vec<u8> }
            impl RenamedPreparedPublicationV19 {
                fn advance(self) -> Result<RenamedBoundPublicationV19, FailureV19> {
                    Err(FailureV19)
                }
            }
            impl RenamedBoundPublicationV19 {
                fn commit(self) -> Result<(), FailureV19> { Err(FailureV19) }
            }
            struct FailureV19;
            "#,
        )
        .expect("fallible publication retention fixture");
        let violations = transitive_implicit_drop_cascade_violations(
            &[("src/renamed_publication.rs".to_owned(), syntax)],
            &std::collections::BTreeMap::new(),
        );
        assert!(
            violations.iter().any(|violation| {
                violation.contains("RenamedPreparedPublicationV19") && violation.contains("Vec")
            }),
            "{violations:?}"
        );
        assert!(
            violations.iter().any(|violation| {
                violation.contains("RenamedBoundPublicationV19") && violation.contains("Vec")
            }),
            "{violations:?}"
        );
    }

    #[test]
    fn renamed_packet_finality_splits_are_structurally_rejected() {
        let owner = syn::parse_file(
            r#"#[doc = "pkthere-semantic-classification|packet-finality-owner"]
            struct Q { anything: RenamedPacketStorageV91, unrelated: RenamedStatsFrontierV91 }"#,
        )
        .expect("neutral packet-finality owner");
        assert_eq!(
            structurally_packet_finality_owners(&owner),
            std::collections::BTreeSet::from(["Q".to_owned()])
        );
        for signature in [
            syn::parse_str::<syn::Signature>(
                "fn settle_fragment(&mut self, recorder: &mut StatsRecorder)",
            )
            .expect("mutable stats split"),
            syn::parse_str::<syn::Signature>(
                "fn resolve(self, recorder: &mut StatsRecorder) -> Option<ReceiveBufferOwnerV1>",
            )
            .expect("bare buffer split"),
        ] {
            assert!(packet_finality_surface_violation(true, &signature));
        }
        let sealed = syn::parse_str::<syn::Signature>(
            "fn resolve(self, recorder: &mut StatsRecorder, returns: &mut ReceiveBufferLocalReturnsV1) -> std::io::Result<()>"
        )
        .expect("sealed packet finality");
        assert!(!packet_finality_surface_violation(true, &sealed));
    }

    #[test]
    fn renamed_lane_payload_and_stats_owners_fail_transitively() {
        let syntax = syn::parse_file(
            r#"
            #[doc = "pkthere-semantic-classification|packet-finality-owner"]
            struct RenamedPacketV9 { payload: OpaquePacketV9 }
            #[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
            struct RenamedStatsV9 { stats: OpaqueStatsV9 }
            struct HiddenEnvelopeV9 { packet: RenamedPacketV9 }
            struct HiddenLaneV9 {
                packets: DeferredSpscProducerV1<HiddenEnvelopeV9, 1>,
                stats: DeferredSpscConsumerV1<RenamedStatsV9, 1>,
            }
            "#,
        )
        .expect("parse packet-lane negative fixture");
        let violations = cross_thread_lane_packet_violations_in_sources(&[(
            "src/renamed_lane.rs".to_owned(),
            syntax,
        )]);
        assert_eq!(violations.len(), 2, "{violations:?}");
    }

    #[test]
    fn same_named_tooling_function_cannot_alias_an_owned_runtime_method() {
        let tooling = syn::parse_file("fn load() {}\nfn authorize_syscall() { load(); }")
            .expect("tooling identity fixture");
        let runtime = syn::parse_file(
            "struct RenamedAtomicOwnerV47; impl RenamedAtomicOwnerV47 { fn load(&self) { let _ = String::from(\"allocated\"); } }",
        )
        .expect("owned runtime identity fixture");
        let violations = hot_path_cross_module_allocation_violations(
            &[
                (
                    "tools/renamed_policy_v9/deep/fixture.rs".to_owned(),
                    tooling,
                ),
                (
                    "src/renamed_runtime_v47/deep/fixture.rs".to_owned(),
                    runtime,
                ),
            ],
            &std::collections::BTreeSet::from(["authorize_syscall"]),
        );
        assert!(violations.is_empty(), "{violations:?}");
    }
}
