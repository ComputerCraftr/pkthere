use super::{
    PolicyFinding, PolicyKind, analyze_rust_source, canonical_function_body,
    function_graph_violations,
};
use crate::common::policy::portable_policy::DockerfilePolicy;
use pkthere_repository_policy::function_logic::{MAX_FUNCTION_AST_DEPTH, MAX_RESOLVED_CALL_DEPTH};

fn findings(source: &str, kind: PolicyKind) -> Vec<PolicyFinding> {
    findings_at("fixture.rs", source, kind)
}

pub(super) fn findings_at(path: &str, source: &str, kind: PolicyKind) -> Vec<PolicyFinding> {
    analyze_rust_source(path, source)
        .findings
        .into_iter()
        .filter(|finding| finding.kind == kind)
        .collect()
}

#[test]
fn production_panic_policy_distinguishes_runtime_tests_and_const_assertions() {
    let source = r#"
        const _: () = assert!(true);

        fn runtime(value: Option<u64>) {
            let _value = value.expect("present");
            assert!(true);
        }

        #[cfg(test)]
        mod tests {
            fn test_only(value: Option<u64>) {
                let _value = value.unwrap();
                assert!(true);
            }
        }
    "#;
    assert_eq!(
        findings_at("src/fixture.rs", source, PolicyKind::ProductionPanicSurface,).len(),
        2
    );
}

#[test]
fn coherent_stats_rule_is_syntax_backed() {
    let stats = r#"
        struct Snapshot {
            count: AtomicU64,
        }
    "#;
    assert_eq!(
        findings_at("src/stats.rs", stats, PolicyKind::CoherentStatsAuthority).len(),
        1
    );
}

#[test]
fn test_only_admission_algorithms_cannot_impersonate_production_evidence() {
    let source = r#"
        #[cfg(test)]
        fn renamed_fixture_parser() -> AdmittedWirePacket<'static> {
            AdmittedWirePacket {}
        }
    "#;
    let findings = findings_at(
        "src/worker_support/fake.rs",
        source,
        PolicyKind::SocketLifecycleAuthority,
    );
    assert_eq!(findings.len(), 1);
}

#[test]
fn rollback_cannot_bypass_the_disconnect_postcondition_observer() {
    let source = r#"
        fn rollback_inner(&self, descriptor: &Socket) {
            drop(self.backend.disconnect(descriptor));
        }
    "#;
    assert_eq!(
        findings_at(
            "src/net/managed_socket/association.rs",
            source,
            PolicyKind::SocketLifecycleAuthority,
        )
        .len(),
        1
    );
}

#[test]
fn socket_authority_rejects_boolean_send_selection() {
    let source = r#"
        fn transmit(socket: &Socket, connected: bool, bytes: &[u8], destination: &SockAddr) {
            if connected {
                drop(socket.send(bytes));
            } else {
                drop(socket.send_to(bytes, destination));
            }
        }
        fn indirect(handles: &Handles, socket: &Socket) {
            let connected = handles.listener_connected();
            some_other_send_function(socket, connected);
        }
    "#;
    assert!(
        findings_at(
            "src/fixture.rs",
            source,
            PolicyKind::SocketLifecycleAuthority,
        )
        .len()
            >= 2
    );
}

#[test]
fn socket_authority_rejects_combined_parser_and_flow_mutex_guard_bypasses() {
    let source = r#"
        struct ClientFlowTransactionV1<'a> {
            guard: std::sync::MutexGuard<'a, ()>,
        }

        fn process(spec: &Spec, bytes: &[u8]) {
            let parsed = spec.socket.parser.parse(bytes);
            consume(parsed);
        }
    "#;
    let findings = analyze_rust_source("src/worker.rs", source).findings;
    assert!(
        findings
            .iter()
            .any(|finding| { finding.detail.contains("logical tokens") })
    );
    assert!(
        findings
            .iter()
            .any(|finding| { finding.detail.contains("parse_network") })
    );
}

#[test]
fn topology_reservations_and_drain_timeouts_fail_closed() {
    let source = r#"
        struct TopologyReservationV1<'a> {
            guard: std::sync::MutexGuard<'a, ()>,
        }

        fn reopen_after_io_drain_timeout() {
            let error = IoDrainTimedOut;
            consume(error);
        }
    "#;
    let findings = findings_at(
        "src/net/managed_socket/association.rs",
        source,
        PolicyKind::SocketLifecycleAuthority,
    );
    assert_eq!(findings.len(), 2);
}

#[test]
fn production_socket_timeouts_cannot_replace_readiness_polling() {
    let source = r#"
        fn production(socket: &Socket) {
            socket.set_read_timeout(None);
        }
        #[cfg(test)]
        mod tests {
            fn bounded_witness(socket: &Socket) {
                socket.set_read_timeout(None);
            }
        }
    "#;
    assert_eq!(
        findings_at(
            "src/fixture.rs",
            source,
            PolicyKind::SocketLifecycleAuthority,
        )
        .len(),
        1
    );
    assert!(
        findings_at(
            "tests/support/src/fixture.rs",
            source,
            PolicyKind::SocketLifecycleAuthority,
        )
        .is_empty()
    );
}

#[test]
fn control_stream_timeouts_are_not_misclassified_as_data_plane_sockets() {
    let source = r#"
        fn broker(stream: &TcpStream) {
            stream.set_read_timeout(None);
        }
        fn local() {
            let socket: Socket = make_socket();
            socket.set_write_timeout(None);
        }
    "#;
    let findings = findings_at(
        "src/fixture.rs",
        source,
        PolicyKind::SocketLifecycleAuthority,
    );
    assert_eq!(findings.len(), 1, "findings: {findings:?}");
}

#[test]
fn socket_manager_cannot_carry_test_authority_fields() {
    let field = r#"
        struct SocketManager {
            #[cfg(test)]
            fail_listener_replacement: AtomicBool,
        }
    "#;
    assert_eq!(
        findings_at(
            "src/net/sock_mgr/manager/types.rs",
            field,
            PolicyKind::SocketLifecycleAuthority,
        )
        .len(),
        1
    );
}

#[test]
fn manager_version_policy_rejects_direct_atomic_allocation_and_publication() {
    let source = r#"
        struct Manager {
            version_counter: AtomicU64,
        }
        impl Manager {
            fn publish(&self, prev_ver: u64) -> u64 {
                self.version_counter.try_update(Ordering::Release, Ordering::Relaxed, |value| value.checked_add(1)).unwrap();
                self.version.publish_prechecked(capacity);
                prev_ver + 1
            }
        }
    "#;
    assert!(
        findings_at(
            "src/net/sock_mgr/fixture.rs",
            source,
            PolicyKind::ManagerVersionAuthority,
        )
        .len()
            >= 2
    );
}

#[test]
fn manager_publication_requires_consuming_capacity_token() {
    let source = r#"
        impl SocketManager {
            fn publish_prechecked(&self, capacity: u64) -> StateVersion {
                self.version.publish_prechecked(capacity)
            }
        }
    "#;
    assert_eq!(
        findings_at(
            "src/net/sock_mgr/manager.rs",
            source,
            PolicyKind::ManagerVersionAuthority,
        )
        .len(),
        1
    );

    let literal_lookalike = r#"
        impl SocketManager {
            fn publish_prechecked(&self, capacity: u64) -> StateVersion {
                let _comment = "VersionCapacityGuard before_transition after_transition";
                self.version.publish_prechecked(capacity)
            }
        }
    "#;
    assert_eq!(
        findings_at(
            "src/net/sock_mgr/manager.rs",
            literal_lookalike,
            PolicyKind::ManagerVersionAuthority,
        )
        .len(),
        1,
        "literal text cannot satisfy the consuming version-capacity requirement"
    );
}

#[test]
fn failure_containment_policy_rejects_fail_open_authority_patterns() {
    let source = r#"
        fn swallowed(flow: &Flow) {
            let _reservation = flow.try_reserve_client_flow().ok()?;
        }

        fn catch_all(flow: &Flow) {
            match flow.try_topology_read() {
                Ok(read) => consume(read),
                Err(_) => return,
            }
        }

        fn ignored(reservation: &Reservation, state: &mut State) {
            reservation.validate();
            state.mutate();
        }

        fn conditional_erasure(reservation: &Reservation) {
            if reservation.assert_current().is_err() {
                return;
            }
            mutate();
        }

        fn mutation_erasure(flow: &Flow, reservation: &Reservation) {
            if flow.publish_locked(reservation).is_err() {
                return;
            }
            continue_with_usable_authority();
        }

        fn conditional_catch_all(reservation: &Reservation) {
            if let Err(_) = reservation.assert_current() {
                return;
            }
            mutate();
        }

        fn fatal_then_value() -> Result<Token, Error> {
            publish_process_fatal(format_args!("lost"));
            Ok(Token::new())
        }

        fn blocking_join(handle: JoinHandle<()>) {
            handle.join();
        }

        fn running_producer(&self) {
            self.queue_flush_marker(1);
        }

        fn erased_operation_scope() {
            let _scope = AuditedOperationScope::enter(OperationId::DiagnosticCapturePrefix).ok();
            copy_diagnostic_bytes();
        }
    "#;
    assert_eq!(
        findings_at(
            "src/fixture.rs",
            source,
            PolicyKind::FailureContainmentAuthority,
        )
        .len(),
        4
    );
}

#[test]
fn failure_containment_policy_accepts_typed_and_guarded_paths() {
    let source = r#"
        fn typed(flow: &Flow) -> Result<(), Error> {
            let reservation = flow.try_reserve_client_flow()?;
            reservation.validate()?;
            mutate(reservation);
            Ok(())
        }

        fn terminal_publication_join(supervisor: &Supervisor, handle: JoinHandle<()>) {
            if supervisor.terminal_outcome().is_some() {
                handle.join();
            }
        }
    "#;
    assert!(
        findings_at(
            "src/fixture.rs",
            source,
            PolicyKind::FailureContainmentAuthority,
        )
        .is_empty()
    );
}

#[test]
fn failure_containment_policy_rejects_is_finished_as_join_authority() {
    let source = r#"
        fn bounded_join(handle: JoinHandle<()>) {
            if handle.is_finished() {
                handle.join();
            }
        }
    "#;
    let findings = findings_at(
        "src/fixture.rs",
        source,
        PolicyKind::FailureContainmentAuthority,
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.item == "is_finished()"),
        "missing is_finished polling rejection: {findings:?}"
    );
}

#[test]
fn syntactic_recursion_finds_supported_shapes() {
    let source = r#"
        fn free() { free(); }
        fn qualified() { self::qualified(); }
        impl Owner {
            fn method(&self) { self.method(); }
            fn associated(&self) { Self::associated(self); }
        }
    "#;
    assert_eq!(
        findings(source, PolicyKind::SyntacticDirectRecursion).len(),
        4
    );
}

#[test]
fn syntactic_recursion_ignores_drop_and_external_delegation() {
    let source = r#"
        impl Drop for Owner {
            fn drop(&mut self) {
                drop(self.guard.take());
                std::mem::drop(self.other.take());
            }
        }
        impl Owner {
            fn operation(&self) { external::operation(); other.operation(); }
        }
    "#;
    assert!(findings(source, PolicyKind::SyntacticDirectRecursion).is_empty());
}

#[test]
fn syntactic_recursion_distinguishes_trait_adapters_from_recursive_calls() {
    let source = r#"
        trait Adapter {
            fn load(&self) -> u8;
            fn same(&self, other: u8) -> bool;
        }
        impl Adapter for Owner {
            fn load(&self) -> u8 { self.load(Ordering::SeqCst) }
            fn same(&self, other: u8) -> bool { self.same(other) }
        }
        impl OtherAdapter for Owner {
            fn same(&self, other: u8) -> bool { Owner::same(self, other) }
        }
        impl ReserveAdapter for Owner {
            fn reserve(self) { Owner::reserve(self) }
        }
        impl ConstructorAdapter for Owner {
            fn new() -> Self { Self::new(1) }
        }
    "#;
    assert!(
        findings(source, PolicyKind::SyntacticDirectRecursion).is_empty(),
        "receiver resolution for trait adapters belongs to the resolved call graph, not a name-and-arity guess"
    );
}

#[test]
fn duplicate_logic_normalizes_parameter_and_local_names() {
    let first: syn::ItemFn = syn::parse_str(
        "fn first(input: u64) -> u64 { let incremented = input + 1; incremented * 2 }",
    )
    .expect("parse first duplicate fixture");
    let second: syn::ItemFn =
        syn::parse_str("fn second(value: u64) -> u64 { let next = value + 1; next * 2 }")
            .expect("parse second duplicate fixture");
    assert_eq!(
        canonical_function_body(&first.sig.inputs, &first.block),
        canonical_function_body(&second.sig.inputs, &second.block)
    );
}

#[test]
fn duplicate_logic_has_no_minimum_body_length_escape() {
    let parsed = analyze_rust_source(
        "fixture.rs",
        "fn first(value: u8) -> u8 { value + 1 } \
         fn second(input: u8) -> u8 { input + 1 }",
    );
    let violations = super::duplicate_logic_violations(parsed.functions.iter());
    assert_eq!(violations.len(), 1);
    assert!(violations[0].contains("alpha-equivalent duplicate"));
}

#[test]
fn call_graph_detects_mutual_recursion() {
    let parsed = analyze_rust_source(
        "fixture.rs",
        "fn first() { second(); } fn second() { first(); }",
    );
    let cycles = function_graph_violations(parsed.functions.iter());
    assert!(
        !cycles.is_empty(),
        "mutual recursion must be detected even without a direct self-call"
    );
}

#[test]
fn call_graph_detects_deep_cross_module_recursion() {
    let parsed = analyze_rust_source(
        "fixture.rs",
        "mod first { fn enter() { super::second::continue_cycle(); } } \
         mod second { fn continue_cycle() { super::third::finish(); } } \
         mod third { fn finish() { super::first::enter(); } }",
    );
    let violations = function_graph_violations(parsed.functions.iter());
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("recursive call cycle")),
        "cross-module cycles of more than two functions must be detected"
    );
}

#[test]
fn call_graph_enforces_resolved_depth_without_recursion() {
    let mut source = String::new();
    for index in 0..=MAX_RESOLVED_CALL_DEPTH {
        if index == MAX_RESOLVED_CALL_DEPTH {
            source.push_str(&format!("fn depth_{index}() {{}}"));
        } else {
            source.push_str(&format!("fn depth_{index}() {{ depth_{}(); }}", index + 1));
        }
    }
    let parsed = analyze_rust_source("fixture.rs", &source);
    let violations = function_graph_violations(parsed.functions.iter());
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("resolved call depth exceeds")),
        "deep acyclic helper chains must not bypass the graph bound"
    );
}

#[test]
fn function_policy_enforces_expression_ast_depth() {
    let nesting = MAX_FUNCTION_AST_DEPTH + 1;
    let source = format!(
        "fn deep() {{ let _value = {}1{}; }}",
        "(".repeat(nesting),
        ")".repeat(nesting)
    );
    let parsed = analyze_rust_source("fixture.rs", &source);
    let violations = function_graph_violations(parsed.functions.iter());
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("expression AST depth")),
        "nested AST structure must have an explicit bound"
    );
}

#[test]
fn cfg_overlap_is_semantic_for_recursion_and_duplicates() {
    let parsed = analyze_rust_source(
        "fixture.rs",
        "#[cfg(unix)] fn first() { second(); } \
         #[cfg(target_os = \"linux\")] fn second() { first(); }",
    );
    assert!(
        function_graph_violations(parsed.functions.iter())
            .iter()
            .any(|violation| violation.contains("recursive call cycle")),
        "overlapping cfg predicates must not partition one executable cycle"
    );
}

#[test]
fn call_graph_ignores_explicit_type_qualified_trait_delegation() {
    let parsed = analyze_rust_source(
        "fixture.rs",
        r#"
            trait Adapter { fn load(&self) -> u8; }
            impl Adapter for Owner {
                fn load(&self) -> u8 { <Owner>::load(self, Ordering::SeqCst) }
            }
        "#,
    );
    assert!(function_graph_violations(parsed.functions.iter()).is_empty());
}

#[test]
fn syntax_policies_parse_multiline_attributes_globs_and_ignore_literals() {
    let source = r##"
        const TEXT: &str = r#"#[allow(dead_code)] use super::*;"#;
        #[allow(
            unused_imports,
            clippy::duplicate_mod,
            clippy::large_enum_variant
        )]
        use crate::items::{Thing, *};
        #[expect(clippy::too_many_arguments, reason = "not an exemption")]
        fn hidden_by_expect() {}
    "##;
    assert_eq!(findings(source, PolicyKind::StrictLintSuppression).len(), 2);
    assert_eq!(findings(source, PolicyKind::WildcardImport).len(), 1);
}

#[test]
fn must_use_lint_suppressions_fail_with_exact_ast_identity() {
    let source = r#"
        #[allow(unused_must_use)]
        fn discards_required_result() {}

        #[expect(clippy::let_underscore_must_use)]
        fn hides_underscore_discard() {}
    "#;
    let findings = findings(source, PolicyKind::StrictLintSuppression);
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .any(|finding| finding.detail.contains("unused_must_use"))
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.detail.contains("clippy::let_underscore_must_use"))
    );
}

#[test]
fn implicit_result_discard_is_ast_backed() {
    let source = "fn discard() { let _ = lifecycle.complete(); }";
    let findings = findings(source, PolicyKind::ExplicitDiscard);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].detail.contains("exact terminal action"));
}

#[test]
fn underscore_api_parameter_is_ast_backed() {
    let source = "fn fragmented(_deadline: u64, _: bool) {}";
    let findings = findings(source, PolicyKind::UnusedParameter);
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .all(|finding| finding.detail.contains("exact API role"))
    );
}

#[test]
fn trait_implementation_can_intentionally_ignore_fixed_signature_input() {
    let source = r#"
        trait Visitor { fn stop(&mut self, item: &Item); }
        impl Visitor for Policy {
            fn stop(&mut self, _item: &Item) {}
        }
    "#;
    assert!(findings(source, PolicyKind::UnusedParameter).is_empty());
}

#[test]
fn ignored_error_payload_binding_is_ast_backed() {
    let source = r#"
        fn hidden(result: Result<(Owner, Error, Resource), Failure>) {
            if let Err((_owner, error, _resource)) = result {
                handle(error);
            }
        }
        fn explicit(result: Result<(Owner, Error, Resource), Failure>) {
            if let Err((_, error, _)) = result {
                handle(error);
            }
        }
    "#;
    let findings = findings(source, PolicyKind::IgnoredErrorBinding);
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .all(|finding| finding.detail.contains("terminally process"))
    );
}

#[test]
fn anonymous_large_result_is_ast_backed() {
    let source = "fn fragmented() -> Result<(Owner, Generation, Resource), Error> { todo!() }";
    let findings = findings(source, PolicyKind::AnonymousLargeOutcome);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].detail.contains("3-field tuple"));
}

#[test]
fn anonymous_large_alias_is_ast_backed() {
    let source = "type HiddenOutcomeV1 = (Owner, Generation, Resource);";
    let findings = findings(source, PolicyKind::AnonymousLargeOutcome);
    assert_eq!(findings.len(), 1);
}

#[test]
fn reply_sequence_reservation_rejects_scalar_packet_identity() {
    let source = r#"
        fn reserve(session: SessionId, sequence: u16) -> OutboundReplySequence {
            create_reply(session, sequence)
        }
    "#;
    assert_eq!(
        findings_at(
            "src/net/reply.rs",
            source,
            PolicyKind::ReplySequenceProvenance,
        )
        .len(),
        1
    );
}

#[test]
fn reply_sequence_reservation_accepts_sealed_admission_evidence() {
    let source = r#"
        fn reserve(admitted: AdmittedReplySequenceV1) -> OutboundReplySequence {
            create_reply(admitted)
        }
    "#;
    assert!(
        findings_at(
            "src/net/reply.rs",
            source,
            PolicyKind::ReplySequenceProvenance,
        )
        .is_empty()
    );
}

#[test]
fn exact_duplicates_are_partitioned_by_cfg_domain() {
    let source = r#"
        #[cfg(unix)]
        fn operation() { let value = calculate(); publish(value); publish(value); }
        #[cfg(windows)]
        fn operation() { let value = calculate(); publish(value); publish(value); }
    "#;
    let parsed = analyze_rust_source("fixture.rs", source);
    assert_eq!(parsed.functions.len(), 2);
    assert_ne!(
        parsed.functions[0].cfg_domain,
        parsed.functions[1].cfg_domain
    );
    assert_eq!(parsed.functions[0].body, parsed.functions[1].body);
}

#[test]
fn cfg_test_context_is_classified_from_nested_predicates() {
    let source = r#"
        #[cfg(any(test, feature = "extra-tests"))]
        mod checks {
            fn helper() { let value = calculate(); publish(value); publish(value); }
        }
    "#;
    let parsed = analyze_rust_source("fixture.rs", source);
    assert_eq!(parsed.functions.len(), 1);
    assert!(parsed.functions[0].is_test);
    assert!(parsed.functions[0].cfg_domain.contains("test"));
}

#[test]
#[should_panic(expected = "failed to parse fixture.rs")]
fn malformed_rust_fails_closed() {
    drop(analyze_rust_source("fixture.rs", "fn broken("));
}

#[test]
fn dockerfile_policy_ignores_comments_and_joins_instructions() {
    let parsed = DockerfilePolicy::parse(
        "# RUN cargo clean and target-cpu=native\nRUN cargo build \\\n         --locked\nENV TARGET_CPU=generic\n",
    );
    assert!(!parsed.contains("cargo clean"));
    assert!(!parsed.contains("target-cpu=native"));
    assert!(parsed.contains("cargo build --locked"));
    assert!(parsed.contains("TARGET_CPU=generic"));
}
