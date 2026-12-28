pub(in crate::common::atomic_policy) use super::authority_graph;
#[cfg(test)]
pub(in crate::common::atomic_policy) mod authority_graph_tests {
    use crate::common::atomic_policy::authority_policy_support::authority_graph::{
        ProductionAuthorityGraph, assert_stable_send_transactions_own_exact_forward_permits,
        send_authority_order_error,
    };
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn collect_fixture(source: &str) -> ProductionAuthorityGraph {
        let classified_operations = format!(
            r#"
            #[doc = "pkthere-authority-operation|physical-send-lane-acquired"]
            fn acquire_send_lease() {{}}
            #[doc = "pkthere-authority-operation|physical-send-lane-acquired"]
            fn acquire_prepared_send() {{}}
            #[doc = "pkthere-authority-operation|socket-authority-bound"]
            fn acquire_socket() {{}}
            #[doc = "pkthere-authority-operation|protocol-authority-reserved"]
            fn reserve_protocol() {{}}
            #[doc = "pkthere-authority-operation|bounded-send-terminal"]
            fn perform() {{}}
            {source}
            "#,
        );
        let syntax =
            syn::parse_file(&classified_operations).expect("parse authority-graph fixture");
        ProductionAuthorityGraph::from_facts(pkthere_repository_policy::authority_function_facts(
            "fixture.rs",
            &syntax,
            &BTreeSet::from(["StableForwardPermitV1".to_owned()]),
        ))
    }

    #[test]
    fn send_authority_graph_rejects_order_and_release_inversions() {
        let graph = collect_fixture(
            r#"
            fn inverted(permit: StableForwardPermitV1<'_>) {
                reserve_protocol();
                let send_lease = socket.acquire_send_lease();
                acquire_socket();
                perform();
                drop(send_lease);
                drop(reservation);
                drop(permit);
            }
            "#,
        );
        let error = send_authority_order_error(graph.unique("inverted"))
            .expect("inverted send must fail the authority graph");
        assert!(
            error.contains("acquire socket, transfer it, reserve protocol"),
            "unexpected authority-order rejection: {error}"
        );
    }

    #[test]
    fn send_authority_graph_tracks_a_resource_owning_cached_lease_wrapper() {
        let graph = collect_fixture(
            r#"
            fn wrapped(permit: StableForwardPermitV1<'_>) {
                let cached_send = cache.acquire_prepared_send(handles);
                let CachedSendLeaseV1 { socket: send_lease, .. } = cached_send;
                let stable_send = StableSendV1::new(permit)
                    .acquire_socket(send_lease)
                    .reserve_protocol(reservation);
                stable_send.perform(operation);
            }
            "#,
        );
        assert_eq!(send_authority_order_error(graph.unique("wrapped")), None);
    }

    #[test]
    fn stable_authority_graph_follows_unique_helpers_transitively() {
        let graph = collect_fixture(
            r#"
            fn stable(permit: StableForwardPermitV1<'_>) { hidden_helper(); drop(permit); }
            fn hidden_helper() { state.lock(); }
            "#,
        );
        let reachable = graph.reachable_from(graph.unique("stable"));
        assert!(reachable.iter().any(|function| {
            function.name == "hidden_helper" && function.body_identifiers.contains("lock")
        }));
    }

    #[test]
    fn stable_send_transaction_discovery_rejects_optional_snapshot_authority() {
        let fixture = syn::parse_file(
            r#"
            struct StableSendResourcesV1;
            struct StableForwardPermitV1<'a>(&'a ());
            struct DiscoveredStableSendTransactionV1<'a> {
                resources: StableSendResourcesV1,
                stable_permit: Option<StableForwardPermitV1<'a>>,
            }
            "#,
        )
        .expect("parse optional stable-authority fixture");
        let production = vec![(PathBuf::from("fixture.rs"), fixture)];
        let rejection = std::panic::catch_unwind(|| {
            assert_stable_send_transactions_own_exact_forward_permits(&production);
        });
        assert!(
            rejection.is_err(),
            "an Option-wrapped forward permit must not satisfy stable-send authority discovery"
        );
    }

    #[test]
    fn checkpoint_evidence_requires_an_actual_checkpoint_call() {
        let graph = collect_fixture(
            r#"
            enum PipelineStage { BeforeSend }
            fn decorative_only() { let _name = "PipelineStage::BeforeSend"; }
            fn actual() { checkpoint(true, PipelineStage::BeforeSend); }
            "#,
        );
        assert!(
            !graph
                .unique("decorative_only")
                .events
                .contains(&"checkpoint:BeforeSend".to_string())
        );
        assert!(
            graph
                .unique("actual")
                .events
                .contains(&"checkpoint:BeforeSend".to_string())
        );
    }
}
pub(in crate::common::atomic_policy) mod authority_identity {
    use crate::common::canonical_rust_index;

    pub(in crate::common::atomic_policy) fn assert_authority_instances_use_stable_generation_identity()
     {
        let violations = pkthere_repository_policy::authority_identity_violations(
            canonical_rust_index::index().semantic(),
        );
        assert_negative_control();
        assert!(
            violations.is_empty(),
            "authority instances use reusable pointer/descriptor identities:\n{}",
            violations.join("\n")
        );
    }

    fn assert_negative_control() {
        let fixture = syn::parse_file(
            r#"
            #[doc = "pkthere-semantic-classification|authority-instance-identity"]
            struct AuthorityInstance {
                id: AuthorityId, flow: u64, direction: u64, kind: u64, session: u64,
            }
            fn pointer_identity(value: &std::sync::Arc<Value>) -> AuthorityInstance {
                AuthorityInstance {
                    id: AuthorityId::SocketDescriptor,
                    flow: std::sync::Arc::as_ptr(value) as usize as u64,
                    direction: 0,
                    kind: 0,
                    session: 0,
                }
            }
            "#,
        )
        .expect("parse pointer-derived authority identity fixture");
        let violations = pkthere_repository_policy::authority_identity_syntax_violations(
            "pointer_identity_fixture.rs",
            &fixture,
        );
        assert_eq!(
            violations.len(),
            1,
            "pointer-derived identity negative control must fail exactly once: {:?}",
            violations
        );
    }

    #[test]
    fn definition_ownership_uses_recursive_exact_ast_identifiers() {
        let syntax = syn::parse_file(
            "struct BufferedPayloadSendLease; mod nested { struct BufferedPayload; }",
        )
        .expect("parse exact-definition fixture");
        assert!(crate::common::rust_semantics::defines_type(
            &syntax,
            "BufferedPayload"
        ));
        assert!(!crate::common::rust_semantics::defines_type(
            &syntax, "Buffered"
        ));
        assert!(!crate::common::rust_semantics::defines_type(
            &syntax, "Payload"
        ));
    }
}
