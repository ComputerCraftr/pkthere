use super::{
    DeferredUpstreamControlKindV1, DeferredUpstreamControlRequestV1,
    RejectedDeferredControlPublicationV1, deferred_upstream_control_lanes_v1,
    tx_pool_control_lanes_v1,
};
use crate::allocation_test_support::count_allocations;
#[cfg(all(not(loom), not(miri)))]
use crate::cli::SupportedProtocol;
#[cfg(all(not(loom), not(miri)))]
use crate::endpoint::LogicalEndpoint;
#[cfg(all(not(loom), not(miri)))]
use crate::flow_state::DeferredPeerControl;
#[cfg(all(not(loom), not(miri)))]
use crate::net::framing_shim::ResetRequired;
#[cfg(all(not(loom), not(miri)))]
use crate::net::icmp_sequence::{
    DeferredDataControlOutcome, IcmpSequenceArenaOwnerV1, claim_prepared_outbound_session,
    install_outbound_request_session,
};
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::test_support::forwarding_handles;
#[cfg(all(not(loom), not(miri)))]
use crate::worker_support::{StableProtocolReservationV1, WorkerSendCapabilityV1};
#[cfg(all(not(loom), not(miri)))]
use std::num::NonZeroU64;
#[cfg(all(not(loom), not(miri)))]
use std::time::Instant;

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|allocation-drop-rejected-completed-control-request|drop"]
fn rejected_actual_completed_reset_request_drops_without_heap_work() {
    let zero = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let mut handles = forwarding_handles(SupportedProtocol::UDP, zero, zero);
    handles.route.upstream.upstream_local_filter =
        LogicalEndpoint::from_socket_addr_with_id(zero, 0);
    let send = WorkerSendCapabilityV1::new(true, 0, &handles).unwrap();
    assert!(send.expected_upstream_ack_destination(&handles).is_err());
    let arena = IcmpSequenceArenaOwnerV1::new();
    let session = SessionId::new(41).unwrap();
    install_outbound_request_session(&arena, session).unwrap();
    let worker = arena.worker_capability();
    let armed = claim_prepared_outbound_session(&worker, session)
        .unwrap()
        .acquire_protocol()
        .unwrap()
        .arm_data_evidence()
        .unwrap();
    let reset = ResetRequired::new(session, 0, None, NonZeroU64::new(43).unwrap());
    assert_eq!(
        worker.defer_outbound_data_control(
            session,
            DeferredPeerControl::ResetRequired {
                control: reset,
                observed_at: Instant::now(),
            }
        ),
        DeferredDataControlOutcome::Deferred
    );
    let completed = armed
        .complete_success_with_control_for_test()
        .unwrap()
        .expect("actual completed reset");
    let owner = match completed.into_request(super::DeferredCompletionRequestSinkV1 {
        send: &send,
        bundle: &handles,
    }) {
        Err(rejected) => rejected,
        Ok(_) => panic!("unresolved route must reject completed reset"),
    };
    let owner: crate::net::icmp_sequence::RejectedCompletedControlRequestV1 = owner;
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
}
use crate::authority::clone_shared_owner;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::WorkerFlowMode::SharedFlow;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::session_controls::PendingTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::TxPoolControlRequestV1;
use crate::control_plane::session_controls::ack_publication::BoundPendingTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::ack_publication::BoundTxHandshakeAckPublicationProgressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxPoolHandshakeDispatchV1;
use crate::control_plane::session_controls::ack_publication::TxPoolFlowOwnerReturnV1;
use crate::control_plane::session_controls::send_publication::BoundTxControlSendTaskPublicationV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
#[cfg(not(miri))]
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::flow_state::SessionActivationSequenceEvidenceV1;
#[cfg(not(miri))]
use crate::flow_state::TxPoolMaintenanceAttemptV1::Completed;
use crate::flow_state::activate_upstream_session;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::SessionKey;
use crate::net::payload::ControlPacketProxyV1;
#[cfg(not(miri))]
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::ShutdownControllerV1;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
#[cfg(not(miri))]
use crate::worker_support::test_support::unused_manager;

fn control_proxy() -> ControlPacketProxyV1 {
    ControlPacketProxyV1::from_received_packet(None, std::time::Instant::now())
}

#[cfg(not(miri))]
fn prepared_reserve_send_for_shutdown(
    session: u64,
) -> (
    std::sync::Arc<FlowRuntimeStateV1>,
    IcmpSequenceControlOwnersV1,
    PreparedReplyIdControlSendV1,
) {
    let flow =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
    activate_upstream_session(&flow, session);
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("shutdown duplicate sequence owners");
    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind shutdown duplicate peer")
        .local_addr()
        .expect("shutdown duplicate peer address");
    let cfg = test_config(Default);
    let maintenance = sequences
        .reserve_tx_maintenance(0, &flow, &unused_manager(peer), &cfg)
        .expect("bind shutdown duplicate maintenance")
        .execute()
        .expect("stage shutdown duplicate reserve");
    let Completed(installation) = maintenance else {
        panic!("shutdown duplicate reserve maintenance must complete");
    };
    assert!(matches!(
        installation
            .install()
            .expect("install shutdown duplicate sequence window"),
        crate::control_plane::TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: 1,
            packet_retired: false,
        }
    ));
    let task = flow
        .prepare_due_reply_id_control_send_control_plane(
            sequences
                .upstream_worker_capability_ref(0)
                .expect("shutdown duplicate sequence capability"),
        )
        .expect("prepare shutdown duplicate send")
        .expect("shutdown duplicate send must be due");
    (flow, sequences, task)
}

#[test]
fn tx_control_endpoints_are_bound_to_unique_worker_thread_ids() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(4, &wake).expect("Tx-control lanes");
    let _client_zero = bootstrap.take_worker(0).expect("client worker zero");
    assert!(bootstrap.take_worker(0).is_err());
    let _upstream_zero = bootstrap.take_worker(1).expect("upstream worker zero");
    let _client_one = bootstrap.take_worker(2).expect("client worker one");
    let _upstream_one = bootstrap.take_worker(3).expect("upstream worker one");
    let _control = bootstrap.take_control_plane().expect("control owner");
}

#[test]
#[doc = "pkthere-allocation-supplement|reserve-ack-flow-owner-return-v1"]
fn handshake_ack_flow_owner_returns_through_its_exact_preallocated_lane() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("Tx-control lanes");
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let mut worker = bootstrap
        .take_worker(0)
        .expect("worker endpoint")
        .bind_flow_owner(clone_shared_owner(&flow));
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let moved = worker
        .flow
        .take()
        .expect("move the prebound owner into ACK work");
    let owner_return = control
        .bind_flow_owner_return_for_test(0, moved)
        .expect("bind exact test return lane");
    let ((), return_allocations) = count_allocations(|| {
        owner_return.publish().expect("return exact flow owner");
    });
    let ((), reclaim_allocations) = count_allocations(|| {
        worker
            .reclaim_flow_owner()
            .expect("reclaim exact flow owner");
    });
    assert_eq!(return_allocations, 0);
    assert_eq!(reclaim_allocations, 0);
    assert!(std::sync::Arc::ptr_eq(
        worker.flow.as_ref().expect("worker recovered flow owner"),
        &flow,
    ));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-txpoolflowownerreturn-drop|drop"]
fn armed_flow_owner_return_drop_retains_exact_owner_without_allocation() {
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("Tx-control lanes");
    let _worker = bootstrap.take_worker(0).expect("worker endpoint");
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let owner_return: TxPoolFlowOwnerReturnV1<'_> = control
        .bind_flow_owner_return_for_test(0, clone_shared_owner(&flow))
        .expect("bind exact test return lane");
    assert_eq!(std::sync::Arc::strong_count(&flow), 2);
    let ((), allocations) = count_allocations(|| drop(owner_return));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&flow),
        2,
        "armed abandonment must retain rather than run rich Arc cleanup",
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|reserve-ack-rejected-flow-owner-return-v1"]
fn rejected_flow_owner_return_retains_owner_without_cleanup() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("Tx-control lanes");
    let worker = bootstrap.take_worker(0).expect("worker endpoint");
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let owner_return = control
        .bind_flow_owner_return_for_test(0, clone_shared_owner(&flow))
        .expect("bind exact test return lane");
    worker
        .terminal_release()
        .expect("close exact return-lane consumer");
    assert_eq!(std::sync::Arc::strong_count(&flow), 2);
    let (result, allocations) = count_allocations(|| owner_return.publish());
    assert!(result.is_err());
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&flow),
        2,
        "publication rejection must keep the exact flow owner retained",
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|reserve-ack-duplicate-flow-owner-retention-v1"]
fn duplicate_flow_owner_return_retains_both_owners_without_cleanup() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("Tx-control lanes");
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let mut worker = bootstrap
        .take_worker(0)
        .expect("worker endpoint")
        .bind_flow_owner(clone_shared_owner(&flow));
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let owner_return = control
        .bind_flow_owner_return_for_test(0, clone_shared_owner(&flow))
        .expect("bind duplicate test return lane");
    owner_return.publish().expect("publish duplicate owner");
    assert_eq!(std::sync::Arc::strong_count(&flow), 3);

    let (result, allocations) = count_allocations(|| worker.reclaim_flow_owner());
    assert!(result.is_err());
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&flow),
        3,
        "fatal duplicate detection must retain rather than drop the returned Arc",
    );
}

#[test]
fn handshake_start_moves_control_proxy_once_to_the_tx_owner() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("Tx-control lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker endpoint");
    let control =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    let proxy = control_proxy();
    assert!(
        worker
            .publish_handshake_start(proxy, control)
            .was_published()
    );
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    let request = control.lanes[0]
        .handshake_start_consumer
        .try_pop()
        .expect("lane remains coherent")
        .expect("request is present");
    assert!(
        request.proxy.as_ref().expect("control proxy").received_at() <= std::time::Instant::now()
    );
    assert!(
        control.lanes[0]
            .handshake_start_consumer
            .try_pop()
            .expect("lane remains coherent")
            .is_none()
    );
}

#[test]
#[doc = "pkthere-evidence|handshake-start-sequence-installation|SESSION-POOL-TX-LIFECYCLE-001|production-core|native|control_plane::session_controls::tests::handshake_start_installs_physical_sequence_before_send_publication"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-send-publication-boundtxcontrolsendtaskpublication-drop|drop"]
fn handshake_start_installs_physical_sequence_before_send_publication() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(2, &wake).expect("Tx-control lanes");
    let mut sender = bootstrap.take_worker(0).expect("C2U worker endpoint");
    let _receiver = bootstrap.take_worker(1).expect("U2C worker endpoint");
    let negotiation =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    let proxy = control_proxy();
    assert!(
        sender
            .publish_handshake_start(proxy, negotiation)
            .was_published()
    );

    let flow = std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target(2));
    let worker_wake = flow
        .register_worker_command_wake(FlowReaderLane::for_worker(0, SharedFlow))
        .expect("register exact C2U worker wake");
    let flows = [std::sync::Arc::clone(&flow)];
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("control-plane sequence owners");
    let cfg = test_config(Default);
    let mut control = bootstrap.take_control_plane().expect("control endpoint");

    assert!(
        control
            .service_handshake_start(&flows, &mut sequences, &cfg)
            .expect("start handshake and install sequence storage")
    );
    let (published, publish_allocations) = count_allocations(|| {
        control
            .service_due_sends(&flows, &sequences)
            .expect("publish first control send")
    });
    assert_eq!(published, 1);
    assert_eq!(
        publish_allocations, 0,
        "prepared control-send publication and its exact worker wake must not allocate"
    );
    assert!(
        crate::net::managed_socket::wait_until_wake(
            worker_wake.receiver(),
            std::time::Duration::from_secs(1),
        )
        .expect("wait for the exact task-publication worker wake"),
        "task publication must wake its exact worker"
    );
    worker_wake
        .drain()
        .expect("consume the exact task-publication worker wake");
    sender
        .poll_control_send()
        .expect("worker send lane remains coherent");
    assert!(
        sender.has_pending_control_send(),
        "logical handshake publication must not precede physical sequence installation"
    );
    let retained = sender.retained_send.take().expect("exact published task");
    let publication: BoundTxControlSendTaskPublicationV1<'_, '_> =
        control.lanes[0].bind_send_task_publication(&flow, retained);
    let ((), allocations) = count_allocations(|| {
        drop(publication);
    });
    assert_eq!(
        allocations, 0,
        "armed publication abandonment must not allocate"
    );
}

#[test]
#[doc = "pkthere-evidence|tx-control-worker-shutdown-return|WORKER-PACKET-FINALITY-001|production-core|native|control_plane::session_controls::tests::worker_shutdown_returns_prepared_control_before_tx_storage_recycling"]
fn worker_shutdown_returns_prepared_control_before_tx_storage_recycling() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(2, &wake).expect("Tx-control lanes");
    let mut worker = bootstrap.take_worker(0).expect("C2U worker endpoint");
    let _other_worker = bootstrap.take_worker(1).expect("U2C worker endpoint");
    let negotiation =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    assert!(
        worker
            .publish_handshake_start(control_proxy(), negotiation)
            .was_published()
    );
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target(2));
    let flows = [std::sync::Arc::clone(&flow)];
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("control-plane sequence owners");
    let cfg = test_config(Default);
    let mut control = bootstrap.take_control_plane().expect("control endpoint");
    assert!(
        control
            .service_handshake_start(&flows, &mut sequences, &cfg)
            .expect("start handshake")
    );
    assert_eq!(
        control
            .service_due_sends(&flows, &sequences)
            .expect("publish control task"),
        1
    );
    worker.poll_control_send().expect("worker task lane");
    assert!(worker.has_pending_control_send());
    assert!(flow.tx_control_in_flight_fixture_v1());

    worker
        .finish_control_send_for_worker_shutdown()
        .expect("return sealed non-submission evidence");
    let mut identity_authority = ControlPlaneTxIdentityAuthorityV1::for_test();
    assert!(
        control
            .finish_control_sends_for_shutdown(
                &flows,
                &mut sequences,
                &mut identity_authority,
                &cfg,
            )
            .expect("consume shutdown completion")
    );
    assert!(!flow.tx_control_in_flight_fixture_v1());
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    shutdown.request_graceful();
    let shutdown_finality = shutdown
        .process_shutdown_finality_permit()
        .expect("published shutdown");
    assert!(
        flow.finish_packet_lifecycles_for_shutdown_control_plane(
            shutdown_finality.authorize_flow(),
        )
    );
}

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-evidence|tx-control-worker-shutdown-duplicate-owner-retention|WORKER-PACKET-FINALITY-001|production-core|native|control_plane::session_controls::tests::worker_shutdown_duplicate_send_returns_one_and_explicitly_retains_the_other"]
fn worker_shutdown_duplicate_send_returns_one_and_explicitly_retains_the_other() {
    let failure = duplicate_control_send_retention_process_failure();
    assert_eq!(
        failure.message.as_str(),
        "worker shutdown found duplicate Tx control-send ownership"
    );
}

#[cfg(not(miri))]
pub(crate) fn duplicate_control_send_retention_process_failure() -> RuntimeFailure {
    let (first_flow, mut first_sequences, first) = prepared_reserve_send_for_shutdown(17);
    let (second_flow, second_sequences, second) = prepared_reserve_send_for_shutdown(29);
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(1, &wake).expect("duplicate Tx-control lane");
    let mut worker = bootstrap.take_worker(0).expect("duplicate worker endpoint");
    let mut control = bootstrap
        .take_control_plane()
        .expect("duplicate control endpoint");

    control.lanes[0]
        .bind_send_task_publication(&first_flow, first)
        .publish();
    worker
        .poll_control_send()
        .expect("claim first exact prepared send");
    control.lanes[0]
        .bind_send_task_publication(&second_flow, second)
        .publish();

    let failure = worker
        .finish_control_send_for_worker_shutdown()
        .expect_err("duplicate Tx control send must fail shutdown");
    assert!(
        worker.has_pending_control_send(),
        "the second exact owner must remain explicitly retained after the fatal duplicate"
    );
    assert!(
        worker.terminal_release().is_err(),
        "terminal release must report rather than silently drain retained duplicate work"
    );

    let cfg = test_config(Default);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    assert!(
        control
            .finish_control_sends_for_shutdown(
                std::slice::from_ref(&first_flow),
                &mut first_sequences,
                &mut identity,
                &cfg,
            )
            .expect("consume the first exact cancellation")
    );
    control
        .terminal_release()
        .expect("release duplicate control endpoint");

    // The fatal path deliberately retains the second task until process
    // teardown. Its flow and sequence arena therefore remain live by design;
    // avoid turning this process-terminal ownership assertion into unrelated
    // normal cleanup after the endpoint has sealed failure.
    std::mem::forget((second_flow, second_sequences));
    assert_eq!(
        failure.message.as_str(),
        "worker shutdown found duplicate Tx control-send ownership",
        "the process-finality probe must retain the exact duplicate-owner failure"
    );
    failure
}

#[test]
#[doc = "pkthere-evidence|handshake-start-reader-contention|CONTROL-PLANE-NONBLOCKING-HANDOFF-001|production-core|native|control_plane::session_controls::tests::handshake_start_retains_payload_while_an_admitted_reader_drains"]
fn handshake_start_retains_payload_while_an_admitted_reader_drains() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_pool_control_lanes_v1(2, &wake).expect("Tx-control lanes");
    let mut sender = bootstrap.take_worker(0).expect("C2U worker endpoint");
    let _receiver = bootstrap.take_worker(1).expect("U2C worker endpoint");
    let flow =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 2));
    flow.install_control_wake(wake.clone_for_transfer())
        .expect("install drain wake");
    let flows = [std::sync::Arc::clone(&flow)];
    let reader_flow = std::sync::Arc::clone(&flow);
    let (reader_ready_tx, reader_ready_rx) = std::sync::mpsc::sync_channel(0);
    let (reader_release_tx, reader_release_rx) = std::sync::mpsc::sync_channel(0);
    let reader = std::thread::spawn(move || {
        let permit = reader_flow
            .try_topology_read(FlowReaderLane::new(0))
            .expect("admit stable reader");
        reader_ready_tx.send(()).expect("publish reader admission");
        reader_release_rx.recv().expect("release reader");
        permit.release();
    });
    reader_ready_rx.recv().expect("observe reader admission");
    let negotiation =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    let proxy = control_proxy();
    assert!(
        sender
            .publish_handshake_start(proxy, negotiation)
            .was_published()
    );
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("control-plane sequence owners");
    let cfg = test_config(Default);
    let mut control = bootstrap.take_control_plane().expect("control endpoint");

    assert!(
        !control
            .service_handshake_start(&flows, &mut sequences, &cfg)
            .expect("retain the request while the reader owns its lane")
    );
    reader_release_tx.send(()).expect("release admitted reader");
    reader.join().expect("reader exits cleanly");
    assert!(
        control
            .service_handshake_start(&flows, &mut sequences, &cfg)
            .expect("complete the same retained request after drain")
    );
    assert!(
        control
            .service_due_sends(&flows, &sequences)
            .expect("publish the retained request's control send")
            > 0
    );
    sender
        .poll_control_send()
        .expect("worker send lane remains coherent");
    assert!(sender.has_pending_control_send());
}

#[test]
#[doc = "pkthere-evidence|deferred-control-owner-transfer|CONTROL-PLANE-NONBLOCKING-HANDOFF-001|production-core|native|control_plane::session_controls::tests::deferred_control_moves_once_from_worker_to_control_owner"]
fn deferred_control_moves_once_from_worker_to_control_owner() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap =
        deferred_upstream_control_lanes_v1(1, &wake).expect("deferred-control lane");
    let mut worker = bootstrap.take_worker(0).expect("worker producer");
    let mut control = bootstrap.take_control_plane().expect("control owner");
    let session = SessionId::for_tests();
    let key = SessionKey::initial(session).expect("test session key");
    let observed_at = std::time::Instant::now();
    let activated = SessionActivated::new(key, 7);
    DeferredUpstreamControlRequestV1 {
        kind: DeferredUpstreamControlKindV1::Activation(
            SessionActivationSequenceEvidenceV1::from_sent_for_test(activated, observed_at),
        ),
    }
    .bind_publication(&mut worker)
    .execute()
    .unwrap_or_else(|rejected| panic!("publish exact ownership once: {}", rejected.terminalize()));
    let owned = control
        .try_take_one()
        .expect("consume lane")
        .expect("owned request");
    assert_eq!(owned.worker_index, 0);
    assert!(control.try_take_one().expect("second consume").is_none());
    drop(owned);
    worker.terminal_release();
    control.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|rejected-deferred-control-publication-v1|drop"]
fn abandoned_closed_control_publication_keeps_the_rejected_request_inert() {
    let (wake, _consumer) = pending_control_wake_v1();
    let mut lanes = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
    let mut worker = lanes.take_worker(0).unwrap();
    lanes.take_control_plane().unwrap().terminal_release();
    let request = DeferredUpstreamControlRequestV1 {
        kind: DeferredUpstreamControlKindV1::Activation(
            SessionActivationSequenceEvidenceV1::from_sent_for_test(
                SessionActivated::new(SessionKey::initial(SessionId::new(31).unwrap()).unwrap(), 7),
                std::time::Instant::now(),
            ),
        ),
    };
    let rejected: RejectedDeferredControlPublicationV1 = request
        .bind_publication(&mut worker)
        .execute()
        .expect_err("closed lane returned the complete request");
    assert!(rejected.request.is_some());
    let ((), allocations) = count_allocations(|| drop(rejected));
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|deferred-control-rejected-publication-and-fifo-finality"]
fn deferred_control_rejection_preserves_queued_owners_without_allocating() {
    for close_consumer in [false, true] {
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut bootstrap = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
        let mut worker = bootstrap.take_worker(0).unwrap();
        let mut control = bootstrap.take_control_plane().unwrap();
        // These inert activation values exercise the real publication lane;
        // they are not evidence of a successful session activation.
        let identity = |ordinal| {
            SessionActivated::new(
                SessionKey::initial(SessionId::new(ordinal + 1).unwrap()).unwrap(),
                7,
            )
        };
        let request = |ordinal| DeferredUpstreamControlRequestV1 {
            kind: DeferredUpstreamControlKindV1::Activation(
                SessionActivationSequenceEvidenceV1::from_sent_for_test(
                    identity(ordinal),
                    std::time::Instant::now(),
                ),
            ),
        };
        for ordinal in 0..super::CONTROL_EVIDENCE_CAPACITY {
            request(ordinal as u64)
                .bind_publication(&mut worker)
                .execute()
                .unwrap_or_else(|rejected| {
                    panic!("initial publication rejected: {}", rejected.terminalize())
                });
        }
        if close_consumer {
            control.terminal_release();
        } else {
            let rejected_request = request(super::CONTROL_EVIDENCE_CAPACITY as u64);
            let (failure, allocations) = count_allocations(|| {
                match rejected_request.bind_publication(&mut worker).execute() {
                    Ok(()) => panic!("occupied lane overwrote a queued request"),
                    Err(rejected) => rejected.terminalize(),
                }
            });
            assert_eq!(allocations, 0);
            assert_eq!(
                failure.message.as_str(),
                "lossless deferred upstream-control lane is full"
            );
            for ordinal in 0..super::CONTROL_EVIDENCE_CAPACITY {
                let owned = control
                    .try_take_one()
                    .unwrap()
                    .expect("queued owner survives rejection");
                assert_eq!(owned.worker_index, 0);
                let DeferredUpstreamControlKindV1::Activation(evidence) = owned.request.kind else {
                    panic!("queued control changed protocol kind");
                };
                evidence.assert_session_identity_for_test(identity(ordinal as u64));
            }
            assert!(control.try_take_one().unwrap().is_none());
            control.terminal_release();
        }
        let rejected_request = request(super::CONTROL_EVIDENCE_CAPACITY as u64);
        let (failed, allocations) =
            count_allocations(
                || match rejected_request.bind_publication(&mut worker).execute() {
                    Ok(()) => panic!("closed lane accepted ownership"),
                    Err(rejected) => rejected.terminalize(),
                },
            );
        assert_eq!(allocations, 0);
        assert_eq!(
            failed.message.as_str(),
            "lossless deferred upstream-control consumer is closed"
        );
        worker.terminal_release();
    }
}

#[test]
fn deferred_activation_retires_temporary_sequence_capability_on_success_and_error() {
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::for_single_owner_test());
    let observed_at = std::time::Instant::now();
    let activated = SessionActivated::new(
        SessionKey::initial(SessionId::for_tests()).expect("activation session key"),
        7,
    );
    let cfg = test_config(Default);

    {
        let client =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let upstream =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let client_liveness = client.liveness_probe_for_test();
        let upstream_liveness = upstream.liveness_probe_for_test();
        let sequences =
            IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
        let temporary = sequences.upstream_worker_capability(0).unwrap();
        let mut sync_bootstrap = crate::control_plane::sync_payload_lanes_from_workspace_v1(
            crate::app_runtime::RuntimeWorkspaceCapacityV1::for_test(1),
            std::time::Duration::from_secs(1),
            std::slice::from_ref(&flow),
        )
        .unwrap();
        let worker = sync_bootstrap.take_worker(0).unwrap();
        let mut sync = sync_bootstrap.take_control_plane().unwrap();
        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
        let result = DeferredUpstreamControlRequestV1 {
            kind: DeferredUpstreamControlKindV1::Activation(
                SessionActivationSequenceEvidenceV1::from_sent_for_test(activated, observed_at),
            ),
        }
        .bind_execution(&flow, temporary, &mut identity, &cfg, &mut sync, 0)
        .execute();
        assert!(result.is_ok());
        worker.cancel_before_worker_start().unwrap();
        sync.finish_for_shutdown();
        sequences.retire_control_plane();
        assert_eq!(client_liveness.arenas_are_live(), [false, false]);
        assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    }

    {
        let client =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let upstream =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let client_liveness = client.liveness_probe_for_test();
        let upstream_liveness = upstream.liveness_probe_for_test();
        let sequences =
            IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
        let temporary = sequences.upstream_worker_capability(0).unwrap();
        let mut sync_bootstrap =
            crate::control_plane::sync_payload_lanes_v1(0, std::time::Duration::from_secs(1))
                .unwrap();
        let mut sync = sync_bootstrap.take_control_plane().unwrap();
        let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
        let result = DeferredUpstreamControlRequestV1 {
            kind: DeferredUpstreamControlKindV1::Activation(
                SessionActivationSequenceEvidenceV1::from_sent_for_test(activated, observed_at),
            ),
        }
        .bind_execution(&flow, temporary, &mut identity, &cfg, &mut sync, 0)
        .execute();
        assert!(result.is_err());
        sync.finish_for_shutdown();
        sequences.retire_control_plane();
        assert_eq!(client_liveness.arenas_are_live(), [false, false]);
        assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    }
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-evidence|reserve-ack-pending-abandonment-no-cleanup|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|control_plane::session_controls::tests::armed_pending_reserve_ack_drop_retains_owners_without_allocation"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-boundpendingtxhandshakeackpublication-drop|drop"]
fn armed_pending_reserve_ack_drop_retains_owners_without_allocation() {
    let flow =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = std::time::Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(
            2002,
            now,
            now + std::time::Duration::from_secs(3),
        )
        .execute(&mut transport)
        .expect("stage reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send reserve candidate")
    else {
        panic!("reserve candidate was not due");
    };
    let observation = exchange
        .into_owned_peer_response()
        .expect("seal exact reserve ACK observation");
    let reader_flow = std::sync::Arc::clone(&flow);
    let (admitted_tx, admitted_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let reader = std::thread::spawn(move || {
        let stale = reader_flow
            .try_topology_read(FlowReaderLane::new(0))
            .expect("admit stale reader");
        admitted_tx
            .send(())
            .expect("publish stale-reader admission");
        release_rx.recv().expect("release stale reader");
        stale.release();
    });
    admitted_rx.recv().expect("observe stale-reader admission");
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
        observation,
        std::sync::Arc::clone(&flow),
    );
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("ACK control lane");
    let mut worker = bootstrap.take_worker(0).expect("ACK worker lane");
    let mut control = bootstrap.take_control_plane().expect("ACK control owner");
    worker
        .publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
        .expect("publish exact pending ACK");
    let owned = control
        .bind_next()
        .execute()
        .expect("dequeue pending ACK")
        .expect("pending ACK request");
    let flows = [std::sync::Arc::clone(&flow)];
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("pending ACK sequence owners");
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);
    let BoundTxPoolHandshakeDispatchV1::Handshake(progress) = owned
        .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
        .dispatch_handshake()
    else {
        panic!("published pending ACK changed request kind");
    };
    let BoundTxHandshakeAckPublicationProgressV1::Pending(pending) = progress else {
        panic!("writer passed an admitted reader");
    };
    let pending: BoundPendingTxHandshakeAckPublicationV1<'_> = pending;

    let ((), allocations) = count_allocations(|| drop(pending));
    assert_eq!(
        allocations, 0,
        "armed abandonment may latch fixed evidence but must not clean up or allocate"
    );
    release_tx.send(()).expect("release stale reader");
    reader.join().expect("stale reader exits");
}
