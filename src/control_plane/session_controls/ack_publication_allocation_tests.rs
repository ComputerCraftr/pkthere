use crate::allocation_test_support::count_allocations;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol::ICMP;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::session_controls::PendingTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::TxPoolControlRequestV1;
use crate::control_plane::session_controls::ack_publication::BoundReadyTxHandshakeAckExecutionV1;
use crate::control_plane::session_controls::ack_publication::BoundTxHandshakeAckPublicationProgressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxPoolHandshakeDispatchV1;
use crate::control_plane::session_controls::ack_publication::FailedTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::ack_publication::ReadyTxHandshakeAckPublicationV1;
use crate::control_plane::session_controls::ack_publication::ready_ack_abandonment_fixture;
use crate::control_plane::session_controls::ack_publication::terminal_release_pending_for_allocation_test;
use crate::control_plane::session_controls::ack_publication_loom_support::ack_sequence_owners;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::OwnedClientFlowReservationV1::Ready;
use crate::flow_state::OwnedTxHandshakeObservationV1;
use crate::flow_state::activate_upstream_session;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn primary_ack_observation(flow: &Arc<FlowRuntimeStateV1>) -> OwnedTxHandshakeObservationV1 {
    flow.begin_upstream_reply_id_handshake(
        2002,
        17,
        1,
        BufferedPayload::from_event(
            &PayloadEvent::user_payload_plain(ICMP, b"primary-ack-allocation"),
            None,
        ),
    )
    .assert_started_for_test();
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(flow, now, 0);
    let Sent(exchange) = transport
        .execute_due(flow)
        .expect("send primary ACK allocation handshake")
    else {
        panic!("primary ACK allocation handshake was not due");
    };
    exchange
        .into_owned_peer_response()
        .expect("seal primary ACK allocation observation")
}

#[test]
#[doc = "pkthere-evidence|primary-matched-ack-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|control_plane::session_controls::ack_publication_allocation_tests::primary_matched_ack_transaction_is_allocation_free_while_initial_writer_is_held"]
#[doc = "pkthere-allocation-supplement|primary-matched-ack-transaction-v1"]
fn primary_matched_ack_transaction_is_allocation_free_while_initial_writer_is_held() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    let observation = primary_ack_observation(&flow);
    let Ready(initial_writer) = flow
        .begin_reserve_client_flow_owned()
        .expect("reserve held initial-handshake writer")
    else {
        panic!("fresh initial-handshake writer unexpectedly waited")
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(observation, Arc::clone(&flow));
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("matched ACK lane");
    let mut worker = bootstrap.take_worker(0).expect("matched ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("matched ACK control lane");
    worker
        .publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
        .expect("publish matched ACK request");
    let flows = [Arc::clone(&flow)];
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);

    let handshake = {
        let owned = control
            .bind_next()
            .execute()
            .expect("dequeue matched ACK")
            .expect("matched ACK request exists");
        let (terminal, allocations) = count_allocations(|| {
            let BoundTxPoolHandshakeDispatchV1::Handshake(
                BoundTxHandshakeAckPublicationProgressV1::Ready(ready),
            ) = owned
                .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                .dispatch_handshake()
            else {
                panic!("matched ACK tried to acquire a second topology writer")
            };
            ready.terminalize()
        });
        assert_eq!(allocations, 0);
        let (handshake, flow_return) = terminal.expect_matched_for_test();
        assert!(initial_writer.assert_current().is_ok());
        flow_return
            .publish()
            .expect("return matched ACK flow owner");
        handshake
    };
    worker
        .reclaim_flow_owner()
        .expect("reclaim matched ACK flow owner");
    flow.own_upstream_reply_id_handshake_commit(handshake.into_token_for_test())
        .rollback()
        .expect("rollback matched ACK handshake")
        .dispose_control_plane();
    initial_writer
        .cancel_unpublished()
        .expect("release held initial writer");
    worker
        .terminal_release()
        .expect("release matched ACK worker lane");
    control
        .terminal_release()
        .expect("release matched ACK control lane");
}

#[test]
#[doc = "pkthere-evidence|reserve-ready-ack-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|control_plane::session_controls::ack_publication_allocation_tests::reserve_ready_ack_retirement_and_snapshot_publication_are_allocation_free"]
#[doc = "pkthere-allocation-supplement|reserve-ready-ack-transaction-v1"]
fn reserve_ready_ack_retirement_and_snapshot_publication_are_allocation_free() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage allocation-counted reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send allocation-counted reserve candidate")
    else {
        panic!("allocation-counted reserve candidate was not due");
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
        exchange
            .into_owned_peer_response()
            .expect("seal allocation-counted reserve ACK"),
        Arc::clone(&flow),
    );
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("reserve ACK lane");
    let mut worker = bootstrap.take_worker(0).expect("reserve ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("reserve ACK control lane");
    worker
        .publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
        .expect("publish reserve ACK request");
    let flows = [Arc::clone(&flow)];
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);

    {
        let owned = control
            .bind_next()
            .execute()
            .expect("dequeue reserve ACK")
            .expect("reserve ACK request exists");
        let (terminal, allocations) = count_allocations(|| {
            let BoundTxPoolHandshakeDispatchV1::Handshake(
                BoundTxHandshakeAckPublicationProgressV1::Ready(ready),
            ) = owned
                .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
                .dispatch_handshake()
            else {
                panic!("uncontended reserve ACK did not become ready")
            };
            assert_eq!(
                flow.session_pool_snapshot().metrics.ready_publications,
                0,
                "local insertion cannot mint ready-publication success"
            );
            assert_eq!(
                flow.session_pool_snapshot().pool.ready,
                0,
                "ACK preparation has not inserted a usable reserve"
            );
            ready.terminalize()
        });
        assert_eq!(allocations, 0);
        terminal
            .expect_reserve_for_test()
            .publish()
            .expect("return reserve ACK flow owner");
    }
    worker
        .reclaim_flow_owner()
        .expect("reclaim reserve ACK flow owner");
    assert_eq!(flow.session_pool_snapshot().pool.ready, 1);
    assert_eq!(
        flow.session_pool_snapshot().metrics.ready_publications,
        1,
        "exact completed admission transaction publishes once"
    );
    let manager = crate::worker_support::test_support::unused_manager(
        "127.0.0.1:9".parse().expect("diagnostic manager address"),
    );
    let observation = manager
        .try_snapshot_state()
        .expect("diagnostic socket projection");
    let (diagnostics, allocations) =
        count_allocations(|| crate::stats::diagnostic_sessions_for_test(&observation, &flow));
    assert_eq!(allocations, 0);
    let diagnostics = diagnostics.expect("completed publication reaches production stats route");
    assert_eq!(diagnostics.pool.transmit_ready, 1);
    assert_eq!(diagnostics.metrics.ready_publications, 1);
    assert_eq!(diagnostics.metrics.candidate_negotiations_completed, 1);
    assert_eq!(
        diagnostics.metrics.candidate_negotiation_latency_ns_total,
        flow.session_pool_snapshot()
            .metrics
            .candidate_negotiation_latency_ns_total,
        "diagnostics must observe sealed completion latency, not preterminal metrics"
    );
    worker
        .terminal_release()
        .expect("release reserve ACK worker lane");
    control
        .terminal_release()
        .expect("release reserve ACK control lane");
}

#[test]
#[doc = "pkthere-evidence|pending-reserve-ack-cancellation-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|control_plane::session_controls::ack_publication_allocation_tests::pending_reserve_ack_cancellation_is_allocation_free_and_releases_exact_writer"]
#[doc = "pkthere-allocation-supplement|pending-reserve-ack-cancellation-v1"]
fn pending_reserve_ack_cancellation_is_allocation_free_and_releases_exact_writer() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage cancellable reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send cancellable reserve candidate")
    else {
        panic!("cancellable reserve candidate was not due");
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
        exchange
            .into_owned_peer_response()
            .expect("seal cancellable reserve ACK"),
        Arc::clone(&flow),
    );
    let flows = [Arc::clone(&flow)];
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("cancellable ACK lane");
    let mut worker = bootstrap
        .take_worker(0)
        .expect("cancellable ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("cancellable ACK control lane");
    worker
        .publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
        .expect("publish cancellable ACK request");
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);
    let reader_flow = Arc::clone(&flow);
    let reader_ready = Arc::new(AtomicBool::new(false));
    let release_reader = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        let reader_ready_for_thread = Arc::clone(&reader_ready);
        let release_reader_for_thread = Arc::clone(&release_reader);
        let reader_thread = scope.spawn(move || {
            let reader = reader_flow
                .try_topology_read(FlowReaderLane::new(0))
                .expect("hold reader ahead of reserve ACK writer");
            reader_ready_for_thread.store(true, Ordering::Release);
            while !release_reader_for_thread.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            reader.release();
        });
        while !reader_ready.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        let owned = control
            .bind_next()
            .execute()
            .expect("dequeue cancellable reserve ACK")
            .expect("cancellable reserve ACK request exists");
        let BoundTxPoolHandshakeDispatchV1::Handshake(
            BoundTxHandshakeAckPublicationProgressV1::Pending(pending),
        ) = owned
            .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
            .dispatch_handshake()
        else {
            panic!("held reader did not retain the reserve ACK writer")
        };

        let (result, allocations) =
            count_allocations(|| terminal_release_pending_for_allocation_test(pending));

        assert_eq!(allocations, 0);
        result.expect("cancel exact pending reserve ACK writer");
        release_reader.store(true, Ordering::Release);
        reader_thread.join().expect("reader thread terminal");
    });
    flow.try_reserve_client_flow_owned()
        .expect("successor writer after exact cancellation")
        .cancel_unpublished()
        .expect("release successor writer");
    worker
        .terminal_release()
        .expect("release cancellable ACK worker lane");
    control
        .terminal_release()
        .expect("release cancellable ACK control lane");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-failedtxhandshakeackpublication-drop|drop"]
fn armed_failed_ack_drop_is_allocation_free_and_retains_its_exact_lane() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("failed ACK lane");
    let worker = bootstrap
        .take_worker(0)
        .expect("failed ACK worker endpoint");
    let mut control = bootstrap
        .take_control_plane()
        .expect("failed ACK control endpoint");
    let failed: FailedTxHandshakeAckPublicationV1<'_> = control
        .bind_failed_ack_for_allocation_test(0, None)
        .expect("bind failed ACK to exact lane");

    let ((), allocations) = count_allocations(|| drop(failed));

    assert_eq!(allocations, 0);
    worker
        .terminal_release()
        .expect("release failed ACK worker endpoint");
    control
        .terminal_release()
        .expect("release failed ACK control endpoint");
}

#[test]
#[doc = "pkthere-allocation-supplement|failed-ack-rich-publication-terminal-retention-v1"]
fn failed_ack_terminal_retains_rich_publication_without_allocation() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage failed reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send failed reserve candidate")
    else {
        panic!("failed reserve candidate was not due");
    };
    let publication = PendingTxHandshakeAckPublicationV1::bind_for_test(
        exchange
            .into_owned_peer_response()
            .expect("seal failed reserve ACK"),
        Arc::clone(&flow),
    );
    let strong_before_terminal = Arc::strong_count(&flow);
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("failed ACK lane");
    let worker = bootstrap
        .take_worker(0)
        .expect("failed ACK worker endpoint");
    let mut control = bootstrap
        .take_control_plane()
        .expect("failed ACK control endpoint");
    let failed = control
        .bind_failed_ack_for_allocation_test(0, Some(publication))
        .expect("bind rich failed ACK to exact lane");

    let (failure, allocations) = count_allocations(|| failed.terminalize());

    assert_eq!(
        failure.message.as_str(),
        "handshake ACK snapshot publication could not reserve its topology owner"
    );
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&flow), strong_before_terminal);
    worker
        .terminal_release()
        .expect("release rich failed ACK worker endpoint");
    control
        .terminal_release()
        .expect("release rich failed ACK control endpoint");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-pendingtxhandshakeackpublication-drop|drop"]
fn armed_pre_lane_ack_drop_retains_exact_owner_without_allocation() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage pre-lane reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send pre-lane reserve candidate")
    else {
        panic!("pre-lane reserve candidate was not due");
    };
    let pending: super::PendingTxHandshakeAckPublicationV1 =
        PendingTxHandshakeAckPublicationV1::bind_for_test(
            exchange
                .into_owned_peer_response()
                .expect("seal pre-lane reserve ACK"),
            Arc::clone(&flow),
        );
    let strong_before_drop = Arc::strong_count(&flow);

    let ((), allocations) = count_allocations(|| drop(pending));

    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&flow), strong_before_drop);
}

#[test]
#[doc = "pkthere-evidence|reserve-ack-existing-writer-contention-native|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|control_plane::session_controls::ack_publication_allocation_tests::retryable_existing_writer_retains_exact_ack_until_publication_and_clean_shutdown"]
fn retryable_existing_writer_retains_exact_ack_until_publication_and_clean_shutdown() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage contended reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send contended reserve candidate")
    else {
        panic!("contended reserve candidate was not due");
    };
    let observation = exchange
        .into_owned_peer_response()
        .expect("seal contended reserve ACK observation");
    let Ready(existing_writer) = flow
        .begin_reserve_client_flow_owned()
        .expect("reserve overlapping flow writer")
    else {
        panic!("fresh overlapping flow writer unexpectedly waited")
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(observation, Arc::clone(&flow));
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("contended ACK lane");
    let mut worker = bootstrap.take_worker(0).expect("contended ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("contended ACK control lane");
    worker
        .publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
        .expect("publish contended ACK request");
    let owned = control
        .bind_next()
        .execute()
        .expect("dequeue contended ACK")
        .expect("contended ACK request exists");
    let flows = [Arc::clone(&flow)];
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);
    let BoundTxPoolHandshakeDispatchV1::Handshake(
        BoundTxHandshakeAckPublicationProgressV1::Pending(pending),
    ) = owned
        .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
        .dispatch_handshake()
    else {
        panic!("retryable existing-writer overlap became fatal or ready")
    };
    pending
        .retain()
        .expect("retain contended ACK in its exact lane");
    existing_writer
        .cancel_unpublished()
        .expect("release overlapping writer");

    let owned = control
        .bind_next()
        .execute()
        .expect("retry retained ACK")
        .expect("retained ACK request remains present");
    {
        let executed = owned
            .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
            .execute()
            .expect("execute retained ACK after writer release");
        assert!(executed.handshake.is_none());
        assert!(!executed.retained);
        executed
            .flow_return
            .expect("retained ACK returns its exact flow owner")
            .publish()
            .expect("publish exact flow-owner return");
    }
    worker
        .reclaim_flow_owner()
        .expect("reclaim exact returned flow owner");
    assert!(Arc::ptr_eq(
        worker.flow.as_ref().expect("worker owns returned flow"),
        &flow,
    ));
    worker
        .terminal_release()
        .expect("worker lane closes without retained ownership");
    control
        .terminal_release()
        .expect("control lane closes without outstanding ownership");
}

#[test]
#[doc = "pkthere-allocation-supplement|tx-pool-fatal-spsc-rejection-retains-complete-ack-v1"]
fn fatal_spsc_rejection_retains_complete_ack_without_allocation() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage rejected reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send rejected reserve candidate")
    else {
        panic!("rejected reserve candidate was not due");
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
        exchange
            .into_owned_peer_response()
            .expect("seal rejected reserve ACK"),
        Arc::clone(&flow),
    );
    let before = Arc::strong_count(&flow);
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("rejected ACK lanes");
    let mut worker = bootstrap.take_worker(0).expect("rejected ACK worker lane");
    bootstrap
        .take_control_plane()
        .expect("rejected ACK control owner")
        .terminal_release()
        .expect("close rejected ACK consumer");

    let (rejected, allocations) = count_allocations(|| {
        worker.publish_bound_tx_pool_request(TxPoolControlRequestV1::handshake(pending))
    });

    assert!(rejected.is_err());
    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&flow), before);
}

#[test]
#[doc = "pkthere-evidence|ready-ack-abandonment-retains-rich-owners|PUBLICATION-NO-ALLOC-001|production-core|native|control_plane::session_controls::ack_publication_allocation_tests::armed_ready_ack_drop_retains_exact_owner_without_allocation"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-readytxhandshakeackpublication-drop|drop"]
fn armed_ready_ack_drop_retains_exact_owner_without_allocation() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage actual reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send actual reserve candidate")
    else {
        panic!("actual reserve candidate was not due");
    };
    let observation = exchange
        .into_owned_peer_response()
        .expect("seal actual reserve ACK observation");
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(observation, Arc::clone(&flow));
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("actual ACK lane");
    let mut worker = bootstrap.take_worker(0).expect("actual ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("actual ACK control owner");
    if let Err(error) = worker
        .producer
        .try_push(TxPoolControlRequestV1::handshake(pending))
    {
        let _retained = std::mem::ManuallyDrop::new(error.into_value());
        panic!("publish actual reserve ACK");
    }
    let owned = control
        .bind_next()
        .execute()
        .expect("dequeue actual reserve ACK")
        .expect("actual reserve ACK request");
    let flows = [Arc::clone(&flow)];
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);
    let BoundTxPoolHandshakeDispatchV1::Handshake(progress) = owned
        .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
        .dispatch_handshake()
    else {
        panic!("actual reserve ACK changed request kind");
    };
    let BoundTxHandshakeAckPublicationProgressV1::Ready(bound) = progress else {
        panic!("uncontended actual reserve ACK remained pending");
    };
    let ready: ReadyTxHandshakeAckPublicationV1<'_> = ready_ack_abandonment_fixture(bound);
    let strong_before_drop = Arc::strong_count(&flow);

    let ((), allocations) = count_allocations(|| drop(ready));

    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&flow), strong_before_drop);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-session-controls-boundreadytxhandshakeackexecution-drop|drop"]
fn armed_bound_ready_ack_drop_retains_exact_owner_without_allocation() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    activate_upstream_session(&flow, 17);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
    assert_eq!(
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(3))
            .execute(&mut transport)
            .expect("stage bound reserve candidate"),
        1,
    );
    let Sent(exchange) = transport
        .execute_due(&flow)
        .expect("send bound reserve candidate")
    else {
        panic!("bound reserve candidate was not due");
    };
    let pending = PendingTxHandshakeAckPublicationV1::bind_for_test(
        exchange
            .into_owned_peer_response()
            .expect("seal bound reserve ACK"),
        Arc::clone(&flow),
    );
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake).expect("bound ACK lane");
    let mut worker = bootstrap.take_worker(0).expect("bound ACK worker lane");
    let mut control = bootstrap
        .take_control_plane()
        .expect("bound ACK control owner");
    if let Err(error) = worker
        .producer
        .try_push(TxPoolControlRequestV1::handshake(pending))
    {
        let _retained = std::mem::ManuallyDrop::new(error.into_value());
        panic!("publish bound reserve ACK");
    }
    let owned = control
        .bind_next()
        .execute()
        .expect("dequeue bound reserve ACK")
        .expect("bound reserve ACK request");
    let flows = [Arc::clone(&flow)];
    let mut sequences = ack_sequence_owners(&flow);
    let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
    let cfg = test_config(Default);
    let BoundTxPoolHandshakeDispatchV1::Handshake(progress) = owned
        .bind_execution(&flows, &mut sequences, &mut identity, &cfg)
        .dispatch_handshake()
    else {
        panic!("bound reserve ACK changed request kind");
    };
    let BoundTxHandshakeAckPublicationProgressV1::Ready(bound) = progress else {
        panic!("uncontended bound reserve ACK remained pending");
    };
    let bound: BoundReadyTxHandshakeAckExecutionV1<'_, '_> = bound;
    let strong_before_drop = Arc::strong_count(&flow);

    let ((), allocations) = count_allocations(|| drop(bound));

    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&flow), strong_before_drop);
}
