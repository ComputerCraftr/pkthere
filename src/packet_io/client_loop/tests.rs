use crate::allocation_test_support::count_allocations;
use crate::cli::SupportedProtocol::ICMP;
use crate::cli::SupportedProtocol::UDP;
use crate::control_plane::ClientFlowTransitionRequestV1;
use crate::control_plane::client_flow_transition_lanes_v1;
use crate::control_plane::client_flow_worker_lane_for_normal_terminal_test;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::stale_association_transition_lanes_v1;
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::test_support::begin_due_attempt;
use crate::control_plane::tx_rollover_lanes_v1;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::flow_key::ClientFlowKey::Udp;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::framing_shim::SessionId;
use crate::net::packet_transaction::admission_test_support::pending_icmp_lock_candidate;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Published;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerBeginV1::Rejected;
use crate::net::packet_transaction::client_loop::ClientFlowWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerTransitionV1;
use crate::net::packet_transaction::client_loop::transitions::restore_activated_payload_after_publication_race;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::stats::Stats;
#[test]
#[doc = "pkthere-evidence|worker-transition-bound-packet-zero-allocation|LIFECYCLE-API-SURFACE-001|production-core|native|net::packet_transaction::client_loop::tests::worker_shutdown_excludes_the_actual_locally_retained_transition_packet"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-worker-transitions-clientflowworkertransition-drop|drop"]
fn worker_shutdown_excludes_the_actual_locally_retained_transition_packet() {
    let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = client_flow_transition_lanes_v1(std::slice::from_ref(&flow), &wake)
        .expect("client-flow lanes");
    let ready = bootstrap.take_worker(0).expect("worker endpoint");
    let transition = ClientFlowWorkerTransitionV1::new(ready);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, std::time::Instant::now())
        .expect("publish successful receive");
    let event = PayloadEvent::user_payload_plain(UDP, b"shutdown-pending");
    let payload = BufferedPayload::from_event_with_stats_for_test(&event, None, received);
    let candidate = pending_icmp_lock_candidate();
    let identity = AdmittedPacketIdentityV1::for_test(
        candidate.flow_key,
        event.icmp_meta().map(|meta| meta.session_id()),
    );
    let request = ClientFlowTransitionRequestV1::new(
        LogicalEndpoint::from_socket_addr("127.0.0.1:43211".parse().expect("source endpoint")),
        candidate,
        0,
        &payload,
        identity,
    );
    let (begin, allocations) = count_allocations(|| transition.begin(request, payload));
    assert_eq!(allocations, 0, "bound transition begin must not allocate");
    let transition = match begin {
        Published { transition, .. } => transition,
        Rejected { .. } => {
            panic!("publish exact transition")
        }
    };

    transition
        .finish_for_worker_shutdown()
        .expect("worker retains transition packet")
        .bind_retire_without_send(&mut recorder)
        .terminalize();

    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "worker shutdown must resolve the retained packet before producer sealing"
    );

    let (abandonment_wake, _abandonment_wake_consumer) = pending_control_wake_v1();
    let mut abandonment_bootstrap =
        client_flow_transition_lanes_v1(std::slice::from_ref(&flow), &abandonment_wake)
            .expect("abandonment client-flow lanes");
    let abandoned: super::ClientFlowWorkerTransitionV1 = ClientFlowWorkerTransitionV1::new(
        abandonment_bootstrap
            .take_worker(0)
            .expect("abandonment worker endpoint"),
    );
    let ((), abandonment_allocations) = count_allocations(|| drop(abandoned));
    assert_eq!(abandonment_allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-worker-transitions-staleassociationworkertransition-drop|drop"]
fn armed_stale_association_transition_drop_is_fixed_and_retains_the_exact_lane() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap =
        stale_association_transition_lanes_v1(1, &wake).expect("stale-association lanes");
    let owner: super::StaleAssociationWorkerTransitionV1 =
        StaleAssociationWorkerTransitionV1::new(bootstrap.take_worker(0).expect("worker endpoint"));

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert!(
        bootstrap.take_worker(0).is_err(),
        "armed Drop retained rather than recreated the exact worker endpoint"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-worker-transitions-txrolloverworkertransition-drop|drop"]
fn armed_tx_rollover_transition_drop_is_fixed_and_retains_the_exact_lane() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = tx_rollover_lanes_v1(1, &wake).expect("Tx-rollover lanes");
    let owner: super::TxRolloverWorkerTransitionV1 =
        TxRolloverWorkerTransitionV1::new(bootstrap.take_worker(0).expect("worker endpoint"));

    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert!(
        bootstrap.take_worker(0).is_err(),
        "armed Drop retained rather than recreated the exact worker endpoint"
    );
}

#[test]
#[doc = "pkthere-miri|Client-flow orderly shutdown terminally releases the exact worker lane|pkthere|--bin|pkthere|net::packet_transaction::client_loop::tests::client_flow_orderly_shutdown_releases_the_exact_worker_lane"]
fn client_flow_orderly_shutdown_releases_the_exact_worker_lane() {
    let Ok(lane) = client_flow_worker_lane_for_normal_terminal_test() else {
        panic!("construct exact client-flow terminal test lane");
    };
    let transition = ClientFlowWorkerTransitionV1::new(lane.ready);
    assert!(transition.finish_for_worker_shutdown().is_none());
    lane.request_consumer.close();
    lane.completion_producer.terminal_release();
    drop(lane.wake_consumer);
}

#[test]
#[doc = "pkthere-evidence|sync-slot-unsubmitted-packet-finality|SYNC-PAYLOAD-FRESHNESS-001|production-core|native|net::packet_transaction::client_loop::tests::unsubmitted_slot_restores_the_exact_worker_local_packet_before_retry"]
#[doc = "pkthere-miri|Synchronized slot and packet custody terminalize together exactly once|pkthere|--bin|pkthere|net::packet_transaction::client_loop::tests::unsubmitted_slot_restores_the_exact_worker_local_packet_before_retry"]
fn unsubmitted_slot_restores_the_exact_worker_local_packet_before_retry() {
    let mut bootstrap = sync_payload_lanes_v1(1, std::time::Duration::from_secs(1))
        .expect("construct sync-payload ownership");
    let mut payloads = bootstrap
        .take_worker(0)
        .expect("claim worker payload owner");
    let control = bootstrap
        .take_control_plane()
        .expect("claim control endpoint");
    let payload = BufferedPayload::from_event_at_with_identity_for_test(
        &PayloadEvent::user_payload_plain(ICMP, b"retained"),
        None,
        std::time::Instant::now(),
        Some(AdmittedPacketIdentityV1::for_test(
            Udp(LogicalEndpoint::from_socket_addr(
                std::net::SocketAddr::from(([127, 0, 0, 1], 41000)),
            )),
            None,
        )),
    );
    assert!(
        payloads
            .admit_or_supersede(payload)
            .expect_admitted("install worker-local payload")
            .is_none()
    );
    let task = begin_due_attempt(&mut payloads).expect("claim exact send task");
    payloads
        .complete(task)
        .expect("restore the exact worker-local packet before any slot claim");

    assert!(payloads.has_pending_payload());
    let retained = payloads
        .finish_for_worker_shutdown()
        .expect("consume worker-local packet finality")
        .into_payloads();
    assert_eq!(
        retained[0]
            .as_ref()
            .map(crate::net::payload::BufferedPayload::payload_len),
        Some(8)
    );
    control.finish_for_shutdown();
}

#[test]
#[doc = "pkthere-evidence|retained-user-datagram-freshness|SYNC-PAYLOAD-FRESHNESS-001|production-core|native|net::packet_transaction::client_loop::tests::udp_and_icmp_retained_datagrams_share_original_receive_time_freshness"]
fn udp_and_icmp_retained_datagrams_share_original_receive_time_freshness() {
    let received = std::time::Instant::now();
    let freshness = std::time::Duration::from_millis(10);
    for protocol in [UDP, ICMP] {
        assert!(
            super::transitions::retained_payload_is_fresh(
                received,
                received + freshness,
                freshness,
            ),
            "{protocol:?} boundary payload must remain fresh"
        );
        assert!(
            !super::transitions::retained_payload_is_fresh(
                received,
                received + freshness + std::time::Duration::from_nanos(1),
                freshness,
            ),
            "{protocol:?} stale payload must be rejected"
        );
        assert!(
            !super::transitions::retained_payload_is_fresh(
                received + std::time::Duration::from_nanos(1),
                received,
                freshness,
            ),
            "{protocol:?} backwards time must fail closed"
        );
    }
}

#[test]
#[doc = "pkthere-evidence|activated-publication-race-freshness|SYNC-PAYLOAD-FRESHNESS-001|production-core|native|net::packet_transaction::client_loop::tests::publication_contention_restores_the_same_packet_identity_and_receive_time"]
fn publication_contention_restores_the_same_packet_identity_and_receive_time() {
    let received_at = std::time::Instant::now();
    let flow = Udp(LogicalEndpoint::from_socket_addr(
        "127.0.0.1:40110".parse().expect("source endpoint"),
    ));
    let identity = AdmittedPacketIdentityV1::for_test(flow, None);
    let payload = BufferedPayload::from_event_at_with_identity_for_test(
        &PayloadEvent::user_payload_plain(UDP, b"publication-race"),
        None,
        received_at,
        Some(identity),
    );
    let mut retained = None;

    restore_activated_payload_after_publication_race(&mut retained, payload)
        .expect("restore exact packet owner after transient gate closure");

    let restored = retained.expect("publication retry retains the packet");
    assert_eq!(restored.identity, identity);
    assert_eq!(restored.payload.received_at(), received_at);
}

#[test]
#[doc = "pkthere-evidence|admitted-packet-freshness-identity|PACKET-SUPERSESSION-ADMISSION-001|production-core|native|net::packet_transaction::client_loop::tests::freshness_replacement_requires_same_admitted_flow_session_and_user_payload"]
fn freshness_replacement_requires_same_admitted_flow_session_and_user_payload() {
    let source =
        LogicalEndpoint::from_socket_addr("127.0.0.1:40100".parse().expect("source endpoint"));
    let udp_flow = Udp(source);
    let udp = AdmittedPacketIdentityV1::for_test(udp_flow, None);
    assert!(udp.can_supersede(udp));
    assert!(
        !crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1::for_test(
            crate::flow_key::ClientFlowKey::Udp(source.with_id(40101)),
            None,
        )
        .can_supersede(udp)
    );

    let session = SessionId::for_tests();
    let icmp_flow = ClientFlowKey::from_icmp_reply_id(source, 700);
    let icmp = AdmittedPacketIdentityV1::for_test(icmp_flow, Some(session));
    assert!(icmp.can_supersede(icmp));
    assert!(
        !crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1::for_test(
            icmp_flow,
            Some(
                session
                    .response_session_id()
                    .expect("test session has successor")
            ),
        )
        .can_supersede(icmp)
    );
}
