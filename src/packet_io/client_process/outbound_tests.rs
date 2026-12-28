use crate::cli::IcmpReplyIdRequest::Default;
#[cfg(all(not(loom), not(miri)))]
use crate::cli::SupportedProtocol::ICMP;
use crate::endpoint::LogicalEndpoint;
#[cfg(all(not(loom), not(miri)))]
use crate::flow_key::ClientFlowKey::Udp;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionKey;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::AdmittedPacketIdentityV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::ReceiveBufferOwnerV1;
use crate::net::packet_transaction::admission_test_support::test_config;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::client_loop::test_support::{
    retained_test_execution_context, unused_manager,
};
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::receive_return::prepared_owner_test_support::reclaim_and_retire;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::sync_buffer::WorkerSyncPayloadFinalityV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::payload::BufferedPayload;
#[cfg(all(not(loom), not(miri)))]
use crate::net::payload::BufferedPayloadReceiveOwnerV1::UserPayload;
use crate::net::payload::ControlPacketProxyV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::payload::ReceiveBackedPayloadV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::payload::bind_receive_backed_frontier_for_test;
#[cfg(all(not(loom), not(miri)))]
use crate::runtime_support::ShutdownControllerV1;
#[cfg(all(not(loom), not(miri)))]
use crate::stats::{Stats, StatsRecorder};
use std::sync::Arc;
#[cfg(all(not(loom), not(miri)))]
use std::time::Duration;

#[cfg(all(not(loom), not(miri)))]
fn receive_backed_payload(recorder: &mut StatsRecorder) -> BufferedPayload {
    let mut owner = ReceiveBufferOwnerV1::create();
    owner.begin_receive().expect("arm receive-buffer ownership");
    let received_at = std::time::Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish successful receive");
    let storage = bind_receive_backed_frontier_for_test(
        ReceiveBackedPayloadV1::new(owner, 0..0).expect("construct receive-backed packet"),
        received,
    );
    BufferedPayload::from_receive_owner(UserPayload {
        dst_proto: ICMP,
        bytes: std::mem::ManuallyDrop::new(storage),
        icmp: None,
        trace: None,
        received_at,
        admitted_identity: AdmittedPacketIdentityV1::for_test(
            Udp(LogicalEndpoint::from_socket_addr(
                "127.0.0.1:41000".parse().expect("test flow"),
            )),
            None,
        ),
    })
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-evidence|control-proxy-failure-packet-finality|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::client_process::outbound_tests::missing_control_proxy_destination_preserves_primary_cause_when_recovery_return_also_fails"]
fn missing_control_proxy_destination_preserves_primary_cause_when_recovery_return_also_fails() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let manager = unused_manager("127.0.0.1:43991".parse().expect("unused upstream"));
    let handles = manager
        .capture_startup_handles()
        .expect("capture unassociated worker handles");
    let arena = crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new();
    let sequence = arena.worker_capability();
    let cfg = test_config(Default);
    let stop = ShutdownControllerV1::new(1).expect("bounded stop core");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut context = retained_test_execution_context(
        std::time::Instant::now(),
        &cfg,
        &flow,
        &mut recorder,
        &sequence,
        &stop,
    );
    let (wake, wake_consumer) = crate::control_plane::pending_control_wake_v1();
    let mut controls =
        crate::control_plane::tx_pool_control_lanes_v1(1, &wake).expect("handshake control lanes");
    let mut worker_control = controls
        .take_worker(0)
        .expect("handshake worker control")
        .bind_flow_owner(Arc::clone(&flow));
    let control = controls
        .take_control_plane()
        .expect("handshake control owner");
    let mut pending = crate::control_plane::sync_payload_lanes_v1(1, Duration::from_secs(1))
        .expect("handshake packet lane");
    let mut pending_worker = pending.take_worker(0).expect("handshake packet worker");
    let pending_control = pending
        .take_control_plane()
        .expect("handshake packet control");
    let mut returns = ReceiveBufferLocalReturnsV1::new(1).expect("one local packet return");
    let trace = crate::net::packet_transaction::PacketTraceId {
        worker_id: 0,
        c2u: true,
        packet_id: 17,
    };
    let negotiation =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    let payload = receive_backed_payload(context.stats);

    let error = super::super::client_process_outbound::begin_outbound_handshake_with_worker_packet(
        &mut context,
        super::super::client_process_outbound::OutboundHandshakeResourcesV1 {
            tx_pool_control: &mut worker_control,
            pending: &mut pending_worker,
            returns: &mut returns,
            handles: &handles,
        },
        payload,
        trace,
        negotiation,
    )
    .expect_err("unassociated listener route cannot build a control proxy");
    assert_eq!(error.operation(), "build handshake control proxy");
    assert!(
        !returns.is_empty(),
        "proxy failure must return the physical packet"
    );
    let recovery_payload = receive_backed_payload(context.stats);
    let recovery_error =
        super::super::client_process_outbound::retain_recovery_packet_and_build_control_proxy(
            &mut pending_worker,
            &mut returns,
            &handles,
            recovery_payload,
            trace,
            context.stats,
            &cfg,
        )
        .expect_err("recovery cannot build a proxy or return into the full local lane");
    assert_eq!(
        recovery_error.operation(),
        "build handshake control proxy",
        "the failed physical return is secondary and cannot replace the causal proxy failure"
    );

    pending_worker
        .finish_for_worker_shutdown()
        .expect("finish empty pending lane")
        .bind_worker_finality(
            WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, context.stats),
            &cfg,
        )
        .terminalize()
        .expect("finish packet finality");
    pending_control.finish_for_shutdown();
    worker_control
        .terminal_release()
        .expect("release worker control owner");
    control.terminal_release().expect("release control owner");
    wake.terminal_release();
    drop(wake_consumer);
    drop(context);
    sequence.retire_control_plane();
    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "proxy failure must terminally resolve the packet stats frontier"
    );
    assert_eq!(
        stats.invariant_failures_for_test(),
        1,
        "the simultaneous return failure must publish exactly one secondary invariant"
    );
    reclaim_and_retire(returns);
}

#[test]
#[doc = "pkthere-evidence|handshake-start-ownership-rejection-finality|PACKET-THREAD-AFFINITY-001|production-core|native|net::packet_transaction::client_process::outbound_tests::handshake_start_ownership_rejection_consumes_only_a_control_proxy"]
fn handshake_start_ownership_rejection_consumes_only_a_control_proxy() {
    let source = std::sync::Arc::new(FlowRuntimeStateV1::new());
    let target = FlowRuntimeStateV1::new();
    let transaction = source
        .try_reserve_client_flow_owned()
        .expect("reserve source flow transaction");
    let received_at = std::time::Instant::now();
    let proxy = ControlPacketProxyV1::from_received_packet(None, received_at);
    let negotiation =
        ReplyIdNegotiation::negotiate_with_key(41, SessionKey::for_tests()).expect("negotiation");
    let cfg = test_config(Default);

    assert!(
        target
            .execute_handshake_start_control_plane(transaction, proxy, negotiation, &cfg)
            .is_err(),
        "a transaction from another flow must be rejected"
    );
}
