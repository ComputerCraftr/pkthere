use super::{FlowRuntimeStateV1, rx_control_lanes_v1};
use crate::cli::SupportedProtocol::ICMP;
use crate::control_plane::pending_control_wake_v1;
use crate::diagnostics::PacketTraceId;
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::pending_client_lock;
use crate::flow_state::pending_client_lock_with_session;
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::activate_receive_session_for_test;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;
use crate::stats::Stats;
use crate::worker_support::WorkerSendRouteV1;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

#[test]
fn published_rx_promotion_keeps_packet_and_stats_on_the_worker_until_shutdown() {
    let flow = FlowRuntimeStateV1::new();
    let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let initial = pending_client_lock();
    let initial_session = initial.session_id().expect("initial session");
    flow.set_pending_icmp_client_lock(
        initial,
        PacketTraceId {
            worker_id: 0,
            c2u: true,
            packet_id: 1,
        },
        0,
    )
    .expect("install initial receive session");
    flow.reserve_client_flow()
        .publish_locked(initial.flow_key)
        .expect("publish initial flow");
    activate_receive_session_for_test(&sequences, initial_session);
    let candidate_session = SessionId::new(103).expect("candidate session");
    let candidate_lock =
        pending_client_lock_with_session(initial, SessionKey::for_tests_with(candidate_session, 1));
    flow.set_pending_icmp_client_lock(
        candidate_lock,
        PacketTraceId {
            worker_id: 0,
            c2u: true,
            packet_id: 2,
        },
        1,
    )
    .expect("install receive candidate");
    flow.admit_and_ack_client_candidate_for_test(&sequences, candidate_lock, Instant::now())
        .expect("mark receive candidate promotable");
    let candidate = flow
        .admission_snapshot()
        .for_packet(Some(candidate_session))
        .into_rx_promotable_candidate()
        .expect("mint exact promotion evidence");

    let (wake, wake_consumer) = pending_control_wake_v1();
    let mut bootstrap = rx_control_lanes_v1(1, &wake).expect("Rx-control lanes");
    let mut worker = bootstrap
        .take_worker(0)
        .expect("worker Rx-control endpoint");
    let mut control = bootstrap
        .take_control_plane()
        .expect("control Rx-control endpoint");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let received_at = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .expect("publish tracked receive");
    let event = PayloadEvent::user_payload_plain(ICMP, b"promote locally");
    let payload = BufferedPayload::from_event_with_stats_for_test(&event, None, received);
    let destination = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2002);
    let route = WorkerSendRouteV1 {
        dest: destination,
        dest_sa: socket2::SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002))),
        icmp_header_id: 2002,
        source_endpoint_id: Some(1001),
        advertised_reply_id: None,
        source_ip: None,
    };

    worker
        .publish_promotion(
            candidate,
            route,
            7,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 3,
            },
            payload,
            &mut recorder,
        )
        .expect("publish promotion metadata");
    assert!(
        control.lanes[0]
            .promotion_requests
            .try_pop()
            .expect("promotion request lane")
            .is_some(),
        "the control plane receives promotion evidence without the packet"
    );

    worker
        .finish_for_worker_shutdown()
        .expect("worker retains promotion packet")
        .bind_retire_without_send(&mut recorder)
        .terminalize();
    drop(wake_consumer);
    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "shutdown must exclude the worker-local promotion packet"
    );
}
