use crate::cli::SupportedProtocol;
#[cfg(not(miri))]
use crate::endpoint::LogicalEndpoint;
#[cfg(not(miri))]
use crate::flow_key::{FlowTuple, SocketLegFlow};
use crate::flow_state::ControlTransactionKeyV1;
use crate::flow_state::ReplyIdHandshakeCommitTokenV1;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::send_due_control_at;
use crate::flow_state::{FlowRuntimeStateV1, ReplyIdHandshakeAck};
use crate::net::framing_shim::IcmpTunnelControl::SessionActivated as SessionActivatedControl;
#[cfg(not(miri))]
use crate::net::framing_shim::{ResetRequired, SessionId};
use crate::net::framing_shim::{SessionActivated, SessionKey};
#[cfg(not(miri))]
use crate::net::packet_headers::select_packet_parser;
#[cfg(not(miri))]
use crate::net::packet_transaction::WorkerSendCapabilityV1;
#[cfg(not(miri))]
use crate::net::packet_transaction::test_support::{bind_test_socket_authority, udp_socket};
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::{BufferedPayload, PayloadEvent};
#[cfg(not(miri))]
use crate::net::sock_mgr::{
    ListenerMetadata, SocketEvidenceKey, StateVersion, UpstreamMetadata, WorkerSocketBundleV1,
};
#[cfg(not(miri))]
use crate::runtime_support::{RuntimeStopSourceV1, ShutdownControllerV1};
use crate::stats::{ProducerSealResult, Stats};
#[cfg(not(miri))]
use pkthere_socket_policy::v1::{
    ProtocolPolicyIntent, SocketRole, resolve_socket_policy_with_protocol_intent,
};
#[cfg(not(miri))]
use socket2::{Domain, Type};
#[cfg(not(miri))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(not(miri))]
use std::num::NonZeroU64;
use std::time::Instant;

fn committing_handshake(
    flow_state: &FlowRuntimeStateV1,
    instance: u64,
) -> ReplyIdHandshakeCommitTokenV1 {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"owned-once");
    flow_state
        .begin_upstream_reply_id_handshake(
            2002,
            instance,
            1,
            BufferedPayload::from_event(&event, None),
        )
        .assert_started_for_test();
    let exchange = send_due_control_at(flow_state, std::time::Instant::now());
    let Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted ACK retains exact receive evidence")
    else {
        panic!("scripted peer response was not an ACK");
    };
    let ReplyIdHandshakeAck::Matched { token, .. } = observation.into_parts().0 else {
        panic!("ACK must enter committing state");
    };
    token
}

#[cfg(not(miri))]
fn unresolved_ack_destination_handles() -> WorkerSocketBundleV1 {
    let zero = LogicalEndpoint::from_socket_addr_with_id(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        0,
    );
    let upstream_flow = SocketLegFlow::new(
        Some(FlowTuple::new(zero, zero)),
        Some(FlowTuple::new(zero, zero)),
    );
    let listener_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Listener,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        crate::cli::TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    let upstream_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        crate::cli::TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    let listener_socket = udp_socket();
    listener_socket
        .configure_worker_io_lanes(1)
        .expect("configure unresolved listener send lane");
    bind_test_socket_authority(&listener_socket, SocketRole::Listener, 0);
    let upstream_socket = udp_socket();
    upstream_socket
        .configure_worker_io_lanes(1)
        .expect("configure unresolved upstream send lane");
    bind_test_socket_authority(&upstream_socket, SocketRole::Upstream, 0);
    WorkerSocketBundleV1::new(
        ListenerMetadata {
            flow: None,
            listener_flow: SocketLegFlow::empty(),
            listen_local_filter: zero,
            listen_local_kernel_addr: zero.to_socket_addr(),
            evidence_key: SocketEvidenceKey::initial(
                SocketRole::Listener,
                0,
                zero.to_socket_addr(),
            ),
            sock_type: Type::DGRAM,
            policy: listener_policy,
            parser: select_packet_parser(SupportedProtocol::UDP, Domain::IPV4, listener_policy)
                .expect("zero-ID listener parser"),
        },
        listener_socket,
        UpstreamMetadata {
            upstream_remote_filter: zero,
            upstream_local_filter: zero,
            upstream_local_kernel_addr: zero.to_socket_addr(),
            evidence_key: SocketEvidenceKey::initial(
                SocketRole::Upstream,
                0,
                zero.to_socket_addr(),
            ),
            upstream_flow,
            sock_type: Type::DGRAM,
            policy: upstream_policy,
            parser: select_packet_parser(SupportedProtocol::UDP, Domain::IPV4, upstream_policy)
                .expect("zero-ID upstream parser"),
        },
        upstream_socket,
        StateVersion::INITIAL,
    )
}

#[test]
fn successful_topology_failure_rollback_remains_retryable_without_fatal_exit() {
    let flow_state = FlowRuntimeStateV1::new();
    let token = committing_handshake(&flow_state, 72);

    assert!(matches!(
        flow_state
            .own_upstream_reply_id_handshake_commit(token)
            .rollback(),
        Ok(crate::flow_state::HandshakeRollbackOutcome::Retryable)
    ));
    let exchange = send_due_control_at(&flow_state, std::time::Instant::now());
    let Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted retry ACK retains exact receive evidence")
    else {
        panic!("scripted retry response was not an ACK");
    };
    assert!(matches!(
        observation.into_parts().0,
        ReplyIdHandshakeAck::Matched { .. }
    ));
}

#[test]
#[doc = "pkthere-evidence|upstream-failed-control-observation-finality|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::upstream::ack_tests::failed_control_classification_releases_its_exact_observation_lane"]
fn failed_control_classification_releases_its_exact_observation_lane() {
    let state =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
    let icmp = IcmpPayloadMeta::new_control(
        1,
        1,
        0,
        SessionActivatedControl(SessionActivated::new(SessionKey::for_tests(), 7)),
    );
    let guard = crate::flow_state::publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            icmp,
        )),
    )
    .expect("publish failed-classification observation")
    .expect("failed-classification observation guard");
    let observation = state
        .validate_tx_control_observation(
            state.flow_epoch(),
            guard
                .into_tx_control()
                .expect("bind failed-classification observation"),
            icmp,
        )
        .expect("verify failed-classification observation");
    assert_eq!(state.control_observation_count_for_tests(), 1);
    let invalid_event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"not-control");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    assert!(
        super::super::upstream_ack::validate_observation_time_or_terminalize(
            observation,
            &invalid_event,
            &mut recorder,
        )
        .is_err(),
        "the actual invalid-observation stage must fail"
    );

    assert_eq!(
        state.control_observation_count_for_tests(),
        0,
        "fatal classification must not leave an armed observation owner behind"
    );
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    stats.terminal_release();
}

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-evidence|upstream-expected-ack-destination-failure-finality|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::upstream::ack_tests::missing_expected_ack_destination_releases_the_actual_verified_observation"]
fn missing_expected_ack_destination_releases_the_actual_verified_observation() {
    let mut handles = unresolved_ack_destination_handles();
    let mut send_capability = WorkerSendCapabilityV1::new(true, 0, &handles)
        .expect("bind missing-ACK-destination send capability");
    assert!(
        send_capability
            .expected_upstream_ack_destination(&handles)
            .is_err(),
        "fixture must exercise the actual unresolved ACK destination"
    );
    let state =
        std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
    let reset = ResetRequired::new(
        SessionId::new(17).expect("rejected session"),
        9,
        None,
        NonZeroU64::new(41).expect("reset challenge"),
    );
    let event = PayloadEvent::session_reset_required(0, 0, 9, SupportedProtocol::ICMP, reset);
    let icmp = event.icmp_meta().copied().expect("reset ICMP metadata");
    let observed_at = Instant::now();
    let guard = crate::flow_state::publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        observed_at,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            icmp,
        )),
    )
    .expect("publish missing-destination observation")
    .expect("missing-destination observation guard");
    let observation = state
        .validate_tx_control_observation(
            state.flow_epoch(),
            guard
                .into_tx_control()
                .expect("bind missing-destination observation"),
            icmp,
        )
        .expect("verify missing-destination observation");
    let (wake, wake_consumer) = crate::control_plane::pending_control_wake_v1();
    let mut lanes = crate::control_plane::tx_pool_control_lanes_v1(1, &wake)
        .expect("missing-destination Tx-control lanes");
    let mut worker = lanes
        .take_worker(0)
        .expect("missing-destination worker lane")
        .bind_flow_owner(std::sync::Arc::clone(&state));
    let control = lanes
        .take_control_plane()
        .expect("missing-destination control lane");
    let cfg = crate::worker_support::admission_test_support::test_config(
        crate::cli::IcmpReplyIdRequest::Default,
    );
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let stop: &dyn RuntimeStopSourceV1 = shutdown.as_ref();
    let mut context = super::UpstreamWorkerContext {
        t_start: observed_at,
        cfg: &cfg,
        worker_id: 0,
        worker_pair_id: 0,
        flow_lane: crate::flow_state::FlowReaderLane::new(0),
        flow_state: &state,
        stats: &mut recorder,
        exit_code_set: stop,
    };

    let result = super::super::upstream_ack::consume_reply_id_ack(
        super::super::upstream_ack::UpstreamControlResourcesV1 {
            context: &mut context,
            handles: &mut handles,
            c2u_send_capability: &mut send_capability,
            tx_pool_control: &mut worker,
        },
        super::super::upstream_ack::ObservedUpstreamControlV1 {
            event: &event,
            trace: crate::net::packet_transaction::PacketTraceId {
                worker_id: 0,
                c2u: false,
                packet_id: 1,
            },
            observation,
        },
    );
    assert!(result.is_err());
    assert_eq!(
        state.control_observation_count_for_tests(),
        0,
        "the actual destination failure must consume its retained observation"
    );
    worker
        .terminal_release()
        .expect("release missing-destination worker control lane");
    control
        .terminal_release()
        .expect("release missing-destination control owner");
    send_capability
        .retire()
        .expect("retire missing-destination send capability");
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    drop(wake_consumer);
    stats.terminal_release();
}
