#![cfg(all(test, not(miri), not(loom)))]

use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::RuntimeConfig;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::PendingClientControl::Negotiate;
use crate::flow_state::{FlowRuntimeStateV1, PendingIcmpClientLock};
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::activate_receive_session_for_test;
use crate::net::icmp_sequence::install_outbound_request_session;
use crate::net::packet_transaction::PacketTraceId;
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::icmp_pipeline_fixture::assert_admitted;
use crate::net::packet_transaction::icmp_pipeline_fixture::packet;
use crate::net::packet_transaction::icmp_pipeline_fixture::receive_packet;
use crate::net::packet_transaction::test_support::activate_upstream_session_for_forwarding;
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::{SocketManager, WorkerSocketBundleV1};
use pkthere_wire::SupportedProtocol;
use std::net::{Ipv4Addr, SocketAddr};

pub(super) struct IcmpPipelineState {
    pub(super) handles: WorkerSocketBundleV1,
    pub(super) cfg: RuntimeConfig,
    pub(super) session: SessionId,
    pub(super) upstream_receive_session: SessionId,
    pub(super) client_endpoint: LogicalEndpoint,
}

pub(super) fn configure_icmp_flow(
    flow_state: &FlowRuntimeStateV1,
    handles: &WorkerSocketBundleV1,
    client: LogicalEndpoint,
    session: SessionId,
) {
    let flow_key = ClientFlowKey::Icmp(client);
    let session_key = SessionKey::initial(session).expect("initial session key");
    flow_state
        .set_pending_icmp_client_lock(
            PendingIcmpClientLock {
                flow_key,
                session_key: Some(session_key),
                observed_control: Some(Negotiate {
                    reply_id: client.id(),
                }),
                reset_challenge: 0,
                reset_evidence: None,
                listener_flow: SocketLegFlow::new(
                    Some(FlowTuple::new(
                        client,
                        handles.route.listener.listen_local_filter,
                    )),
                    Some(FlowTuple::new(
                        handles.route.listener.listen_local_filter,
                        client,
                    )),
                ),
            },
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            37,
        )
        .expect("install overlap client session");
    flow_state
        .reserve_client_flow()
        .publish_locked(flow_key)
        .expect("publish overlap ICMP flow");
    activate_upstream_session_for_forwarding(flow_state, session.get());
}

pub(super) fn configure_icmp_pipeline(
    manager: &mut SocketManager,
    flow_state: &FlowRuntimeStateV1,
    client_sequences: &mut IcmpSequenceArenaOwnerV1,
    upstream_sequences: &mut IcmpSequenceArenaOwnerV1,
    client_address: SocketAddr,
    upstream_address: SocketAddr,
) -> IcmpPipelineState {
    let session = SessionId::new(17).expect("nonzero ICMP pipeline session");
    let initial = manager
        .capture_startup_handles()
        .expect("initial ICMP pipeline handles");
    let client_endpoint = LogicalEndpoint::from_socket_addr(client_address);
    let session_key = SessionKey::initial(session).expect("initial ICMP pipeline session key");
    let pending = PendingIcmpClientLock {
        flow_key: ClientFlowKey::Icmp(client_endpoint),
        session_key: Some(session_key),
        observed_control: Some(Negotiate {
            reply_id: client_endpoint.id(),
        }),
        reset_challenge: 0,
        reset_evidence: None,
        listener_flow: SocketLegFlow::new(
            Some(FlowTuple::new(
                client_endpoint,
                initial.route.listener.listen_local_filter,
            )),
            Some(FlowTuple::new(
                initial.route.listener.listen_local_filter,
                client_endpoint,
            )),
        ),
    };
    flow_state
        .set_pending_icmp_client_lock(
            pending,
            PacketTraceId {
                worker_id: 0,
                c2u: true,
                packet_id: 1,
            },
            37,
        )
        .expect("install ICMP pipeline candidate");
    let initial_payload = IcmpPayloadMeta::new(
        client_endpoint.id(),
        initial.route.listener.listen_local_filter.id(),
        37,
        session,
        None,
    );
    let handles = super::publish_pipeline_flow(
        manager,
        flow_state,
        client_address,
        SupportedProtocol::ICMP,
        client_sequences,
        upstream_sequences,
        Some(initial_payload),
    );
    let mut cfg = test_config(Default);
    cfg.listen_proto = SupportedProtocol::ICMP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    // Group establishment consumes the initial payload and publishes the
    // physical receive-session resource atomically. Re-admitting the original
    // pending candidate here would fabricate a second lifecycle after the
    // candidate has already become active.
    activate_upstream_session_for_forwarding(flow_state, session.get());
    let admission_snapshot = flow_state.admission_snapshot();
    assert_eq!(admission_snapshot.client_receive_session_id, Some(session));
    assert!(admission_snapshot.upstream_reply_id_acked);
    assert!(admission_snapshot.upstream_transmit_session_id.is_some());
    assert_eq!(
        client_sequences.receive_session_id_for_tests(),
        Some(session)
    );
    let upstream_receive_session = admission_snapshot
        .upstream_receive_session_id
        .expect("ICMP pipeline upstream receive session was not active");
    let client_transmit_session = admission_snapshot
        .client_transmit_session_id
        .expect("ICMP pipeline client transmit session was not active");
    let upstream_transmit_session = admission_snapshot
        .upstream_transmit_session_id
        .expect("ICMP pipeline upstream transmit session was not active");
    install_outbound_request_session(client_sequences, client_transmit_session)
        .expect("prepare ICMP pipeline U2C transmit session");
    install_outbound_request_session(upstream_sequences, upstream_transmit_session)
        .expect("prepare ICMP pipeline C2U transmit session");
    assert_eq!(
        Some(upstream_receive_session),
        upstream_transmit_session.response_session_id(),
        "fixture replies must name the exact published request session"
    );
    crate::net::icmp_sequence::publish_outbound_request_through(
        upstream_sequences,
        upstream_transmit_session,
        12,
    );
    activate_receive_session_for_test(upstream_sequences, upstream_receive_session);
    assert_admitted(
        true,
        &cfg,
        &handles,
        &admission_snapshot,
        &receive_packet(
            handles.route.listener.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.listener.listen_local_filter.id(),
                client_endpoint.id(),
                1,
                session,
                false,
                b"fixture-c2u",
            ),
        ),
        client_address,
    );
    assert_admitted(
        false,
        &cfg,
        &handles,
        &admission_snapshot,
        &receive_packet(
            handles.route.upstream.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.upstream.upstream_local_filter.id(),
                handles.route.upstream.upstream_remote_filter.id(),
                2,
                upstream_receive_session,
                true,
                b"fixture-u2c",
            ),
        ),
        upstream_address,
    );
    IcmpPipelineState {
        handles,
        cfg,
        session,
        upstream_receive_session,
        client_endpoint,
    }
}
