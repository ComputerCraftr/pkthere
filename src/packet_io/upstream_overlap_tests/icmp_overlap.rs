#![cfg(all(test, not(miri), not(loom)))]

use super::{
    LogicalEndpoint, PipelineStage, SessionId, ShutdownControllerV1, TestPipelinePause, UdpSocket,
    WorkerSocketBundleV1, assert_opposite_sent, await_pipeline_readiness, receive_icmp_payload,
};
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::icmp_pipeline_fixture::packet;
use crate::net::packet_transaction::icmp_pipeline_fixture::receive_packet;
use crate::runtime_support::ControlPlaneReadyV1;
use crate::runtime_support::RuntimeConstructedV1;
use std::net::Ipv4Addr;

pub(super) struct IcmpPipelineOverlapV1<'a> {
    pub(super) startup: RuntimeConstructedV1,
    pub(super) control_plane: ControlPlaneReadyV1,
    pub(super) shutdown_ref: &'a ShutdownControllerV1,
    pub(super) handles: &'a WorkerSocketBundleV1,
    pub(super) flow_state: &'a FlowRuntimeStateV1,
    pub(super) client_sequences: &'a IcmpSequenceArenaOwnerV1,
    pub(super) client_endpoint: LogicalEndpoint,
    pub(super) session: SessionId,
    pub(super) upstream_receive_session: SessionId,
    pub(super) client: &'a UdpSocket,
    pub(super) upstream: &'a UdpSocket,
    pub(super) listener_address: std::net::SocketAddr,
    pub(super) upstream_local_address: std::net::SocketAddr,
    pub(super) pause: &'a mut TestPipelinePause,
    pub(super) paused_c2u: bool,
    pub(super) stage: PipelineStage,
}

pub(super) fn exercise_icmp_pipeline_overlap(
    scenario: IcmpPipelineOverlapV1<'_>,
) -> (std::io::Result<bool>, std::io::Result<bool>) {
    let IcmpPipelineOverlapV1 {
        startup,
        control_plane,
        shutdown_ref,
        handles,
        flow_state,
        client_sequences,
        client_endpoint,
        session,
        upstream_receive_session,
        client,
        upstream,
        listener_address,
        upstream_local_address,
        pause,
        paused_c2u,
        stage,
    } = scenario;
    let _serving = await_pipeline_readiness(
        startup,
        control_plane,
        shutdown_ref,
        "complete ICMP pipeline",
    );
    let paused_payload = if paused_c2u {
        b"paused-icmp-c2u".as_slice()
    } else {
        b"paused-icmp-u2c".as_slice()
    };
    let paused_packet = if paused_c2u {
        receive_packet(
            handles.route.listener.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.listener.listen_local_filter.id(),
                client_endpoint.id(),
                10,
                session,
                false,
                paused_payload,
            ),
        )
    } else {
        super::arm_icmp_relay_reply_for_test(
            flow_state,
            client_sequences,
            session,
            111,
            upstream_receive_session,
            11,
        );
        receive_packet(
            handles.route.upstream.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.upstream.upstream_local_filter.id(),
                handles.route.upstream.upstream_remote_filter.id(),
                11,
                upstream_receive_session,
                true,
                paused_payload,
            ),
        )
    };
    let (paused_source, paused_destination) = if paused_c2u {
        (client, listener_address)
    } else {
        (upstream, upstream_local_address)
    };
    paused_source
        .send_to(&paused_packet, paused_destination)
        .expect("send paused ICMP pipeline packet");
    assert!(
        pause.wait_until_arrived(crate::test_timing::PIPELINE_READINESS_WAIT),
        "paused ICMP direction did not reach {stage:?}"
    );

    if paused_c2u {
        super::arm_icmp_relay_reply_for_test(
            flow_state,
            client_sequences,
            session,
            112,
            upstream_receive_session,
            12,
        );
        let packet = receive_packet(
            handles.route.upstream.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.upstream.upstream_local_filter.id(),
                handles.route.upstream.upstream_remote_filter.id(),
                12,
                upstream_receive_session,
                true,
                b"progress-icmp-u2c",
            ),
        );
        upstream
            .send_to(&packet, upstream_local_address)
            .expect("send progressing ICMP U2C packet");
    } else {
        let packet = receive_packet(
            handles.route.listener.parser,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            packet(
                handles.route.listener.listen_local_filter.id(),
                client_endpoint.id(),
                13,
                session,
                false,
                b"progress-icmp-c2u",
            ),
        );
        client
            .send_to(&packet, listener_address)
            .expect("send progressing ICMP C2U packet");
    }
    assert_opposite_sent(pause, paused_c2u, stage);
    let progressed = if paused_c2u {
        receive_icmp_payload(client, b"progress-icmp-u2c")
    } else {
        receive_icmp_payload(upstream, b"progress-icmp-c2u")
    };

    pause.release();
    let paused_completed = if paused_c2u {
        receive_icmp_payload(upstream, paused_payload)
    } else {
        receive_icmp_payload(client, paused_payload)
    };
    (progressed, paused_completed)
}
