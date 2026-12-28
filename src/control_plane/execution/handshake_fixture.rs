//! Shared actual handshake setup for native and modeled publication consumers.
use crate::cli::SupportedProtocol::UDP;
use crate::control_plane::transitions::UpstreamHandshakeCommitRequestV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
use crate::flow_state::send_due_control_at;
use crate::net::icmp_sequence::TxHandshakeAckPublicationV1;
use crate::net::payload::{BufferedPayload, PayloadEvent};

pub(in crate::control_plane) fn committing_request(
    flow: &FlowRuntimeStateV1,
    instance: u64,
) -> UpstreamHandshakeCommitRequestV1 {
    flow.begin_upstream_reply_id_handshake(
        2_002,
        instance,
        1,
        BufferedPayload::from_event(
            &PayloadEvent::user_payload_plain(UDP, b"retained-control-plane-handshake"),
            None,
        ),
    )
    .assert_started_for_test();
    let exchange = send_due_control_at(flow, std::time::Instant::now());
    let Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted ACK retains exact receive evidence")
    else {
        panic!("scripted peer response was not an ACK");
    };
    let TxHandshakeAckPublicationV1::Matched(request) = observation.into_publication() else {
        panic!("scripted ACK did not mint commit authority");
    };
    request
}
