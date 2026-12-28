use crate::socket_reality::case::RealityCase;
use crate::socket_reality::evidence::{
    CallResult, ReceiveApi, ServingReceiveErrorEvidenceV1, SocketCall,
};
use crate::socket_reality::verify::implementation::{
    error, require_direct_dimensions, require_socket, successful_receives,
};
use crate::socket_reality::verify::model::{DerivedFacts, VerificationError};
use pkthere_socket_policy::v1::{
    ResolvedSocketPolicy, ServingReceiveErrorDispositionV1, ServingReceiveErrorStageV1,
    ServingSendErrorDispositionV1, ServingSendErrorStageV1,
};

const CONNECTED_RETRY_PAYLOAD: &[u8] = b"connected-retry";
const SEND_TO_RECOVERY_PAYLOAD: &[u8] = b"send-to-recovery";

pub(super) fn verify(
    requested: RealityCase,
    policy: ResolvedSocketPolicy,
    evidence: &ServingReceiveErrorEvidenceV1,
) -> Result<DerivedFacts, VerificationError> {
    require_direct_dimensions(
        &evidence.direct,
        requested,
        &[evidence.connected, evidence.unconnected, evidence.sink],
    )?;
    let connected = require_socket(&evidence.direct, evidence.connected)?;
    let unconnected = require_socket(&evidence.direct, evidence.unconnected)?;
    let sink = require_socket(&evidence.direct, evidence.sink)?;
    let connected_error = connected
        .calls
        .iter()
        .find_map(|call| match &call.call {
            SocketCall::Receive {
                api: ReceiveApi::Recv,
                result: CallResult::OsError(error),
            } => Some(error),
            _ => None,
        })
        .ok_or_else(|| error("connected UDP peer probe produced no receive error"))?;
    let connected_code = connected_error
        .raw_os_error
        .ok_or_else(|| error("connected UDP peer receive error omitted its exact OS error code"))?;
    let resolution = policy.resolve_serving_receive_error_v1(
        true,
        ServingReceiveErrorStageV1::PacketReceive,
        &std::io::Error::from_raw_os_error(connected_code),
    );
    if resolution.evidence.is_none()
        || resolution.disposition == ServingReceiveErrorDispositionV1::FatalUnverified
    {
        return Err(error(format!(
            "measured connected receive error {connected_code} has no exact serving policy evidence"
        )));
    }
    let connected_retry_sent = connected.calls.iter().any(|call| match &call.call {
        SocketCall::Send {
            destination: None,
            bytes,
            result: CallResult::Ok(sent),
        } => bytes == CONNECTED_RETRY_PAYLOAD && *sent == bytes.len(),
        _ => false,
    });
    let connected_retry_received =
        successful_receives(sink).any(|(_, received)| received.bytes == CONNECTED_RETRY_PAYLOAD);
    if !connected_retry_sent || !connected_retry_received {
        return Err(error(
            "connected UDP socket did not recover after its measured peer error",
        ));
    }

    let disconnected_error = unconnected
        .calls
        .iter()
        .find_map(|call| match &call.call {
            SocketCall::Send {
                destination: None,
                result: CallResult::OsError(error),
                ..
            } => error.raw_os_error,
            _ => None,
        })
        .ok_or_else(|| error("unconnected UDP send unexpectedly lacked an exact failure"))?;
    let disconnected_resolution = policy.resolve_serving_send_error_v1(
        ServingSendErrorStageV1::ConnectedSend,
        &std::io::Error::from_raw_os_error(disconnected_error),
    );
    if disconnected_resolution.evidence.is_none()
        || disconnected_resolution.disposition
            != ServingSendErrorDispositionV1::SwitchToDisconnectedSendTo
    {
        return Err(error(format!(
            "measured destinationless send error {disconnected_error} has no exact send_to transition policy"
        )));
    }
    let sent_to_bytes = unconnected.calls.iter().find_map(|call| match &call.call {
        SocketCall::Send {
            destination: Some(_),
            bytes,
            result: CallResult::Ok(sent),
        } if bytes == SEND_TO_RECOVERY_PAYLOAD && *sent == bytes.len() => Some(bytes.as_slice()),
        _ => None,
    });
    let sink_received = sent_to_bytes
        .is_some_and(|sent| successful_receives(sink).any(|(_, received)| received.bytes == sent));
    if sent_to_bytes.is_none() || !sink_received {
        return Err(error(
            "unconnected UDP send_to did not recover delivery after destinationless send failed",
        ));
    }
    Ok(DerivedFacts::ServingReceiveError {
        connected_receive_os_code: connected_code,
        connected_disposition: resolution.disposition,
        connected_retry_recovered: true,
        disconnected_send_os_code: disconnected_error,
        disconnected_disposition: disconnected_resolution.disposition,
        send_to_recovered: true,
    })
}
