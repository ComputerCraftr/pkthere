//! Independent socket-reality verification.

mod availability;
mod contract;
mod creation;
mod disconnect;
mod icmp_dgram;
mod implementation;
mod lifecycle;
mod model;
mod raw;
mod reuse_port;
mod serving_error;

use crate::socket_reality::case::RealityCase;
pub(crate) use availability::classify_creation_failure;
pub use availability::verify_requirement;
pub use implementation::verify;
pub use model::{
    DerivedFacts, RawIdObservation, RealityCaseTerminalResultV1, RealityExecutionFingerprintV1,
    VerificationError, VerificationErrorKind, VerifiedReality,
};

pub fn execution_fingerprint(
    requested: RealityCase,
) -> Result<RealityExecutionFingerprintV1, VerificationError> {
    implementation::execution_fingerprint(requested)
}

use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
use serde_json::Value;
use socket2::Domain;

fn parse_evidence_key(value: &Value) -> Result<SocketEvidenceKey, VerificationError> {
    let role = match value.get("role").and_then(Value::as_str) {
        Some("listener") => SocketRole::Listener,
        Some("upstream") => SocketRole::Upstream,
        other => {
            return Err(implementation::error(format!(
                "invalid socket evidence role {other:?}"
            )));
        }
    };
    let domain = match value.get("domain").and_then(Value::as_str) {
        Some("ipv4") => Domain::IPV4,
        Some("ipv6") => Domain::IPV6,
        other => {
            return Err(implementation::error(format!(
                "invalid socket evidence domain {other:?}"
            )));
        }
    };
    Ok(SocketEvidenceKey {
        process_id: value
            .get("process_id")
            .and_then(Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .ok_or_else(|| implementation::error("socket evidence key omitted process_id"))?,
        role,
        domain,
        socket_slot: value
            .get("socket_slot")
            .and_then(Value::as_u64)
            .and_then(|slot| u32::try_from(slot).ok())
            .ok_or_else(|| implementation::error("socket evidence key omitted socket_slot"))?,
        generation: value
            .get("generation")
            .and_then(Value::as_u64)
            .ok_or_else(|| implementation::error("socket evidence key omitted generation"))?,
    })
}

#[cfg(test)]
mod disconnect_tests;
#[cfg(test)]
mod tests;
