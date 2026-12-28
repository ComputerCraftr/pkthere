use crate::socket_reality::case::{RealityCase, RealityOperation};
use crate::socket_reality::evidence::{ListenerOwnerReplacementEvidence, ReusePortFanoutEvidence};
use crate::socket_reality::verify::implementation::error;
use crate::socket_reality::verify::model::{DerivedFacts, VerificationError};
use pkthere_socket_policy::v1::{
    ListenerWorkerDistribution, SocketCreationPath, listener_socket_setup_policy,
    listener_worker_socket_policy,
};

pub(super) fn verify_reuse_port_fanout(
    evidence: &ReusePortFanoutEvidence,
) -> Result<DerivedFacts, VerificationError> {
    if let Some(error_message) = &evidence.error {
        return Err(error(format!(
            "reuse-port probe failed after {} successful binds: {error_message}",
            evidence.successful_bind_count
        )));
    }
    if evidence.successful_bind_count != evidence.receiver_count {
        return Err(error(format!(
            "reuse-port probe bound {} of {} receiver sockets",
            evidence.successful_bind_count, evidence.receiver_count
        )));
    }
    let received = evidence.received_flow_counts.iter().sum::<usize>();
    if received != evidence.sent_flow_count {
        return Err(error(format!(
            "reuse-port probe received {received} of {} flows",
            evidence.sent_flow_count
        )));
    }
    let policy = listener_worker_socket_policy(evidence.receiver_count, true);
    let setup = listener_socket_setup_policy(policy, SocketCreationPath::Datagram);
    if setup.worker != policy || !setup.bind_requested_address {
        return Err(error(
            "listener setup policy does not preserve worker reuse and bind decisions",
        ));
    }
    if evidence.receiver_count > 1 && !setup.worker.reuse_address {
        return Err(error(
            "multi-worker listener policy omitted the address-reuse prerequisite",
        ));
    }
    let kernel_flow_affinity_required =
        policy.distribution == ListenerWorkerDistribution::KernelFlowAffinity;
    if kernel_flow_affinity_required && evidence.received_flow_counts.contains(&0) {
        return Err(error(format!(
            "kernel reuse-port flow affinity left a receiver idle: {:?}",
            evidence.received_flow_counts
        )));
    }
    if kernel_flow_affinity_required != policy.supports_requested_distribution() {
        return Err(error(
            "listener worker policy support does not match kernel-flow-affinity mode",
        ));
    }
    Ok(DerivedFacts::ReusePortFanout {
        receiver_count: evidence.receiver_count,
        received_flow_counts: evidence.received_flow_counts.clone(),
        kernel_flow_affinity_required,
    })
}

pub(super) fn verify_listener_owner_replacement(
    case: RealityCase,
    evidence: &ListenerOwnerReplacementEvidence,
) -> Result<DerivedFacts, VerificationError> {
    assert_eq!(case.operation, RealityOperation::ListenerOwnerReplacement);
    if let Some(error_message) = &evidence.error {
        return Err(error(format!(
            "listener owner replacement probe failed: {error_message}"
        )));
    }
    if evidence.unsupported.is_some() {
        return Ok(DerivedFacts::ListenerOwnerReplacement {
            supported: false,
            receiver_count: evidence.receiver_count,
            bound_addr: evidence.bound_addr,
            relock_owner_peer: evidence.relock_owner_peer,
        });
    }
    if evidence.successful_initial_bind_count != evidence.receiver_count {
        return Err(error(format!(
            "listener owner replacement bound {} of {} initial sockets",
            evidence.successful_initial_bind_count, evidence.receiver_count
        )));
    }
    let bound_addr = evidence
        .bound_addr
        .ok_or_else(|| error("replacement evidence omitted the bound address"))?;
    if !evidence.replacement_bind_succeeded || evidence.replacement_addr != Some(bound_addr) {
        return Err(error(format!(
            "replacement did not bind the original address: original={bound_addr}, replacement={:?}",
            evidence.replacement_addr
        )));
    }
    if evidence.initial_owner_peer.is_none()
        || !evidence.initial_owner_received
        || evidence.initial_sibling_received
    {
        return Err(error(
            "connected owner did not exclusively receive its admitted peer flow",
        ));
    }
    let relock_owner_peer = evidence
        .relock_owner_peer
        .ok_or_else(|| error("replacement group did not select and reconnect a new owner"))?;
    if !evidence.relock_owner_received {
        return Err(error(
            "new connected owner did not receive traffic after same-bind replacement",
        ));
    }
    Ok(DerivedFacts::ListenerOwnerReplacement {
        supported: true,
        receiver_count: evidence.receiver_count,
        bound_addr: Some(bound_addr),
        relock_owner_peer: Some(relock_owner_peer),
    })
}
