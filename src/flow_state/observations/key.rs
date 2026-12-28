use super::ControlTransactionKeyV1;
#[cfg(test)]
use super::{ControlObservationGuardV1, ReceivedControlObservationV1};
use crate::flow_key::ClientFlowKey::Icmp;
use crate::flow_state::FlowAdmissionSnapshot;
#[cfg(test)]
use crate::flow_state::FlowRuntimeStateV1;
#[cfg(test)]
use crate::flow_state::runtime;
use crate::worker_support::AdmittedWirePacket;
#[cfg(test)]
use std::time::Instant;

#[cfg(test)]
pub(crate) fn publish_control_observation_fixture_v1<'a>(
    state: &'a FlowRuntimeStateV1,
    lane: usize,
    c2u: bool,
    observed_at: Instant,
    key: Option<ControlTransactionKeyV1>,
) -> std::io::Result<Option<ControlObservationGuardV1<'a>>> {
    let received = receive_control_observation_fixture_v1(state, lane, c2u, observed_at)?;
    received.publish_key_for_test(key)
}

#[cfg(test)]
pub(crate) fn receive_control_observation_fixture_v1<'a>(
    state: &'a FlowRuntimeStateV1,
    lane: usize,
    c2u: bool,
    observed_at: Instant,
) -> std::io::Result<ReceivedControlObservationV1<'a>> {
    let polling = state.reserve_control_observation(lane, state.flow_epoch(), c2u)?;
    let observed_tick = runtime::monotonic_tick_ns(state.maintenance_origin, observed_at);
    let mut polling = polling;
    let observation = std::mem::ManuallyDrop::into_inner(
        polling
            .observation
            .take()
            .ok_or_else(|| std::io::Error::other("fixture polling observation was consumed"))?,
    )
    .receive_succeeded(observed_tick);
    Ok(ReceivedControlObservationV1 {
        state,
        observation: Some(std::mem::ManuallyDrop::new(observation)),
        flow_epoch: polling.flow_epoch,
        c2u: polling.c2u,
        observed_at,
    })
}

pub(super) fn control_transaction_key(
    admitted: &AdmittedWirePacket<'_>,
    snapshot: &FlowAdmissionSnapshot,
    flow_epoch: u64,
    c2u: bool,
) -> Option<ControlTransactionKeyV1> {
    let meta = admitted.event.icmp_meta().copied()?;
    let session_id = meta.session_id();
    let session_is_candidate = if c2u {
        snapshot.client_sessions.is_candidate(session_id)
    } else {
        snapshot.upstream_sessions.is_candidate(session_id)
    };
    let affects_control = admitted.event.is_session_control()
        || admitted.candidate_flow_key().is_some()
        || admitted.unknown_session_for_reset()
        || session_is_candidate
        || (!c2u
            && snapshot.upstream_transmit_session_id == Some(session_id)
            && !snapshot.upstream_reply_id_acked);
    if !affects_control {
        return None;
    }
    let peer_flow = admitted
        .candidate_flow_key()
        .or(snapshot.client_flow)
        .or_else(|| admitted.normalized_source.map(Icmp));
    Some(ControlTransactionKeyV1::new(
        flow_epoch, c2u, peer_flow, meta,
    ))
}
