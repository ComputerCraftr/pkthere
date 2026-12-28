use crate::cli::RuntimeConfig;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::FlowTopologyError::Busy;
use crate::flow_state::FlowTopologyError::QueueFull;
use crate::flow_state::FlowTopologyError::Shutdown;
use crate::flow_state::FlowTopologyError::TimedOut;
use crate::flow_state::PacketFlowSnapshot;
use crate::runtime_support::RuntimeFailure;
use std::time::{Duration, Instant};

pub(super) fn watchdog_flow_snapshot(
    flow_state: &FlowRuntimeStateV1,
) -> Result<PacketFlowSnapshot, FlowTopologyError> {
    watchdog_flow_snapshot_at(flow_state)
}

pub(super) fn watchdog_flow_snapshot_at(
    flow_state: &FlowRuntimeStateV1,
) -> Result<PacketFlowSnapshot, FlowTopologyError> {
    let read = flow_state.try_watchdog_topology_read()?;
    let snapshot = flow_state
        .admission_snapshot_with_read(&read)
        .map(|snapshot| snapshot.for_packet(None));
    read.release();
    snapshot
}

pub(in crate::control_plane) fn watchdog_deadline_for_flow_v1(
    flow: &FlowRuntimeStateV1,
    cfg: &RuntimeConfig,
) -> Result<Option<Instant>, RuntimeFailure> {
    let idle_timeout = Duration::from_secs(cfg.timeout_secs);
    let mut earliest = None::<Instant>;
    let snapshot = match watchdog_flow_snapshot_at(flow) {
        Ok(snapshot) => snapshot,
        Err(Busy | TimedOut | QueueFull | Shutdown) => return Ok(None),
        Err(error) => {
            return Err(RuntimeFailure::fatal(format_args!(
                "control-plane watchdog deadline snapshot failed: {error}"
            )));
        }
    };
    if !snapshot.locked {
        return Ok(None);
    }
    // ACK-gated flow visibility can precede the first worker activity sample
    // by one serving iteration. Seed that newly locked flow from the control
    // clock so the index always has a watchdog entry; when it matures, normal
    // revalidation replaces it from the latest lane-local activity timestamp.
    let idle_deadline = flow
        .control_plane_idle_deadline(idle_timeout)
        .or_else(|| Instant::now().checked_add(idle_timeout));
    for deadline in [
        snapshot.pending_icmp_client_deadline,
        snapshot.upstream_handshake_deadline,
        idle_deadline,
    ]
    .into_iter()
    .flatten()
    {
        earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
    }
    Ok(earliest)
}

pub(super) fn handshake_timeout_reached(snapshot: &PacketFlowSnapshot, now: Instant) -> bool {
    snapshot
        .upstream_handshake_deadline
        .is_some_and(|deadline| now >= deadline)
}
