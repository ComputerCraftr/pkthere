#[cfg(not(test))]
use crate::authority::epoch_lane_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::outbound_request_session_is_prepared;
use crate::net::packet_transaction::PipelineStage::SnapshotValidated;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::sock_mgr::StateVersion;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::StatsRecorder;
use std::mem::ManuallyDrop;
use std::time::Instant;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests;

#[cfg(all(test, miri))]
mod miri_owner_tests {
    use super::{StableFlowProjection, StableForwardPermitV1};
    use crate::flow_state::{FlowReaderLane, FlowTopologyV1};
    use crate::net::sock_mgr::StateVersion;
    use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    #[doc = "pkthere-miri|Stable forward permit normal terminal releases its exact topology read owner once|pkthere|--bin|pkthere|net::packet_transaction::context::miri_owner_tests::normal_stable_forward_permit_terminal_releases_exact_read_owner_once"]
    fn normal_stable_forward_permit_terminal_releases_exact_read_owner_once() {
        let topology = FlowTopologyV1::with_reader_lanes(1);
        let lane = FlowReaderLane::new(0);
        let read = topology
            .try_read_lane(lane)
            .expect("acquire topology read owner");
        StableForwardPermitV1::bind(
            read,
            StableFlowProjection {
                flow_epoch: 0,
                client_transmit_session_id: None,
                upstream_transmit_session_id: None,
                upstream_reply_id_acked: false,
            },
            StateVersion::INITIAL,
            SocketEvidenceKey::initial(
                SocketRole::Upstream,
                0,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            ),
            true,
        )
        .release();
        topology
            .try_read_lane(lane)
            .expect("normal terminal must release the exact topology lane")
            .release();
    }
}

pub(crate) use crate::flow_state::send_transaction_core::{
    StableFlowTerminalV1, StableProtocolReservationV1, StableSendV1, StableSocketTerminalV1,
};

#[must_use]
#[doc = "pkthere-semantic-classification|directional-forward-permit"]
pub(crate) struct StableForwardPermitV1<'flow> {
    flow_read: Option<ManuallyDrop<FlowTopologyReadPermitV1<'flow>>>,
    snapshot: StableFlowProjection,
    publication_version: StateVersion,
    destination_socket: pkthere_socket_policy::v1::SocketEvidenceKey,
    destination_is_upstream: bool,
    _not_clone_or_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StableFlowProjection {
    flow_epoch: u64,
    pub(crate) client_transmit_session_id: Option<SessionId>,
    pub(crate) upstream_transmit_session_id: Option<SessionId>,
    pub(crate) upstream_reply_id_acked: bool,
}

enum StableSnapshotRef<'snapshot> {
    Admission(&'snapshot FlowAdmissionSnapshot),
    Packet(&'snapshot PacketFlowSnapshot),
}

impl StableFlowProjection {
    fn capture(snapshot: StableSnapshotRef<'_>, flow_epoch: u64) -> Self {
        let (client_transmit_session_id, upstream_transmit_session_id, upstream_reply_id_acked) =
            match snapshot {
                StableSnapshotRef::Admission(snapshot) => (
                    snapshot.client_transmit_session_id,
                    snapshot.upstream_transmit_session_id,
                    snapshot.upstream_reply_id_acked,
                ),
                StableSnapshotRef::Packet(snapshot) => (
                    snapshot.client_transmit_session_id,
                    snapshot.upstream_transmit_session_id,
                    snapshot.upstream_reply_id_acked,
                ),
            };
        Self {
            flow_epoch,
            client_transmit_session_id,
            upstream_transmit_session_id,
            upstream_reply_id_acked,
        }
    }
}

impl<'flow> StableForwardPermitV1<'flow> {
    pub(crate) fn release(self) {
        StableFlowTerminalV1::finish(self);
    }

    pub(crate) fn for_upstream_state(
        flow_read: FlowTopologyReadPermitV1<'flow>,
        flow_state: &'flow WorkerFlowSharedV1,
        handles: &WorkerSocketBundleV1,
        audit_same_thread_pipeline: bool,
    ) -> Result<Self, FlowTopologyError> {
        let flow_epoch = flow_read.transaction_epoch();
        let projection = match flow_state.admission_snapshot_with_read(&flow_read) {
            Ok(snapshot) => {
                StableFlowProjection::capture(StableSnapshotRef::Admission(&snapshot), flow_epoch)
            }
            Err(error) => {
                flow_read.release();
                return Err(error);
            }
        };
        let permit = Self::for_upstream_projection(flow_read, projection, handles);
        if audit_same_thread_pipeline {
            checkpoint(true, SnapshotValidated);
        }
        Ok(permit)
    }

    fn for_upstream_projection(
        flow_read: FlowTopologyReadPermitV1<'flow>,
        snapshot: StableFlowProjection,
        handles: &WorkerSocketBundleV1,
    ) -> Self {
        Self::bind(
            flow_read,
            snapshot,
            handles.route.version,
            handles.route.upstream.evidence_key,
            true,
        )
    }

    pub(crate) fn for_upstream_packet(
        flow_read: FlowTopologyReadPermitV1<'flow>,
        snapshot: &PacketFlowSnapshot,
        handles: &WorkerSocketBundleV1,
    ) -> Self {
        let flow_epoch = flow_read.transaction_epoch();
        let projection =
            StableFlowProjection::capture(StableSnapshotRef::Packet(snapshot), flow_epoch);
        let publication_version = handles.route.version;
        let destination_socket = handles.route.upstream.evidence_key;
        let permit = Self::bind(
            flow_read,
            projection,
            publication_version,
            destination_socket,
            true,
        );
        checkpoint(true, SnapshotValidated);
        permit
    }

    pub(crate) fn for_listener_packet(
        flow_read: FlowTopologyReadPermitV1<'flow>,
        snapshot: &PacketFlowSnapshot,
        handles: &WorkerSocketBundleV1,
    ) -> Self {
        let flow_epoch = flow_read.transaction_epoch();
        let projection =
            StableFlowProjection::capture(StableSnapshotRef::Packet(snapshot), flow_epoch);
        let publication_version = handles.route.version;
        let destination_socket = handles.route.listener.evidence_key;
        let permit = Self::bind(
            flow_read,
            projection,
            publication_version,
            destination_socket,
            false,
        );
        checkpoint(false, SnapshotValidated);
        permit
    }

    fn bind(
        flow_read: FlowTopologyReadPermitV1<'flow>,
        snapshot: StableFlowProjection,
        publication_version: StateVersion,
        destination_socket: pkthere_socket_policy::v1::SocketEvidenceKey,
        destination_is_upstream: bool,
    ) -> Self {
        Self {
            flow_read: Some(ManuallyDrop::new(flow_read)),
            snapshot,
            publication_version,
            destination_socket,
            destination_is_upstream,
            _not_clone_or_send: std::marker::PhantomData,
        }
    }

    pub(crate) const fn snapshot(&self) -> StableFlowProjection {
        self.snapshot
    }

    fn flow_read(&self) -> &FlowTopologyReadPermitV1<'flow> {
        self.flow_read.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stable forwarding permit lost flow-read authority")
        })
    }

    pub(crate) fn validate(
        &self,
        flow_state: &WorkerFlowSharedV1,
        handles: &WorkerSocketBundleV1,
    ) -> std::io::Result<()> {
        let evidence = if self.destination_is_upstream {
            handles.route.upstream.evidence_key
        } else {
            handles.route.listener.evidence_key
        };
        if !self.flow_read().is_current()
            || self.snapshot.flow_epoch != flow_state.flow_epoch()
            || self.publication_version != handles.route.version
            || self.destination_socket != evidence
        {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
}

impl StableFlowTerminalV1 for StableForwardPermitV1<'_> {
    fn finish(mut self) {
        let flow_read = self.flow_read.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stable forwarding permit was terminalized twice")
        });
        // The exact owner is proven present before extraction.  No fallible or
        // caller-selected work follows the extraction: normal finality is the
        // read permit's sole consuming release.
        ManuallyDrop::into_inner(flow_read).release();
    }
}

impl Drop for StableForwardPermitV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-context-stableforwardpermit-drop|drop"]
    fn drop(&mut self) {
        if self.flow_read.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(5));
        }
    }
}

pub(crate) fn prepared_upstream_permit<'flow>(
    flow_state: &'flow WorkerFlowSharedV1,
    flow_lane: FlowReaderLane,
    handles: &WorkerSocketBundleV1,
    sequence_capability: &mut WorkerIcmpSequenceCapabilityV1,
) -> std::io::Result<StableForwardPermitV1<'flow>> {
    let flow_read = flow_state
        .try_topology_read(flow_lane)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
    let session_id = match flow_state.admission_snapshot_with_read(&flow_read) {
        Ok(snapshot) => match snapshot.upstream_transmit_session_id {
            Some(session_id) => session_id,
            None => {
                flow_read.release();
                return Err(std::io::ErrorKind::NotConnected.into());
            }
        },
        Err(_) => {
            flow_read.release();
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
    };
    if !outbound_request_session_is_prepared(sequence_capability, session_id) {
        flow_read.release();
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    let permit = StableForwardPermitV1::for_upstream_state(flow_read, flow_state, handles, false)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
    if permit.snapshot().upstream_transmit_session_id != Some(session_id) {
        permit.release();
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    Ok(permit)
}

pub(crate) struct PacketContext<'state, 'stats> {
    pub(crate) worker_id: usize,
    pub(crate) t_start: Instant,
    pub(crate) t_event: Instant,
    pub(crate) cfg: &'state RuntimeConfig,
    pub(crate) stats: &'stats mut StatsRecorder,
    pub(crate) flow_state: &'state WorkerFlowSharedV1,
    pub(crate) flow_lane: FlowReaderLane,
    pub(crate) flow_snapshot: Option<StableFlowProjection>,
}

impl<'state, 'stats> PacketContext<'state, 'stats> {
    #[inline]
    pub(crate) fn new(
        worker_id: usize,
        t_start: Instant,
        t_event: Instant,
        cfg: &'state RuntimeConfig,
        stats: &'stats mut StatsRecorder,
        flow_state: &'state WorkerFlowSharedV1,
    ) -> Self {
        Self {
            worker_id,
            t_start,
            t_event,
            cfg,
            stats,
            flow_state,
            flow_lane: FlowReaderLane::for_worker(worker_id, cfg.worker_flow_mode),
            flow_snapshot: None,
        }
    }

    pub(crate) const fn with_flow_snapshot(mut self, snapshot: StableFlowProjection) -> Self {
        self.flow_snapshot = Some(snapshot);
        self
    }
}

pub(crate) struct SequenceContext<'a> {
    pub(crate) client_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    pub(crate) upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
}

impl<'a> SequenceContext<'a> {
    #[inline]
    pub(crate) fn new(
        client_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
        upstream_sequence_capability: &'a mut WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        Self {
            client_sequence_capability,
            upstream_sequence_capability,
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod state_publication_allocation_tests;
#[cfg(all(test, not(miri)))]
mod worker_state_publication_tests;
