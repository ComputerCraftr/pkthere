use super::WorkerFlowMode;
use crate::atomic_core::deferred_spsc_v1;
use crate::cli::RequestedConfig;
use crate::control_plane::control_deadline_workspace_bytes_v1;
use crate::control_plane::control_thread_body_bytes_v1;
use crate::control_plane::sequence_control_inventory_bytes_v1;
use crate::control_plane::workspace_bytes_v1 as control_plane_workspace_bytes_v1;
use crate::deferred_observability::DETAIL_BLOCK_COUNT;
use crate::deferred_observability::PACKET_DETAIL_STORAGE_BYTES;
use crate::deferred_observability::workspace_bytes_v1 as diagnostic_workspace_bytes_v1;
use crate::deferred_observability::{COMPACT_QUEUE_CAPACITY, DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1};
use crate::deferred_observability::{
    TIMING_EVIDENCE_CAPACITY_V1, TimingConsumerV1, TimingProducerV1,
};
use crate::flow_claim::workspace_dimensions_v1;
use crate::flow_state::ACTIVITY_LANE_BYTES;
use crate::flow_state::CONTROL_OBSERVATION_LANE_BYTES;
use crate::flow_state::DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1;
use crate::flow_state::FLOW_READER_LANE_BYTES;
use crate::flow_state::FlowRuntimeWorkspaceDimensionsV1;
use crate::flow_state::MAX_DRAINING_SESSIONS;
use crate::flow_state::MAX_RECEIVE_SESSION_CANDIDATES;
use crate::flow_state::WORKER_COMMAND_WAKE_SLOT_BYTES_V1;
use crate::flow_state::relay_reply_workspace_bytes_v1;
use crate::flow_state::session_workspace_dimensions_v1;
use crate::net::icmp_sequence::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1;
use crate::net::icmp_sequence::IcmpCompletionRetentionPlanV1;
use crate::net::icmp_sequence::IcmpReplayWindowPlanV1;
use crate::net::icmp_sequence::{
    COMPLETION_DEFERRED_SLOT_BYTES_V1, COMPLETION_HISTORY_SLOT_BYTES_V1,
    PHYSICAL_COMPLETION_SLOT_BYTES_V1, RECEIVE_WINDOW_FIXED_BYTES_V1,
    SEQUENCE_ARENA_FIXED_BYTES_V1, TRANSMIT_WINDOW_FIXED_BYTES_V1,
};
use crate::net::icmp_sequence::{IcmpSequenceArenaOwnerV1, IcmpSequenceObservationV1};
use crate::net::managed_socket::ReceiveBuffer;
use crate::net::managed_socket::SOCKET_IO_LANE_BYTES;
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::net::sock_mgr::SocketStateSnapshot;
use crate::net::sock_mgr::runtime_workspace_bytes_v1;
use crate::runtime_support::ThreadRole::ClientWorker;
use crate::runtime_support::ThreadRole::ControlPlane;
use crate::runtime_support::ThreadRole::Watchdog;
use crate::stats::workspace_bytes_v1 as stats_workspace_bytes_v1;
use crate::worker_support::IcmpTimingSlotRecordV1;
use crate::worker_support::ReceiveBufferOwnerV1;
use crate::worker_support::WorkerSendPublicationControlV1;
use crate::worker_support::sync_custody_workspace_bytes_v1;
use std::io;
use std::time::Duration;

const RECEIVE_BUFFERS_PER_FORWARDER: usize = 4;
const DIAGNOSTIC_DETAIL_BLOCKS_PER_FORWARDER: usize = DETAIL_BLOCK_COUNT;
const MAX_RUNTIME_WORKSPACE_BYTES_V1: usize = 512 * 1024 * 1024;
// Main supervision, five auxiliary roles and the Unix signal consumer.
const SUPERVISED_NON_FORWARDER_SLOTS_V1: usize = 6 + cfg!(unix) as usize;

mod control_lanes;
mod deadlines;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use control_lanes::ControlLaneWorkspaceDimensionsV1;
pub(crate) use control_lanes::{
    ClientFlowLaneDimensionV1, DeferredUpstreamLaneDimensionV1, RxControlLaneDimensionV1,
    StaleAssociationLaneDimensionV1, TxPoolLaneDimensionV1,
};
mod readiness;
pub(crate) use deadlines::{
    ClientFlowWorkspaceDimensionV1, ControlDeadlineWorkspaceDimensionV1,
    ControlManagerWorkspaceDimensionV1,
};
use readiness::supervisor_storage_bytes;
pub(crate) use readiness::{
    ReadinessWorkspaceDimensionV1, ShutdownWorkspaceDimensionV1, SupervisorInventoryDimensionV1,
};
mod stats;
pub(crate) use stats::{StatsCollectorDimensionV1, StatsWorkspaceDimensionV1};
mod task_bodies;
use task_bodies::{RemainingTaskBodiesV1, task_body_bytes};
mod sequence_arenas;
pub(crate) use sequence_arenas::SequenceArenaDimensionV1;
mod flow_states;
pub(crate) use flow_states::{
    ControlBitmapAllocationDimensionV1, ControlSendAllocationDimensionV1,
    FlowRuntimeAllocationDimensionV1, RelayReplyAllocationDimensionV1,
    SessionPoolRxAllocationDimensionV1, SessionPoolTxAllocationDimensionV1,
};

/// Opaque capacity authority minted only after the complete runtime workspace
/// has passed overflow and 512-MiB budget validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "workspace capacity authority must be consumed by a bootstrap constructor"]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct RuntimeWorkspaceCapacityV1(usize);

impl RuntimeWorkspaceCapacityV1 {
    pub(super) const fn from_checked_plan(value: usize) -> Self {
        Self(value)
    }

    pub(crate) const fn get(self) -> usize {
        self.0
    }

    pub(crate) const fn checked_mul(self, value: usize) -> Option<Self> {
        match self.0.checked_mul(value) {
            Some(capacity) => Some(Self(capacity)),
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn for_test(value: usize) -> Self {
        Self(value)
    }
}

/// Checked pre-serving inventory for every configuration-scaled physical
/// storage family. Constructors consume these dimensions; they do not derive
/// independent maxima after threads start.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "the checked runtime workspace plan must govern bootstrap allocation"]
pub(super) struct RuntimeWorkspacePlanV1 {
    pub(super) worker_pairs: usize,
    pub(super) forwarding_threads: usize,
    pub(super) flow_count: usize,
    pub(super) worker_flow_mode: WorkerFlowMode,
    pub(super) flow_runtime_dimensions: FlowRuntimeWorkspaceDimensionsV1,
    pub(super) receive_buffers_per_forwarder: usize,
    pub(super) receive_buffer_count: usize,
    pub(super) receive_capture_bytes: usize,
    pub(super) diagnostic_detail_count: usize,
    pub(super) diagnostic_detail_bytes: usize,
    pub(super) sequence_arena_count: usize,
    pub(super) socket_io_lane_count: usize,
    pub(super) active_completion_window_capacity: usize,
    pub(super) completion_maximum_outstanding_sends: usize,
    pub(super) completion_retention_entries: usize,
    pub(super) completion_retention_plan: IcmpCompletionRetentionPlanV1,
    pub(super) replay_sequences: usize,
    pub(super) replay_plan: IcmpReplayWindowPlanV1,
    pub(super) supervised_slots: usize,
    unissued_receive_forwarders: usize,
    unissued_stats: bool,
    unissued_readiness: bool,
    unissued_shutdown: bool,
    unissued_control_deadlines: bool,
    unissued_control_managers: bool,
    unissued_control_lanes: bool,
    unissued_worker_publication_controls: bool,
    unissued_diagnostics: bool,
    unissued_supervisor_inventory: bool,
    unissued_sequence_control: bool,
    unissued_sequence_observations: bool,
    unissued_sequence_arenas: usize,
    unissued_flow_states: usize,
    unissued_sync_custodies: usize,
    remaining_task_bodies: RemainingTaskBodiesV1,
    bytes: RuntimeWorkspaceBytesV1,
}

/// One pre-thread allocation for a client worker's reusable packet/schedule
/// custody. Shared sequence owners still have distinct worker-local custody.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SyncCustodyWorkspaceDimensionV1 {
    bytes: usize,
}

/// Exact backing allocation for the control plane's one publication endpoint
/// per forwarding thread. This is distinct from the endpoints' internal
/// bounded lanes, which are accounted by their own constructors.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct WorkerPublicationWorkspaceDimensionV1 {
    controls: usize,
}

impl WorkerPublicationWorkspaceDimensionV1 {
    pub(crate) fn allocate_empty(self) -> io::Result<Vec<Option<WorkerSendPublicationControlV1>>> {
        let mut controls = Vec::new();
        controls
            .try_reserve_exact(self.controls)
            .map_err(|_| io::Error::other("could not allocate checked worker publications"))?;
        controls.extend((0..self.controls).map(|_| None));
        Ok(controls)
    }
}

impl SyncCustodyWorkspaceDimensionV1 {
    pub(crate) const fn into_bytes(self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    pub(crate) const fn for_test() -> Self {
        Self {
            bytes: sync_custody_workspace_bytes_v1(),
        }
    }
}

/// Linear authority for one forwarder's already-budgeted receive allocation.
/// Neither this dimension nor its individual physical-buffer permits is Copy.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ReceiveWorkspaceDimensionV1 {
    buffers: usize,
}

/// One physical sequence-control inventory and its logical worker-pair map.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SequenceControlWorkspaceDimensionV1 {
    arenas: usize,
    worker_pairs: usize,
}

/// Logical observation entries are distinct from physical arena count: shared
/// workers still render one directional pair each without growing a Vec.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(super) struct SequenceObservationDimensionV1 {
    arenas: usize,
    entries: usize,
}

impl SequenceObservationDimensionV1 {
    pub(super) fn collect(
        self,
        owners: &[IcmpSequenceArenaOwnerV1],
        pairs: &[[usize; 2]],
    ) -> io::Result<Vec<IcmpSequenceObservationV1>> {
        if owners.len() != self.arenas
            || pairs.len().checked_mul(2) != Some(self.entries)
            || pairs.iter().any(|[client, upstream]| {
                client == upstream || *client >= self.arenas || *upstream >= self.arenas
            })
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(self.entries)
            .map_err(|_| io::Error::other("could not allocate checked sequence observations"))?;
        for [client, upstream] in pairs {
            observations.push(owners[*client].observation());
            observations.push(owners[*upstream].observation());
        }
        Ok(observations)
    }
}

impl SequenceControlWorkspaceDimensionV1 {
    pub(crate) const fn into_counts(self) -> (usize, usize) {
        (self.arenas, self.worker_pairs)
    }

    #[cfg(test)]
    pub(crate) const fn for_test(arenas: usize, worker_pairs: usize) -> Self {
        Self {
            arenas,
            worker_pairs,
        }
    }
}

/// The complete diagnostic topology, issued once from the whole-runtime plan.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct DiagnosticWorkspaceDimensionV1 {
    workers: usize,
    packet_details: bool,
    correlation: DiagnosticCorrelationDimensionV1,
}

/// One correlation allocation, including its exact origin-indexed counters.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct DiagnosticCorrelationDimensionV1 {
    origins: usize,
    entries: usize,
}

impl DiagnosticCorrelationDimensionV1 {
    fn checked(origins: usize) -> io::Result<Self> {
        let entries = origins
            .checked_mul(COMPACT_QUEUE_CAPACITY)
            .ok_or_else(|| io::Error::other("diagnostic correlation capacity overflow"))?;
        Ok(Self { origins, entries })
    }

    pub(crate) const fn into_capacities(self) -> (usize, usize) {
        (self.origins, self.entries)
    }

    #[cfg(test)]
    pub(crate) fn for_test(origins: usize) -> Self {
        Self::checked(origins).expect("valid test diagnostic origins")
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct TimingEvidenceDimensionV1 {
    issued: (),
}

impl TimingEvidenceDimensionV1 {
    pub(crate) fn allocate(self) -> io::Result<(TimingProducerV1, TimingConsumerV1)> {
        let Self { issued: () } = self;
        deferred_spsc_v1::<IcmpTimingSlotRecordV1, TIMING_EVIDENCE_CAPACITY_V1>()
            .map_err(|_| io::Error::other("timing evidence lane dimensions are invalid"))
    }
}

impl DiagnosticWorkspaceDimensionV1 {
    pub(crate) fn into_topology(
        self,
    ) -> (
        usize,
        bool,
        impl ExactSizeIterator<Item = TimingEvidenceDimensionV1>,
        DiagnosticCorrelationDimensionV1,
    ) {
        (
            self.workers,
            self.packet_details,
            (0..self.workers).map(|_| TimingEvidenceDimensionV1 { issued: () }),
            self.correlation,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(workers: usize, packet_details: bool) -> Self {
        Self {
            workers,
            packet_details,
            correlation: DiagnosticCorrelationDimensionV1::for_test(
                workers
                    .checked_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1)
                    .expect("valid test diagnostic topology"),
            ),
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ReceiveBufferDimensionV1 {
    issued: (),
}

impl ReceiveBufferDimensionV1 {
    pub(crate) fn allocate(self) -> Box<ReceiveBuffer<{ MAX_RECEIVE_CAPTURE }>> {
        let Self { issued: () } = self;
        Box::new(ReceiveBuffer::new())
    }
}

impl ReceiveWorkspaceDimensionV1 {
    pub(crate) fn into_buffers(self) -> impl ExactSizeIterator<Item = ReceiveBufferDimensionV1> {
        (0..self.buffers).map(|_| ReceiveBufferDimensionV1 { issued: () })
    }

    #[cfg(test)]
    pub(crate) const fn for_test(buffers: usize) -> Self {
        Self { buffers }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RuntimeWorkspaceBytesV1 {
    receive_storage: usize,
    diagnostic_queue: usize,
    stats_and_frontier: usize,
    flow_state: usize,
    lane_and_control: usize,
    control_deadlines: usize,
    control_manager_retries: usize,
    worker_publication_controls: usize,
    control_task_body: usize,
    worker_and_printer_task_bodies: usize,
    socket_publication: usize,
    ready_session: usize,
    completion_storage: usize,
    replay_storage: usize,
    relay_reply_storage: usize,
    supervisor_state: usize,
    prepared_send_storage: usize,
    reserved_thread_stack: usize,
    checked_total: usize,
}

impl RuntimeWorkspacePlanV1 {
    pub(super) const fn worker_pair_capacity(&self) -> RuntimeWorkspaceCapacityV1 {
        RuntimeWorkspaceCapacityV1::from_checked_plan(self.worker_pairs)
    }

    pub(super) const fn socket_io_lane_capacity(&self) -> RuntimeWorkspaceCapacityV1 {
        RuntimeWorkspaceCapacityV1::from_checked_plan(self.socket_io_lane_count)
    }

    pub(super) fn resolve_requested(cfg: &RequestedConfig) -> io::Result<Self> {
        let socket_count = cfg
            .workers
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("workspace socket count overflowed"))?;
        let capture_bytes = socket_count
            .checked_mul(MAX_RECEIVE_CAPTURE)
            .ok_or_else(|| io::Error::other("workspace receive capture sum overflowed"))?;
        let replay_plan = if cfg.icmp_sync_pps > 0 {
            let synchronized = IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(
                cfg.icmp_sync_pps,
                Duration::from_millis(cfg.buffered_datagram_freshness_ms),
            )?;
            IcmpReplayWindowPlanV1::for_receive_capacity(
                synchronized.represented_sequences().max(
                    IcmpReplayWindowPlanV1::default_receive_capacity()?.represented_sequences(),
                ),
            )?
        } else {
            IcmpReplayWindowPlanV1::default_receive_capacity()?
        };
        Self::resolve_dimensions_with_replay(
            cfg.workers,
            cfg.worker_flow_mode,
            capture_bytes,
            cfg.debug_logs.packet_dump,
            cfg.icmp_ready_session_target,
            cfg.listen_str
                .len()
                .checked_add(cfg.upstream_str.len())
                .ok_or_else(|| io::Error::other("workspace endpoint target width overflowed"))?,
            replay_plan,
        )
    }

    pub(super) fn issue_receive_dimension(&mut self) -> io::Result<ReceiveWorkspaceDimensionV1> {
        self.validate_internal()?;
        self.unissued_receive_forwarders = self
            .unissued_receive_forwarders
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("receive workspace dimension was already consumed"))?;
        Ok(ReceiveWorkspaceDimensionV1 {
            buffers: self.receive_buffers_per_forwarder,
        })
    }

    pub(super) fn issue_sequence_control(
        &mut self,
    ) -> io::Result<SequenceControlWorkspaceDimensionV1> {
        if !self.unissued_sequence_control {
            return Err(io::Error::other(
                "sequence control dimension was already consumed",
            ));
        }
        self.unissued_sequence_control = false;
        Ok(SequenceControlWorkspaceDimensionV1 {
            arenas: self.sequence_arena_count,
            worker_pairs: self.worker_pairs,
        })
    }

    pub(super) fn issue_sequence_observations(
        &mut self,
    ) -> io::Result<SequenceObservationDimensionV1> {
        if !self.unissued_sequence_observations {
            return Err(io::Error::other(
                "sequence observation dimension was already consumed",
            ));
        }
        self.unissued_sequence_observations = false;
        Ok(SequenceObservationDimensionV1 {
            arenas: self.sequence_arena_count,
            entries: self.forwarding_threads,
        })
    }

    pub(super) fn issue_sync_custody_dimension(
        &mut self,
    ) -> io::Result<SyncCustodyWorkspaceDimensionV1> {
        self.unissued_sync_custodies = self
            .unissued_sync_custodies
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("sync custody dimension was already consumed"))?;
        Ok(SyncCustodyWorkspaceDimensionV1 {
            bytes: self.bytes.prepared_send_storage / self.worker_pairs,
        })
    }

    pub(super) fn issue_worker_publication_dimension(
        &mut self,
    ) -> io::Result<WorkerPublicationWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_worker_publication_controls {
            return Err(io::Error::other(
                "worker publication workspace dimension was already consumed",
            ));
        }
        self.unissued_worker_publication_controls = false;
        Ok(WorkerPublicationWorkspaceDimensionV1 {
            controls: self.forwarding_threads,
        })
    }

    pub(super) fn issue_diagnostic_dimension(
        &mut self,
    ) -> io::Result<DiagnosticWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_diagnostics || self.forwarding_threads == 0 {
            return Err(io::Error::other(
                "diagnostic workspace dimension is exhausted or empty",
            ));
        }
        let origins = self
            .forwarding_threads
            .checked_add(DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1)
            .ok_or_else(|| io::Error::other("diagnostic origin count overflow"))?;
        let correlation = DiagnosticCorrelationDimensionV1::checked(origins)?;
        self.unissued_diagnostics = false;
        Ok(DiagnosticWorkspaceDimensionV1 {
            workers: self.forwarding_threads,
            packet_details: self.diagnostic_detail_count != 0,
            correlation,
        })
    }

    pub(super) fn validate_realized_sockets(
        &self,
        sockets: &[SocketStateSnapshot],
    ) -> io::Result<()> {
        if sockets.len() != self.worker_pairs
            || sockets.iter().any(|socket| {
                socket.listen_policy.receive_oversize.required_capture_bytes > MAX_RECEIVE_CAPTURE
                    || socket
                        .upstream_policy
                        .receive_oversize
                        .required_capture_bytes
                        > MAX_RECEIVE_CAPTURE
            })
        {
            return Err(io::Error::other(
                "realized socket inventory exceeds checked workspace dimensions",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn resolve_dimensions(
        worker_pairs: usize,
        flow_mode: WorkerFlowMode,
        capture_bytes_per_all_pairs: usize,
        packet_dump: bool,
        icmp_ready_session_target: usize,
        endpoint_target_bytes: usize,
    ) -> io::Result<Self> {
        Self::resolve_dimensions_with_replay(
            worker_pairs,
            flow_mode,
            capture_bytes_per_all_pairs,
            packet_dump,
            icmp_ready_session_target,
            endpoint_target_bytes,
            IcmpReplayWindowPlanV1::default_receive_capacity()?,
        )
    }

    fn resolve_dimensions_with_replay(
        worker_pairs: usize,
        flow_mode: WorkerFlowMode,
        capture_bytes_per_all_pairs: usize,
        packet_dump: bool,
        icmp_ready_session_target: usize,
        endpoint_target_bytes: usize,
        replay_plan: IcmpReplayWindowPlanV1,
    ) -> io::Result<Self> {
        let forwarding_threads = worker_pairs
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("workspace forwarding-thread count overflowed"))?;
        let flow_count = match flow_mode {
            WorkerFlowMode::SharedFlow => 1,
            WorkerFlowMode::SingleFlow => worker_pairs,
        };
        let flow_reader_lanes = match flow_mode {
            WorkerFlowMode::SharedFlow => forwarding_threads
                .checked_add(2)
                .ok_or_else(|| io::Error::other("workspace flow reader lane count overflowed"))?,
            WorkerFlowMode::SingleFlow => 4,
        };
        let flow_runtime_dimensions =
            FlowRuntimeWorkspaceDimensionsV1::new(icmp_ready_session_target, flow_reader_lanes);
        let receive_buffer_count = forwarding_threads
            .checked_mul(RECEIVE_BUFFERS_PER_FORWARDER)
            .ok_or_else(|| io::Error::other("workspace receive-buffer count overflowed"))?;
        let receive_capture_bytes = capture_bytes_per_all_pairs
            .checked_mul(RECEIVE_BUFFERS_PER_FORWARDER)
            .ok_or_else(|| io::Error::other("workspace receive storage overflowed"))?;
        let diagnostic_detail_count = if packet_dump {
            forwarding_threads
                .checked_mul(DIAGNOSTIC_DETAIL_BLOCKS_PER_FORWARDER)
                .ok_or_else(|| io::Error::other("workspace diagnostic detail count overflowed"))?
        } else {
            0
        };
        let diagnostic_detail_bytes = diagnostic_detail_count
            .checked_mul(PACKET_DETAIL_STORAGE_BYTES)
            .ok_or_else(|| io::Error::other("workspace diagnostic detail storage overflowed"))?;
        let sequence_arena_count = flow_count
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("workspace sequence arena count overflowed"))?;
        let socket_io_lane_count = worker_pairs
            .checked_mul(3)
            .ok_or_else(|| io::Error::other("workspace socket I/O lane count overflowed"))?;
        let active_completion_window_capacity = ACTIVE_COMPLETION_WINDOW_CAPACITY_V1;
        let completion_maximum_outstanding_sends = match flow_mode {
            WorkerFlowMode::SharedFlow => worker_pairs,
            WorkerFlowMode::SingleFlow => 1,
        };
        let completion_retention = IcmpCompletionRetentionPlanV1::for_reply_horizon(
            completion_maximum_outstanding_sends,
            replay_plan,
        )?;
        let completion_retention_entries = completion_retention.retained_completions_per_owner();
        let replay_sequences = replay_plan.represented_sequences();
        let supervised_slots = forwarding_threads
            .checked_add(SUPERVISED_NON_FORWARDER_SLOTS_V1)
            .ok_or_else(|| io::Error::other("workspace supervised slot count overflowed"))?;
        let receive_storage_bytes = receive_capture_bytes
            .checked_add(checked_product(
                receive_buffer_count,
                size_of::<ReceiveBufferOwnerV1>(),
                "receive buffer owners",
            )?)
            .ok_or_else(|| io::Error::other("workspace receive storage overflowed"))?;
        let diagnostic_queue_bytes = diagnostic_workspace_bytes_v1(forwarding_threads);
        let stats_and_frontier_bytes = stats_workspace_bytes_v1(forwarding_threads, true)
            .checked_add(checked_product(
                forwarding_threads,
                size_of::<IcmpSequenceObservationV1>(),
                "logical directional sequence observations",
            )?)
            .ok_or_else(|| io::Error::other("stats sequence observation storage overflowed"))?;
        let lane_width = FLOW_READER_LANE_BYTES
            .checked_add(ACTIVITY_LANE_BYTES)
            .and_then(|bytes| bytes.checked_add(CONTROL_OBSERVATION_LANE_BYTES))
            .and_then(|bytes| bytes.checked_add(WORKER_COMMAND_WAKE_SLOT_BYTES_V1))
            .ok_or_else(|| io::Error::other("workspace lane width overflowed"))?;
        let packet_lane_bytes = checked_product(
            flow_count,
            checked_product(flow_reader_lanes, lane_width, "per-flow lane storage")?,
            "all flow lane storage",
        )?;
        let session_workspace = session_workspace_dimensions_v1(icmp_ready_session_target);
        let session_flow_state_bytes = checked_product(
            flow_count,
            session_workspace.fixed_reserved_bytes,
            "flow and session control state",
        )?;
        let flow_claim_bytes = if matches!(flow_mode, WorkerFlowMode::SingleFlow) {
            workspace_dimensions_v1().reserved_bytes
        } else {
            0
        };
        let flow_state_bytes = session_flow_state_bytes
            .checked_add(flow_claim_bytes)
            .ok_or_else(|| io::Error::other("flow and claim workspace overflowed"))?;
        let lane_and_control_bytes = packet_lane_bytes
            .checked_add(control_plane_workspace_bytes_v1(
                worker_pairs,
                forwarding_threads,
            ))
            .and_then(|bytes| {
                bytes.checked_add(sequence_control_inventory_bytes_v1(
                    sequence_arena_count,
                    worker_pairs,
                )?)
            })
            .ok_or_else(|| io::Error::other("workspace lane/control storage overflowed"))?;
        let control_deadline_bytes = control_deadline_workspace_bytes_v1(worker_pairs)
            .ok_or_else(|| io::Error::other("control deadline workspace shape overflowed"))?;
        let control_manager_retry_bytes =
            ControlManagerWorkspaceDimensionV1::retry_bytes(worker_pairs)
                .ok_or_else(|| io::Error::other("control manager retry workspace overflowed"))?;
        let worker_publication_control_bytes = checked_product(
            forwarding_threads,
            std::mem::size_of::<Option<WorkerSendPublicationControlV1>>(),
            "worker publication control vector",
        )?;
        let worker_and_printer_task_bodies = task_body_bytes(worker_pairs)?;
        let managed_socket_count = worker_pairs
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("managed socket count overflowed"))?;
        let socket_io_lane_storage_bytes = checked_product(
            managed_socket_count,
            checked_product(
                socket_io_lane_count,
                SOCKET_IO_LANE_BYTES,
                "worker I/O lanes per managed socket",
            )?,
            "all managed-socket worker I/O lanes",
        )?;
        let endpoint_target_storage_bytes = checked_product(
            worker_pairs
                .checked_add(1)
                .ok_or_else(|| io::Error::other("workspace target owner count overflowed"))?,
            endpoint_target_bytes,
            "runtime and manager endpoint targets",
        )?;
        let socket_publication_bytes = runtime_workspace_bytes_v1(worker_pairs, forwarding_threads)
            .checked_add(socket_io_lane_storage_bytes)
            .and_then(|bytes| bytes.checked_add(endpoint_target_storage_bytes))
            .ok_or_else(|| io::Error::other("socket manager workspace overflowed"))?;
        let ready_session_bytes = checked_product(
            flow_count,
            session_workspace.compact_ready_bytes,
            "all compact ready and draining sessions",
        )?;
        let transmit_window_count = checked_product(
            sequence_arena_count,
            active_completion_window_capacity,
            "physical transmit completion windows",
        )?;
        let completion_history_bytes = checked_product(
            completion_retention_entries,
            COMPLETION_HISTORY_SLOT_BYTES_V1,
            "completion response-horizon ring",
        )?;
        let completion_slots_bytes = checked_product(
            completion_maximum_outstanding_sends,
            PHYSICAL_COMPLETION_SLOT_BYTES_V1
                .checked_add(COMPLETION_DEFERRED_SLOT_BYTES_V1)
                .ok_or_else(|| io::Error::other("completion slot storage overflowed"))?,
            "maximum outstanding completion and deferred finality slots",
        )?;
        let arena_fixed_bytes = checked_product(
            sequence_arena_count,
            SEQUENCE_ARENA_FIXED_BYTES_V1,
            "sequence arena bodies and reference-count headers",
        )?;
        let completion_storage_bytes = checked_product(
            transmit_window_count,
            completion_history_bytes
                .checked_add(completion_slots_bytes)
                .and_then(|bytes| bytes.checked_add(TRANSMIT_WINDOW_FIXED_BYTES_V1))
                .ok_or_else(|| io::Error::other("completion window storage overflowed"))?,
            "all completion windows",
        )?
        .checked_add(arena_fixed_bytes)
        .ok_or_else(|| io::Error::other("completion arena storage overflowed"))?;
        let receive_window_count = checked_product(
            sequence_arena_count,
            1_usize
                .checked_add(MAX_RECEIVE_SESSION_CANDIDATES)
                .and_then(|count| count.checked_add(MAX_DRAINING_SESSIONS))
                .ok_or_else(|| io::Error::other("receive replay window count overflowed"))?,
            "receive replay windows",
        )?;
        let replay_storage_bytes = checked_product(
            receive_window_count,
            replay_plan
                .storage_bytes()
                .ok_or_else(|| io::Error::other("replay backing storage overflowed"))?
                .checked_add(RECEIVE_WINDOW_FIXED_BYTES_V1)
                .ok_or_else(|| io::Error::other("replay fixed window storage overflowed"))?,
            "all replay windows",
        )?;
        let relay_reply_storage_bytes = checked_product(
            flow_count,
            relay_reply_workspace_bytes_v1(DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1),
            "all preallocated relay reply-correlation slots",
        )?;
        let supervisor_state_bytes =
            supervisor_storage_bytes(worker_pairs, supervised_slots, forwarding_threads)?;
        let prepared_send_storage_bytes = checked_product(
            worker_pairs,
            sync_custody_workspace_bytes_v1(),
            "worker-local persistent packet/schedule custody",
        )?;
        let forwarding_stack_bytes = checked_product(
            forwarding_threads,
            ClientWorker.stack_budget().bytes(),
            "forwarding thread stacks",
        )?;
        let auxiliary_stack_bytes = checked_product(
            4 + usize::from(cfg!(unix)),
            Watchdog.stack_budget().bytes(),
            "auxiliary thread stacks",
        )?;
        let reserved_thread_stack_bytes = forwarding_stack_bytes
            .checked_add(ControlPlane.stack_budget().bytes())
            .and_then(|bytes| bytes.checked_add(auxiliary_stack_bytes))
            .ok_or_else(|| io::Error::other("reserved thread stack bytes overflowed"))?;
        let checked_workspace_bytes = [
            receive_storage_bytes,
            diagnostic_detail_bytes,
            diagnostic_queue_bytes,
            stats_and_frontier_bytes,
            flow_state_bytes,
            lane_and_control_bytes,
            control_deadline_bytes,
            control_manager_retry_bytes,
            worker_publication_control_bytes,
            control_thread_body_bytes_v1(),
            worker_and_printer_task_bodies,
            socket_publication_bytes,
            ready_session_bytes,
            completion_storage_bytes,
            replay_storage_bytes,
            relay_reply_storage_bytes,
            supervisor_state_bytes,
            prepared_send_storage_bytes,
            reserved_thread_stack_bytes,
        ]
        .into_iter()
        .try_fold(0_usize, |total, bytes| total.checked_add(bytes))
        .ok_or_else(|| io::Error::other("runtime workspace byte count overflowed"))?;
        if checked_workspace_bytes > MAX_RUNTIME_WORKSPACE_BYTES_V1 {
            return Err(io::Error::other(format!(
                "runtime workspace requires {checked_workspace_bytes} bytes, exceeding the {MAX_RUNTIME_WORKSPACE_BYTES_V1}-byte V1 budget"
            )));
        }
        Ok(Self {
            worker_pairs,
            forwarding_threads,
            flow_count,
            worker_flow_mode: flow_mode,
            flow_runtime_dimensions,
            receive_buffers_per_forwarder: RECEIVE_BUFFERS_PER_FORWARDER,
            receive_buffer_count,
            receive_capture_bytes,
            diagnostic_detail_count,
            diagnostic_detail_bytes,
            sequence_arena_count,
            socket_io_lane_count,
            active_completion_window_capacity,
            completion_maximum_outstanding_sends,
            completion_retention_entries,
            completion_retention_plan: completion_retention,
            replay_sequences,
            replay_plan,
            supervised_slots,
            unissued_receive_forwarders: forwarding_threads,
            unissued_stats: true,
            unissued_readiness: true,
            unissued_shutdown: true,
            unissued_control_deadlines: true,
            unissued_control_managers: true,
            unissued_control_lanes: true,
            unissued_worker_publication_controls: true,
            unissued_diagnostics: true,
            unissued_supervisor_inventory: true,
            unissued_sequence_control: true,
            unissued_sequence_observations: true,
            unissued_sequence_arenas: sequence_arena_count,
            unissued_flow_states: flow_count,
            unissued_sync_custodies: worker_pairs,
            remaining_task_bodies: RemainingTaskBodiesV1::new(worker_pairs),
            bytes: RuntimeWorkspaceBytesV1 {
                receive_storage: receive_storage_bytes,
                diagnostic_queue: diagnostic_queue_bytes,
                stats_and_frontier: stats_and_frontier_bytes,
                flow_state: flow_state_bytes,
                lane_and_control: lane_and_control_bytes,
                control_deadlines: control_deadline_bytes,
                control_manager_retries: control_manager_retry_bytes,
                worker_publication_controls: worker_publication_control_bytes,
                control_task_body: control_thread_body_bytes_v1(),
                worker_and_printer_task_bodies,
                socket_publication: socket_publication_bytes,
                ready_session: ready_session_bytes,
                completion_storage: completion_storage_bytes,
                replay_storage: replay_storage_bytes,
                relay_reply_storage: relay_reply_storage_bytes,
                supervisor_state: supervisor_state_bytes,
                prepared_send_storage: prepared_send_storage_bytes,
                reserved_thread_stack: reserved_thread_stack_bytes,
                checked_total: checked_workspace_bytes,
            },
        })
    }

    pub(super) fn validate_internal(&self) -> io::Result<()> {
        if self.bytes.checked_total > MAX_RUNTIME_WORKSPACE_BYTES_V1 {
            return Err(io::Error::other(
                "runtime workspace exceeds the V1 byte budget",
            ));
        }
        if self.unissued_flow_states > self.flow_count {
            return Err(io::Error::other("flow-state issuance shape is invalid"));
        }
        if self.unissued_sequence_arenas > self.sequence_arena_count
            || !self.unissued_sequence_arenas.is_multiple_of(2)
        {
            return Err(io::Error::other("sequence arena issuance shape is invalid"));
        }
        let expected_flow_count = match self.worker_flow_mode {
            WorkerFlowMode::SharedFlow => 1,
            WorkerFlowMode::SingleFlow => self.worker_pairs,
        };
        let expected_threads = self
            .worker_pairs
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("workspace validation thread count overflowed"))?;
        let expected_buffers = self
            .forwarding_threads
            .checked_mul(self.receive_buffers_per_forwarder)
            .ok_or_else(|| io::Error::other("workspace validation buffer count overflowed"))?;
        let expected_details = self
            .forwarding_threads
            .checked_mul(DIAGNOSTIC_DETAIL_BLOCKS_PER_FORWARDER)
            .ok_or_else(|| io::Error::other("workspace validation detail count overflowed"))?;
        let expected_detail_bytes = self
            .diagnostic_detail_count
            .checked_mul(PACKET_DETAIL_STORAGE_BYTES)
            .ok_or_else(|| io::Error::other("workspace validation detail bytes overflowed"))?;
        let expected_arenas = self
            .flow_count
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("workspace validation arena count overflowed"))?;
        let expected_slots = self
            .forwarding_threads
            .checked_add(SUPERVISED_NON_FORWARDER_SLOTS_V1)
            .ok_or_else(|| io::Error::other("workspace validation slot count overflowed"))?;
        let expected_flow_reader_lanes = match self.worker_flow_mode {
            WorkerFlowMode::SharedFlow => self
                .forwarding_threads
                .checked_add(2)
                .ok_or_else(|| io::Error::other("workspace validation reader lanes overflowed"))?,
            WorkerFlowMode::SingleFlow => 4,
        };
        let expected_bytes = [
            self.bytes.receive_storage,
            self.diagnostic_detail_bytes,
            self.bytes.diagnostic_queue,
            self.bytes.stats_and_frontier,
            self.bytes.flow_state,
            self.bytes.lane_and_control,
            self.bytes.control_deadlines,
            self.bytes.control_manager_retries,
            self.bytes.worker_publication_controls,
            self.bytes.control_task_body,
            self.bytes.worker_and_printer_task_bodies,
            self.bytes.socket_publication,
            self.bytes.ready_session,
            self.bytes.completion_storage,
            self.bytes.replay_storage,
            self.bytes.relay_reply_storage,
            self.bytes.supervisor_state,
            self.bytes.prepared_send_storage,
            self.bytes.reserved_thread_stack,
        ]
        .into_iter()
        .try_fold(0_usize, |total, bytes| total.checked_add(bytes))
        .ok_or_else(|| io::Error::other("workspace validation total bytes overflowed"))?;
        if self.forwarding_threads != expected_threads
            || self.flow_count != expected_flow_count
            || self.receive_buffer_count != expected_buffers
            || self.receive_buffers_per_forwarder != RECEIVE_BUFFERS_PER_FORWARDER
            || !matches!(self.diagnostic_detail_count, 0)
                && self.diagnostic_detail_count != expected_details
            || self.diagnostic_detail_bytes != expected_detail_bytes
            || self.sequence_arena_count != expected_arenas
            || self.socket_io_lane_count != self.worker_pairs.saturating_mul(3)
            || self.flow_runtime_dimensions.reader_lanes() != expected_flow_reader_lanes
            || self.flow_runtime_dimensions.ready_session_target() == 0
            || self.active_completion_window_capacity != ACTIVE_COMPLETION_WINDOW_CAPACITY_V1
            || self.completion_maximum_outstanding_sends
                != match self.worker_flow_mode {
                    WorkerFlowMode::SharedFlow => self.worker_pairs,
                    WorkerFlowMode::SingleFlow => 1,
                }
            || self.completion_retention_plan.maximum_outstanding_sends()
                != self.completion_maximum_outstanding_sends
            || self
                .completion_retention_plan
                .retained_completions_per_owner()
                != self.completion_retention_entries
            || self.completion_retention_entries == 0
            || self.replay_sequences == 0
            || self.replay_plan.represented_sequences() != self.replay_sequences
            || self.unissued_receive_forwarders > self.forwarding_threads
            || self.unissued_sync_custodies > self.worker_pairs
            || self
                .worker_pairs
                .checked_mul(sync_custody_workspace_bytes_v1())
                != Some(self.bytes.prepared_send_storage)
            || self.supervised_slots != expected_slots
            || self.bytes.supervisor_state
                != supervisor_storage_bytes(
                    self.worker_pairs,
                    self.supervised_slots,
                    self.forwarding_threads,
                )?
            || self.bytes.checked_total != expected_bytes
            || control_deadline_workspace_bytes_v1(self.worker_pairs)
                != Some(self.bytes.control_deadlines)
            || ControlManagerWorkspaceDimensionV1::retry_bytes(self.worker_pairs)
                != Some(self.bytes.control_manager_retries)
            || self
                .forwarding_threads
                .checked_mul(std::mem::size_of::<Option<WorkerSendPublicationControlV1>>())
                != Some(self.bytes.worker_publication_controls)
            || self.bytes.control_task_body != control_thread_body_bytes_v1()
            || self.bytes.worker_and_printer_task_bodies != task_body_bytes(self.worker_pairs)?
            || !self.remaining_task_bodies.valid_for(self.worker_pairs)
        {
            return Err(io::Error::other(
                "runtime workspace plan failed its internal ownership inventory",
            ));
        }
        Ok(())
    }
}

fn checked_product(count: usize, width: usize, family: &str) -> io::Result<usize> {
    count
        .checked_mul(width)
        .ok_or_else(|| io::Error::other(format!("workspace {family} overflowed")))
}

#[cfg(test)]
mod tests;
