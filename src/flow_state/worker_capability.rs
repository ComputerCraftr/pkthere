use super::{ActivityLane, ControlObservationLanes, WorkerCommandWakeInnerV1};
use crate::atomic_core::publish_activity_lane;
use crate::atomic_core::{IcmpTimingSettingsErrorV1, PublishedIcmpTimingV1};
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::clone_shared_owner;
use crate::authority::tags::Activity;
use crate::authority::tags::DiagnosticCounter;
use crate::authority::tags::Maintenance;
use crate::authority::tags::SessionControl;
use crate::control_plane::MaintenanceDeadlineInvalidationProducerV1;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::runtime::monotonic_tick_ns;
use crate::flow_state::snapshot_publication::FlowSnapshotPublicationV1;
use crate::flow_state::topology::FlowTopologyV1;
use crate::net::managed_socket::ManagedWakePair;
use crate::runtime_support::publish_process_fatal;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(crate) const WORKER_COMMAND_WAKE_SLOT_BYTES_V1: usize =
    std::mem::size_of::<AuthorityOnceLock<Maintenance, WorkerCommandWakeInnerV1>>();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
enum WorkerCapabilityFailureV1 {
    LaneOutOfRange,
    WakeAlreadyOwned,
    WakeNotInstalled,
}

impl WorkerCapabilityFailureV1 {
    const fn io_kind(self) -> std::io::ErrorKind {
        match self {
            Self::LaneOutOfRange => std::io::ErrorKind::InvalidInput,
            Self::WakeAlreadyOwned => std::io::ErrorKind::AlreadyExists,
            Self::WakeNotInstalled => std::io::ErrorKind::Other,
        }
    }

    fn into_io(self) -> std::io::Error {
        std::io::Error::from(self.io_kind())
    }
}

/// Physical state reachable from a serving worker. Control-plane lifecycle
/// cells and manager/reservation owners deliberately live outside this core.
pub(crate) struct WorkerFlowSharedV1 {
    pub(super) timing_publication: AuthorityAtomic<SessionControl, std::sync::atomic::AtomicU64>,
    /// Preallocated request/reply correlation. ICMP replies use keyed slots;
    /// transports without a request identity are serialized through one slot.
    pub(crate) relay_replies: super::ProductionRelayReplyCoreV1,
    /// Monotonic watchdog activity, partitioned by worker lane.
    pub(super) activity_lanes: Box<[ActivityLane]>,
    /// Reset-scoped activity generation excluding prior-flow observations.
    pub(super) activity_generation: AuthorityAtomic<Activity, std::sync::atomic::AtomicU64>,
    pub(super) published_admission: FlowSnapshotPublicationV1,
    pub(super) control_observations: ControlObservationLanes,
    pub(super) topology: Arc<FlowTopologyV1>,
    pub(super) maintenance_epoch: AuthorityAtomic<Maintenance, std::sync::atomic::AtomicU64>,
    pub(super) maintenance_epoch_exhausted:
        AuthorityAtomic<Maintenance, std::sync::atomic::AtomicBool>,
    pub(super) maintenance_deadline_hint:
        AuthorityAtomic<Maintenance, std::sync::atomic::AtomicU64>,
    pub(super) maintenance_deadline_invalidation:
        AuthorityOnceLock<Maintenance, MaintenanceDeadlineInvalidationProducerV1>,
    pub(super) maintenance_origin: std::time::Instant,
    pub(super) worker_command_wakes:
        Box<[AuthorityOnceLock<Maintenance, WorkerCommandWakeInnerV1>]>,
    pub(super) maintenance_wake_failures:
        AuthorityAtomic<DiagnosticCounter, std::sync::atomic::AtomicU64>,
}

/// Fixed worker-side ownership handle. Bootstrap can mint it from the control
/// facade, but serving task structs no longer retain or clone that facade.
#[must_use]
pub(crate) struct WorkerFlowCapabilityV1 {
    shared: Arc<WorkerFlowSharedV1>,
}

impl WorkerFlowCapabilityV1 {
    #[cfg(test)]
    pub(crate) fn physical_owner_strong_count_for_test(&self) -> usize {
        Arc::strong_count(&self.shared)
    }

    pub(crate) fn duplicate_for_completion_bootstrap(&self) -> Self {
        Self {
            shared: clone_shared_owner(&self.shared),
        }
    }

    pub(crate) fn notify_reply_completion_target(&self, target: usize) {
        let notified = self
            .worker_command_wakes
            .get(target)
            .and_then(AuthorityOnceLock::get)
            .is_some_and(|wake| wake.pair.notify().is_ok());
        if !notified {
            crate::runtime_support::publish_process_fatal_static(
                "completion terminal lost its registered reply wake target",
            );
        }
    }
    pub(crate) fn mint(state: &Arc<super::FlowRuntimeStateV1>) -> Self {
        Self {
            shared: clone_shared_owner(&state.worker),
        }
    }
}

impl WorkerFlowSharedV1 {
    pub(crate) fn icmp_timing_publication(
        &self,
    ) -> Result<PublishedIcmpTimingV1, IcmpTimingSettingsErrorV1> {
        PublishedIcmpTimingV1::acquire(&self.timing_publication)
    }
    #[track_caller]
    pub(super) fn invalidate_maintenance_schedule(&self) {
        if self
            .maintenance_epoch
            .checked_add(1, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            self.maintenance_epoch_exhausted
                .store(true, Ordering::Release);
        }
        self.maintenance_deadline_hint
            .fetch_min(0, Ordering::Release);
        if let Some(publication) = self.maintenance_deadline_invalidation.get() {
            publication.publish();
        } else {
            // Unit-owned flow states do not install the runtime index.
            self.topology.notify_control_wake();
        }
    }

    pub(crate) fn reserve_control_observation(
        &self,
        lane: usize,
        flow_epoch: u64,
        c2u: bool,
    ) -> std::io::Result<super::PollingControlObservationV1<'_>> {
        let observation = self
            .control_observations
            .lane(lane)
            .ok_or(WorkerCapabilityFailureV1::LaneOutOfRange.into_io())?;
        let observation = observation.begin()?;
        Ok(super::PollingControlObservationV1 {
            state: self,
            observation: Some(std::mem::ManuallyDrop::new(observation)),
            flow_epoch,
            c2u,
        })
    }

    pub(crate) fn register_worker_command_wake(
        &self,
        lane: super::FlowReaderLane,
    ) -> std::io::Result<super::WorkerCommandWakeRegistrationV1<'_>> {
        let slot = self
            .worker_command_wakes
            .get(lane.index())
            .ok_or(WorkerCapabilityFailureV1::LaneOutOfRange.into_io())?;
        let inner = WorkerCommandWakeInnerV1 {
            pair: ManagedWakePair::new()?,
            lane: lane.index(),
        };
        slot.set(inner)
            .map_err(|_| WorkerCapabilityFailureV1::WakeAlreadyOwned.into_io())?;
        let inner = slot
            .get()
            .ok_or(WorkerCapabilityFailureV1::WakeNotInstalled.into_io())?;
        Ok(super::WorkerCommandWakeRegistrationV1 { inner })
    }

    #[inline]
    pub(crate) fn flow_epoch(&self) -> u64 {
        self.topology.published_epoch()
    }

    #[track_caller]
    pub(crate) fn try_topology_read(
        &self,
        lane: super::FlowReaderLane,
    ) -> Result<super::FlowTopologyReadPermitV1<'_>, super::FlowTopologyError> {
        self.topology.try_read_lane(lane)
    }

    pub(crate) fn admission_snapshot_with_read<'permit>(
        &'permit self,
        lease: &'permit super::FlowTopologyReadPermitV1<'_>,
    ) -> Result<super::FlowSnapshotViewV1<'permit>, super::FlowTopologyError> {
        if !lease.is_current() {
            return Err(FlowTopologyError::Busy);
        }
        self.published_admission.view(lease)
    }

    #[inline]
    pub(crate) fn record_activity_for_lane(
        &self,
        lane: super::FlowReaderLane,
        received_at: std::time::Instant,
    ) {
        self.publish_activity_tick(
            lane,
            monotonic_tick_ns(self.maintenance_origin, received_at),
        );
    }

    pub(super) fn publish_activity_tick(&self, lane: super::FlowReaderLane, activity_tick_ns: u64) {
        let activity_generation = self.activity_generation.load(Ordering::Acquire);
        let lane_index = lane.index();
        let Some(lane) = self.activity_lanes.get(lane_index) else {
            publish_process_fatal(format_args!(
                "worker activity lane {lane_index} exceeds registered capacity"
            ));
            return;
        };
        if publish_activity_lane(
            &lane.publication_sequence,
            &lane.activity_generation,
            &lane.latest_tick,
            activity_generation,
            activity_tick_ns,
        )
        .is_err()
        {
            publish_process_fatal(format_args!(
                "worker activity publication sequence exhausted"
            ));
        }
    }
}

impl std::ops::Deref for WorkerFlowCapabilityV1 {
    type Target = WorkerFlowSharedV1;

    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}
